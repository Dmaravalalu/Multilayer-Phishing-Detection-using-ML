"""Phase 6 — TLS / X.509 certificate inspection.

Given a URL, opens a TLS connection to host:443, retrieves the peer
certificate chain, parses the leaf certificate with `cryptography.x509`, and
returns a structured payload plus a numeric sub-score in [0, 100].

Heuristics used to compute the sub-score live in the module-level constant
`TLS_WEIGHTS` so an operator can tune them without editing logic.

Dependencies: `cryptography`, `requests`.

Run directly for ad-hoc testing:
    python -m app.cns.tls_inspector https://example.com
"""
from __future__ import annotations

import json
import logging
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
    from cryptography.x509.oid import ExtensionOID, NameOID
except Exception:  # pragma: no cover - import-time failure is reported lazily
    x509 = None  # type: ignore

try:
    import requests
except Exception:  # pragma: no cover
    requests = None  # type: ignore


logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent / "data"
HSTS_PRELOAD_PATH = DATA_DIR / "hsts_preload.json"
HSTS_PRELOAD_URL = (
    "https://chromium.googlesource.com/chromium/src/+/refs/heads/main/"
    "net/http/transport_security_state_static.json?format=TEXT"
)

DEFAULT_TIMEOUT = 5.0

# CAs known to issue free / low-friction DV certs - widely used by phishers.
_FREE_CA_PATTERNS = (
    "let's encrypt",
    "lets encrypt",
    "letsencrypt",
    "zerossl",
    "buypass go",
    "google trust services",
    "cloudflare",
)

# Heuristic weights for the sub-score. Each entry maps a finding name to the
# points (0-100) it contributes when triggered. The final sub-score is the
# clipped sum across all triggered findings.
TLS_WEIGHTS: dict[str, int] = {
    "no_tls_connection":       100,  # plain HTTP / handshake failed entirely
    "chain_verify_failed":      80,
    "hostname_mismatch":        80,
    "ocsp_revoked":            100,
    "ocsp_unknown":             20,
    "expired":                 100,
    "not_yet_valid":            90,
    "weak_signature_sha1":      80,
    "weak_signature_md5":      100,
    "weak_key_size":            70,   # RSA < 2048 or EC < 224
    "cert_age_under_7d":        50,
    "cert_age_under_30d":       20,
    "free_ca":                  20,
    "hsts_preload_http":       100,   # HTTP link to a preload-list domain
    "missing_san":              10,
    "self_signed":              60,
}


# --------------------------------------------------------------------------- #
# HSTS preload loader
# --------------------------------------------------------------------------- #

def _load_hsts_preload() -> set[str]:
    """Return a set of hostnames known to be HSTS-preloaded.

    On first run we try to download Chromium's preload list and cache it.
    If the download fails (offline / SSL error / parsing fails), we fall
    back to a small built-in whitelist of high-value hosts so the heuristic
    still works without network access.
    """
    if HSTS_PRELOAD_PATH.exists():
        try:
            data = json.loads(HSTS_PRELOAD_PATH.read_text())
            if isinstance(data, dict) and "hosts" in data:
                return {h.lower() for h in data["hosts"]}
            if isinstance(data, list):
                return {str(h).lower() for h in data}
        except Exception:
            logger.warning("HSTS preload cache unreadable; refetching")

    hosts: set[str] = set()
    if requests is not None:
        try:
            raw = requests.get(HSTS_PRELOAD_URL, timeout=10).text
            # The endpoint returns base64; gracefully handle the JSON case too.
            import base64

            try:
                decoded = base64.b64decode(raw).decode("utf-8", errors="ignore")
            except Exception:
                decoded = raw
            # The file is JSON5-ish with // comments; strip them.
            cleaned = re.sub(r"//[^\n]*", "", decoded)
            cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.DOTALL)
            parsed = json.loads(cleaned)
            for entry in parsed.get("entries", []):
                name = entry.get("name")
                if name:
                    hosts.add(name.lower())
        except Exception as exc:
            logger.warning("Failed to download HSTS preload list: %s", exc)

    if not hosts:
        hosts = {
            "google.com", "www.google.com", "gmail.com", "youtube.com",
            "paypal.com", "www.paypal.com",
            "github.com", "www.github.com",
            "facebook.com", "www.facebook.com",
            "twitter.com", "x.com",
            "microsoft.com", "login.microsoftonline.com", "outlook.com",
            "apple.com", "icloud.com",
            "amazon.com", "www.amazon.com",
            "linkedin.com", "www.linkedin.com",
            "netflix.com",
            "chase.com", "wellsfargo.com", "bankofamerica.com",
        }

    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        HSTS_PRELOAD_PATH.write_text(json.dumps({"hosts": sorted(hosts)}))
    except Exception:
        pass

    return hosts


_HSTS_CACHE: set[str] | None = None


def check_hsts_preload(domain: str) -> bool:
    """Return True if `domain` (or its registered parent) is HSTS-preloaded."""
    global _HSTS_CACHE
    if _HSTS_CACHE is None:
        _HSTS_CACHE = _load_hsts_preload()
    domain = (domain or "").lower().rstrip(".")
    if not domain:
        return False
    if domain in _HSTS_CACHE:
        return True
    # Also check parent domains (foo.bar.example.com -> bar.example.com -> example.com)
    parts = domain.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in _HSTS_CACHE:
            return True
    return False


# --------------------------------------------------------------------------- #
# Hostname / SAN helpers
# --------------------------------------------------------------------------- #

def _wildcard_match(pattern: str, hostname: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    hostname = hostname.lower().rstrip(".")
    if pattern == hostname:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        # Wildcard matches a single label only (RFC 6125)
        if "." not in hostname:
            return False
        host_suffix = hostname.split(".", 1)[1]
        return host_suffix == suffix
    return False


def check_hostname_match(cert: "x509.Certificate", hostname: str) -> bool:
    """Confirm `hostname` matches CN or any SAN of `cert`."""
    if cert is None or not hostname:
        return False
    try:
        san_ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
        sans = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    if any(_wildcard_match(s, hostname) for s in sans):
        return True

    try:
        cns = [
            attr.value
            for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        ]
    except Exception:
        cns = []
    return any(_wildcard_match(c, hostname) for c in cns)


# --------------------------------------------------------------------------- #
# OCSP (best-effort)
# --------------------------------------------------------------------------- #

def check_ocsp_status(
    cert: "x509.Certificate",
    issuer_cert: "x509.Certificate",
    timeout: float = 5.0,
) -> str:
    """Return 'good' / 'revoked' / 'unknown' / 'unavailable'.

    Best-effort: any error returns 'unavailable' so a misconfigured OCSP
    responder cannot crash the scanning pipeline.
    """
    if requests is None:
        return "unavailable"
    try:
        from cryptography.x509 import ocsp
        from cryptography.hazmat.primitives.serialization import Encoding
    except Exception:
        return "unavailable"

    try:
        aia = cert.extensions.get_extension_for_oid(
            ExtensionOID.AUTHORITY_INFORMATION_ACCESS
        ).value
        ocsp_urls = [
            d.access_location.value
            for d in aia
            if d.access_method == x509.oid.AuthorityInformationAccessOID.OCSP
        ]
    except Exception:
        return "unavailable"

    if not ocsp_urls:
        return "unavailable"

    try:
        builder = ocsp.OCSPRequestBuilder()
        builder = builder.add_certificate(cert, issuer_cert, hashes.SHA1())
        req = builder.build()
        req_der = req.public_bytes(Encoding.DER)
    except Exception:
        return "unavailable"

    for url in ocsp_urls:
        try:
            resp = requests.post(
                url,
                data=req_der,
                headers={"Content-Type": "application/ocsp-request"},
                timeout=timeout,
            )
            if resp.status_code != 200 or not resp.content:
                continue
            ocsp_resp = ocsp.load_der_ocsp_response(resp.content)
            if ocsp_resp.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
                continue
            status = ocsp_resp.certificate_status
            if status == ocsp.OCSPCertStatus.GOOD:
                return "good"
            if status == ocsp.OCSPCertStatus.REVOKED:
                return "revoked"
            return "unknown"
        except Exception:
            continue

    return "unavailable"


# --------------------------------------------------------------------------- #
# Certificate parsing
# --------------------------------------------------------------------------- #

def _signature_hash_name(cert: "x509.Certificate") -> str:
    try:
        h = cert.signature_hash_algorithm
        return h.name.lower() if h is not None else "unknown"
    except Exception:
        return "unknown"


def _public_key_summary(cert: "x509.Certificate") -> tuple[str, int]:
    try:
        pk = cert.public_key()
    except Exception:
        return ("unknown", 0)
    if isinstance(pk, rsa.RSAPublicKey):
        return ("rsa", pk.key_size)
    if isinstance(pk, ec.EllipticCurvePublicKey):
        return ("ec", pk.curve.key_size)
    if isinstance(pk, dsa.DSAPublicKey):
        return ("dsa", pk.key_size)
    return (type(pk).__name__.lower(), 0)


def _sha256_fingerprint(cert: "x509.Certificate") -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _safe_cn(name: x509.Name) -> str | None:
    try:
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else None
    except Exception:
        return None


def _parse_leaf(cert: "x509.Certificate") -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    try:
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
    except AttributeError:
        # cryptography < 42 uses naive UTC datetimes
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)

    try:
        san_ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
        sans = list(san_ext.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        sans = []

    pk_algo, pk_size = _public_key_summary(cert)

    return {
        "issuer_common_name":      _safe_cn(cert.issuer),
        "subject_common_name":     _safe_cn(cert.subject),
        "subject_alt_names":       sans,
        "not_before":              not_before.isoformat(),
        "not_after":               not_after.isoformat(),
        "age_days":                max(0, (now - not_before).days),
        "days_until_expiry":       (not_after - now).days,
        "signature_hash_algorithm": _signature_hash_name(cert),
        "public_key_algorithm":    pk_algo,
        "public_key_size":         pk_size,
        "serial_number_hex":       format(cert.serial_number, "x"),
        "sha256_fingerprint":      _sha256_fingerprint(cert),
    }


# --------------------------------------------------------------------------- #
# Connection
# --------------------------------------------------------------------------- #

def _fetch_chain(
    host: str,
    port: int,
    timeout: float,
) -> tuple[list["x509.Certificate"], dict[str, Any]]:
    """Open a TLS connection and return the parsed chain + verification metadata.

    The first attempt uses the system trust store. If that fails with a
    verification error, we retry with verification disabled so we can still
    extract / parse the chain - and we record the verification error.
    """
    if x509 is None:
        return [], {"chain_verified": False, "error": "cryptography not installed"}

    meta: dict[str, Any] = {
        "chain_verified": False,
        "verification_error": None,
    }

    # Pass 1: strict verification, just to record the verdict.
    ctx = ssl.create_default_context()
    raw_chain: list[bytes] = []
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        ssock = ctx.wrap_socket(sock, server_hostname=host)
        try:
            der = ssock.getpeercert(binary_form=True)
            if der:
                raw_chain.append(der)
            # Some implementations expose the chain via getpeercert_chain (3.13+).
            try:
                full = ssock.get_verified_chain()  # type: ignore[attr-defined]
                raw_chain = [c.public_bytes(ssl.DER_CERT) if hasattr(c, "public_bytes") else c
                             for c in full] or raw_chain
            except Exception:
                pass
            meta["chain_verified"] = True
        finally:
            try:
                ssock.close()
            except Exception:
                pass
    except ssl.SSLCertVerificationError as exc:
        meta["verification_error"] = str(exc)
    except (socket.timeout, socket.gaierror, ConnectionError, OSError) as exc:
        meta["verification_error"] = str(exc)
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
        return [], meta
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    # Pass 2: if strict verification failed, retry without verification so we
    # can still parse and grade the cert.
    if not meta["chain_verified"]:
        relaxed = ssl._create_unverified_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock2:
                with relaxed.wrap_socket(sock2, server_hostname=host) as ssock2:
                    der = ssock2.getpeercert(binary_form=True)
                    if der:
                        raw_chain = [der]
                    try:
                        full = ssock2.get_verified_chain()  # type: ignore[attr-defined]
                        raw_chain = [c.public_bytes(ssl.DER_CERT) if hasattr(c, "public_bytes") else c
                                     for c in full] or raw_chain
                    except Exception:
                        pass
        except Exception as exc:
            meta.setdefault("verification_error", str(exc))
            return [], meta

    parsed: list[x509.Certificate] = []
    for der in raw_chain:
        try:
            parsed.append(x509.load_der_x509_certificate(der))
        except Exception:
            continue
    return parsed, meta


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

class TLSInspector:
    """Inspect the TLS/X.509 posture of a single URL."""

    def __init__(self, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.timeout = timeout

    def inspect(self, url: str) -> dict[str, Any]:
        parsed_url = urlparse(url)
        scheme = (parsed_url.scheme or "").lower()
        host = (parsed_url.hostname or "").lower()
        port = parsed_url.port or (443 if scheme == "https" else 80)

        result: dict[str, Any] = {
            "url": url,
            "host": host,
            "scheme": scheme,
            "leaf": None,
            "chain_length": 0,
            "chain_verified": False,
            "verification_error": None,
            "hostname_match": None,
            "ocsp_status": "unavailable",
            "hsts_preload": check_hsts_preload(host) if host else False,
            "findings": [],
            "score": 0,
        }

        if not host:
            result["findings"].append("no_tls_connection")
            result["score"] = TLS_WEIGHTS["no_tls_connection"]
            return result

        # Special case: HTTP link to an HSTS-preloaded host -> max-risk finding.
        if scheme != "https":
            if result["hsts_preload"]:
                result["findings"].append("hsts_preload_http")
            else:
                result["findings"].append("no_tls_connection")
            result["score"] = min(100, sum(TLS_WEIGHTS[f] for f in result["findings"]))
            return result

        chain, meta = _fetch_chain(host, port, self.timeout)
        result["chain_length"] = len(chain)
        result["chain_verified"] = meta.get("chain_verified", False)
        result["verification_error"] = meta.get("verification_error")

        if not chain:
            result["findings"].append("no_tls_connection")
            result["score"] = TLS_WEIGHTS["no_tls_connection"]
            return result

        leaf = chain[0]
        issuer_cert = chain[1] if len(chain) > 1 else leaf
        leaf_info = _parse_leaf(leaf)
        result["leaf"] = leaf_info

        # Hostname match
        result["hostname_match"] = check_hostname_match(leaf, host)

        # OCSP (best-effort, may timeout silently)
        try:
            result["ocsp_status"] = check_ocsp_status(leaf, issuer_cert, timeout=self.timeout)
        except Exception:
            result["ocsp_status"] = "unavailable"

        # ----- findings -----
        findings: list[str] = []

        if not result["chain_verified"]:
            findings.append("chain_verify_failed")
        if not result["hostname_match"]:
            findings.append("hostname_mismatch")
        if leaf_info["days_until_expiry"] < 0:
            findings.append("expired")
        if leaf_info["age_days"] < 0:
            findings.append("not_yet_valid")
        if leaf_info["signature_hash_algorithm"] in {"sha1", "sha1withrsa"}:
            findings.append("weak_signature_sha1")
        if leaf_info["signature_hash_algorithm"] in {"md5", "md5withrsa"}:
            findings.append("weak_signature_md5")
        if leaf_info["public_key_algorithm"] == "rsa" and 0 < leaf_info["public_key_size"] < 2048:
            findings.append("weak_key_size")
        if leaf_info["public_key_algorithm"] == "ec" and 0 < leaf_info["public_key_size"] < 224:
            findings.append("weak_key_size")
        if 0 <= leaf_info["age_days"] < 7:
            findings.append("cert_age_under_7d")
        elif 7 <= leaf_info["age_days"] < 30:
            findings.append("cert_age_under_30d")
        issuer = (leaf_info.get("issuer_common_name") or "").lower()
        if any(pat in issuer for pat in _FREE_CA_PATTERNS):
            findings.append("free_ca")
        if not leaf_info["subject_alt_names"]:
            findings.append("missing_san")
        if result["ocsp_status"] == "revoked":
            findings.append("ocsp_revoked")
        elif result["ocsp_status"] == "unknown":
            findings.append("ocsp_unknown")
        # Self-signed: issuer == subject and chain length 1
        if (
            len(chain) == 1
            and leaf_info["issuer_common_name"]
            and leaf_info["issuer_common_name"] == leaf_info["subject_common_name"]
        ):
            findings.append("self_signed")

        # Dedup while preserving order
        seen: set[str] = set()
        dedup: list[str] = []
        for f in findings:
            if f not in seen:
                seen.add(f)
                dedup.append(f)
        result["findings"] = dedup

        score = sum(TLS_WEIGHTS.get(f, 0) for f in dedup)
        result["score"] = min(100, score)
        return result


# --------------------------------------------------------------------------- #
# Manual driver
# --------------------------------------------------------------------------- #

if __name__ == "__main__":  # pragma: no cover
    if len(sys.argv) < 2:
        print("Usage: python -m app.cns.tls_inspector <url>", file=sys.stderr)
        sys.exit(2)
    target = sys.argv[1]
    out = TLSInspector().inspect(target)
    print(json.dumps(out, indent=2, default=str))
