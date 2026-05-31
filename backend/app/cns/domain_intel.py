"""Phase 8 — DNS + WHOIS + DNSSEC domain intelligence.

Wraps `dnspython` and `python-whois` with graceful degradation: any single
lookup failing is captured in the result dict and does not raise to the
caller. The pipeline must keep working when WHOIS is rate-limited or DNS
times out.

Dependencies: `dnspython`, `python-whois`.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import dns.resolver
    import dns.rdatatype
    import dns.rdataclass
    import dns.name
    import dns.message
    import dns.query
    import dns.dnssec
    _HAS_DNS = True
except Exception:  # pragma: no cover
    _HAS_DNS = False

try:
    import whois  # python-whois
    _HAS_WHOIS = True
except Exception:  # pragma: no cover
    _HAS_WHOIS = False


logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent / "data"
WHOIS_CACHE_DIR = DATA_DIR / "whois_cache"
WHOIS_TTL_SECONDS = 24 * 3600
DNS_TIMEOUT = 4.0

_PRIVACY_PROXY_PATTERNS = re.compile(
    r"(privacy|whoisguard|domains by proxy|contact privacy|withheld|redacted|"
    r"data protected|gdpr masked|private registration)",
    re.IGNORECASE,
)


# --------------------------------------------------------------------------- #
# Cache helpers
# --------------------------------------------------------------------------- #

def _cache_path(key: str) -> Path:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return WHOIS_CACHE_DIR / f"{digest}.json"


def _cache_get(key: str, ttl: int) -> Any | None:
    path = _cache_path(key)
    if not path.exists():
        return None
    try:
        if time.time() - path.stat().st_mtime > ttl:
            return None
        return json.loads(path.read_text())
    except Exception:
        return None


def _cache_put(key: str, value: Any) -> None:
    try:
        WHOIS_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        _cache_path(key).write_text(json.dumps(value, default=str))
    except Exception as exc:
        logger.warning("WHOIS cache write failed: %s", exc)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _iso(dt: Any) -> str | None:
    if dt is None:
        return None
    if isinstance(dt, list):
        dt = dt[0] if dt else None
    if dt is None:
        return None
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    return str(dt)


def _to_dt(dt: Any) -> datetime | None:
    if dt is None:
        return None
    if isinstance(dt, list):
        dt = dt[0] if dt else None
    if isinstance(dt, datetime):
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return None


# --------------------------------------------------------------------------- #
# DomainIntel
# --------------------------------------------------------------------------- #

class DomainIntel:
    """Aggregate DNS + WHOIS + DNSSEC for a single registered domain."""

    def __init__(self, dns_timeout: float = DNS_TIMEOUT, whois_ttl: int = WHOIS_TTL_SECONDS) -> None:
        self.dns_timeout = dns_timeout
        self.whois_ttl = whois_ttl
        self._resolver = None
        if _HAS_DNS:
            try:
                self._resolver = dns.resolver.Resolver()
                self._resolver.lifetime = dns_timeout
                self._resolver.timeout = dns_timeout
            except Exception:
                self._resolver = None

    # ---- DNS ------------------------------------------------------------- #

    def _query(self, name: str, rdtype: str) -> list[str]:
        if not self._resolver:
            return []
        try:
            ans = self._resolver.resolve(name, rdtype, raise_on_no_answer=False)
            return [r.to_text() for r in ans]
        except Exception:
            return []

    def lookup_dns(self, domain: str) -> dict[str, Any]:
        if not _HAS_DNS:
            return {"error": "dnspython not installed"}
        result: dict[str, Any] = {
            "a_records":     [],
            "aaaa_records":  [],
            "mx_records":    [],
            "ns_records":    [],
            "txt_records":   [],
            "soa_record":    None,
            "has_spf":       False,
            "has_dmarc":     False,
            "min_ttl_seconds": None,
            "error":         None,
        }
        try:
            result["a_records"]    = self._query(domain, "A")
            result["aaaa_records"] = self._query(domain, "AAAA")
            result["mx_records"]   = self._query(domain, "MX")
            result["ns_records"]   = self._query(domain, "NS")
            result["txt_records"]  = self._query(domain, "TXT")
            soa = self._query(domain, "SOA")
            result["soa_record"]   = soa[0] if soa else None

            ttls: list[int] = []
            for rd in ("A", "AAAA", "MX", "NS"):
                try:
                    ans = self._resolver.resolve(domain, rd, raise_on_no_answer=False)
                    if ans.rrset is not None and ans.rrset.ttl is not None:
                        ttls.append(int(ans.rrset.ttl))
                except Exception:
                    continue
            result["min_ttl_seconds"] = min(ttls) if ttls else None

            txt_joined = " ".join(result["txt_records"]).lower()
            result["has_spf"] = "v=spf1" in txt_joined

            dmarc = self._query(f"_dmarc.{domain}", "TXT")
            result["has_dmarc"] = any("v=dmarc1" in r.lower() for r in dmarc)
        except Exception as exc:
            result["error"] = str(exc)
        return result

    # ---- WHOIS ----------------------------------------------------------- #

    def lookup_whois(self, domain: str) -> dict[str, Any]:
        cached = _cache_get(f"whois::{domain}", self.whois_ttl)
        if cached is not None:
            return cached

        result: dict[str, Any] = {
            "registrar":              None,
            "creation_date_iso":      None,
            "expiry_date_iso":        None,
            "updated_date_iso":       None,
            "age_days":               None,
            "registrant_country":     None,
            "privacy_proxy_detected": False,
            "error":                  None,
        }

        if not _HAS_WHOIS:
            result["error"] = "python-whois not installed"
            return result

        try:
            data = whois.whois(domain)
            created = _to_dt(getattr(data, "creation_date", None))
            expires = _to_dt(getattr(data, "expiration_date", None))
            updated = _to_dt(getattr(data, "updated_date", None))

            result["registrar"]          = str(getattr(data, "registrar", "") or "") or None
            result["creation_date_iso"]  = _iso(created)
            result["expiry_date_iso"]    = _iso(expires)
            result["updated_date_iso"]   = _iso(updated)
            if created:
                result["age_days"] = max(0, (datetime.now(timezone.utc) - created).days)

            country = getattr(data, "country", None) or getattr(data, "registrant_country", None)
            if isinstance(country, list):
                country = country[0] if country else None
            result["registrant_country"] = str(country) if country else None

            # Privacy proxy detection: look at email, name, org, registrar fields.
            blob_parts: list[str] = []
            for attr in ("emails", "name", "org", "registrant_name", "registrar"):
                val = getattr(data, attr, None)
                if isinstance(val, list):
                    blob_parts.extend(str(v) for v in val if v)
                elif val:
                    blob_parts.append(str(val))
            blob = " ".join(blob_parts)
            result["privacy_proxy_detected"] = bool(_PRIVACY_PROXY_PATTERNS.search(blob))
        except Exception as exc:
            result["error"] = str(exc)

        _cache_put(f"whois::{domain}", result)
        return result

    # ---- DNSSEC ---------------------------------------------------------- #

    def check_dnssec(self, domain: str) -> dict[str, Any]:
        if not _HAS_DNS:
            return {"status": "error", "detail": "dnspython not installed"}
        try:
            qname = dns.name.from_text(domain)
            ns_records = self._query(domain, "NS")
            if not ns_records:
                return {"status": "unsigned", "detail": "no NS records resolved"}

            # Resolve the first NS to an IP.
            first_ns = ns_records[0].rstrip(".")
            ns_ips = self._query(first_ns, "A") or self._query(first_ns, "AAAA")
            if not ns_ips:
                return {"status": "unsigned", "detail": "could not resolve NS"}
            ns_ip = ns_ips[0].split()[-1]

            request = dns.message.make_query(qname, dns.rdatatype.DNSKEY, want_dnssec=True)
            response = dns.query.udp(request, ns_ip, timeout=self.dns_timeout)
            answer = response.answer
            if not answer:
                return {"status": "unsigned", "detail": "no DNSKEY rrset"}

            dnskey_rrset = None
            rrsig_rrset = None
            for rrset in answer:
                if rrset.rdtype == dns.rdatatype.DNSKEY:
                    dnskey_rrset = rrset
                elif rrset.rdtype == dns.rdatatype.RRSIG:
                    rrsig_rrset = rrset

            if dnskey_rrset is None or rrsig_rrset is None:
                return {"status": "unsigned", "detail": "missing DNSKEY/RRSIG"}

            try:
                dns.dnssec.validate(dnskey_rrset, rrsig_rrset, {qname: dnskey_rrset})
                return {"status": "signed_and_validated"}
            except dns.dnssec.ValidationFailure as exc:
                return {"status": "signed_but_invalid", "detail": str(exc)}
        except Exception as exc:
            return {"status": "error", "detail": str(exc)}

    # ---- Orchestration -------------------------------------------------- #

    def analyze(self, domain: str, claimed_brand: bool = False) -> dict[str, Any]:
        domain = (domain or "").lower().strip().rstrip(".")
        if not domain:
            return {"score": 0, "error": "empty domain"}

        dns_info = self.lookup_dns(domain)
        whois_info = self.lookup_whois(domain)
        dnssec_info = self.check_dnssec(domain)

        score = self._score(dns_info, whois_info, dnssec_info, claimed_brand)
        return {
            "domain":  domain,
            "dns":     dns_info,
            "whois":   whois_info,
            "dnssec":  dnssec_info,
            "score":   score,
        }

    def _score(
        self,
        dns_info: dict[str, Any],
        whois_info: dict[str, Any],
        dnssec_info: dict[str, Any],
        claimed_brand: bool,
    ) -> int:
        score = 0

        age = whois_info.get("age_days")
        if age is not None:
            if age < 7:
                score += 60
            elif age < 30:
                score += 40
            elif age < 90:
                score += 20

        if not dns_info.get("mx_records"):
            # Claiming to send mail but no MX -> stronger signal.
            score += 20 if claimed_brand else 10

        if claimed_brand and not dns_info.get("has_dmarc"):
            score += 25
        elif not dns_info.get("has_dmarc"):
            score += 5

        dnssec_status = dnssec_info.get("status")
        if dnssec_status == "signed_but_invalid":
            score += 30
        elif dnssec_status == "unsigned":
            score += 5

        if whois_info.get("privacy_proxy_detected"):
            score += 5

        return min(100, score)


if __name__ == "__main__":  # pragma: no cover
    import sys
    if len(sys.argv) < 2:
        print("Usage: python -m app.cns.domain_intel <domain>")
        sys.exit(2)
    out = DomainIntel().analyze(sys.argv[1])
    print(json.dumps(out, indent=2, default=str))
