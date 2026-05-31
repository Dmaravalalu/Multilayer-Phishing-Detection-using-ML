"""Phase 10 — Mail header forensics.

Parses a raw RFC 5322 message and produces a structured analysis:

  * Received chain (each hop with by/from/timestamp/delay/reverse DNS hint)
  * Authentication-Results consumed from the recipient MTA only (configurable
    trust list) — yields SPF / DKIM / DMARC verdicts.
  * From / Reply-To mismatch detection.
  * Display-name brand spoof (display name says "PayPal" but address domain
    is not paypal.com).
  * Timestamp skew, missing Auth-Results on brand-claiming mail, hop-count
    anomalies.

Dependencies: standard library (`email`, `email.utils`, `email.message`).
"""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from email import message_from_string, policy
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent / "data"
BRANDS_PATH = DATA_DIR / "brands.json"

# MTAs we trust to have populated Authentication-Results honestly.
DEFAULT_TRUSTED_AR = (
    "mx.google.com", "google.com",
    "outlook.com", "protection.outlook.com",
    "proofpoint.com", "mimecast.com",
    "messagelabs.com", "amazonses.com",
    "barracudanetworks.com", "fastmail.com",
)


def _load_brands() -> list[str]:
    try:
        data = json.loads(BRANDS_PATH.read_text())
        brands = data.get("brands") if isinstance(data, dict) else data
        return [str(b).lower() for b in brands]
    except Exception:
        return ["paypal", "google", "microsoft", "apple", "amazon"]


_AR_KV = re.compile(r"([a-z]+)=([a-z]+)", re.IGNORECASE)
_DKIM_D = re.compile(r"\bd=([a-z0-9.-]+)", re.IGNORECASE)
_RECEIVED_BY = re.compile(r"\bby\s+([a-z0-9.\-_]+)", re.IGNORECASE)
_RECEIVED_FROM = re.compile(r"\bfrom\s+([a-z0-9.\-_]+)", re.IGNORECASE)
_RECEIVED_TS = re.compile(r";\s*(.+)$")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _domain_of(addr: str) -> str:
    if not addr:
        return ""
    if "@" in addr:
        return addr.rsplit("@", 1)[1].lower().strip(">").strip()
    return addr.lower().strip()


def _registered_domain(host: str) -> str:
    host = (host or "").lower().rstrip(".").strip(">").strip()
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) < 2:
        return host
    return ".".join(parts[-2:])


def _parse_dt(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        dt = parsedate_to_datetime(s.strip())
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Header forensics
# --------------------------------------------------------------------------- #

class HeaderForensics:
    def __init__(self, trusted_ar_hosts: tuple[str, ...] = DEFAULT_TRUSTED_AR) -> None:
        self.trusted_ar_hosts = tuple(h.lower() for h in trusted_ar_hosts)
        self.brands = _load_brands()

    # ---- Received chain --------------------------------------------------- #

    def _parse_received_chain(self, msg) -> list[dict[str, Any]]:
        raw_headers = msg.get_all("Received") or []
        # RFC 5322: Received headers are prepended; the *last* in the message
        # is the earliest hop. Reverse so we read chronologically.
        hops_raw = list(reversed(raw_headers))
        hops: list[dict[str, Any]] = []
        prev_dt: datetime | None = None

        for line in hops_raw:
            text = " ".join(str(line).split())
            by_match = _RECEIVED_BY.search(text)
            from_match = _RECEIVED_FROM.search(text)
            ts_match = _RECEIVED_TS.search(text)

            received_by = by_match.group(1).lower() if by_match else None
            received_from = from_match.group(1).lower() if from_match else None
            ts_str = ts_match.group(1).strip() if ts_match else None
            dt = _parse_dt(ts_str)

            delay = None
            if dt and prev_dt:
                delay = (dt - prev_dt).total_seconds()

            rdns_match: bool | None = None
            # crude heuristic: if "from <a> (<b> ...)" both reference the same
            # registered domain, reverse DNS is consistent.
            paren = re.search(r"from\s+\S+\s+\(([^)]+)\)", text, re.IGNORECASE)
            if from_match and paren:
                claimed = received_from or ""
                actual = paren.group(1).lower()
                rdns_match = _registered_domain(claimed) in actual or actual in claimed

            hops.append({
                "received_by":              received_by,
                "received_from":            received_from,
                "timestamp":                dt.isoformat() if dt else None,
                "delay_from_previous_seconds": delay,
                "reverse_dns_match":        rdns_match,
                "raw":                      text[:300],
            })
            prev_dt = dt or prev_dt
        return hops

    # ---- Authentication-Results ----------------------------------------- #

    def _parse_auth_results(self, msg) -> dict[str, Any]:
        ar_headers = msg.get_all("Authentication-Results") or []
        verdicts = {
            "spf":            "unknown",
            "dkim":           "unknown",
            "dkim_d":         None,
            "dmarc":          "unknown",
            "trusted_source": None,
            "all_headers":    [],
        }

        for raw in ar_headers:
            text = str(raw)
            verdicts["all_headers"].append(text[:400])
            first_token = text.split(";", 1)[0].strip().lower()
            is_trusted = any(host in first_token for host in self.trusted_ar_hosts)
            if not is_trusted:
                continue
            verdicts["trusted_source"] = first_token

            lower = text.lower()
            # Extract spf= / dkim= / dmarc= verdicts.
            for key in ("spf", "dkim", "dmarc"):
                m = re.search(rf"\b{key}=([a-z]+)", lower)
                if m:
                    verdicts[key] = m.group(1)

            d_match = _DKIM_D.search(text)
            if d_match:
                verdicts["dkim_d"] = d_match.group(1).lower()

        return verdicts

    # ---- From / Reply-To analysis --------------------------------------- #

    def _parse_addresses(self, msg) -> dict[str, Any]:
        from_raw = msg.get("From", "")
        replyto_raw = msg.get("Reply-To", "")
        return_path = msg.get("Return-Path", "")

        from_name, from_addr = parseaddr(from_raw)
        replyto_name, replyto_addr = parseaddr(replyto_raw)
        _, return_path_addr = parseaddr(return_path)

        from_domain = _domain_of(from_addr)
        replyto_domain = _domain_of(replyto_addr) if replyto_addr else ""
        return_path_domain = _domain_of(return_path_addr) if return_path_addr else ""

        from_replyto_mismatch = bool(
            replyto_domain
            and _registered_domain(replyto_domain) != _registered_domain(from_domain)
        )

        # Display-name brand spoof
        display_lower = (from_name or "").lower()
        brand_spoof: str | None = None
        for brand in self.brands:
            if brand in display_lower and brand not in from_domain.replace(".", ""):
                brand_spoof = brand
                break

        return {
            "from_raw":              from_raw,
            "from_display_name":     from_name,
            "from_address":          from_addr,
            "from_domain":           from_domain,
            "reply_to_address":      replyto_addr or None,
            "reply_to_domain":       replyto_domain or None,
            "return_path":           return_path_addr or None,
            "return_path_domain":    return_path_domain or None,
            "from_replyto_mismatch": from_replyto_mismatch,
            "display_name_brand_spoof": brand_spoof,
        }

    # ---- Anomaly checks ------------------------------------------------- #

    def _check_anomalies(
        self,
        hops: list[dict[str, Any]],
        addresses: dict[str, Any],
        auth: dict[str, Any],
    ) -> list[dict[str, str]]:
        anomalies: list[dict[str, str]] = []

        # Timestamp skew between adjacent hops > 1 hour (3600s).
        for h in hops:
            d = h.get("delay_from_previous_seconds")
            if d is not None and (d < -3600 or d > 3600):
                anomalies.append({
                    "type": "timestamp_skew",
                    "detail": f"Adjacent hop delay {int(d)}s exceeds 1 hour",
                })
                break

        # Missing Auth-Results on a message claiming to come from a major provider.
        from_domain = addresses.get("from_domain") or ""
        if not auth.get("all_headers"):
            for brand in self.brands:
                if brand in from_domain:
                    anomalies.append({
                        "type": "missing_auth_results",
                        "detail": (
                            f"No Authentication-Results header on mail claiming "
                            f"to come from {from_domain!r}"
                        ),
                    })
                    break

        # Hop count anomaly.
        if len(hops) == 0:
            anomalies.append({
                "type": "no_received_chain",
                "detail": "Message has no Received headers",
            })
        elif len(hops) > 25:
            anomalies.append({
                "type": "excessive_hops",
                "detail": f"Unusually long Received chain ({len(hops)} hops)",
            })

        return anomalies

    # ---- Public entry --------------------------------------------------- #

    def analyze(self, raw_email: str) -> dict[str, Any]:
        if not raw_email or not raw_email.strip():
            return {
                "status":  "unavailable",
                "score":   0,
                "reason":  "empty raw headers",
            }

        try:
            msg = message_from_string(raw_email, policy=policy.default)
        except Exception as exc:
            return {"status": "error", "score": 0, "reason": str(exc)}

        hops = self._parse_received_chain(msg)
        auth = self._parse_auth_results(msg)
        addresses = self._parse_addresses(msg)
        anomalies = self._check_anomalies(hops, addresses, auth)

        score = self._score(auth, addresses, anomalies)

        return {
            "status":      "ok",
            "received_chain": hops,
            "auth_results":   auth,
            "addresses":      addresses,
            "anomalies":      anomalies,
            "score":          score,
        }

    # ---- Scoring -------------------------------------------------------- #

    def _score(
        self,
        auth: dict[str, Any],
        addresses: dict[str, Any],
        anomalies: list[dict[str, str]],
    ) -> int:
        score = 0
        dmarc = auth.get("dmarc")
        dkim = auth.get("dkim")
        spf = auth.get("spf")
        from_domain = addresses.get("from_domain") or ""

        if dmarc == "fail":
            score += 90
        elif dmarc == "none":
            # Brand-claiming sender with dmarc=none is a strong signal.
            if any(brand in from_domain for brand in self.brands):
                score += 50
            else:
                score += 15

        if dkim == "fail":
            score += 20
        if spf == "fail":
            score += 20

        if addresses.get("display_name_brand_spoof"):
            score += 80

        if addresses.get("from_replyto_mismatch"):
            score += 40

        for a in anomalies:
            if a["type"] == "missing_auth_results":
                score += 30
            elif a["type"] == "timestamp_skew":
                score += 10
            elif a["type"] == "no_received_chain":
                score += 20

        return min(100, score)


if __name__ == "__main__":  # pragma: no cover
    import sys
    if len(sys.argv) < 2:
        print("Usage: python -m app.cns.header_forensics <path_to_raw_email>")
        sys.exit(2)
    raw = Path(sys.argv[1]).read_text()
    print(json.dumps(HeaderForensics().analyze(raw), indent=2, default=str))
