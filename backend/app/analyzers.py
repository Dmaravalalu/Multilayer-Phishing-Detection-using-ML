"""Phase 2 — heuristic URL and behavioral analyzers.

Both classes are pure-Python, stateless, and have no model dependencies, so they
can be unit-tested in isolation and reused by Phase 3's decision engine.
"""
from __future__ import annotations

import ipaddress
import re
from html.parser import HTMLParser
from urllib.parse import urlparse

# --------------------------------------------------------------------------- #
# Shared utilities
# --------------------------------------------------------------------------- #

_URL_RE = re.compile(r"https?://[^\s<>\"'\)]+", re.IGNORECASE)

# Public-Suffix-less "registered domain" extraction. Good enough for heuristics
# without dragging in `tldextract` as a dependency.
_KNOWN_2LD_TLDS = {
    "co.uk", "ac.uk", "gov.uk", "org.uk", "co.in", "co.jp", "com.au",
    "co.nz", "com.br", "com.mx", "co.za",
}


def _registered_domain(hostname: str) -> str:
    if not hostname:
        return ""
    host = hostname.lower().rstrip(".")
    parts = host.split(".")
    if len(parts) < 2:
        return host
    last_two = ".".join(parts[-2:])
    last_three = ".".join(parts[-3:]) if len(parts) >= 3 else None
    if last_three and last_three.split(".", 1)[1] in _KNOWN_2LD_TLDS:
        return last_three
    return last_two


def _is_ip(hostname: str) -> bool:
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- #
# URL analyzer
# --------------------------------------------------------------------------- #

_SUSPICIOUS_TLDS = frozenset({
    "zip", "mov", "xyz", "top", "tk", "gq", "ml", "cf", "click",
    "country", "stream", "loan", "work", "bid",
})

_URL_FLAG_WEIGHTS = {
    "is_ip_url":            0.50,
    "anchor_mismatch":      0.50,
    "punycode":             0.40,
    "has_at_symbol":        0.40,
    "suspicious_tld":       0.30,
    "is_http":              0.20,
    "excessive_subdomains": 0.20,
    "long_url":             0.10,
}


class _AnchorCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[dict[str, str]] = []
        self._cur_href: str | None = None
        self._cur_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = next((v for k, v in attrs if k and k.lower() == "href"), None)
            self._cur_href = href
            self._cur_text = []

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._cur_href is not None:
            self.anchors.append(
                {"href": self._cur_href, "text": "".join(self._cur_text).strip()}
            )
            self._cur_href = None
            self._cur_text = []

    def handle_data(self, data):
        if self._cur_href is not None:
            self._cur_text.append(data)


class URLAnalyzer:
    """Extract URLs from email text + HTML, flag suspicious traits, score 0-1."""

    def analyze(
        self,
        email_text: str,
        html_content: str | None = None,
    ) -> dict:
        urls_from_text = _URL_RE.findall(email_text or "")
        anchors = self._extract_anchors(html_content) if html_content else []

        seen: set[str] = set()
        url_records: list[dict] = []

        for url in urls_from_text:
            if url in seen:
                continue
            seen.add(url)
            url_records.append({"url": url, "anchor_text": None})

        for a in anchors:
            href = a.get("href") or ""
            if not href or href.startswith(("mailto:", "tel:")):
                continue
            if href in seen:
                # Update anchor_text on the existing record if missing
                for rec in url_records:
                    if rec["url"] == href and rec["anchor_text"] is None:
                        rec["anchor_text"] = a.get("text") or None
                        break
                continue
            seen.add(href)
            url_records.append({"url": href, "anchor_text": a.get("text") or None})

        alerts: list[dict] = []
        summary_flags: set[str] = set()
        per_url_scores: list[float] = []

        for rec in url_records:
            flags = self._flags_for(rec["url"], rec["anchor_text"])
            if not flags:
                per_url_scores.append(0.0)
                continue
            severity = (
                "high"
                if any(f in flags for f in ("is_ip_url", "anchor_mismatch", "punycode"))
                else "medium"
            )
            alerts.append({"url": rec["url"], "flags": flags, "severity": severity})
            summary_flags.update(flags)
            score = sum(_URL_FLAG_WEIGHTS[f] for f in flags)
            per_url_scores.append(min(1.0, score))

        total_urls = len(url_records)
        if total_urls == 0 or not per_url_scores:
            url_score = 0.0
        else:
            mean_score = sum(per_url_scores) / total_urls
            count_factor = 1.0 + 0.1 * max(0, total_urls - 3)
            url_score = min(1.0, mean_score * count_factor)

        return {
            "score": round(url_score, 4),
            "total_urls": total_urls,
            "alerts": alerts,
            "summary_flags": sorted(summary_flags),
        }

    def _extract_anchors(self, html_content: str) -> list[dict[str, str]]:
        parser = _AnchorCollector()
        try:
            parser.feed(html_content)
        except Exception:
            return []
        return parser.anchors

    def _flags_for(self, url: str, anchor_text: str | None) -> list[str]:
        try:
            parsed = urlparse(url)
        except ValueError:
            return ["malformed_url"]
        host = (parsed.hostname or "").lower()
        flags: list[str] = []
        if parsed.scheme.lower() == "http":
            flags.append("is_http")
        if _is_ip(host):
            flags.append("is_ip_url")
        if "@" in url:
            flags.append("has_at_symbol")
        if host.count(".") > 3:
            flags.append("excessive_subdomains")
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        if tld in _SUSPICIOUS_TLDS:
            flags.append("suspicious_tld")
        if host.startswith("xn--") or ".xn--" in host:
            flags.append("punycode")
        if len(url) > 100:
            flags.append("long_url")

        if anchor_text:
            anchor_urls = _URL_RE.findall(anchor_text)
            if anchor_urls:
                claimed_host = (urlparse(anchor_urls[0]).hostname or "").lower()
                if (
                    claimed_host
                    and _registered_domain(claimed_host) != _registered_domain(host)
                ):
                    flags.append("anchor_mismatch")
            else:
                lower_anchor = anchor_text.lower()
                tokens = re.findall(r"[a-z0-9.-]+\.[a-z]{2,}", lower_anchor)
                for tok in tokens:
                    if (
                        _registered_domain(tok)
                        and _registered_domain(tok) != _registered_domain(host)
                    ):
                        flags.append("anchor_mismatch")
                        break

        return flags


# --------------------------------------------------------------------------- #
# Behavioral analyzer
# --------------------------------------------------------------------------- #

_URGENCY_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\bact now\b",
        r"\bverify (?:immediately|now|your account)\b",
        r"\burgent(?:ly)?\b",
        r"\baccount (?:suspended|locked|disabled|blocked)\b",
        r"\bpassword (?:expir|reset)\w*",
        r"\bconfirm (?:your )?(?:identity|details|account)\b",
        r"\bwithin (?:24|48|12) hours\b",
        r"\bfinal notice\b",
        r"\bclick here\b",
        r"\bwire transfer\b",
        r"\blimited time\b",
        r"\bimmediate(?:ly)? (?:action|response)\b",
        r"\bsecurity alert\b",
    )
]

_GENERIC_GREETING = re.compile(
    r"\b(?:dear (?:customer|user|valued (?:client|customer)|sir/madam|account holder))\b",
    re.IGNORECASE,
)

_ATTACHMENT_KEYWORDS = [
    "invoice attached", "see attached", "attached document",
    ".zip", ".exe", ".scr", ".rar", ".iso",
]

_BRAND_KEYWORDS = [
    "paypal", "microsoft", "apple", "google", "amazon", "netflix",
    "chase", "wells fargo", "bank of america", "citibank", "hsbc",
    "fedex", "ups", "dhl", "irs", "linkedin", "facebook", "instagram",
    "outlook", "office365", "office 365",
]

_SENDER_DOMAIN_RE = re.compile(r"@([a-z0-9.-]+\.[a-z]{2,})", re.IGNORECASE)


def _extract_sender_domain(sender: str) -> str:
    if not sender:
        return ""
    m = _SENDER_DOMAIN_RE.search(sender)
    return m.group(1).lower() if m else ""


class BehavioralAnalyzer:
    """Heuristic scan for social-engineering indicators."""

    def analyze(self, sender: str, email_text: str) -> dict:
        text = email_text or ""
        sender = sender or ""

        # Urgency
        urgency_hits = []
        for pat in _URGENCY_PATTERNS:
            m = pat.search(text)
            if m:
                urgency_hits.append(m.group(0).lower())
        urgency_count = len(urgency_hits)

        # Capitalization ratio
        letters = [c for c in text if c.isalpha()]
        upper = sum(1 for c in letters if c.isupper())
        caps_ratio = (upper / len(letters)) if letters else 0.0
        caps_flag = len(letters) > 20 and caps_ratio > 0.30

        # Symbol ratio (only meaningful for non-trivial text length)
        tokens = text.split()
        symbol_count = sum(text.count(s) for s in "!?$")
        symbol_ratio = (symbol_count / len(tokens)) if tokens else 0.0
        symbol_flag = len(tokens) > 20 and symbol_ratio > 0.05

        # Attachment indicators
        text_lower = text.lower()
        attachment_hits = [kw for kw in _ATTACHMENT_KEYWORDS if kw in text_lower]
        attachment_flag = bool(attachment_hits)

        # Sender-domain mismatch
        sender_domain = _extract_sender_domain(sender)
        sender_reg_domain = _registered_domain(sender_domain)

        mismatch_reasons: list[str] = []
        # (a) URL hosts in body differ from sender's registered domain
        for url in _URL_RE.findall(text):
            try:
                host = (urlparse(url).hostname or "").lower()
            except ValueError:
                continue
            url_reg_domain = _registered_domain(host)
            if (
                sender_reg_domain
                and url_reg_domain
                and url_reg_domain != sender_reg_domain
                and not _is_ip(host)
            ):
                mismatch_reasons.append(
                    f"URL host {host!r} differs from sender domain {sender_reg_domain!r}"
                )
                break

        # (b) Display name claims a brand the domain doesn't match
        sender_lower = sender.lower()
        sender_no_addr = re.sub(r"<[^>]*>", "", sender_lower)
        for brand in _BRAND_KEYWORDS:
            if brand in sender_no_addr and brand.replace(" ", "") not in sender_domain.replace(".", ""):
                mismatch_reasons.append(
                    f"Display name claims brand {brand!r} but sender domain is {sender_domain!r}"
                )
                break

        mismatch_flag = bool(mismatch_reasons)

        # Generic greeting
        generic_greeting_flag = bool(_GENERIC_GREETING.search(text))

        # Build alerts
        alerts: list[dict] = []
        if urgency_count:
            alerts.append({
                "type": "urgency_language",
                "detail": f"Found {urgency_count} urgency phrase(s): {urgency_hits}",
                "severity": "high" if urgency_count >= 2 else "medium",
            })
        if caps_flag:
            alerts.append({
                "type": "excessive_caps",
                "detail": f"Capitalization ratio {caps_ratio:.2f} over {len(letters)} letters",
                "severity": "medium",
            })
        if symbol_flag:
            alerts.append({
                "type": "excessive_symbols",
                "detail": f"Symbol ratio {symbol_ratio:.2f} (!?$ per token)",
                "severity": "low",
            })
        if attachment_flag:
            alerts.append({
                "type": "attachment_indicator",
                "detail": f"Attachment-related keywords: {attachment_hits}",
                "severity": "medium",
            })
        if mismatch_flag:
            alerts.append({
                "type": "sender_domain_mismatch",
                "detail": "; ".join(mismatch_reasons),
                "severity": "high",
            })
        if generic_greeting_flag:
            alerts.append({
                "type": "generic_greeting",
                "detail": "Greeting addresses a generic recipient (e.g. 'Dear Customer')",
                "severity": "low",
            })

        # Score (weights sum to 1.0)
        score = (
            0.30 * min(1.0, urgency_count / 3.0)
            + 0.20 * (1.0 if caps_flag else 0.0)
            + 0.10 * (1.0 if symbol_flag else 0.0)
            + 0.15 * (1.0 if attachment_flag else 0.0)
            + 0.20 * (1.0 if mismatch_flag else 0.0)
            + 0.05 * (1.0 if generic_greeting_flag else 0.0)
        )

        return {
            "score": round(min(1.0, score), 4),
            "alerts": alerts,
            "raw_signals": {
                "urgency_hits": urgency_count,
                "urgency_matches": urgency_hits,
                "caps_ratio": round(caps_ratio, 4),
                "symbol_ratio": round(symbol_ratio, 4),
                "attachment_keywords": attachment_hits,
                "sender_domain": sender_domain,
                "sender_domain_mismatch": mismatch_flag,
                "generic_greeting": generic_greeting_flag,
            },
        }
