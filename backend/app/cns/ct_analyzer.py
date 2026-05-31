"""Phase 7 — Certificate Transparency log analysis via crt.sh.

For each input domain we:

  * lookup_domain(domain): fetch every CT record from crt.sh and summarise it
    (cert count, first/last seen, recent issuers, recent SAN set).
  * find_lookalikes(brand): wildcard-search crt.sh for `%brand%` and return
    certs whose registered domain is within `max_distance` edit distance of
    `brand.tld`. Filters out the canonical brand domains themselves.

Results are cached on disk under `backend/app/cns/data/ct_cache/` keyed by
the SHA-256 of the request URL. The default TTL is 6 hours; repeated scans
of the same brand stay polite to crt.sh.

Dependencies: `requests`, `rapidfuzz`.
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
from urllib.parse import quote

try:
    import requests
except Exception:  # pragma: no cover
    requests = None  # type: ignore

try:
    from rapidfuzz.distance import Levenshtein
    def _edit_distance(a: str, b: str) -> int:
        return int(Levenshtein.distance(a, b))
except Exception:  # pragma: no cover - fallback if rapidfuzz missing
    def _edit_distance(a: str, b: str) -> int:
        if a == b:
            return 0
        if not a:
            return len(b)
        if not b:
            return len(a)
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            cur = [i] + [0] * len(b)
            for j, cb in enumerate(b, 1):
                cur[j] = min(
                    cur[j - 1] + 1,
                    prev[j] + 1,
                    prev[j - 1] + (ca != cb),
                )
            prev = cur
        return prev[-1]


logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent / "data"
CACHE_DIR = DATA_DIR / "ct_cache"
BRANDS_PATH = DATA_DIR / "brands.json"

CRT_SH_URL = "https://crt.sh/?q={query}&output=json"
DEFAULT_TTL_SECONDS = 6 * 3600
DEFAULT_TIMEOUT = 15.0


def _load_brands() -> list[str]:
    try:
        data = json.loads(BRANDS_PATH.read_text())
        brands = data.get("brands") if isinstance(data, dict) else data
        return [str(b).lower() for b in brands]
    except Exception:
        return [
            "paypal", "google", "microsoft", "apple", "amazon",
            "netflix", "facebook", "instagram", "linkedin",
            "chase", "hsbc",
        ]


BRANDS: list[str] = _load_brands()

_FREE_CA_PATTERNS = (
    "let's encrypt", "lets encrypt", "letsencrypt",
    "zerossl", "buypass go", "google trust services",
)

# crt.sh returns names with optional wildcard prefix and sometimes embedded
# newlines / extra labels. Pull out the registered domain only.
_REGDOM_KNOWN_2LD = {
    "co.uk", "ac.uk", "gov.uk", "org.uk", "co.in", "co.jp", "com.au",
    "co.nz", "com.br", "com.mx", "co.za",
}


def _registered_domain(host: str) -> str:
    host = (host or "").lower().lstrip("*.").strip().rstrip(".")
    if not host:
        return ""
    parts = host.split(".")
    if len(parts) < 2:
        return host
    last_two = ".".join(parts[-2:])
    last_three = ".".join(parts[-3:]) if len(parts) >= 3 else None
    if last_three and last_three.split(".", 1)[1] in _REGDOM_KNOWN_2LD:
        return last_three
    return last_two


# --------------------------------------------------------------------------- #
# Disk cache
# --------------------------------------------------------------------------- #

def _cache_path(key: str) -> Path:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return CACHE_DIR / f"{digest}.json"


def _cache_get(key: str, ttl: int) -> Any | None:
    path = _cache_path(key)
    if not path.exists():
        return None
    try:
        age = time.time() - path.stat().st_mtime
        if age > ttl:
            return None
        return json.loads(path.read_text())
    except Exception:
        return None


def _cache_put(key: str, value: Any) -> None:
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        _cache_path(key).write_text(json.dumps(value, default=str))
    except Exception as exc:
        logger.warning("CT cache write failed: %s", exc)


# --------------------------------------------------------------------------- #
# crt.sh fetcher
# --------------------------------------------------------------------------- #

def _crt_sh(query: str, ttl: int, timeout: float) -> list[dict[str, Any]]:
    """Hit crt.sh with a single query and return the parsed JSON list.

    Caches result on disk for `ttl` seconds. On any network failure we
    return [] rather than raise - CT is a best-effort signal.
    """
    url = CRT_SH_URL.format(query=quote(query, safe=""))
    cached = _cache_get(url, ttl)
    if cached is not None:
        return cached

    if requests is None:
        return []

    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "phishing-detector/1.0"})
        if resp.status_code != 200 or not resp.text.strip():
            _cache_put(url, [])
            return []
        try:
            data = resp.json()
        except ValueError:
            # crt.sh occasionally returns concatenated JSON objects.
            data = [json.loads(line) for line in resp.text.splitlines() if line.strip()]
    except Exception as exc:
        logger.warning("crt.sh request failed for %r: %s", query, exc)
        return []

    if not isinstance(data, list):
        data = []
    _cache_put(url, data)
    return data


def _parse_dt(s: str | None) -> datetime | None:
    if not s:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f"):
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

class CTAnalyzer:
    """Query crt.sh and surface freshly-issued / look-alike certificates."""

    def __init__(
        self,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        timeout: float = DEFAULT_TIMEOUT,
        brands: list[str] | None = None,
    ) -> None:
        self.ttl = ttl_seconds
        self.timeout = timeout
        self.brands = brands or BRANDS

    # ---- one-domain lookup ------------------------------------------------ #

    def lookup_domain(self, domain: str) -> dict[str, Any]:
        domain = _registered_domain(domain)
        if not domain:
            return self._empty_domain_result()
        rows = _crt_sh(domain, self.ttl, self.timeout)
        return self._summarise(domain, rows)

    def _empty_domain_result(self) -> dict[str, Any]:
        return {
            "total_certs": 0,
            "first_seen_iso": None,
            "most_recent_cert_iso": None,
            "most_recent_cert_age_hours": None,
            "recent_issuers": [],
            "recent_san_set": [],
        }

    def _summarise(self, domain: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
        if not rows:
            return self._empty_domain_result()

        now = datetime.now(timezone.utc)
        timestamps = []
        for r in rows:
            dt = _parse_dt(r.get("entry_timestamp") or r.get("not_before"))
            if dt:
                timestamps.append(dt)

        timestamps.sort()
        first = timestamps[0] if timestamps else None
        last = timestamps[-1] if timestamps else None
        recent_rows = sorted(
            rows,
            key=lambda r: r.get("entry_timestamp") or r.get("not_before") or "",
            reverse=True,
        )[:20]

        recent_issuers: list[str] = []
        seen_issuers: set[str] = set()
        for r in recent_rows:
            iss = (r.get("issuer_name") or "").strip()
            if iss and iss not in seen_issuers:
                seen_issuers.add(iss)
                recent_issuers.append(iss)

        san_set: set[str] = set()
        for r in recent_rows:
            name_val = (r.get("name_value") or "")
            for line in name_val.split("\n"):
                line = line.strip().lower().lstrip("*.")
                if line:
                    san_set.add(line)

        age_hours = None
        if last:
            age_hours = round((now - last).total_seconds() / 3600.0, 2)

        return {
            "total_certs": len(rows),
            "first_seen_iso": first.isoformat() if first else None,
            "most_recent_cert_iso": last.isoformat() if last else None,
            "most_recent_cert_age_hours": age_hours,
            "recent_issuers": recent_issuers[:10],
            "recent_san_set": sorted(san_set)[:50],
        }

    # ---- lookalike search ------------------------------------------------- #

    def find_lookalikes(
        self,
        brand: str,
        max_distance: int = 2,
        days_back: int = 30,
    ) -> list[dict[str, Any]]:
        brand_lc = (brand or "").lower().strip()
        if not brand_lc:
            return []
        rows = _crt_sh(f"%{brand_lc}%", self.ttl, self.timeout)
        if not rows:
            return []

        now = datetime.now(timezone.utc)
        cutoff_hours = days_back * 24
        results: list[dict[str, Any]] = []
        seen_domains: set[str] = set()

        for r in rows:
            name_val = (r.get("name_value") or "")
            for line in name_val.split("\n"):
                cand = _registered_domain(line)
                if not cand or cand in seen_domains:
                    continue
                # Skip the genuine brand domains (e.g. paypal.com, paypal.co.uk)
                stem = cand.split(".", 1)[0]
                if stem == brand_lc:
                    continue
                dist = _edit_distance(stem, brand_lc)
                if dist == 0 or dist > max_distance:
                    continue

                dt = _parse_dt(r.get("entry_timestamp") or r.get("not_before"))
                if dt is None:
                    continue
                age_h = (now - dt).total_seconds() / 3600.0
                if age_h > cutoff_hours:
                    continue

                seen_domains.add(cand)
                results.append({
                    "domain": cand,
                    "issued_iso": dt.isoformat(),
                    "age_hours": round(age_h, 2),
                    "issuer": (r.get("issuer_name") or "").strip(),
                    "edit_distance": dist,
                    "matched_brand": brand_lc,
                })

        results.sort(key=lambda x: x["age_hours"])
        return results

    # ---- top-level orchestration ----------------------------------------- #

    def analyze(self, domains: list[str]) -> dict[str, Any]:
        per_domain: dict[str, Any] = {}
        all_lookalikes: list[dict[str, Any]] = []

        for raw in domains:
            domain = _registered_domain(raw)
            if not domain or domain in per_domain:
                continue
            summary = self.lookup_domain(domain)
            per_domain[domain] = summary

            # If the registered domain "looks like" a brand, hunt for lookalikes
            # in the same brand namespace.
            stem = domain.split(".", 1)[0]
            for brand in self.brands:
                if stem == brand:
                    continue  # legit brand domain
                if _edit_distance(stem, brand) <= 2:
                    all_lookalikes.extend(self.find_lookalikes(brand))
                    break

        # Dedupe lookalikes
        seen: set[str] = set()
        dedup_lookalikes: list[dict[str, Any]] = []
        for entry in all_lookalikes:
            if entry["domain"] in seen:
                continue
            seen.add(entry["domain"])
            dedup_lookalikes.append(entry)

        score = self._score(per_domain, dedup_lookalikes)
        return {
            "per_domain": per_domain,
            "lookalikes": dedup_lookalikes,
            "score": score,
        }

    # ---- scoring --------------------------------------------------------- #

    def _score(
        self,
        per_domain: dict[str, Any],
        lookalikes: list[dict[str, Any]],
    ) -> int:
        score = 0

        for summary in per_domain.values():
            age = summary.get("most_recent_cert_age_hours")
            if age is not None and age < 24:
                score = max(score, 60)
            elif age is not None and age < 24 * 7:
                score = max(score, 30)

            issuers = " ".join(summary.get("recent_issuers", [])).lower()
            free_hits = sum(1 for pat in _FREE_CA_PATTERNS if pat in issuers)
            if free_hits and free_hits == len(summary.get("recent_issuers", [])):
                score = max(score, score + 10)

        if lookalikes:
            # Each fresh lookalike adds significant risk.
            score += min(80, 30 + 10 * len(lookalikes))

        return min(100, score)


if __name__ == "__main__":  # pragma: no cover
    import sys
    if len(sys.argv) < 2:
        print("Usage: python -m app.cns.ct_analyzer <domain> [<domain>...]")
        sys.exit(2)
    out = CTAnalyzer().analyze(sys.argv[1:])
    print(json.dumps(out, indent=2, default=str))
