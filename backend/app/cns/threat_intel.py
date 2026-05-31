"""Phase 11 — Hash-based threat intelligence (lightweight, optional).

Reads API keys from environment variables `VIRUSTOTAL_API_KEY` and
`GOOGLE_SAFE_BROWSING_KEY` (also used here as the PhishTank-style endpoint
proxy). If keys are missing, every external lookup returns `"unavailable"`
and the module degrades gracefully — the rest of the pipeline must keep
working without any threat-intel data.

Caches successful and failed lookups in `backend/app/cns/data/ti_cache/`
with a 1-hour TTL.

Dependencies: `requests`.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

try:
    import requests
except Exception:  # pragma: no cover
    requests = None  # type: ignore


logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent / "data"
CACHE_DIR = DATA_DIR / "ti_cache"
CACHE_TTL_SECONDS = 3600
DEFAULT_TIMEOUT = 8.0


# --------------------------------------------------------------------------- #
# Cache
# --------------------------------------------------------------------------- #

def _cache_path(key: str) -> Path:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    return CACHE_DIR / f"{digest}.json"


def _cache_get(key: str, ttl: int) -> Any | None:
    p = _cache_path(key)
    if not p.exists():
        return None
    try:
        if time.time() - p.stat().st_mtime > ttl:
            return None
        return json.loads(p.read_text())
    except Exception:
        return None


def _cache_put(key: str, value: Any) -> None:
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        _cache_path(key).write_text(json.dumps(value, default=str))
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _canonicalise_url(url: str) -> str:
    """Lowercase scheme + host, drop fragment, ignore trailing slash."""
    if not url:
        return ""
    try:
        p = urlparse(url)
    except ValueError:
        return url
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    port = f":{p.port}" if p.port else ""
    netloc = f"{host}{port}"
    path = p.path.rstrip("/") or "/"
    return urlunparse((scheme, netloc, path, p.params, p.query, ""))


def hash_url(url: str) -> str:
    return hashlib.sha256(_canonicalise_url(url).encode("utf-8")).hexdigest()


def hash_file_bytes(data: bytes) -> str:
    return hashlib.sha256(data or b"").hexdigest()


# --------------------------------------------------------------------------- #
# ThreatIntel
# --------------------------------------------------------------------------- #

class ThreatIntel:
    """Optional VirusTotal / Google Safe Browsing lookups with on-disk cache."""

    def __init__(self, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.timeout = timeout
        self.vt_key = os.getenv("VIRUSTOTAL_API_KEY")
        self.gsb_key = os.getenv("GOOGLE_SAFE_BROWSING_KEY")

    # ---- VirusTotal v3 -------------------------------------------------- #

    def lookup_virustotal_url(self, url: str) -> dict[str, Any]:
        if not self.vt_key or requests is None:
            return {"status": "unavailable", "verdict": None}

        canon = _canonicalise_url(url)
        url_id = base64.urlsafe_b64encode(canon.encode("utf-8")).rstrip(b"=").decode("ascii")
        cache_key = f"vt::{url_id}"
        cached = _cache_get(cache_key, CACHE_TTL_SECONDS)
        if cached is not None:
            return cached

        api = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        try:
            resp = requests.get(
                api,
                headers={"x-apikey": self.vt_key},
                timeout=self.timeout,
            )
            if resp.status_code == 404:
                result = {"status": "ok", "verdict": "unknown", "stats": {}}
            elif resp.status_code != 200:
                result = {"status": "error", "verdict": None, "detail": f"HTTP {resp.status_code}"}
            else:
                data = resp.json().get("data", {})
                stats = (data.get("attributes") or {}).get("last_analysis_stats", {}) or {}
                malicious = int(stats.get("malicious", 0))
                suspicious = int(stats.get("suspicious", 0))
                verdict = "detected" if (malicious + suspicious) > 0 else "clean"
                result = {
                    "status":     "ok",
                    "verdict":    verdict,
                    "malicious":  malicious,
                    "suspicious": suspicious,
                    "stats":      stats,
                }
        except Exception as exc:
            result = {"status": "error", "verdict": None, "detail": str(exc)}

        _cache_put(cache_key, result)
        return result

    # ---- VirusTotal file hash ------------------------------------------ #

    def lookup_virustotal_file(self, sha256: str) -> dict[str, Any]:
        if not self.vt_key or requests is None or not sha256:
            return {"status": "unavailable", "verdict": None}
        cache_key = f"vtfile::{sha256}"
        cached = _cache_get(cache_key, CACHE_TTL_SECONDS)
        if cached is not None:
            return cached

        api = f"https://www.virustotal.com/api/v3/files/{sha256}"
        try:
            resp = requests.get(api, headers={"x-apikey": self.vt_key}, timeout=self.timeout)
            if resp.status_code == 404:
                result = {"status": "ok", "verdict": "unknown"}
            elif resp.status_code != 200:
                result = {"status": "error", "verdict": None, "detail": f"HTTP {resp.status_code}"}
            else:
                stats = (resp.json().get("data", {}).get("attributes", {}) or {}).get(
                    "last_analysis_stats", {}
                ) or {}
                malicious = int(stats.get("malicious", 0))
                result = {
                    "status": "ok",
                    "verdict": "detected" if malicious > 0 else "clean",
                    "malicious": malicious,
                    "stats": stats,
                }
        except Exception as exc:
            result = {"status": "error", "verdict": None, "detail": str(exc)}

        _cache_put(cache_key, result)
        return result

    # ---- PhishTank / Safe Browsing ------------------------------------- #

    def lookup_phishtank(self, url: str) -> dict[str, Any]:
        """Use Google Safe Browsing if a key is available; otherwise unavailable.

        PhishTank's API has been credential-only since 2020; we keep the
        method name from prompts2.md but route to GSB when possible.
        """
        if not self.gsb_key or requests is None:
            return {"status": "unavailable", "verdict": None}

        canon = _canonicalise_url(url)
        cache_key = f"gsb::{hash_url(canon)}"
        cached = _cache_get(cache_key, CACHE_TTL_SECONDS)
        if cached is not None:
            return cached

        api = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.gsb_key}"
        body = {
            "client": {"clientId": "phishing-detector", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes":      ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes":    ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries":    [{"url": canon}],
            },
        }
        try:
            resp = requests.post(api, json=body, timeout=self.timeout)
            if resp.status_code != 200:
                result = {"status": "error", "verdict": None, "detail": f"HTTP {resp.status_code}"}
            else:
                matches = resp.json().get("matches") or []
                result = {
                    "status":  "ok",
                    "verdict": "detected" if matches else "clean",
                    "matches": matches,
                }
        except Exception as exc:
            result = {"status": "error", "verdict": None, "detail": str(exc)}

        _cache_put(cache_key, result)
        return result

    # ---- Orchestration -------------------------------------------------- #

    def analyze(
        self,
        urls: list[str],
        attachments: list[bytes] | None = None,
    ) -> dict[str, Any]:
        url_results: list[dict[str, Any]] = []
        attachment_results: list[dict[str, Any]] = []
        score = 0

        seen_urls: set[str] = set()
        for u in urls or []:
            canon = _canonicalise_url(u)
            if not canon or canon in seen_urls:
                continue
            seen_urls.add(canon)

            vt = self.lookup_virustotal_url(canon)
            gsb = self.lookup_phishtank(canon)
            entry = {
                "url":         canon,
                "sha256":      hash_url(canon),
                "virustotal":  vt,
                "phishtank":   gsb,
            }
            url_results.append(entry)

            for sub in (vt, gsb):
                if sub.get("verdict") == "detected":
                    score = 100

        for blob in attachments or []:
            sha = hash_file_bytes(blob)
            vt = self.lookup_virustotal_file(sha)
            attachment_results.append({
                "sha256":     sha,
                "size":       len(blob or b""),
                "virustotal": vt,
            })
            if vt.get("verdict") == "detected":
                score = 100

        keys_available = bool(self.vt_key or self.gsb_key)

        return {
            "keys_available": keys_available,
            "urls":           url_results,
            "attachments":    attachment_results,
            "score":          score,
        }


if __name__ == "__main__":  # pragma: no cover
    import sys
    if len(sys.argv) < 2:
        print("Usage: python -m app.cns.threat_intel <url> [<url>...]")
        sys.exit(2)
    print(json.dumps(ThreatIntel().analyze(sys.argv[1:]), indent=2, default=str))
