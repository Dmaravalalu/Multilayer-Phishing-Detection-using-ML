"""Phase 9 — Homograph & typosquat detection.

Two pure functions and one class:

  * decode_punycode(domain) -> dict
  * detect_mixed_script(label) -> dict
  * TyposquatDetector(brand_list).score_domain(domain) -> dict

Also exposes a top-level `analyze(domains)` that aggregates per-domain
findings and yields a sub-score in [0, 100].

Dependencies: `idna`, `rapidfuzz`.
"""
from __future__ import annotations

import json
import logging
import unicodedata
from pathlib import Path
from typing import Any

try:
    import idna
    _HAS_IDNA = True
except Exception:  # pragma: no cover
    _HAS_IDNA = False

try:
    from rapidfuzz.distance import Levenshtein
    def _edit_distance(a: str, b: str) -> int:
        return int(Levenshtein.distance(a, b))
except Exception:  # pragma: no cover - small fallback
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
                cur[j] = min(cur[j-1] + 1, prev[j] + 1, prev[j-1] + (ca != cb))
            prev = cur
        return prev[-1]


logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent / "data"
BRANDS_PATH = DATA_DIR / "brands.json"

# Common suspicious or low-trust TLDs phishers gravitate towards.
_SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "gq", "ml", "cf",
    "click", "country", "stream", "loan", "work", "bid",
    "support", "online", "click", "rest",
}


def _load_brands() -> list[str]:
    try:
        data = json.loads(BRANDS_PATH.read_text())
        brands = data.get("brands") if isinstance(data, dict) else data
        return [str(b).lower() for b in brands]
    except Exception:
        return ["paypal", "google", "microsoft", "apple", "amazon"]


# --------------------------------------------------------------------------- #
# decode_punycode
# --------------------------------------------------------------------------- #

def decode_punycode(domain: str) -> dict[str, Any]:
    """Return ASCII / Unicode forms of `domain` plus an IDN flag and labels.

    Always returns a dict; failures are captured via `is_idn=False` and the
    raw input copied to both fields so callers can still consume it.
    """
    domain = (domain or "").strip().rstrip(".")
    if not domain:
        return {"ascii": "", "unicode": "", "is_idn": False, "labels": []}

    ascii_form = domain
    unicode_form = domain
    is_idn = False
    labels: list[dict[str, Any]] = []

    if _HAS_IDNA:
        # ASCII (A-label) form.
        try:
            ascii_form = idna.encode(domain, uts46=True).decode("ascii")
        except Exception:
            ascii_form = domain
        # Unicode (U-label) form.
        try:
            unicode_form = idna.decode(ascii_form)
        except Exception:
            unicode_form = ascii_form
    else:  # pragma: no cover
        try:
            ascii_form = domain.encode("idna").decode("ascii")
        except Exception:
            ascii_form = domain
        try:
            unicode_form = ascii_form.encode("ascii").decode("idna")
        except Exception:
            unicode_form = ascii_form

    is_idn = "xn--" in ascii_form.lower()

    ascii_labels = ascii_form.split(".")
    unicode_labels = unicode_form.split(".")
    for a, u in zip(ascii_labels, unicode_labels):
        labels.append({
            "ascii":   a,
            "unicode": u,
            "is_xn":   a.lower().startswith("xn--"),
        })

    return {
        "ascii":   ascii_form,
        "unicode": unicode_form,
        "is_idn":  is_idn,
        "labels":  labels,
    }


# --------------------------------------------------------------------------- #
# detect_mixed_script
# --------------------------------------------------------------------------- #

def _char_script(ch: str) -> str | None:
    """Return the Unicode script name for `ch`, or None for non-letters/digits."""
    if not ch or not ch.isalnum():
        return None
    try:
        name = unicodedata.name(ch, "")
    except ValueError:
        return ""
    if not name:
        return None
    if name.startswith("LATIN"):
        return "Latin"
    if name.startswith("CYRILLIC"):
        return "Cyrillic"
    if name.startswith("GREEK"):
        return "Greek"
    if name.startswith("HEBREW"):
        return "Hebrew"
    if name.startswith("ARABIC"):
        return "Arabic"
    if name.startswith("DEVANAGARI"):
        return "Devanagari"
    if name.startswith(("CJK", "HANGUL", "HIRAGANA", "KATAKANA")):
        return "CJK"
    if name.startswith("DIGIT") or name.startswith("ARABIC-INDIC DIGIT"):
        # Generic digit -> ignore for mixed-script purposes.
        return None
    # Default: take the first token of the unicode name as the script bucket.
    return name.split()[0].title()


def detect_mixed_script(label: str) -> dict[str, Any]:
    """Detect mixed-script labels.

    Latin + ANY other script in the same label is a near-certain phishing
    indicator (e.g. Cyrillic 'а' substituted for Latin 'a' in 'paypal').
    """
    label = label or ""
    scripts: set[str] = set()
    for ch in label:
        s = _char_script(ch)
        if s:
            scripts.add(s)
    scripts.discard("")
    is_mixed = len(scripts) >= 2
    return {"is_mixed": is_mixed, "scripts": sorted(scripts)}


# --------------------------------------------------------------------------- #
# TyposquatDetector
# --------------------------------------------------------------------------- #

class TyposquatDetector:
    """Score a domain for proximity to a curated brand list."""

    def __init__(self, brands: list[str] | None = None) -> None:
        self.brands = brands or _load_brands()

    def score_domain(self, domain: str) -> dict[str, Any]:
        domain = (domain or "").lower().strip().rstrip(".")
        if not domain:
            return {
                "closest_brand":      None,
                "edit_distance":      None,
                "is_suspect":         False,
                "punycode_alert":     False,
                "mixed_script_alert": False,
            }

        decoded = decode_punycode(domain)

        # Use the unicode form to evaluate mixed scripts; use a "stem" for distance.
        unicode_form = decoded["unicode"]
        labels = [lbl for lbl in unicode_form.split(".") if lbl]
        stem = labels[0].lower() if labels else ""

        # Strip trailing digits used for cheap impersonation (e.g. paypal1).
        clean_stem = stem.rstrip("0123456789-")

        best_brand: str | None = None
        best_dist: int | None = None
        for brand in self.brands:
            if not clean_stem:
                continue
            d = _edit_distance(clean_stem, brand)
            if best_dist is None or d < best_dist:
                best_dist = d
                best_brand = brand

        # Suspect threshold: distance 1 or 2 to a brand and not equal to that brand.
        is_suspect = bool(
            best_brand
            and best_dist is not None
            and 0 < best_dist <= 2
        )

        # Also flag substring containment (e.g. "paypal-login.support").
        contains_brand_alert = False
        for brand in self.brands:
            if brand in clean_stem and clean_stem != brand:
                contains_brand_alert = True
                if best_dist is None or len(clean_stem) - len(brand) < best_dist:
                    best_brand = brand
                    best_dist = max(1, len(clean_stem) - len(brand))
                is_suspect = True
                break

        mixed = any(detect_mixed_script(lbl)["is_mixed"] for lbl in labels)
        punycode_alert = decoded["is_idn"]

        # Suspicious TLD pushes suspect=True even if the stem is innocuous.
        tld = (labels[-1].lower() if labels else "")
        suspicious_tld = tld in _SUSPICIOUS_TLDS
        if suspicious_tld and contains_brand_alert:
            is_suspect = True

        return {
            "closest_brand":       best_brand,
            "edit_distance":       best_dist,
            "is_suspect":          is_suspect,
            "punycode_alert":      punycode_alert,
            "mixed_script_alert":  mixed,
            "suspicious_tld":      suspicious_tld,
            "contains_brand":      contains_brand_alert,
            "ascii_form":          decoded["ascii"],
            "unicode_form":        decoded["unicode"],
        }


# --------------------------------------------------------------------------- #
# Top-level analyze
# --------------------------------------------------------------------------- #

def analyze(domains: list[str]) -> dict[str, Any]:
    detector = TyposquatDetector()
    per_domain: dict[str, Any] = {}
    score = 0

    for raw in domains:
        d = (raw or "").lower().strip()
        if not d or d in per_domain:
            continue
        finding = detector.score_domain(d)
        per_domain[d] = finding

        # Score contributions:
        sub = 0
        if finding["mixed_script_alert"]:
            sub = max(sub, 90)
        if finding["punycode_alert"]:
            sub = max(sub, 50)
        if finding["is_suspect"]:
            sub = max(sub, 60)
        if finding["suspicious_tld"]:
            sub += 10
        score = max(score, sub)

    return {"per_domain": per_domain, "score": min(100, score)}


if __name__ == "__main__":  # pragma: no cover
    import sys
    if len(sys.argv) < 2:
        print("Usage: python -m app.cns.homograph <domain> [<domain>...]")
        sys.exit(2)
    print(json.dumps(analyze(sys.argv[1:]), indent=2, default=str))
