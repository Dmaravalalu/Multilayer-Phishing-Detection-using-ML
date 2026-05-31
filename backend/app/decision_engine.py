"""Phase 3 + Phase 12 — Hybrid decision engine with CNS layers.

The original Phase-3 engine blended three sub-scores (ML / URL / behavioral).
Phase 12 extends it with six CNS layers (TLS, CT, DNS+WHOIS, homograph,
header forensics, threat intel), runs the slow lookups concurrently, and
emits a stacked layer-score breakdown so the React dashboard can render a
weighted Explainable-AI bar.
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import joblib
import numpy as np
from lime.lime_text import LimeTextExplainer

warnings.filterwarnings(
    "ignore",
    message=".*encountered in matmul.*",
    category=RuntimeWarning,
)

from app.analyzers import BehavioralAnalyzer, URLAnalyzer
from app.preprocessing import clean_text

# --- CNS analyzers ---------------------------------------------------------- #
from app.cns.tls_inspector import TLSInspector
from app.cns.ct_analyzer import CTAnalyzer
from app.cns.domain_intel import DomainIntel
from app.cns import homograph as homograph_mod
from app.cns.header_forensics import HeaderForensics
from app.cns.threat_intel import ThreatIntel

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL_DIR = ROOT / "models"

# --------------------------------------------------------------------------- #
# Weights
# --------------------------------------------------------------------------- #
# These weights sum to 100 and are documented at the top of the file as
# required by Phase 12. Tune via env vars rather than editing code.
WEIGHTS: dict[str, float] = {
    "ml":          float(os.getenv("W_ML",          "15")),
    "behavioral":  float(os.getenv("W_BEHAVIORAL",  "10")),
    "url":         float(os.getenv("W_URL",         "10")),
    "tls":         float(os.getenv("W_TLS",         "15")),
    "ct":          float(os.getenv("W_CT",          "15")),
    "domain":      float(os.getenv("W_DOMAIN",      "15")),
    "homograph":   float(os.getenv("W_HOMOGRAPH",   "10")),
    "header":      float(os.getenv("W_HEADER",      "8")),
    "threat":      float(os.getenv("W_THREAT",      "2")),
}

LIME_NUM_SAMPLES = int(os.getenv("LIME_NUM_SAMPLES", "300"))
LIME_NUM_FEATURES = 5

CLASSIFICATION_THRESHOLDS = {"phishing": 70.0, "suspicious": 40.0}

# Caps on per-URL TLS work — never inspect more than this many distinct URLs.
MAX_URLS_TO_INSPECT = int(os.getenv("MAX_URLS_TO_INSPECT", "5"))
MAX_DOMAINS_FOR_CT = int(os.getenv("MAX_DOMAINS_FOR_CT", "5"))

_URL_RE = re.compile(r"https?://[^\s<>\"'\)]+", re.IGNORECASE)
_HREF_RE = re.compile(r"""href\s*=\s*['"]([^'"]+)['"]""", re.IGNORECASE)

_pipeline_cache: dict[str, Any] = {}
_pipeline_lock = threading.Lock()


# --------------------------------------------------------------------------- #
# Pipeline loader (unchanged from Phase 3)
# --------------------------------------------------------------------------- #

def _model_dir() -> Path:
    override = os.getenv("MODEL_DIR")
    return Path(override).resolve() if override else DEFAULT_MODEL_DIR


def get_pipeline() -> tuple[Any, int]:
    if "pipeline" in _pipeline_cache:
        return _pipeline_cache["pipeline"], _pipeline_cache["phish_idx"]
    with _pipeline_lock:
        if "pipeline" in _pipeline_cache:
            return _pipeline_cache["pipeline"], _pipeline_cache["phish_idx"]
        mdir = _model_dir()
        pipe_path = mdir / "phishing_pipeline.joblib"
        label_path = mdir / "label_map.json"
        if not pipe_path.exists():
            raise FileNotFoundError(
                f"Trained pipeline not found at {pipe_path}. "
                "Run `python train_model.py` from backend/ first."
            )
        pipeline = joblib.load(pipe_path)
        if label_path.exists():
            phish_idx = int(json.loads(label_path.read_text())["phishing_class_index"])
        else:
            phish_idx = int(np.where(np.asarray(pipeline.classes_) == 1)[0][0])
        _pipeline_cache["pipeline"] = pipeline
        _pipeline_cache["phish_idx"] = phish_idx
        return pipeline, phish_idx


# --------------------------------------------------------------------------- #
# LIME helper (unchanged from Phase 3)
# --------------------------------------------------------------------------- #

def _lime_top_words(pipeline: Any, phish_idx: int, email_text: str) -> list[dict[str, float]]:
    cleaned_tokens = clean_text(email_text).split()
    if len(cleaned_tokens) < 5:
        logger.warning("Skipping LIME: cleaned text has %d tokens (need >= 5)", len(cleaned_tokens))
        return []
    explainer = LimeTextExplainer(class_names=["legit", "phishing"], bow=True, random_state=42)
    try:
        exp = explainer.explain_instance(
            email_text,
            pipeline.predict_proba,
            num_features=LIME_NUM_FEATURES,
            num_samples=LIME_NUM_SAMPLES,
            labels=(phish_idx,),
        )
    except Exception as exc:  # pragma: no cover
        logger.exception("LIME explanation failed: %s", exc)
        return []
    return [
        {"word": str(w), "weight": round(float(weight), 4)}
        for w, weight in exp.as_list(label=phish_idx)
    ]


# --------------------------------------------------------------------------- #
# URL / domain extraction
# --------------------------------------------------------------------------- #

def _extract_urls(email_text: str, html_content: str | None) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for source in (email_text or "", html_content or ""):
        for url in _URL_RE.findall(source):
            url = url.rstrip(").,;:'\"")
            if url not in seen:
                seen.add(url)
                out.append(url)
    if html_content:
        for href in _HREF_RE.findall(html_content):
            href = href.strip()
            if href and href.startswith(("http://", "https://")) and href not in seen:
                seen.add(href)
                out.append(href)
    return out


def _domain_of(url_or_addr: str) -> str:
    if "@" in url_or_addr and not url_or_addr.startswith("http"):
        return url_or_addr.rsplit("@", 1)[1].lower().strip("<>")
    try:
        return (urlparse(url_or_addr).hostname or "").lower()
    except ValueError:
        return ""


def _registered_domain(host: str) -> str:
    host = (host or "").lower().rstrip(".")
    if not host or "." not in host:
        return host
    return ".".join(host.split(".")[-2:])


# --------------------------------------------------------------------------- #
# Classification
# --------------------------------------------------------------------------- #

def _classify(final_score: float) -> str:
    if final_score >= CLASSIFICATION_THRESHOLDS["phishing"]:
        return "phishing"
    if final_score >= CLASSIFICATION_THRESHOLDS["suspicious"]:
        return "suspicious"
    return "legitimate"


# --------------------------------------------------------------------------- #
# Public entry
# --------------------------------------------------------------------------- #

def evaluate_email(
    sender: str,
    email_text: str,
    html_content: str | None = None,
    raw_headers: str = "",
) -> dict[str, Any]:
    """Run all layers (concurrently for I/O-bound CNS layers), then blend.

    Returns a JSON-serialisable dict that includes:
      * the original Phase-3 fields (final_score, classification,
        ml_important_words, url_alerts, behavioral_alerts)
      * new CNS fields: tls_findings, ct_findings, domain_intel,
        homograph_findings, header_forensics, threat_intel
      * layer_scores: every layer's normalised 0-100 sub-score so the UI can
        render a stacked-bar XAI breakdown.
    """
    pipeline, phish_idx = get_pipeline()

    # --- Layer 1 + 2 + 3: cheap, synchronous --------------------------------
    proba = float(pipeline.predict_proba([email_text or ""])[0][phish_idx])
    url_result = URLAnalyzer().analyze(email_text or "", html_content)
    beh_result = BehavioralAnalyzer().analyze(sender or "", email_text or "")

    # --- Extract URLs / domains once ----------------------------------------
    urls = _extract_urls(email_text or "", html_content)
    link_domains: list[str] = []
    seen_domains: set[str] = set()
    for u in urls:
        d = _domain_of(u)
        if d and d not in seen_domains:
            seen_domains.add(d)
            link_domains.append(d)

    sender_domain = _domain_of(sender or "")
    all_domains: list[str] = []
    seen_all: set[str] = set()
    for d in [sender_domain] + link_domains:
        rd = _registered_domain(d)
        if rd and rd not in seen_all:
            seen_all.add(rd)
            all_domains.append(rd)

    inspected_urls = urls[:MAX_URLS_TO_INSPECT]
    inspected_domains = all_domains[:MAX_DOMAINS_FOR_CT]

    # --- CNS layers, concurrent --------------------------------------------
    tls_inspector = TLSInspector()
    ct_analyzer   = CTAnalyzer()
    domain_intel  = DomainIntel()
    header_layer  = HeaderForensics()
    threat_layer  = ThreatIntel()

    tls_findings:   list[dict[str, Any]] = []
    ct_findings:    dict[str, Any] = {"per_domain": {}, "lookalikes": [], "score": 0}
    dns_findings:   list[dict[str, Any]] = []
    homograph_out:  dict[str, Any] = {"per_domain": {}, "score": 0}
    header_out:     dict[str, Any] = {"status": "unavailable", "score": 0}
    threat_out:     dict[str, Any] = {"keys_available": False, "urls": [], "attachments": [], "score": 0}

    # Homograph is pure-CPU; run it immediately on the main thread.
    if inspected_domains:
        homograph_out = homograph_mod.analyze(inspected_domains)

    # Header forensics is pure-CPU too; only meaningful with raw input.
    if raw_headers and raw_headers.strip():
        header_out = header_layer.analyze(raw_headers)

    futures: dict[Any, str] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for url in inspected_urls:
            futures[pool.submit(tls_inspector.inspect, url)] = f"tls::{url}"

        if inspected_domains:
            futures[pool.submit(ct_analyzer.analyze, inspected_domains)] = "ct::all"

        for d in inspected_domains:
            claimed_brand = any(
                brand in d for brand in (
                    "paypal", "google", "microsoft", "apple", "amazon",
                    "netflix", "facebook", "instagram",
                )
            )
            futures[pool.submit(domain_intel.analyze, d, claimed_brand)] = f"dns::{d}"

        if inspected_urls:
            futures[pool.submit(threat_layer.analyze, inspected_urls, None)] = "threat::all"

        for fut in as_completed(futures):
            tag = futures[fut]
            try:
                value = fut.result()
            except Exception as exc:  # pragma: no cover
                logger.warning("CNS layer %s failed: %s", tag, exc)
                continue
            if tag.startswith("tls::"):
                tls_findings.append(value)
            elif tag == "ct::all":
                ct_findings = value
            elif tag.startswith("dns::"):
                dns_findings.append(value)
            elif tag == "threat::all":
                threat_out = value

    # --- Sub-scores normalised to [0, 1] -----------------------------------
    ml_sub      = proba                             # already in [0, 1]
    beh_sub     = float(beh_result["score"])         # [0, 1]
    url_sub     = float(url_result["score"])         # [0, 1]
    tls_sub     = max([t.get("score", 0) for t in tls_findings], default=0) / 100.0
    ct_sub      = ct_findings.get("score", 0) / 100.0
    dns_sub     = (max([d.get("score", 0) for d in dns_findings], default=0)) / 100.0
    homo_sub    = homograph_out.get("score", 0) / 100.0
    header_sub  = header_out.get("score", 0) / 100.0
    threat_sub  = threat_out.get("score", 0) / 100.0

    layer_scores = {
        "ml":          round(ml_sub * 100, 2),
        "behavioral":  round(beh_sub * 100, 2),
        "url":         round(url_sub * 100, 2),
        "tls":         round(tls_sub * 100, 2),
        "ct":          round(ct_sub * 100, 2),
        "domain":      round(dns_sub * 100, 2),
        "homograph":   round(homo_sub * 100, 2),
        "header":      round(header_sub * 100, 2),
        "threat":      round(threat_sub * 100, 2),
    }

    # Weighted sum -> final 0-100 score.
    final_score = (
        WEIGHTS["ml"]         * ml_sub
        + WEIGHTS["behavioral"] * beh_sub
        + WEIGHTS["url"]        * url_sub
        + WEIGHTS["tls"]        * tls_sub
        + WEIGHTS["ct"]         * ct_sub
        + WEIGHTS["domain"]     * dns_sub
        + WEIGHTS["homograph"]  * homo_sub
        + WEIGHTS["header"]     * header_sub
        + WEIGHTS["threat"]     * threat_sub
    )
    final_score = round(float(final_score), 2)
    classification = _classify(final_score)

    ml_words = _lime_top_words(pipeline, phish_idx, email_text or "")

    # Build per-layer weighted contributions for the stacked-bar UI.
    weighted_contributions = {
        layer: round(layer_scores[layer] / 100.0 * WEIGHTS[layer], 2)
        for layer in WEIGHTS
    }

    return {
        # Phase-3 backward-compatible fields
        "final_score":        final_score,
        "classification":     classification,
        "ml_probability":     round(proba, 4),
        "url_score":          url_sub,
        "behavioral_score":   beh_sub,
        "ml_important_words": ml_words,
        "url_alerts":         url_result["alerts"],
        "behavioral_alerts":  beh_result["alerts"],
        "url_summary_flags":  url_result.get("summary_flags", []),
        "behavioral_signals": beh_result.get("raw_signals", {}),
        # New CNS fields
        "tls_findings":       tls_findings,
        "ct_findings":        ct_findings,
        "domain_intel":       dns_findings,
        "homograph_findings": homograph_out,
        "header_forensics":   header_out,
        "threat_intel":       threat_out,
        # Stacked-bar inputs
        "layer_scores":           layer_scores,
        "weighted_contributions": weighted_contributions,
        "weights_used":           dict(WEIGHTS),
        "extracted_urls":         urls,
        "extracted_domains":      all_domains,
    }
