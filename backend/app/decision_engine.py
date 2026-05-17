"""Phase 3 — Hybrid decision engine.

Loads the Phase 1 sklearn pipeline, runs the Phase 2 analyzers, blends the
three layer scores into a final 0–100 risk score, and uses LIME to surface
the top-5 words that drove the ML decision.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import warnings
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from lime.lime_text import LimeTextExplainer

# LIME perturbs inputs by dropping tokens, which can produce empty TF-IDF rows.
# sklearn's matmul then emits harmless RuntimeWarnings for those rows.
warnings.filterwarnings(
    "ignore",
    message=".*encountered in matmul.*",
    category=RuntimeWarning,
)

from app.analyzers import BehavioralAnalyzer, URLAnalyzer
from app.preprocessing import clean_text

logger = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MODEL_DIR = ROOT / "models"

# Blend weights — overridable via env so the operator can tune without code changes.
WEIGHT_ML = float(os.getenv("WEIGHT_ML", "0.5"))
WEIGHT_URL = float(os.getenv("WEIGHT_URL", "0.25"))
WEIGHT_BEHAVIORAL = float(os.getenv("WEIGHT_BEHAVIORAL", "0.25"))

LIME_NUM_SAMPLES = int(os.getenv("LIME_NUM_SAMPLES", "300"))
LIME_NUM_FEATURES = 5

CLASSIFICATION_THRESHOLDS = {"phishing": 70.0, "suspicious": 40.0}

_pipeline_cache: dict[str, Any] = {}
_pipeline_lock = threading.Lock()


def _model_dir() -> Path:
    override = os.getenv("MODEL_DIR")
    return Path(override).resolve() if override else DEFAULT_MODEL_DIR


def get_pipeline() -> tuple[Any, int]:
    """Lazily load the sklearn pipeline + phishing-class index. Thread-safe."""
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


def _classify(final_score: float) -> str:
    if final_score >= CLASSIFICATION_THRESHOLDS["phishing"]:
        return "phishing"
    if final_score >= CLASSIFICATION_THRESHOLDS["suspicious"]:
        return "suspicious"
    return "legitimate"


def _lime_top_words(
    pipeline: Any,
    phish_idx: int,
    email_text: str,
) -> list[dict[str, float]]:
    """Run LIME on the pipeline's predict_proba and return the top-5 words."""
    cleaned_tokens = clean_text(email_text).split()
    if len(cleaned_tokens) < 5:
        logger.warning(
            "Skipping LIME: cleaned text has %d tokens (need >= 5)",
            len(cleaned_tokens),
        )
        return []

    explainer = LimeTextExplainer(
        class_names=["legit", "phishing"],
        bow=True,
        random_state=42,
    )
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


def evaluate_email(
    sender: str,
    email_text: str,
    html_content: str | None = None,
) -> dict[str, Any]:
    """Run all three layers, blend, and explain. See module docstring."""
    pipeline, phish_idx = get_pipeline()

    proba = float(pipeline.predict_proba([email_text])[0][phish_idx])

    url_result = URLAnalyzer().analyze(email_text, html_content)
    beh_result = BehavioralAnalyzer().analyze(sender, email_text)

    final_score = round(
        100.0
        * (
            WEIGHT_ML * proba
            + WEIGHT_URL * url_result["score"]
            + WEIGHT_BEHAVIORAL * beh_result["score"]
        ),
        2,
    )
    classification = _classify(final_score)

    ml_words = _lime_top_words(pipeline, phish_idx, email_text)

    return {
        "final_score": final_score,
        "classification": classification,
        "ml_probability": round(proba, 4),
        "url_score": url_result["score"],
        "behavioral_score": beh_result["score"],
        "ml_important_words": ml_words,
        "url_alerts": url_result["alerts"],
        "behavioral_alerts": beh_result["alerts"],
        "url_summary_flags": url_result.get("summary_flags", []),
        "behavioral_signals": beh_result.get("raw_signals", {}),
        "weights_used": {
            "ml": WEIGHT_ML,
            "url": WEIGHT_URL,
            "behavioral": WEIGHT_BEHAVIORAL,
        },
    }
