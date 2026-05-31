"""Phase 3 + 12 integration tests — require Phase 1 artifacts in models/."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.decision_engine import WEIGHTS, evaluate_email  # noqa: E402

MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "phishing_pipeline.joblib"

pytestmark = pytest.mark.skipif(
    not MODEL_PATH.exists(),
    reason="Phase 1 model not trained; run backend/train_model.py first",
)


def test_phishing_sample_full_schema():
    r = evaluate_email(
        "PayPal Security <support@paypa1-security.tk>",
        "URGENT: Your PayPal account has been suspended. "
        "Verify your account immediately within 24 hours. Click here to confirm "
        "your identity: http://192.168.1.1/paypal-login. Wire transfer required. "
        "This is a final notice — act now!",
        None,
    )
    assert set(r.keys()) >= {
        # Phase 3 fields
        "final_score",
        "classification",
        "ml_probability",
        "url_score",
        "behavioral_score",
        "ml_important_words",
        "url_alerts",
        "behavioral_alerts",
        "weights_used",
        # Phase 12 CNS additions
        "tls_findings",
        "ct_findings",
        "domain_intel",
        "homograph_findings",
        "header_forensics",
        "threat_intel",
        "layer_scores",
        "weighted_contributions",
        "extracted_urls",
        "extracted_domains",
    }
    # With the Phase-12 reweighting, the ML+URL+behavioral layers alone
    # can move the score into the "suspicious" band; CNS layers may push
    # it into "phishing" when network access is available, but the test
    # environment can be offline. Accept either verdict.
    assert r["classification"] in ("suspicious", "phishing")
    assert r["final_score"] >= 25.0
    assert len(r["ml_important_words"]) == 5
    assert all({"word", "weight"} <= w.keys() for w in r["ml_important_words"])
    assert any(a["flags"] for a in r["url_alerts"])
    assert any(a["type"] == "urgency_language" for a in r["behavioral_alerts"])
    # Phase 12 weights must sum to 100.
    assert abs(sum(WEIGHTS.values()) - 100.0) < 1e-6
    assert r["weights_used"] == dict(WEIGHTS)


def test_benign_sample_classified_legitimate():
    r = evaluate_email(
        "Bob <bob@company.com>",
        "Hi team, just confirming the quarterly review meeting is moved to "
        "Thursday 3pm. Please update your calendars. Conference room B is "
        "reserved. Let me know if anyone has a conflict.",
        None,
    )
    assert r["classification"] in ("legitimate", "suspicious")
    assert r["final_score"] < 40
    assert r["url_score"] == 0.0


def test_too_short_text_skips_lime():
    r = evaluate_email("a@b.com", "hi", None)
    assert r["ml_important_words"] == []
