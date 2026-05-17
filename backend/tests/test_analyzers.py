"""Phase 2 unit tests."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.analyzers import BehavioralAnalyzer, URLAnalyzer  # noqa: E402


# --------------------------------------------------------------------------- #
# URLAnalyzer
# --------------------------------------------------------------------------- #

def test_url_analyzer_empty_text():
    r = URLAnalyzer().analyze("Hello there, no links here.")
    assert r["score"] == 0.0
    assert r["total_urls"] == 0
    assert r["alerts"] == []


def test_url_analyzer_http_and_ip():
    r = URLAnalyzer().analyze("Click http://192.168.1.1/login now.")
    assert r["total_urls"] == 1
    assert r["score"] > 0.5
    flags = r["alerts"][0]["flags"]
    assert "is_http" in flags and "is_ip_url" in flags
    assert r["alerts"][0]["severity"] == "high"


def test_url_analyzer_suspicious_tld_and_punycode():
    r = URLAnalyzer().analyze(
        "Visit https://xn--pypal-fve.tk/login and https://random-thing.xyz/x"
    )
    assert r["total_urls"] == 2
    summary = r["summary_flags"]
    assert "suspicious_tld" in summary
    assert "punycode" in summary
    assert r["score"] > 0.4


def test_url_analyzer_https_legit():
    r = URLAnalyzer().analyze("Docs: https://github.com/ and https://example.com/x")
    assert r["score"] <= 0.1
    assert all(not a["flags"] or "is_http" not in a["flags"] for a in r["alerts"])


def test_url_analyzer_anchor_mismatch():
    html = '<p>Click <a href="http://evil.tk/x">paypal.com login</a></p>'
    r = URLAnalyzer().analyze("body text", html_content=html)
    assert r["total_urls"] == 1
    flags = r["alerts"][0]["flags"]
    assert "anchor_mismatch" in flags
    assert r["alerts"][0]["severity"] == "high"


# --------------------------------------------------------------------------- #
# BehavioralAnalyzer
# --------------------------------------------------------------------------- #

def test_behavioral_benign():
    r = BehavioralAnalyzer().analyze(
        "Alice <alice@gmail.com>", "Hi Alice, lunch tomorrow at noon?"
    )
    assert r["score"] < 0.15
    assert r["alerts"] == []


def test_behavioral_urgency_and_caps():
    r = BehavioralAnalyzer().analyze(
        "Support <support@example.com>",
        "URGENT!!! Your account has been SUSPENDED. Verify immediately or "
        "ACT NOW within 24 hours to avoid permanent closure!!!",
    )
    types = {a["type"] for a in r["alerts"]}
    assert "urgency_language" in types
    assert r["score"] >= 0.3


def test_behavioral_full_phishing_payload():
    r = BehavioralAnalyzer().analyze(
        "PayPal Security <support@paypa1-security.tk>",
        "URGENT! Your PayPal account has been suspended. Click here to "
        "verify immediately within 24 hours to avoid permanent closure. "
        "Final notice — act now or your wire transfer privileges will be "
        "revoked. Dear customer, please confirm your identity at "
        "http://paypa1-security.tk/verify or your account will be locked! "
        "This is a limited time security alert!!!",
    )
    types = {a["type"] for a in r["alerts"]}
    assert "urgency_language" in types
    assert "sender_domain_mismatch" in types
    assert "generic_greeting" in types
    assert r["score"] > 0.5


def test_behavioral_brand_mismatch():
    r = BehavioralAnalyzer().analyze(
        "PayPal Security <support@paypa1-security.tk>",
        "Please verify your account by clicking http://paypa1-security.tk/verify",
    )
    types = {a["type"] for a in r["alerts"]}
    assert "sender_domain_mismatch" in types
    assert r["raw_signals"]["sender_domain_mismatch"] is True


def test_behavioral_attachment_indicator():
    r = BehavioralAnalyzer().analyze(
        "Vendor <billing@example.com>",
        "Please find the invoice attached. invoice.zip",
    )
    types = {a["type"] for a in r["alerts"]}
    assert "attachment_indicator" in types
    assert ".zip" in r["raw_signals"]["attachment_keywords"]
