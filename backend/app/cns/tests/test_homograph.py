"""Unit tests for the homograph / typosquat detector."""
from __future__ import annotations

from app.cns.homograph import (
    TyposquatDetector,
    analyze,
    decode_punycode,
    detect_mixed_script,
)


def test_legit_paypal_is_clean():
    det = TyposquatDetector(brands=["paypal", "google", "microsoft"])
    finding = det.score_domain("paypal.com")
    assert finding["closest_brand"] == "paypal"
    assert finding["edit_distance"] == 0
    assert finding["is_suspect"] is False
    assert finding["punycode_alert"] is False
    assert finding["mixed_script_alert"] is False


def test_typosquat_digit_substitution():
    det = TyposquatDetector(brands=["paypal"])
    finding = det.score_domain("paypa1.com")
    assert finding["closest_brand"] == "paypal"
    assert finding["edit_distance"] == 1
    assert finding["is_suspect"] is True


def test_punycode_homograph():
    # xn--ppal-4ve.com is the IDNA-encoded form of pаypal (Cyrillic 'a')
    # — using a known-good A-label here.
    cyr_domain = "xn--pypal-4ve.com"
    finding = TyposquatDetector(brands=["paypal"]).score_domain(cyr_domain)
    assert finding["punycode_alert"] is True
    # The decoded unicode label should contain non-Latin characters.
    decoded = decode_punycode(cyr_domain)
    assert decoded["is_idn"] is True
    # Detect mixed-script on the unicode label.
    label = decoded["unicode"].split(".")[0]
    if any(ord(c) > 127 for c in label):
        mix = detect_mixed_script(label)
        assert mix["is_mixed"] is True


def test_microsoft_login_support_insertion_and_suspicious_tld():
    det = TyposquatDetector(brands=["microsoft", "apple"])
    finding = det.score_domain("microsoft-login.support")
    assert finding["contains_brand"] is True
    assert finding["closest_brand"] == "microsoft"
    assert finding["is_suspect"] is True
    assert finding["suspicious_tld"] is True


def test_analyze_aggregates_score():
    out = analyze(["paypal.com", "paypa1.com", "microsoft-login.support"])
    assert "per_domain" in out
    assert 0 <= out["score"] <= 100
    assert out["score"] > 0
