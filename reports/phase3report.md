# Phase 3 Report — Hybrid Decision Engine + LIME XAI

## Goal
Combine the Phase 1 ML classifier with the Phase 2 heuristic analyzers and surface a clear, interpretable explanation via LIME.

## Files created

| Path | Purpose |
|---|---|
| `backend/app/decision_engine.py` | Module with `evaluate_email(sender, email_text, html_content)` |
| `backend/tests/test_decision_engine.py` | Integration tests (skip if Phase 1 model missing) |

## Implementation notes

- **Lazy thread-safe singleton.** `get_pipeline()` caches the joblib pipeline + phishing-class index on first call. Reads `MODEL_DIR` env var (defaults to `../models/`).
- **Blend weights** are env-overridable (`WEIGHT_ML`, `WEIGHT_URL`, `WEIGHT_BEHAVIORAL`) with defaults `0.5 / 0.25 / 0.25`. Final score = `100 · (w_ml·proba + w_url·url + w_beh·beh)`.
- **Classification thresholds**: `≥70 → phishing`, `≥40 → suspicious`, else `legitimate`.
- **LIME** wraps `pipeline.predict_proba` directly — works because the pipeline accepts raw `list[str]`. `num_features=5`, `num_samples=300` (env-tunable via `LIME_NUM_SAMPLES`), `bow=True`, `random_state=42` for reproducibility. Skipped (empty list) when cleaned text has <5 tokens to avoid unstable explanations on near-empty input.
- **Warning suppression** for benign `RuntimeWarning: ... in matmul` raised when LIME perturbs to a zero-token vector. Cosmetic — does not affect explanations.

## Output JSON (canonical phishing input)

Input:
```
sender = "PayPal Security <support@paypa1-security.tk>"
text   = "URGENT: Your PayPal account has been suspended due to suspicious activity.
          Verify your account immediately to avoid permanent closure within 24 hours.
          Click here to confirm your identity at our secure portal:
          http://192.168.1.1/paypal-login. Failure to act now will result in account
          termination. Wire transfer privileges revoked. This is a final notice
          — please respond immediately!"
```

Output (abridged):
```json
{
  "final_score": 75.05,
  "classification": "phishing",
  "ml_probability": 0.9135,
  "url_score": 0.7,
  "behavioral_score": 0.5,
  "ml_important_words": [
    {"word": "Click",       "weight":  0.0947},
    {"word": "account",     "weight":  0.0715},
    {"word": "http",        "weight": -0.0357},
    {"word": "hours",       "weight":  0.0345},
    {"word": "immediately", "weight":  0.0344}
  ],
  "url_alerts": [
    {"url": "http://192.168.1.1/paypal-login.",
     "flags": ["is_http","is_ip_url"], "severity": "high"}
  ],
  "behavioral_alerts": [
    {"type": "urgency_language",
     "detail": "Found 8 urgency phrase(s): ['act now','verify your account','urgent','confirm your identity','within 24 hours','final notice','click here','wire transfer']",
     "severity": "high"},
    {"type": "sender_domain_mismatch",
     "detail": "Display name claims brand 'paypal' but sender domain is 'paypa1-security.tk'",
     "severity": "high"}
  ],
  "weights_used": {"ml": 0.5, "url": 0.25, "behavioral": 0.25}
}
```
End-to-end latency: **~1.0 s** (Apple Silicon, 300 LIME samples, 14k-row trained pipeline).

## Output JSON (canonical benign input)

```
sender = "Bob <bob@company.com>"
text   = "Hi team, just confirming the quarterly review meeting is moved to
          Thursday 3pm. Please update your calendars. Conference room B is reserved.
          Let me know if anyone has a conflict."
```

```json
{
  "final_score": 2.88,
  "classification": "legitimate",
  "ml_probability": 0.0577,
  "url_score": 0.0,
  "behavioral_score": 0.0,
  "ml_important_words": [
    {"word":"Conference","weight":-0.0634},
    {"word":"meeting",   "weight":-0.0566},
    {"word":"anyone",    "weight":-0.0431},
    {"word":"update",    "weight":-0.0391},
    {"word":"review",    "weight":-0.0337}
  ]
}
```

All five words have **negative** weights (legit-supporting), which the Phase 5 UI will render in green rather than red.

## Tests

```
$ pytest tests/test_decision_engine.py -v
====================== 3 passed, 342 warnings in 1.78s =========================
```

(Warnings are LIME's benign matmul output — already filtered in module code, but pytest still tallies them.)

## Pass criteria — met

- `evaluate_email` returns full JSON schema with all required fields ✅
- Canonical phishing sample → `classification == "phishing"` (final_score 75.05) ✅
- Exactly 5 LIME words returned ✅
- LIME latency well under 2 s (~1.0 s) ✅
- Benign sample classified `legitimate` with `final_score < 40` ✅
- LIME skipped for ultra-short text (returns `[]`) ✅

## Deviations from plan
None of substance. Added two convenience fields to the output not strictly required by the spec — `url_summary_flags` and `behavioral_signals` (raw signals dict) — so the frontend / API consumers have richer detail available without re-running the analyzers.

## Next phase
Proceed to Phase 4: wrap the engine in FastAPI + SQLAlchemy / SQLite (Postgres-ready).
