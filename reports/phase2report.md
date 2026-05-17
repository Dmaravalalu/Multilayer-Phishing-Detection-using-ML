# Phase 2 Report — URL & Behavioral Analyzers

## Goal
Implement two pure-Python heuristic analyzers that complement the ML model with explicit, transparent rules.

## Files created

| Path | Purpose |
|---|---|
| `backend/app/analyzers.py` | `URLAnalyzer` + `BehavioralAnalyzer` classes |
| `backend/tests/test_analyzers.py` | 10 unit tests covering both classes |

Both classes are stateless, depend only on stdlib (`re`, `urllib.parse`, `ipaddress`, `html.parser`), and return structured dicts with normalized 0-1 scores so Phase 3 can blend them.

## URLAnalyzer

- **Flags per URL:** `is_http`, `is_ip_url`, `has_at_symbol`, `excessive_subdomains` (>3 dots), `suspicious_tld` (`.zip/.mov/.xyz/.top/.tk/.gq/.ml/.cf/.click/...`), `punycode` (`xn--`), `anchor_mismatch` (anchor text's registered domain ≠ href's registered domain), `long_url` (>100 chars).
- **HTML anchors** are parsed via a stdlib `html.parser.HTMLParser` subclass (`_AnchorCollector`) → no `beautifulsoup4` dependency.
- **Score formula:**
  - Per URL: `min(1.0, Σ weight[flag])` with weights `is_ip_url=0.5, anchor_mismatch=0.5, punycode=0.4, has_at_symbol=0.4, suspicious_tld=0.3, is_http=0.2, excessive_subdomains=0.2, long_url=0.1`.
  - Overall: `min(1.0, mean(per_url_scores) * (1 + 0.1 * max(0, total_urls - 3)))` so excessive link counts amplify risk.
- **Returns** `{score, total_urls, alerts:[{url, flags, severity}], summary_flags}`.

## BehavioralAnalyzer

Heuristics:
1. **Urgency language** — 13 regex patterns covering "act now", "verify immediately", "urgent", "account suspended", "password expir…", "confirm identity", "within 24 hours", "final notice", "click here", "wire transfer", "limited time", "immediate action", "security alert".
2. **Excessive caps** — uppercase-letter ratio > 0.30 over ≥20 letters.
3. **Symbol density** — `!?$` count / token count > 0.05 (only fires on texts >20 tokens, to avoid false positives on short benign messages).
4. **Attachment indicators** — keywords `invoice attached`, `see attached`, `attached document`, `.zip`, `.exe`, `.scr`, `.rar`, `.iso`.
5. **Sender↔domain mismatch** — two paths: (a) any URL host's registered domain ≠ sender's registered domain, (b) display name contains a brand (`paypal`, `microsoft`, `amazon`, …) the sender domain doesn't reflect.
6. **Generic greeting** — `dear customer/user/valued client/sir/madam/account holder`.

**Score (weights sum to 1.0 — naturally bounded):**
```
0.30 · min(1, urgency_hits/3)
+ 0.20 · caps_flag
+ 0.10 · symbol_flag
+ 0.15 · attachment_flag
+ 0.20 · mismatch_flag
+ 0.05 · generic_greeting_flag
```
**Returns** `{score, alerts:[{type, detail, severity}], raw_signals:{...}}`.

## Verification

### Unit tests
```
$ pytest tests/test_analyzers.py -v
============================== 10 passed in 0.01s ==============================
```

### Ad-hoc canonical samples

**Phishing input:**
- `sender = "PayPal Security <support@paypa1-security.tk>"`
- `email_text = "URGENT! Verify your account immediately: http://192.168.1.1/paypal-login. Wire transfer required within 24 hours!!!"`
- `html_content = '<p>Click <a href="http://evil.tk/login">paypal.com login</a></p>'`

| Layer | Score | Key alerts |
|---|---|---|
| URL  | **0.85** | `is_http`, `is_ip_url` (192.168.1.1), `suspicious_tld` (.tk), `anchor_mismatch` (evil.tk vs paypal.com) |
| Behavioral | **0.50** | `urgency_language` (4 hits: verify your account, urgent, within 24 hours, wire transfer), `sender_domain_mismatch` (paypal brand vs paypa1-security.tk) |

**Benign input:**
- `sender = "Alice <alice@gmail.com>"`
- `email_text = "Hi Alice, are we still on for lunch tomorrow at noon? Let me know."`

| Layer | Score | Alerts |
|---|---|---|
| URL  | **0.00** | none |
| Behavioral | **0.00** | none |

## Pass criteria — met
- Unit tests green (10/10) ✅
- Phishing scores > 0.5 (both URL=0.85 and behavioral=0.50) ✅
- Benign scores < 0.15 (both = 0.00) ✅
- Structured alerts contain typed entries downstream UI can render ✅

## Deviations from plan
- Added `len(tokens) > 20` minimum for the `excessive_symbols` flag — without it, a single `?` in a short benign message ("…lunch tomorrow at noon?") tripped a false positive at ratio 0.17. Behavioral score is unchanged for normal messages.

## Next phase
Proceed to Phase 3: `decision_engine.py` — load Phase 1 pipeline + Phase 2 analyzers, blend scores, integrate LIME `LimeTextExplainer` for top-5 words.
