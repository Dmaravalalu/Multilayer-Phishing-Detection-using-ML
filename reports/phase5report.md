# Phase 5 Report — React + Vite + Tailwind v4 Frontend

## Goal
Build a single-page React UI that submits emails to the Phase 4 API and renders the result: numeric score, classification, LIME word highlights inline with the email body, and a sidebar of structured URL + behavioral alerts.

## Stack
- **Vite v8.0.13** (CRA is deprecated). Created with `npm create vite@latest frontend -- --template react`.
- **React 19.2** (the version Vite 8's `react` template now ships).
- **Tailwind CSS v4.3** via `@tailwindcss/vite` — no `tailwind.config.js`, no `postcss.config.js`, just `@import "tailwindcss";` in `src/index.css`.
- **Dev proxy** in `vite.config.js` forwards `/api/*` and `/health` to `http://localhost:8000` so the frontend never needs to know the backend host.

## Files

| Path | Purpose |
|---|---|
| `frontend/vite.config.js` | Vite + React + Tailwind plugin + dev proxy to FastAPI |
| `frontend/src/index.css` | `@import "tailwindcss";` + minimal body styling |
| `frontend/src/main.jsx`, `App.jsx` | Entry; `App` is just `<Dashboard />` |
| `frontend/src/api/scan.js` | `scanEmail({sender, emailText, htmlContent})` → POST `/api/v1/scan` |
| `frontend/src/lib/highlight.js` | `buildWeightMap`, `tokenizeText`, `weightToClass`, `lookupWeight` |
| `frontend/src/components/Dashboard.jsx` | Top-level layout: header + 2-column body |
| `frontend/src/components/EmailForm.jsx` | Sender input, body textarea (12 rows), HTML textarea (4 rows), submit; "Load phishing/benign sample" buttons |
| `frontend/src/components/ScoreGauge.jsx` | Numeric score, classification ring (green/amber/red), per-layer breakdown |
| `frontend/src/components/HighlightedText.jsx` | Renders submitted text with each token wrapped in a weight-tier Tailwind class; tooltip shows the exact weight |
| `frontend/src/components/AlertsSidebar.jsx` | URL alerts + Behavioral alerts + Top-words LIME panel; severity drives left-border color |

## How highlighting works

1. The Dashboard remembers the **exact submitted text** (`scannedText` state).
2. After a successful `POST /api/v1/scan`, `result.ml_important_words` (5 `{word, weight}` entries) flows into `HighlightedText`.
3. `buildWeightMap` lower-cases each word and strips non-alnum to produce a `Map<token, weight>`.
4. `tokenizeText` splits on whitespace **preserving the separators** so the visual layout is identical to the original.
5. For each non-whitespace token, `weightToClass(weight)` picks a Tailwind class:
   - `weight > 0` (phish-pushing): `bg-red-200/70` → `bg-red-400/60` → `bg-red-500/70` as `|weight|` crosses 0.05 / 0.10.
   - `weight < 0` (legit-pushing): `bg-emerald-100/60` → `bg-emerald-300/50` → `bg-emerald-500/40`.
6. Each highlighted token gets a `title=` attribute with the precise weight so hovering shows it.

## Verification

### Build
```
$ npm run build
vite v8.0.13 building client environment for production...
✓ 23 modules transformed.
dist/index.html                   0.45 kB │ gzip:  0.29 kB
dist/assets/index-BRIZrhNh.css   19.91 kB │ gzip:  4.71 kB
dist/assets/index-GLsbS9Ld.js   202.43 kB │ gzip: 63.58 kB
✓ built in 74ms
```

### Live end-to-end
Backend on :8000 + Vite dev on :5173, then a POST sent through the Vite proxy:

```
$ curl -s -X POST http://localhost:5173/api/v1/scan \
       -H "Content-Type: application/json" \
       -d '{"sender":"PayPal Security <support@paypa1-security.tk>",
            "email_text":"URGENT … http://192.168.1.1/paypal-login …",
            "html_content":"<p>Click <a href=\"http://evil.tk/login\">paypal.com login</a></p>"}'
```
Response (excerpt):
```json
{
  "id": 3,
  "final_score": 81.02,
  "classification": "phishing",
  "ml_probability": 0.9455,
  "url_score": 0.85,
  "behavioral_score": 0.5,
  "ml_important_words": [
    {"word":"Click","weight":0.1308},
    {"word":"account","weight":0.0568},
    {"word":"act","weight":0.0478},
    {"word":"hours","weight":0.0404},
    {"word":"http","weight":-0.0378}
  ],
  "url_alerts": [
    {"url":"http://192.168.1.1/paypal-login.","flags":["is_http","is_ip_url"],"severity":"high"},
    {"url":"http://evil.tk/login","flags":["is_http","suspicious_tld","anchor_mismatch"],"severity":"high"}
  ]
}
```
Uvicorn log confirmed: `POST /api/v1/scan HTTP/1.1 200 OK`.

### Module loading
Vite served `/src/main.jsx` (200, 1.6 KB) and `/src/components/Dashboard.jsx` (200, 13.8 KB) without errors during the smoke test.

## Pass criteria — met
- `npm run build` completes without errors ✅
- `npm run dev` serves the page at http://localhost:5173 ✅
- POST through the Vite proxy lands on the FastAPI `/api/v1/scan` endpoint and returns the full schema ✅
- All five components render server-side modules cleanly (build succeeded, dev modules served without HMR errors) ✅

## Manual browser test
A browser was not available in the build environment, so this verification is at the level of: build clean, dev server runs, dev modules load, end-to-end API call through the proxy succeeds with the expected payload. To eyeball the UI:
```
# Terminal 1
cd backend && source .venv/bin/activate && uvicorn app.main:app --reload --port 8000

# Terminal 2
cd frontend && npm run dev

# Browser → http://localhost:5173
```
Click **Load phishing sample** → **Scan email** → expect a red gauge ≥ 70, red-highlighted "URGENT/Click/account/…" tokens, and a populated sidebar (URL: `is_http`, `is_ip_url`, `anchor_mismatch`, `suspicious_tld`; Behavioral: `urgency_language`, `sender_domain_mismatch`).
Then **Load benign sample** → **Scan email** → expect a green gauge < 40, green-tinted highlights, and an empty sidebar.

## Deviations from plan
- **React 19** instead of 18 — Vite 8's React template now defaults to 19. No code changes needed.
- **Vite 8** instead of 5 — same reason; latest stable.
- Added `/health` to the dev proxy in addition to `/api` so debugging from the frontend is one-click.
- Component scope grew slightly: a "Top words (LIME)" panel was added to the sidebar in addition to inline highlighting, since both views answer different questions ("which words?" vs. "in context"). 

## Project complete
All five phases verified end-to-end. See `reports/phase{1..4}report.md` for backend layers and `reports/phase1_metrics.json` for ML hold-out metrics (F1 = 0.9799).
