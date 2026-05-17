# Phase 4 Report — FastAPI Backend + SQLite

## Goal
Wrap the Phase 3 engine behind a FastAPI service that persists every scan to a SQLAlchemy-managed database (SQLite by default, Postgres-ready).

## Files created

| Path | Purpose |
|---|---|
| `backend/app/config.py` | `Settings` via `pydantic-settings`, reads `.env` |
| `backend/app/db/database.py` | `engine`, `SessionLocal`, `Base`, `get_db()` |
| `backend/app/db/models.py` | `ScanRecord` ORM model |
| `backend/app/schemas/scan.py` | `ScanRequest`, `ScanResponse`, `ScanSummary`, `MLWord`, `URLAlert`, `BehavioralAlert` |
| `backend/app/main.py` | FastAPI app, CORS, lifespan, endpoints |
| `backend/tests/test_api.py` | 5 endpoint tests using `fastapi.testclient.TestClient` against a throwaway SQLite file |

## Database schema (`scan_records`)

| col | type | notes |
|---|---|---|
| `id` | `INTEGER PK AUTOINCREMENT` | |
| `sender` | `VARCHAR(512) NOT NULL` | |
| `email_text` | `TEXT NOT NULL` | |
| `html_content` | `TEXT NULLABLE` | |
| `final_score` | `FLOAT NOT NULL` | 0-100 |
| `classification` | `VARCHAR(32) NOT NULL` | `phishing` / `suspicious` / `legitimate` |
| `xai_payload` | `JSON NOT NULL` | full Phase 3 dict |
| `created_at` | `DATETIME(tz) NOT NULL`, server_default=`now()`, indexed | |

Tables auto-created via `Base.metadata.create_all(engine)` in the FastAPI `lifespan` handler. Swapping to PostgreSQL is a one-env-var change (`DATABASE_URL=postgresql+psycopg2://…`); SQLAlchemy's `JSON` column works on both.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET  | `/health` | Liveness probe |
| POST | `/api/v1/scan` | Run engine → persist → return `ScanResponse` |
| GET  | `/api/v1/scans?limit=N` | Recent scans (summary view) |
| GET  | `/api/v1/scans/{id}` | Full record incl. xai_payload |

CORS middleware allows `http://localhost:5173` / `:5174` by default (configurable via `CORS_ORIGINS`).

## Sync, not async
- Endpoints declared `def` (not `async def`); FastAPI runs them in its threadpool. Safe for LIME's ~1 s compute and avoids the SQLAlchemy-async + SQLite awkwardness. Swapping the DB URL to Postgres still works without code changes.

## Verification

### Pytest
```
$ pytest tests/test_api.py -v
tests/test_api.py::test_health             PASSED
tests/test_api.py::test_scan_phishing      PASSED
tests/test_api.py::test_scan_benign        PASSED
tests/test_api.py::test_list_and_fetch     PASSED
tests/test_api.py::test_fetch_unknown_404  PASSED
=========================== 5 passed in 3.63s ============================
```

### Live uvicorn + curl
```
$ uvicorn app.main:app --host 127.0.0.1 --port 8765 &
$ curl http://127.0.0.1:8765/health
{"status":"ok"}

$ curl -X POST http://127.0.0.1:8765/api/v1/scan -H "Content-Type: application/json" \
       -d '{ "sender":"PayPal Security <support@paypa1-security.tk>",
             "email_text":"URGENT: Your account has been suspended. Verify
             immediately within 24 hours at http://192.168.1.1/paypal-login.
             Click here to confirm your identity. Final notice — act now!" }'
```
→ HTTP 200 with full schema. Excerpt:
```json
{
  "id": 2,
  "final_score": 77.27,
  "classification": "phishing",
  "ml_probability": 0.9455,
  "url_score": 0.7,
  "behavioral_score": 0.5,
  "ml_important_words": [
    {"word":"Click","weight":0.1308},
    {"word":"account","weight":0.0568},
    {"word":"act","weight":0.0478},
    {"word":"hours","weight":0.0404},
    {"word":"http","weight":-0.0378}
  ],
  "url_alerts": [
    {"url":"http://192.168.1.1/paypal-login.",
     "flags":["is_http","is_ip_url"],"severity":"high"}
  ],
  "behavioral_alerts": [
    {"type":"urgency_language", "severity":"high",
     "detail":"Found 7 urgency phrase(s): ['act now','verify immediately','urgent','confirm your identity','within 24 hours','final notice','click here']"},
    {"type":"sender_domain_mismatch", "severity":"high",
     "detail":"Display name claims brand 'paypal' but sender domain is 'paypa1-security.tk'"}
  ],
  "weights_used": {"ml":0.5,"url":0.25,"behavioral":0.25},
  "created_at": "2026-05-17T10:58:50"
}
```

### SQLite persistence check
```
$ sqlite3 backend/scan_history.db "SELECT id, classification, final_score, datetime(created_at) FROM scan_records;"
1|phishing|77.27|2026-05-17 10:58:44
2|phishing|77.27|2026-05-17 10:58:50
```

## Pass criteria — met
- uvicorn starts cleanly, `/health` returns 200 ✅
- `POST /api/v1/scan` returns response matching `ScanResponse` schema ✅
- Row persisted in SQLite with full `xai_payload` ✅
- `GET /api/v1/scans` + `/api/v1/scans/{id}` work ✅
- `pytest test_api.py` 5/5 green ✅
- CORS middleware configured for the Phase 5 frontend origin ✅

## Deviations from plan
None.

## Next phase
Phase 5 — React/Vite/Tailwind frontend with dynamic word highlighting + structured alert sidebar.
