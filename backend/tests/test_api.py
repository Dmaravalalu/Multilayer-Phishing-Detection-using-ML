"""Phase 4 API tests using FastAPI's TestClient (in-memory SQLite per run)."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

MODEL_PATH = BACKEND.parent / "models" / "phishing_pipeline.joblib"
pytestmark = pytest.mark.skipif(
    not MODEL_PATH.exists(),
    reason="Phase 1 model not trained; run backend/train_model.py first",
)


@pytest.fixture(scope="module")
def client():
    # Point at a throwaway SQLite file so tests don't pollute scan_history.db
    tmp = tempfile.NamedTemporaryFile(prefix="scan_test_", suffix=".db", delete=False)
    tmp.close()
    os.environ["DATABASE_URL"] = f"sqlite:///{tmp.name}"

    # Re-import to pick up env-set DATABASE_URL
    for mod in [
        "app.main",
        "app.config",
        "app.db.database",
        "app.db.models",
    ]:
        sys.modules.pop(mod, None)

    from fastapi.testclient import TestClient

    from app.main import app  # noqa: WPS433

    with TestClient(app) as c:
        yield c

    try:
        Path(tmp.name).unlink(missing_ok=True)
    finally:
        os.environ.pop("DATABASE_URL", None)


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_scan_phishing(client):
    r = client.post(
        "/api/v1/scan",
        json={
            "sender": "PayPal <support@paypa1-security.tk>",
            "email_text": (
                "URGENT: Your PayPal account has been suspended. Verify immediately "
                "within 24 hours at http://192.168.1.1/paypal-login. Click here to "
                "confirm your identity. Final notice — act now or wire transfer "
                "privileges will be revoked!"
            ),
            "html_content": None,
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["classification"] == "phishing"
    assert body["final_score"] >= 70
    assert len(body["ml_important_words"]) == 5
    assert body["id"] >= 1
    assert any(a["flags"] for a in body["url_alerts"])
    assert any(a["type"] == "urgency_language" for a in body["behavioral_alerts"])


def test_scan_benign(client):
    r = client.post(
        "/api/v1/scan",
        json={
            "sender": "Bob <bob@company.com>",
            "email_text": (
                "Hi team, just confirming the quarterly review meeting is moved to "
                "Thursday 3pm. Please update your calendars. Conference room B is "
                "reserved. Let me know if anyone has a conflict."
            ),
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["classification"] in ("legitimate", "suspicious")
    assert body["final_score"] < 40


def test_list_and_fetch(client):
    listed = client.get("/api/v1/scans?limit=5").json()
    assert isinstance(listed, list)
    assert listed, "expected previous scans to be persisted"
    first_id = listed[0]["id"]
    detail = client.get(f"/api/v1/scans/{first_id}").json()
    assert detail["id"] == first_id
    assert "ml_important_words" in detail


def test_fetch_unknown_404(client):
    r = client.get("/api/v1/scans/99999")
    assert r.status_code == 404
