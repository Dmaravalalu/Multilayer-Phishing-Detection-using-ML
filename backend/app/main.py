"""FastAPI entry point for the phishing detector.

Phase 13 update: protect /api/v1/scan with JWT (RS256), encrypt sensitive
content at rest with AES-256-GCM, sign each record with HMAC-SHA-256, and
expose a JWKS document so clients can verify the access tokens.
"""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from jose import JWTError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.db.database import Base, engine, get_db
from app.db.models import ScanRecord
from app.decision_engine import evaluate_email, get_pipeline
from app.schemas.scan import (
    LoginRequest,
    LoginResponse,
    ScanRequest,
    ScanResponse,
    ScanSummary,
)
from app.security import (
    create_access_token,
    decrypt_payload,
    encrypt_payload,
    hash_password,
    jwks,
    sign_record,
    verify_access_token,
    verify_password,
    verify_record,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# Demo credentials: username + bcrypt-hashed password from env, or generated
# at boot from a plaintext fallback so the project runs out-of-the-box.
DEMO_USERNAME = os.getenv("DEMO_USERNAME", "admin")
_DEMO_PASSWORD_HASH = os.getenv("DEMO_PASSWORD_HASH")
if not _DEMO_PASSWORD_HASH:
    _DEMO_PLAINTEXT = os.getenv("DEMO_PASSWORD", "phishing-detector-demo")
    try:
        _DEMO_PASSWORD_HASH = hash_password(_DEMO_PLAINTEXT)
    except Exception as exc:
        logger.warning("Demo password hash unavailable: %s", exc)
        _DEMO_PASSWORD_HASH = ""


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    try:
        get_pipeline()
        logger.info("ML pipeline loaded on startup")
    except FileNotFoundError as exc:
        logger.warning(
            "Pipeline not loaded at startup: %s. /api/v1/scan will fail until "
            "you run `python train_model.py`.",
            exc,
        )
    yield


app = FastAPI(
    title="Phishing Detection API",
    version="0.2.0",
    description=(
        "Multi-layer phishing detection with CNS depth: ML + URL + behavioral + "
        "TLS/X.509 + CT logs + DNS/WHOIS + homograph + header forensics + threat intel. "
        "Encrypted-at-rest storage, HMAC integrity, RS256 JWT."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --------------------------------------------------------------------------- #
# Auth dependency
# --------------------------------------------------------------------------- #

# Allow auth to be disabled in dev / tests via env flag.
AUTH_DISABLED = os.getenv("AUTH_DISABLED", "0") in ("1", "true", "True")


def require_auth(authorization: str | None = Header(default=None)) -> str:
    if AUTH_DISABLED:
        return "anonymous"
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        claims = verify_access_token(token)
    except JWTError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid token: {exc}") from exc
    except Exception as exc:  # pragma: no cover
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    return str(claims.get("sub") or "")


# --------------------------------------------------------------------------- #
# Public endpoints
# --------------------------------------------------------------------------- #

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/v1/jwks")
def get_jwks() -> dict:
    return jwks()


@app.post("/api/v1/auth/login", response_model=LoginResponse)
def login(payload: LoginRequest) -> LoginResponse:
    if payload.username != DEMO_USERNAME or not verify_password(
        payload.password, _DEMO_PASSWORD_HASH
    ):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token(subject=payload.username, expires_minutes=30)
    return LoginResponse(access_token=token)


# --------------------------------------------------------------------------- #
# Scan endpoint (auth-gated)
# --------------------------------------------------------------------------- #

@app.post("/api/v1/scan", response_model=ScanResponse)
def scan(
    request: ScanRequest,
    db: Session = Depends(get_db),
    _: str = Depends(require_auth),
) -> ScanResponse:
    try:
        payload = evaluate_email(
            sender=request.sender,
            email_text=request.email_text,
            html_content=request.html_content,
            raw_headers=request.raw_headers or "",
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:  # pragma: no cover
        logger.exception("scan failed")
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    # Encrypt the three sensitive content columns.
    email_blob   = encrypt_payload(request.email_text)
    html_blob    = encrypt_payload(request.html_content) if request.html_content else None
    headers_blob = encrypt_payload(request.raw_headers) if request.raw_headers else None

    # HMAC over the canonical JSON of the persisted record so we can detect
    # tampering on read. We include the encrypted blobs, score, and payload —
    # everything except id/created_at (DB-assigned).
    record_for_mac = {
        "sender":           request.sender,
        "email_text_enc":   email_blob,
        "html_content_enc": html_blob,
        "raw_headers_enc":  headers_blob,
        "final_score":      payload["final_score"],
        "classification":   payload["classification"],
        "xai_payload":      payload,
    }
    mac = sign_record(record_for_mac)

    record = ScanRecord(
        sender=request.sender,
        email_text_enc=email_blob,
        html_content_enc=html_blob,
        raw_headers_enc=headers_blob,
        final_score=payload["final_score"],
        classification=payload["classification"],
        xai_payload=payload,
        mac=mac,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return ScanResponse(id=record.id, created_at=record.created_at, tampered=False, **payload)


@app.get("/api/v1/scans", response_model=list[ScanSummary])
def list_scans(
    limit: int = Query(20, ge=1, le=200),
    db: Session = Depends(get_db),
    _: str = Depends(require_auth),
) -> list[ScanSummary]:
    stmt = (
        select(ScanRecord)
        .order_by(ScanRecord.created_at.desc())
        .limit(limit)
    )
    rows = db.execute(stmt).scalars().all()
    return [
        ScanSummary(
            id=r.id,
            sender=r.sender,
            final_score=r.final_score,
            classification=r.classification,
            created_at=r.created_at,
        )
        for r in rows
    ]


@app.get("/api/v1/scans/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: int,
    db: Session = Depends(get_db),
    _: str = Depends(require_auth),
) -> ScanResponse:
    rec = db.get(ScanRecord, scan_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"scan id={scan_id} not found")

    # Recompute MAC to detect tampering.
    record_for_mac = {
        "sender":           rec.sender,
        "email_text_enc":   rec.email_text_enc,
        "html_content_enc": rec.html_content_enc,
        "raw_headers_enc":  rec.raw_headers_enc,
        "final_score":      rec.final_score,
        "classification":   rec.classification,
        "xai_payload":      rec.xai_payload,
    }
    tampered = not verify_record(record_for_mac, rec.mac)

    # We don't decrypt the plaintext into the response (it's not part of
    # ScanResponse). Decryption is only used by audit tooling; we surface
    # the tampering flag here.
    return ScanResponse(
        id=rec.id,
        created_at=rec.created_at,
        tampered=tampered,
        **rec.xai_payload,
    )
