"""FastAPI entry point for the phishing detector."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.db.database import Base, engine, get_db
from app.db.models import ScanRecord
from app.decision_engine import evaluate_email, get_pipeline
from app.schemas.scan import ScanRequest, ScanResponse, ScanSummary

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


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
    version="0.1.0",
    description=(
        "Multi-layer phishing detection: TF-IDF + Logistic Regression text model, "
        "URL heuristics, behavioral heuristics, and LIME explainability."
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


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/v1/scan", response_model=ScanResponse)
def scan(request: ScanRequest, db: Session = Depends(get_db)) -> ScanResponse:
    try:
        payload = evaluate_email(
            sender=request.sender,
            email_text=request.email_text,
            html_content=request.html_content,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:  # pragma: no cover
        logger.exception("scan failed")
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    record = ScanRecord(
        sender=request.sender,
        email_text=request.email_text,
        html_content=request.html_content,
        final_score=payload["final_score"],
        classification=payload["classification"],
        xai_payload=payload,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return ScanResponse(id=record.id, created_at=record.created_at, **payload)


@app.get("/api/v1/scans", response_model=list[ScanSummary])
def list_scans(
    limit: int = Query(20, ge=1, le=200),
    db: Session = Depends(get_db),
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
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanResponse:
    rec = db.get(ScanRecord, scan_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"scan id={scan_id} not found")
    return ScanResponse(id=rec.id, created_at=rec.created_at, **rec.xai_payload)
