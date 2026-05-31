"""SQLAlchemy ORM models for scan history.

Phase 13 update: the three sensitive content columns (email_text,
html_content, raw_headers) are now stored as AES-256-GCM blobs encoded as
JSON (`{"ciphertext_b64": ..., "nonce_b64": ..., "tag_b64": ...}`). A
separate `mac` column carries an HMAC-SHA-256 over the canonical JSON of
the record so reads can detect tampering.

The plaintext columns from the original Phase 4 schema are still accepted
on writes (we encrypt before persisting) but the on-disk representation
is the encrypted dict.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, DateTime, Float, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


class ScanRecord(Base):
    __tablename__ = "scan_records"

    id:             Mapped[int]      = mapped_column(Integer, primary_key=True, autoincrement=True)
    sender:         Mapped[str]      = mapped_column(String(512), nullable=False)
    # Encrypted blobs (AES-256-GCM); rendered as JSON for portability across
    # SQLite (dev) and PostgreSQL (prod).
    email_text_enc:   Mapped[dict | None] = mapped_column(JSON, nullable=True)
    html_content_enc: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    raw_headers_enc:  Mapped[dict | None] = mapped_column(JSON, nullable=True)
    final_score:      Mapped[float]    = mapped_column(Float, nullable=False)
    classification:   Mapped[str]      = mapped_column(String(32), nullable=False)
    # XAI payload stays plaintext - it contains analysis, not user content.
    xai_payload:      Mapped[dict]     = mapped_column(JSON, nullable=False)
    # HMAC-SHA-256 over the canonical JSON of (id-less) record for tamper detection.
    mac:              Mapped[str]      = mapped_column(String(64), nullable=False, default="")
    created_at:       Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        index=True,
        nullable=False,
    )
