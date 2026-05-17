"""SQLAlchemy ORM models for scan history."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, DateTime, Float, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


class ScanRecord(Base):
    __tablename__ = "scan_records"

    id:             Mapped[int]      = mapped_column(Integer, primary_key=True, autoincrement=True)
    sender:         Mapped[str]      = mapped_column(String(512), nullable=False)
    email_text:     Mapped[str]      = mapped_column(Text, nullable=False)
    html_content:   Mapped[str | None] = mapped_column(Text, nullable=True)
    final_score:    Mapped[float]    = mapped_column(Float, nullable=False)
    classification: Mapped[str]      = mapped_column(String(32), nullable=False)
    xai_payload:    Mapped[dict]     = mapped_column(JSON, nullable=False)
    created_at:     Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        index=True,
        nullable=False,
    )
