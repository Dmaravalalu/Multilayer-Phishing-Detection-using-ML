"""Pydantic request/response models for the /api/v1/scan endpoint."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    sender: str = Field(..., max_length=512, examples=["PayPal <support@paypa1.tk>"])
    email_text: str = Field(..., min_length=1)
    html_content: str | None = Field(default=None)


class MLWord(BaseModel):
    word: str
    weight: float


class URLAlert(BaseModel):
    url: str
    flags: list[str]
    severity: str


class BehavioralAlert(BaseModel):
    type: str
    detail: str
    severity: str


class ScanResponse(BaseModel):
    id: int
    final_score: float
    classification: str
    ml_probability: float
    url_score: float
    behavioral_score: float
    ml_important_words: list[MLWord]
    url_alerts: list[URLAlert]
    behavioral_alerts: list[BehavioralAlert]
    url_summary_flags: list[str] = []
    behavioral_signals: dict[str, Any] = {}
    weights_used: dict[str, float]
    created_at: datetime


class ScanSummary(BaseModel):
    id: int
    sender: str
    final_score: float
    classification: str
    created_at: datetime
