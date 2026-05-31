"""Pydantic request/response models for the /api/v1/scan endpoint.

Phase 12 update: add CNS layer outputs and `layer_scores`.
Phase 13 update: accept optional `raw_headers` on the scan request, and
add login + JWKS response models.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    sender: str = Field(..., max_length=512, examples=["PayPal <support@paypa1.tk>"])
    email_text: str = Field(..., min_length=1)
    html_content: str | None = Field(default=None)
    raw_headers: str | None = Field(
        default=None,
        description="Raw RFC-5322 message; enables Phase 10 header forensics",
    )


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
    # CNS fields
    tls_findings:       list[dict[str, Any]] = []
    ct_findings:        dict[str, Any]       = {}
    domain_intel:       list[dict[str, Any]] = []
    homograph_findings: dict[str, Any]       = {}
    header_forensics:   dict[str, Any]       = {}
    threat_intel:       dict[str, Any]       = {}
    layer_scores:           dict[str, float] = {}
    weighted_contributions: dict[str, float] = {}
    weights_used:           dict[str, float] = {}
    extracted_urls:    list[str] = []
    extracted_domains: list[str] = []
    created_at: datetime
    tampered: bool = False


class ScanSummary(BaseModel):
    id: int
    sender: str
    final_score: float
    classification: str
    created_at: datetime


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 1800
