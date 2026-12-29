"""Normalized evidence and unavailable-source schemas."""

from __future__ import annotations

import hashlib
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, model_validator

from sentinelai.schemas.incident import generate_id, utc_now


class EvidenceSourceType(str, Enum):
    """Supported read-only evidence connector source types."""

    APPLICATION_LOGS = "application_logs"
    GITHUB_REPO = "github_repo"
    GCP_SERVICE = "gcp_service"
    SQL_DATABASE = "sql_database"
    REST_API = "rest_api"
    CONFIG_INFRA = "config_infra"
    UPLOADED_FILE = "uploaded_file"


class SourceReliability(str, Enum):
    """Reliability rating of an evidence source."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNVERIFIED = "unverified"


class EvidenceItem(BaseModel):
    """Normalized, masked evidence record retrieved during an investigation."""

    evidence_id: str = Field(default_factory=lambda: generate_id("EVD"))
    source: EvidenceSourceType
    source_identifier: str = Field(..., min_length=1)
    retrieval_timestamp: datetime = Field(default_factory=utc_now)
    original_timestamp: Optional[datetime] = None
    masked_content: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    associated_incident_id: str = Field(..., min_length=1)
    associated_hypothesis_ids: list[str] = Field(default_factory=list)
    source_reliability: SourceReliability = SourceReliability.MEDIUM
    content_sha256: str = ""
    prompt_injection_flagged: bool = False
    redactions_applied: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def compute_sha256_if_missing(self) -> EvidenceItem:
        if not self.content_sha256:
            self.content_sha256 = hashlib.sha256(
                self.masked_content.encode("utf-8")
            ).hexdigest()
        return self


class UnavailableSourceRecord(BaseModel):
    """Honest record of an evidence source that could not be queried."""

    source: EvidenceSourceType
    source_identifier: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)
    checked_at: datetime = Field(default_factory=utc_now)
    diagnostic_impact: str = Field(..., min_length=1)
