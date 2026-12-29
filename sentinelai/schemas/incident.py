"""Incident signal and classification schemas."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional, Union
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime (Python 3.10 compatible)."""
    return datetime.now(timezone.utc)


def generate_id(prefix: str) -> str:
    """Generate a compact uppercase identifier with the given prefix."""
    return f"{prefix}-{uuid4().hex[:12].upper()}"


class FailureDomain(str, Enum):
    """All 12 supported failure classes for incident classification."""

    DATA_PIPELINE_FAILURE = "data_pipeline_failure"
    SCHEMA_DATA_CONTRACT_CHANGE = "schema_data_contract_change"
    SQL_TRANSFORMATION_ERROR = "sql_transformation_error"
    GCP_DEGRADATION_MISCONFIG = "gcp_degradation_misconfig"
    AUTH_PERMISSION_FAILURE = "auth_permission_failure"
    CONNECTIVITY_PROBLEM = "connectivity_problem"
    INFRA_CONFIG_CHANGE = "infra_config_change"
    API_FAILURE_RATE_LIMIT = "api_failure_rate_limit"
    DEPENDENCY_ISSUE = "dependency_issue"
    DATA_QUALITY_PROBLEM = "data_quality_problem"
    APPLICATION_CODE_DEFECT = "application_code_defect"
    UNKNOWN = "unknown"


class SeverityLevel(str, Enum):
    """Incident severity levels."""

    SEV1 = "SEV1"
    SEV2 = "SEV2"
    SEV3 = "SEV3"
    SEV4 = "SEV4"
    INFO = "INFO"


class InputChannel(str, Enum):
    """Supported incident ingestion channels."""

    MANUAL = "manual"
    FILE_UPLOAD = "file_upload"
    API_WEBHOOK = "api_webhook"


class IncidentStatus(str, Enum):
    """Lifecycle states of an incident investigation."""

    RECEIVED = "received"
    INGESTED = "ingested"
    DETECTING = "detecting"
    FALSE_POSITIVE = "false_positive"
    INVESTIGATING = "investigating"
    DIAGNOSING = "diagnosing"
    AUDITING = "auditing"
    REMEDIATING = "remediating"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    INCONCLUSIVE = "inconclusive"
    APPROVED = "approved"
    REJECTED = "rejected"
    FURTHER_INVESTIGATION_REQUESTED = "further_investigation_requested"
    FAILED = "failed"


class IncidentSignal(BaseModel):
    """Unified normalized input contract across manual, file upload, and API channels."""

    incident_id: str = Field(default_factory=lambda: generate_id("INC"))
    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1)
    source_system: str = Field(default="unknown_source", min_length=1)
    input_channel: InputChannel = InputChannel.MANUAL
    observed_at: Optional[datetime] = None
    received_at: datetime = Field(default_factory=utc_now)
    raw_payload: Union[dict[str, Any], str] = Field(default_factory=dict)
    affected_service_hints: list[str] = Field(default_factory=list)
    environment: str = Field(default="production")
    metadata: dict[str, Any] = Field(default_factory=dict)
    uploaded_file_paths: list[str] = Field(default_factory=list)
