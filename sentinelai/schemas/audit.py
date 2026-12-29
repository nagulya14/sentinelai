"""Append-only audit event schemas."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

from sentinelai.schemas.incident import generate_id, utc_now


class AuditEventType(str, Enum):
    """Enumerated audit event categories recorded by SentinelAI."""

    INCIDENT_RECEIVED = "incident_received"
    STATE_TRANSITION = "state_transition"
    AGENT_INVOKED = "agent_invoked"
    LLM_CALL_COMPLETED = "llm_call_completed"
    LLM_CALL_FAILED = "llm_call_failed"
    DETECTION_COMPLETED = "detection_completed"
    TOOL_INVOCATION_ALLOWED = "tool_invocation_allowed"
    TOOL_INVOCATION_BLOCKED = "tool_invocation_blocked"
    EVIDENCE_COLLECTED = "evidence_collected"
    SOURCE_UNAVAILABLE = "source_unavailable"
    PROMPT_INJECTION_DETECTED = "prompt_injection_detected"
    INVESTIGATION_COMPLETED = "investigation_completed"
    DIAGNOSIS_COMPLETED = "diagnosis_completed"
    AUDIT_COMPLETED = "audit_completed"
    REMEDIATION_RECOMMENDED = "remediation_recommended"
    PACKAGE_GENERATED = "package_generated"
    APPROVAL_DECISION_RECORDED = "approval_decision_recorded"
    SECURITY_VIOLATION = "security_violation"
    ORCHESTRATOR_ERROR = "orchestrator_error"


class AuditEvent(BaseModel):
    """Hash-chained append-only audit log event."""

    seq: Optional[int] = None
    event_id: str = Field(default_factory=lambda: generate_id("AUD"))
    incident_id: Optional[str] = None
    event_type: AuditEventType
    actor: str
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)
    prev_event_hash: str
    event_hash: str
