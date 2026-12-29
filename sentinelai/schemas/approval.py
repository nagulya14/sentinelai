"""Human approval, usage metadata, and complete Level 2 approval package schemas."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
import hashlib
import json
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator

from sentinelai.schemas.evidence import UnavailableSourceRecord
from sentinelai.schemas.incident import FailureDomain, SeverityLevel, generate_id, utc_now
from sentinelai.schemas.investigation import (
    AuditReport,
    CausalStep,
    DetectionResult,
    Hypothesis,
    RemediationRecommendation,
    TimelineEvent,
)


class ApprovalStatus(str, Enum):
    """Human approval workflow states."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    FURTHER_INVESTIGATION_REQUESTED = "further_investigation_requested"


class HumanApprovalDecision(BaseModel):
    """Authenticated human governance decision. NEVER authorizes automated execution."""

    decision_id: str = Field(default_factory=lambda: generate_id("DEC"))
    incident_id: str = Field(..., min_length=1)
    package_id: str = Field(..., min_length=1)
    decision: ApprovalStatus
    reviewer_id: str = Field(..., min_length=1)
    reviewer_role: str = Field(default="human_engineer", min_length=1)
    rationale: str = Field(default="")
    decided_at: datetime = Field(default_factory=utc_now)
    execution_authorized: Literal[False] = False

    @field_validator("decision")
    @classmethod
    def forbid_pending_decision(cls, value: ApprovalStatus) -> ApprovalStatus:
        if value == ApprovalStatus.PENDING:
            raise ValueError(
                "A recorded human approval decision must be approved, rejected, "
                "or further_investigation_requested (not pending)."
            )
        return value


class ModelUsageMetadata(BaseModel):
    """Actual recorded model, prompt, token, and tool usage metadata."""

    runtime_mode: Literal["live_llm", "deterministic_test_mode"]
    provider: str
    model_id: str
    model_version: str
    prompt_versions: dict[str, str] = Field(default_factory=dict)
    seed: Optional[int] = None
    configuration: dict[str, Any] = Field(default_factory=dict)
    input_tokens: Optional[int] = Field(default=None, ge=0)
    output_tokens: Optional[int] = Field(default=None, ge=0)
    total_tokens: Optional[int] = Field(default=None, ge=0)
    metrics_availability_notes: str = ""
    tool_call_total: int = Field(default=0, ge=0)
    external_services_queried: list[str] = Field(default_factory=list)
    investigation_duration_seconds: float = Field(default=0.0, ge=0.0)


class ApprovalPackage(BaseModel):
    """Complete Pydantic-validated Level 2 remediation approval package."""

    package_id: str = Field(default_factory=lambda: generate_id("PKG"))
    incident_id: str = Field(..., min_length=1)
    incident_summary: str = Field(..., min_length=1)
    detection_result: DetectionResult
    failure_domain: FailureDomain
    severity: SeverityLevel
    affected_components: list[str] = Field(default_factory=list)
    incident_timeline: list[TimelineEvent] = Field(default_factory=list)
    investigation_hypotheses: list[Hypothesis] = Field(default_factory=list)
    root_cause: str
    diagnosis_status: str = "inconclusive"
    causal_chain: list[CausalStep] = Field(default_factory=list)
    confidence: float = Field(..., ge=0.0, le=1.0)
    confidence_and_uncertainty_explanation: str = ""
    evidence_provenance_summary: dict[str, int] = Field(default_factory=dict)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    recommended_remediation: RemediationRecommendation
    risk_assessment: list[str] = Field(default_factory=list)
    risk_mitigations: list[str] = Field(default_factory=list)
    impact_assessment: list[str] = Field(default_factory=list)
    pre_change_validation: list[str] = Field(default_factory=list)
    post_change_validation: list[str] = Field(default_factory=list)
    validation_procedure: list[str] = Field(default_factory=list)
    rollback_considerations: list[str] = Field(default_factory=list)
    human_approval_status: ApprovalStatus = ApprovalStatus.PENDING
    approval_history: list[HumanApprovalDecision] = Field(default_factory=list)
    model_and_investigation_metadata: ModelUsageMetadata
    audit_report: AuditReport
    unavailable_sources: list[UnavailableSourceRecord] = Field(default_factory=list)
    investigation_trace_reference: Optional[str] = None
    package_sha256: str = ""
    advisory_only: Literal[True] = True
    generated_at: datetime = Field(default_factory=utc_now)

    def compute_canonical_hash(self) -> str:
        """Compute SHA-256 over immutable core package fields (excludes approval status/history)."""
        canonical = {
            "package_id": self.package_id,
            "incident_id": self.incident_id,
            "incident_summary": self.incident_summary,
            "failure_domain": self.failure_domain.value,
            "severity": self.severity.value,
            "root_cause": self.root_cause,
            "diagnosis_status": self.diagnosis_status,
            "supporting_evidence_ids": list(self.supporting_evidence_ids),
            "contradicting_evidence": list(self.contradicting_evidence),
            "missing_evidence": list(self.missing_evidence),
            "recommended_remediation": self.recommended_remediation.model_dump(mode="json"),
            "audit_report": self.audit_report.model_dump(mode="json"),
            "advisory_only": self.advisory_only,
        }
        raw = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()
