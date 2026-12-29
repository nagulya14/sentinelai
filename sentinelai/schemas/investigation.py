"""Investigation, diagnosis, audit-verification, and advisory remediation schemas."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field

from sentinelai.schemas.incident import FailureDomain, SeverityLevel, generate_id, utc_now


class DetectionResult(BaseModel):
    """Output of the Detection Agent."""

    is_genuine_incident: bool
    is_false_positive: bool
    verdict: Literal["genuine_incident", "false_alarm", "inconclusive"] = "genuine_incident"
    false_positive_reason: Optional[str] = None
    failure_domain: FailureDomain
    severity: SeverityLevel
    severity_criteria_applied: list[str] = Field(default_factory=list)
    confidence: float = Field(..., ge=0.0, le=1.0)
    rationale: str
    affected_components: list[str] = Field(default_factory=list)
    supporting_signal_notes: list[str] = Field(default_factory=list)
    uncertainty_notes: list[str] = Field(default_factory=list)


class HypothesisStatus(str, Enum):
    """Status of an investigation hypothesis after evidence evaluation."""

    OPEN = "open"
    SUPPORTED = "supported"
    WEAKLY_SUPPORTED = "weakly_supported"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


class Hypothesis(BaseModel):
    """Testable causal hypothesis tracked during an investigation."""

    hypothesis_id: str = Field(default_factory=lambda: generate_id("HYP"))
    title: str
    description: str
    failure_domain: FailureDomain = FailureDomain.UNKNOWN
    status: HypothesisStatus = HypothesisStatus.OPEN
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)
    required_evidence_hints: list[str] = Field(default_factory=list)
    evidence_to_support: list[str] = Field(default_factory=list)
    evidence_to_contradict: list[str] = Field(default_factory=list)
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    reasoning: str = ""


class TimelineEvent(BaseModel):
    """Chronological event reconstructed from retrieved evidence."""

    timestamp: Optional[datetime] = None
    timestamp_source: str = "evidence"
    component: str = "unknown"
    summary: str
    evidence_id: Optional[str] = None
    event_type: str = "observation"


class CausalStep(BaseModel):
    """Single link in an evidence-backed causal chain."""

    step_order: int = Field(..., ge=1)
    component: str
    mechanism: str
    effect: str
    evidence_ids: list[str] = Field(default_factory=list)


class AuditFindingSeverity(str, Enum):
    """Severity of an Evidence Auditor finding."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class ClaimAuditOutcome(str, Enum):
    """Independent verification verdict for a factual claim or overall audit."""

    VERIFIED = "VERIFIED"
    PARTIALLY_SUPPORTED = "PARTIALLY_SUPPORTED"
    UNSUPPORTED = "UNSUPPORTED"
    CONTRADICTED = "CONTRADICTED"
    INCONCLUSIVE = "INCONCLUSIVE"


class ClaimVerificationResult(BaseModel):
    """Claim-level independent verification produced by EvidenceAuditor."""

    claim_id: str
    claim_type: Literal["root_cause", "causal_step", "confirmed_finding", "hypothesis_assertion"]
    claim_text: str
    referenced_evidence_ids: list[str] = Field(default_factory=list)
    valid_evidence_ids: list[str] = Field(default_factory=list)
    invalid_evidence_ids: list[str] = Field(default_factory=list)
    stale_evidence_ids: list[str] = Field(default_factory=list)
    irrelevant_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)
    evidence_provenance_breakdown: dict[str, int] = Field(default_factory=dict)
    semantic_support_score: float = Field(default=0.0, ge=0.0, le=1.0)
    outcome: ClaimAuditOutcome
    rationale: str


class AuditFinding(BaseModel):
    """Specific claim verification result raised by the Evidence Auditor."""

    finding_id: str = Field(default_factory=lambda: generate_id("AUDF"))
    severity: AuditFindingSeverity
    claim_text: str
    referenced_evidence_ids: list[str] = Field(default_factory=list)
    issue: str
    action_taken: str


class AuditReport(BaseModel):
    """Evidence Auditor verification summary."""

    passed: bool
    overall_outcome: ClaimAuditOutcome = ClaimAuditOutcome.INCONCLUSIVE
    verified_claim_count: int = Field(default=0, ge=0)
    rejected_claim_count: int = Field(default=0, ge=0)
    contradiction_count: int = Field(default=0, ge=0)
    unreferenced_evidence_ids: list[str] = Field(default_factory=list)
    missing_or_invalid_evidence_ids: list[str] = Field(default_factory=list)
    stale_evidence_ids: list[str] = Field(default_factory=list)
    irrelevant_evidence_ids: list[str] = Field(default_factory=list)
    provenance_breakdown: dict[str, int] = Field(default_factory=dict)
    timestamp_anomalies: list[str] = Field(default_factory=list)
    claim_verifications: list[ClaimVerificationResult] = Field(default_factory=list)
    findings: list[AuditFinding] = Field(default_factory=list)
    model_reported_confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    audit_evidence_strength: Literal[
        "strong", "moderate", "weak", "insufficient", "contradicted"
    ] = "insufficient"
    diagnosis_status_before_audit: Optional[str] = None
    diagnosis_status_after_audit: Optional[str] = None
    downgrade_reasons: list[str] = Field(default_factory=list)
    causal_chain_consistent: bool = False
    confidence_disclaimer: str = (
        "Model-reported confidence is not a statistically calibrated probability. "
        "Rely on independent evidence-audit outcomes and traceable evidence IDs."
    )
    summary: str = ""
    audited_at: datetime = Field(default_factory=utc_now)


class DiagnosisResult(BaseModel):
    """Output of the Diagnosis Agent."""

    root_cause_summary: str
    diagnosis_status: Literal["confirmed", "probable", "inconclusive"] = "inconclusive"
    is_root_cause_confirmed: bool = False
    is_unknown: bool = False
    failure_domain: FailureDomain
    confidence: float = Field(..., ge=0.0, le=1.0)
    confidence_calibration_notes: str
    primary_hypothesis_id: Optional[str] = None
    affected_components: list[str] = Field(default_factory=list)
    causal_chain: list[CausalStep] = Field(default_factory=list)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    uncertainty_notes: list[str] = Field(default_factory=list)
    confirmed_findings: list[str] = Field(default_factory=list)
    probable_explanations: list[str] = Field(default_factory=list)
    unresolved_possibilities: list[str] = Field(default_factory=list)
    evidence_provenance_summary: dict[str, int] = Field(default_factory=dict)


class ObservableTraceStep(BaseModel):
    """Observable investigation step — never exposes private model chain-of-thought."""

    step_number: int = Field(..., ge=1)
    phase: str
    actor: str
    action: str
    summary: str
    evidence_ids_referenced: list[str] = Field(default_factory=list)
    hypothesis_ids_referenced: list[str] = Field(default_factory=list)
    connector_name: Optional[str] = None
    status: str = "completed"
    timestamp: datetime = Field(default_factory=utc_now)


class RemediationStep(BaseModel):
    """Single advisory remediation step — never executed by SentinelAI."""

    step_order: int = Field(..., ge=1)
    title: str
    description: str
    rationale: str = ""
    target_component: str = "affected_service"
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    owner_role: str = "On-Call SRE"
    estimated_duration: str = "TBD"
    requires_change_window: bool = False
    advisory_only: Literal[True] = True


class RemediationRecommendation(BaseModel):
    """Advisory-only remediation guidance produced by the Remediation Agent."""

    summary: str
    recommendation_basis: Literal[
        "confirmed_root_cause",
        "uncertain_or_probable_finding",
        "further_investigation_required",
    ] = "further_investigation_required"
    uncertainty_banner: Optional[str] = None
    affected_services: list[str] = Field(default_factory=list)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    steps: list[RemediationStep] = Field(default_factory=list)
    risk_assessment: list[str] = Field(default_factory=list)
    operational_risks: list[str] = Field(default_factory=list)
    security_risks: list[str] = Field(default_factory=list)
    risk_mitigations: list[str] = Field(default_factory=list)
    impact_assessment: list[str] = Field(default_factory=list)
    pre_change_validation: list[str] = Field(default_factory=list)
    post_change_validation: list[str] = Field(default_factory=list)
    validation_procedure: list[str] = Field(default_factory=list)
    rollback_considerations: list[str] = Field(default_factory=list)
    further_investigation_needed: list[str] = Field(default_factory=list)
    execution_prohibited_notice: str = (
        "SentinelAI is strictly an advisory system. It never executes remediation, "
        "modifies infrastructure, deploys code, or writes to investigated systems. "
        "Human approval records a governance decision only."
    )
