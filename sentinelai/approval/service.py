"""Mandatory human approval gate service (strictly governance — zero execution)."""

from __future__ import annotations

import hmac
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field

from sentinelai.config import Settings
from sentinelai.schemas import (
    ApprovalPackage,
    ApprovalStatus,
    AuditEventType,
    ClaimAuditOutcome,
    HumanApprovalDecision,
    IncidentStatus,
)
from sentinelai.security import SecretMasker
from sentinelai.storage import SentinelDatabase


class ApprovalAuthError(PermissionError):
    """Raised when local approval authentication fails or is unconfigured."""


class ApprovalConfigError(ApprovalAuthError):
    """Raised when SENTINEL_APPROVAL_AUTH_TOKEN is not configured (fail-closed)."""


class ApprovalWorkflowError(ValueError):
    """Raised when an approval decision cannot be recorded for the target incident."""


class ApprovalIntegrityError(ApprovalWorkflowError):
    """Raised when an approval package hash fails integrity verification."""


class ApprovalDecisionAction(str, Enum):
    """Supported mandatory human approval actions."""

    APPROVE = "APPROVE"
    REJECT = "REJECT"
    REQUEST_FURTHER_INVESTIGATION = "REQUEST_FURTHER_INVESTIGATION"


_ACTION_TO_STATUS: dict[ApprovalDecisionAction, tuple[ApprovalStatus, IncidentStatus]] = {
    ApprovalDecisionAction.APPROVE: (ApprovalStatus.APPROVED, IncidentStatus.APPROVED),
    ApprovalDecisionAction.REJECT: (ApprovalStatus.REJECTED, IncidentStatus.REJECTED),
    ApprovalDecisionAction.REQUEST_FURTHER_INVESTIGATION: (
        ApprovalStatus.FURTHER_INVESTIGATION_REQUESTED,
        IncidentStatus.FURTHER_INVESTIGATION_REQUESTED,
    ),
}


class ApprovalSubmissionRequest(BaseModel):
    """Authenticated human decision submission payload."""

    decision: ApprovalDecisionAction
    reviewer_id: str = Field(..., min_length=1, max_length=120)
    reviewer_role: str = Field(default="human_engineer", min_length=1, max_length=80)
    comment: str = Field(default="", max_length=2000)
    expected_package_sha256: Optional[str] = None


class HumanApprovalService:
    """Authenticates and records append-only human approval decisions.

    NEVER interprets APPROVE as authorization to execute remediation.
    """

    def __init__(self, db: SentinelDatabase, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self._masker = SecretMasker()

    def authenticate(self, provided_token: Optional[str]) -> None:
        if (
            self.settings.approval_auth_token is None
            or not self.settings.approval_auth_token.get_secret_value().strip()
        ):
            raise ApprovalConfigError(
                "Approval authentication is not configured (SENTINEL_APPROVAL_AUTH_TOKEN missing); failing closed."
            )
        expected = self.settings.approval_auth_token.get_secret_value().strip()
        candidate = (provided_token or "").strip()
        if not candidate or not hmac.compare_digest(candidate, expected):
            raise ApprovalAuthError("Invalid or missing approval authentication token.")

    def record_decision(
        self,
        incident_id: str,
        request: ApprovalSubmissionRequest,
        *,
        provided_token: Optional[str],
    ) -> HumanApprovalDecision:
        self.authenticate(provided_token)

        reviewer_role = request.reviewer_role.strip()
        reviewer_id = request.reviewer_id.strip()

        # Reviewer role & optional reviewer ID allowlist enforcement
        if reviewer_role not in self.settings.allowed_approval_roles:
            self.db.append_audit_event(
                incident_id=incident_id,
                event_type=AuditEventType.SECURITY_VIOLATION,
                actor=f"approval_gate:{reviewer_id}",
                summary=f"Unauthorized reviewer role rejected: '{reviewer_role}'",
                details={"reviewer_role": reviewer_role},
            )
            raise ApprovalConfigError(
                f"Reviewer role '{reviewer_role}' is not authorized to record approval decisions."
            )
        if (
            self.settings.allowed_approval_reviewers
            and reviewer_id not in self.settings.allowed_approval_reviewers
        ):
            self.db.append_audit_event(
                incident_id=incident_id,
                event_type=AuditEventType.SECURITY_VIOLATION,
                actor=f"approval_gate:{reviewer_id}",
                summary="Unauthorized reviewer ID rejected",
                details={"reviewer_id": self._masker.mask_text(reviewer_id).masked_text},
            )
            raise ApprovalConfigError(
                "Reviewer ID is not in the configured approval reviewer allowlist."
            )

        inv_state = self.db.get_investigation_state(incident_id)
        if inv_state is None or not inv_state.get("approval_package"):
            raise ApprovalWorkflowError(
                f"No approval package exists for incident '{incident_id}'."
            )

        current_inc_status = str(inv_state.get("status", ""))
        allowed_review_states = {
            IncidentStatus.AWAITING_APPROVAL.value,
            IncidentStatus.APPROVED.value,
            IncidentStatus.REJECTED.value,
            IncidentStatus.FURTHER_INVESTIGATION_REQUESTED.value,
        }
        if current_inc_status not in allowed_review_states:
            raise ApprovalWorkflowError(
                f"Incident '{incident_id}' in state '{current_inc_status}' is not eligible for human approval."
            )

        package = ApprovalPackage.model_validate(inv_state["approval_package"])
        actual_hash = package.compute_canonical_hash()
        if package.package_sha256 and package.package_sha256 != actual_hash:
            self.db.append_audit_event(
                incident_id=incident_id,
                event_type=AuditEventType.SECURITY_VIOLATION,
                actor=f"approval_gate:{reviewer_id}",
                summary="Approval package SHA-256 tamper detected",
                details={
                    "package_id": package.package_id,
                    "stored_sha256": package.package_sha256,
                    "computed_sha256": actual_hash,
                },
            )
            raise ApprovalIntegrityError(
                "Approval package integrity check failed (hash mismatch)."
            )
        if request.expected_package_sha256 and request.expected_package_sha256.strip() != actual_hash:
            self.db.append_audit_event(
                incident_id=incident_id,
                event_type=AuditEventType.SECURITY_VIOLATION,
                actor=f"approval_gate:{reviewer_id}",
                summary="Caller expected_package_sha256 mismatch",
                details={"package_id": package.package_id},
            )
            raise ApprovalIntegrityError(
                "Provided expected_package_sha256 does not match stored approval package."
            )

        approval_status, incident_status = _ACTION_TO_STATUS[request.decision]

        # Prevent APPROVE on UNSUPPORTED or CONTRADICTED audited diagnoses
        if (
            request.decision == ApprovalDecisionAction.APPROVE
            and package.audit_report.overall_outcome
            in {ClaimAuditOutcome.UNSUPPORTED, ClaimAuditOutcome.CONTRADICTED}
        ):
            raise ApprovalWorkflowError(
                f"Cannot APPROVE a package with audit outcome '{package.audit_report.overall_outcome.value}'. "
                "Use REJECT or REQUEST_FURTHER_INVESTIGATION."
            )

        # Reject duplicate consecutive decision by the same reviewer on the same package
        existing_history = self.db.get_approval_decisions(incident_id)
        if existing_history:
            last_dec = existing_history[-1]
            if (
                last_dec.package_id == package.package_id
                and last_dec.reviewer_id == reviewer_id
                and last_dec.decision == approval_status
            ):
                raise ApprovalWorkflowError(
                    "Duplicate consecutive decision by the same reviewer for this package."
                )

        masked_comment = self._masker.mask_text(request.comment.strip()).masked_text
        masked_reviewer = self._masker.mask_text(reviewer_id).masked_text

        decision = HumanApprovalDecision(
            incident_id=incident_id,
            package_id=package.package_id,
            decision=approval_status,
            reviewer_id=masked_reviewer,
            reviewer_role=reviewer_role,
            rationale=masked_comment,
            execution_authorized=False,
        )
        # Append-only decision table write
        self.db.record_approval_decision(decision)

        # Keep package snapshot in sync with full append-only decision history
        history = self.db.get_approval_decisions(incident_id)
        package.human_approval_status = approval_status
        package.approval_history = history
        self.db.save_investigation_state(
            incident_id,
            incident_status,
            approval_package=package.model_dump(mode="json"),
        )

        self.db.append_audit_event(
            incident_id=incident_id,
            event_type=AuditEventType.APPROVAL_DECISION_RECORDED,
            actor=f"human:{masked_reviewer}",
            summary=(
                f"Human approval decision '{request.decision.value}' recorded "
                f"(execution_authorized=False)"
            ),
            details={
                "decision_id": decision.decision_id,
                "package_id": package.package_id,
                "package_sha256": actual_hash,
                "decision": approval_status.value,
                "reviewer_id": masked_reviewer,
                "reviewer_role": decision.reviewer_role,
                "execution_authorized": False,
            },
        )
        return decision
