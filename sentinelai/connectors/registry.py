"""Read-only connector registry integrating ReadOnlyToolPolicy, SQLite, and Audit Trail."""

from __future__ import annotations

from typing import Optional

from sentinelai.connectors.base import (
    BaseEvidenceConnector,
    ConnectorQuery,
    ConnectorResult,
    ConnectorStatus,
)
from sentinelai.schemas import AuditEventType, EvidenceSourceType
from sentinelai.security import (
    ReadOnlyToolPolicy,
    ReadOnlyToolSpec,
    ReadOnlyViolationError,
    SecretMasker,
    ToolAccessMode,
)
from sentinelai.storage import SentinelDatabase


class ConnectorRegistry:
    """Central registry that guards, executes, persists, and audits connector calls."""

    def __init__(
        self,
        db: SentinelDatabase,
        policy: Optional[ReadOnlyToolPolicy] = None,
    ) -> None:
        self.db = db
        self.policy = policy or ReadOnlyToolPolicy()
        self._connectors: dict[str, BaseEvidenceConnector] = {}
        self._masker = SecretMasker()

    def register(self, connector: BaseEvidenceConnector) -> None:
        spec = ReadOnlyToolSpec(
            name=connector.name,
            description=connector.description,
            access_mode=ToolAccessMode.READ_ONLY,
            allowed_arg_keys=[
                "incident_id",
                "target",
                "parameters",
                "hypothesis_ids",
                "max_items",
                "is_test_fixture",
            ],
        )
        self.policy.register(spec)
        self._connectors[connector.name] = connector

    def list_connectors(self) -> list[str]:
        return sorted(self._connectors.keys())

    def invoke(
        self,
        connector_name: str,
        query: ConnectorQuery,
        *,
        actor: str = "connector_registry",
    ) -> ConnectorResult:
        try:
            self.policy.validate_invocation(connector_name, query.model_dump())
        except ReadOnlyViolationError as exc:
            masked_err = self._masker.mask_text(str(exc)).masked_text
            self.db.append_audit_event(
                incident_id=query.incident_id,
                event_type=AuditEventType.TOOL_INVOCATION_BLOCKED,
                actor=actor,
                summary=f"Blocked tool invocation '{connector_name}'",
                details={"connector_name": connector_name, "reason": masked_err},
            )
            return ConnectorResult(
                connector_name=connector_name,
                source_type=EvidenceSourceType.APPLICATION_LOGS,
                status=ConnectorStatus.BLOCKED,
                error_message=masked_err,
            )

        connector = self._connectors[connector_name]
        self.db.append_audit_event(
            incident_id=query.incident_id,
            event_type=AuditEventType.TOOL_INVOCATION_ALLOWED,
            actor=actor,
            summary=f"Invoking read-only connector '{connector_name}'",
            details={
                "connector_name": connector_name,
                "source_type": connector.source_type.value,
                "target": self._masker.mask_text(query.target).masked_text,
                "is_test_fixture": query.is_test_fixture,
            },
        )

        try:
            result = connector.collect(query)
        except ReadOnlyViolationError as exc:
            masked_err = self._masker.mask_text(str(exc)).masked_text
            self.db.append_audit_event(
                incident_id=query.incident_id,
                event_type=AuditEventType.TOOL_INVOCATION_BLOCKED,
                actor=actor,
                summary=f"Connector '{connector_name}' blocked by read-only guard",
                details={
                    "connector_name": connector_name,
                    "source_type": connector.source_type.value,
                    "reason": masked_err,
                },
            )
            return ConnectorResult(
                connector_name=connector_name,
                source_type=connector.source_type,
                status=ConnectorStatus.BLOCKED,
                error_message=masked_err,
            )
        except Exception as exc:
            masked_err = self._masker.mask_text(f"{type(exc).__name__}: {exc}").masked_text
            self.db.append_audit_event(
                incident_id=query.incident_id,
                event_type=AuditEventType.ORCHESTRATOR_ERROR,
                actor=actor,
                summary=f"Connector '{connector_name}' failed unexpectedly",
                details={
                    "connector_name": connector_name,
                    "source_type": connector.source_type.value,
                    "error": masked_err,
                },
            )
            return ConnectorResult(
                connector_name=connector_name,
                source_type=connector.source_type,
                status=ConnectorStatus.ERROR,
                error_message=masked_err,
            )

        # Persist all retrieved evidence items (append-only in SQLite)
        for item in result.evidence_items:
            self.db.save_evidence(item)
            self.db.append_audit_event(
                incident_id=query.incident_id,
                event_type=AuditEventType.EVIDENCE_COLLECTED,
                actor=connector_name,
                summary=f"Collected evidence {item.evidence_id} from {item.source.value}",
                details={
                    "evidence_id": item.evidence_id,
                    "source_identifier": self._masker.mask_text(item.source_identifier).masked_text,
                    "content_sha256": item.content_sha256,
                    "provenance": item.metadata.get("evidence_provenance"),
                    "redactions_applied": item.redactions_applied,
                },
            )
            if item.prompt_injection_flagged:
                self.db.append_audit_event(
                    incident_id=query.incident_id,
                    event_type=AuditEventType.PROMPT_INJECTION_DETECTED,
                    actor=connector_name,
                    summary=f"Prompt-injection pattern detected in evidence {item.evidence_id}",
                    details={
                        "evidence_id": item.evidence_id,
                        "patterns": item.metadata.get("prompt_injection_patterns", []),
                    },
                )

        # Persist all unavailable sources honestly
        for unavail in result.unavailable_sources:
            self.db.save_unavailable_source(query.incident_id, unavail)
            self.db.append_audit_event(
                incident_id=query.incident_id,
                event_type=AuditEventType.SOURCE_UNAVAILABLE,
                actor=connector_name,
                summary=f"Source unavailable: {unavail.source_identifier}",
                details={
                    "source": unavail.source.value,
                    "reason": unavail.reason,
                    "diagnostic_impact": unavail.diagnostic_impact,
                },
            )

        return result
