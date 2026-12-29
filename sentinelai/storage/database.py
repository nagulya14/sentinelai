"""Persistent SQLite storage with layered append-only audit & approval controls.

Security note on immutability:
SQLite BEFORE UPDATE / BEFORE DELETE triggers are ONE defense layer against
accidental or application-level mutation. They do NOT prevent out-of-band
tampering by someone with direct filesystem write access to the SQLite file.
To detect out-of-band tampering, every audit event is additionally linked via
a SHA-256 hash chain verifiable with `verify_audit_chain()`.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from sentinelai.schemas.approval import ApprovalStatus, HumanApprovalDecision
from sentinelai.schemas.audit import AuditEvent, AuditEventType
from sentinelai.schemas.evidence import (
    EvidenceItem,
    EvidenceSourceType,
    SourceReliability,
    UnavailableSourceRecord,
)
from sentinelai.schemas.incident import IncidentSignal, IncidentStatus, generate_id, utc_now
from sentinelai.security.masking import SecretMasker

GENESIS_HASH = "GENESIS"


class SentinelDatabase:
    """SQLite persistence layer for SentinelAI investigations and audit trails."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._masker = SecretMasker()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    source_system TEXT NOT NULL,
                    input_channel TEXT NOT NULL,
                    status TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    observed_at TEXT,
                    received_at TEXT NOT NULL,
                    raw_payload_json TEXT NOT NULL,
                    affected_service_hints_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    uploaded_file_paths_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS evidence_items (
                    evidence_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    source_identifier TEXT NOT NULL,
                    retrieval_timestamp TEXT NOT NULL,
                    original_timestamp TEXT,
                    masked_content TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    associated_hypothesis_ids_json TEXT NOT NULL,
                    source_reliability TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    prompt_injection_flagged INTEGER NOT NULL DEFAULT 0,
                    redactions_applied INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
                );

                CREATE TABLE IF NOT EXISTS unavailable_sources (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    source_identifier TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    checked_at TEXT NOT NULL,
                    diagnostic_impact TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
                );

                CREATE TABLE IF NOT EXISTS investigations (
                    incident_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    detection_json TEXT,
                    hypotheses_json TEXT,
                    timeline_json TEXT,
                    diagnosis_json TEXT,
                    audit_report_json TEXT,
                    remediation_json TEXT,
                    approval_package_json TEXT,
                    usage_metadata_json TEXT,
                    evidence_graph_json TEXT,
                    reasoning_trace_json TEXT,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
                );

                CREATE TABLE IF NOT EXISTS approval_decisions (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    decision_id TEXT UNIQUE NOT NULL,
                    incident_id TEXT NOT NULL,
                    package_id TEXT NOT NULL,
                    decision TEXT NOT NULL CHECK(
                        decision IN ('approved', 'rejected', 'further_investigation_requested')
                    ),
                    reviewer_id TEXT NOT NULL,
                    reviewer_role TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    decided_at TEXT NOT NULL,
                    execution_authorized INTEGER NOT NULL CHECK(execution_authorized = 0),
                    FOREIGN KEY (incident_id) REFERENCES incidents(incident_id)
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    incident_id TEXT,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    prev_event_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );

                CREATE TRIGGER IF NOT EXISTS prevent_audit_events_update
                BEFORE UPDATE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'Append-only table: UPDATE prohibited on audit_events');
                END;

                CREATE TRIGGER IF NOT EXISTS prevent_audit_events_delete
                BEFORE DELETE ON audit_events
                BEGIN
                    SELECT RAISE(ABORT, 'Append-only table: DELETE prohibited on audit_events');
                END;

                CREATE TRIGGER IF NOT EXISTS prevent_approval_decisions_update
                BEFORE UPDATE ON approval_decisions
                BEGIN
                    SELECT RAISE(ABORT, 'Append-only table: UPDATE prohibited on approval_decisions');
                END;

                CREATE TRIGGER IF NOT EXISTS prevent_approval_decisions_delete
                BEFORE DELETE ON approval_decisions
                BEGIN
                    SELECT RAISE(ABORT, 'Append-only table: DELETE prohibited on approval_decisions');
                END;

                CREATE TRIGGER IF NOT EXISTS prevent_evidence_items_update
                BEFORE UPDATE ON evidence_items
                BEGIN
                    SELECT RAISE(ABORT, 'Append-only table: UPDATE prohibited on evidence_items');
                END;

                CREATE TRIGGER IF NOT EXISTS prevent_evidence_items_delete
                BEFORE DELETE ON evidence_items
                BEGIN
                    SELECT RAISE(ABORT, 'Append-only table: DELETE prohibited on evidence_items');
                END;
                """
            )
            # Safe migration for existing Phase 1/2 SQLite databases missing reasoning_trace_json
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(investigations)").fetchall()
            }
            if "reasoning_trace_json" not in cols:
                conn.execute("ALTER TABLE investigations ADD COLUMN reasoning_trace_json TEXT")

    @staticmethod
    def _compute_event_hash(
        prev_event_hash: str,
        event_id: str,
        incident_id: Optional[str],
        event_type: str,
        actor: str,
        summary: str,
        details_json: str,
        created_at: str,
    ) -> str:
        payload = json.dumps(
            {
                "prev_event_hash": prev_event_hash,
                "event_id": event_id,
                "incident_id": incident_id,
                "event_type": event_type,
                "actor": actor,
                "summary": summary,
                "details_json": details_json,
                "created_at": created_at,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def save_incident(
        self,
        signal: IncidentSignal,
        status: IncidentStatus = IncidentStatus.RECEIVED,
    ) -> None:
        raw_payload_masked, _, _ = self._masker.mask_object(signal.raw_payload)
        metadata_masked, _, _ = self._masker.mask_object(signal.metadata)
        desc_masked = self._masker.mask_text(signal.description).masked_text
        title_masked = self._masker.mask_text(signal.title).masked_text

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, title, description, source_system, input_channel,
                    status, environment, observed_at, received_at,
                    raw_payload_json, affected_service_hints_json,
                    metadata_json, uploaded_file_paths_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    signal.incident_id,
                    title_masked,
                    desc_masked,
                    signal.source_system,
                    signal.input_channel.value,
                    status.value,
                    signal.environment,
                    signal.observed_at.isoformat() if signal.observed_at else None,
                    signal.received_at.isoformat(),
                    json.dumps(raw_payload_masked, sort_keys=True),
                    json.dumps(signal.affected_service_hints),
                    json.dumps(metadata_masked, sort_keys=True),
                    json.dumps(signal.uploaded_file_paths),
                ),
            )

    def update_incident_status(self, incident_id: str, status: IncidentStatus) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE incidents SET status = ? WHERE incident_id = ?",
                (status.value, incident_id),
            )

    def get_incident(self, incident_id: str) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        if row is None:
            return None
        return self._row_to_incident_dict(row)

    def list_incidents(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents ORDER BY received_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_incident_dict(row) for row in rows]

    @staticmethod
    def _row_to_incident_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "incident_id": row["incident_id"],
            "title": row["title"],
            "description": row["description"],
            "source_system": row["source_system"],
            "input_channel": row["input_channel"],
            "status": row["status"],
            "environment": row["environment"],
            "observed_at": row["observed_at"],
            "received_at": row["received_at"],
            "raw_payload": json.loads(row["raw_payload_json"]),
            "affected_service_hints": json.loads(row["affected_service_hints_json"]),
            "metadata": json.loads(row["metadata_json"]),
            "uploaded_file_paths": json.loads(row["uploaded_file_paths_json"]),
        }

    def save_evidence(self, item: EvidenceItem) -> None:
        masked_meta, meta_redactions, _ = self._masker.mask_object(item.metadata)
        mask_res = self._masker.mask_text(item.masked_content)
        total_redactions = item.redactions_applied + mask_res.redactions_applied + meta_redactions
        content_hash = hashlib.sha256(mask_res.masked_text.encode("utf-8")).hexdigest()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, incident_id, source, source_identifier,
                    retrieval_timestamp, original_timestamp, masked_content,
                    metadata_json, associated_hypothesis_ids_json,
                    source_reliability, content_sha256,
                    prompt_injection_flagged, redactions_applied
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.evidence_id,
                    item.associated_incident_id,
                    item.source.value,
                    item.source_identifier,
                    item.retrieval_timestamp.isoformat(),
                    item.original_timestamp.isoformat() if item.original_timestamp else None,
                    mask_res.masked_text,
                    json.dumps(masked_meta, sort_keys=True),
                    json.dumps(item.associated_hypothesis_ids),
                    item.source_reliability.value,
                    content_hash,
                    int(item.prompt_injection_flagged),
                    total_redactions,
                ),
            )

    def get_evidence_item(self, evidence_id: str) -> Optional[EvidenceItem]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM evidence_items WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
        if row is None:
            return None
        return EvidenceItem(
            evidence_id=row["evidence_id"],
            associated_incident_id=row["incident_id"],
            source=EvidenceSourceType(row["source"]),
            source_identifier=row["source_identifier"],
            retrieval_timestamp=datetime.fromisoformat(row["retrieval_timestamp"]),
            original_timestamp=(
                datetime.fromisoformat(row["original_timestamp"])
                if row["original_timestamp"]
                else None
            ),
            masked_content=row["masked_content"],
            metadata=json.loads(row["metadata_json"]),
            associated_hypothesis_ids=json.loads(row["associated_hypothesis_ids_json"]),
            source_reliability=SourceReliability(row["source_reliability"]),
            content_sha256=row["content_sha256"],
            prompt_injection_flagged=bool(row["prompt_injection_flagged"]),
            redactions_applied=row["redactions_applied"],
        )

    def get_evidence_for_incident(self, incident_id: str) -> list[EvidenceItem]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_items WHERE incident_id = ? ORDER BY retrieval_timestamp ASC",
                (incident_id,),
            ).fetchall()
        items: list[EvidenceItem] = []
        for row in rows:
            items.append(
                EvidenceItem(
                    evidence_id=row["evidence_id"],
                    associated_incident_id=row["incident_id"],
                    source=EvidenceSourceType(row["source"]),
                    source_identifier=row["source_identifier"],
                    retrieval_timestamp=datetime.fromisoformat(row["retrieval_timestamp"]),
                    original_timestamp=(
                        datetime.fromisoformat(row["original_timestamp"])
                        if row["original_timestamp"]
                        else None
                    ),
                    masked_content=row["masked_content"],
                    metadata=json.loads(row["metadata_json"]),
                    associated_hypothesis_ids=json.loads(row["associated_hypothesis_ids_json"]),
                    source_reliability=SourceReliability(row["source_reliability"]),
                    content_sha256=row["content_sha256"],
                    prompt_injection_flagged=bool(row["prompt_injection_flagged"]),
                    redactions_applied=row["redactions_applied"],
                )
            )
        return items

    def save_unavailable_source(
        self,
        incident_id: str,
        record: UnavailableSourceRecord,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO unavailable_sources (
                    incident_id, source, source_identifier, reason, checked_at, diagnostic_impact
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    incident_id,
                    record.source.value,
                    record.source_identifier,
                    record.reason,
                    record.checked_at.isoformat(),
                    record.diagnostic_impact,
                ),
            )

    def get_unavailable_sources(self, incident_id: str) -> list[UnavailableSourceRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM unavailable_sources WHERE incident_id = ? ORDER BY id ASC",
                (incident_id,),
            ).fetchall()
        return [
            UnavailableSourceRecord(
                source=EvidenceSourceType(row["source"]),
                source_identifier=row["source_identifier"],
                reason=row["reason"],
                checked_at=datetime.fromisoformat(row["checked_at"]),
                diagnostic_impact=row["diagnostic_impact"],
            )
            for row in rows
        ]

    def save_investigation_state(
        self,
        incident_id: str,
        status: IncidentStatus,
        *,
        detection: Optional[dict[str, Any]] = None,
        hypotheses: Optional[list[dict[str, Any]]] = None,
        timeline: Optional[list[dict[str, Any]]] = None,
        diagnosis: Optional[dict[str, Any]] = None,
        audit_report: Optional[dict[str, Any]] = None,
        remediation: Optional[dict[str, Any]] = None,
        approval_package: Optional[dict[str, Any]] = None,
        usage_metadata: Optional[dict[str, Any]] = None,
        evidence_graph: Optional[dict[str, Any]] = None,
        reasoning_trace: Optional[list[dict[str, Any]]] = None,
    ) -> None:
        updated_at = utc_now().isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO investigations (
                    incident_id, status, detection_json, hypotheses_json, timeline_json,
                    diagnosis_json, audit_report_json, remediation_json,
                    approval_package_json, usage_metadata_json, evidence_graph_json,
                    reasoning_trace_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    status = excluded.status,
                    detection_json = COALESCE(excluded.detection_json, investigations.detection_json),
                    hypotheses_json = COALESCE(excluded.hypotheses_json, investigations.hypotheses_json),
                    timeline_json = COALESCE(excluded.timeline_json, investigations.timeline_json),
                    diagnosis_json = COALESCE(excluded.diagnosis_json, investigations.diagnosis_json),
                    audit_report_json = COALESCE(excluded.audit_report_json, investigations.audit_report_json),
                    remediation_json = COALESCE(excluded.remediation_json, investigations.remediation_json),
                    approval_package_json = COALESCE(excluded.approval_package_json, investigations.approval_package_json),
                    usage_metadata_json = COALESCE(excluded.usage_metadata_json, investigations.usage_metadata_json),
                    evidence_graph_json = COALESCE(excluded.evidence_graph_json, investigations.evidence_graph_json),
                    reasoning_trace_json = COALESCE(excluded.reasoning_trace_json, investigations.reasoning_trace_json),
                    updated_at = excluded.updated_at
                """,
                (
                    incident_id,
                    status.value,
                    json.dumps(detection, sort_keys=True) if detection is not None else None,
                    json.dumps(hypotheses, sort_keys=True) if hypotheses is not None else None,
                    json.dumps(timeline, sort_keys=True) if timeline is not None else None,
                    json.dumps(diagnosis, sort_keys=True) if diagnosis is not None else None,
                    json.dumps(audit_report, sort_keys=True) if audit_report is not None else None,
                    json.dumps(remediation, sort_keys=True) if remediation is not None else None,
                    json.dumps(approval_package, sort_keys=True) if approval_package is not None else None,
                    json.dumps(usage_metadata, sort_keys=True) if usage_metadata is not None else None,
                    json.dumps(evidence_graph, sort_keys=True) if evidence_graph is not None else None,
                    json.dumps(reasoning_trace, sort_keys=True) if reasoning_trace is not None else None,
                    updated_at,
                ),
            )
            conn.execute(
                "UPDATE incidents SET status = ? WHERE incident_id = ?",
                (status.value, incident_id),
            )

    def get_investigation_state(self, incident_id: str) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM investigations WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "incident_id": row["incident_id"],
            "status": row["status"],
            "detection": json.loads(row["detection_json"]) if row["detection_json"] else None,
            "hypotheses": json.loads(row["hypotheses_json"]) if row["hypotheses_json"] else None,
            "timeline": json.loads(row["timeline_json"]) if row["timeline_json"] else None,
            "diagnosis": json.loads(row["diagnosis_json"]) if row["diagnosis_json"] else None,
            "audit_report": json.loads(row["audit_report_json"]) if row["audit_report_json"] else None,
            "remediation": json.loads(row["remediation_json"]) if row["remediation_json"] else None,
            "approval_package": (
                json.loads(row["approval_package_json"]) if row["approval_package_json"] else None
            ),
            "usage_metadata": (
                json.loads(row["usage_metadata_json"]) if row["usage_metadata_json"] else None
            ),
            "evidence_graph": (
                json.loads(row["evidence_graph_json"]) if row["evidence_graph_json"] else None
            ),
            "reasoning_trace": (
                json.loads(row["reasoning_trace_json"]) if row["reasoning_trace_json"] else None
            ),
            "updated_at": row["updated_at"],
        }

    def record_approval_decision(self, decision: HumanApprovalDecision) -> None:
        """Append a human governance decision. NEVER authorizes remediation execution."""
        if decision.execution_authorized is not False:
            raise ValueError("Human approval decisions can never authorize execution.")
        if decision.decision == ApprovalStatus.PENDING:
            raise ValueError("Decision must be approved, rejected, or further_investigation_requested.")

        masked_rationale = self._masker.mask_text(decision.rationale).masked_text
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO approval_decisions (
                    decision_id, incident_id, package_id, decision,
                    reviewer_id, reviewer_role, rationale, decided_at, execution_authorized
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    decision.decision_id,
                    decision.incident_id,
                    decision.package_id,
                    decision.decision.value,
                    decision.reviewer_id,
                    decision.reviewer_role,
                    masked_rationale,
                    decision.decided_at.isoformat(),
                ),
            )

    def get_approval_decisions(self, incident_id: str) -> list[HumanApprovalDecision]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM approval_decisions WHERE incident_id = ? ORDER BY seq ASC",
                (incident_id,),
            ).fetchall()
        return [
            HumanApprovalDecision(
                decision_id=row["decision_id"],
                incident_id=row["incident_id"],
                package_id=row["package_id"],
                decision=ApprovalStatus(row["decision"]),
                reviewer_id=row["reviewer_id"],
                reviewer_role=row["reviewer_role"],
                rationale=row["rationale"],
                decided_at=datetime.fromisoformat(row["decided_at"]),
                execution_authorized=False,
            )
            for row in rows
        ]

    def append_audit_event(
        self,
        incident_id: Optional[str],
        event_type: AuditEventType,
        actor: str,
        summary: str,
        details: Optional[dict[str, Any]] = None,
    ) -> AuditEvent:
        """Append a secret-masked, SHA-256 hash-chained audit event."""
        event_id = generate_id("AUD")
        created_at = utc_now()
        created_at_iso = created_at.isoformat()
        masked_summary = self._masker.mask_text(summary).masked_text
        masked_details, _, _ = self._masker.mask_object(details or {})
        details_json = json.dumps(masked_details, sort_keys=True, separators=(",", ":"))

        with self._connect() as conn:
            last_row = conn.execute(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last_row["event_hash"] if last_row else GENESIS_HASH
            event_hash = self._compute_event_hash(
                prev_event_hash=prev_hash,
                event_id=event_id,
                incident_id=incident_id,
                event_type=event_type.value,
                actor=actor,
                summary=masked_summary,
                details_json=details_json,
                created_at=created_at_iso,
            )
            cursor = conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, incident_id, event_type, actor, summary,
                    details_json, created_at, prev_event_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    incident_id,
                    event_type.value,
                    actor,
                    masked_summary,
                    details_json,
                    created_at_iso,
                    prev_hash,
                    event_hash,
                ),
            )
            seq = cursor.lastrowid

        return AuditEvent(
            seq=seq,
            event_id=event_id,
            incident_id=incident_id,
            event_type=event_type,
            actor=actor,
            summary=masked_summary,
            details=masked_details,
            created_at=created_at,
            prev_event_hash=prev_hash,
            event_hash=event_hash,
        )

    def get_audit_events(self, incident_id: Optional[str] = None) -> list[AuditEvent]:
        with self._connect() as conn:
            if incident_id is not None:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE incident_id = ? ORDER BY seq ASC",
                    (incident_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY seq ASC"
                ).fetchall()
        return [
            AuditEvent(
                seq=row["seq"],
                event_id=row["event_id"],
                incident_id=row["incident_id"],
                event_type=AuditEventType(row["event_type"]),
                actor=row["actor"],
                summary=row["summary"],
                details=json.loads(row["details_json"]),
                created_at=datetime.fromisoformat(row["created_at"]),
                prev_event_hash=row["prev_event_hash"],
                event_hash=row["event_hash"],
            )
            for row in rows
        ]

    def verify_audit_chain(self) -> tuple[bool, list[str]]:
        """Verify SHA-256 hash chain integrity across all audit_events."""
        issues: list[str] = []
        expected_prev = GENESIS_HASH

        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()

        for row in rows:
            if row["prev_event_hash"] != expected_prev:
                issues.append(
                    f"Chain break at seq={row['seq']} event_id={row['event_id']}: "
                    f"expected prev_event_hash={expected_prev}, got {row['prev_event_hash']}."
                )
            recomputed = self._compute_event_hash(
                prev_event_hash=row["prev_event_hash"],
                event_id=row["event_id"],
                incident_id=row["incident_id"],
                event_type=row["event_type"],
                actor=row["actor"],
                summary=row["summary"],
                details_json=row["details_json"],
                created_at=row["created_at"],
            )
            if row["event_hash"] != recomputed:
                issues.append(
                    f"Hash mismatch at seq={row['seq']} event_id={row['event_id']}: "
                    f"stored={row['event_hash']}, recomputed={recomputed}."
                )
            expected_prev = row["event_hash"]

        return (len(issues) == 0, issues)
