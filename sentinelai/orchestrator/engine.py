"""Central deterministic state-machine orchestrator for SentinelAI investigations.

Coordinates:
  INGESTED/RECEIVED -> DETECTING -> INVESTIGATING -> DIAGNOSING
                    -> COMPLETED / INCONCLUSIVE / FALSE_POSITIVE / FAILED

Enforces legal state transitions, model-call/retry/runtime limits, read-only tool
routing through ConnectorRegistry, honest token/usage aggregation, observable-only
traces, and append-only audit logging.
"""

from __future__ import annotations

import time
from typing import Any, Optional, Type

from pydantic import BaseModel, Field

from sentinelai.agents import (
    PROMPT_VERSIONS,
    DetectionAgent,
    DiagnosisAgent,
    EvidenceAuditor,
    InvestigationAgent,
    InvestigationOutput,
    RemediationAgent,
)
from sentinelai.config import Settings
from sentinelai.connectors import ConnectorRegistry
from sentinelai.llm import (
    BaseLLMProvider,
    LLMCallRecord,
    LLMCallRequest,
    LLMProviderError,
    LLMStructuredResponse,
    create_llm_provider,
)
from sentinelai.reporting import ApprovalPackageBuilder, ExportedArtifacts
from sentinelai.schemas import (
    ApprovalPackage,
    AuditEventType,
    AuditReport,
    ClaimAuditOutcome,
    DetectionResult,
    DiagnosisResult,
    IncidentSignal,
    IncidentStatus,
    ModelUsageMetadata,
    ObservableTraceStep,
    RemediationRecommendation,
)
from sentinelai.security import SecretMasker
from sentinelai.storage import SentinelDatabase


class InvalidStateTransitionError(RuntimeError):
    """Raised when an illegal orchestrator state transition is attempted."""


class CriticalSecurityViolationError(PermissionError):
    """Raised when orchestration halts due to a critical security policy violation."""


LEGAL_TRANSITIONS: dict[IncidentStatus, frozenset[IncidentStatus]] = {
    IncidentStatus.RECEIVED: frozenset({IncidentStatus.DETECTING, IncidentStatus.FAILED}),
    IncidentStatus.INGESTED: frozenset({IncidentStatus.DETECTING, IncidentStatus.FAILED}),
    IncidentStatus.DETECTING: frozenset(
        {
            IncidentStatus.INVESTIGATING,
            IncidentStatus.FALSE_POSITIVE,
            IncidentStatus.INCONCLUSIVE,
            IncidentStatus.FAILED,
        }
    ),
    IncidentStatus.INVESTIGATING: frozenset(
        {
            IncidentStatus.DIAGNOSING,
            IncidentStatus.INCONCLUSIVE,
            IncidentStatus.FAILED,
        }
    ),
    IncidentStatus.DIAGNOSING: frozenset(
        {
            IncidentStatus.AUDITING,
            IncidentStatus.FAILED,
        }
    ),
    IncidentStatus.AUDITING: frozenset(
        {
            IncidentStatus.COMPLETED,
            IncidentStatus.INCONCLUSIVE,
            IncidentStatus.REMEDIATING,
            IncidentStatus.FAILED,
        }
    ),
    IncidentStatus.REMEDIATING: frozenset(
        {
            IncidentStatus.AWAITING_APPROVAL,
            IncidentStatus.FAILED,
        }
    ),
    IncidentStatus.AWAITING_APPROVAL: frozenset(
        {
            IncidentStatus.APPROVED,
            IncidentStatus.REJECTED,
            IncidentStatus.FURTHER_INVESTIGATION_REQUESTED,
        }
    ),
    IncidentStatus.FALSE_POSITIVE: frozenset(),
    IncidentStatus.COMPLETED: frozenset(),
    IncidentStatus.INCONCLUSIVE: frozenset(),
    IncidentStatus.FAILED: frozenset(),
}


class InvestigationLimits(BaseModel):
    """Configurable hard bounds preventing runaway investigations and loops."""

    max_steps: int = Field(default=12, ge=1)
    max_connector_calls: int = Field(default=25, ge=0)
    max_evidence_records: int = Field(default=100, ge=0)
    max_runtime_seconds: float = Field(default=60.0, gt=0.0)
    max_model_calls: int = Field(default=12, ge=1)
    max_retries: int = Field(default=2, ge=0)

    @classmethod
    def from_settings(cls, settings: Settings) -> InvestigationLimits:
        return cls(
            max_steps=settings.max_investigation_steps,
            max_connector_calls=settings.max_tool_calls_per_investigation,
            max_evidence_records=settings.max_evidence_records_per_investigation,
            max_runtime_seconds=settings.max_investigation_runtime_seconds,
            max_model_calls=settings.max_model_calls_per_investigation,
            max_retries=settings.agent_max_retries,
        )


class OrchestrationResult(BaseModel):
    """Complete persisted outcome of a single orchestrated investigation run."""

    incident_id: str
    final_status: IncidentStatus
    state_history: list[str] = Field(default_factory=list)
    detection: Optional[DetectionResult] = None
    investigation: Optional[InvestigationOutput] = None
    diagnosis: Optional[DiagnosisResult] = None
    audit_report: Optional[AuditReport] = None
    remediation: Optional[RemediationRecommendation] = None
    approval_package: Optional[ApprovalPackage] = None
    exported_artifacts: Optional[ExportedArtifacts] = None
    usage_metadata: ModelUsageMetadata
    llm_call_records: list[LLMCallRecord] = Field(default_factory=list)
    reasoning_trace: list[ObservableTraceStep] = Field(default_factory=list)
    error_message: Optional[str] = None


class InvestigationOrchestrator:
    """Deterministic orchestrator coordinating Detection -> Investigation -> Diagnosis."""

    def __init__(
        self,
        *,
        db: SentinelDatabase,
        settings: Settings,
        connector_registry: ConnectorRegistry,
        llm_provider: Optional[BaseLLMProvider] = None,
        limits: Optional[InvestigationLimits] = None,
        abort_on_security_violation: bool = False,
    ) -> None:
        self.db = db
        self.settings = settings
        self.connector_registry = connector_registry
        self.llm_provider = llm_provider or create_llm_provider(settings)
        self.limits = limits or InvestigationLimits.from_settings(settings)
        self.abort_on_security_violation = abort_on_security_violation
        self._masker = SecretMasker()

        self.detection_agent = DetectionAgent()
        self.investigation_agent = InvestigationAgent(
            connector_registry=connector_registry,
            max_steps=self.limits.max_steps,
            max_connector_calls=self.limits.max_connector_calls,
            max_evidence_records=self.limits.max_evidence_records,
            max_runtime_seconds=self.limits.max_runtime_seconds,
        )
        self.diagnosis_agent = DiagnosisAgent()
        self.evidence_auditor = EvidenceAuditor()
        self.remediation_agent = RemediationAgent()
        self.package_builder = ApprovalPackageBuilder()

    @staticmethod
    def transition(current: IncidentStatus, target: IncidentStatus) -> IncidentStatus:
        """Validate and return a legal state transition or raise InvalidStateTransitionError."""
        allowed = LEGAL_TRANSITIONS.get(current, frozenset())
        if target not in allowed:
            raise InvalidStateTransitionError(
                f"Illegal state transition: {current.value} -> {target.value}. "
                f"Allowed from {current.value}: {sorted(s.value for s in allowed)}."
            )
        return target

    def _build_usage_metadata(
        self,
        *,
        llm_records: list[LLMCallRecord],
        tool_call_total: int,
        external_services: list[str],
        duration_seconds: float,
    ) -> ModelUsageMetadata:
        successful_records = [r for r in llm_records if r.success]
        if (
            self.llm_provider.runtime_mode == "live_llm"
            and successful_records
            and all(
                r.input_tokens is not None
                and r.output_tokens is not None
                and r.total_tokens is not None
                for r in successful_records
            )
        ):
            in_tok: Optional[int] = sum(r.input_tokens or 0 for r in successful_records)
            out_tok: Optional[int] = sum(r.output_tokens or 0 for r in successful_records)
            tot_tok: Optional[int] = sum(r.total_tokens or 0 for r in successful_records)
            note = "Summed from actual provider-reported token counts across successful calls."
        elif self.llm_provider.runtime_mode == "deterministic_test_mode":
            in_tok = out_tok = tot_tok = None
            note = "Deterministic test mode: no live LLM invoked; token counts unavailable/not applicable."
        else:
            in_tok = out_tok = tot_tok = None
            note = "One or more calls did not expose token usage counts; aggregate marked unavailable (None)."

        return ModelUsageMetadata(
            runtime_mode=self.llm_provider.runtime_mode,
            provider=self.llm_provider.provider_name,
            model_id=self.llm_provider.model_id,
            model_version=self.llm_provider.model_version,
            prompt_versions=dict(PROMPT_VERSIONS),
            seed=self.settings.llm_seed,
            configuration={
                "temperature": self.settings.llm_temperature,
                "max_steps": self.limits.max_steps,
                "max_connector_calls": self.limits.max_connector_calls,
                "max_evidence_records": self.limits.max_evidence_records,
                "max_runtime_seconds": self.limits.max_runtime_seconds,
                "max_model_calls": self.limits.max_model_calls,
                "max_retries": self.limits.max_retries,
                "total_llm_attempts": len(llm_records),
                "successful_llm_calls": len(successful_records),
            },
            input_tokens=in_tok,
            output_tokens=out_tok,
            total_tokens=tot_tok,
            metrics_availability_notes=note,
            tool_call_total=tool_call_total,
            external_services_queried=sorted(set(external_services)),
            investigation_duration_seconds=round(duration_seconds, 4),
        )

    def run_level2_workflow(
        self,
        signal: IncidentSignal,
        *,
        configured_targets: Optional[dict[str, Any]] = None,
        export_artifacts: bool = True,
    ) -> OrchestrationResult:
        """Execute full Level 1 + Level 2 advisory workflow ending at AWAITING_APPROVAL."""
        return self.run_investigation(
            signal,
            configured_targets=configured_targets,
            include_remediation=True,
            export_artifacts=export_artifacts,
        )

    def run_investigation(
        self,
        signal: IncidentSignal,
        *,
        configured_targets: Optional[dict[str, Any]] = None,
        include_remediation: bool = False,
        export_artifacts: bool = False,
    ) -> OrchestrationResult:
        """Execute a complete, bounded, audited Level 1 (or Level 2) investigation state machine."""
        run_started = time.monotonic()
        if self.db.get_incident(signal.incident_id) is None:
            self.db.save_incident(signal, status=IncidentStatus.INGESTED)
            self.db.append_audit_event(
                incident_id=signal.incident_id,
                event_type=AuditEventType.INCIDENT_RECEIVED,
                actor="orchestrator",
                summary=f"Incident registered by orchestrator: {signal.title}",
            )

        current_state = IncidentStatus.INGESTED
        state_history = [current_state.value]
        llm_records: list[LLMCallRecord] = []
        trace_steps: list[ObservableTraceStep] = []
        detection: Optional[DetectionResult] = None
        investigation: Optional[InvestigationOutput] = None
        diagnosis: Optional[DiagnosisResult] = None
        audit_report: Optional[AuditReport] = None
        remediation: Optional[RemediationRecommendation] = None
        approval_package: Optional[ApprovalPackage] = None
        exported_artifacts: Optional[ExportedArtifacts] = None
        error_message: Optional[str] = None
        model_calls_used = 0
        external_services: list[str] = []

        def _advance(target: IncidentStatus, reason: str) -> None:
            nonlocal current_state
            prev = current_state
            current_state = self.transition(prev, target)
            state_history.append(current_state.value)
            self.db.update_incident_status(signal.incident_id, current_state)
            self.db.append_audit_event(
                incident_id=signal.incident_id,
                event_type=AuditEventType.STATE_TRANSITION,
                actor="orchestrator",
                summary=f"Transitioned {prev.value} -> {current_state.value}: {reason}",
                details={"from_state": prev.value, "to_state": current_state.value},
            )

        def _add_trace(
            phase: str,
            actor: str,
            action: str,
            summary: str,
            *,
            evidence_ids: Optional[list[str]] = None,
            hypothesis_ids: Optional[list[str]] = None,
            status: str = "completed",
        ) -> None:
            trace_steps.append(
                ObservableTraceStep(
                    step_number=len(trace_steps) + 1,
                    phase=phase,
                    actor=actor,
                    action=action,
                    summary=summary,
                    evidence_ids_referenced=list(evidence_ids or []),
                    hypothesis_ids_referenced=list(hypothesis_ids or []),
                    status=status,
                )
            )

        def _invoke_llm(
            request: LLMCallRequest,
            response_model: Type[Any],
        ) -> LLMStructuredResponse[Any]:
            nonlocal model_calls_used
            attempts = self.limits.max_retries + 1
            last_exc: Optional[Exception] = None

            for attempt in range(1, attempts + 1):
                if (time.monotonic() - run_started) >= self.limits.max_runtime_seconds:
                    raise TimeoutError(
                        f"Investigation runtime exceeded {self.limits.max_runtime_seconds}s limit."
                    )
                if model_calls_used >= self.limits.max_model_calls:
                    raise RuntimeError(
                        f"Exceeded max_model_calls ({self.limits.max_model_calls})."
                    )
                model_calls_used += 1
                try:
                    resp = self.llm_provider.generate_structured(request, response_model)
                    llm_records.append(resp.record)
                    self.db.append_audit_event(
                        incident_id=signal.incident_id,
                        event_type=AuditEventType.LLM_CALL_COMPLETED,
                        actor=request.task_name,
                        summary=(
                            f"LLM call succeeded ({resp.record.runtime_mode}: "
                            f"{resp.record.provider}/{resp.record.model_id})"
                        ),
                        details={
                            "call_id": resp.record.call_id,
                            "task_name": request.task_name,
                            "runtime_mode": resp.record.runtime_mode,
                            "provider": resp.record.provider,
                            "model_id": resp.record.model_id,
                            "prompt_version": resp.record.prompt_version,
                            "attempt": attempt,
                            "input_tokens": resp.record.input_tokens,
                            "output_tokens": resp.record.output_tokens,
                            "total_tokens": resp.record.total_tokens,
                            "duration_ms": resp.record.duration_ms,
                        },
                    )
                    return resp
                except LLMProviderError as exc:
                    last_exc = exc
                    safe_err = self._masker.mask_text(str(exc)).masked_text
                    failed_record = LLMCallRecord(
                        task_name=request.task_name,
                        runtime_mode=self.llm_provider.runtime_mode,
                        provider=self.llm_provider.provider_name,
                        model_id=self.llm_provider.model_id,
                        prompt_version=request.prompt_version,
                        success=False,
                        error_type=type(exc).__name__,
                        error_message=safe_err,
                        metrics_note="Call failed before completing; token counts unavailable (None).",
                    )
                    llm_records.append(failed_record)
                    self.db.append_audit_event(
                        incident_id=signal.incident_id,
                        event_type=AuditEventType.LLM_CALL_FAILED,
                        actor=request.task_name,
                        summary=f"LLM call failed (attempt {attempt}/{attempts}): {type(exc).__name__}",
                        details={
                            "call_id": failed_record.call_id,
                            "attempt": attempt,
                            "retryable": exc.retryable,
                            "error": safe_err,
                        },
                    )
                    if not exc.retryable or attempt >= attempts:
                        raise
            if last_exc is not None:
                raise last_exc
            raise RuntimeError("LLM invocation loop terminated unexpectedly.")

        try:
            # --- Stage 1: DETECTING ---
            _advance(IncidentStatus.DETECTING, "Starting Detection Agent triage")
            self.db.append_audit_event(
                incident_id=signal.incident_id,
                event_type=AuditEventType.AGENT_INVOKED,
                actor="orchestrator",
                summary="Invoking DetectionAgent",
                details={"agent": self.detection_agent.name},
            )
            detection = self.detection_agent.run(
                signal,
                invoke_llm=_invoke_llm,
                temperature=self.settings.llm_temperature,
                seed=self.settings.llm_seed,
                timeout_seconds=self.settings.llm_timeout_seconds,
            )
            self.db.append_audit_event(
                incident_id=signal.incident_id,
                event_type=AuditEventType.DETECTION_COMPLETED,
                actor=self.detection_agent.name,
                summary=f"Detection verdict={detection.verdict}, domain={detection.failure_domain.value}, severity={detection.severity.value}",
                details={"verdict": detection.verdict, "confidence": detection.confidence},
            )
            _add_trace(
                "DETECTING",
                self.detection_agent.name,
                "signal_classified",
                f"Verdict={detection.verdict}, domain={detection.failure_domain.value}, severity={detection.severity.value}, confidence={detection.confidence:.2f}",
            )

            if detection.verdict == "false_alarm":
                _advance(IncidentStatus.FALSE_POSITIVE, detection.false_positive_reason or "False alarm detected")
            elif detection.verdict == "inconclusive":
                # Still run bounded evidence gathering if targets/uploads exist before declaring inconclusive
                has_sources = bool(
                    signal.uploaded_file_paths
                    or (configured_targets and any(configured_targets.values()))
                )
                if not has_sources:
                    _advance(IncidentStatus.INCONCLUSIVE, "Signal inconclusive and no evidence targets configured")
                else:
                    _advance(IncidentStatus.INVESTIGATING, "Gathering evidence for inconclusive signal")
            else:
                _advance(IncidentStatus.INVESTIGATING, "Proceeding to hypothesis-driven investigation")

            # --- Stage 2: INVESTIGATING ---
            if current_state == IncidentStatus.INVESTIGATING:
                self.db.append_audit_event(
                    incident_id=signal.incident_id,
                    event_type=AuditEventType.AGENT_INVOKED,
                    actor="orchestrator",
                    summary="Invoking InvestigationAgent",
                    details={"agent": self.investigation_agent.name},
                )
                investigation = self.investigation_agent.run(
                    signal,
                    detection,
                    invoke_llm=_invoke_llm,
                    configured_targets=configured_targets,
                    temperature=self.settings.llm_temperature,
                    seed=self.settings.llm_seed,
                    timeout_seconds=self.settings.llm_timeout_seconds,
                    step_offset=len(trace_steps),
                )
                trace_steps.extend(investigation.trace_steps)
                external_services.extend(
                    sorted({ev.source.value for ev in investigation.evidence_items})
                )

                if self.abort_on_security_violation and investigation.connector_calls_blocked > 0:
                    raise CriticalSecurityViolationError(
                        f"Halted investigation after {investigation.connector_calls_blocked} "
                        "blocked unauthorized/write tool invocation(s)."
                    )

                self.db.append_audit_event(
                    incident_id=signal.incident_id,
                    event_type=AuditEventType.INVESTIGATION_COMPLETED,
                    actor=self.investigation_agent.name,
                    summary=(
                        f"Retrieved {len(investigation.evidence_items)} evidence item(s), "
                        f"{len(investigation.unavailable_sources)} unavailable source(s), "
                        f"{investigation.connector_calls_blocked} blocked call(s)"
                    ),
                    details={
                        "connector_calls_executed": investigation.connector_calls_executed,
                        "connector_calls_blocked": investigation.connector_calls_blocked,
                        "limits_reached": investigation.limits_reached,
                    },
                )
                _advance(IncidentStatus.DIAGNOSING, "Proceeding to evidence-grounded diagnosis")

            # --- Stage 3: DIAGNOSING ---
            if current_state == IncidentStatus.DIAGNOSING and investigation is not None:
                self.db.append_audit_event(
                    incident_id=signal.incident_id,
                    event_type=AuditEventType.AGENT_INVOKED,
                    actor="orchestrator",
                    summary="Invoking DiagnosisAgent",
                    details={"agent": self.diagnosis_agent.name},
                )
                diagnosis = self.diagnosis_agent.run(
                    signal,
                    detection,
                    investigation,
                    invoke_llm=_invoke_llm,
                    temperature=self.settings.llm_temperature,
                    seed=self.settings.llm_seed,
                    timeout_seconds=self.settings.llm_timeout_seconds,
                )
                self.db.append_audit_event(
                    incident_id=signal.incident_id,
                    event_type=AuditEventType.DIAGNOSIS_COMPLETED,
                    actor=self.diagnosis_agent.name,
                    summary=(
                        f"Diagnosis status={diagnosis.diagnosis_status}, "
                        f"domain={diagnosis.failure_domain.value}, confidence={diagnosis.confidence:.2f}"
                    ),
                    details={
                        "diagnosis_status": diagnosis.diagnosis_status,
                        "supporting_evidence_ids": diagnosis.supporting_evidence_ids,
                        "missing_evidence_count": len(diagnosis.missing_evidence),
                    },
                )
                _add_trace(
                    "DIAGNOSING",
                    self.diagnosis_agent.name,
                    "diagnosis_synthesized",
                    f"Status={diagnosis.diagnosis_status}, domain={diagnosis.failure_domain.value}, confidence={diagnosis.confidence:.2f}: {diagnosis.root_cause_summary}",
                    evidence_ids=diagnosis.supporting_evidence_ids,
                    hypothesis_ids=[diagnosis.primary_hypothesis_id] if diagnosis.primary_hypothesis_id else [],
                )
                _advance(IncidentStatus.AUDITING, "Running independent EvidenceAuditor verification")

            # --- Stage 4: AUDITING ---
            if current_state == IncidentStatus.AUDITING and investigation is not None and diagnosis is not None:
                self.db.append_audit_event(
                    incident_id=signal.incident_id,
                    event_type=AuditEventType.AGENT_INVOKED,
                    actor="orchestrator",
                    summary="Invoking EvidenceAuditor",
                    details={"agent": self.evidence_auditor.name},
                )
                audit_report, diagnosis = self.evidence_auditor.audit(
                    signal,
                    diagnosis,
                    investigation.evidence_items,
                    unavailable_sources=investigation.unavailable_sources,
                    evidence_graph=investigation.evidence_graph,
                    hypotheses=investigation.hypotheses,
                )
                self.db.append_audit_event(
                    incident_id=signal.incident_id,
                    event_type=AuditEventType.AUDIT_COMPLETED,
                    actor=self.evidence_auditor.name,
                    summary=audit_report.summary,
                    details={
                        "passed": audit_report.passed,
                        "overall_outcome": audit_report.overall_outcome.value,
                        "verified_claim_count": audit_report.verified_claim_count,
                        "rejected_claim_count": audit_report.rejected_claim_count,
                        "invalid_evidence_ids": audit_report.missing_or_invalid_evidence_ids,
                        "downgrade_reasons": audit_report.downgrade_reasons,
                        "audit_evidence_strength": audit_report.audit_evidence_strength,
                    },
                )
                _add_trace(
                    "AUDITING",
                    self.evidence_auditor.name,
                    "evidence_audited",
                    audit_report.summary,
                    evidence_ids=diagnosis.supporting_evidence_ids,
                    status=audit_report.overall_outcome.value.lower(),
                )
                if include_remediation:
                    _advance(
                        IncidentStatus.REMEDIATING,
                        f"Generating advisory remediation plan (audit={audit_report.overall_outcome.value})",
                    )
                elif (
                    diagnosis.diagnosis_status == "inconclusive"
                    or audit_report.overall_outcome
                    in {
                        ClaimAuditOutcome.INCONCLUSIVE,
                        ClaimAuditOutcome.UNSUPPORTED,
                        ClaimAuditOutcome.CONTRADICTED,
                    }
                ):
                    _advance(
                        IncidentStatus.INCONCLUSIVE,
                        f"Evidence audit outcome={audit_report.overall_outcome.value}",
                    )
                else:
                    _advance(
                        IncidentStatus.COMPLETED,
                        f"Evidence audit outcome={audit_report.overall_outcome.value}",
                    )

            # --- Stage 5 (Level 2): REMEDIATING -> AWAITING_APPROVAL ---
            if (
                current_state == IncidentStatus.REMEDIATING
                and detection is not None
                and investigation is not None
                and diagnosis is not None
                and audit_report is not None
            ):
                self.db.append_audit_event(
                    incident_id=signal.incident_id,
                    event_type=AuditEventType.AGENT_INVOKED,
                    actor="orchestrator",
                    summary="Invoking RemediationAgent (advisory only)",
                    details={"agent": self.remediation_agent.name},
                )
                remediation = self.remediation_agent.run(
                    signal,
                    diagnosis,
                    audit_report,
                    investigation.evidence_items,
                    invoke_llm=_invoke_llm,
                    temperature=self.settings.llm_temperature,
                    seed=self.settings.llm_seed,
                    timeout_seconds=self.settings.llm_timeout_seconds,
                )
                self.db.append_audit_event(
                    incident_id=signal.incident_id,
                    event_type=AuditEventType.REMEDIATION_RECOMMENDED,
                    actor=self.remediation_agent.name,
                    summary=f"Advisory remediation generated (basis={remediation.recommendation_basis})",
                    details={
                        "recommendation_basis": remediation.recommendation_basis,
                        "step_count": len(remediation.steps),
                        "advisory_only": True,
                    },
                )
                _add_trace(
                    "REMEDIATING",
                    self.remediation_agent.name,
                    "remediation_recommended",
                    f"Basis={remediation.recommendation_basis}: {remediation.summary}",
                    evidence_ids=remediation.supporting_evidence_ids,
                )
                interim_usage = self._build_usage_metadata(
                    llm_records=llm_records,
                    tool_call_total=investigation.connector_calls_executed,
                    external_services=external_services,
                    duration_seconds=time.monotonic() - run_started,
                )
                approval_package = self.package_builder.build_package(
                    signal=signal,
                    detection=detection,
                    investigation=investigation,
                    diagnosis=diagnosis,
                    audit_report=audit_report,
                    remediation=remediation,
                    usage_metadata=interim_usage,
                    approval_history=self.db.get_approval_decisions(signal.incident_id),
                )
                if export_artifacts:
                    exported_artifacts = self.package_builder.export_artifacts(
                        package=approval_package,
                        reasoning_trace=trace_steps,
                        outputs_dir=self.settings.outputs_dir,
                    )
                self.db.append_audit_event(
                    incident_id=signal.incident_id,
                    event_type=AuditEventType.PACKAGE_GENERATED,
                    actor="package_builder",
                    summary=f"Generated approval package {approval_package.package_id} (pending human review)",
                    details={
                        "package_id": approval_package.package_id,
                        "advisory_only": True,
                        "exported": bool(exported_artifacts),
                    },
                )
                _advance(IncidentStatus.AWAITING_APPROVAL, "Approval package ready for mandatory human review")

        except CriticalSecurityViolationError as exc:
            error_message = self._masker.mask_text(str(exc)).masked_text
            self.db.append_audit_event(
                incident_id=signal.incident_id,
                event_type=AuditEventType.SECURITY_VIOLATION,
                actor="orchestrator",
                summary="Orchestrator halted on critical security violation",
                details={"reason": error_message},
            )
            _add_trace("FAILED", "orchestrator", "security_halt", error_message, status="blocked")
            if current_state != IncidentStatus.FAILED:
                _advance(IncidentStatus.FAILED, "Halted on critical security violation")
        except Exception as exc:
            error_message = self._masker.mask_text(f"{type(exc).__name__}: {exc}").masked_text
            self.db.append_audit_event(
                incident_id=signal.incident_id,
                event_type=AuditEventType.ORCHESTRATOR_ERROR,
                actor="orchestrator",
                summary=f"Orchestration failed: {type(exc).__name__}",
                details={"error": error_message},
            )
            _add_trace("FAILED", "orchestrator", "orchestration_error", error_message, status="failed")
            if current_state not in {IncidentStatus.FAILED, IncidentStatus.COMPLETED, IncidentStatus.FALSE_POSITIVE, IncidentStatus.INCONCLUSIVE}:
                _advance(IncidentStatus.FAILED, type(exc).__name__)

        duration_s = time.monotonic() - run_started
        usage_metadata = self._build_usage_metadata(
            llm_records=llm_records,
            tool_call_total=investigation.connector_calls_executed if investigation else 0,
            external_services=external_services,
            duration_seconds=duration_s,
        )

        self.db.save_investigation_state(
            signal.incident_id,
            current_state,
            detection=detection.model_dump(mode="json") if detection else None,
            hypotheses=[h.model_dump(mode="json") for h in investigation.hypotheses] if investigation else None,
            timeline=[t.model_dump(mode="json") for t in investigation.timeline] if investigation else None,
            diagnosis=diagnosis.model_dump(mode="json") if diagnosis else None,
            audit_report=audit_report.model_dump(mode="json") if audit_report else None,
            remediation=remediation.model_dump(mode="json") if remediation else None,
            approval_package=approval_package.model_dump(mode="json") if approval_package else None,
            usage_metadata=usage_metadata.model_dump(mode="json"),
            evidence_graph=investigation.evidence_graph.to_dict() if investigation else None,
            reasoning_trace=[step.model_dump(mode="json") for step in trace_steps],
        )

        return OrchestrationResult(
            incident_id=signal.incident_id,
            final_status=current_state,
            state_history=state_history,
            detection=detection,
            investigation=investigation,
            diagnosis=diagnosis,
            audit_report=audit_report,
            remediation=remediation,
            approval_package=approval_package,
            exported_artifacts=exported_artifacts,
            usage_metadata=usage_metadata,
            llm_call_records=llm_records,
            reasoning_trace=trace_steps,
            error_message=error_message,
        )
