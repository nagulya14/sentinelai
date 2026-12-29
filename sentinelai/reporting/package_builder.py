"""Approval package builder, Markdown report renderer & artifact exporter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from pydantic import BaseModel

from sentinelai.agents.models import InvestigationOutput
from sentinelai.schemas import (
    ApprovalPackage,
    ApprovalStatus,
    AuditReport,
    DetectionResult,
    DiagnosisResult,
    HumanApprovalDecision,
    IncidentSignal,
    ModelUsageMetadata,
    ObservableTraceStep,
    RemediationRecommendation,
)
from sentinelai.security import SecretMasker


class ExportedArtifacts(BaseModel):
    """Paths of exported Level 2 artifacts on disk."""

    package_id: str
    incident_id: str
    package_json_path: str
    report_markdown_path: str
    reasoning_trace_path: str


class ApprovalPackageBuilder:
    """Constructs validated JSON approval packages and human-readable Markdown reports."""

    def __init__(self) -> None:
        self._masker = SecretMasker()

    def build_package(
        self,
        *,
        signal: IncidentSignal,
        detection: DetectionResult,
        investigation: InvestigationOutput,
        diagnosis: DiagnosisResult,
        audit_report: AuditReport,
        remediation: RemediationRecommendation,
        usage_metadata: ModelUsageMetadata,
        approval_history: Optional[list[HumanApprovalDecision]] = None,
        trace_reference: Optional[str] = None,
    ) -> ApprovalPackage:
        history = list(approval_history or [])
        current_approval_status = (
            history[-1].decision if history else ApprovalStatus.PENDING
        )

        affected = list(
            dict.fromkeys(
                diagnosis.affected_components
                or remediation.affected_services
                or detection.affected_components
                or signal.affected_service_hints
            )
        )

        uncertainty_lines = [
            f"Model-reported confidence: {diagnosis.confidence:.2f} (NOT a statistically calibrated probability).",
            f"Independent audit outcome: {audit_report.overall_outcome.value} (evidence_strength={audit_report.audit_evidence_strength}).",
            f"Diagnosis status: {diagnosis.diagnosis_status} (confirmed={diagnosis.is_root_cause_confirmed}).",
        ]
        if diagnosis.uncertainty_notes:
            uncertainty_lines.append("Uncertainty notes: " + " | ".join(diagnosis.uncertainty_notes))
        if audit_report.downgrade_reasons:
            uncertainty_lines.append("Audit downgrade reasons: " + " | ".join(audit_report.downgrade_reasons))

        summary = self._masker.mask_text(f"{signal.title} — {signal.description}").masked_text

        package = ApprovalPackage(
            incident_id=signal.incident_id,
            incident_summary=summary,
            detection_result=detection,
            failure_domain=diagnosis.failure_domain,
            severity=detection.severity,
            affected_components=affected,
            incident_timeline=investigation.timeline,
            investigation_hypotheses=investigation.hypotheses,
            root_cause=diagnosis.root_cause_summary,
            diagnosis_status=diagnosis.diagnosis_status,
            causal_chain=diagnosis.causal_chain,
            confidence=diagnosis.confidence,
            confidence_and_uncertainty_explanation=" ".join(uncertainty_lines),
            evidence_provenance_summary=dict(audit_report.provenance_breakdown),
            supporting_evidence_ids=list(diagnosis.supporting_evidence_ids),
            contradicting_evidence=list(diagnosis.contradicting_evidence),
            missing_evidence=list(diagnosis.missing_evidence),
            recommended_remediation=remediation,
            risk_assessment=list(remediation.risk_assessment),
            risk_mitigations=list(remediation.risk_mitigations),
            impact_assessment=list(remediation.impact_assessment),
            pre_change_validation=list(remediation.pre_change_validation),
            post_change_validation=list(remediation.post_change_validation),
            validation_procedure=list(remediation.validation_procedure),
            rollback_considerations=list(remediation.rollback_considerations),
            human_approval_status=current_approval_status,
            approval_history=history,
            model_and_investigation_metadata=usage_metadata,
            audit_report=audit_report,
            unavailable_sources=list(investigation.unavailable_sources),
            investigation_trace_reference=trace_reference,
            advisory_only=True,
        )
        package.package_sha256 = package.compute_canonical_hash()
        return package

    def render_markdown_report(self, package: ApprovalPackage) -> str:
        """Render a clear, structured, human-readable SRE approval report."""
        lines: list[str] = []
        meta = package.model_and_investigation_metadata
        audit = package.audit_report
        rem = package.recommended_remediation

        lines.append(f"# SentinelAI Remediation Approval Report — `{package.incident_id}`")
        lines.append("")
        lines.append(f"**Package ID:** `{package.package_id}`  ")
        lines.append(f"**Generated At:** `{package.generated_at.isoformat()}`  ")
        lines.append(f"**Human Approval Status:** `{package.human_approval_status.value.upper()}`  ")
        lines.append(f"**Runtime Mode:** `{meta.runtime_mode}` (`{meta.provider}/{meta.model_id}`)  ")
        lines.append(f"**Advisory Only:** `{package.advisory_only}`")
        lines.append("")
        lines.append(
            "> **ADVISORY-ONLY & MANDATORY HUMAN GATE:** SentinelAI NEVER executes remediation, "
            "modifies infrastructure, deploys code, or writes to investigated systems. "
            "Recording `APPROVE` documents a human governance decision only — it does NOT authorize "
            "automated execution."
        )
        lines.append("")

        if rem.uncertainty_banner:
            lines.append(f"> **CAUTION:** {rem.uncertainty_banner}")
            lines.append("")

        # 1. Summary & Detection
        lines.append("## 1. Incident Summary & Detection Verdict")
        lines.append("")
        lines.append(f"- **Summary:** {package.incident_summary}")
        lines.append(f"- **Detection Verdict:** `{package.detection_result.verdict}`")
        lines.append(f"- **Failure Domain:** `{package.failure_domain.value}`")
        lines.append(f"- **Severity:** `{package.severity.value}`")
        lines.append(f"- **Affected Components:** {', '.join(f'`{c}`' for c in package.affected_components) or '_none identified_'}")
        lines.append(f"- **Detection Rationale:** {package.detection_result.rationale}")
        lines.append("")

        # 2. Timeline
        lines.append("## 2. Incident Timeline")
        lines.append("")
        if package.incident_timeline:
            lines.append("| Timestamp | Source | Component | Evidence ID | Event |")
            lines.append("|---|---|---|---|---|")
            for ev in package.incident_timeline:
                ts = ev.timestamp.isoformat() if ev.timestamp else "unknown"
                ev_id = f"`{ev.evidence_id}`" if ev.evidence_id else "—"
                summary_cell = ev.summary.replace("|", "\\|").replace("\n", " ")[:140]
                lines.append(f"| `{ts}` | `{ev.timestamp_source}` | `{ev.component}` | {ev_id} | {summary_cell} |")
        else:
            lines.append("_No timeline events recorded._")
        lines.append("")

        # 3. Hypotheses
        lines.append("## 3. Competing Investigation Hypotheses")
        lines.append("")
        if package.investigation_hypotheses:
            lines.append("| ID | Domain | Status | Score | Supporting | Contradicting | Title |")
            lines.append("|---|---|---|---|---|---|---|")
            for h in package.investigation_hypotheses:
                sup = ", ".join(f"`{e}`" for e in h.supporting_evidence_ids) or "—"
                con = ", ".join(f"`{e}`" for e in h.contradicting_evidence_ids) or "—"
                lines.append(
                    f"| `{h.hypothesis_id}` | `{h.failure_domain.value}` | `{h.status.value}` | "
                    f"`{h.score:.2f}` | {sup} | {con} | {h.title.replace('|', '/')} |"
                )
        else:
            lines.append("_No hypotheses recorded._")
        lines.append("")

        # 4. Root Cause, Causal Chain & Audit
        lines.append("## 4. Audited Root-Cause Diagnosis & Causal Chain")
        lines.append("")
        lines.append(f"- **Diagnosis Status:** `{package.diagnosis_status}`")
        lines.append(f"- **Root Cause:** {package.root_cause}")
        lines.append(f"- **Confidence & Uncertainty:** {package.confidence_and_uncertainty_explanation}")
        lines.append(f"- **Supporting Evidence IDs:** {', '.join(f'`{e}`' for e in package.supporting_evidence_ids) or '_none_'}")
        lines.append(f"- **Evidence Provenance:** `{json.dumps(package.evidence_provenance_summary, sort_keys=True)}`")
        lines.append("")
        lines.append("### Causal Chain")
        lines.append("")
        if package.causal_chain:
            for step in package.causal_chain:
                eids = ", ".join(f"`{e}`" for e in step.evidence_ids) or "_none_"
                lines.append(
                    f"{step.step_order}. **`{step.component}`** — {step.mechanism} → {step.effect} (evidence: {eids})"
                )
        else:
            lines.append("_No verified causal chain steps available._")
        lines.append("")

        lines.append("### Independent Evidence Audit Summary")
        lines.append("")
        lines.append(f"- **Audit Passed:** `{audit.passed}`")
        lines.append(f"- **Overall Outcome:** `{audit.overall_outcome.value}`")
        lines.append(f"- **Evidence Strength:** `{audit.audit_evidence_strength}`")
        lines.append(f"- **Model-Reported Confidence:** `{audit.model_reported_confidence}` _(not a statistically calibrated probability)_")
        lines.append(f"- **Verified / Rejected Claims:** `{audit.verified_claim_count}` / `{audit.rejected_claim_count}`")
        lines.append(f"- **Causal Chain Consistent:** `{audit.causal_chain_consistent}`")
        lines.append(f"- **Audit Summary:** {audit.summary}")
        if audit.findings:
            lines.append("")
            lines.append("**Audit Findings:**")
            for f in audit.findings:
                lines.append(f"- `[{f.severity.value.upper()}]` {f.issue} _(action: {f.action_taken})_")
        lines.append("")

        # 5. Contradictions & Missing Evidence
        lines.append("## 5. Contradicting Evidence & Missing Sources")
        lines.append("")
        lines.append("**Contradicting Evidence:**")
        if package.contradicting_evidence:
            for c in package.contradicting_evidence:
                lines.append(f"- {c}")
        else:
            lines.append("- _None recorded._")
        lines.append("")
        lines.append("**Missing Evidence / Unavailable Sources:**")
        if package.missing_evidence or package.unavailable_sources:
            for m in package.missing_evidence:
                lines.append(f"- {m}")
            for u in package.unavailable_sources:
                lines.append(
                    f"- Unavailable `{u.source_identifier}` (`{u.source.value}`): {u.reason} "
                    f"— Impact: {u.diagnostic_impact}"
                )
        else:
            lines.append("- _None recorded._")
        lines.append("")

        # 6. Advisory Remediation
        lines.append("## 6. Recommended Remediation (Advisory Only)")
        lines.append("")
        lines.append(f"- **Recommendation Basis:** `{rem.recommendation_basis}`")
        lines.append(f"- **Summary:** {rem.summary}")
        lines.append("")
        for step in rem.steps:
            eids = ", ".join(f"`{e}`" for e in step.supporting_evidence_ids) or "_none_"
            lines.append(f"### Step {step.step_order}: {step.title}")
            lines.append(f"- **Target Component:** `{step.target_component}`")
            lines.append(f"- **Owner Role:** {step.owner_role} | **Est. Duration:** {step.estimated_duration} | **Change Window:** `{step.requires_change_window}`")
            lines.append(f"- **Description:** {step.description}")
            if step.rationale:
                lines.append(f"- **Rationale:** {step.rationale}")
            lines.append(f"- **Supporting Evidence IDs:** {eids}")
            lines.append("")

        if rem.further_investigation_needed:
            lines.append("### Further Investigation Required")
            for item in rem.further_investigation_needed:
                lines.append(f"- {item}")
            lines.append("")

        # 7. Impact, Risks, Validation & Rollback
        lines.append("## 7. Impact, Risks, Mitigations, Validation & Rollback")
        lines.append("")
        lines.append("**Expected Impact & Side Effects:**")
        for x in package.impact_assessment:
            lines.append(f"- {x}")
        lines.append("")
        lines.append("**Operational Risks:**")
        for x in rem.operational_risks or package.risk_assessment:
            lines.append(f"- {x}")
        lines.append("")
        lines.append("**Security Risks:**")
        for x in rem.security_risks:
            lines.append(f"- {x}")
        if not rem.security_risks:
            lines.append("- _Follow least-privilege access and secret-hygiene practices._")
        lines.append("")
        lines.append("**Risk Mitigations:**")
        for x in package.risk_mitigations:
            lines.append(f"- {x}")
        lines.append("")
        lines.append("**Pre-Change Validation:**")
        for x in package.pre_change_validation:
            lines.append(f"- {x}")
        lines.append("")
        lines.append("**Post-Change Validation:**")
        for x in package.post_change_validation:
            lines.append(f"- {x}")
        lines.append("")
        lines.append("**Rollback Plan:**")
        for x in package.rollback_considerations:
            lines.append(f"- {x}")
        lines.append("")

        # 8. Human Approval & Metadata
        lines.append("## 8. Human Approval History")
        lines.append("")
        if package.approval_history:
            for dec in package.approval_history:
                comment_part = f" — Comment: {dec.rationale}" if dec.rationale else ""
                lines.append(
                    f"- `{dec.decided_at.isoformat()}` | **`{dec.decision.value.upper()}`** "
                    f"by `{dec.reviewer_id}` (`{dec.reviewer_role}`), `execution_authorized={dec.execution_authorized}`{comment_part}"
                )
        else:
            lines.append("- _Pending authenticated human review (`APPROVE` / `REJECT` / `REQUEST_FURTHER_INVESTIGATION`)._")
        lines.append("")

        lines.append("## 9. Model, Usage & Trace Reference")
        lines.append("")
        lines.append(f"- **Runtime Mode:** `{meta.runtime_mode}`")
        lines.append(f"- **Provider / Model:** `{meta.provider}` / `{meta.model_id}` (`{meta.model_version}`)")
        lines.append(f"- **Prompt Versions:** `{json.dumps(meta.prompt_versions, sort_keys=True)}`")
        lines.append(f"- **Tokens (in / out / total):** `{meta.input_tokens}` / `{meta.output_tokens}` / `{meta.total_tokens}`")
        lines.append(f"- **Metrics Note:** {meta.metrics_availability_notes}")
        lines.append(f"- **Tool Calls:** `{meta.tool_call_total}` | **Duration:** `{meta.investigation_duration_seconds}s`")
        lines.append(f"- **Investigation Trace Reference:** `{package.investigation_trace_reference or 'in-database'}`")
        lines.append("")

        return self._masker.mask_text("\n".join(lines)).masked_text

    def export_artifacts(
        self,
        *,
        package: ApprovalPackage,
        reasoning_trace: list[ObservableTraceStep],
        outputs_dir: Path,
    ) -> ExportedArtifacts:
        """Persist reasoning trace JSON, approval package JSON, and Markdown report."""
        out_dir = Path(outputs_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)

        trace_path = out_dir / f"{package.incident_id}_reasoning_trace.json"
        pkg_json_path = out_dir / f"{package.incident_id}_approval_package.json"
        report_md_path = out_dir / f"{package.incident_id}_approval_report.md"

        masked_trace, _, _ = self._masker.mask_object(
            [step.model_dump(mode="json") for step in reasoning_trace]
        )
        trace_path.write_text(json.dumps(masked_trace, indent=2, sort_keys=True), encoding="utf-8")

        package.investigation_trace_reference = str(trace_path)
        pkg_json_raw = package.model_dump_json(indent=2)
        pkg_json_masked = self._masker.mask_text(pkg_json_raw).masked_text
        # Re-validate JSON contract with Pydantic before saving
        ApprovalPackage.model_validate_json(pkg_json_masked)
        pkg_json_path.write_text(pkg_json_masked, encoding="utf-8")

        md_report = self.render_markdown_report(package)
        report_md_path.write_text(md_report, encoding="utf-8")

        return ExportedArtifacts(
            package_id=package.package_id,
            incident_id=package.incident_id,
            package_json_path=str(pkg_json_path),
            report_markdown_path=str(report_md_path),
            reasoning_trace_path=str(trace_path),
        )
