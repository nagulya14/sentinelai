"""Standalone, deterministic Evidence Auditor independent of DiagnosisAgent.

Does NOT rely on an LLM agreeing with the diagnosis and does NOT trust
model-reported confidence scores, explanations, or unverified hypotheses.
Produces claim-level verification outcomes:
  VERIFIED | PARTIALLY_SUPPORTED | UNSUPPORTED | CONTRADICTED | INCONCLUSIVE
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Literal, Optional

from sentinelai.graph import EvidenceGraph
from sentinelai.schemas import (
    AuditFinding,
    AuditFindingSeverity,
    AuditReport,
    ClaimAuditOutcome,
    ClaimVerificationResult,
    DiagnosisResult,
    EvidenceItem,
    FailureDomain,
    Hypothesis,
    IncidentSignal,
    UnavailableSourceRecord,
)
from sentinelai.security import PromptInjectionGuard

_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "into", "were", "was",
        "are", "has", "have", "had", "been", "not", "but", "all", "any", "can",
        "will", "due", "item", "items", "evidence", "source", "sources", "based",
        "supported", "confirmed", "probable", "inconclusive", "pending", "across",
        "independent", "verification", "missing", "conflicting", "details", "root",
        "cause", "suspected", "change", "observed", "retrieved", "line", "file",
    }
)

_DOMAIN_KEYWORDS: dict[FailureDomain, frozenset[str]] = {
    FailureDomain.DATA_PIPELINE_FAILURE: frozenset({"pipeline", "etl", "elt", "airflow", "dag", "spark", "beam", "batch", "ingestion", "worker", "crash", "backfill"}),
    FailureDomain.SCHEMA_DATA_CONTRACT_CHANGE: frozenset({"schema", "column", "field", "renamed", "contract", "avro", "parquet", "protobuf", "mismatch", "missing"}),
    FailureDomain.SQL_TRANSFORMATION_ERROR: frozenset({"sql", "syntax", "query", "join", "cast", "division", "zero", "dbt", "transformation", "table"}),
    FailureDomain.GCP_DEGRADATION_MISCONFIG: frozenset({"gcp", "bigquery", "cloud", "logging", "pubsub", "gke", "gcs", "vertex", "quota", "run"}),
    FailureDomain.AUTH_PERMISSION_FAILURE: frozenset({"401", "403", "unauthorized", "forbidden", "permission", "iam", "credential", "expired", "token", "denied", "auth"}),
    FailureDomain.CONNECTIVITY_PROBLEM: frozenset({"connection", "refused", "reset", "dns", "unreachable", "socket", "econnreset", "network", "tls", "ssl", "timeout"}),
    FailureDomain.INFRA_CONFIG_CHANGE: frozenset({"config", "terraform", "helm", "env", "memory", "oomkilled", "cpu", "deployment", "misconfig", "limit", "rollback"}),
    FailureDomain.API_FAILURE_RATE_LIMIT: frozenset({"429", "rate", "limit", "quota", "502", "503", "5xx", "api", "backoff", "throttl", "requests"}),
    FailureDomain.DEPENDENCY_ISSUE: frozenset({"upstream", "downstream", "dependency", "import", "module", "version", "conflict", "package", "vendor"}),
    FailureDomain.DATA_QUALITY_PROBLEM: frozenset({"null", "duplicate", "freshness", "row", "count", "anomaly", "corrupt", "stale", "negative", "quality"}),
    FailureDomain.APPLICATION_CODE_DEFECT: frozenset({"traceback", "exception", "typeerror", "keyerror", "valueerror", "indexerror", "attributeerror", "bug", "unhandled", "crash"}),
    FailureDomain.UNKNOWN: frozenset({"error", "fail", "failed", "failure", "exception", "anomaly", "timeout", "degraded"}),
}

_CONTRADICTION_RE = re.compile(
    r"(?i)\b(no\s+errors?|healthy|normal|exists\s+in|passed|0\s+failures?|"
    r"not\s+reproduced|unchanged|consistent|all\s+checks?\s+green|contradict)\b"
)
_EVD_ID_RE = re.compile(r"\bEVD-[A-Za-z0-9_-]+\b")
_TOKEN_RE = re.compile(r"[a-zA-Z0-9_]{3,}")


def _to_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _content_tokens(text: str) -> set[str]:
    return {t.lower() for t in _TOKEN_RE.findall(text or "") if t.lower() not in _STOPWORDS}


class EvidenceAuditor:
    """Independently audits factual claims, evidence integrity, provenance & causal chains."""

    name = "evidence_auditor"

    def __init__(
        self,
        *,
        stale_threshold_hours: float = 24.0,
        min_relevance_score: float = 0.12,
        max_clock_skew_minutes: float = 5.0,
    ) -> None:
        self.stale_threshold = timedelta(hours=stale_threshold_hours)
        self.min_relevance_score = min_relevance_score
        self.max_clock_skew = timedelta(minutes=max_clock_skew_minutes)
        self._prompt_guard = PromptInjectionGuard()

    def _clean_evidence_text(self, item: EvidenceItem) -> str:
        clean_lines = [
            line
            for line in (item.masked_content or "").splitlines()
            if not self._prompt_guard.detect(line)[0]
        ]
        return "\n".join(clean_lines)

    def _compute_support_score(
        self,
        *,
        claim_text: str,
        domain: FailureDomain,
        components: list[str],
        evidence_clean_text: str,
        source_identifier: str,
    ) -> float:
        combined_ev = f"{source_identifier}\n{evidence_clean_text}".lower()
        ev_tokens = _content_tokens(combined_ev)
        if not ev_tokens:
            return 0.0

        claim_tokens = _content_tokens(claim_text)
        domain_terms = set(_DOMAIN_KEYWORDS.get(domain, frozenset()))
        comp_tokens = _content_tokens(" ".join(components))

        overlap_claim = len(claim_tokens & ev_tokens)
        claim_ratio = overlap_claim / max(1, min(len(claim_tokens), 8)) if claim_tokens else 0.0

        domain_hits = sum(1 for kw in domain_terms if kw in combined_ev)
        domain_score = min(1.0, domain_hits / 2.0) if domain_hits else 0.0

        comp_hits = len(comp_tokens & ev_tokens)
        comp_score = 0.35 if comp_hits > 0 else 0.0

        score = max(claim_ratio * 0.75 + comp_score, domain_score * 0.65 + comp_score)
        return round(min(1.0, score), 3)

    def _is_relevant(
        self,
        *,
        support_score: float,
        domain: FailureDomain,
        components: list[str],
        evidence_clean_text: str,
        source_identifier: str,
    ) -> bool:
        if support_score >= self.min_relevance_score:
            return True
        combined_ev = f"{source_identifier}\n{evidence_clean_text}".lower()
        if any(kw in combined_ev for kw in _DOMAIN_KEYWORDS.get(domain, frozenset())):
            return True
        comp_tokens = _content_tokens(" ".join(components))
        if comp_tokens and any(tok in combined_ev for tok in comp_tokens):
            return True
        return False

    def _verify_single_claim(
        self,
        *,
        claim_id: str,
        claim_type: Literal["root_cause", "causal_step", "confirmed_finding", "hypothesis_assertion"],
        claim_text: str,
        referenced_ids: list[str],
        domain: FailureDomain,
        components: list[str],
        signal_observed_utc: Optional[datetime],
        evidence_by_id: dict[str, EvidenceItem],
        corrupted_ids: set[str],
        clean_text_by_id: dict[str, str],
        graph_contradiction_ids: set[str],
        diagnosis_is_inconclusive: bool,
        unavailable_sources: list[UnavailableSourceRecord],
        findings: list[AuditFinding],
        timestamp_anomalies: list[str],
    ) -> ClaimVerificationResult:
        unique_refs = list(dict.fromkeys(referenced_ids))
        valid_ids: list[str] = []
        invalid_ids: list[str] = []
        stale_ids: list[str] = []
        irrelevant_ids: list[str] = []
        contra_ids: list[str] = []
        prov_counts: dict[str, int] = {}
        support_scores: list[float] = []
        relevant_valid_ids: list[str] = []
        relevant_sources: set[str] = set()

        for eid in unique_refs:
            if eid in corrupted_ids:
                invalid_ids.append(eid)
                continue
            ev = evidence_by_id.get(eid)
            if ev is None:
                invalid_ids.append(eid)
                continue

            valid_ids.append(eid)
            prov = str(ev.metadata.get("evidence_provenance", "actual_retrieved"))
            prov_counts[prov] = prov_counts.get(prov, 0) + 1

            orig_utc = _to_utc(ev.original_timestamp)
            ret_utc = _to_utc(ev.retrieval_timestamp)
            if signal_observed_utc and orig_utc and (signal_observed_utc - orig_utc) > self.stale_threshold:
                stale_ids.append(eid)
                timestamp_anomalies.append(
                    f"Stale evidence {eid}: original_timestamp={orig_utc.isoformat()} precedes "
                    f"incident observed_at={signal_observed_utc.isoformat()} by > {self.stale_threshold}."
                )
            if orig_utc and ret_utc and (orig_utc - ret_utc) > self.max_clock_skew:
                timestamp_anomalies.append(
                    f"Future-dated evidence {eid}: original_timestamp={orig_utc.isoformat()} "
                    f"is after retrieval_timestamp={ret_utc.isoformat()}."
                )

            clean_text = clean_text_by_id.get(eid, "")
            score = self._compute_support_score(
                claim_text=claim_text,
                domain=domain,
                components=components,
                evidence_clean_text=clean_text,
                source_identifier=ev.source_identifier,
            )
            support_scores.append(score)

            is_contra = eid in graph_contradiction_ids or (
                bool(_CONTRADICTION_RE.search(clean_text))
                and self._is_relevant(
                    support_score=score,
                    domain=domain,
                    components=components,
                    evidence_clean_text=clean_text,
                    source_identifier=ev.source_identifier,
                )
            )
            if is_contra:
                contra_ids.append(eid)
                continue

            if not self._is_relevant(
                support_score=score,
                domain=domain,
                components=components,
                evidence_clean_text=clean_text,
                source_identifier=ev.source_identifier,
            ):
                irrelevant_ids.append(eid)
                continue

            relevant_valid_ids.append(eid)
            relevant_sources.add(ev.source.value)

        # Also check graph-level contradictions not explicitly listed in claim refs
        for g_cid in sorted(graph_contradiction_ids):
            if g_cid in evidence_by_id and g_cid not in contra_ids and claim_type == "root_cause":
                contra_ids.append(g_cid)

        avg_score = round(sum(support_scores) / len(support_scores), 3) if support_scores else 0.0

        # Determine claim outcome independently
        if invalid_ids:
            findings.append(
                AuditFinding(
                    severity=AuditFindingSeverity.CRITICAL,
                    claim_text=claim_text[:200],
                    referenced_evidence_ids=invalid_ids,
                    issue=f"Claim references missing, fabricated, or integrity-failed evidence ID(s): {invalid_ids}.",
                    action_taken="Rejected invalid evidence references and prevented confirmation.",
                )
            )

        if irrelevant_ids:
            findings.append(
                AuditFinding(
                    severity=AuditFindingSeverity.WARNING,
                    claim_text=claim_text[:200],
                    referenced_evidence_ids=irrelevant_ids,
                    issue=f"Evidence item(s) {irrelevant_ids} do not meaningfully support the claim text or domain.",
                    action_taken="Excluded irrelevant evidence from supporting verification.",
                )
            )

        if stale_ids:
            findings.append(
                AuditFinding(
                    severity=AuditFindingSeverity.WARNING,
                    claim_text=claim_text[:200],
                    referenced_evidence_ids=stale_ids,
                    issue=f"Evidence item(s) {stale_ids} exceed staleness threshold ({self.stale_threshold}).",
                    action_taken="Downgraded claim support due to stale evidence.",
                )
            )

        if contra_ids:
            findings.append(
                AuditFinding(
                    severity=AuditFindingSeverity.WARNING,
                    claim_text=claim_text[:200],
                    referenced_evidence_ids=contra_ids,
                    issue=f"Contradicting evidence item(s) {contra_ids} preserved against claim.",
                    action_taken="Preserved contradiction and blocked confirmation.",
                )
            )

        non_stale_relevant = [eid for eid in relevant_valid_ids if eid not in stale_ids]

        if not unique_refs:
            if claim_type == "root_cause" and diagnosis_is_inconclusive:
                outcome = ClaimAuditOutcome.INCONCLUSIVE
                rationale = "Diagnosis honestly marked inconclusive with no asserted supporting evidence."
            else:
                outcome = ClaimAuditOutcome.UNSUPPORTED
                rationale = "Claim cites zero evidence IDs."
                findings.append(
                    AuditFinding(
                        severity=AuditFindingSeverity.CRITICAL,
                        claim_text=claim_text[:200],
                        referenced_evidence_ids=[],
                        issue="Factual claim provides no traceable evidence IDs.",
                        action_taken="Marked claim UNSUPPORTED.",
                    )
                )
        elif not relevant_valid_ids:
            if contra_ids:
                outcome = ClaimAuditOutcome.CONTRADICTED
                rationale = f"Claim is contradicted by evidence {contra_ids} with zero supporting relevant items."
            elif invalid_ids:
                outcome = ClaimAuditOutcome.UNSUPPORTED
                rationale = f"All or remaining evidence IDs failed existence/integrity checks: {invalid_ids}."
            elif irrelevant_ids:
                outcome = ClaimAuditOutcome.UNSUPPORTED
                rationale = f"Cited evidence {irrelevant_ids} is irrelevant to the claim."
            else:
                outcome = ClaimAuditOutcome.UNSUPPORTED
                rationale = "No valid relevant evidence supports this claim."
        elif contra_ids and len(contra_ids) >= len(relevant_valid_ids):
            outcome = ClaimAuditOutcome.CONTRADICTED
            rationale = (
                f"Contradicting evidence ({len(contra_ids)}) equals or outweighs supporting "
                f"relevant evidence ({len(relevant_valid_ids)})."
            )
        elif invalid_ids or irrelevant_ids or contra_ids or not non_stale_relevant:
            outcome = ClaimAuditOutcome.PARTIALLY_SUPPORTED
            reasons: list[str] = []
            if invalid_ids:
                reasons.append(f"invalid={invalid_ids}")
            if irrelevant_ids:
                reasons.append(f"irrelevant={irrelevant_ids}")
            if contra_ids:
                reasons.append(f"contradicted_by={contra_ids}")
            if not non_stale_relevant:
                reasons.append(f"stale={stale_ids}")
            rationale = f"Claim has valid support {relevant_valid_ids} but issues remain: {', '.join(reasons)}."
        elif claim_type == "root_cause" and len(non_stale_relevant) < 2 and unavailable_sources:
            outcome = ClaimAuditOutcome.PARTIALLY_SUPPORTED
            rationale = (
                f"Single supporting evidence item {non_stale_relevant} with "
                f"{len(unavailable_sources)} unavailable source(s); insufficient for full multi-source confirmation."
            )
        else:
            outcome = ClaimAuditOutcome.VERIFIED
            rationale = (
                f"Verified against {len(non_stale_relevant)} valid, relevant, non-stale evidence item(s) "
                f"across {len(relevant_sources)} source type(s)."
            )

        return ClaimVerificationResult(
            claim_id=claim_id,
            claim_type=claim_type,
            claim_text=claim_text,
            referenced_evidence_ids=unique_refs,
            valid_evidence_ids=valid_ids,
            invalid_evidence_ids=invalid_ids,
            stale_evidence_ids=stale_ids,
            irrelevant_evidence_ids=irrelevant_ids,
            contradicting_evidence_ids=contra_ids,
            evidence_provenance_breakdown=prov_counts,
            semantic_support_score=avg_score,
            outcome=outcome,
            rationale=rationale,
        )

    def audit(
        self,
        signal: IncidentSignal,
        diagnosis: DiagnosisResult,
        evidence_items: list[EvidenceItem],
        *,
        unavailable_sources: Optional[list[UnavailableSourceRecord]] = None,
        evidence_graph: Optional[EvidenceGraph] = None,
        hypotheses: Optional[list[Hypothesis]] = None,
    ) -> tuple[AuditReport, DiagnosisResult]:
        """Independently verify diagnosis claims and return (AuditReport, audited DiagnosisResult)."""
        unavail_list = list(unavailable_sources or [])
        audited_diag = diagnosis.model_copy(deep=True)
        status_before = diagnosis.diagnosis_status
        model_conf = diagnosis.confidence
        findings: list[AuditFinding] = []
        timestamp_anomalies: list[str] = []
        downgrade_reasons: list[str] = []

        # 1. Index evidence & verify SHA-256 content integrity
        evidence_by_id: dict[str, EvidenceItem] = {}
        corrupted_ids: set[str] = set()
        clean_text_by_id: dict[str, str] = {}
        provenance_breakdown: dict[str, int] = {}

        for ev in evidence_items:
            evidence_by_id[ev.evidence_id] = ev
            recomputed_sha = hashlib.sha256(ev.masked_content.encode("utf-8")).hexdigest()
            if recomputed_sha != ev.content_sha256:
                corrupted_ids.add(ev.evidence_id)
                findings.append(
                    AuditFinding(
                        severity=AuditFindingSeverity.CRITICAL,
                        claim_text="Evidence integrity verification",
                        referenced_evidence_ids=[ev.evidence_id],
                        issue=(
                            f"SHA-256 integrity mismatch for {ev.evidence_id}: "
                            f"stored={ev.content_sha256}, recomputed={recomputed_sha}."
                        ),
                        action_taken="Treated evidence record as invalid/untrusted.",
                    )
                )
            clean_text_by_id[ev.evidence_id] = self._clean_evidence_text(ev)
            prov = str(ev.metadata.get("evidence_provenance", "actual_retrieved"))
            provenance_breakdown[prov] = provenance_breakdown.get(prov, 0) + 1
            if ev.prompt_injection_flagged:
                provenance_breakdown["prompt_injection_flagged"] = (
                    provenance_breakdown.get("prompt_injection_flagged", 0) + 1
                )

        if provenance_breakdown.get("synthetic_test_fixture", 0) > 0:
            findings.append(
                AuditFinding(
                    severity=AuditFindingSeverity.INFO,
                    claim_text="Evidence provenance distinction",
                    referenced_evidence_ids=[],
                    issue=(
                        f"{provenance_breakdown['synthetic_test_fixture']} evidence record(s) are labelled "
                        "synthetic_test_fixture (not live retrieved data)."
                    ),
                    action_taken="Recorded provenance distinction explicitly in audit report.",
                )
            )

        # Gather contradiction IDs from EvidenceGraph
        graph_contradiction_ids: set[str] = set()
        if evidence_graph is not None:
            for c in evidence_graph.get_contradictions():
                cid = c.get("evidence_id")
                if isinstance(cid, str):
                    graph_contradiction_ids.add(cid)

        signal_obs_utc = _to_utc(signal.observed_at)
        components = list(dict.fromkeys(audited_diag.affected_components or signal.affected_service_hints))

        # 2. Verify structured claims
        claim_verifications: list[ClaimVerificationResult] = []
        seq = 1

        root_claim = self._verify_single_claim(
            claim_id=f"CLM-{seq:03d}",
            claim_type="root_cause",
            claim_text=audited_diag.root_cause_summary,
            referenced_ids=audited_diag.supporting_evidence_ids,
            domain=audited_diag.failure_domain,
            components=components,
            signal_observed_utc=signal_obs_utc,
            evidence_by_id=evidence_by_id,
            corrupted_ids=corrupted_ids,
            clean_text_by_id=clean_text_by_id,
            graph_contradiction_ids=graph_contradiction_ids,
            diagnosis_is_inconclusive=(audited_diag.diagnosis_status == "inconclusive"),
            unavailable_sources=unavail_list,
            findings=findings,
            timestamp_anomalies=timestamp_anomalies,
        )
        claim_verifications.append(root_claim)

        step_results: list[ClaimVerificationResult] = []
        step_earliest_ts: list[Optional[datetime]] = []
        for step in audited_diag.causal_chain:
            seq += 1
            step_claim_text = f"{step.component}: {step.mechanism} -> {step.effect}"
            s_res = self._verify_single_claim(
                claim_id=f"CLM-{seq:03d}",
                claim_type="causal_step",
                claim_text=step_claim_text,
                referenced_ids=step.evidence_ids,
                domain=audited_diag.failure_domain,
                components=components,
                signal_observed_utc=signal_obs_utc,
                evidence_by_id=evidence_by_id,
                corrupted_ids=corrupted_ids,
                clean_text_by_id=clean_text_by_id,
                graph_contradiction_ids=set(),  # evaluate causal step on its own cited items
                diagnosis_is_inconclusive=False,
                unavailable_sources=[],
                findings=findings,
                timestamp_anomalies=timestamp_anomalies,
            )
            claim_verifications.append(s_res)
            step_results.append(s_res)
            valid_ts = [
                _to_utc(evidence_by_id[eid].original_timestamp)
                for eid in s_res.valid_evidence_ids
                if eid in evidence_by_id and evidence_by_id[eid].original_timestamp is not None
            ]
            step_earliest_ts.append(min(valid_ts) if valid_ts else None)

        for finding_text in audited_diag.confirmed_findings:
            seq += 1
            cited_ids = _EVD_ID_RE.findall(finding_text)
            c_res = self._verify_single_claim(
                claim_id=f"CLM-{seq:03d}",
                claim_type="confirmed_finding",
                claim_text=finding_text,
                referenced_ids=cited_ids,
                domain=audited_diag.failure_domain,
                components=components,
                signal_observed_utc=signal_obs_utc,
                evidence_by_id=evidence_by_id,
                corrupted_ids=corrupted_ids,
                clean_text_by_id=clean_text_by_id,
                graph_contradiction_ids=set(),
                diagnosis_is_inconclusive=False,
                unavailable_sources=[],
                findings=findings,
                timestamp_anomalies=timestamp_anomalies,
            )
            claim_verifications.append(c_res)

        # 3. Check causal chain consistency & chronological ordering
        causal_chain_consistent = True
        if audited_diag.causal_chain:
            if any(
                r.outcome in {ClaimAuditOutcome.UNSUPPORTED, ClaimAuditOutcome.CONTRADICTED}
                for r in step_results
            ):
                causal_chain_consistent = False
                downgrade_reasons.append("One or more causal chain steps are UNSUPPORTED or CONTRADICTED.")
            for idx in range(len(step_earliest_ts) - 1):
                t1 = step_earliest_ts[idx]
                t2 = step_earliest_ts[idx + 1]
                if t1 is not None and t2 is not None and (t1 - t2) > self.max_clock_skew:
                    causal_chain_consistent = False
                    msg = (
                        f"Causal chain timestamp inversion between step {idx + 1} "
                        f"({t1.isoformat()}) and step {idx + 2} ({t2.isoformat()})."
                    )
                    timestamp_anomalies.append(msg)
                    findings.append(
                        AuditFinding(
                            severity=AuditFindingSeverity.WARNING,
                            claim_text=f"Causal chain order step {idx + 1} -> {idx + 2}",
                            referenced_evidence_ids=[],
                            issue=msg,
                            action_taken="Flagged causal chain as chronologically inconsistent.",
                        )
                    )
        else:
            causal_chain_consistent = audited_diag.diagnosis_status == "inconclusive"

        # Aggregate report sets
        all_invalid = sorted({eid for c in claim_verifications for eid in c.invalid_evidence_ids})
        all_stale = sorted({eid for c in claim_verifications for eid in c.stale_evidence_ids})
        all_irrelevant = sorted({eid for c in claim_verifications for eid in c.irrelevant_evidence_ids})
        all_contra = sorted({eid for c in claim_verifications for eid in c.contradicting_evidence_ids})
        all_valid_referenced = {eid for c in claim_verifications for eid in c.valid_evidence_ids}
        unreferenced = sorted(eid for eid in evidence_by_id.keys() if eid not in all_valid_referenced)

        verified_count = sum(1 for c in claim_verifications if c.outcome == ClaimAuditOutcome.VERIFIED)
        rejected_count = sum(
            1
            for c in claim_verifications
            if c.outcome in {ClaimAuditOutcome.UNSUPPORTED, ClaimAuditOutcome.CONTRADICTED}
        )

        # 4. Enforce non-promotion & honest downgrading on audited DiagnosisResult
        invalid_set = set(all_invalid)
        irrelevant_set = set(all_irrelevant)
        audited_diag.supporting_evidence_ids = [
            eid
            for eid in audited_diag.supporting_evidence_ids
            if eid not in invalid_set and eid not in irrelevant_set
        ]
        cleaned_chain = []
        for step in audited_diag.causal_chain:
            step.evidence_ids = [
                eid for eid in step.evidence_ids if eid not in invalid_set and eid not in irrelevant_set
            ]
            if step.evidence_ids:
                cleaned_chain.append(step)
        audited_diag.causal_chain = cleaned_chain

        # Never promote inconclusive/probable to confirmed; UNKNOWN domain can never be confirmed
        tainted_support_ids = sorted(
            eid
            for eid in audited_diag.supporting_evidence_ids
            if eid in evidence_by_id and evidence_by_id[eid].prompt_injection_flagged
        )
        if tainted_support_ids:
            findings.append(
                AuditFinding(
                    severity=AuditFindingSeverity.WARNING,
                    claim_text="Prompt-injection taint check",
                    referenced_evidence_ids=tainted_support_ids,
                    issue=(
                        f"Supporting evidence item(s) {tainted_support_ids} contained embedded "
                        "prompt-injection patterns."
                    ),
                    action_taken="Prevented automatic confirmation and flagged for heightened human review.",
                )
            )
        if status_before == "confirmed":
            if audited_diag.failure_domain == FailureDomain.UNKNOWN:
                downgrade_reasons.append(
                    "Failure domain is UNKNOWN; an unclassified root cause cannot be marked confirmed."
                )
            if tainted_support_ids:
                downgrade_reasons.append(
                    f"Supporting evidence tainted by prompt-injection pattern(s): {tainted_support_ids}."
                )
            if all_invalid:
                downgrade_reasons.append(f"Invalid/fabricated/corrupted evidence ID(s) cited: {all_invalid}.")
            if root_claim.outcome != ClaimAuditOutcome.VERIFIED:
                downgrade_reasons.append(f"Root cause claim audit outcome is {root_claim.outcome.value} (not VERIFIED).")
            if len(audited_diag.supporting_evidence_ids) < 2:
                downgrade_reasons.append("Fewer than 2 valid relevant supporting evidence items remain for confirmation.")
            if not causal_chain_consistent:
                downgrade_reasons.append("Causal chain failed independent consistency verification.")
            if all_contra:
                downgrade_reasons.append(f"Contradicting evidence remains unresolved: {all_contra}.")

            if downgrade_reasons:
                audited_diag.is_root_cause_confirmed = False
                if root_claim.outcome in {ClaimAuditOutcome.UNSUPPORTED, ClaimAuditOutcome.CONTRADICTED}:
                    audited_diag.diagnosis_status = "inconclusive"
                else:
                    audited_diag.diagnosis_status = "probable"
                audited_diag.uncertainty_notes.extend(
                    f"EvidenceAuditor downgrade: {reason}" for reason in downgrade_reasons
                )
        elif status_before == "probable":
            audited_diag.is_root_cause_confirmed = False
            if root_claim.outcome in {ClaimAuditOutcome.UNSUPPORTED, ClaimAuditOutcome.CONTRADICTED}:
                reason = f"Probable diagnosis downgraded to inconclusive: root cause claim is {root_claim.outcome.value}."
                downgrade_reasons.append(reason)
                audited_diag.diagnosis_status = "inconclusive"
                audited_diag.uncertainty_notes.append(f"EvidenceAuditor downgrade: {reason}")
        else:
            audited_diag.is_root_cause_confirmed = False
            audited_diag.diagnosis_status = "inconclusive"

        # 5. Compute overall outcome & evidence strength (distinct from model confidence)
        if all_contra and root_claim.outcome == ClaimAuditOutcome.CONTRADICTED:
            overall_outcome = ClaimAuditOutcome.CONTRADICTED
            evidence_strength: Literal["strong", "moderate", "weak", "insufficient", "contradicted"] = "contradicted"
        elif root_claim.outcome == ClaimAuditOutcome.UNSUPPORTED:
            overall_outcome = ClaimAuditOutcome.UNSUPPORTED
            evidence_strength = "insufficient"
        elif root_claim.outcome == ClaimAuditOutcome.INCONCLUSIVE:
            overall_outcome = ClaimAuditOutcome.INCONCLUSIVE
            evidence_strength = "insufficient"
        elif (
            root_claim.outcome == ClaimAuditOutcome.VERIFIED
            and not all_invalid
            and not all_contra
            and causal_chain_consistent
            and rejected_count == 0
        ):
            overall_outcome = ClaimAuditOutcome.VERIFIED
            relevant_sources = {
                evidence_by_id[eid].source.value
                for eid in root_claim.valid_evidence_ids
                if eid in evidence_by_id and eid not in irrelevant_set
            }
            evidence_strength = "strong" if len(relevant_sources) >= 2 else "moderate"
        else:
            overall_outcome = ClaimAuditOutcome.PARTIALLY_SUPPORTED
            evidence_strength = "weak" if (all_invalid or all_contra or all_stale) else "moderate"

        passed = (
            overall_outcome in {ClaimAuditOutcome.VERIFIED, ClaimAuditOutcome.PARTIALLY_SUPPORTED}
            and len(all_invalid) == 0
            and rejected_count == 0
        )

        summary = (
            f"Overall audit outcome: {overall_outcome.value} "
            f"(evidence_strength={evidence_strength}, model_reported_confidence={model_conf:.2f}, "
            f"verified={verified_count}, rejected={rejected_count}, "
            f"invalid_ids={len(all_invalid)}, contradictions={len(all_contra)}, "
            f"status {status_before} -> {audited_diag.diagnosis_status})."
        )

        report = AuditReport(
            passed=passed,
            overall_outcome=overall_outcome,
            verified_claim_count=verified_count,
            rejected_claim_count=rejected_count,
            contradiction_count=len(all_contra),
            unreferenced_evidence_ids=unreferenced,
            missing_or_invalid_evidence_ids=all_invalid,
            stale_evidence_ids=all_stale,
            irrelevant_evidence_ids=all_irrelevant,
            provenance_breakdown=provenance_breakdown,
            timestamp_anomalies=timestamp_anomalies,
            claim_verifications=claim_verifications,
            findings=findings,
            model_reported_confidence=model_conf,
            audit_evidence_strength=evidence_strength,
            diagnosis_status_before_audit=status_before,
            diagnosis_status_after_audit=audited_diag.diagnosis_status,
            downgrade_reasons=downgrade_reasons,
            causal_chain_consistent=causal_chain_consistent,
            summary=summary,
        )
        return report, audited_diag
