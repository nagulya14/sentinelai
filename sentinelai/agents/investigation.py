"""Investigation Agent: hypotheses, bounded read-only tool execution, timeline & graph."""

from __future__ import annotations

import json
import re
import time
from typing import Any, Callable, Optional

from sentinelai.agents.models import InvestigationOutput, InvestigationPlan
from sentinelai.agents.prompts import INVESTIGATION_SYSTEM_INSTRUCTION, PROMPT_VERSIONS
from sentinelai.connectors import ConnectorQuery, ConnectorRegistry, ConnectorStatus
from sentinelai.graph import EvidenceGraph
from sentinelai.llm import LLMCallRequest, LLMStructuredResponse
from sentinelai.schemas import (
    DetectionResult,
    EvidenceItem,
    FailureDomain,
    Hypothesis,
    HypothesisStatus,
    IncidentSignal,
    ObservableTraceStep,
    TimelineEvent,
    UnavailableSourceRecord,
)
from sentinelai.security import PromptInjectionGuard, SecretMasker

LLMInvoker = Callable[[LLMCallRequest, type], LLMStructuredResponse]

_DOMAIN_EVIDENCE_TERMS: dict[FailureDomain, tuple[str, ...]] = {
    FailureDomain.SCHEMA_DATA_CONTRACT_CHANGE: ("schema", "column", "renamed", "contract", "field", "avro", "parquet", "no such column"),
    FailureDomain.SQL_TRANSFORMATION_ERROR: ("sql", "syntax", "query", "join", "cast", "division by zero", "dbt", "table"),
    FailureDomain.AUTH_PERMISSION_FAILURE: ("401", "403", "unauthorized", "forbidden", "permission", "iam", "credential", "token", "denied"),
    FailureDomain.API_FAILURE_RATE_LIMIT: ("429", "rate limit", "quota", "502", "503", "5xx", "throttl", "too many requests"),
    FailureDomain.GCP_DEGRADATION_MISCONFIG: ("gcp", "bigquery", "cloud", "pubsub", "gke", "gcs", "iam", "quota"),
    FailureDomain.CONNECTIVITY_PROBLEM: ("connection", "refused", "reset", "dns", "socket", "network", "tls", "ssl", "timeout", "unreachable"),
    FailureDomain.INFRA_CONFIG_CHANGE: ("config", "terraform", "helm", "env", "oom", "memory limit", "cpu limit", "deploy", "misconfig", "setting"),
    FailureDomain.DATA_QUALITY_PROBLEM: ("null", "duplicate", "freshness", "row count", "corrupt", "stale", "anomaly", "mismatch"),
    FailureDomain.DEPENDENCY_ISSUE: ("upstream", "downstream", "dependency", "import", "module", "version", "vendor", "package"),
    FailureDomain.APPLICATION_CODE_DEFECT: ("traceback", "exception", "typeerror", "keyerror", "valueerror", "indexerror", "bug", "error"),
    FailureDomain.DATA_PIPELINE_FAILURE: ("pipeline", "etl", "elt", "airflow", "dag", "spark", "batch", "ingestion", "failed"),
    FailureDomain.UNKNOWN: ("error", "fail", "exception", "timeout", "anomaly"),
}

_CONTRADICTION_RE = re.compile(
    r"(?i)\b(no\s+errors?|healthy|normal|exists\s+in|passed|0\s+failures?|"
    r"not\s+reproduced|unchanged|consistent|all\s+checks?\s+green|contradict)\b"
)


class InvestigationAgent:
    """Runs bounded, loop-safe, read-only investigations routed through ConnectorRegistry."""

    name = "investigation_agent"
    prompt_version = PROMPT_VERSIONS["investigation"]

    def __init__(
        self,
        connector_registry: ConnectorRegistry,
        *,
        max_steps: int = 12,
        max_connector_calls: int = 25,
        max_evidence_records: int = 100,
        max_runtime_seconds: float = 60.0,
    ) -> None:
        self.connector_registry = connector_registry
        self.max_steps = max_steps
        self.max_connector_calls = max_connector_calls
        self.max_evidence_records = max_evidence_records
        self.max_runtime_seconds = max_runtime_seconds
        self._masker = SecretMasker()
        self._prompt_guard = PromptInjectionGuard()

    def _link_evidence_and_score_hypotheses(
        self,
        hypotheses: list[Hypothesis],
        evidence_items: list[EvidenceItem],
        graph: EvidenceGraph,
    ) -> None:
        for hyp in hypotheses:
            terms = _DOMAIN_EVIDENCE_TERMS.get(hyp.failure_domain, ("error", "fail"))
            sup: list[str] = list(hyp.supporting_evidence_ids)
            con: list[str] = list(hyp.contradicting_evidence_ids)

            for ev in evidence_items:
                # Filter out prompt-injected lines before heuristic linkage
                clean_lines = [
                    line
                    for line in ev.masked_content.splitlines()
                    if not self._prompt_guard.detect(line)[0]
                ]
                clean_text = "\n".join(clean_lines).lower()
                if not clean_text.strip():
                    continue

                domain_hit = any(term in clean_text for term in terms)
                if not domain_hit:
                    continue

                if _CONTRADICTION_RE.search(clean_text):
                    if ev.evidence_id not in con:
                        con.append(ev.evidence_id)
                        graph.link_evidence_to_hypothesis(
                            ev.evidence_id,
                            hyp.hypothesis_id,
                            supports=False,
                            rationale=f"Content mentions {hyp.failure_domain.value} terms alongside healthy/contradicting signal.",
                        )
                else:
                    if ev.evidence_id not in sup:
                        sup.append(ev.evidence_id)
                        graph.link_evidence_to_hypothesis(
                            ev.evidence_id,
                            hyp.hypothesis_id,
                            supports=True,
                            rationale=f"Content matches {hyp.failure_domain.value} indicators.",
                        )

            hyp.supporting_evidence_ids = sup
            hyp.contradicting_evidence_ids = con

            if sup and not con:
                hyp.status = HypothesisStatus.SUPPORTED if len(sup) >= 2 else HypothesisStatus.WEAKLY_SUPPORTED
                hyp.score = round(min(0.95, 0.45 + 0.15 * len(sup)), 2)
                hyp.reasoning = f"Supported by {len(sup)} retrieved evidence item(s); no contradictions observed."
            elif sup and con:
                hyp.status = HypothesisStatus.INCONCLUSIVE
                hyp.score = round(max(0.15, min(0.65, 0.40 + 0.10 * len(sup) - 0.15 * len(con))), 2)
                hyp.reasoning = (
                    f"Mixed evidence: {len(sup)} supporting and {len(con)} contradicting item(s) preserved."
                )
            elif con and not sup:
                hyp.status = HypothesisStatus.REFUTED
                hyp.score = 0.05
                hyp.reasoning = f"Contradicted by {len(con)} retrieved evidence item(s)."
            else:
                hyp.status = HypothesisStatus.OPEN
                hyp.score = 0.10
                hyp.reasoning = "Insufficient retrieved evidence to support or refute this hypothesis."

    @staticmethod
    def _build_timeline(
        signal: IncidentSignal,
        evidence_items: list[EvidenceItem],
    ) -> list[TimelineEvent]:
        events: list[TimelineEvent] = []
        if signal.observed_at is not None:
            events.append(
                TimelineEvent(
                    timestamp=signal.observed_at,
                    timestamp_source="incident_signal.observed_at",
                    component=signal.source_system,
                    summary=f"Incident signal observed: {signal.title}",
                    event_type="signal_observed",
                )
            )
        events.append(
            TimelineEvent(
                timestamp=signal.received_at,
                timestamp_source="incident_signal.received_at",
                component="sentinelai_ingestion",
                summary=f"Incident ingested via {signal.input_channel.value}",
                event_type="signal_received",
            )
        )
        for ev in evidence_items:
            ts = ev.original_timestamp or ev.retrieval_timestamp
            ts_src = "evidence.original_timestamp" if ev.original_timestamp else "evidence.retrieval_timestamp"
            snippet = ev.masked_content.replace("\n", " ").strip()[:160]
            events.append(
                TimelineEvent(
                    timestamp=ts,
                    timestamp_source=ts_src,
                    component=ev.source_identifier,
                    summary=snippet,
                    evidence_id=ev.evidence_id,
                    event_type=ev.source.value,
                )
            )
        events.sort(
            key=lambda e: (
                e.timestamp is None,
                e.timestamp.isoformat() if e.timestamp is not None else "",
            )
        )
        return events

    def run(
        self,
        signal: IncidentSignal,
        detection: DetectionResult,
        *,
        invoke_llm: LLMInvoker,
        configured_targets: Optional[dict[str, Any]] = None,
        temperature: float = 0.0,
        seed: int | None = None,
        timeout_seconds: float = 30.0,
        step_offset: int = 0,
    ) -> InvestigationOutput:
        started_monotonic = time.monotonic()
        trace_steps: list[ObservableTraceStep] = []
        step_counter = step_offset

        def _trace(
            action: str,
            summary: str,
            *,
            evidence_ids: Optional[list[str]] = None,
            hypothesis_ids: Optional[list[str]] = None,
            connector_name: Optional[str] = None,
            status: str = "completed",
        ) -> None:
            nonlocal step_counter
            step_counter += 1
            trace_steps.append(
                ObservableTraceStep(
                    step_number=step_counter,
                    phase="INVESTIGATING",
                    actor=self.name,
                    action=action,
                    summary=summary,
                    evidence_ids_referenced=list(evidence_ids or []),
                    hypothesis_ids_referenced=list(hypothesis_ids or []),
                    connector_name=connector_name,
                    status=status,
                )
            )

        available_connectors = self.connector_registry.list_connectors()
        safe_targets, _, _ = self._masker.mask_object(configured_targets or {})
        context = {
            "incident_id": signal.incident_id,
            "title": self._masker.mask_text(signal.title).masked_text,
            "description": self._masker.mask_text(signal.description).masked_text,
            "affected_service_hints": signal.affected_service_hints,
            "uploaded_file_paths": signal.uploaded_file_paths,
            "detection": detection.model_dump(mode="json"),
            "available_connectors": available_connectors,
            "configured_targets": safe_targets,
        }
        request = LLMCallRequest(
            task_name="investigation_plan",
            prompt_version=self.prompt_version,
            system_instruction=INVESTIGATION_SYSTEM_INSTRUCTION,
            user_content=(
                "Create an InvestigationPlan JSON with competing hypotheses and read-only connector calls:\n"
                f"{json.dumps(context, indent=2, default=str)}"
            ),
            temperature=temperature,
            seed=seed,
            timeout_seconds=timeout_seconds,
            context_payload=context,
        )
        plan_response = invoke_llm(request, InvestigationPlan)
        plan: InvestigationPlan = plan_response.parsed

        graph = EvidenceGraph()
        graph.add_incident(signal)
        for comp in detection.affected_components:
            graph.add_component(comp, incident_id=signal.incident_id)
        for src_comp, dst_comp in plan.component_dependencies[:20]:
            graph.add_dependency(src_comp, dst_comp)

        hypotheses = plan.hypotheses[:6]
        for hyp in hypotheses:
            graph.add_hypothesis(hyp, incident_id=signal.incident_id)

        _trace(
            "investigation_planned",
            f"Generated {len(hypotheses)} hypothesis/es and {len(plan.planned_calls)} planned read-only call(s).",
            hypothesis_ids=[h.hypothesis_id for h in hypotheses],
        )

        evidence_items: list[EvidenceItem] = []
        unavailable_sources: list[UnavailableSourceRecord] = []
        limits_reached: list[str] = []
        seen_queries: set[str] = set()
        calls_executed = 0
        calls_blocked = 0
        steps_used = 0

        for planned in plan.planned_calls:
            if steps_used >= self.max_steps:
                limits_reached.append(f"max_steps ({self.max_steps})")
                _trace("limit_reached", f"Stopped investigation: reached max_steps={self.max_steps}.", status="limited")
                break
            if calls_executed >= self.max_connector_calls:
                limits_reached.append(f"max_connector_calls ({self.max_connector_calls})")
                _trace(
                    "limit_reached",
                    f"Stopped investigation: reached max_connector_calls={self.max_connector_calls}.",
                    status="limited",
                )
                break
            if len(evidence_items) >= self.max_evidence_records:
                limits_reached.append(f"max_evidence_records ({self.max_evidence_records})")
                _trace(
                    "limit_reached",
                    f"Stopped investigation: reached max_evidence_records={self.max_evidence_records}.",
                    status="limited",
                )
                break
            if (time.monotonic() - started_monotonic) >= self.max_runtime_seconds:
                limits_reached.append(f"max_runtime_seconds ({self.max_runtime_seconds})")
                _trace(
                    "limit_reached",
                    f"Stopped investigation: exceeded max_runtime_seconds={self.max_runtime_seconds}.",
                    status="limited",
                )
                break

            dedup_key = json.dumps(
                {
                    "connector": planned.connector_name,
                    "target": planned.target,
                    "parameters": planned.parameters,
                },
                sort_keys=True,
                default=str,
            )
            if dedup_key in seen_queries:
                _trace(
                    "duplicate_query_skipped",
                    f"Skipped duplicate connector query '{planned.connector_name}' ({planned.target}).",
                    connector_name=planned.connector_name,
                    status="skipped",
                )
                continue
            seen_queries.add(dedup_key)

            remaining_evidence = max(1, self.max_evidence_records - len(evidence_items))
            query = ConnectorQuery(
                incident_id=signal.incident_id,
                target=planned.target,
                parameters=planned.parameters,
                hypothesis_ids=planned.hypothesis_ids,
                max_items=min(remaining_evidence, 50),
                is_test_fixture=planned.is_test_fixture,
            )
            steps_used += 1
            calls_executed += 1
            result = self.connector_registry.invoke(
                planned.connector_name,
                query,
                actor=self.name,
            )

            if result.status == ConnectorStatus.BLOCKED:
                calls_blocked += 1
                _trace(
                    "connector_blocked",
                    f"Connector '{planned.connector_name}' blocked by read-only policy: {result.error_message}",
                    connector_name=planned.connector_name,
                    status="blocked",
                )
                continue

            if result.evidence_items:
                for item in result.evidence_items:
                    if len(evidence_items) >= self.max_evidence_records:
                        limits_reached.append(f"max_evidence_records ({self.max_evidence_records})")
                        break
                    evidence_items.append(item)
                    graph.add_evidence(item)

            for unavail in result.unavailable_sources:
                unavailable_sources.append(unavail)
                graph.add_unavailable_source(signal.incident_id, unavail)

            _trace(
                "connector_invoked",
                f"Connector '{planned.connector_name}' returned status={result.status.value} "
                f"({len(result.evidence_items)} evidence, {len(result.unavailable_sources)} unavailable).",
                evidence_ids=[e.evidence_id for e in result.evidence_items],
                hypothesis_ids=planned.hypothesis_ids,
                connector_name=planned.connector_name,
                status=result.status.value,
            )

        self._link_evidence_and_score_hypotheses(hypotheses, evidence_items, graph)
        # Refresh hypothesis nodes in graph with updated status & scores
        for hyp in hypotheses:
            graph.add_hypothesis(hyp, incident_id=signal.incident_id)

        timeline = self._build_timeline(signal, evidence_items)
        _trace(
            "investigation_synthesized",
            f"Linked {len(evidence_items)} evidence item(s) across {len(hypotheses)} hypothesis/es; "
            f"timeline has {len(timeline)} event(s); {len(graph.get_contradictions())} contradiction(s) preserved.",
            evidence_ids=[e.evidence_id for e in evidence_items],
            hypothesis_ids=[h.hypothesis_id for h in hypotheses],
        )

        return InvestigationOutput(
            hypotheses=hypotheses,
            evidence_items=evidence_items,
            unavailable_sources=unavailable_sources,
            timeline=timeline,
            evidence_graph=graph,
            connector_calls_executed=calls_executed,
            connector_calls_blocked=calls_blocked,
            limits_reached=list(dict.fromkeys(limits_reached)),
            trace_steps=trace_steps,
        )
