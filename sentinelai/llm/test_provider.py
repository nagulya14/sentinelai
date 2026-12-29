"""Explicitly labelled deterministic test-mode provider (NOT a live LLM).

Uses general, feature-based SRE heuristics across all 12 failure domains so that
end-to-end orchestration, evidence grounding, contradiction handling, and testing
work reliably without API keys. Never claims to be live AI inference and never
fabricates token counts.
"""

from __future__ import annotations

import re
import time
from typing import Any, Literal, Type

from sentinelai.llm.base import (
    BaseLLMProvider,
    LLMCallRecord,
    LLMCallRequest,
    LLMStructuredResponse,
    T,
)
from sentinelai.schemas import (
    CausalStep,
    DetectionResult,
    DiagnosisResult,
    FailureDomain,
    Hypothesis,
    HypothesisStatus,
    RemediationRecommendation,
    RemediationStep,
    SeverityLevel,
    utc_now,
)
from sentinelai.security import PromptInjectionGuard

_DOMAIN_SIGNALS: list[tuple[FailureDomain, tuple[str, ...]]] = [
    (
        FailureDomain.SCHEMA_DATA_CONTRACT_CHANGE,
        ("schema", "column", "missing field", "renamed", "contract", "avro", "parquet", "protobuf", "unexpected field", "no such column"),
    ),
    (
        FailureDomain.SQL_TRANSFORMATION_ERROR,
        ("sql", "syntax error", "query failed", "division by zero", "join explosion", "cast failed", "dbt", "transformation", "group by"),
    ),
    (
        FailureDomain.AUTH_PERMISSION_FAILURE,
        ("401", "403", "unauthorized", "forbidden", "permission denied", "iam", "credential", "expired token", "access denied", "auth fail"),
    ),
    (
        FailureDomain.API_FAILURE_RATE_LIMIT,
        ("429", "rate limit", "too many requests", "quota exceeded", "502", "503", "5xx", "api failure", "backoff", "throttl"),
    ),
    (
        FailureDomain.GCP_DEGRADATION_MISCONFIG,
        ("gcp", "bigquery", "cloud logging", "cloud run", "pubsub", "gke", "gcs", "vertex", "cloud sql", "google cloud"),
    ),
    (
        FailureDomain.CONNECTIVITY_PROBLEM,
        ("connection refused", "connection reset", "dns", "unreachable", "socket", "econnreset", "network", "tls", "ssl handshake", "timed out"),
    ),
    (
        FailureDomain.INFRA_CONFIG_CHANGE,
        ("config", "terraform", "helm", "env var", "memory limit", "oomkilled", "cpu limit", "deployment", "misconfig", "rollback"),
    ),
    (
        FailureDomain.DATA_QUALITY_PROBLEM,
        ("null rate", "duplicate", "freshness", "row count", "anomaly", "corrupt", "stale data", "negative value", "out of range", "data quality"),
    ),
    (
        FailureDomain.DEPENDENCY_ISSUE,
        ("upstream", "downstream", "dependency", "import error", "module not found", "version conflict", "package", "third-party", "vendor"),
    ),
    (
        FailureDomain.APPLICATION_CODE_DEFECT,
        ("traceback", "exception", "nullpointer", "typeerror", "keyerror", "valueerror", "indexerror", "attributeerror", "bug", "segfault", "unhandled"),
    ),
    (
        FailureDomain.DATA_PIPELINE_FAILURE,
        ("pipeline", "etl", "elt", "airflow", "dag", "spark", "beam", "batch job", "ingestion", "backfill", "worker crash"),
    ),
]

_FALSE_ALARM_PATTERNS = re.compile(
    r"(?i)\b(scheduled\s+(?:maintenance|drill|test|canary)|synthetic\s+(?:drill|test|probe)|"
    r"dry[- ]?run|chaos\s+exercise|game\s+day|false\s+alarm|auto[- ]?recovered\s+transient|"
    r"expected\s+alert\s+during|no\s+user\s+impact\s+drill|test\s+alert\s+only)\b"
)

_ACTIONABLE_ERROR_PATTERNS = re.compile(
    r"(?i)\b(error|fail(?:ed|ure)?|exception|crash(?:ed)?|outage|down|timeout|timed\s+out|"
    r"5\d\d|429|401|403|oom|missing\s+column|schema|denied|unhealthy|degrad(?:ed|ation)|"
    r"corrupt|stale|spike|drift|refused|unreachable|mismatch|broken)\b"
)

_SEV1_PATTERNS = re.compile(r"(?i)\b(sev1|p0|critical|complete\s+outage|data\s+loss|production\s+down|all\s+users)\b")
_SEV2_PATTERNS = re.compile(r"(?i)\b(sev2|p1|major|high|sla\s+breach|outage|failed|5\d\d|auth|permission|schema)\b")
_SEV3_PATTERNS = re.compile(r"(?i)\b(sev3|p2|degrad|latency|retry|rate\s+limit|stale|warning|warn|timeout)\b")


def _score_domains(text: str) -> list[tuple[FailureDomain, int, list[str]]]:
    low = text.lower()
    scored: list[tuple[FailureDomain, int, list[str]]] = []
    for domain, keywords in _DOMAIN_SIGNALS:
        hits = [kw for kw in keywords if kw in low]
        if hits:
            scored.append((domain, len(hits), hits))
    scored.sort(key=lambda item: (-item[1], item[0].value))
    return scored


def _extract_components(context: dict[str, Any]) -> list[str]:
    hints = context.get("affected_service_hints") or []
    return list(dict.fromkeys(str(h).strip() for h in hints if str(h).strip()))


def _strip_injected_lines(text: str, guard: PromptInjectionGuard) -> str:
    clean_lines: list[str] = []
    for line in (text or "").splitlines():
        hit, _ = guard.detect(line)
        if not hit:
            clean_lines.append(line)
    return "\n".join(clean_lines)


def _is_contradicting_text(text: str) -> bool:
    low = text.lower()
    return bool(
        re.search(
            r"\b(no\s+errors?|healthy|normal|exists\s+in|passed|0\s+failures?|"
            r"not\s+reproduced|unchanged|consistent|all\s+checks?\s+green|contradict)\b",
            low,
        )
    )


class DeterministicTestLLMProvider(BaseLLMProvider):
    """Rule-based deterministic provider explicitly separated from live LLM inference."""

    provider_name = "deterministic_test"
    model_id = "deterministic-rule-engine"
    model_version = "1.0.0"
    runtime_mode: Literal["live_llm", "deterministic_test_mode"] = "deterministic_test_mode"

    def __init__(self) -> None:
        self._prompt_guard = PromptInjectionGuard()

    def _build_detection(self, ctx: dict[str, Any]) -> DetectionResult:
        title = str(ctx.get("title", ""))
        description = str(ctx.get("description", ""))
        raw_payload = str(ctx.get("raw_payload", ""))
        combined = f"{title}\n{description}\n{raw_payload}"
        components = _extract_components(ctx)

        # False alarm check (scheduled drills, dry-runs, explicitly non-impacting synthetic tests)
        fp_match = _FALSE_ALARM_PATTERNS.search(combined)
        if fp_match:
            return DetectionResult(
                is_genuine_incident=False,
                is_false_positive=True,
                verdict="false_alarm",
                false_positive_reason=(
                    f"Signal indicates non-incident activity ('{fp_match.group(0)}')."
                ),
                failure_domain=FailureDomain.UNKNOWN,
                severity=SeverityLevel.INFO,
                severity_criteria_applied=["INFO: matched scheduled/synthetic/false-alarm indicator"],
                confidence=0.88,
                rationale=(
                    "Deterministic test mode classified signal as a false alarm based on explicit "
                    "non-incident indicators in the incoming signal."
                ),
                affected_components=components,
                supporting_signal_notes=[f"Matched false-alarm indicator: '{fp_match.group(0)}'."],
                uncertainty_notes=[
                    "Classification performed in deterministic_test_mode (no live LLM inference)."
                ],
            )

        scored = _score_domains(combined)
        actionable_hits = _ACTIONABLE_ERROR_PATTERNS.findall(combined)

        # Inconclusive check: vague/minimal signal without clear failure indicators
        if not scored and not actionable_hits:
            return DetectionResult(
                is_genuine_incident=False,
                is_false_positive=False,
                verdict="inconclusive",
                failure_domain=FailureDomain.UNKNOWN,
                severity=SeverityLevel.SEV4,
                severity_criteria_applied=["SEV4/inconclusive: no actionable failure keywords detected"],
                confidence=0.35,
                rationale=(
                    "Incoming signal lacks clear failure indicators or known domain characteristics; "
                    "refusing to force a failure-domain classification."
                ),
                affected_components=components,
                supporting_signal_notes=["Signal text is ambiguous or lacks observable failure symptoms."],
                uncertainty_notes=[
                    "Additional telemetry/logs required to distinguish genuine incident from noise.",
                    "Classification performed in deterministic_test_mode.",
                ],
            )

        primary_domain = scored[0][0] if scored else FailureDomain.UNKNOWN
        matched_kws = scored[0][2] if scored else []

        # Explicit severity assignment criteria
        criteria: list[str] = []
        env = str(ctx.get("environment", "production")).lower()
        if _SEV1_PATTERNS.search(combined):
            severity = SeverityLevel.SEV1
            criteria.append("SEV1: critical outage/data-loss/P0 indicator matched")
        elif _SEV2_PATTERNS.search(combined):
            severity = SeverityLevel.SEV2
            criteria.append("SEV2: major/failure/auth/schema/5xx/SLA indicator matched")
        elif _SEV3_PATTERNS.search(combined):
            severity = SeverityLevel.SEV3
            criteria.append("SEV3: degradation/latency/retry/warning/timeout indicator matched")
        else:
            severity = SeverityLevel.SEV4
            criteria.append("SEV4: genuine anomaly without critical/major severity markers")

        if env in {"dev", "development", "staging"} and severity == SeverityLevel.SEV1:
            severity = SeverityLevel.SEV2
            criteria.append(f"Downgraded one level for non-production environment '{env}'")

        conf = min(0.92, 0.55 + 0.08 * len(matched_kws) + (0.07 if actionable_hits else 0.0))
        if primary_domain == FailureDomain.UNKNOWN:
            conf = min(conf, 0.50)

        notes = [f"Matched failure keywords: {matched_kws}."] if matched_kws else []
        if actionable_hits:
            notes.append(f"Actionable error terms detected: {sorted(set(h.lower() for h in actionable_hits))[:6]}.")
        uncertainty: list[str] = []
        if len(scored) > 1:
            alt_names = [item[0].value for item in scored[1:3]]
            uncertainty.append(f"Signal also contains secondary indicators for: {alt_names}.")
        if primary_domain == FailureDomain.UNKNOWN:
            uncertainty.append("Failure domain could not be confidently mapped; using UNKNOWN.")
        if not components:
            uncertainty.append("No affected service/component hints supplied in incoming signal.")

        return DetectionResult(
            is_genuine_incident=True,
            is_false_positive=False,
            verdict="genuine_incident",
            failure_domain=primary_domain,
            severity=severity,
            severity_criteria_applied=criteria,
            confidence=round(conf, 2),
            rationale=(
                f"Classified as {primary_domain.value} ({severity.value}) based on signal indicators."
            ),
            affected_components=components,
            supporting_signal_notes=notes,
            uncertainty_notes=uncertainty,
        )

    def _build_investigation_plan(
        self,
        ctx: dict[str, Any],
        response_model: Type[T],
    ) -> T:
        detection = ctx.get("detection", {}) or {}
        primary_domain_str = str(detection.get("failure_domain", FailureDomain.UNKNOWN.value))
        try:
            primary_domain = FailureDomain(primary_domain_str)
        except ValueError:
            primary_domain = FailureDomain.UNKNOWN

        title = str(ctx.get("title", ""))
        description = str(ctx.get("description", ""))
        available_connectors: list[str] = list(ctx.get("available_connectors", []))
        uploaded_files: list[str] = list(ctx.get("uploaded_file_paths", []))
        targets: dict[str, Any] = dict(ctx.get("configured_targets", {}) or {})
        components = _extract_components(ctx)

        scored = _score_domains(f"{title}\n{description}")
        candidate_domains: list[FailureDomain] = [primary_domain]
        for dom, _, _ in scored:
            if dom not in candidate_domains:
                candidate_domains.append(dom)
        # Always include at least one competing alternative hypothesis
        fallback_alts = [
            FailureDomain.INFRA_CONFIG_CHANGE,
            FailureDomain.DEPENDENCY_ISSUE,
            FailureDomain.APPLICATION_CODE_DEFECT,
            FailureDomain.UNKNOWN,
        ]
        for alt in fallback_alts:
            if len(candidate_domains) >= 3:
                break
            if alt not in candidate_domains:
                candidate_domains.append(alt)

        hypotheses: list[dict[str, Any]] = []
        for idx, dom in enumerate(candidate_domains[:3], start=1):
            is_primary = idx == 1
            hypotheses.append(
                {
                    "hypothesis_id": f"HYP-{idx}",
                    "title": (
                        f"Primary hypothesis: {dom.value.replace('_', ' ')}"
                        if is_primary
                        else f"Competing hypothesis: {dom.value.replace('_', ' ')}"
                    ),
                    "description": (
                        f"Evaluate whether available logs, schemas, config, or history confirm "
                        f"{dom.value} as the cause of '{title[:120]}'."
                    ),
                    "failure_domain": dom.value,
                    "status": HypothesisStatus.OPEN.value,
                    "evidence_to_support": [
                        f"Direct error/change records linked to {dom.value}",
                        "Temporal alignment prior to observed incident timestamp",
                    ],
                    "evidence_to_contradict": [
                        f"Healthy/unchanged state in {dom.value}-related sources",
                        "Root trigger clearly attributed to an unrelated component",
                    ],
                    "required_evidence_hints": ["application_logs", "config_infra", "sql_database", "github_repo"],
                }
            )

        hyp_ids = [h["hypothesis_id"] for h in hypotheses]
        planned_calls: list[dict[str, Any]] = []
        missing_notes: list[str] = []

        # Uploaded artifacts
        if "read_uploaded_file" in available_connectors:
            for path in uploaded_files:
                planned_calls.append(
                    {
                        "connector_name": "read_uploaded_file",
                        "target": path,
                        "parameters": {},
                        "hypothesis_ids": hyp_ids,
                        "rationale": "Inspect user-uploaded incident artifact.",
                    }
                )

        # Log files
        if "read_application_logs" in available_connectors:
            for log_path in targets.get("log_files", []) or []:
                planned_calls.append(
                    {
                        "connector_name": "read_application_logs",
                        "target": str(log_path),
                        "parameters": {"level": ""},
                        "hypothesis_ids": hyp_ids,
                        "rationale": "Retrieve application log lines for error and timeline analysis.",
                    }
                )

        # Config files
        if "read_config_infra" in available_connectors:
            for cfg_path in targets.get("config_files", []) or []:
                planned_calls.append(
                    {
                        "connector_name": "read_config_infra",
                        "target": str(cfg_path),
                        "parameters": {},
                        "hypothesis_ids": hyp_ids,
                        "rationale": "Inspect configuration files for drift or misconfiguration.",
                    }
                )

        # SQLite databases (schema inspection only by default)
        if "query_sql_readonly" in available_connectors:
            for db_path in targets.get("sql_databases", []) or []:
                planned_calls.append(
                    {
                        "connector_name": "query_sql_readonly",
                        "target": str(db_path),
                        "parameters": {"mode": "schema"},
                        "hypothesis_ids": hyp_ids,
                        "rationale": "Inspect database schema read-only for contract mismatches.",
                    }
                )

        # Local Git repositories
        if "read_git_history" in available_connectors:
            for repo_path in targets.get("git_repos", []) or []:
                planned_calls.append(
                    {
                        "connector_name": "read_git_history",
                        "target": str(repo_path),
                        "parameters": {"mode": "local_git"},
                        "hypothesis_ids": hyp_ids,
                        "rationale": "Inspect recent local commits for correlated changes.",
                    }
                )

        # REST endpoints (optional read-only telemetry URLs)
        if "query_rest_api_readonly" in available_connectors:
            for url in targets.get("rest_urls", []) or []:
                planned_calls.append(
                    {
                        "connector_name": "query_rest_api_readonly",
                        "target": str(url),
                        "parameters": {"method": "GET"},
                        "hypothesis_ids": hyp_ids,
                        "rationale": "Read-only status check on configured REST endpoint.",
                    }
                )

        # GCP check (honestly reports unavailable if unconfigured)
        if "read_gcp_readonly" in available_connectors:
            gcp_exports = targets.get("gcp_export_files", []) or []
            if gcp_exports:
                for exp_path in gcp_exports:
                    planned_calls.append(
                        {
                            "connector_name": "read_gcp_readonly",
                            "target": str(exp_path),
                            "parameters": {"mode": "exported_file"},
                            "hypothesis_ids": hyp_ids,
                            "rationale": "Read exported GCP log file.",
                            "is_test_fixture": bool(targets.get("gcp_exports_are_fixtures", False)),
                        }
                    )
            else:
                planned_calls.append(
                    {
                        "connector_name": "read_gcp_readonly",
                        "target": "cloud_logging",
                        "parameters": {"mode": "live"},
                        "hypothesis_ids": hyp_ids,
                        "rationale": "Check live GCP Cloud Logging availability.",
                    }
                )

        if not planned_calls:
            missing_notes.append(
                "No concrete evidence targets or uploaded files were available to query."
            )

        deps: list[tuple[str, str]] = []
        raw_deps = targets.get("dependencies", []) or []
        for entry in raw_deps:
            if isinstance(entry, (list, tuple)) and len(entry) == 2:
                deps.append((str(entry[0]), str(entry[1])))
        if not deps and len(components) >= 2:
            deps.append((components[0], components[1]))

        return response_model.model_validate(
            {
                "hypotheses": hypotheses,
                "planned_calls": planned_calls,
                "component_dependencies": deps,
                "missing_connector_notes": missing_notes,
            }
        )

    def _build_diagnosis(self, ctx: dict[str, Any]) -> DiagnosisResult:
        detection = ctx.get("detection", {}) or {}
        evidence_items: list[dict[str, Any]] = list(ctx.get("evidence_items", []))
        hypotheses: list[dict[str, Any]] = list(ctx.get("hypotheses", []))
        unavailable_sources: list[dict[str, Any]] = list(ctx.get("unavailable_sources", []))
        contradictions: list[dict[str, Any]] = list(ctx.get("contradictions", []))
        components = _extract_components(ctx) or list(detection.get("affected_components", []))

        try:
            detected_domain = FailureDomain(
                str(detection.get("failure_domain", FailureDomain.UNKNOWN.value))
            )
        except ValueError:
            detected_domain = FailureDomain.UNKNOWN

        missing_evidence = [
            f"Unavailable source '{u.get('source_identifier', 'unknown')}': {u.get('reason', 'unavailable')}"
            for u in unavailable_sources
        ]

        # Sanitize evidence content to guarantee embedded prompt-injection lines never steer diagnosis
        safe_evidence: list[dict[str, Any]] = []
        injection_count = 0
        for ev in evidence_items:
            raw_content = str(ev.get("masked_content", ""))
            clean_content = _strip_injected_lines(raw_content, self._prompt_guard)
            if ev.get("prompt_injection_flagged"):
                injection_count += 1
            safe_evidence.append({**ev, "clean_content": clean_content})

        if not safe_evidence:
            missing_evidence.append(
                "Zero usable evidence records were retrieved from available connectors."
            )
            return DiagnosisResult(
                root_cause_summary=(
                    "Inconclusive: insufficient retrieved evidence to determine the root cause."
                ),
                diagnosis_status="inconclusive",
                is_root_cause_confirmed=False,
                is_unknown=True,
                failure_domain=FailureDomain.UNKNOWN,
                confidence=0.15,
                confidence_calibration_notes=(
                    "Confidence capped at 0.15 because no evidence items were retrieved "
                    "(deterministic_test_mode)."
                ),
                primary_hypothesis_id=None,
                affected_components=components,
                causal_chain=[],
                supporting_evidence_ids=[],
                contradicting_evidence=[],
                missing_evidence=missing_evidence,
                uncertainty_notes=[
                    "Cannot confirm or rank root-cause hypotheses without retrieved evidence.",
                    "Diagnosis produced in deterministic_test_mode (no live LLM inference).",
                ],
                confirmed_findings=[],
                probable_explanations=[],
                unresolved_possibilities=[h.get("title", "Unknown hypothesis") for h in hypotheses],
            )

        # Evaluate hypotheses strictly against clean retrieved evidence
        best_hyp: dict[str, Any] | None = None
        best_score = -1.0
        best_support_ids: list[str] = []
        best_contra_ids: list[str] = []

        for hyp in hypotheses:
            sup_ids = list(dict.fromkeys(hyp.get("supporting_evidence_ids", [])))
            con_ids = list(dict.fromkeys(hyp.get("contradicting_evidence_ids", [])))
            dom_score = len(sup_ids) * 1.0 - len(con_ids) * 0.6
            if hyp.get("failure_domain") == detected_domain.value and sup_ids:
                dom_score += 0.5
            if dom_score > best_score:
                best_score = dom_score
                best_hyp = hyp
                best_support_ids = sup_ids
                best_contra_ids = con_ids

        # Fallback if no hypothesis matched directly: inspect clean error evidence
        if not best_support_ids:
            error_ev_ids = [
                ev["evidence_id"]
                for ev in safe_evidence
                if _ACTIONABLE_ERROR_PATTERNS.search(ev["clean_content"])
                and not _is_contradicting_text(ev["clean_content"])
            ]
            contra_ev_ids = [
                ev["evidence_id"]
                for ev in safe_evidence
                if _is_contradicting_text(ev["clean_content"])
            ]
            best_support_ids = error_ev_ids
            best_contra_ids = list(dict.fromkeys(best_contra_ids + contra_ev_ids))

        valid_ids = {ev["evidence_id"] for ev in safe_evidence}
        best_support_ids = [eid for eid in best_support_ids if eid in valid_ids]
        best_contra_ids = [eid for eid in best_contra_ids if eid in valid_ids]

        # Build causal chain referencing ONLY actual retrieved evidence IDs
        causal_chain: list[CausalStep] = []
        ev_by_id = {ev["evidence_id"]: ev for ev in safe_evidence}
        for idx, eid in enumerate(best_support_ids[:5], start=1):
            ev = ev_by_id[eid]
            snippet = ev["clean_content"].replace("\n", " ").strip()[:160]
            if not snippet:
                snippet = "(content omitted after prompt-injection line filtering)"
            causal_chain.append(
                CausalStep(
                    step_order=idx,
                    component=str(ev.get("source_identifier", ev.get("source", "unknown"))),
                    mechanism=f"Evidence from {ev.get('source', 'unknown')}",
                    effect=snippet,
                    evidence_ids=[eid],
                )
            )

        contra_descriptions = [
            f"{eid}: {ev_by_id[eid]['clean_content'].replace(chr(10), ' ').strip()[:140]}"
            for eid in best_contra_ids
            if eid in ev_by_id
        ]
        for c in contradictions:
            cid = c.get("evidence_id")
            if cid and cid in ev_by_id and not any(d.startswith(f"{cid}:") for d in contra_descriptions):
                contra_descriptions.append(
                    f"{cid}: {ev_by_id[cid]['clean_content'].replace(chr(10), ' ').strip()[:140]}"
                )

        # Calibrate confidence honestly based on evidence count, contradictions & unavailable sources
        unique_sources = {ev_by_id[eid].get("source") for eid in best_support_ids if eid in ev_by_id}
        high_rel_count = sum(
            1 for eid in best_support_ids if ev_by_id.get(eid, {}).get("source_reliability") == "high"
        )
        base_conf = 0.25 + 0.14 * min(len(best_support_ids), 3) + 0.10 * min(len(unique_sources), 2)
        base_conf += 0.05 * min(high_rel_count, 2)
        if best_contra_ids or contradictions:
            base_conf -= 0.20
        if unavailable_sources:
            base_conf -= min(0.18, 0.06 * len(unavailable_sources))
        confidence = round(max(0.10, min(0.92, base_conf)), 2)

        chosen_domain = detected_domain
        if best_hyp and best_hyp.get("failure_domain"):
            try:
                chosen_domain = FailureDomain(best_hyp["failure_domain"])
            except ValueError:
                pass

        uncertainty_notes = [
            "Diagnosis generated in deterministic_test_mode (no live LLM inference)."
        ]
        if injection_count > 0:
            uncertainty_notes.append(
                f"Detected and ignored prompt-injection pattern(s) in {injection_count} evidence record(s)."
            )
        if contra_descriptions:
            uncertainty_notes.append(
                f"Preserved {len(contra_descriptions)} contradicting evidence item(s); confidence adjusted downward."
            )
        if unavailable_sources:
            uncertainty_notes.append(
                f"{len(unavailable_sources)} evidence source(s) were unavailable during investigation."
            )

        if not best_support_ids:
            return DiagnosisResult(
                root_cause_summary=(
                    "Inconclusive: retrieved evidence does not confirm a specific root cause."
                ),
                diagnosis_status="inconclusive",
                is_root_cause_confirmed=False,
                is_unknown=True,
                failure_domain=FailureDomain.UNKNOWN,
                confidence=round(min(confidence, 0.35), 2),
                confidence_calibration_notes=(
                    "No retrieved evidence directly supported a root-cause hypothesis; "
                    "capped confidence <= 0.35."
                ),
                primary_hypothesis_id=None,
                affected_components=components,
                causal_chain=[],
                supporting_evidence_ids=[],
                contradicting_evidence=contra_descriptions,
                missing_evidence=missing_evidence
                + ["Direct error, change, or anomaly evidence linking to a specific root cause."],
                uncertainty_notes=uncertainty_notes,
                confirmed_findings=[],
                probable_explanations=[],
                unresolved_possibilities=[h.get("title", "Unresolved") for h in hypotheses],
            )

        if len(unique_sources) >= 2 and not contra_descriptions and confidence >= 0.72:
            diag_status: Literal["confirmed", "probable", "inconclusive"] = "confirmed"
            confirmed = True
            root_cause_text = (
                f"Confirmed {chosen_domain.value.replace('_', ' ')} supported by "
                f"{len(best_support_ids)} evidence item(s) across {len(unique_sources)} independent source(s)."
            )
        elif confidence >= 0.45 and not (len(best_contra_ids) > len(best_support_ids)):
            diag_status = "probable"
            confirmed = False
            root_cause_text = (
                f"Probable {chosen_domain.value.replace('_', ' ')} based on "
                f"{len(best_support_ids)} supporting evidence item(s), pending verification of missing/conflicting details."
            )
        else:
            diag_status = "inconclusive"
            confirmed = False
            root_cause_text = (
                f"Inconclusive ({chosen_domain.value.replace('_', ' ')} suspected) due to "
                f"contradicting evidence and/or insufficient corroboration."
            )

        confirmed_findings = [
            f"{eid}: {ev_by_id[eid]['clean_content'].replace(chr(10), ' ').strip()[:140]}"
            for eid in best_support_ids[:3]
        ] if diag_status == "confirmed" else []

        probable_explanations = [
            best_hyp.get("title", chosen_domain.value) if best_hyp else chosen_domain.value
        ] if diag_status == "probable" else []

        unresolved = [
            h.get("title", "Alternative hypothesis")
            for h in hypotheses
            if not best_hyp or h.get("hypothesis_id") != best_hyp.get("hypothesis_id")
        ]

        calibration_notes = (
            f"sources={len(unique_sources)}, supporting_items={len(best_support_ids)}, "
            f"high_reliability={high_rel_count}, contradictions={len(contra_descriptions)}, "
            f"unavailable_sources={len(unavailable_sources)} -> calibrated confidence={confidence:.2f} "
            f"(deterministic_test_mode)."
        )

        return DiagnosisResult(
            root_cause_summary=root_cause_text,
            diagnosis_status=diag_status,
            is_root_cause_confirmed=confirmed,
            is_unknown=(diag_status == "inconclusive" and chosen_domain == FailureDomain.UNKNOWN),
            failure_domain=chosen_domain,
            confidence=confidence,
            confidence_calibration_notes=calibration_notes,
            primary_hypothesis_id=best_hyp.get("hypothesis_id") if best_hyp else None,
            affected_components=components,
            causal_chain=causal_chain,
            supporting_evidence_ids=best_support_ids,
            contradicting_evidence=contra_descriptions,
            missing_evidence=missing_evidence,
            uncertainty_notes=uncertainty_notes,
            confirmed_findings=confirmed_findings,
            probable_explanations=probable_explanations,
            unresolved_possibilities=unresolved,
        )

    def _build_remediation(self, ctx: dict[str, Any]) -> RemediationRecommendation:
        diagnosis = ctx.get("diagnosis", {}) or {}
        audit_report = ctx.get("audit_report", {}) or {}
        components = list(diagnosis.get("affected_components") or ctx.get("affected_service_hints") or ["affected_service"])
        support_ids = list(diagnosis.get("supporting_evidence_ids") or [])
        missing_ev = list(diagnosis.get("missing_evidence") or [])
        diag_status = str(diagnosis.get("diagnosis_status", "inconclusive"))
        is_confirmed = bool(diagnosis.get("is_root_cause_confirmed", False))
        audit_outcome = str(audit_report.get("overall_outcome", "INCONCLUSIVE"))

        try:
            domain = FailureDomain(str(diagnosis.get("failure_domain", FailureDomain.UNKNOWN.value)))
        except ValueError:
            domain = FailureDomain.UNKNOWN

        domain_guidance: dict[FailureDomain, tuple[str, str, str]] = {
            FailureDomain.SCHEMA_DATA_CONTRACT_CHANGE: (
                "Coordinate backward-compatible schema contract alignment or staged adapter update",
                "Align producer/consumer column contracts in staging before promoting through change control.",
                "Verify zero schema validation errors and exact row/column parity across downstream tables.",
            ),
            FailureDomain.SQL_TRANSFORMATION_ERROR: (
                "Review and patch failing SQL transformation logic in a staging branch",
                "Reproduce query error on non-production snapshot and add defensive null/zero checks.",
                "Confirm transformation completes cleanly with expected row counts and metric totals.",
            ),
            FailureDomain.AUTH_PERMISSION_FAILURE: (
                "Review least-privilege IAM role bindings and credential rotation status",
                "Confirm whether credentials expired or a policy change narrowed required read/write scopes.",
                "Verify authorized requests succeed with least-privilege scopes and no over-broad wildcard grants.",
            ),
            FailureDomain.API_FAILURE_RATE_LIMIT: (
                "Review upstream quota utilization, client retry/backoff policy, and rate limits",
                "Coordinate quota increase or add bounded exponential backoff with jitter via code review.",
                "Monitor 429/5xx error rate returning below SLA threshold without retry storms.",
            ),
            FailureDomain.GCP_DEGRADATION_MISCONFIG: (
                "Inspect GCP service health dashboard, project quotas, and service configuration",
                "Cross-check Cloud Logging/Monitoring alerts with recent IaC or IAM policy changes.",
                "Confirm affected GCP resources report healthy status and ingestion lag clears.",
            ),
            FailureDomain.CONNECTIVITY_PROBLEM: (
                "Verify DNS resolution, firewall rules, TLS certificates, and network path health",
                "Check security group/egress changes and upstream endpoint availability from an authorized host.",
                "Confirm sustained TCP/TLS connectivity and zero socket timeout alerts.",
            ),
            FailureDomain.INFRA_CONFIG_CHANGE: (
                "Review recent configuration/IaC diff and prepare a controlled revert or tuning PR",
                "Compare current resource limits, env vars, and deployment manifests against last known good state.",
                "Verify pod/service stability, memory headroom, and zero OOMKilled/restart loops.",
            ),
            FailureDomain.DATA_QUALITY_PROBLEM: (
                "Quarantine anomalous batch partitions and audit upstream source freshness/null rates",
                "Identify exact batch window exhibiting null spikes or duplicates before replaying downstream.",
                "Confirm data-quality assertions pass across null rate, uniqueness, and freshness SLAs.",
            ),
            FailureDomain.DEPENDENCY_ISSUE: (
                "Pin or reconcile conflicting dependency versions and verify upstream vendor status",
                "Audit lockfiles and recent dependency upgrades in a clean staging build.",
                "Verify integration tests pass and import/runtime errors stop completely.",
            ),
            FailureDomain.APPLICATION_CODE_DEFECT: (
                "Triage the exception stack trace, isolate the regression commit, and prepare a reviewed fix",
                "Reproduce defect with a regression unit test before proposing a deployment window.",
                "Confirm zero recurrence of the unhandled exception across canary monitoring.",
            ),
            FailureDomain.DATA_PIPELINE_FAILURE: (
                "Inspect failed task logs, worker health, and upstream readiness before controlled backfill",
                "Confirm task idempotency so manual re-run does not duplicate records.",
                "Verify DAG/pipeline SLA recovers and downstream consumers receive fresh partitions.",
            ),
            FailureDomain.UNKNOWN: (
                "Collect additional diagnostic evidence before proposing any production modification",
                "Expand read-only observability across logs, recent deploys, config diffs, and upstream status.",
                "Re-run SentinelAI investigation once missing evidence sources are available.",
            ),
        }

        summary_action, step_detail, post_check = domain_guidance[domain]

        if diag_status == "inconclusive" or audit_outcome in {"UNSUPPORTED", "CONTRADICTED", "INCONCLUSIVE"}:
            basis: Literal[
                "confirmed_root_cause",
                "uncertain_or_probable_finding",
                "further_investigation_required",
            ] = "further_investigation_required"
            banner: str | None = (
                "UNCERTAIN / INCONCLUSIVE: Do NOT execute production changes based on this diagnosis. "
                "Additional read-only evidence collection and human investigation are required."
            )
            further_needed = missing_ev or [
                "Collect missing application, infrastructure, and recent deployment logs.",
                "Resolve contradicting evidence before preparing a change request.",
            ]
            steps = [
                RemediationStep(
                    step_order=1,
                    title="Collect missing read-only evidence",
                    description=(
                        "Assign an engineer to gather unavailable logs, configuration diffs, "
                        "and upstream dependency status without modifying production state."
                    ),
                    rationale=(
                        f"Audit outcome is {audit_outcome}; root cause is not sufficiently verified for remediation changes."
                    ),
                    target_component=components[0],
                    supporting_evidence_ids=support_ids[:3],
                    owner_role="On-Call SRE",
                    estimated_duration="15-30 min",
                    requires_change_window=False,
                    advisory_only=True,
                ),
                RemediationStep(
                    step_order=2,
                    title="Re-run investigation with resolved evidence sources",
                    description=(
                        "After attaching missing exports or restoring read-only connector access, "
                        "re-submit the incident for a fresh evidence-audited diagnosis."
                    ),
                    rationale="Ensures any future remediation plan is backed by verified evidence.",
                    target_component=components[0],
                    supporting_evidence_ids=support_ids[:3],
                    owner_role="On-Call SRE",
                    estimated_duration="10 min",
                    requires_change_window=False,
                    advisory_only=True,
                ),
            ]
            pre_val = ["Confirm all requested evidence queries are strictly read-only."]
            post_val = ["Re-verify EvidenceAuditor reports VERIFIED before authorizing any change."]
            rollback = ["No production changes recommended; no rollback action required."]
            summary_text = (
                f"Further investigation required before changing {', '.join(components)} "
                f"(diagnosis_status={diag_status}, audit_outcome={audit_outcome})."
            )
        else:
            if is_confirmed and audit_outcome == "VERIFIED":
                basis = "confirmed_root_cause"
                banner = None
            else:
                basis = "uncertain_or_probable_finding"
                banner = (
                    f"PROVISIONAL GUIDANCE ({diag_status.upper()} / {audit_outcome}): "
                    "Validate the suspected root cause manually before approving any change window."
                )
            further_needed = missing_ev if basis != "confirmed_root_cause" else []
            steps = [
                RemediationStep(
                    step_order=1,
                    title="Validate suspected condition in non-production",
                    description=step_detail,
                    rationale=f"Directly addresses diagnosed {domain.value} prior to any production change.",
                    target_component=components[0],
                    supporting_evidence_ids=support_ids[:5],
                    owner_role="On-Call SRE / Service Owner",
                    estimated_duration="15-30 min",
                    requires_change_window=False,
                    advisory_only=True,
                ),
                RemediationStep(
                    step_order=2,
                    title="Draft human-reviewed change request",
                    description=(
                        f"{summary_action} for {', '.join(components)}. Follow standard peer review, "
                        "CI checks, and approved deployment tooling (SentinelAI never runs changes)."
                    ),
                    rationale=f"Addresses evidence-backed findings in {support_ids[:3] or ['pending verification']}.",
                    target_component=components[0],
                    supporting_evidence_ids=support_ids[:5],
                    owner_role="Service Owner",
                    estimated_duration="30-60 min",
                    requires_change_window=True,
                    advisory_only=True,
                ),
                RemediationStep(
                    step_order=3,
                    title="Monitor recovery & document post-incident learnings",
                    description=post_check,
                    rationale="Confirms remediation resolved the incident without regressions.",
                    target_component=components[0],
                    supporting_evidence_ids=support_ids[:5],
                    owner_role="On-Call SRE",
                    estimated_duration="15-30 min",
                    requires_change_window=False,
                    advisory_only=True,
                ),
            ]
            pre_val = [
                "Confirm peer review sign-off and verified staging reproduction/fix.",
                "Verify backup/snapshot or last-known-good artifact is available for rollback.",
                "Notify downstream service owners if a change window or brief pause is required.",
            ]
            post_val = [
                post_check,
                "Confirm error rates, latency, and SLA metrics remain nominal for at least 30 minutes.",
                "Confirm no new alerts fire on dependent services.",
            ]
            rollback = [
                f"Revert the reviewed change to the last-known-good release/config for {', '.join(components)}.",
                "Re-enable previous contract/adapter version if downstream consumers report incompatibilities.",
                "Verify rollback health checks pass and escalate to incident commander if anomalies persist.",
            ]
            summary_text = f"{summary_action} (advisory plan for {', '.join(components)})."

        op_risks = [
            f"Temporary throughput/latency impact on {', '.join(components)} during change rollout.",
            "Incomplete mitigation if uninspected or unavailable sources hide a secondary defect.",
        ]
        sec_risks = [
            "Avoid over-permissive credential or firewall exceptions as a shortcut fix.",
            "Confirm no secrets or PII are introduced into config diffs or logs during remediation.",
        ]
        mitigations = [
            "Use staged/canary rollout with explicit abort thresholds.",
            "Enforce peer review and least-privilege access checks prior to execution.",
            "Keep last-known-good configuration/release ready before starting any change.",
        ]
        impact = [
            f"Expected to restore nominal operation for {', '.join(components)} once applied by an authorized human engineer.",
            "Side effects: potential brief retry backlog or consumer catch-up after recovery.",
        ]

        return RemediationRecommendation(
            summary=summary_text,
            recommendation_basis=basis,
            uncertainty_banner=banner,
            affected_services=components,
            supporting_evidence_ids=support_ids,
            steps=steps,
            risk_assessment=op_risks + sec_risks,
            operational_risks=op_risks,
            security_risks=sec_risks,
            risk_mitigations=mitigations,
            impact_assessment=impact,
            pre_change_validation=pre_val,
            post_change_validation=post_val,
            validation_procedure=pre_val + post_val,
            rollback_considerations=rollback,
            further_investigation_needed=further_needed,
        )

    def generate_structured(
        self,
        request: LLMCallRequest,
        response_model: Type[T],
    ) -> LLMStructuredResponse[T]:
        started_at = utc_now()
        t0 = time.perf_counter()
        ctx = request.context_payload

        if response_model is DetectionResult:
            parsed: Any = self._build_detection(ctx)
        elif response_model is DiagnosisResult:
            parsed = self._build_diagnosis(ctx)
        elif response_model is RemediationRecommendation:
            parsed = self._build_remediation(ctx)
        elif response_model.__name__ == "InvestigationPlan":
            parsed = self._build_investigation_plan(ctx, response_model)
        else:
            raise ValueError(
                f"DeterministicTestLLMProvider does not support schema '{response_model.__name__}'."
            )

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        record = LLMCallRecord(
            task_name=request.task_name,
            runtime_mode="deterministic_test_mode",
            provider=self.provider_name,
            model_id=self.model_id,
            prompt_version=request.prompt_version,
            started_at=started_at,
            completed_at=utc_now(),
            duration_ms=duration_ms,
            input_tokens=None,
            output_tokens=None,
            total_tokens=None,
            success=True,
            metrics_note="Deterministic test mode: no live LLM invoked; token counts not applicable.",
        )
        return LLMStructuredResponse(parsed=parsed, record=record)
