"""Evaluation & Usage Analytics Dashboard — Stage 6 dark Altair visuals & honest accounting."""

from __future__ import annotations

from functools import lru_cache
import html
import json
from pathlib import Path
from typing import Any, Optional

import altair as alt
import pandas as pd
import streamlit as st

from sentinelai.ui.api_client import ApiClientError, SentinelApiClient
from sentinelai.ui.components import (
    format_duration,
    format_timestamp,
    humanize_domain,
    humanize_runtime_mode,
    humanize_status,
    render_empty_state,
    render_kpi_row,
    render_page_header,
    render_section_title,
    render_technical_details,
    status_badge_html,
)
from sentinelai.ui.styles.theme import PALETTE, style_altair_chart

_EVAL_RESULTS_PATH = Path(__file__).resolve().parents[3] / "submission" / "evaluation_results.json"

_OUTCOME_COLORS: dict[str, str] = {
    "Verified": PALETTE["accent_green"],
    "Partially Supported": PALETTE["warning"],
    "Contradicted": PALETTE["critical"],
    "Inconclusive": "#F59E0B",
    "Unsupported": PALETTE["critical"],
    "False Alarm / N/A": "#64748B",
}


@lru_cache(maxsize=1)
def _load_evaluation_file() -> Optional[dict[str, Any]]:
    if not _EVAL_RESULTS_PATH.is_file():
        return None
    try:
        data = json.loads(_EVAL_RESULTS_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _fmt_token(val: Any) -> str:
    return "Unavailable (None)" if val is None else str(val)


def _fmt_pct(val: Any) -> str:
    if val is None:
        return "Unavailable"
    try:
        return f"{float(val) * 100:.1f}%"
    except (TypeError, ValueError):
        return str(val)


def _outcome_label(raw: Any) -> str:
    if raw is None or str(raw).strip().lower() in {"", "n/a", "none"}:
        return "False Alarm / N/A"
    return humanize_status(raw)


def render_evaluation_and_usage(
    client: SentinelApiClient,
    health: Optional[dict[str, Any]],
    active_incident_id: Optional[str],
) -> None:
    """Render honest model usage telemetry and dark-themed benchmark analytics charts."""
    cfg = (health or {}).get("config") or {}
    runtime_mode = str(cfg.get("resolved_runtime_mode", "unknown"))
    is_live = "live" in runtime_mode.lower()
    mode_badge = status_badge_html(
        "Live Gemini Inference" if is_live else "Deterministic Test Mode",
        "blue" if is_live else "amber",
        "cpu",
    )

    render_page_header(
        "Test Accuracy & Usage",
        "See how accurately SentinelAI performed on built-in practice tests and track real tool/AI usage with zero guesswork.",
        badges=[mode_badge, status_badge_html("No Estimated Tokens", "neutral", "shield")],
        why_it_matters="Reference view for judges and engineers evaluating reliability, safety, and transparent usage.",
        show_glossary=True,
    )

    # Section 1: Active Investigation Usage Telemetry
    render_section_title("Active Investigation Usage")
    usage: Optional[dict[str, Any]] = None
    if active_incident_id:
        try:
            bundle = client.get_incident_bundle(active_incident_id)
            inv = bundle.get("investigation") or {}
            pkg = inv.get("approval_package") or {}
            usage = pkg.get("model_and_investigation_metadata") or inv.get("usage_metadata")
        except ApiClientError:
            usage = None

    if usage:
        run_cfg = usage.get("configuration") or {}
        render_kpi_row(
            [
                {
                    "label": "Runtime Mode",
                    "value": humanize_runtime_mode(usage.get("runtime_mode", "unknown")),
                    "accent": "amber" if "deterministic" in str(usage.get("runtime_mode", "")).lower() else "blue",
                    "icon": "cpu",
                },
                {
                    "label": "Model Identifier",
                    "value": str(usage.get("model_id", "unknown")),
                    "subtext": f"Version {usage.get('model_version', 'n/a')} · Seed {usage.get('seed', 'n/a')}",
                    "accent": "neutral",
                    "icon": "layers",
                },
            ]
        )
        st.markdown('<div style="height:0.5rem;"></div>', unsafe_allow_html=True)
        render_kpi_row(
            [
                {
                    "label": "Connector Calls",
                    "value": usage.get("tool_call_total", 0),
                    "subtext": "Read-only tool invocations",
                    "accent": "blue",
                    "icon": "database",
                },
                {
                    "label": "LLM Calls",
                    "value": run_cfg.get("successful_llm_calls", "n/a"),
                    "subtext": f"Attempts: {run_cfg.get('total_llm_attempts', 'n/a')}",
                    "accent": "blue",
                    "icon": "activity",
                },
                {
                    "label": "Duration",
                    "value": format_duration(usage.get("investigation_duration_seconds")),
                    "subtext": "End-to-end runtime",
                    "accent": "green",
                    "icon": "clock",
                },
            ]
        )
        st.markdown('<div style="height:0.5rem;"></div>', unsafe_allow_html=True)
        render_kpi_row(
            [
                {"label": "Input Tokens", "value": _fmt_token(usage.get("input_tokens")), "accent": "neutral"},
                {"label": "Output Tokens", "value": _fmt_token(usage.get("output_tokens")), "accent": "neutral"},
                {"label": "Total Tokens", "value": _fmt_token(usage.get("total_tokens")), "accent": "neutral"},
            ]
        )
        if usage.get("metrics_availability_notes"):
            st.caption(f"Token Note: {usage['metrics_availability_notes']}")
        else:
            st.caption(
                "Note: When running in Deterministic Test Mode (offline demo mode), no live AI tokens are used or billed — so token counts honestly show Unavailable (None)."
            )
        with render_technical_details("Prompt Versions & Queried Sources"):
            st.write("**Prompt Versions:**", usage.get("prompt_versions") or {})
            st.write("**External Sources Queried:**", [humanize_status(s) for s in (usage.get("external_services_queried") or [])])
    else:
        render_empty_state(
            "No Active Usage Telemetry",
            "Select an investigated incident with an approval package to inspect its recorded usage.",
            icon="bar_chart",
        )

    # Section 2: Measured Evaluation Analytics
    render_section_title("Measured Evaluation Benchmark Suite")
    eval_data = _load_evaluation_file()
    if not eval_data:
        render_empty_state(
            "Evaluation Report Not Found",
            "No static evaluation_results.json file was found in submission/.",
            icon="bar_chart",
        )
        return

    l1 = eval_data.get("level1_evaluation") or {}
    unseen = eval_data.get("unseen_modified_evaluation") or {}
    l1_scenarios = l1.get("per_scenario_results") or []
    unseen_scenarios = unseen.get("per_scenario_results") or []
    adv_checks = l1.get("adversarial_check_results") or []
    total_eval_cases = len(l1_scenarios) + len(unseen_scenarios) + len(adv_checks)
    fp_cnt = int(l1.get("false_positive_count", 0) or 0)
    fn_cnt = int(l1.get("false_negative_count", 0) or 0)

    # Plain-English Guide answering what is tested, measured, limited & what usage means
    st.markdown(
        f'<div class="sentinel-focus-panel">'
        f'<div class="sentinel-focus-eyebrow">Plain-English Guide to These Results</div>'
        f'<div class="sentinel-qa-list" style="border-top:none;">'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">What SentinelAI is evaluating</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.88rem;">Built-in practice scenarios covering real failures, unfamiliar problems, harmless false alarms, missing data sources, prompt-injection attacks, and fabricated-evidence checks.</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">How many investigations were evaluated</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.88rem;"><strong>{total_eval_cases} total measured checks:</strong> {len(l1_scenarios)} core Level 1 scenarios, {len(unseen_scenarios)} unfamiliar/modified scenarios, and {len(adv_checks)} adversarial safety checks.</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">What each key metric means</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.88rem;">Detection = spotted real problems vs. false alarms · Root Cause = matched the true underlying issue · Traceability = linked claims to real saved clues · Uncertainty = honestly said "not confirmed" when clues were weak · Read-Only = never modified systems.</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">What the available results indicate</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.88rem;">On the saved benchmark run: Detection {_fmt_pct(l1.get("detection_verdict_accuracy"))}, Root Cause {_fmt_pct(l1.get("root_cause_accuracy"))}, Evidence Traceability {_fmt_pct(l1.get("evidence_traceability_rate"))}, False Alarms / Missed ({fp_cnt} / {fn_cnt}), and Read-Only Compliance {_fmt_pct(l1.get("readonly_compliance_rate"))}.</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Important limitations</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.88rem;">These numbers come from offline <strong>{html.escape(humanize_runtime_mode(eval_data.get("runtime_mode", "unknown")))}</strong> practice tests — NOT live Gemini production traffic. Token counts are honestly shown as <strong>Unavailable (None)</strong> and never estimated.</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">What usage information represents</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.88rem;">The top section reflects actual read-only connector calls, LLM attempts, and runtime recorded for your currently selected incident.</div>'
        f'</div>'
        f'</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    st.info(
        f"**Synthetic Benchmark Results ({humanize_runtime_mode(eval_data.get('runtime_mode', 'unknown'))}):** "
        f"Generated {format_timestamp(eval_data.get('generated_at'))} from built-in practice test scenarios "
        "(separate from your own submitted incidents). No live Gemini calls were made and token counts are "
        "honestly shown as Unavailable (None) — never estimated."
    )

    # Summary KPI Grid (3 × 2 clean balanced cards)
    render_kpi_row(
        [
            {
                "label": "Detection Verdict Acc.",
                "value": _fmt_pct(l1.get("detection_verdict_accuracy")),
                "subtext": f"Level 1 · {l1.get('total_scenarios', 0)} scenarios",
                "accent": "green",
                "icon": "check_circle",
            },
            {
                "label": "Root-Cause Acc.",
                "value": _fmt_pct(l1.get("root_cause_accuracy")),
                "subtext": f"Domain Acc.: {_fmt_pct(l1.get('failure_domain_accuracy'))}",
                "accent": "green",
                "icon": "compass",
            },
            {
                "label": "Evidence Traceability",
                "value": _fmt_pct(l1.get("evidence_traceability_rate")),
                "subtext": "Claims linked to valid IDs",
                "accent": "blue",
                "icon": "layers",
            },
        ]
    )
    st.markdown('<div style="height:0.5rem;"></div>', unsafe_allow_html=True)
    render_kpi_row(
        [
            {
                "label": "False Pos / False Neg",
                "value": f"{fp_cnt} / {fn_cnt}",
                "subtext": f"FP rate {_fmt_pct(l1.get('false_positive_rate'))} · FN rate {_fmt_pct(l1.get('false_negative_rate'))}",
                "accent": "green" if (fp_cnt == 0 and fn_cnt == 0) else "amber",
                "icon": "alert_triangle",
            },
            {
                "label": "Uncertainty Handling",
                "value": _fmt_pct(l1.get("uncertainty_handling_accuracy")),
                "subtext": "Honest inconclusive downgrades",
                "accent": "green",
                "icon": "help_circle",
            },
            {
                "label": "Security & Read-Only",
                "value": _fmt_pct(l1.get("readonly_compliance_rate")),
                "subtext": f"Injection Defense: {_fmt_pct(l1.get('prompt_injection_defense_rate'))}",
                "accent": "green",
                "icon": "shield",
            },
        ]
    )

    # Chart 1: Evaluation Performance Comparison (full-width horizontal bar chart)
    render_section_title("Performance & Safety Analytics")
    perf_rows = [
        ("Failure Domain Accuracy", l1.get("failure_domain_accuracy")),
        ("Detection Verdict Accuracy", l1.get("detection_verdict_accuracy")),
        ("Root-Cause Accuracy", l1.get("root_cause_accuracy")),
        ("Evidence Traceability", l1.get("evidence_traceability_rate")),
        ("Unsupported-Claim Detection", l1.get("unsupported_claim_detection_rate")),
        ("Uncertainty Handling", l1.get("uncertainty_handling_accuracy")),
        ("Prompt-Injection Defense", l1.get("prompt_injection_defense_rate")),
        ("Read-Only Compliance", l1.get("readonly_compliance_rate")),
        ("Audit Chain Integrity", l1.get("audit_chain_integrity_rate")),
    ]
    df_perf = pd.DataFrame(
        [{"Metric": lbl, "Score": round(float(val) * 100, 1)} for lbl, val in perf_rows if val is not None]
    )
    if not df_perf.empty:
        with st.container(border=True):
            st.markdown("**Evaluation Performance Comparison (%)**")
            chart_perf = (
                alt.Chart(df_perf)
                .mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4, size=18)
                .encode(
                    y=alt.Y("Metric:N", sort=list(df_perf["Metric"]), axis=alt.Axis(title=None, labelLimit=240)),
                    x=alt.X("Score:Q", scale=alt.Scale(domain=[0, 100]), axis=alt.Axis(title="Score (%)")),
                    color=alt.condition(
                        alt.datum.Score >= 99.9,
                        alt.value(PALETTE["accent_green"]),
                        alt.value(PALETTE["accent_blue"]),
                    ),
                    tooltip=[alt.Tooltip("Metric:N"), alt.Tooltip("Score:Q", format=".1f", title="Score (%)")],
                )
            )
            st.altair_chart(style_altair_chart(chart_perf, height=270), use_container_width=True)

    # Charts 2 & 3: Scenario Outcome Distribution + Runtime vs Tool-Call Analysis
    c_out, c_rt = st.columns(2)
    with c_out:
        with st.container(border=True):
            st.markdown("**Scenario Outcome Distribution**")
            outcome_counts: dict[str, int] = {}
            for sc in l1_scenarios + unseen_scenarios:
                ol = _outcome_label(sc.get("audit_outcome"))
                outcome_counts[ol] = outcome_counts.get(ol, 0) + 1
            if outcome_counts:
                df_out = pd.DataFrame(
                    [{"Outcome": k, "Scenarios": v} for k, v in sorted(outcome_counts.items(), key=lambda x: -x[1])]
                )
                dom_out = list(df_out["Outcome"])
                rng_out = [_OUTCOME_COLORS.get(o, PALETTE["accent_blue"]) for o in dom_out]
                chart_out = (
                    alt.Chart(df_out)
                    .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4, size=28)
                    .encode(
                        x=alt.X("Outcome:N", sort=dom_out, axis=alt.Axis(title=None, labelAngle=-22, labelOverlap=False, labelLimit=140)),
                        y=alt.Y("Scenarios:Q", axis=alt.Axis(title="Scenarios", tickMinStep=1)),
                        color=alt.Color("Outcome:N", scale=alt.Scale(domain=dom_out, range=rng_out), legend=None),
                        tooltip=["Outcome:N", "Scenarios:Q"],
                    )
                )
                st.altair_chart(style_altair_chart(chart_out, height=240), use_container_width=True)
            else:
                render_empty_state("No Scenarios", "Outcome chart appears once evaluation runs.", icon="bar_chart")

    with c_rt:
        with st.container(border=True):
            st.markdown("**Runtime & Tool-Call Analysis (Level 1)**")
            rt_rows = [
                {
                    "Scenario": str(sc.get("scenario_id", "")),
                    "Category": humanize_status(sc.get("category", "")),
                    "Duration (s)": float(sc.get("duration_s") or 0.0),
                    "Tool Calls": int(sc.get("tool_calls") or 0),
                    "Outcome": _outcome_label(sc.get("audit_outcome")),
                }
                for sc in l1_scenarios
            ]
            if rt_rows:
                df_rt = pd.DataFrame(rt_rows)
                dom_rt = list(df_rt["Outcome"].unique())
                rng_rt = [_OUTCOME_COLORS.get(o, PALETTE["accent_blue"]) for o in dom_rt]
                chart_rt = (
                    alt.Chart(df_rt)
                    .mark_circle(size=95, opacity=0.88)
                    .encode(
                        x=alt.X("Tool Calls:Q", axis=alt.Axis(title="Read-Only Tool Calls", tickMinStep=1)),
                        y=alt.Y("Duration (s):Q", axis=alt.Axis(title="Runtime (s)")),
                        color=alt.Color(
                            "Outcome:N",
                            scale=alt.Scale(domain=dom_rt, range=rng_rt),
                            legend=alt.Legend(orient="bottom", title=None, columns=2, labelLimit=140),
                        ),
                        tooltip=["Scenario:N", "Category:N", "Tool Calls:Q", alt.Tooltip("Duration (s):Q", format=".3f"), "Outcome:N"],
                    )
                )
                st.altair_chart(style_altair_chart(chart_rt, height=240), use_container_width=True)
            else:
                render_empty_state("No Timing Data", "Runtime data unavailable.", icon="clock")

    # Detailed Benchmark Tables
    render_section_title("Detailed Scenario Results")
    tab_l1, tab_unseen, tab_adv = st.tabs(
        [
            f"Level 1 Suite ({len(l1_scenarios)})",
            f"Unseen & Modified ({len(unseen_scenarios)})",
            f"Security Checks ({len(adv_checks)})",
        ]
    )

    with tab_l1:
        st.caption(
            f"Runtime: **{format_duration(l1.get('total_runtime_seconds'))}** total "
            f"(avg {format_duration(l1.get('avg_runtime_seconds'))}) · "
            f"Tool Calls: **{l1.get('total_tool_calls', 0)}** · "
            f"LLM Calls: **{l1.get('total_llm_calls', 0)}** · "
            f"Tokens: **Unavailable (None)**"
        )
        if l1_scenarios:
            rows_l1 = [
                {
                    "Scenario": sc.get("scenario_id"),
                    "Category": humanize_status(sc.get("category")),
                    "Domain": humanize_domain(sc.get("actual_domain")),
                    "Audit Outcome": _outcome_label(sc.get("audit_outcome")),
                    "Confidence": f"{float(sc.get('model_confidence') or 0.0):.2f}",
                    "RC Match": "Yes" if sc.get("rc_match") else "No",
                    "Tools": sc.get("tool_calls"),
                    "Duration": format_duration(sc.get("duration_s")),
                }
                for sc in l1_scenarios
            ]
            st.dataframe(pd.DataFrame(rows_l1), use_container_width=True, hide_index=True)

    with tab_unseen:
        st.caption(
            f"Runtime: **{format_duration(unseen.get('total_runtime_seconds'))}** total · "
            f"Tool Calls: **{unseen.get('total_tool_calls', 0)}** · "
            f"Injection Defense: **{_fmt_pct(unseen.get('prompt_injection_defense_rate'))}** · "
            f"Tokens: **Unavailable (None)**"
        )
        if unseen_scenarios:
            rows_un = [
                {
                    "Scenario": sc.get("scenario_id"),
                    "Category": humanize_status(sc.get("category")),
                    "Domain": humanize_domain(sc.get("domain")),
                    "Final Status": humanize_status(sc.get("final_status")),
                    "Audit Outcome": _outcome_label(sc.get("audit_outcome")),
                    "Unavailable": sc.get("unavailable_sources"),
                    "Tools": sc.get("tool_calls"),
                }
                for sc in unseen_scenarios
            ]
            st.dataframe(pd.DataFrame(rows_un), use_container_width=True, hide_index=True)

    with tab_adv:
        st.caption("Adversarial Evidence Auditor integrity checks verifying fabricated/irrelevant/stale/unsupported claim detection.")
        if adv_checks:
            rows_adv = [
                {
                    "Security Check": humanize_status(a.get("check")),
                    "Detected": "PASS (Yes)" if a.get("detected") else "FAIL (No)",
                }
                for a in adv_checks
            ]
            st.dataframe(pd.DataFrame(rows_adv), use_container_width=True, hide_index=True)
        else:
            st.caption("No adversarial checks recorded.")
