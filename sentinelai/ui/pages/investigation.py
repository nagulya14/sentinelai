"""Investigation Workspace page — Stage 4 visual clarity & causal flow upgrade."""

from __future__ import annotations

import html
import re
from typing import Any, Optional

import pandas as pd
import streamlit as st

from sentinelai.ui.api_client import ApiClientError, SentinelApiClient
from sentinelai.ui.components import (
    clean_source_references,
    dedupe_counted_items,
    detect_data_origin,
    diagnosis_status_badge,
    format_id_pills,
    format_timestamp,
    humanize_domain,
    humanize_status,
    plain_domain,
    plain_severity,
    plain_status,
    plain_verdict,
    render_empty_state,
    render_error_state,
    render_evidence_card,
    render_hypotheses,
    render_page_header,
    render_section_title,
    render_technical_details,
    render_timeline,
    severity_badge,
    status_badge,
    status_badge_html,
    svg_icon,
    verdict_badge,
)
from sentinelai.ui.components.formatting import _DOMAIN_LABELS
from sentinelai.ui.components.timeline import summarize_event_text


def _go_to(section: str, incident_id: Optional[str] = None) -> None:
    if incident_id:
        st.session_state["active_incident_id"] = incident_id
    st.session_state["_pending_nav_section"] = section
    st.rerun()


def _clean_note_text(text: str) -> str:
    """Replace embedded Python list literals and bare domain keys with readable names."""
    def _repl(match: re.Match[str]) -> str:
        inner = match.group(1)
        items = [s.strip().strip("'\"") for s in inner.split(",") if s.strip().strip("'\"")]
        return ", ".join(humanize_domain(i) if "_" in i else i for i in items)

    cleaned = re.sub(r"\[([^\[\]]+)\]", _repl, str(text or ""))
    for key, label in _DOMAIN_LABELS.items():
        if key != "unknown" and key in cleaned:
            cleaned = cleaned.replace(key, label)
    return cleaned


def _render_progress_stepper(
    inc: dict[str, Any],
    inv: dict[str, Any],
    evidence: list[dict[str, Any]],
) -> None:
    """Render a 6-stage horizontal investigation progress stepper from real backend state."""
    det = inv.get("detection") or {}
    diag = inv.get("diagnosis") or {}
    audit = inv.get("audit_report") or {}
    pkg = inv.get("approval_package")
    hypotheses = inv.get("hypotheses") or []
    verdict_val = str(det.get("verdict", "")).lower()
    is_false_alarm = verdict_val == "false_alarm"

    stages = [
        ("1. Saved", bool(inc.get("incident_id")), "Problem logged"),
        ("2. Checked", bool(det), humanize_status(verdict_val) if det else "Waiting"),
        (
            "3. Clues Found",
            bool(evidence or hypotheses),
            f"{len(evidence)} clues" if evidence else ("Skipped" if is_false_alarm else "Waiting"),
        ),
        (
            "4. Cause Found",
            bool(diag),
            humanize_status(diag.get("diagnosis_status")) if diag else ("N/A" if is_false_alarm else "Waiting"),
        ),
        (
            "5. Fact-Checked",
            bool(audit),
            humanize_status(audit.get("overall_outcome")) if audit else ("N/A" if is_false_alarm else "Waiting"),
        ),
        (
            "6. Your Decision",
            bool(pkg),
            humanize_status(pkg.get("human_approval_status")) if pkg else ("Closed" if is_false_alarm else "Waiting"),
        ),
    ]

    first_pending_seen = False
    html_parts = ['<div class="sentinel-stepper">']
    for idx, (label, is_done, sub) in enumerate(stages, start=1):
        if is_done:
            cls = "sentinel-step-done"
            node_content = svg_icon("check_circle", size=13, color="#34D399")
        elif is_false_alarm and idx >= 3:
            cls = "sentinel-step-skipped"
            node_content = "—"
        elif not first_pending_seen:
            first_pending_seen = True
            cls = "sentinel-step-active"
            node_content = str(idx)
        else:
            cls = ""
            node_content = str(idx)

        html_parts.append(
            f'<div class="sentinel-step {cls}">'
            f'<div class="sentinel-step-node">{node_content}</div>'
            f'<div class="sentinel-step-label">{html.escape(label)}</div>'
            f'<div class="sentinel-step-sub">{html.escape(sub)}</div>'
            f'</div>'
        )
    html_parts.append("</div>")
    st.markdown("".join(html_parts), unsafe_allow_html=True)


def render_investigation_workspace(
    client: SentinelApiClient,
    active_incident_id: Optional[str],
) -> None:
    """Render the deep-dive Investigation Workspace for the selected incident."""
    render_page_header(
        "Investigation Story",
        "Follow what happened step by step — see whether the alert is real, what likely caused it, and which clues back it up.",
        step_number=3,
        why_it_matters="Separates confirmed facts from unconfirmed AI hypotheses so you never mistake a guess for a proven cause.",
        show_glossary=True,
    )

    if not active_incident_id:
        render_empty_state(
            "No Incident Selected",
            "Select an incident in the sidebar or ingest a new one in Incident Explorer.",
            icon="compass",
        )
        return

    try:
        bundle = client.get_incident_bundle(active_incident_id)
    except ApiClientError as exc:
        render_error_state(f"Failed to Load Incident {active_incident_id}", exc.detail)
        return

    inc = bundle["incident"]
    inv = bundle.get("investigation") or {}
    det = inv.get("detection") or {}
    diag = inv.get("diagnosis") or {}
    hypotheses = inv.get("hypotheses") or []
    timeline = inv.get("timeline") or []
    evidence = bundle.get("evidence_items") or []
    unavailable = bundle.get("unavailable_sources") or []
    graph = inv.get("evidence_graph") or {}
    trace = inv.get("reasoning_trace") or []
    audit_events = bundle.get("audit_events") or []

    # Investigation Progress Stepper
    _render_progress_stepper(inc, inv, evidence)

    verdict_val = str(det.get("verdict", "pending"))
    sev_val = str(det.get("severity", "pending"))
    diag_status = str(diag.get("diagnosis_status", "inconclusive"))
    inc_status = str(inc.get("status", "unknown"))

    summary_badges = [status_badge(inc_status)]
    usage_meta = inv.get("usage_metadata") or {}
    origin_label, origin_variant = detect_data_origin(
        usage_meta.get("runtime_mode", ""),
        title=str(inc.get("title", "")),
        evidence_items=evidence,
    )
    summary_badges.append(status_badge_html(origin_label, origin_variant, "cpu"))
    if det:
        summary_badges.extend([verdict_badge(verdict_val), severity_badge(sev_val)])
    if diag:
        summary_badges.append(diagnosis_status_badge(diag_status))

    st.markdown(
        f'<div class="sentinel-focus-panel">'
        f'<div class="sentinel-triage-head">'
        f'<div>'
        f'<div class="sentinel-focus-eyebrow">Incident Overview</div>'
        f'<div class="sentinel-focus-title">{html.escape(str(inc.get("title", "")))}</div>'
        f'<div class="sentinel-focus-meta">'
        f'Reported {html.escape(format_timestamp(inc.get("received_at")))} · '
        f'{html.escape(str(inc.get("environment", "production")).title())} environment · '
        f'<span class="sentinel-muted-id">{html.escape(str(inc.get("incident_id", "")))}</span>'
        f'</div></div>'
        f'<div style="display:flex; flex-wrap:wrap; gap:0.32rem;">{"".join(summary_badges)}</div>'
        f'</div>'
        f'<div style="margin-top:0.35rem; font-size:0.9rem; color:#CBD5E1; line-height:1.5;">'
        f'{html.escape(str(inc.get("description", "")))}</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    if not det:
        render_empty_state(
            "Investigation Not Run Yet",
            "Open Incident Explorer and click 'Run Investigation' to analyze this incident.",
            icon="compass",
        )
        return

    # Certainty Banner
    if verdict_val == "false_alarm":
        st.success("**False Alarm:** Signal was classified as non-actionable noise or planned maintenance.")
    elif diag:
        rc_text = str(diag.get("root_cause_summary") or "")
        if diag_status == "confirmed":
            st.success(f"**Confirmed Cause (Backed by Evidence):** {rc_text}")
        elif diag_status == "probable":
            st.info(f"**Likely Cause (Not Confirmed):** {rc_text}")
        else:
            st.warning(f"**Cause Not Confirmed:** Available clues are insufficient or conflicting. {rc_text}")

    # Plain-English Separation: Confirmed Facts vs. AI Hypotheses vs. Information Still Needed
    render_section_title("What SentinelAI Found — Facts vs. Possibilities")
    confirmed_items: list[str] = []
    if verdict_val == "genuine_incident":
        confirmed_items.append(f"Signal confirmed as a real problem ({sev_val}) in category: {plain_domain(diag.get('failure_domain') or det.get('failure_domain'))}.")
    elif verdict_val == "false_alarm":
        confirmed_items.append("Signal classified as a False Alarm — no system outage confirmed.")
    if evidence:
        confirmed_items.append(f"Collected {len(evidence)} read-only clue(s) across available sources.")
    if diag and diag_status == "confirmed" and diag.get("root_cause_summary"):
        confirmed_items.append(f"Confirmed root cause: {diag['root_cause_summary']}")
    else:
        confirmed_items.append("No root cause is confirmed yet — treat all hypotheses below as unconfirmed possibilities.")

    possible_hyps = [h for h in hypotheses if str(h.get("status", "")).lower() not in {"contradicted", "rejected"}]
    ruled_out_hyps = [h for h in hypotheses if str(h.get("status", "")).lower() in {"contradicted", "rejected"}]
    gaps_list: list[str] = [
        clean_source_references(f"{u.get('source_identifier') or u.get('source')}: {u.get('reason') or 'unavailable'}")
        for u in unavailable
    ]
    for m in (diag.get("missing_evidence") or []):
        gaps_list.append(clean_source_references(str(m)))
    for note in (det.get("uncertainty_notes") or []):
        gaps_list.append(clean_source_references(_clean_note_text(str(note))))
    gaps_list = dedupe_counted_items(gaps_list)

    facts_html = "".join(f"<div style='margin-top:0.2rem;'>• {html.escape(x)}</div>" for x in confirmed_items)
    hyp_rows = "".join(
        f"<div style='margin-top:0.2rem;'>• <strong>{html.escape(str(h.get('title', 'Hypothesis')))}</strong>"
        f" <span style='color:#94A3B8;'>({html.escape(humanize_status(h.get('status', 'open')))})</span></div>"
        for h in possible_hyps[:4]
    ) or "<div style='margin-top:0.2rem; color:#94A3B8;'>No open possible causes recorded.</div>"
    ruled_html = (
        "<div style='margin-top:0.42rem; font-size:0.8rem; color:#FCA5A5;'><strong>Ruled out:</strong> "
        + html.escape("; ".join(str(h.get("title", "")) for h in ruled_out_hyps[:3]))
        + "</div>"
        if ruled_out_hyps
        else ""
    )
    gaps_html = "".join(f"<div style='margin-top:0.2rem;'>• {html.escape(g)}</div>" for g in gaps_list[:5]) or "<div style='margin-top:0.2rem; color:#94A3B8;'>No missing data sources or gaps reported.</div>"

    st.markdown(
        f'<div class="sentinel-fact-box">'
        f'<div style="font-size:0.74rem; font-weight:700; text-transform:uppercase; letter-spacing:0.05em; color:#34D399;">Confirmed Facts (Verified)</div>'
        f'<div style="font-size:0.86rem; color:#F8FAFC; line-height:1.42;">{facts_html}</div>'
        f'</div>'
        f'<div class="sentinel-hyp-box">'
        f'<div style="font-size:0.74rem; font-weight:700; text-transform:uppercase; letter-spacing:0.05em; color:#60A5FA;">Possible Causes (AI Hypotheses — Not Confirmed)</div>'
        f'<div style="font-size:0.86rem; color:#F8FAFC; line-height:1.42;">{hyp_rows}{ruled_html}</div>'
        f'</div>'
        f'<div class="sentinel-gap-box">'
        f'<div style="font-size:0.74rem; font-weight:700; text-transform:uppercase; letter-spacing:0.05em; color:#FBBF24;">Information Still Needed &amp; Uncertainty</div>'
        f'<div style="font-size:0.86rem; color:#F8FAFC; line-height:1.42;">{gaps_html}</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Compact 4-item Flat Summary Bar (replaces 2×2 KPI card grid)
    domain_val = str(diag.get("failure_domain") or det.get("failure_domain", "unknown"))
    st.markdown(
        f'<div class="sentinel-glance-bar">'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num" style="font-size:1.05rem;">{html.escape(plain_verdict(verdict_val))}</div>'
        f'<div class="sentinel-glance-lbl">Is It Real?</div><div class="sentinel-glance-sub">Detection verdict</div></div>'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num" style="font-size:1.05rem;">{html.escape(plain_domain(domain_val))}</div>'
        f'<div class="sentinel-glance-lbl">Problem Category</div><div class="sentinel-glance-sub">Assigned domain</div></div>'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num" style="font-size:1.05rem;">{html.escape(plain_severity(sev_val))}</div>'
        f'<div class="sentinel-glance-lbl">Urgency</div><div class="sentinel-glance-sub">Impact priority</div></div>'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num" style="font-size:1.05rem;">{html.escape(plain_status(inc_status))}</div>'
        f'<div class="sentinel-glance-lbl">Current Step</div><div class="sentinel-glance-sub">Workflow state</div></div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Prominent Guided Next-Step Buttons (above technical tabs)
    g1, g2, g3 = st.columns(3)
    with g1:
        if st.button("Next: See Clue Map →", key=f"inv_top_map_{active_incident_id}", type="primary", use_container_width=True):
            _go_to("Evidence Graph", active_incident_id)
    with g2:
        if st.button("Check Fact-Check Results →", key=f"inv_top_aud_{active_incident_id}", type="secondary", use_container_width=True):
            _go_to("Evidence Auditor", active_incident_id)
    with g3:
        if st.button("Review Suggested Fix →", key=f"inv_top_rem_{active_incident_id}", type="secondary", use_container_width=True):
            _go_to("Remediation Recommendations", active_incident_id)

    components = (
        diag.get("affected_components")
        or det.get("affected_components")
        or inc.get("affected_service_hints")
        or []
    )
    with render_technical_details("Technical Details (Affected Services, Detection Rationale & Metadata)"):
        st.markdown(
            f'<div style="font-size:0.71rem; color:#94A3B8; font-weight:700; text-transform:uppercase; letter-spacing:0.05em; margin-bottom:0.35rem;">'
            f'Affected Services / Components</div>'
            f'<div style="margin-bottom:0.5rem;">{format_id_pills(components, variant="blue", empty_label="None identified")}</div>'
            f'<div style="font-size:0.84rem; color:#CBD5E1; line-height:1.45;">'
            f'<strong>Detection Rationale:</strong> {html.escape(_clean_note_text(str(det.get("rationale", ""))))}</div>'
            f'<div class="sentinel-tech-meta-grid" style="margin-top:0.55rem;">'
            f'<div class="sentinel-tech-meta-row"><span class="sentinel-tech-meta-key">Incident ID</span><span class="sentinel-tech-meta-val">{html.escape(str(inc.get("incident_id", "")))}</span></div>'
            f'<div class="sentinel-tech-meta-row"><span class="sentinel-tech-meta-key">Reported Via</span><span class="sentinel-tech-meta-val">{html.escape(humanize_status(inc.get("input_channel", "unknown")))}</span></div>'
            f'<div class="sentinel-tech-meta-row"><span class="sentinel-tech-meta-key">Observed</span><span class="sentinel-tech-meta-val">{html.escape(format_timestamp(inc.get("observed_at")))}</span></div>'
            f'<div class="sentinel-tech-meta-row"><span class="sentinel-tech-meta-key">Received</span><span class="sentinel-tech-meta-val">{html.escape(format_timestamp(inc.get("received_at")))}</span></div>'
            f'</div>',
            unsafe_allow_html=True,
        )
        if det.get("uncertainty_notes"):
            notes = " · ".join(_clean_note_text(str(x)) for x in det["uncertainty_notes"])
            st.caption(f"Uncertainty Notes: {notes}")

    # Connected Visual Causal Chain
    causal_chain = diag.get("causal_chain") or []
    if causal_chain:
        render_section_title("Causal Chain")
        st.caption(
            "Read top to bottom to see how one event led to the next, with green tags linking directly to the supporting clues."
        )
        raw_causal: list[tuple[str, str]] = []
        chain_html: list[str] = []
        for idx, step in enumerate(causal_chain, start=1):
            step_num = step.get("step_order", idx)
            comp = str(step.get("component", "system"))
            ev_ids = step.get("evidence_ids") or []
            raw_mech = str(step.get("mechanism") or "").strip()
            raw_eff = str(step.get("effect") or "").strip()
            raw_desc = str(step.get("description") or "").strip()

            def _clean_causal_part(text: str) -> str:
                if not text:
                    return ""
                if "->" in text:
                    prefix, rest = text.split("->", 1)
                    clean_rest, is_raw = summarize_event_text(rest.strip(), comp)
                    if is_raw:
                        raw_causal.append((f"Step {step_num} · {comp}", rest.strip()))
                        return f"{prefix.strip()} — {clean_rest}"
                    return text
                clean_txt, is_raw = summarize_event_text(text, comp)
                if is_raw:
                    raw_causal.append((f"Step {step_num} · {comp}", text))
                return clean_txt

            if raw_mech or raw_eff:
                mech_clean = _clean_causal_part(raw_mech)
                eff_clean = _clean_causal_part(raw_eff)
                body_html = ""
                if mech_clean:
                    body_html += f'<div><strong style="color:#94A3B8; font-size:0.75rem; text-transform:uppercase;">Source:</strong> {html.escape(mech_clean)}</div>'
                if eff_clean:
                    body_html += f'<div style="margin-top:0.2rem;"><strong style="color:#94A3B8; font-size:0.75rem; text-transform:uppercase;">Finding:</strong> {html.escape(eff_clean)}</div>'
            else:
                body_html = html.escape(_clean_causal_part(raw_desc) or "No details recorded.")

            chain_html.append(
                f'<div class="sentinel-causal-card">'
                f'<div class="sentinel-causal-head">'
                f'<span class="sentinel-causal-step">{svg_icon("git_branch", size=13, color="#60A5FA")} Step {step_num} · {html.escape(comp)}</span>'
                f'<div>{format_id_pills(ev_ids, variant="green", empty_label="No Evidence ID")}</div>'
                f'</div>'
                f'<div class="sentinel-causal-body">{body_html}</div>'
                f'</div>'
            )
            if idx < len(causal_chain):
                chain_html.append(
                    f'<div class="sentinel-causal-arrow">{svg_icon("activity", size=13, color="#60A5FA")} ↓</div>'
                )
        st.markdown("".join(chain_html), unsafe_allow_html=True)

        if raw_causal:
            with render_technical_details(f"Raw Causal Step Payloads ({len(raw_causal)})"):
                for lbl, payload in raw_causal:
                    st.caption(f"**{lbl}**")
                    st.code(payload, language="text")

    # Concise Non-Overflowing Deep-Dive Tabs
    t_tl, t_hyp, t_ev, t_dep, t_trace = st.tabs(
        [
            f"Timeline ({len(timeline)})",
            f"Hypotheses ({len(hypotheses)})",
            f"Evidence ({len(evidence)})",
            f"Gaps & Deps ({len(unavailable)})",
            f"Trace ({len(trace)})",
        ]
    )

    with t_tl:
        st.caption("Chronological story: what happened, what SentinelAI checked, and which clues were discovered.")
        render_timeline(timeline, key_prefix=f"inv_tl_{active_incident_id}")

    with t_hyp:
        st.caption("Possible causes SentinelAI considered — never treated as confirmed unless backed by verified evidence.")
        render_hypotheses(hypotheses)

    with t_ev:
        st.caption("Read-only clues collected from logs, files, configs, or alerts. Secrets are already masked.")
        if not evidence:
            render_empty_state("No Evidence Retrieved", "No evidence items were collected for this incident.", icon="database")
        else:
            sources = sorted({str(e.get("source", "unknown")) for e in evidence})
            sel_src = st.selectbox(
                "Filter by Source",
                ["All"] + sources,
                format_func=lambda v: "All Sources" if v == "All" else humanize_status(v),
                key=f"inv_ev_src_{active_incident_id}",
            )
            shown = [e for e in evidence if sel_src == "All" or str(e.get("source", "")) == sel_src]
            for ev in shown:
                render_evidence_card(ev)

    with t_dep:
        st.caption("Systems connected to this problem, plus any data sources that were unavailable during the check.")
        render_section_title("Dependency & Relationship Edges")
        edges = graph.get("edges") or []
        seen_edges: set[tuple[str, str, str]] = set()
        dep_edges: list[dict[str, str]] = []
        for e in edges:
            et = str(e.get("edge_type", ""))
            if et not in {"depends_on", "affects", "supports", "contradicts", "missing_source"}:
                continue
            key = (str(e.get("source_id", "")), et, str(e.get("target_id", "")))
            if key in seen_edges:
                continue
            seen_edges.add(key)
            dep_edges.append(
                {
                    "From": key[0],
                    "Relationship": humanize_status(key[1]),
                    "To": key[2],
                }
            )
        if dep_edges:
            st.dataframe(pd.DataFrame(dep_edges), use_container_width=True, hide_index=True)
        else:
            st.caption("No dependency edges recorded in the evidence graph.")

        render_section_title(f"Unavailable / Missing Sources ({len(unavailable)})")
        if unavailable:
            for u in unavailable:
                with st.container(border=True):
                    st.markdown(
                        f'<div class="sentinel-triage-head">'
                        f'<strong style="color:#FBBF24; font-size:0.86rem;">{html.escape(clean_source_references(u.get("source_identifier", u.get("source", "Source"))))}</strong>'
                        f'{status_badge_html(humanize_status(u.get("source", "unavailable")), "amber", "alert_triangle")}'
                        f'</div>'
                        f'<div class="sentinel-triage-desc">{html.escape(clean_source_references(u.get("reason", "")))}</div>'
                        f'<div style="margin-top:0.28rem; font-size:0.78rem; color:#CBD5E1;">'
                        f'<strong>Impact:</strong> {html.escape(clean_source_references(u.get("diagnostic_impact", "")))}</div>',
                        unsafe_allow_html=True,
                    )
        else:
            st.caption("No unavailable sources recorded.")

    with t_trace:
        st.caption(
            "Recorded observable investigation events only (no fabricated live stream, no private chain-of-thought)."
        )
        if trace:
            st.markdown("**Observable Reasoning Trace**")
            st.dataframe(pd.DataFrame(trace), use_container_width=True, hide_index=True)
        else:
            render_empty_state("No Observable Trace", "No agent reasoning trace steps were recorded.", icon="clock")
        if audit_events:
            with render_technical_details(f"Orchestrator & Connector Audit Events ({len(audit_events)})"):
                st.dataframe(pd.DataFrame(audit_events), use_container_width=True, hide_index=True)

    # Guided next-step navigation
    render_section_title("Where to Go Next")
    n1, n2, n3 = st.columns(3)
    with n1:
        if st.button("See Visual Map →", key=f"inv_next_map_{active_incident_id}", type="secondary", use_container_width=True):
            _go_to("Evidence Graph", active_incident_id)
    with n2:
        if st.button("Check Fact-Check Details →", key=f"inv_next_aud_{active_incident_id}", type="secondary", use_container_width=True):
            _go_to("Evidence Auditor", active_incident_id)
    with n3:
        if st.button("Next: Review Suggested Fix →", key=f"inv_next_rem_{active_incident_id}", type="primary", use_container_width=True):
            _go_to("Remediation Recommendations", active_incident_id)
