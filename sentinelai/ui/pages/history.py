"""Step 8 — Past Activity & Reports (Investigation History), Phase 5 UX redesign."""

from __future__ import annotations

import html
import json
from typing import Any, Optional

import pandas as pd
import streamlit as st

from sentinelai.ui.api_client import ApiClientError, SentinelApiClient
from sentinelai.ui.components import (
    approval_status_badge,
    clean_source_references,
    detect_data_origin,
    format_bytes,
    format_timestamp,
    humanize_status,
    plain_approval_status,
    plain_diagnosis_status,
    plain_domain,
    plain_severity,
    plain_status,
    plain_verdict,
    render_empty_state,
    render_error_state,
    render_page_header,
    render_section_title,
    render_technical_details,
    severity_badge,
    status_badge,
    status_badge_html,
    verdict_badge,
)


def _go_to(section: str, incident_id: Optional[str] = None) -> None:
    if incident_id:
        st.session_state["active_incident_id"] = incident_id
    st.session_state["_pending_nav_section"] = section
    st.rerun()


def render_investigation_history(
    client: SentinelApiClient,
    active_incident_id: Optional[str],
) -> None:
    """Render calm, plain-English history, summaries, audit timeline & artifact downloads."""
    render_page_header(
        "Past Activity & Reports",
        "Look back at past problems, review human decisions, check the tamper-proof activity log, and download shareable reports.",
        step_number=8,
        why_it_matters="Keeps a complete, verifiable history of investigations, evidence, and human decisions.",
        show_glossary=True,
    )

    try:
        listing = client.list_incidents(limit=200)
        incidents = listing.get("incidents") or []
        ov = client.get_overview()
        runtime_mode = str(ov.get("runtime_mode") or "")
        recent_meta = {
            str(r["incident_id"]): r
            for r in (ov.get("recent_incidents") or [])
            if r.get("incident_id")
        }
    except ApiClientError as exc:
        render_error_state("Failed to Load Investigation History", exc.detail)
        return

    if not incidents:
        render_empty_state(
            "No History Recorded Yet",
            "Report and investigate an incident in 2. Report or Pick a Problem to populate history, decisions, and downloadable reports.",
            icon="clock",
        )
        return

    rows: list[dict[str, Any]] = []
    for inc in incidents:
        iid = str(inc.get("incident_id", ""))
        meta = recent_meta.get(iid, {})
        rows.append(
            {
                "incident_id": iid,
                "title": str(inc.get("title", "")),
                "description": str(inc.get("description", "")).strip(),
                "channel": str(inc.get("input_channel", "unknown")),
                "status": str(inc.get("status", "unknown")),
                "verdict": str(meta.get("verdict", "pending")),
                "severity": str(meta.get("severity", "pending")),
                "domain": str(meta.get("failure_domain", "pending")),
                "approval_status": str(meta.get("approval_status", "n/a")),
                "received_at": inc.get("received_at"),
            }
        )

    # Compact 4-item History Summary Strip built strictly from real rows
    decided_states = {"approved", "rejected", "further_investigation_requested"}
    waiting_cnt = sum(1 for r in rows if r["status"] == "awaiting_approval" or r["approval_status"] == "pending")
    decided_cnt = sum(1 for r in rows if r["approval_status"] in decided_states)
    overlap_cnt = sum(1 for r in rows if r["status"] == "awaiting_approval" and r["approval_status"] in decided_states)
    false_cnt = sum(1 for r in rows if r["status"] == "false_positive" or r["verdict"] == "false_alarm")
    st.markdown(
        f'<div class="sentinel-glance-bar">'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num">{len(rows)}</div>'
        f'<div class="sentinel-glance-lbl">Total Recorded</div><div class="sentinel-glance-sub">Saved investigations</div></div>'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num">{waiting_cnt}</div>'
        f'<div class="sentinel-glance-lbl">Pending Current Review</div><div class="sentinel-glance-sub">Latest run awaiting a human decision</div></div>'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num">{decided_cnt}</div>'
        f'<div class="sentinel-glance-lbl">Prior Human Decisions</div><div class="sentinel-glance-sub">Incidents with an earlier or final decision</div></div>'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num">{false_cnt}</div>'
        f'<div class="sentinel-glance-lbl">False Alarms</div><div class="sentinel-glance-sub">Harmless noise or drills</div></div>'
        f'</div>',
        unsafe_allow_html=True,
    )
    if overlap_cnt > 0:
        st.caption(
            "Note: An incident can appear in both counts when it had an earlier recorded decision "
            "and was later re-investigated, creating a new pending approval package."
        )

    search = st.text_input(
        "Search history",
        placeholder="Search past problems by title, description, or ID...",
        key="hist_search",
        label_visibility="collapsed",
    )
    with st.expander("Filter by status, source, or decision", expanded=False):
        f1, f2, f3 = st.columns(3)
        with f1:
            st_opts = sorted({r["status"] for r in rows})
            sel_status = st.selectbox(
                "Status",
                ["All"] + st_opts,
                format_func=lambda v: "All Statuses" if v == "All" else plain_status(v),
                key="hist_status",
            )
        with f2:
            ch_opts = sorted({r["channel"] for r in rows})
            sel_ch = st.selectbox(
                "Reported Via",
                ["All"] + ch_opts,
                format_func=lambda v: "All Sources" if v == "All" else humanize_status(v),
                key="hist_channel",
            )
        with f3:
            ap_opts = sorted({r["approval_status"] for r in rows})
            sel_ap = st.selectbox(
                "Approval Decision",
                ["All"] + ap_opts,
                format_func=lambda v: "All Decisions" if v == "All" else ("N/A" if v == "n/a" else plain_approval_status(v)),
                key="hist_approval",
            )

    ql = search.strip().lower()
    filtered = [
        r
        for r in rows
        if (not ql or ql in r["incident_id"].lower() or ql in r["title"].lower() or ql in r["description"].lower())
        and (sel_status == "All" or r["status"] == sel_status)
        and (sel_ch == "All" or r["channel"] == sel_ch)
        and (sel_ap == "All" or r["approval_status"] == sel_ap)
    ]

    render_section_title(f"Previously Investigated Incidents ({len(filtered)} of {len(rows)})")
    if filtered:
        for r in filtered[:25]:
            iid = r["incident_id"]
            is_sel = iid == active_incident_id
            desc_snip = r["description"] if len(r["description"]) <= 155 else r["description"][:152] + "..."
            with st.container(border=True):
                c_info, c_btns = st.columns([3.0, 1.4])
                with c_info:
                    badges = [status_badge(r["status"])]
                    if r["severity"] and r["severity"].lower() != "pending":
                        badges.append(severity_badge(r["severity"]))
                    if r["verdict"] and r["verdict"].lower() not in {"pending", r["status"].lower()}:
                        badges.append(verdict_badge(r["verdict"]))
                    if r["approval_status"] and r["approval_status"] not in {"n/a", "pending"}:
                        badges.append(approval_status_badge(r["approval_status"]))
                    origin_lbl, origin_var = detect_data_origin(runtime_mode, title=r["title"])
                    if origin_lbl.startswith("Demo"):
                        badges.append(status_badge_html(origin_lbl, origin_var, "cpu"))
                    sel_tag = (
                        f' {status_badge_html("Selected", "green", "check_circle")}'
                        if is_sel
                        else ""
                    )
                    desc_html = (
                        f'<div class="sentinel-triage-desc">{html.escape(desc_snip)}</div>'
                        if desc_snip
                        else ""
                    )
                    st.markdown(
                        f'<div class="sentinel-triage-head">'
                        f'<div class="sentinel-triage-title" style="margin-top:0;">{html.escape(r["title"])}{sel_tag}</div>'
                        f'<div style="display:flex; flex-wrap:wrap; gap:0.3rem;">{"".join(badges)}</div>'
                        f'</div>'
                        f"{desc_html}"
                        f'<div class="sentinel-triage-meta">'
                        f'<span>Category: <strong>{html.escape(plain_domain(r["domain"]))}</strong></span>'
                        f'<span>Reported via: <strong>{html.escape(humanize_status(r["channel"]))}</strong></span>'
                        f'<span>Updated: <strong>{html.escape(format_timestamp(r["received_at"]))}</strong></span>'
                        f'<span class="sentinel-muted-id">{html.escape(iid)}</span>'
                        f'</div>',
                        unsafe_allow_html=True,
                    )
                with c_btns:
                    if st.button("Inspect Audit", key=f"hist_sel_{iid}", type="secondary", use_container_width=True):
                        st.session_state["active_incident_id"] = iid
                        active_incident_id = iid
                    if st.button("Open Story", key=f"hist_open_{iid}", type="primary", use_container_width=True):
                        _go_to("Investigation Center", iid)

        with render_technical_details("Tabular History View (All Columns)"):
            st.dataframe(pd.DataFrame(filtered), use_container_width=True, hide_index=True)
    else:
        render_empty_state("No Matching Records", "Clear your search or reset the filter dropdowns to see all saved incidents.", icon="search")

    render_section_title("Selected Incident Summary, Audit Trail & Reports")
    if not active_incident_id:
        render_empty_state(
            "No Incident Selected",
            "Click 'Inspect Audit' on a record above or choose an incident in the sidebar.",
            icon="clock",
        )
        return

    try:
        bundle = client.get_incident_bundle(active_incident_id)
    except ApiClientError as exc:
        render_error_state(f"Failed to Load Details for {active_incident_id}", exc.detail)
        return

    inc = bundle.get("incident") or {}
    inv = bundle.get("investigation") or {}
    det = inv.get("detection") or {}
    diag = inv.get("diagnosis") or {}
    rem = inv.get("remediation") or {}
    events = bundle.get("audit_events") or []
    approvals = bundle.get("approvals") or []
    pkg = inv.get("approval_package")
    trace = inv.get("reasoning_trace") or []

    # Calm flat Selected Incident Summary Panel
    diag_st = str(diag.get("diagnosis_status", "")).lower()
    result_txt = (
        f"{plain_diagnosis_status(diag_st)} — {clean_source_references(str(diag.get('root_cause_summary') or ''))}"
        if diag
        else ("Not investigated yet" if not det else plain_verdict(det.get("verdict")))
    )
    fix_txt = clean_source_references(str(rem.get("summary") or "")) or "No suggested fix generated yet."
    if approvals:
        latest = approvals[-1]
        decision_txt = (
            f"{plain_approval_status(latest.get('decision'))} by {latest.get('reviewer_id', 'unknown')} "
            f"on {format_timestamp(latest.get('decided_at') or latest.get('timestamp'))}"
        )
    elif pkg:
        decision_txt = "Waiting for a human decision."
    else:
        decision_txt = "No approval package created."

    st.markdown(
        f'<div class="sentinel-focus-panel">'
        f'<div class="sentinel-focus-eyebrow">Selected Incident Summary</div>'
        f'<div class="sentinel-focus-title">{html.escape(str(inc.get("title", active_incident_id)))}</div>'
        f'<div class="sentinel-focus-meta">'
        f'{html.escape(plain_severity(det.get("severity") if det else "pending"))} · '
        f'{html.escape(plain_status(inc.get("status", "unknown")))} · '
        f'Reported {html.escape(format_timestamp(inc.get("received_at")))} · '
        f'<span class="sentinel-muted-id">{html.escape(active_incident_id)}</span>'
        f'</div>'
        f'<div class="sentinel-qa-list">'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Problem Description</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.89rem;">{html.escape(str(inc.get("description") or "No description recorded."))}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Investigation Result</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.89rem;">{html.escape(result_txt)}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Suggested Fix (Advisory)</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.89rem;">{html.escape(fix_txt)}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Human Decision</div>'
        f'<div class="sentinel-qa-a" style="font-size:0.89rem;">{html.escape(decision_txt)}</div>'
        f'</div>'
        f'</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    t_audit, t_ap, t_dl = st.tabs(
        [
            f"Audit Timeline ({len(events)})",
            f"Decisions ({len(approvals)})",
            "Downloadable Artifacts",
        ]
    )

    with t_audit:
        st.caption(
            "A step-by-step activity log chained together so any silent edit would be detected automatically."
        )
        if events:
            for ev in events[:25]:
                ev_type = humanize_status(ev.get("event_type", "event"))
                actor = str(ev.get("actor", "system"))
                ts = format_timestamp(ev.get("timestamp"))
                ev_hash = str(ev.get("event_hash") or ev.get("hash") or "")
                hash_chip = f' · Hash: <strong>{html.escape(ev_hash[:10])}…</strong>' if ev_hash else ""
                summary = clean_source_references(str(ev.get("summary") or ev.get("message") or ""))
                st.markdown(
                    f'<div class="sentinel-audit-row">'
                    f'<div class="sentinel-triage-head">'
                    f'<div style="display:flex; align-items:center; gap:0.42rem; flex-wrap:wrap;">'
                    f'{status_badge_html(ev_type, "blue", "activity")}'
                    f'<strong style="color:#E2E8F0; font-size:0.79rem;">{html.escape(actor)}</strong>'
                    f'</div>'
                    f'<span style="font-size:0.72rem; color:#94A3B8; font-family:ui-monospace, monospace;">{html.escape(ts)}</span>'
                    f'</div>'
                    + (f'<div style="font-size:0.8rem; color:#CBD5E1; margin-top:0.24rem;">{html.escape(summary)}</div>' if summary else "")
                    + f'<div style="font-size:0.7rem; color:#64748B; margin-top:0.18rem;">Sequence #{html.escape(str(ev.get("sequence_id") or ev.get("id") or "—"))}{hash_chip}</div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )
            with render_technical_details(f"Raw Hash-Chained Audit Table ({len(events)} events)"):
                st.dataframe(pd.DataFrame(events), use_container_width=True, hide_index=True)
        else:
            render_empty_state("No Audit Events", "No hash-chained audit events recorded yet.", icon="clock")

    with t_ap:
        if approvals:
            for dec in approvals:
                with st.container(border=True):
                    st.markdown(
                        f'<div class="sentinel-triage-head">'
                        f'<div><div class="sentinel-triage-id">{html.escape(str(dec.get("decision_id", "")))}</div>'
                        f'<div class="sentinel-triage-title">{html.escape(str(dec.get("reviewer_id", "unknown")))}</div></div>'
                        f'{approval_status_badge(str(dec.get("decision", "pending")))}'
                        f'</div>'
                        f'<div class="sentinel-triage-meta">'
                        f'<span>Recorded: <strong>{html.escape(format_timestamp(dec.get("decided_at") or dec.get("timestamp")))}</strong></span>'
                        f'<span>Role: <strong>{html.escape(str(dec.get("reviewer_role", "human_engineer")))}</strong></span>'
                        f'</div>'
                        + (
                            f'<div style="margin-top:0.32rem; font-size:0.82rem; color:#CBD5E1;">{html.escape(str(dec.get("comment")))}</div>'
                            if dec.get("comment")
                            else ""
                        ),
                        unsafe_allow_html=True,
                    )
        else:
            render_empty_state(
                "No Human Decisions Yet",
                "Recorded approval, rejection, or follow-up decisions appear here as immutable audit records.",
                icon="shield",
            )

    with t_dl:
        st.caption("Exported artifacts never include API keys, approval tokens, or environment secrets.")
        pkg_sha = str((pkg or {}).get("package_sha256") or "")
        pkg_fp = f"{pkg_sha[:12]}…" if len(pkg_sha) > 12 else (pkg_sha or "n/a")

        a1, a2, a3 = st.columns(3)
        with a1:
            with st.container(border=True):
                if pkg:
                    pkg_str = json.dumps(pkg, indent=2)
                    pkg_size = format_bytes(len(pkg_str.encode("utf-8")))
                    st.markdown(
                        f'<div class="sentinel-artifact-head">'
                        f'<span class="sentinel-artifact-title">Approval Package</span>'
                        f'{status_badge_html("JSON", "blue", "file_text")}</div>'
                        f'<div class="sentinel-artifact-desc">Complete structured record (evidence, risks &amp; plan) for automated review or archiving.</div>'
                        f'<div class="sentinel-artifact-meta"><span>Size: <strong>{pkg_size}</strong></span><span>SHA: <strong>{html.escape(pkg_fp)}</strong></span></div>',
                        unsafe_allow_html=True,
                    )
                    st.download_button(
                        "Package (JSON)",
                        data=pkg_str,
                        file_name=f"{active_incident_id}_approval_package.json",
                        mime="application/json",
                        key=f"hist_dl_pkg_{active_incident_id}",
                        use_container_width=True,
                    )
                else:
                    render_empty_state("No Package", "Run an investigation first.", icon="file_text")

        with a2:
            with st.container(border=True):
                if pkg:
                    try:
                        md_text = client.get_approval_report(active_incident_id)
                        md_size = format_bytes(len(md_text.encode("utf-8")))
                        st.markdown(
                            f'<div class="sentinel-artifact-head">'
                            f'<span class="sentinel-artifact-title">Approval Report</span>'
                            f'{status_badge_html("MARKDOWN", "green", "file_text")}</div>'
                            f'<div class="sentinel-artifact-desc">Easy-to-read summary document ready to share with teammates or managers.</div>'
                            f'<div class="sentinel-artifact-meta"><span>Size: <strong>{md_size}</strong></span><span>SHA: <strong>{html.escape(pkg_fp)}</strong></span></div>',
                            unsafe_allow_html=True,
                        )
                        st.download_button(
                            "Report (MD)",
                            data=md_text,
                            file_name=f"{active_incident_id}_approval_report.md",
                            mime="text/markdown",
                            key=f"hist_dl_md_{active_incident_id}",
                            use_container_width=True,
                        )
                    except ApiClientError as exc:
                        render_error_state("Report Unavailable", exc.detail)
                else:
                    render_empty_state("No Report", "Run an investigation first.", icon="file_text")

        with a3:
            with st.container(border=True):
                if trace:
                    trace_str = json.dumps(trace, indent=2)
                    trace_size = format_bytes(len(trace_str.encode("utf-8")))
                    st.markdown(
                        f'<div class="sentinel-artifact-head">'
                        f'<span class="sentinel-artifact-title">Reasoning Trace</span>'
                        f'{status_badge_html("JSON", "amber", "clock")}</div>'
                        f'<div class="sentinel-artifact-desc">Step-by-step diary of which checks ran and which clues were found.</div>'
                        f'<div class="sentinel-artifact-meta"><span>Size: <strong>{trace_size}</strong></span><span>Steps: <strong>{len(trace)}</strong></span></div>',
                        unsafe_allow_html=True,
                    )
                    st.download_button(
                        "Trace (JSON)",
                        data=trace_str,
                        file_name=f"{active_incident_id}_reasoning_trace.json",
                        mime="application/json",
                        key=f"hist_dl_trace_{active_incident_id}",
                        use_container_width=True,
                    )
                else:
                    render_empty_state("No Trace", "Run an investigation to record observable steps.", icon="clock")
