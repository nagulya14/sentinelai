"""Home & Status (Step 1) — Phase 2 calm starting experience ("Simple outside, powerful inside")."""

from __future__ import annotations

import html
from typing import Any, Optional

import altair as alt
import pandas as pd
import streamlit as st

from sentinelai.ui.api_client import ApiClientError, SentinelApiClient
from sentinelai.ui.components import (
    clean_source_references,
    dedupe_counted_items,
    detect_data_origin,
    format_sync_freshness,
    format_timestamp,
    humanize_status,
    plain_diagnosis_status,
    plain_domain,
    plain_next_action,
    plain_severity,
    plain_source_name,
    plain_verdict,
    render_empty_state,
    render_error_state,
    render_page_header,
    render_section_title,
    render_technical_details,
    severity_badge,
    status_badge,
    status_badge_html,
    summarize_connector_health,
)
from sentinelai.ui.styles.theme import PALETTE, style_altair_chart

_SEVERITY_COLORS: dict[str, str] = {
    "SEV1": PALETTE["critical"],
    "SEV2": PALETTE["warning"],
    "SEV3": PALETTE["accent_blue"],
    "SEV4": PALETTE["neutral"],
    "INFO": "#64748B",
}

_STATUS_COLORS: dict[str, str] = {
    "Completed": PALETTE["accent_green"],
    "Awaiting Approval": PALETTE["warning"],
    "Approved": PALETTE["accent_green"],
    "False Alarm": "#64748B",
    "False Positive": "#64748B",
    "Inconclusive": PALETTE["warning"],
    "Failed": PALETTE["critical"],
    "Rejected": PALETTE["critical"],
    "Received": PALETTE["accent_blue"],
    "Investigating": PALETTE["accent_blue"],
    "More Info Requested": PALETTE["accent_blue"],
}


def _go_to(section: str, incident_id: Optional[str] = None) -> None:
    if incident_id:
        st.session_state["active_incident_id"] = incident_id
    st.session_state["_pending_nav_section"] = section
    st.rerun()


def render_command_center(
    client: SentinelApiClient,
    health: Optional[dict[str, Any]],
) -> None:
    """Render the calm, beginner-first Home & Status landing page using real backend data."""
    try:
        ov = client.get_overview()
    except ApiClientError as exc:
        render_page_header(
            "Home & Status",
            "SentinelAI safely reads clues, checks possible causes, and waits for a human decision before anything changes.",
            step_number=1,
            why_it_matters="Start here to see system status, understand what needs attention, and jump to the next step.",
            show_glossary=True,
        )
        render_error_state(
            "Unable to Load Overview Data",
            exc.detail,
            hint="Verify the FastAPI backend is reachable and click Refresh Data.",
        )
        return

    cfg = (health or {}).get("config") or {}
    runtime_mode = str(ov.get("runtime_mode") or "unknown")
    chain_ok = bool(ov.get("audit_chain_valid"))
    api_online = health is not None
    total_incidents = int(ov.get("total_incidents", 0) or 0)
    pending_count = int(ov.get("pending_approvals", 0) or 0)
    pending_items: list[dict[str, Any]] = ov.get("pending_approval_items") or []
    recent_items: list[dict[str, Any]] = ov.get("recent_incidents") or []
    sev_dist = ov.get("severity_distribution") or {}
    st_dist = ov.get("status_distribution") or {}
    origin_label, origin_variant = detect_data_origin(runtime_mode)
    sync_info = client.get_sync_status()
    sync_label, is_stale = format_sync_freshness(
        sync_info.get("last_sync_at"),
        age_seconds=sync_info.get("age_seconds"),
    )
    ready_src, total_src, unavail_src = summarize_connector_health(cfg)

    render_page_header(
        "Home & Status",
        "SentinelAI investigates software problems in read-only mode, fact-checks every claim, and prepares a plan for human approval.",
        step_number=1,
        why_it_matters="Start here to see system status, understand what needs attention, and choose your next step.",
        show_glossary=True,
    )

    # Calm single-line System Status & Attention Bar (replaces the noisy 5-pill strip)
    dot_cls = "sentinel-sidebar-dot-green" if api_online else "sentinel-sidebar-dot-red"
    conn_txt = "Connected" if api_online else "Offline"
    mode_txt = (
        "Demo / Sample Data"
        if origin_label.startswith("Demo")
        else "Operational Data"
    )
    attention_txt = (
        f"{pending_count} problem(s) need human review"
        if pending_count > 0
        else ("All clear — nothing waiting for approval" if total_incidents > 0 else "No incidents reported yet")
    )
    sync_color = "#FBBF24" if is_stale else "#94A3B8"
    st.markdown(
        f'<div class="sentinel-home-status">'
        f'<div class="sentinel-home-status-left">'
        f'<span style="display:inline-flex; align-items:center; gap:0.38rem;"><span class="{dot_cls}"></span><strong>{html.escape(conn_txt)}</strong></span>'
        f'<span class="sentinel-status-sep">·</span>'
        f'<span>Mode: <strong>{html.escape(mode_txt)}</strong></span>'
        f'<span class="sentinel-status-sep">·</span>'
        f'<span>{html.escape(attention_txt)}</span>'
        f'</div>'
        f'<span style="color:{sync_color}; font-size:0.79rem;">REST poll: <strong>{html.escape(sync_label)}</strong></span>'
        f'</div>',
        unsafe_allow_html=True,
    )

    if is_stale and api_online:
        st.warning("Displayed backend data is older than 60 seconds. Use **Refresh Data** below to pull the latest saved state.")
    if not chain_ok and ov.get("audit_chain_issues"):
        render_error_state(
            "Audit Hash Chain Integrity Issues Detected",
            " | ".join(str(x) for x in ov["audit_chain_issues"]),
        )

    # Clean 2-Button Action Row (replaces the crowded 4-button row)
    b1, b2, _spacer = st.columns([1.25, 1.15, 1.6])
    with b1:
        if st.button("Investigate New Incident", type="primary", key="cmd_cta_new", use_container_width=True):
            _go_to("Incident Intake")
    with b2:
        if st.button("View Existing Incidents", type="secondary", key="cmd_cta_existing", use_container_width=True):
            _go_to("Incident Intake")

    # Single Flat 5-Question Incident Overview (replaces nested 5-question cards)
    focus_id = st.session_state.get("active_incident_id")
    if not focus_id and pending_items:
        focus_id = str(pending_items[0].get("incident_id") or "")
    elif not focus_id and recent_items:
        focus_id = str(recent_items[0].get("incident_id") or "")

    render_section_title("Current Focus")
    if focus_id:
        try:
            bundle = client.get_incident_bundle(str(focus_id))
            inc = bundle.get("incident") or {}
            inv = bundle.get("investigation") or {}
            det = inv.get("detection") or {}
            diag = inv.get("diagnosis") or {}
            pkg = inv.get("approval_package") or {}
            evidence = bundle.get("evidence_items") or []
            unavailable = bundle.get("unavailable_sources") or []

            b_origin, b_origin_var = detect_data_origin(
                runtime_mode,
                title=str(inc.get("title", "")),
                evidence_items=evidence,
            )
            verdict_txt = plain_verdict(det.get("verdict"))
            sev_txt = plain_severity(det.get("severity"))
            cat_txt = plain_domain(diag.get("failure_domain") or det.get("failure_domain"))
            diag_status_raw = str(diag.get("diagnosis_status", "")).lower()
            diag_label = plain_diagnosis_status(diag_status_raw) if diag else "Not investigated yet"
            rc_summary = str(diag.get("root_cause_summary") or "").strip()

            if not det:
                discovery_txt = "Not investigated yet — SentinelAI has saved this report and is ready to look for clues."
                discovery_sub = "No causes or facts have been concluded."
            elif str(det.get("verdict", "")).lower() == "false_alarm":
                discovery_txt = "Classified as a False Alarm — no real outage confirmed."
                discovery_sub = str(det.get("rationale") or "")
            elif diag_status_raw == "confirmed" and rc_summary:
                discovery_txt = f"Confirmed cause: {rc_summary}"
                discovery_sub = "Backed by verified saved clues."
            else:
                discovery_txt = diag_label + (f" — {rc_summary}" if rc_summary else ".")
                discovery_sub = "Possible causes are kept clearly separate from proven facts."

            missing_raw: list[str] = []
            for u in unavailable:
                missing_raw.append(plain_source_name(u.get("source_identifier") or u.get("source")))
            for m in (diag.get("missing_evidence") or []):
                missing_raw.append(clean_source_references(str(m)))
            missing_deduped = dedupe_counted_items(missing_raw)
            if missing_deduped:
                missing_txt = "; ".join(missing_deduped[:4])
                if len(missing_deduped) > 4:
                    missing_txt += f" (+{len(missing_deduped) - 4} more)"
            else:
                missing_txt = "No missing data sources were reported for this check."
            missing_sub = f"{len(evidence)} clue(s) collected from available read-only sources."

            next_step = plain_next_action(
                inc.get("status"),
                has_investigation=bool(det),
                has_package=bool(pkg),
            )
            short_desc = str(inc.get("description") or "").strip() or "No description provided."
            if len(short_desc) > 220:
                short_desc = short_desc[:217] + "..."

            focus_eyebrow = (
                "Needs Your Review"
                if str(inc.get("status", "")).lower() == "awaiting_approval"
                else "Currently Selected Incident"
            )
            st.markdown(
                f'<div class="sentinel-focus-panel">'
                f'<div class="sentinel-triage-head">'
                f'<div>'
                f'<div class="sentinel-focus-eyebrow">{html.escape(focus_eyebrow)}</div>'
                f'<div class="sentinel-focus-title">{html.escape(str(inc.get("title", "Untitled Incident")))}</div>'
                f'<div class="sentinel-focus-meta">Reported {html.escape(format_timestamp(inc.get("received_at")))} · {html.escape(str(inc.get("environment", "production")).title())} environment</div>'
                f'</div>'
                f'<div style="display:flex; flex-wrap:wrap; gap:0.32rem;">'
                f'{status_badge_html(b_origin, b_origin_var, "cpu")}'
                f'{status_badge(str(inc.get("status", "unknown")))}'
                f'</div></div>'
                f'<div class="sentinel-qa-list">'
                f'<div class="sentinel-qa-row">'
                f'<div class="sentinel-qa-q">1. What happened?</div>'
                f'<div><div class="sentinel-qa-a">{html.escape(short_desc)}</div></div>'
                f'</div>'
                f'<div class="sentinel-qa-row">'
                f'<div class="sentinel-qa-q">2. How serious is it?</div>'
                f'<div><div class="sentinel-qa-a">{html.escape(sev_txt)} · {html.escape(verdict_txt)}</div>'
                f'<div class="sentinel-qa-sub">Category: {html.escape(cat_txt)}</div></div>'
                f'</div>'
                f'<div class="sentinel-qa-row">'
                f'<div class="sentinel-qa-q">3. What has SentinelAI discovered?</div>'
                f'<div><div class="sentinel-qa-a">{html.escape(discovery_txt)}</div>'
                f'<div class="sentinel-qa-sub">{html.escape(discovery_sub)}</div></div>'
                f'</div>'
                f'<div class="sentinel-qa-row">'
                f'<div class="sentinel-qa-q">4. What information is still missing?</div>'
                f'<div><div class="sentinel-qa-a">{html.escape(missing_txt)}</div>'
                f'<div class="sentinel-qa-sub">{html.escape(missing_sub)}</div></div>'
                f'</div>'
                f'<div class="sentinel-qa-row">'
                f'<div class="sentinel-qa-q">5. What should happen next?</div>'
                f'<div><div class="sentinel-qa-a">{html.escape(next_step)}</div>'
                f'<div class="sentinel-qa-sub">SentinelAI never modifies systems or applies fixes automatically.</div></div>'
                f'</div>'
                f'</div>'
                f'</div>',
                unsafe_allow_html=True,
            )

            c_open, _sp = st.columns([1.4, 2.6])
            with c_open:
                if str(inc.get("status", "")).lower() == "awaiting_approval":
                    if st.button("Open Investigation Story →", key="cmd_focus_story", type="secondary", use_container_width=True):
                        _go_to("Investigation Center", str(focus_id))
                elif not det:
                    if st.button("Go Report or Start Check →", key="cmd_focus_intake", type="secondary", use_container_width=True):
                        _go_to("Incident Intake", str(focus_id))
                else:
                    if st.button("Open Investigation Story →", key="cmd_focus_story", type="secondary", use_container_width=True):
                        _go_to("Investigation Center", str(focus_id))
        except ApiClientError as exc:
            render_error_state(f"Could Not Load Overview for {focus_id}", exc.detail)
    else:
        render_empty_state(
            "No Incidents Reported Yet",
            "Click 'Investigate New Incident' above to describe a problem in plain English, upload a log file, or submit alert JSON. SentinelAI will never invent fake incidents.",
            icon="inbox",
        )

    # Compact 4-item At a Glance summary (replaces dense KPI card grids)
    render_section_title("At a Glance")
    st.markdown(
        f'<div class="sentinel-glance-bar">'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num">{int(ov.get("genuine_incidents", 0) or 0)}</div>'
        f'<div class="sentinel-glance-lbl">Real Problems</div><div class="sentinel-glance-sub">Confirmed genuine alerts</div></div>'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num">{pending_count}</div>'
        f'<div class="sentinel-glance-lbl">Waiting for Approval</div><div class="sentinel-glance-sub">Paused for a human call</div></div>'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num">{int(ov.get("inconclusive_incidents", 0) or 0)}</div>'
        f'<div class="sentinel-glance-lbl">Cause Not Confirmed</div><div class="sentinel-glance-sub">Needs more clues</div></div>'
        f'<div class="sentinel-glance-item"><div class="sentinel-glance-num">{int(ov.get("false_alarms", 0) or 0)}</div>'
        f'<div class="sentinel-glance-lbl">False Alarms</div><div class="sentinel-glance-sub">Harmless noise or drills</div></div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Pending Human Approvals (shown cleanly when applicable)
    render_section_title(f"Waiting for Human Approval ({pending_count})")
    if pending_items:
        first_pending_id = str(pending_items[0]["incident_id"])
        p_cta, _p_sp = st.columns([1.45, 2.55])
        with p_cta:
            if st.button(
                f"Review Pending Approvals ({pending_count})",
                type="primary",
                key="cmd_cta_pending",
                use_container_width=True,
            ):
                _go_to("Human Approval Center", first_pending_id)

        for item in pending_items:
            p_id = str(item.get("incident_id", ""))
            with st.container(border=True):
                c_info, c_btn = st.columns([3.0, 1.2])
                with c_info:
                    st.markdown(
                        f'<div class="sentinel-triage-head">'
                        f'<div class="sentinel-triage-title">{html.escape(str(item.get("title", "")))}</div>'
                        f'<div style="display:flex; flex-wrap:wrap; gap:0.32rem;">'
                        f'{severity_badge(str(item.get("severity", "unknown")))}'
                        f'</div></div>'
                        f'<div class="sentinel-triage-meta">'
                        f'<span>Cause status: <strong>{html.escape(plain_diagnosis_status(item.get("diagnosis_status")))}</strong></span>'
                        f'<span>Ready since: <strong>{html.escape(format_timestamp(item.get("generated_at")))}</strong></span>'
                        f'<span class="sentinel-muted-id">{html.escape(p_id)}</span>'
                        f'</div>',
                        unsafe_allow_html=True,
                    )
                with c_btn:
                    if st.button("Review & Decide", key=f"cmd_rev_{p_id}", type="secondary", use_container_width=True):
                        _go_to("Human Approval Center", p_id)
    else:
        st.caption("Nothing is waiting for human approval right now.")

    # Recent Investigation Activity
    render_section_title(f"Recent Activity ({total_incidents} total)")
    if recent_items:
        for item in recent_items[:6]:
            r_id = str(item.get("incident_id", ""))
            r_status = str(item.get("status", "unknown"))
            r_sev = str(item.get("severity", "pending"))
            r_next = plain_next_action(
                r_status,
                has_investigation=str(item.get("verdict", "pending")).lower() != "pending",
                has_package=str(item.get("approval_status", "n/a")).lower() not in {"n/a", ""},
            )
            with st.container(border=True):
                c_info, c_act = st.columns([3.4, 1.0])
                with c_info:
                    r_badges = [status_badge(r_status)]
                    if r_sev and r_sev.lower() != "pending":
                        r_badges.append(severity_badge(r_sev))
                    st.markdown(
                        f'<div class="sentinel-triage-head">'
                        f'<div class="sentinel-triage-title">{html.escape(str(item.get("title", "")))}</div>'
                        f'<div style="display:flex; flex-wrap:wrap; gap:0.32rem;">{"".join(r_badges)}</div>'
                        f'</div>'
                        f'<div class="sentinel-triage-meta">'
                        f'<span>Updated: <strong>{html.escape(format_timestamp(item.get("received_at")))}</strong></span>'
                        f'<span>Next step: <strong>{html.escape(r_next)}</strong></span>'
                        f'<span class="sentinel-muted-id">{html.escape(r_id)}</span>'
                        f'</div>',
                        unsafe_allow_html=True,
                    )
                with c_act:
                    if st.button("Open", key=f"cmd_insp_{r_id}", type="secondary", use_container_width=True):
                        _go_to("Investigation Center", r_id)
    else:
        st.caption("Recent investigations will appear here after you report a problem.")

    # Calm System Connection & Sync Section
    render_section_title("System Connection & Sync Status")
    unavail_friendly = ", ".join(unavail_src) if unavail_src else "None — all configured read-only sources are ready."
    c_conn, c_ref = st.columns([3.1, 1.0])
    with c_conn:
        st.markdown(
            f'<div class="sentinel-conn-panel">'
            f'<strong>Connection:</strong> {html.escape(conn_txt)} · '
            f'<strong>Mode:</strong> {html.escape(mode_txt)} · '
            f'<strong>Sources Ready:</strong> {ready_src} of {total_src}<br/>'
            f'<strong>Last Sync:</strong> {html.escape(sync_label)} '
            f'<span style="color:#94A3B8;">(updates via REST polling with 15s cache, not live push streaming)</span><br/>'
            f'<strong>Optional sources not connected:</strong> {html.escape(unavail_friendly)}'
            f'</div>',
            unsafe_allow_html=True,
        )
    with c_ref:
        if st.button("Refresh Data", type="secondary", key="cmd_cta_refresh", use_container_width=True):
            client.invalidate_cache()
            st.rerun()

    # Progressive Disclosure Drawers (simple outside, powerful inside)
    with render_technical_details("Technical Details (Incident ID, Sources & Audit Log)"):
        unavail_txt = ", ".join(unavail_src) if unavail_src else "None"
        st.markdown(
            f'<div class="sentinel-tech-meta-grid">'
            f'<div class="sentinel-tech-meta-row"><span class="sentinel-tech-meta-key">Incident ID</span><span class="sentinel-tech-meta-val">{html.escape(str(focus_id or "None"))}</span></div>'
            f'<div class="sentinel-tech-meta-row"><span class="sentinel-tech-meta-key">Runtime Mode</span><span class="sentinel-tech-meta-val">{html.escape(runtime_mode)}</span></div>'
            f'<div class="sentinel-tech-meta-row"><span class="sentinel-tech-meta-key">Backend API</span><span class="sentinel-tech-meta-val">{html.escape(client.base_url)}</span></div>'
            f'<div class="sentinel-tech-meta-row"><span class="sentinel-tech-meta-key">Update Method</span><span class="sentinel-tech-meta-val">REST polling (15s cache, not streaming)</span></div>'
            f'<div class="sentinel-tech-meta-row"><span class="sentinel-tech-meta-key">Audit Hash Chain</span><span class="sentinel-tech-meta-val">{"Valid" if chain_ok else "Needs Check"}</span></div>'
            f'<div class="sentinel-tech-meta-row"><span class="sentinel-tech-meta-key">Data Sources Ready</span><span class="sentinel-tech-meta-val">{ready_src}/{total_src} (Missing: {html.escape(unavail_txt)})</span></div>'
            f'</div>',
            unsafe_allow_html=True,
        )

    with st.expander("How SentinelAI Works (6 Simple Steps)", expanded=(total_incidents == 0)):
        st.markdown(
            "1. **Safe & read-only:** SentinelAI only reads clues and suggests fixes — it never modifies live systems.\n"
            "2. **Report a problem:** Use **2. Report or Pick a Problem** to describe an issue, upload a file, or paste alert JSON.\n"
            "3. **Run an investigation:** Click **Start Read-Only Investigation** to gather clues and explore possible causes.\n"
            "4. **Review facts vs. guesses:** Check **3. Investigation Story** and **5. Fact-Check Results** to see what is confirmed vs. unconfirmed.\n"
            "5. **Check the suggested fix:** Read risks, validation checks, and undo steps in **6. Suggested Fix**.\n"
            "6. **Make the final call:** Approve, reject, or request more info in **7. Human Approval** — a human always decides."
        )

    if recent_items:
        with st.expander("Distribution Charts & Trends", expanded=False):
            c_sev, c_stat = st.columns(2)
            with c_sev:
                with st.container(border=True):
                    st.markdown("**Severity Breakdown**")
                    if sev_dist:
                        df_sev = pd.DataFrame(
                            [{"Severity": plain_severity(k), "Raw": str(k), "Incidents": int(v)} for k, v in sorted(sev_dist.items())]
                        )
                        dom_sev = list(df_sev["Severity"].unique())
                        rng_sev = [_SEVERITY_COLORS.get(r.upper(), PALETTE["accent_blue"]) for r in df_sev["Raw"].unique()]
                        chart_sev = (
                            alt.Chart(df_sev)
                            .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4, size=34)
                            .encode(
                                x=alt.X("Severity:N", sort=dom_sev, axis=alt.Axis(labelAngle=0, title=None)),
                                y=alt.Y("Incidents:Q", axis=alt.Axis(tickMinStep=1, title=None)),
                                color=alt.Color("Severity:N", scale=alt.Scale(domain=dom_sev, range=rng_sev), legend=None),
                                tooltip=["Severity:N", "Incidents:Q"],
                            )
                        )
                        st.altair_chart(style_altair_chart(chart_sev, height=220), use_container_width=True)
                    else:
                        render_empty_state("No Classified Incidents", "Charts populate once investigations run.", icon="bar_chart")

            with c_stat:
                with st.container(border=True):
                    st.markdown("**Investigation Outcomes**")
                    if st_dist:
                        df_st = pd.DataFrame(
                            [
                                {
                                    "Status": (
                                        "False Alarm"
                                        if humanize_status(k) == "False Positive"
                                        else humanize_status(k)
                                    ),
                                    "Incidents": int(v),
                                }
                                for k, v in sorted(st_dist.items())
                            ]
                        )
                        dom_st = list(df_st["Status"].unique())
                        rng_st = [_STATUS_COLORS.get(s, PALETTE["accent_blue"]) for s in dom_st]
                        chart_st = (
                            alt.Chart(df_st)
                            .mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4, size=24)
                            .encode(
                                y=alt.Y("Status:N", sort="-x", axis=alt.Axis(title=None)),
                                x=alt.X("Incidents:Q", axis=alt.Axis(tickMinStep=1, title=None)),
                                color=alt.Color("Status:N", scale=alt.Scale(domain=dom_st, range=rng_st), legend=None),
                                tooltip=["Status:N", "Incidents:Q"],
                            )
                        )
                        st.altair_chart(style_altair_chart(chart_st, height=220), use_container_width=True)
                    else:
                        render_empty_state("No Status Records", "Outcomes appear as incidents complete.", icon="activity")

            st.markdown("**All Recent Records**")
            st.dataframe(pd.DataFrame(recent_items), use_container_width=True, hide_index=True)
