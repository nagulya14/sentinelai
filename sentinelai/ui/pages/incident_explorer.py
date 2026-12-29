"""Report or Pick a Problem (Step 2) — Phase 2 streamlined multi-channel intake."""

from __future__ import annotations

import json
from typing import Any, Optional

import streamlit as st

from sentinelai.ui.api_client import ApiClientError, SentinelApiClient
from sentinelai.ui.components import (
    plain_domain,
    plain_severity,
    plain_status,
    render_empty_state,
    render_error_state,
    render_incident_card,
    render_page_header,
    render_section_title,
)


def _go_to(section: str, incident_id: Optional[str] = None) -> None:
    if incident_id:
        st.session_state["active_incident_id"] = incident_id
    st.session_state["_pending_nav_section"] = section
    st.rerun()


def _render_after_submit_notice(incident_id: str, redacted: int) -> None:
    st.success(
        f"Saved safely! Problem `{incident_id}` is ready to check. "
        f"Privacy protection hid {redacted} sensitive item(s) such as passwords, keys, or emails."
    )
    st.caption(
        "**What happens next:** Click **Start Read-Only Investigation** below. "
        "SentinelAI will gather available clues, identify possible causes, fact-check its findings, "
        "and draft a suggested fix for human review — it never applies changes automatically."
    )


def _run_investigation_action(client: SentinelApiClient, target_id: str) -> None:
    with st.spinner(
        "Safely gathering clues (read-only): Checking if it's real → Collecting evidence → "
        "Identifying possible causes → Fact-checking → Drafting a suggested fix for human review..."
    ):
        try:
            inv_res = client.run_investigation(target_id)
            st.session_state["active_incident_id"] = target_id
            st.session_state["_just_investigated_id"] = target_id
            st.success(
                f"Investigation finished for `{target_id}` — "
                f"Result: **{plain_status(inv_res.get('final_status'))}** "
                f"(Mode: `{inv_res.get('runtime_mode')}`). "
                "Use **Next: View Investigation Findings →** below to read the full story."
            )
            transitions = [plain_status(s) for s in (inv_res.get("state_history") or [])]
            if transitions:
                st.caption("Completed steps: " + " → ".join(transitions))
        except ApiClientError as exc:
            render_error_state("Investigation Failed", exc.detail)


def render_incident_explorer(client: SentinelApiClient) -> None:
    """Render calm incident selection plus manual, file-upload, and webhook JSON intake."""
    render_page_header(
        "Report or Pick a Problem",
        "Choose an existing problem to review, or report a new one in plain English, by uploading a file, or by pasting alert JSON.",
        step_number=2,
        why_it_matters="Every submitted issue follows the same safe, read-only investigation flow with automatic secret masking.",
    )

    # Clear plain-English explanation of what happens after submission
    st.markdown(
        '<div class="sentinel-intake-flow">'
        '<span><strong>What happens next:</strong></span>'
        '<span>1. Incident received safely</span><span class="sentinel-intake-arrow">→</span>'
        '<span>2. Investigates available evidence</span><span class="sentinel-intake-arrow">→</span>'
        '<span>3. Identifies possible causes</span><span class="sentinel-intake-arrow">→</span>'
        '<span>4. Checks findings</span><span class="sentinel-intake-arrow">→</span>'
        '<span>5. Prepares suggested fix for human review</span>'
        '</div>',
        unsafe_allow_html=True,
    )

    # Concise tab labels preserved verbatim for Stage 3 tests
    tab_browse, tab_manual, tab_upload, tab_webhook = st.tabs(
        ["All Incidents", "Manual Entry", "Upload File", "Webhook JSON"]
    )

    with tab_browse:
        st.caption("Choose an existing problem saved in the backend to inspect its findings, run an investigation, or review an approval.")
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
            render_error_state("Failed to Load Incidents", exc.detail)
            incidents = []
            runtime_mode = ""
            recent_meta = {}

        if not incidents:
            render_empty_state(
                "No Problems Reported Yet",
                "Use Manual Entry, Upload File, or Webhook JSON to report your first problem. SentinelAI does not invent sample incidents.",
                icon="inbox",
            )
        else:
            enriched: list[dict[str, Any]] = []
            for inc in incidents:
                iid = str(inc.get("incident_id", ""))
                meta = recent_meta.get(iid, {})
                row = dict(inc)
                row["severity"] = meta.get("severity", "pending")
                row["verdict"] = meta.get("verdict", "pending")
                row["failure_domain"] = meta.get("failure_domain", "pending")
                row["approval_status"] = meta.get("approval_status", "n/a")
                enriched.append(row)

            query = st.text_input(
                "Search incidents",
                placeholder="Search by problem title, description, or ID...",
                key="explorer_search",
                label_visibility="collapsed",
            )
            with st.expander("Filter by status, severity, or category", expanded=False):
                f1, f2, f3 = st.columns(3)
                with f1:
                    statuses = sorted({str(i.get("status", "unknown")) for i in enriched})
                    sel_status = st.selectbox(
                        "Status",
                        ["All"] + statuses,
                        format_func=lambda v: "All Statuses" if v == "All" else plain_status(v),
                        key="explorer_status",
                    )
                with f2:
                    severities = sorted({str(i.get("severity", "pending")) for i in enriched})
                    sel_sev = st.selectbox(
                        "Severity",
                        ["All"] + severities,
                        format_func=lambda v: "All Severities" if v == "All" else plain_severity(v),
                        key="explorer_sev",
                    )
                with f3:
                    domains = sorted({str(i.get("failure_domain", "pending")) for i in enriched})
                    sel_domain = st.selectbox(
                        "Problem Category",
                        ["All"] + domains,
                        format_func=lambda v: "All Categories" if v == "All" else plain_domain(v),
                        key="explorer_domain",
                    )

            q_lower = query.strip().lower()
            filtered = [
                inc
                for inc in enriched
                if (
                    not q_lower
                    or q_lower in str(inc.get("incident_id", "")).lower()
                    or q_lower in str(inc.get("title", "")).lower()
                    or q_lower in str(inc.get("description", "")).lower()
                )
                and (sel_status == "All" or str(inc.get("status", "")) == sel_status)
                and (sel_sev == "All" or str(inc.get("severity", "")) == sel_sev)
                and (sel_domain == "All" or str(inc.get("failure_domain", "")) == sel_domain)
            ]

            st.caption(f"Showing **{len(filtered)}** of **{len(enriched)}** incident(s).")
            if not filtered:
                render_empty_state(
                    "No Matching Incidents",
                    "Try clearing your search text or resetting the filter dropdowns to All.",
                    icon="search",
                )
            else:
                for inc in filtered[:25]:
                    iid = str(inc.get("incident_id", ""))
                    inc_status = str(inc.get("status", "")).lower()
                    with st.container(border=True):
                        render_incident_card(
                            inc,
                            inside_container=True,
                            show_description=True,
                            runtime_mode=runtime_mode,
                        )
                        if inc_status == "awaiting_approval":
                            b1, b2, b3 = st.columns([1.2, 1.2, 1.2])
                        else:
                            b1, b2 = st.columns([1.2, 1.2])
                            b3 = None
                        with b1:
                            if st.button(
                                "Open Workspace",
                                key=f"exp_open_{iid}",
                                type="secondary",
                                use_container_width=True,
                            ):
                                _go_to("Investigation Center", iid)
                        with b2:
                            if st.button(
                                "Run Investigation",
                                key=f"exp_run_{iid}",
                                type="primary",
                                use_container_width=True,
                            ):
                                _run_investigation_action(client, iid)
                        if b3 is not None:
                            with b3:
                                if st.button(
                                    "Review Approval",
                                    key=f"exp_rev_{iid}",
                                    type="secondary",
                                    use_container_width=True,
                                ):
                                    _go_to("Human Approval Center", iid)

    with tab_manual:
        st.caption(
            "**Best for beginners & non-technical users.** Describe what went wrong in everyday words — "
            "no special format or engineering jargon required. Secrets are automatically hidden before saving."
        )
        with st.form("manual_incident_form"):
            title = st.text_input(
                "Short summary of the problem",
                placeholder="e.g., Orders page stopped updating after today's change",
                help="A brief 1-line title so teammates can recognize this issue.",
            )
            description = st.text_area(
                "What happened?",
                placeholder="Describe what broke, any error message you saw, when it started, and who was affected.",
                height=120,
                help="Include as much plain-English context as you have. Leave out passwords or secrets.",
            )
            environment = st.selectbox(
                "Which environment is affected?",
                ["production", "staging", "development"],
                format_func=lambda v: {
                    "production": "Production (live users)",
                    "staging": "Staging (pre-release testing)",
                    "development": "Development (local or internal)",
                }.get(v, v.title()),
            )
            st.caption("Optional engineering details (leave blank if you are unsure):")
            c1, c2 = st.columns(2)
            source_system = c1.text_input(
                "Where did you notice it? (optional)",
                value="manual_entry",
                help="For example: monitoring alert, support ticket, email report, or manual_entry.",
            )
            hints_raw = c2.text_input(
                "Affected apps or systems (optional)",
                placeholder="e.g., orders-etl, warehouse-db",
                help="Comma-separated names if you know them.",
            )
            submitted = st.form_submit_button("Submit Manual Incident", type="primary")

        if submitted:
            if not title.strip() or not description.strip():
                st.error("Please fill in both **Short summary of the problem** and **What happened?** before submitting.")
            else:
                hints = [h.strip() for h in hints_raw.split(",") if h.strip()]
                try:
                    res = client.submit_manual(
                        {
                            "title": title.strip(),
                            "description": description.strip(),
                            "source_system": source_system.strip() or "manual_entry",
                            "environment": environment,
                            "affected_service_hints": hints,
                        }
                    )
                    sig = res["signal"]
                    st.session_state["active_incident_id"] = sig["incident_id"]
                    _render_after_submit_notice(
                        str(sig["incident_id"]),
                        int(res.get("redactions_applied", 0) or 0),
                    )
                except ApiClientError as exc:
                    render_error_state("Manual Submission Failed", exc.detail)

    with tab_upload:
        st.caption(
            "**Best when you already have an error file or alert export.** "
            "Upload supported files (`.json`, `.jsonl`, `.ndjson`, `.log`, `.txt`, `.yaml`, `.yml`, `.csv`) "
            "such as application error logs, monitoring exports, or configuration snapshots. "
            "Sensitive data is masked before storage."
        )
        uploaded = st.file_uploader(
            "Choose an incident or log file",
            type=["json", "jsonl", "ndjson", "log", "txt", "yaml", "yml", "csv"],
        )
        c1, c2 = st.columns(2)
        u_title = c1.text_input(
            "Optional short title",
            placeholder="Leave blank to derive from filename",
            key="upload_title",
        )
        u_env = c2.selectbox(
            "Environment",
            ["production", "staging", "development"],
            format_func=lambda v: v.title(),
            key="upload_env",
        )
        u_desc = st.text_area(
            "Optional summary (What happened?)",
            placeholder="Add any extra context about this file...",
            key="upload_desc",
            height=90,
        )
        if st.button("Upload Incident File", type="primary"):
            if uploaded is None:
                st.error("Please select a supported file above before clicking **Upload Incident File**.")
            else:
                try:
                    res = client.submit_file_upload(
                        filename=uploaded.name,
                        content_bytes=uploaded.getvalue(),
                        title=u_title.strip() or None,
                        description=u_desc.strip() or None,
                        environment=u_env,
                    )
                    sig = res["signal"]
                    st.session_state["active_incident_id"] = sig["incident_id"]
                    _render_after_submit_notice(
                        str(sig["incident_id"]),
                        int(res.get("redactions_applied", 0) or 0),
                    )
                except ApiClientError as exc:
                    render_error_state(
                        "File Upload Rejected",
                        exc.detail,
                        hint="Check that the file extension is supported and size is within the configured upload limit.",
                    )

    with tab_webhook:
        st.caption(
            "**Best for technical users and monitoring integrations.** Paste an alert payload formatted as JSON "
            "(for example from Alertmanager or a custom webhook). Not sure what JSON is? Use **Manual Entry** instead."
        )
        st.caption("Example payload below matches SentinelAI's supported webhook schema (clearly marked sample format):")
        raw_json = st.text_area(
            "Webhook JSON Payload (Example)",
            value=json.dumps(
                {
                    "title": "API rate limit spike",
                    "description": "HTTP 429 too many requests from partner endpoint",
                    "source_system": "alertmanager",
                    "services": ["orders-api"],
                    "environment": "production",
                },
                indent=2,
            ),
            height=210,
        )
        if st.button("Submit Webhook Payload", type="primary"):
            try:
                parsed = json.loads(raw_json)
            except json.JSONDecodeError as exc:
                render_error_state(
                    "Invalid JSON Format",
                    str(exc),
                    hint="Check commas, quotes, and curly braces — or copy the example format.",
                )
                parsed = None
            if parsed is not None:
                try:
                    res = client.submit_webhook(parsed)
                    sig = res["signal"]
                    st.session_state["active_incident_id"] = sig["incident_id"]
                    _render_after_submit_notice(
                        str(sig["incident_id"]),
                        int(res.get("redactions_applied", 0) or 0),
                    )
                except ApiClientError as exc:
                    render_error_state(
                        "Webhook Payload Rejected",
                        exc.detail,
                        hint="Ensure the payload is a JSON object with a title/message and description.",
                    )

    # Contextual Quick-Launch Bar for the currently selected incident
    target_id = st.session_state.get("active_incident_id")
    if target_id:
        render_section_title("Ready to Investigate — Selected Incident")
        with st.container(border=True):
            just_done = st.session_state.get("_just_investigated_id") == target_id
            if just_done:
                q1, q2, q3 = st.columns([2.2, 1.25, 1.35])
            else:
                q1, q2 = st.columns([2.6, 1.4])
                q3 = None
            with q1:
                st.markdown(
                    f'<div class="sentinel-triage-desc" style="margin-top:0;">'
                    f'Selected: <span class="sentinel-muted-id">{target_id}</span><br/>'
                    f'Runs a read-only check: gathers clues, identifies possible causes, fact-checks every claim, '
                    f'and prepares a suggested fix for human review.</div>',
                    unsafe_allow_html=True,
                )
            with q2:
                if st.button(
                    "Start Read-Only Investigation",
                    key="exp_quick_run",
                    type="primary",
                    use_container_width=True,
                ):
                    _run_investigation_action(client, str(target_id))
            if q3 is not None:
                with q3:
                    if st.button(
                        "Next: View Investigation Findings →",
                        key="exp_next_findings",
                        type="secondary",
                        use_container_width=True,
                    ):
                        st.session_state.pop("_just_investigated_id", None)
                        _go_to("Investigation Center", str(target_id))
