"""Authenticated human approval panel — Stage 5 decision-first layout.

Preserves strict security & AppTest invariants:
- text_input[0]=Reviewer ID, [1]=Reviewer Role, [2]=Token (password, clear_on_submit=True)
- checkbox[0]=confirmation checkbox
- First button inside this panel is the form submit button "Record Human Decision"
- Token is never persisted in session_state, URLs, logs, or downloaded artifacts.
"""

from __future__ import annotations

import html
import json
import re
from typing import Any

import streamlit as st

from sentinelai.ui.api_client import ApiClientError, SentinelApiClient
from sentinelai.ui.components.empty_state import render_empty_state
from sentinelai.ui.components.error_state import render_error_state
from sentinelai.ui.components.formatting import format_timestamp
from sentinelai.ui.components.header import render_section_title
from sentinelai.ui.components.status_badge import approval_status_badge, status_badge_html


_LOCAL_PATH_RE = re.compile(r"(?:[A-Za-z]:\\(?:[^\s`'\"]+\\)+|/+(?:Users|home|tmp|var)/[^\s`'\"]+/+)([^\s`'\"]+)")


def _redact_local_paths(text: str) -> str:
    """Replace local filesystem prefixes with filename only so UI never leaks user paths."""
    return _LOCAL_PATH_RE.sub(lambda m: f"[redacted-path]/{m.group(1)}", str(text or ""))


def render_approval_panel(
    client: SentinelApiClient,
    incident_id: str,
    pkg: dict[str, Any],
    approvals: list[dict[str, Any]],
) -> None:
    """Render SHA-256 integrity, decision-first authenticated form, previews & history."""
    package_sha256 = str(pkg.get("package_sha256") or "")
    pkg_id = str(pkg.get("package_id") or "unknown")
    sha_short = f"{package_sha256[:12]}…" if len(package_sha256) > 12 else package_sha256

    # Governance Statement & SHA-256 Integrity Bar
    st.markdown(
        '<div class="sentinel-gate-card">'
        '<div style="font-size:0.8rem; font-weight:700; color:#F87171; letter-spacing:0.04em; text-transform:uppercase;">'
        'Mandatory Human Governance Gate</div>'
        '<div style="font-size:0.86rem; color:#F8FAFC; margin-top:0.18rem;">'
        'Human approval records a decision only. SentinelAI never executes remediation.</div>'
        '</div>',
        unsafe_allow_html=True,
    )

    if package_sha256:
        st.markdown(
            f'<div class="sentinel-integrity-box">'
            f'<div class="sentinel-integrity-head">'
            f'<span>Tamper-Proof Package Seal (SHA-256)</span>'
            f'{status_badge_html(f"Seal: {sha_short}", "green", "lock")}'
            f'</div>'
            f'<div class="sentinel-integrity-hash">{html.escape(package_sha256)}</div>'
            f'<div style="font-size:0.74rem; color:#94A3B8; margin-top:0.25rem;">'
            f'A unique digital fingerprint proving this report has not been secretly edited since SentinelAI generated it. '
            f'It is checked automatically when you record your decision.</div>'
            f'</div>',
            unsafe_allow_html=True,
        )

    # Decision-First Authenticated Form (visible near the top without scrolling past JSON)
    render_section_title(f"Record Authenticated Decision — {pkg_id}")
    st.markdown(
        '<div class="sentinel-decision-guide">'
        '<div class="sentinel-decision-item"><strong style="color:#34D399;">APPROVE</strong>You agree with this advisory plan. Any fix must still be carried out separately by a human engineer outside SentinelAI.</div>'
        '<div class="sentinel-decision-item"><strong style="color:#F87171;">REJECT</strong>You disagree with the plan or find it too risky. Your reason is saved permanently in the audit log.</div>'
        '<div class="sentinel-decision-item"><strong style="color:#60A5FA;">REQUEST MORE INFORMATION</strong>Hold off on deciding until missing clues or additional checks are gathered.</div>'
        '</div>',
        unsafe_allow_html=True,
    )

    # clear_on_submit=True clears the password input immediately after submission.
    _decision_labels = {
        "APPROVE": "Approve — Agree with Plan",
        "REJECT": "Reject — Do Not Proceed",
        "REQUEST_FURTHER_INVESTIGATION": "Ask for More Investigation",
    }
    with st.form(f"human_approval_form_{incident_id}", clear_on_submit=True):
        decision = st.radio(
            "Human Governance Decision",
            options=["APPROVE", "REJECT", "REQUEST_FURTHER_INVESTIGATION"],
            format_func=lambda v: _decision_labels.get(v, v),
            horizontal=True,
        )
        c1, c2 = st.columns(2)
        reviewer_id = c1.text_input("Reviewer ID", placeholder="e.g., sre-oncall-alice")
        reviewer_role = c2.text_input("Reviewer Role", value="human_engineer")
        comment = st.text_area(
            "Reviewer Comment (optional)",
            placeholder="Share why you approved, rejected, or need more clues...",
            height=82,
        )
        approval_token = st.text_input(
            "Local Approval Auth Token (`X-Approval-Token`)",
            type="password",
            help=(
                "Enter the local passphrase configured as SENTINEL_APPROVAL_AUTH_TOKEN in your .env file. "
                "It is sent directly to the local server for this single request and is never saved or shown by the UI."
            ),
        )
        confirmed = st.checkbox(
            "I confirm I have reviewed the audited diagnosis, evidence, risks, and rollback plan, "
            "and I understand SentinelAI never executes remediation."
        )
        submit_decision = st.form_submit_button("Record Human Decision", type="primary")

    if submit_decision:
        if not reviewer_id.strip():
            st.error("Reviewer ID is required.")
        elif not approval_token.strip():
            st.error("Approval authentication token is required.")
        elif not confirmed:
            st.error("Please check the confirmation box before recording your governance decision.")
        else:
            try:
                res = client.submit_approval(
                    incident_id,
                    decision=decision,
                    reviewer_id=reviewer_id.strip(),
                    reviewer_role=reviewer_role.strip() or "human_engineer",
                    comment=comment.strip(),
                    approval_token=approval_token.strip(),
                    expected_package_sha256=package_sha256 or None,
                )
                rec = res.get("decision") or {}
                st.success(
                    f"Decision `{str(rec.get('decision', decision)).upper()}` recorded "
                    f"(execution_authorized={res.get('execution_authorized', False)}). "
                    "No remediation was executed."
                )
                approvals = (client.list_approvals(incident_id)).get("approvals") or approvals
            except ApiClientError as exc:
                render_error_state(
                    "Approval Submission Rejected",
                    exc.detail,
                    hint="Verify reviewer authorization, token configuration, package hash, and workflow state.",
                )

    # Package Previews & Downloads (raw JSON collapsed by default so page stays clean)
    render_section_title("Package Previews & Downloads")
    tab_md, tab_json = st.tabs(["Human-Readable Report", "Structured JSON"])
    with tab_md:
        try:
            md_report = _redact_local_paths(client.get_approval_report(incident_id))
            st.download_button(
                label="Download Report (MD)",
                data=md_report,
                file_name=f"{incident_id}_approval_report.md",
                mime="text/markdown",
                key=f"dl_md_{incident_id}",
            )
            with st.container(border=True):
                st.markdown(md_report)
        except ApiClientError as exc:
            render_error_state("Markdown Report Unavailable", exc.detail)

    with tab_json:
        pkg_json_str = json.dumps(pkg, indent=2)
        st.download_button(
            label="Download Package (JSON)",
            data=pkg_json_str,
            file_name=f"{incident_id}_approval_package.json",
            mime="application/json",
            key=f"dl_json_{incident_id}",
        )
        with st.expander("Inspect Raw Structured JSON Package", expanded=False):
            st.json(pkg)

    # Append-Only Approval History
    render_section_title(f"Approval History ({len(approvals)})")
    if approvals:
        for dec in approvals:
            with st.container(border=True):
                st.markdown(
                    f'<div class="sentinel-triage-head">'
                    f'<div><div class="sentinel-triage-id">{html.escape(str(dec.get("decision_id", "")))}</div>'
                    f'<div class="sentinel-triage-title">{html.escape(str(dec.get("reviewer_id", "unknown")))} '
                    f'<span style="color:#94A3B8; font-weight:400; font-size:0.8rem;">({html.escape(str(dec.get("reviewer_role", "human_engineer")))})</span></div></div>'
                    f'{approval_status_badge(str(dec.get("decision", "pending")))}'
                    f'</div>'
                    f'<div class="sentinel-triage-meta">'
                    f'<span>Recorded: <strong>{html.escape(format_timestamp(dec.get("decided_at") or dec.get("timestamp")))}</strong></span>'
                    f'<span>Execution Authorized: <strong>No (False)</strong></span>'
                    f'</div>'
                    + (
                        f'<div style="margin-top:0.35rem; font-size:0.82rem; color:#CBD5E1;">{html.escape(str(dec.get("comment")))}</div>'
                        if dec.get("comment")
                        else ""
                    ),
                    unsafe_allow_html=True,
                )
    else:
        render_empty_state(
            "No Decisions Recorded Yet",
            "Submit an authenticated human governance decision above to append an immutable audit record.",
            icon="shield",
        )
