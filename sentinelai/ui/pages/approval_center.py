"""Step 7 — Human Approval Center, Phase 4 unified Decision Brief redesign."""

from __future__ import annotations

import html
from typing import Optional

import streamlit as st

from sentinelai.ui.api_client import ApiClientError, SentinelApiClient
from sentinelai.ui.components import (
    approval_status_badge,
    clean_source_references,
    diagnosis_status_badge,
    format_id_pills,
    format_timestamp,
    outcome_badge,
    plain_diagnosis_status,
    plain_domain,
    plain_severity,
    render_approval_panel,
    render_empty_state,
    render_error_state,
    render_page_header,
    render_section_title,
    render_technical_details,
)


def render_approval_center(
    client: SentinelApiClient,
    active_incident_id: Optional[str],
) -> None:
    """Render unified Decision Brief, tamper-proof seal & mandatory human approval form."""
    render_page_header(
        "Human Approval",
        "Verify package integrity, review the decision brief, and record an authenticated human engineering decision.",
        advisory_banner=False,  # Mandatory crimson governance gate card appears below
        step_number=7,
        why_it_matters="Ensures a real person always stays in charge — approving records a decision only and never executes changes.",
        show_glossary=True,
    )

    try:
        ov = client.get_overview()
        pending = ov.get("pending_approval_items") or []
    except ApiClientError:
        pending = []

    if pending:
        render_section_title(f"Pending Approval Queue ({len(pending)})")
        p_ids = [str(p["incident_id"]) for p in pending if p.get("incident_id")]
        if p_ids:
            q1, q2 = st.columns([3.0, 1.2])
            with q1:
                pick_id = st.selectbox(
                    "Select pending package",
                    options=p_ids,
                    format_func=lambda iid: next(
                        (
                            f"{p['incident_id']} · {str(p.get('title', '')).replace('SYNTHETIC DEMO — ', '')[:42]} ({str(p.get('severity', '')).upper()})"
                            for p in pending
                            if str(p.get("incident_id")) == iid
                        ),
                        iid,
                    ),
                    key="ap_pick_pending",
                    label_visibility="collapsed",
                )
            with q2:
                # Preserves at.button[0] = queue button for Phase 9 AppTest compatibility
                if st.button("Review Selected", key="ap_review_btn", use_container_width=True):
                    st.session_state["active_incident_id"] = pick_id
                    active_incident_id = pick_id

    if not active_incident_id:
        render_empty_state(
            "No Incident Selected",
            "Select a pending approval package above or pick an incident in the sidebar.",
            icon="shield",
        )
        return

    try:
        bundle = client.get_incident_bundle(active_incident_id)
    except ApiClientError as exc:
        render_error_state(f"Failed to Load Package for {active_incident_id}", exc.detail)
        return

    inc = bundle["incident"]
    inv = bundle.get("investigation") or {}
    pkg = inv.get("approval_package")
    approvals = bundle.get("approvals") or []
    audit = inv.get("audit_report") or {}
    diag = inv.get("diagnosis") or {}
    rem = inv.get("remediation") or {}

    if not pkg:
        render_empty_state(
            "No Approval Package Available",
            f"Incident {active_incident_id} does not have an approval package yet. Run an investigation first.",
            icon="shield",
        )
        return

    pkg_id = str(pkg.get("package_id", "unknown"))
    ap_status = str(pkg.get("human_approval_status", "pending"))
    diag_status = str(diag.get("diagnosis_status") or pkg.get("diagnosis_status") or "inconclusive")
    audit_outcome = str(audit.get("overall_outcome") or "INCONCLUSIVE")

    # Unified flat panel: Package Header + Decision Brief (zero extra buttons/inputs!)
    rem_summary = str(rem.get("summary") or "").strip()
    rem_steps = rem.get("steps") or []
    if not rem_summary and rem_steps:
        rem_summary = "; ".join(str(s.get("title", "")).strip() for s in rem_steps[:3] if s.get("title"))
    why_text = clean_source_references(
        str(diag.get("root_cause_summary") or pkg.get("incident_summary") or "Based on available investigation findings.")
    )
    sup_ids = list(diag.get("supporting_evidence_ids") or pkg.get("supporting_evidence_ids") or [])
    risk_list = list(pkg.get("risk_assessment") or rem.get("operational_risks") or [])
    risk_html = (
        "".join(f"<div style='margin-top:0.16rem;'>• {html.escape(clean_source_references(str(r)))}</div>" for r in risk_list[:3])
        if risk_list
        else "<div style='color:#94A3B8;'>No specific operational risks recorded.</div>"
    )

    st.markdown(
        f'<div class="sentinel-focus-panel">'
        f'<div class="sentinel-triage-head">'
        f'<div>'
        f'<div class="sentinel-focus-eyebrow">Decision Brief — What You Are Reviewing</div>'
        f'<div class="sentinel-focus-title">{html.escape(str(inc.get("title", "")))}</div>'
        f'<div class="sentinel-focus-meta">'
        f'{html.escape(plain_severity(pkg.get("severity", "unknown")))} · '
        f'{html.escape(plain_domain(pkg.get("failure_domain")))} · '
        f'Generated {html.escape(format_timestamp(pkg.get("generated_at")))} · '
        f'<span class="sentinel-muted-id">{html.escape(pkg_id)} · {html.escape(str(inc.get("incident_id", "")))}</span>'
        f'</div></div>'
        f'<div style="display:flex; flex-wrap:wrap; gap:0.32rem;">'
        f'{approval_status_badge(ap_status)}'
        f'{diagnosis_status_badge(diag_status)}'
        f'{outcome_badge(audit_outcome)}'
        f'</div></div>'
        f'<div class="sentinel-qa-list">'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Proposed Action</div>'
        f'<div class="sentinel-qa-a">{html.escape(clean_source_references(rem_summary or "No remediation steps proposed yet — review findings before deciding."))}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Why It Is Proposed ({html.escape(plain_diagnosis_status(diag_status))})</div>'
        f'<div class="sentinel-qa-a">{html.escape(why_text)}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Supporting Evidence</div>'
        f'<div>{format_id_pills(sup_ids, variant="green", empty_label="No supporting evidence IDs recorded")}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Potential Risks</div>'
        f'<div style="font-size:0.88rem; color:#E2E8F0; line-height:1.42;">{risk_html}</div>'
        f'</div>'
        f'</div>'
        f'<div class="sentinel-auth-split">'
        f'<div class="sentinel-auth-yes"><strong style="color:#34D399; display:block; margin-bottom:0.16rem;">What Approval Authorizes</strong>'
        f'Records your authenticated human engineering decision (Approve, Reject, or Request More Information) in the tamper-proof audit log.</div>'
        f'<div class="sentinel-auth-no"><strong style="color:#F87171; display:block; margin-bottom:0.16rem;">What Approval Does NOT Authorize</strong>'
        f'Does NOT run commands, deploy code, restart services, or modify any live system. SentinelAI never executes remediation automatically.</div>'
        f'</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Mandatory governance gate + SHA-256 integrity + decision-first authenticated form
    render_approval_panel(client, str(inc["incident_id"]), pkg, approvals)

    # Progressive disclosure reference summary (auto-expands in SRE Mode)
    with render_technical_details("Executive Summary (Diagnosis, Risks & Rollback Highlights)"):
        c1, c2 = st.columns(2)
        with c1:
            st.markdown("**Audited Diagnosis**")
            st.write(diag.get("root_cause_summary") or pkg.get("incident_summary") or "n/a")
            st.markdown("**Remediation Summary (Advisory Only)**")
            st.write(rem.get("summary") or "n/a")
        with c2:
            st.markdown("**Key Risks**")
            for r in (pkg.get("risk_assessment") or [])[:4]:
                st.write(f"- {r}")
            st.markdown("**Rollback Considerations**")
            for r in (pkg.get("rollback_considerations") or [])[:3]:
                st.write(f"- {r}")
