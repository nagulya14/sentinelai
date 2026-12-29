"""Step 6 — Suggested Fix (Remediation Review), Phase 4 advisory-only redesign."""

from __future__ import annotations

import html
import re
from typing import Optional

import streamlit as st

from sentinelai.ui.api_client import ApiClientError, SentinelApiClient
from sentinelai.ui.components import (
    clean_source_references,
    format_id_pills,
    humanize_status,
    render_empty_state,
    render_error_state,
    render_page_header,
    render_section_title,
    status_badge_html,
)


def _go_to(section: str, incident_id: Optional[str] = None) -> None:
    if incident_id:
        st.session_state["active_incident_id"] = incident_id
    st.session_state["_pending_nav_section"] = section
    st.rerun()


def _clean_list_literals(text: str) -> str:
    """Replace embedded Python list literals like ['EVD-1', 'EVD-2'] with clean text."""
    def _repl(match: re.Match[str]) -> str:
        items = [s.strip().strip("'\"") for s in match.group(1).split(",") if s.strip().strip("'\"")]
        return ", ".join(items)

    return clean_source_references(re.sub(r"\[([^\[\]]+)\]", _repl, str(text or "")))


def _render_bullets(items: list[str], empty_msg: str) -> str:
    cleaned = [_clean_list_literals(str(x)) for x in items if str(x).strip()]
    if not cleaned:
        return f'<div class="sentinel-qa-sub">{html.escape(empty_msg)}</div>'
    return "".join(
        f'<div class="sentinel-qa-a" style="font-size:0.88rem; margin-bottom:0.16rem;">• {html.escape(item)}</div>'
        for item in cleaned
    )


def render_remediation_review(
    client: SentinelApiClient,
    active_incident_id: Optional[str],
) -> None:
    """Render plain-English advisory remediation answering all 7 review questions."""
    # Preserves mandatory Safe Mode strip (advisory_banner=True) & zero st.info boxes.
    render_page_header(
        "Suggested Fix (Advisory Only)",
        "Clear, human-reviewed fix suggestions, risks, verification steps, and rollback guidance — never executed automatically.",
        badges=[status_badge_html("Advisory Only · No Execution", "amber", "shield")],
        advisory_banner=True,
        step_number=6,
        why_it_matters="Gives humans a careful, risk-checked plan — SentinelAI never runs commands or modifies live systems.",
        show_glossary=True,
    )

    if not active_incident_id:
        render_empty_state(
            "No Incident Selected",
            "Select an incident in the sidebar to review suggested fixes.",
            icon="settings",
        )
        return

    try:
        bundle = client.get_incident_bundle(active_incident_id)
    except ApiClientError as exc:
        render_error_state(f"Failed to Load Remediation for {active_incident_id}", exc.detail)
        return

    inv = bundle.get("investigation") or {}
    rem = inv.get("remediation") or {}
    if not rem:
        render_empty_state(
            "No Suggested Fix Generated Yet",
            "Run an investigation in 2. Report or Pick a Problem to generate advisory guidance.",
            icon="settings",
        )
        return

    basis = str(rem.get("recommendation_basis", "unknown"))
    if rem.get("uncertainty_banner"):
        st.warning(clean_source_references(str(rem["uncertainty_banner"])))
    elif basis != "confirmed_root_cause":
        st.warning(
            f"Basis for these suggestions is **{humanize_status(basis)}** (not a confirmed root cause). "
            "Treat every step below as conditional guidance pending more evidence."
        )

    services = rem.get("affected_services") or []
    steps = rem.get("steps") or []
    cw_count = sum(1 for s in steps if s.get("requires_change_window"))
    basis_variant = "green" if basis == "confirmed_root_cause" else "amber"

    # Flat Recommendation Overview Panel
    st.markdown(
        f'<div class="sentinel-focus-panel">'
        f'<div class="sentinel-triage-head">'
        f'<div>'
        f'<div class="sentinel-focus-eyebrow">Advisory Plan Overview</div>'
        f'<div class="sentinel-focus-title" style="font-size:1.05rem;">{html.escape(_clean_list_literals(str(rem.get("summary", "No summary recorded."))))}</div>'
        f'</div>'
        f'<div style="display:flex; flex-wrap:wrap; gap:0.32rem;">'
        f'{status_badge_html(humanize_status(basis), basis_variant, "check_circle" if basis_variant == "green" else "help_circle")}'
        f'{status_badge_html(f"{len(steps)} Step(s)", "blue", "layers")}'
        f'{status_badge_html(f"{cw_count} Maintenance Window" if cw_count else "No Maintenance Window", "amber" if cw_count else "green", "clock")}'
        f'</div></div>'
        f'<div style="margin-top:0.5rem; font-size:0.78rem; color:#94A3B8; display:flex; align-items:center; flex-wrap:wrap; gap:0.35rem;">'
        f'<strong>Systems that could be affected:</strong> {format_id_pills(services, variant="blue", empty_label="None specified")}'
        f'</div>'
        f'<div class="sentinel-qa-sub">These are written recommendations only — a human engineer decides whether to act outside SentinelAI.</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Numbered Recommendation Cards answering Questions 1–4
    render_section_title("Proposed Fixes (Step-by-Step Advice)")
    if steps:
        for idx, step in enumerate(steps, start=1):
            step_num = int(step.get("step_order") or idx)
            title = str(step.get("title", "Advisory Step"))
            ev_ids = step.get("supporting_evidence_ids") or []
            req_cw = bool(step.get("requires_change_window"))
            priority_badge = (
                status_badge_html("Maintenance Window Needed", "amber", "alert_triangle")
                if req_cw
                else status_badge_html("Standard Advisory", "green", "check_circle")
            )
            desc = _clean_list_literals(str(step.get("description", "")))
            rationale = _clean_list_literals(str(step.get("rationale", ""))) or "No extra rationale documented."

            with st.container(border=True):
                st.markdown(
                    f'<div class="sentinel-triage-head" style="align-items:center; margin-bottom:0.45rem;">'
                    f'<div style="display:flex; align-items:center; gap:0.62rem;">'
                    f'<span class="sentinel-step-num">{step_num:02d}</span>'
                    f'<div style="font-size:0.98rem; font-weight:650; color:#F8FAFC;">{html.escape(title)}</div>'
                    f'</div>'
                    f'{priority_badge}'
                    f'</div>'
                    f'<div class="sentinel-qa-list">'
                    f'<div class="sentinel-qa-row">'
                    f'<div class="sentinel-qa-q">1. What is being recommended?</div>'
                    f'<div class="sentinel-qa-a" style="font-size:0.89rem;">{html.escape(desc)}</div>'
                    f'</div>'
                    f'<div class="sentinel-qa-row">'
                    f'<div class="sentinel-qa-q">2. Why is it recommended?</div>'
                    f'<div class="sentinel-qa-a" style="font-size:0.89rem;">{html.escape(rationale)}</div>'
                    f'</div>'
                    f'<div class="sentinel-qa-row">'
                    f'<div class="sentinel-qa-q">3. Which evidence supports it?</div>'
                    f'<div>{format_id_pills(ev_ids, variant="green", empty_label="No supporting evidence IDs cited")}</div>'
                    f'</div>'
                    f'<div class="sentinel-qa-row">'
                    f'<div class="sentinel-qa-q">4. Which systems could be affected?</div>'
                    f'<div class="sentinel-qa-a" style="font-size:0.88rem;">'
                    f'System: <strong>{html.escape(str(step.get("target_component", "n/a")))}</strong> · '
                    f'Suggested owner: <strong>{html.escape(str(step.get("owner_role", "SRE")))}</strong> · '
                    f'Estimated time: <strong>{html.escape(str(step.get("estimated_duration", "n/a")))}</strong>'
                    f'</div>'
                    f'</div>'
                    f'</div>',
                    unsafe_allow_html=True,
                )
    else:
        render_empty_state(
            "No Remediation Steps Proposed",
            "Available evidence may be insufficient to suggest specific actions safely.",
            icon="info",
        )

    # Single Flat Panel answering Questions 5–7 (zero nested bordered boxes)
    render_section_title("Risks, Verification & Rollback Plan")
    risk_items = (
        [f"Expected impact: {x}" for x in (rem.get("impact_assessment") or [])]
        + [f"Operational risk: {x}" for x in (rem.get("operational_risks") or [])]
        + [f"Security risk: {x}" for x in (rem.get("security_risks") or [])]
        + [f"Mitigation: {x}" for x in (rem.get("risk_mitigations") or [])]
    )
    verify_items = (
        [f"Before starting: {x}" for x in (rem.get("pre_change_validation") or [])]
        + [f"After fixing: {x}" for x in (rem.get("post_change_validation") or [])]
    )
    rollback_items = list(rem.get("rollback_considerations") or [])
    more_info_items = list(rem.get("further_investigation_needed") or [])

    more_info_row = (
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Further investigation needed</div>'
        f'<div>{_render_bullets(more_info_items, "")}</div>'
        f'</div>'
        if more_info_items
        else ""
    )

    st.markdown(
        f'<div class="sentinel-focus-panel">'
        f'<div class="sentinel-qa-list" style="border-top:none;">'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">5. What are the possible risks?</div>'
        f'<div>{_render_bullets(risk_items, "No specific risks documented.")}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">6. How can an engineer verify the result?</div>'
        f'<div>{_render_bullets(verify_items, "No verification steps documented.")}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">7. Is there an available rollback or undo plan?</div>'
        f'<div>{_render_bullets(rollback_items, "No rollback steps documented — confirm undo plan before acting.")}</div>'
        f'</div>'
        f'{more_info_row}'
        f'</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    st.markdown('<div style="height:0.35rem;"></div>', unsafe_allow_html=True)
    if st.button("Next: Go to Human Approval →", key=f"rem_next_ap_{active_incident_id}", type="primary"):
        _go_to("Human Approval Center", active_incident_id)
