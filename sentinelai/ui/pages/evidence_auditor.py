"""Step 5 — Fact-Check Results (Evidence Verification), Phase 4 UX redesign."""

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
    diagnosis_status_badge,
    format_id_pills,
    format_timestamp,
    humanize_status,
    outcome_badge,
    plain_audit_outcome,
    render_empty_state,
    render_error_state,
    render_page_header,
    render_section_title,
    render_technical_details,
    status_badge_html,
)

_STRENGTH_SEGMENTS: dict[str, tuple[int, str]] = {
    "strong": (4, "green"),
    "moderate": (3, "amber"),
    "weak": (2, "red"),
    "insufficient": (1, "red"),
}


def _go_to(section: str, incident_id: Optional[str] = None) -> None:
    if incident_id:
        st.session_state["active_incident_id"] = incident_id
    st.session_state["_pending_nav_section"] = section
    st.rerun()


def _humanize_iso_inline(text: str) -> str:
    """Convert embedded ISO timestamps inside audit anomaly strings into readable UTC text."""
    return re.sub(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)",
        lambda m: format_timestamp(m.group(0)),
        str(text or ""),
    )


def render_evidence_intelligence(
    client: SentinelApiClient,
    active_incident_id: Optional[str],
) -> None:
    """Render calm, plain-English Evidence Verification with progressive technical disclosure."""
    render_page_header(
        "Fact-Check Results (Evidence Verification)",
        "Independent check of every claim against saved clues — separating verified facts from rejected, missing, or contradictory evidence.",
        step_number=5,
        why_it_matters="Protects against AI guesswork by checking whether findings actually point to real saved evidence.",
        show_glossary=True,
    )

    if not active_incident_id:
        render_empty_state(
            "No Incident Selected",
            "Select an incident in the sidebar to review its Fact-Check Results.",
            icon="check_circle",
        )
        return

    try:
        bundle = client.get_incident_bundle(active_incident_id)
    except ApiClientError as exc:
        render_error_state(f"Failed to Load Evidence Audit for {active_incident_id}", exc.detail)
        return

    inv = bundle.get("investigation") or {}
    audit = inv.get("audit_report") or {}
    diag = inv.get("diagnosis") or {}
    unavailable = bundle.get("unavailable_sources") or []

    if not audit:
        render_empty_state(
            "No Fact-Check Report Available",
            "Run an investigation for this incident to generate an independent Evidence Verification report.",
            icon="check_circle",
        )
        return

    overall = str(audit.get("overall_outcome", "INCONCLUSIVE"))
    strength = str(audit.get("audit_evidence_strength", "insufficient")).lower()
    model_conf = max(0.0, min(1.0, float(audit.get("model_reported_confidence") or 0.0)))
    model_pct = int(round(model_conf * 100))
    chain_ok = bool(audit.get("causal_chain_consistent"))
    before_st = str(audit.get("diagnosis_status_before_audit", "unknown"))
    after_st = str(audit.get("diagnosis_status_after_audit", "unknown"))
    seg_on, seg_color = _STRENGTH_SEGMENTS.get(strength, (1, "red"))

    claims: list[dict[str, Any]] = audit.get("claim_verifications") or []
    counts = {
        "VERIFIED": 0,
        "PARTIALLY_SUPPORTED": 0,
        "UNSUPPORTED": 0,
        "CONTRADICTED": 0,
        "INCONCLUSIVE": 0,
    }
    for c in claims:
        out = str(c.get("outcome", "INCONCLUSIVE")).upper()
        counts[out] = counts.get(out, 0) + 1

    # Keep causal consistency clearly separate from independent verification outcome
    if not chain_ok:
        causal_badge = status_badge_html(
            "Evidence Does Not Fully Support Cause",
            "red",
            "alert_triangle",
        )
    elif overall.upper() in {"VERIFIED", "PARTIALLY_SUPPORTED"}:
        causal_badge = status_badge_html(
            "Evidence Supports the Possible Cause",
            "green",
            "check_circle",
        )
    else:
        causal_badge = status_badge_html(
            "No Causal Conflicts Found (Unconfirmed)",
            "amber",
            "help_circle",
        )

    # Calm Overall Verification Panel
    st.markdown(
        f'<div class="sentinel-focus-panel">'
        f'<div class="sentinel-triage-head">'
        f'<div>'
        f'<div class="sentinel-focus-eyebrow">Overall Verification Result</div>'
        f'<div class="sentinel-focus-title">{html.escape(plain_audit_outcome(overall))}</div>'
        f'<div style="margin-top:0.32rem; display:flex; gap:0.4rem; flex-wrap:wrap;">'
        f'{outcome_badge(overall)}'
        f'{causal_badge}'
        f'</div></div>'
        f'<div style="text-align:right;">'
        f'<div style="font-size:0.69rem; color:#94A3B8; text-transform:uppercase; letter-spacing:0.05em;">Status Before → After Check</div>'
        f'<div style="margin-top:0.25rem; display:flex; gap:0.3rem; align-items:center; justify-content:flex-end;">'
        f'{diagnosis_status_badge(before_st)} <span style="color:#64748B;">→</span> {diagnosis_status_badge(after_st)}'
        f'</div></div></div>'
        f'<div style="margin-top:0.55rem; font-size:0.9rem; color:#CBD5E1; line-height:1.48;">'
        f'{html.escape(clean_source_references(str(audit.get("summary", ""))))}</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Clear Separation: AI Estimated Confidence vs Independent Verification Outcome
    seg_html = "".join(
        f'<div class="sentinel-seg {f"sentinel-seg-on-{seg_color}" if i < seg_on else ""}"></div>'
        for i in range(4)
    )
    disclaimer = str(
        audit.get("confidence_disclaimer")
        or "Model-reported confidence is not a statistically calibrated probability. Rely on independent evidence-audit outcomes and traceable evidence IDs."
    )
    st.markdown(
        f'<div class="sentinel-compare-grid">'
        f'<div class="sentinel-compare-card">'
        f'<div class="sentinel-compare-label">AI Estimated Confidence</div>'
        f'<div class="sentinel-compare-val">{model_conf:.2f} <span style="font-size:0.85rem; color:#94A3B8; font-weight:500;">({model_pct}%)</span></div>'
        f'<div class="sentinel-meter-track"><div class="sentinel-meter-fill sentinel-fill-blue" style="width:{model_pct}%;"></div></div>'
        f'<div class="sentinel-compare-sub">Generated by the AI model — NOT a guarantee of correctness. Treat as a rough hint only.</div>'
        f'</div>'
        f'<div class="sentinel-compare-card">'
        f'<div class="sentinel-compare-label">Independent Verification Outcome</div>'
        f'<div class="sentinel-compare-val">{html.escape(plain_audit_outcome(overall))}</div>'
        f'<div class="sentinel-seg-bar">{seg_html}</div>'
        f'<div class="sentinel-compare-sub">Checked separately by rule-based code against saved clues ({html.escape(strength.title())} · {seg_on}/4 tiers)</div>'
        f'</div>'
        f'</div>',
        unsafe_allow_html=True,
    )
    st.info(disclaimer)

    # Compact 5-Stat Verification Strip
    st.markdown(
        f'<div class="sentinel-stat-bar">'
        f'<div class="sentinel-stat-cell sentinel-stat-cell-green"><div class="sentinel-stat-cell-label">Verified</div><div class="sentinel-stat-cell-val">{counts["VERIFIED"]}</div></div>'
        f'<div class="sentinel-stat-cell sentinel-stat-cell-amber"><div class="sentinel-stat-cell-label">Partially Supported</div><div class="sentinel-stat-cell-val">{counts["PARTIALLY_SUPPORTED"]}</div></div>'
        f'<div class="sentinel-stat-cell sentinel-stat-cell-{"red" if counts["UNSUPPORTED"] else "neutral"}"><div class="sentinel-stat-cell-label">Rejected / Unsupported</div><div class="sentinel-stat-cell-val">{counts["UNSUPPORTED"]}</div></div>'
        f'<div class="sentinel-stat-cell sentinel-stat-cell-{"red" if counts["CONTRADICTED"] else "neutral"}"><div class="sentinel-stat-cell-label">Contradicted</div><div class="sentinel-stat-cell-val">{counts["CONTRADICTED"]}</div></div>'
        f'<div class="sentinel-stat-cell sentinel-stat-cell-neutral"><div class="sentinel-stat-cell-label">Could Not Confirm</div><div class="sentinel-stat-cell-val">{counts["INCONCLUSIVE"]}</div></div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Single Flat 5-Part Reliability Breakdown (zero nested bordered boxes)
    sup_ids = diag.get("supporting_evidence_ids") or []
    contra_items = diag.get("contradicting_evidence") or []
    missing_items = [clean_source_references(str(m)) for m in (diag.get("missing_evidence") or [])]
    for u in unavailable:
        missing_items.append(
            clean_source_references(f"{u.get('source_identifier') or u.get('source')}: {u.get('reason') or 'unavailable'}")
        )
    missing_items = dedupe_counted_items(missing_items)
    rejected_claims = [c for c in claims if str(c.get("outcome", "")).upper() in {"UNSUPPORTED", "CONTRADICTED"}]
    uncertain_notes: list[str] = [clean_source_references(str(r)) for r in (audit.get("downgrade_reasons") or [])]
    for c in claims:
        if str(c.get("outcome", "")).upper() in {"PARTIALLY_SUPPORTED", "INCONCLUSIVE"}:
            uncertain_notes.append(f"{c.get('claim_id')}: {clean_source_references(str(c.get('rationale', 'Needs stronger evidence')))}")
    uncertain_notes = dedupe_counted_items(uncertain_notes)

    rejected_html = (
        "".join(
            f'<div class="sentinel-qa-a" style="font-size:0.88rem; margin-bottom:0.16rem;">• {html.escape(str(rc.get("claim_id", "")))}: {html.escape(clean_source_references(str(rc.get("rationale", "Unsupported claim"))))}</div>'
            for rc in rejected_claims[:5]
        )
        if rejected_claims
        else '<div class="sentinel-qa-sub">No claims were rejected as unsupported or contradicted.</div>'
    )
    missing_html = (
        "".join(
            f'<div class="sentinel-qa-a" style="font-size:0.88rem; margin-bottom:0.16rem;">• {html.escape(m)}</div>'
            for m in missing_items[:6]
        )
        if missing_items
        else '<div class="sentinel-qa-sub">No missing evidence or unavailable sources reported.</div>'
    )
    contra_html = (
        "".join(
            f'<div class="sentinel-qa-a" style="font-size:0.88rem; margin-bottom:0.16rem;">• {html.escape(clean_source_references(str(item)))}</div>'
            for item in contra_items
        )
        if contra_items
        else '<div class="sentinel-qa-sub">No contradictions detected between clues.</div>'
    )
    uncertain_html = (
        "".join(
            f'<div class="sentinel-qa-a" style="font-size:0.88rem; margin-bottom:0.16rem;">• {html.escape(note)}</div>'
            for note in uncertain_notes[:5]
        )
        if uncertain_notes
        else '<div class="sentinel-qa-sub">No extra downgrades or unresolved claim warnings recorded.</div>'
    )

    render_section_title("Reliability Breakdown")
    st.markdown(
        f'<div class="sentinel-focus-panel">'
        f'<div class="sentinel-qa-list">'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Verified Evidence</div>'
        f'<div>{format_id_pills(sup_ids, variant="green", empty_label="No verified backing IDs yet")}'
        f'<div class="sentinel-qa-sub">Saved clues confirmed to exist and back up findings.</div></div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Rejected Evidence &amp; Claims</div>'
        f'<div>{rejected_html}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Missing Evidence</div>'
        f'<div>{missing_html}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Contradictory Evidence</div>'
        f'<div>{contra_html}</div>'
        f'</div>'
        f'<div class="sentinel-qa-row">'
        f'<div class="sentinel-qa-q">Findings That Remain Uncertain</div>'
        f'<div>{uncertain_html}</div>'
        f'</div>'
        f'</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

    # Prominent Guided Next Step
    st.markdown('<div style="height:0.35rem;"></div>', unsafe_allow_html=True)
    if st.button("Next: Review Suggested Fix →", key=f"aud_next_rem_{active_incident_id}", type="primary"):
        _go_to("Remediation Recommendations", active_incident_id)

    # Progressive Disclosure: Full Technical Verification Details (auto-expands in SRE Mode)
    with render_technical_details("Technical Details (Claim-by-Claim Checks, Provenance & Timestamps)"):
        st.caption("Detailed claim checks, clue provenance, warnings, and timestamp checks for engineers and auditors.")
        if claims:
            outcome_filter = st.selectbox(
                "Filter claims by outcome",
                options=["All", "VERIFIED", "PARTIALLY_SUPPORTED", "UNSUPPORTED", "CONTRADICTED", "INCONCLUSIVE"],
                format_func=lambda v: "All Outcomes" if v == "All" else humanize_status(v),
                key=f"aud_claim_filter_{active_incident_id}",
            )
            filtered_claims = [
                c
                for c in claims
                if outcome_filter == "All" or str(c.get("outcome", "")).upper() == outcome_filter
            ]
            for c in filtered_claims:
                c_out = str(c.get("outcome", "INCONCLUSIVE")).upper()
                c_score = max(0.0, min(1.0, float(c.get("semantic_support_score") or 0.0)))
                c_pct = int(round(c_score * 100))
                fill_var = "green" if c_out == "VERIFIED" else ("amber" if c_out == "PARTIALLY_SUPPORTED" else "red")
                valid_ids = c.get("valid_evidence_ids") or []
                invalid_ids = c.get("invalid_evidence_ids") or []
                stale_ids = c.get("stale_evidence_ids") or []
                contra_ids = c.get("contradicting_evidence_ids") or []

                with st.container(border=True):
                    extra_pills = ""
                    if invalid_ids:
                        extra_pills += f' <span><strong>Invalid:</strong> {format_id_pills(invalid_ids, variant="red")}</span>'
                    if stale_ids:
                        extra_pills += f' <span><strong>Stale:</strong> {format_id_pills(stale_ids, variant="amber")}</span>'
                    if contra_ids:
                        extra_pills += f' <span><strong>Contradicting:</strong> {format_id_pills(contra_ids, variant="red")}</span>'

                    st.markdown(
                        f'<div class="sentinel-triage-head">'
                        f'<div><div class="sentinel-triage-id">{html.escape(str(c.get("claim_id", "")))} · {html.escape(humanize_status(c.get("claim_type", "claim")))}</div>'
                        f'<div style="font-size:0.86rem; color:#F8FAFC; font-weight:500; margin-top:0.16rem;">{html.escape(str(c.get("rationale", "")))}</div></div>'
                        f'{outcome_badge(c_out)}'
                        f'</div>'
                        f'<div style="display:flex; justify-content:space-between; font-size:0.72rem; color:#94A3B8; margin-top:0.42rem;">'
                        f'<span>Clue Match Strength</span><strong style="color:#F8FAFC;">{c_score:.2f} ({c_pct}%)</strong></div>'
                        f'<div class="sentinel-hyp-track"><div class="sentinel-hyp-fill sentinel-fill-{fill_var}" style="width:{c_pct}%;"></div></div>'
                        f'<div style="margin-top:0.4rem; display:flex; flex-wrap:wrap; gap:0.55rem; font-size:0.73rem; color:#94A3B8;">'
                        f'<span><strong>Valid:</strong> {format_id_pills(valid_ids, variant="green", empty_label="None")}</span>'
                        f"{extra_pills}</div>",
                        unsafe_allow_html=True,
                    )

            claim_rows = [
                {
                    "Claim ID": c.get("claim_id"),
                    "Type": humanize_status(c.get("claim_type")),
                    "Outcome": humanize_status(c.get("outcome")),
                    "Support": f"{float(c.get('semantic_support_score') or 0.0):.2f}",
                    "Valid IDs": ", ".join(c.get("valid_evidence_ids") or []) or "—",
                    "Invalid IDs": ", ".join(c.get("invalid_evidence_ids") or []) or "—",
                    "Stale IDs": ", ".join(c.get("stale_evidence_ids") or []) or "—",
                    "Contradicting": ", ".join(c.get("contradicting_evidence_ids") or []) or "—",
                }
                for c in filtered_claims
            ]
            st.dataframe(pd.DataFrame(claim_rows), use_container_width=True, hide_index=True)
        else:
            st.caption("No claim verification records were found.")

        st.markdown("**Where Clues Came From**")
        prov = audit.get("provenance_breakdown") or {}
        if prov:
            prov_cells = "".join(
                f'<div class="sentinel-stat-cell sentinel-stat-cell-{"green" if "actual" in str(k).lower() else "amber"}">'
                f'<div class="sentinel-stat-cell-label">{html.escape(humanize_status(k))}</div>'
                f'<div class="sentinel-stat-cell-val">{html.escape(str(v))}</div></div>'
                for k, v in sorted(prov.items())
            )
            st.markdown(f'<div class="sentinel-stat-bar">{prov_cells}</div>', unsafe_allow_html=True)
        else:
            st.caption("No provenance breakdown recorded.")

        findings = audit.get("findings") or []
        if findings:
            st.markdown("**Audit Findings & Warnings**")
            st.dataframe(pd.DataFrame(findings), use_container_width=True, hide_index=True)

        if audit.get("timestamp_anomalies"):
            st.markdown("**Timestamp Anomalies**")
            st.caption("Minor clock differences or out-of-order timestamps noticed while checking clues.")
            for text in dedupe_counted_items([_humanize_iso_inline(str(a)) for a in audit["timestamp_anomalies"]]):
                st.warning(text)
