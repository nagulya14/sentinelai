"""Competing hypotheses comparison cards with visual confidence bars (Stage 4)."""

from __future__ import annotations

import html
from typing import Any

import pandas as pd
import streamlit as st

from sentinelai.ui.components.empty_state import render_empty_state
from sentinelai.ui.components.formatting import format_id_pills, humanize_domain
from sentinelai.ui.components.status_badge import status_badge_html


def _hypothesis_style(hyp_status: str) -> tuple[str, str, str, str]:
    s = str(hyp_status or "open").lower()
    mapping = {
        "supported": ("green", "check_circle", "green", "Backed by Clues"),
        "weakly_supported": ("amber", "clock", "amber", "Weakly Backed"),
        "contradicted": ("red", "alert_triangle", "red", "Ruled Out (Contradicted)"),
        "rejected": ("red", "x_circle", "red", "Ruled Out"),
        "open": ("neutral", "help_circle", "neutral", "Unconfirmed Possibility"),
    }
    return mapping.get(s, ("neutral", "help_circle", "neutral", "Unconfirmed Possibility"))


def render_hypotheses(hypotheses: list[dict[str, Any]]) -> None:
    """Render ranked competing hypotheses cards with visual score meters & collapsible table."""
    if not hypotheses:
        render_empty_state(
            "No Hypotheses Recorded",
            "No competing root-cause hypotheses were recorded for this incident.",
            icon="compass",
        )
        return

    ranked = sorted(hypotheses, key=lambda h: float(h.get("score") or 0.0), reverse=True)

    for h in ranked:
        h_id = str(h.get("hypothesis_id", "HYP"))
        title = str(h.get("title", "Untitled Hypothesis"))
        domain_label = humanize_domain(h.get("failure_domain", "unknown"))
        score = max(0.0, min(1.0, float(h.get("score") or 0.0)))
        pct = int(round(score * 100))
        h_status = str(h.get("status", "open"))
        variant, icon_name, fill_variant, plain_lbl = _hypothesis_style(h_status)
        sup_ids = h.get("supporting_evidence_ids") or []
        con_ids = h.get("contradicting_evidence_ids") or []

        with st.container(border=True):
            st.markdown(
                f'<div class="sentinel-triage-head">'
                f'<div><div class="sentinel-triage-id">Possible Cause (AI Hypothesis) · {html.escape(h_id)}</div>'
                f'<div class="sentinel-triage-title">{html.escape(title)}</div></div>'
                f'<div style="display:flex; flex-wrap:wrap; gap:0.32rem; align-items:center;">'
                f'{status_badge_html(plain_lbl, variant, icon_name)}'
                f'{status_badge_html(domain_label, "blue", "layers")}'
                f'</div></div>'
                f'<div style="display:flex; justify-content:space-between; align-items:center; margin-top:0.42rem; font-size:0.74rem; color:#94A3B8;">'
                f'<span>Clue Support Score (Not a Confirmed Fact)</span>'
                f'<strong style="color:#F8FAFC; font-variant-numeric:tabular-nums;">{score:.2f} ({pct}%)</strong>'
                f'</div>'
                f'<div class="sentinel-hyp-track"><div class="sentinel-hyp-fill sentinel-fill-{fill_variant}" style="width:{pct}%;"></div></div>'
                f'<div class="sentinel-triage-desc">{html.escape(str(h.get("reasoning") or h.get("description") or ""))}</div>'
                f'<div style="margin-top:0.48rem; display:flex; flex-wrap:wrap; gap:0.65rem; font-size:0.73rem; color:#94A3B8;">'
                f'<div><strong>Supporting:</strong> {format_id_pills(sup_ids, variant="green", empty_label="None")}</div>'
                f'<div><strong>Contradicting:</strong> {format_id_pills(con_ids, variant="red", empty_label="None")}</div>'
                f'</div>',
                unsafe_allow_html=True,
            )

            with st.expander("Evaluation Criteria & Description"):
                if h.get("description"):
                    st.write(h["description"])
                c1, c2 = st.columns(2)
                with c1:
                    st.markdown("**Expected Supporting Evidence**")
                    for item in h.get("evidence_to_support") or []:
                        st.write(f"- {item}")
                with c2:
                    st.markdown("**Expected Contradicting Evidence**")
                    for item in h.get("evidence_to_contradict") or []:
                        st.write(f"- {item}")

    with st.expander("Structured Comparison Table"):
        rows = [
            {
                "ID": h.get("hypothesis_id"),
                "Title": h.get("title"),
                "Domain": humanize_domain(h.get("failure_domain")),
                "Status": str(h.get("status", "open")).replace("_", " ").title(),
                "Score": f"{float(h.get('score') or 0.0):.2f}",
                "Supporting": ", ".join(h.get("supporting_evidence_ids") or []) or "—",
                "Contradicting": ", ".join(h.get("contradicting_evidence_ids") or []) or "—",
            }
            for h in ranked
        ]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
