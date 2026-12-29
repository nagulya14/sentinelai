"""Expandable dark-themed evidence card component (Stage 4 polish)."""

from __future__ import annotations

import html
from typing import Any

import streamlit as st

from sentinelai.ui.components.formatting import format_timestamp, humanize_status
from sentinelai.ui.components.status_badge import status_badge_html
from sentinelai.ui.components.timeline import summarize_event_text


def render_evidence_card(ev: dict[str, Any], *, expanded: bool = False) -> None:
    """Render an evidence record with provenance, formatted timestamps, and raw masked payload."""
    ev_id = str(ev.get("evidence_id", "unknown"))
    source = str(ev.get("source", "unknown"))
    source_ident = str(ev.get("source_identifier", ""))
    meta = ev.get("metadata") or {}
    prov = str(meta.get("evidence_provenance", "actual_retrieved"))
    flagged = bool(ev.get("prompt_injection_flagged"))
    reliability = str(ev.get("source_reliability", "unknown"))
    sha = str(ev.get("content_sha256", ""))
    sha_short = f"{sha[:12]}…" if len(sha) > 12 else sha
    redactions = int(ev.get("redactions_applied", 0) or 0)
    masked_content = str(ev.get("masked_content", ""))
    summary, _is_raw = summarize_event_text(masked_content, source)

    inj_tag = " · Injection Flagged" if flagged else ""
    label = f"{ev_id}  ·  {humanize_status(source)}  ·  {source_ident}{inj_tag}"

    with st.expander(label, expanded=expanded):
        prov_variant = "green" if prov == "actual_retrieved" else "amber"
        badges = [
            status_badge_html(humanize_status(source), "blue", "database"),
            status_badge_html(humanize_status(prov), prov_variant, "check_circle" if prov == "actual_retrieved" else "info"),
            status_badge_html(f"Reliability: {reliability.title()}", "neutral", "shield"),
            status_badge_html(f"Redactions: {redactions}", "neutral", "lock"),
        ]
        if flagged:
            badges.append(status_badge_html("Prompt Injection Flagged", "red", "alert_triangle"))
        st.markdown(
            f'<div style="display:flex; flex-wrap:wrap; gap:0.35rem; margin-bottom:0.48rem;">{"".join(badges)}</div>'
            f'<div style="font-size:0.83rem; color:#E2E8F0; margin-bottom:0.42rem;">{html.escape(summary)}</div>'
            f'<div class="sentinel-triage-meta" style="margin-bottom:0.45rem;">'
            f'<span>Original: <strong>{html.escape(format_timestamp(ev.get("original_timestamp")))}</strong></span>'
            f'<span>Retrieved: <strong>{html.escape(format_timestamp(ev.get("retrieval_timestamp")))}</strong></span>'
            f'<span>Fingerprint: <strong>{html.escape(sha_short or "n/a")}</strong></span>'
            f'</div>',
            unsafe_allow_html=True,
        )
        st.caption("Raw Masked Content:")
        st.code(masked_content, language="text")
        if sha:
            st.caption(f"Full SHA-256: `{sha}`")
