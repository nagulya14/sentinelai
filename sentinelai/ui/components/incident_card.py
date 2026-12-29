"""Structured incident summary card component (Stage 3 visual upgrade)."""

from __future__ import annotations

import html
from typing import Any

import streamlit as st

from sentinelai.ui.components.formatting import (
    format_id_pills,
    format_timestamp,
    humanize_status,
)
from sentinelai.ui.components.plain_language import (
    detect_data_origin,
    plain_domain,
    plain_next_action,
)
from sentinelai.ui.components.status_badge import (
    severity_badge,
    status_badge,
    status_badge_html,
    verdict_badge,
)


def render_incident_card(
    incident: dict[str, Any],
    *,
    selected: bool = False,
    inside_container: bool = False,
    show_description: bool = False,
    runtime_mode: str = "",
) -> None:
    """Render a plain-English incident card with severity, detection, status & next step."""
    inc_id = html.escape(str(incident.get("incident_id", "unknown")))
    title = html.escape(str(incident.get("title", "Untitled Incident")))
    channel = html.escape(humanize_status(incident.get("input_channel", "unknown")))
    env = html.escape(str(incident.get("environment", "production")).title())
    received = html.escape(format_timestamp(incident.get("received_at")))
    domain_raw = str(incident.get("failure_domain", "") or "")
    status_raw = str(incident.get("status", "unknown"))
    verdict_raw = str(incident.get("verdict", "") or "")
    sev_raw = str(incident.get("severity", "") or "")
    ap_raw = str(incident.get("approval_status", "n/a") or "n/a")

    origin_label, origin_variant = detect_data_origin(runtime_mode, title=str(incident.get("title", "")))
    next_step = plain_next_action(
        status_raw,
        has_investigation=verdict_raw.lower() not in {"", "pending"},
        has_package=ap_raw.lower() not in {"", "n/a"},
    )

    badges = [status_badge(status_raw)]
    if sev_raw and sev_raw.lower() != "pending":
        badges.append(severity_badge(sev_raw))
    if verdict_raw and verdict_raw.lower() not in {"pending", status_raw.lower()}:
        badges.append(verdict_badge(verdict_raw))
    if domain_raw and domain_raw.lower() != "pending":
        badges.append(status_badge_html(plain_domain(domain_raw), "neutral", "layers"))
    if origin_label.startswith("Demo"):
        badges.append(status_badge_html(origin_label, origin_variant, "cpu"))

    desc_html = ""
    if show_description and incident.get("description"):
        raw_desc = str(incident["description"]).strip()
        snippet = raw_desc if len(raw_desc) <= 180 else raw_desc[:177] + "..."
        desc_html = f'<div class="sentinel-triage-desc">{html.escape(snippet)}</div>'

    hints = incident.get("affected_service_hints") or []
    hints_html = (
        f'<div style="margin-top:0.36rem;">{format_id_pills(hints, variant="blue")}</div>'
        if show_description and hints
        else ""
    )

    body = (
        f'<div class="sentinel-triage-head">'
        f'<div><div class="sentinel-triage-title" style="margin-top:0; font-size:0.98rem;">{title}</div></div>'
        f'<div style="display:flex; flex-wrap:wrap; gap:0.32rem; align-items:center;">{"".join(badges)}</div>'
        f'</div>'
        f"{desc_html}"
        f"{hints_html}"
        f'<div class="sentinel-triage-meta">'
        f'<span>Next step: <strong>{html.escape(next_step)}</strong></span>'
        f'<span>Last updated: <strong>{received}</strong></span>'
        f'<span>Source: <strong>{channel}</strong> · {env}</span>'
        f'<span class="sentinel-muted-id">{inc_id}</span>'
        f'</div>'
    )

    if inside_container:
        st.markdown(body, unsafe_allow_html=True)
    else:
        selected_cls = " sentinel-card-selected" if selected else ""
        st.markdown(f'<div class="sentinel-card{selected_cls}">{body}</div>', unsafe_allow_html=True)
