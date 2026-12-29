"""Chronological investigation timeline component (Stage 4 readability upgrade)."""

from __future__ import annotations

import html
import json
from typing import Any

import pandas as pd
import streamlit as st

from sentinelai.ui.components.empty_state import render_empty_state
from sentinelai.ui.components.formatting import format_timestamp, humanize_status
from sentinelai.ui.components.status_badge import status_badge_html


def summarize_event_text(raw: str, event_type: str = "") -> tuple[str, bool]:
    """Convert raw JSON event snippets into readable summaries while flagging raw payloads."""
    text = str(raw or "").strip()
    if not text:
        return "No summary recorded.", False

    # Try full JSON decode first
    if text.startswith("{") or text.startswith("["):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                if "sha" in obj and ("branch" in obj or "message" in obj):
                    sha = str(obj.get("sha", ""))[:10]
                    branch = str(obj.get("branch", "main")).replace("refs/heads/", "")
                    msg = str(obj.get("message") or obj.get("subject") or "Commit recorded")
                    return f"Git commit {sha} on {branch} — {msg}", True
                if "tables" in obj and isinstance(obj["tables"], list):
                    names = [str(t.get("table", "")) for t in obj["tables"] if isinstance(t, dict) and t.get("table")]
                    return f"Database schema snapshot inspected ({', '.join(names) or 'tables found'})", True
                if "expected_column" in obj or "schema_contract_version" in obj:
                    col = obj.get("expected_column", "unknown")
                    ver = obj.get("schema_contract_version", "n/a")
                    return f"Pipeline contract config: expects column '{col}' (schema {ver})", True
                keys = ", ".join(list(obj.keys())[:4])
                return f"Structured {humanize_status(event_type or 'event')} payload ({keys})", True
        except ValueError:
            # Partial / truncated JSON from timeline summary
            lower = text.lower()
            if '"sha"' in lower and '"branch"' in lower:
                return "Git commit metadata snapshot (expand raw payload below for details)", True
            if '"tables"' in lower and '"columns"' in lower:
                return "SQL database schema snapshot (expand raw payload below for details)", True
            if '"expected_column"' in lower or '"schema_contract_version"' in lower:
                return "Pipeline schema contract configuration snapshot", True
            return "Structured JSON event snapshot (expand raw payload below for full details)", True

    return text, False


def render_timeline(events: list[dict[str, Any]], *, key_prefix: str = "tl") -> None:
    """Render a chronological vertical dark timeline with readable summaries & raw payload toggle."""
    if not events:
        render_empty_state(
            "No Timeline Events",
            "No chronological events were reconstructed for this investigation.",
            icon="clock",
        )
        return

    view_mode = st.radio(
        "Timeline Display",
        options=["Visual Timeline", "Structured Table"],
        horizontal=True,
        key=f"{key_prefix}_view_mode",
        label_visibility="collapsed",
    )

    if view_mode == "Structured Table":
        rows = [
            {
                "Timestamp": format_timestamp(ev.get("timestamp")),
                "Event": humanize_status(ev.get("event_type", "event")),
                "Component": ev.get("component", "unknown"),
                "Evidence ID": ev.get("evidence_id") or "—",
                "Summary": summarize_event_text(str(ev.get("summary", "")), str(ev.get("event_type", "")))[0],
            }
            for ev in events
        ]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
        return

    raw_payloads: list[tuple[str, str]] = []
    items_html: list[str] = ['<div class="sentinel-timeline">']
    for ev in events:
        ts = html.escape(format_timestamp(ev.get("timestamp")))
        ts_src = html.escape(str(ev.get("timestamp_source", "")).replace("_", " ").replace(".", " · "))
        comp = html.escape(str(ev.get("component", "unknown")))
        ev_type = str(ev.get("event_type", "event"))
        ev_id = ev.get("evidence_id")
        raw_summary = str(ev.get("summary", ""))
        clean_summary, is_raw = summarize_event_text(raw_summary, ev_type)
        if is_raw:
            raw_payloads.append((f"{ev_id or ev_type} — {ev.get('component', '')}", raw_summary))

        type_badge = status_badge_html(humanize_status(ev_type), "blue", "activity")
        id_badge = (
            status_badge_html(str(ev_id), "green", "file_text")
            if ev_id
            else status_badge_html("Signal Event", "neutral", "info")
        )
        items_html.append(
            f'<div class="sentinel-timeline-item">'
            f'<div class="sentinel-timeline-meta">'
            f'<strong style="color:#60A5FA; font-family:ui-monospace, monospace; font-size:0.73rem;">{ts}</strong>'
            f"{type_badge}{id_badge}"
            f'<span><strong style="color:#CBD5E1;">{comp}</strong></span>'
            f'<span style="color:#64748B; font-size:0.69rem;">({ts_src})</span>'
            f"</div>"
            f'<div class="sentinel-timeline-body">{html.escape(clean_summary)}</div>'
            f"</div>"
        )
    items_html.append("</div>")
    st.markdown("".join(items_html), unsafe_allow_html=True)

    if raw_payloads:
        with st.expander(f"Raw Event Payloads ({len(raw_payloads)})"):
            for label, payload in raw_payloads:
                st.caption(f"**{label}**")
                st.code(payload, language="text")
