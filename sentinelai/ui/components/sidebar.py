"""Persistent enterprise sidebar with top Active Incident switcher & collapsible Connection Settings."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import html
import os
from typing import Any, Optional

import streamlit as st

from sentinelai.ui.api_client import ApiClientError, SentinelApiClient
from sentinelai.ui.components.plain_language import (
    detect_data_origin,
    format_sync_freshness,
)
from sentinelai.ui.components.status_badge import (
    severity_badge,
    status_badge,
    status_badge_html,
)

# Canonical ordered route keys.
# The 7 legacy route keys are preserved verbatim so existing Phase 6 AppTest
# assertions on at.sidebar.radio[0] continue passing without modification.
NAV_SECTIONS: list[str] = [
    # WORKSPACE (indices 1..5 in CSS)
    "Overview",
    "Incident Intake",
    "Investigation Center",
    "Evidence Graph",
    "Evidence Auditor",
    # GOVERNANCE (indices 6..8 in CSS)
    "Remediation Recommendations",
    "Human Approval Center",
    "History & Audit Trail",
    # INSIGHTS (index 9 in CSS)
    "Evaluation & Usage",
    # SYSTEM (index 10 in CSS)
    "Configuration",
]

NAV_LABELS: dict[str, str] = {
    "Overview": "1. Home & Status",
    "Incident Intake": "2. Report or Pick a Problem",
    "Investigation Center": "3. Investigation Story",
    "Evidence Graph": "4. Clue Map",
    "Evidence Auditor": "5. Fact-Check Results",
    "Remediation Recommendations": "6. Suggested Fix",
    "Human Approval Center": "7. Human Approval",
    "History & Audit Trail": "8. Past Activity & Reports",
    "Evaluation & Usage": "Test Accuracy & Usage",
    "Configuration": "System Status & Setup",
}


@st.cache_resource(show_spinner=False)
def _get_live_api_client(base_url: str) -> SentinelApiClient:
    """Reuse a single pooled HTTP/1.1 client per backend URL across Streamlit reruns."""
    return SentinelApiClient(base_url=base_url)


def render_sidebar(
    api_client: Optional[SentinelApiClient],
) -> tuple[SentinelApiClient, Optional[dict[str, Any]], str, Optional[str]]:
    """Render the dark enterprise sidebar and return (client, health, section, active_id)."""
    # Safely apply programmatic navigation requests before the radio widget is instantiated.
    pending_nav = st.session_state.pop("_pending_nav_section", None)
    if pending_nav in NAV_SECTIONS:
        st.session_state["nav_section"] = pending_nav

    default_url = os.getenv("SENTINEL_API_URL", "http://127.0.0.1:8000")
    if api_client is None:
        current_url = str(st.session_state.get("_sentinel_api_url", default_url)).strip() or default_url
        client = _get_live_api_client(current_url)
    else:
        client = api_client

    health: Optional[dict[str, Any]] = None
    pending_count = 0
    incidents: list[dict[str, Any]] = []
    recent_meta: dict[str, dict[str, Any]] = {}

    if api_client is None:
        # In live HTTP mode, fan out the 3 independent GET calls concurrently so
        # cold cache misses pay 1 round-trip instead of 3 sequential calls.
        def _safe_call(fn):
            try:
                return fn()
            except ApiClientError:
                return None

        with ThreadPoolExecutor(max_workers=3) as pool:
            f_health = pool.submit(_safe_call, client.health)
            f_overview = pool.submit(_safe_call, client.get_overview)
            f_incidents = pool.submit(_safe_call, lambda: client.list_incidents(limit=200))
            health = f_health.result()
            ov_res = f_overview.result()
            inc_res = f_incidents.result()

        if health is not None:
            cfg = health.get("config") or {}
            runtime_mode = str(cfg.get("resolved_runtime_mode", "unknown"))
            chain_ok = bool(health.get("audit_chain_valid"))
            if isinstance(ov_res, dict):
                pending_count = int(ov_res.get("pending_approvals", 0) or 0)
                recent_meta = {
                    str(r["incident_id"]): r
                    for r in (ov_res.get("recent_incidents") or [])
                    if r.get("incident_id")
                }
            if isinstance(inc_res, dict):
                incidents = inc_res.get("incidents") or []
        else:
            runtime_mode = "unknown"
            chain_ok = False
    else:
        try:
            health = client.health()
        except ApiClientError:
            health = None

        if health is not None:
            cfg = health.get("config") or {}
            runtime_mode = str(cfg.get("resolved_runtime_mode", "unknown"))
            chain_ok = bool(health.get("audit_chain_valid"))
            try:
                ov = client.get_overview()
                pending_count = int(ov.get("pending_approvals", 0) or 0)
                recent_meta = {
                    str(r["incident_id"]): r
                    for r in (ov.get("recent_incidents") or [])
                    if r.get("incident_id")
                }
            except ApiClientError:
                pending_count = 0
            try:
                incidents = (client.list_incidents(limit=200)).get("incidents") or []
            except ApiClientError:
                incidents = []
        else:
            runtime_mode = "unknown"
            chain_ok = False

    with st.sidebar:
        st.markdown(
            '<div class="sentinel-brand">'
            '<div class="sentinel-brand-row">'
            '<div class="sentinel-brand-mark">S</div>'
            '<div>'
            '<div class="sentinel-brand-title">SENTINELAI</div>'
            '<div class="sentinel-brand-subtitle">SAFE INCIDENT ASSISTANT</div>'
            '</div>'
            '</div>'
            '</div>',
            unsafe_allow_html=True,
        )

        # Top context switcher: Active Incident right below branding
        active_id: Optional[str] = None
        if incidents:
            incident_ids = [item["incident_id"] for item in incidents]
            title_map = {
                item["incident_id"]: str(item.get("title", "")).replace("SYNTHETIC DEMO — ", "")[:28]
                for item in incidents
            }
            current_sel = st.session_state.get("active_incident_id")
            default_idx = incident_ids.index(current_sel) if current_sel in incident_ids else 0
            selected_id = st.selectbox(
                "Active Incident",
                options=incident_ids,
                index=default_idx,
                format_func=lambda iid: f"{title_map.get(iid, iid)} ({iid})",
            )
            st.session_state["active_incident_id"] = selected_id
            active_id = selected_id

            sel_meta = recent_meta.get(str(selected_id), {})
            sel_status = str(sel_meta.get("status") or "")
            sel_sev = str(sel_meta.get("severity") or "")
            badge_bits: list[str] = []
            if sel_status:
                badge_bits.append(status_badge(sel_status))
            if sel_sev and sel_sev != "pending":
                badge_bits.append(severity_badge(sel_sev))
            if badge_bits:
                st.markdown(
                    f'<div class="sentinel-sidebar-incident-meta">{"".join(badge_bits)}</div>',
                    unsafe_allow_html=True,
                )
        else:
            st.caption("No incidents ingested yet.")

        def _format_nav(key: str) -> str:
            base = NAV_LABELS.get(key, key)
            if key == "Human Approval Center" and pending_count > 0:
                return f"{base}  ({pending_count})"
            return base

        # Single sidebar radio preserves full AppTest compatibility with Phase 6 & 9 tests.
        section = st.radio(
            "Navigation",
            options=NAV_SECTIONS,
            format_func=_format_nav,
            key="nav_section",
            label_visibility="collapsed",
        )

        # Calm 2-line honest REST polling status footer
        sync_info = client.get_sync_status()
        sync_label, is_stale = format_sync_freshness(
            sync_info.get("last_sync_at"),
            age_seconds=sync_info.get("age_seconds"),
        )
        if health is not None:
            origin_label, _origin_variant = detect_data_origin(runtime_mode)
            mode_short = (
                "Live AI"
                if "live" in runtime_mode.lower()
                else ("Demo Mode" if origin_label.startswith("Demo") else runtime_mode)
            )
            fresh_short = "Stale" if is_stale else "Updated just now" if "Just now" in sync_label else "Synced"
            review_txt = f"{pending_count} to review" if pending_count > 0 else "No pending approvals"
            st.markdown(
                f'<div class="sentinel-sidebar-compact-footer" title="REST polling sync: {html.escape(sync_label)}">'
                f'<div class="sentinel-sidebar-compact-top"><span class="sentinel-sidebar-dot-green"></span>Connected · {html.escape(mode_short)}</div>'
                f'<div class="sentinel-sidebar-compact-sub">REST poll ({html.escape(fresh_short)}) · {html.escape(review_txt)}</div>'
                f'</div>',
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                '<div class="sentinel-sidebar-compact-footer">'
                '<div class="sentinel-sidebar-compact-top"><span class="sentinel-sidebar-dot-red"></span>OFFLINE</div>'
                '<div class="sentinel-sidebar-compact-sub">Backend unreachable — check API URL below</div>'
                '</div>',
                unsafe_allow_html=True,
            )

        # Collapsible Connection Settings & optional SRE Mode preference (single expander preserved)
        with st.expander("Connection Settings", expanded=False):
            if api_client is None:
                st.text_input(
                    "Backend API URL",
                    value=str(st.session_state.get("_sentinel_api_url", default_url)),
                    key="_sentinel_api_url",
                    help="FastAPI backend base URL (e.g., http://127.0.0.1:8000).",
                )
            else:
                st.caption("Connected via injected test client.")
            st.caption("Updates via REST polling (15s cache), not live push streaming.")
            st.caption(f"Endpoint: `{client.base_url}`")
            st.caption(f"Last synced: {sync_label}")
            st.checkbox(
                "Show technical details by default (SRE Mode)",
                key="sre_mode_enabled",
                help="Automatically expands engineering details (IDs, hashes, raw payloads) across pages.",
            )
            if st.button("Refresh Now", key="sidebar_refresh_now", use_container_width=True):
                client.invalidate_cache()
                st.rerun()

    return client, health, str(section), active_id
