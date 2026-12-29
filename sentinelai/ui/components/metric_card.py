"""Premium dark enterprise KPI metric cards with inline SVG icon chips."""

from __future__ import annotations

import html
from typing import Any, Sequence

import streamlit as st

from sentinelai.ui.components.icons import AVAILABLE_ICONS, svg_icon

_ICON_SET = set(AVAILABLE_ICONS)

_GLYPH_TO_SVG: dict[str, str] = {
    "◈": "inbox",
    "▲": "alert_triangle",
    "⊘": "x_circle",
    "?": "help_circle",
    "◆": "flag",
    "⚑": "shield",
    "⬡": "layers",
    "→": "git_branch",
    "✓": "check_circle",
    "⚠": "alert_triangle",
    "○": "info",
    "◐": "clock",
    "✕": "x_circle",
    "◉": "radio",
}


def _resolve_icon_chip(icon: str, accent: str) -> str:
    if not icon:
        return ""
    icon_name = icon if icon in _ICON_SET else _GLYPH_TO_SVG.get(icon, "activity")
    return f'<span class="sentinel-kpi-icon sentinel-kpi-icon-{accent}">{svg_icon(icon_name, size=14)}</span>'


def render_metric_card(
    label: str,
    value: Any,
    subtext: str = "",
    *,
    accent: str = "neutral",
    icon: str = "",
) -> None:
    """Render a single styled KPI metric card (compact single-line HTML)."""
    allowed = {"green", "blue", "amber", "red", "neutral"}
    acc = accent if accent in allowed else "neutral"
    safe_label = html.escape(str(label))
    safe_value = html.escape(str(value))
    icon_html = _resolve_icon_chip(icon, acc)
    sub_html = f'<div class="sentinel-kpi-sub">{html.escape(str(subtext))}</div>' if subtext else ""
    st.markdown(
        f'<div class="sentinel-kpi-card sentinel-kpi-{acc}">'
        f'<div class="sentinel-kpi-head"><span class="sentinel-kpi-label">{safe_label}</span>{icon_html}</div>'
        f'<div class="sentinel-kpi-value">{safe_value}</div>'
        f"{sub_html}"
        f"</div>",
        unsafe_allow_html=True,
    )


def render_kpi_row(items: Sequence[dict[str, Any]]) -> None:
    """Render a responsive horizontal row of KPI metric cards."""
    if not items:
        return
    cols = st.columns(len(items))
    for col, item in zip(cols, items):
        with col:
            render_metric_card(
                label=item.get("label", ""),
                value=item.get("value", "—"),
                subtext=item.get("subtext", ""),
                accent=item.get("accent", "neutral"),
                icon=item.get("icon", ""),
            )
