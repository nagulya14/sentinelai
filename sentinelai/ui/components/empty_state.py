"""Reusable empty-state card component with inline SVG icon."""

from __future__ import annotations

import html

import streamlit as st

from sentinelai.ui.components.icons import AVAILABLE_ICONS, svg_icon

_ICON_SET = set(AVAILABLE_ICONS)
_GLYPH_TO_SVG: dict[str, str] = {
    "○": "info",
    "◈": "inbox",
    "◎": "compass",
    "⬡": "layers",
    "✓": "check_circle",
    "⚑": "shield",
    "◷": "clock",
    "▤": "bar_chart",
    "⚡": "zap",
    "⚙": "settings",
}


def render_empty_state(title: str, message: str, *, icon: str = "info") -> None:
    """Render a restrained dark-theme empty state with inline Lucide SVG icon."""
    icon_name = icon if icon in _ICON_SET else _GLYPH_TO_SVG.get(icon, "info")
    st.markdown(
        f'<div class="sentinel-state-box">'
        f'<div class="sentinel-state-icon-wrap">{svg_icon(icon_name, size=18)}</div>'
        f'<div class="sentinel-state-title">{html.escape(title)}</div>'
        f'<div class="sentinel-state-message">{html.escape(message)}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )
