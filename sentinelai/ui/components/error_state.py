"""Reusable error-state card component with inline SVG icon."""

from __future__ import annotations

import html
from typing import Optional

import streamlit as st

from sentinelai.ui.components.icons import svg_icon


def render_error_state(title: str, detail: str, *, hint: Optional[str] = None) -> None:
    """Render a clear, non-leaking dark-theme error state."""
    hint_html = (
        f'<div class="sentinel-state-hint">{svg_icon("info", size=13, color="#FBBF24")} '
        f"<span>{html.escape(hint)}</span></div>"
        if hint
        else ""
    )
    st.markdown(
        f'<div class="sentinel-state-box sentinel-state-error">'
        f'<div class="sentinel-state-error-head">{svg_icon("alert_triangle", size=16, color="#F87171")}'
        f"<span>{html.escape(title)}</span></div>"
        f'<div class="sentinel-state-message" style="color:#E2E8F0;">{html.escape(detail)}</div>'
        f"{hint_html}"
        f"</div>",
        unsafe_allow_html=True,
    )
