"""Reusable loading-state indicator with inline SVG icon."""

from __future__ import annotations

import html

import streamlit as st

from sentinelai.ui.components.icons import svg_icon


def render_loading_notice(message: str = "Loading live data from FastAPI backend...") -> None:
    """Render a restrained non-animated dark-theme loading notice."""
    st.markdown(
        f'<div class="sentinel-state-box">'
        f'<div class="sentinel-state-icon-wrap">{svg_icon("clock", size=18)}</div>'
        f'<div class="sentinel-state-title">Loading</div>'
        f'<div class="sentinel-state-message">{html.escape(message)}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )
