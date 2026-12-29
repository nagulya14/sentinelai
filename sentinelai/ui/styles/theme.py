"""Design system palette, CSS injection, and dark Altair chart helpers."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import streamlit as st

PALETTE: dict[str, str] = {
    "bg_main": "#0B1120",
    "bg_deep": "#070C17",
    "bg_sidebar": "#101827",
    "bg_card": "#151F30",
    "bg_elevated": "#1B293B",
    "border": "#29364B",
    "text_primary": "#F8FAFC",
    "text_secondary": "#94A3B8",
    "text_muted": "#64748B",
    "accent_green": "#34D399",
    "accent_green_solid": "#10B981",
    "accent_blue": "#60A5FA",
    "warning": "#FBBF24",
    "critical": "#F87171",
    "neutral": "#64748B",
}

_CSS_PATH = Path(__file__).resolve().parent / "styles.css"


@lru_cache(maxsize=1)
def load_stylesheet() -> str:
    """Read and cache the dark enterprise stylesheet from disk."""
    return _CSS_PATH.read_text(encoding="utf-8")


def inject_theme_css() -> None:
    """Inject SentinelAI's dark enterprise CSS into the active Streamlit page."""
    css = load_stylesheet()
    st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


def style_altair_chart(chart: Any, *, height: int = 260) -> Any:
    """Apply consistent dark enterprise styling to an Altair chart."""
    return (
        chart.properties(height=height, background="transparent")
        .configure_view(strokeWidth=0, fill="transparent")
        .configure_axis(
            labelColor=PALETTE["text_secondary"],
            titleColor=PALETTE["text_secondary"],
            gridColor="rgba(148, 163, 184, 0.12)",
            gridDash=[3, 3],
            domainColor="rgba(148, 163, 184, 0.2)",
            tickColor="rgba(148, 163, 184, 0.2)",
            labelFont="Inter, Segoe UI, sans-serif",
            titleFont="Inter, Segoe UI, sans-serif",
            labelFontSize=11,
            titleFontSize=11,
            titlePadding=10,
        )
        .configure_legend(
            labelColor=PALETTE["text_secondary"],
            titleColor=PALETTE["text_primary"],
            labelFont="Inter, Segoe UI, sans-serif",
            titleFont="Inter, Segoe UI, sans-serif",
        )
        .configure_title(
            color=PALETTE["text_primary"],
            font="Inter, Segoe UI, sans-serif",
            fontSize=13,
            fontWeight=600,
        )
    )
