"""Reusable calm page headers, 8-step guided journey rail, glossary & progressive disclosure."""

from __future__ import annotations

import html
from typing import Any, Optional, Sequence

import streamlit as st

from sentinelai.ui.components.icons import svg_icon
from sentinelai.ui.components.plain_language import (
    JOURNEY_STEPS,
    PLAIN_GLOSSARY,
    is_sre_mode,
)


def render_guided_journey(current_step: int) -> None:
    """Render a compact single-row 8-step journey rail showing where the user is."""
    pills: list[str] = []
    for num, label, _route in JOURNEY_STEPS:
        if num < current_step:
            cls = "sentinel-journey-pill sentinel-journey-done"
            prefix = f"✓ {num}."
        elif num == current_step:
            cls = "sentinel-journey-pill sentinel-journey-current"
            prefix = f"{num}."
        else:
            cls = "sentinel-journey-pill"
            prefix = f"{num}."
        pills.append(
            f'<span class="{cls}">{html.escape(prefix)} {html.escape(label)}</span>'
        )
    st.markdown(
        f'<div class="sentinel-journey-rail" aria-label="Guided 8-step workflow">'
        f'{"".join(pills)}'
        f'</div>',
        unsafe_allow_html=True,
    )


def render_glossary_drawer(*, expanded: bool = False) -> None:
    """Render an on-demand plain-English glossary explaining core platform terms."""
    with st.expander("Need help with terms? (Plain-English Glossary)", expanded=expanded):
        cards = "".join(
            f'<div class="sentinel-glossary-item">'
            f'<div class="sentinel-glossary-term">{html.escape(term)}</div>'
            f'<div class="sentinel-glossary-def">{html.escape(definition)}</div>'
            f'</div>'
            for term, definition in PLAIN_GLOSSARY
        )
        st.markdown(f'<div class="sentinel-glossary-grid">{cards}</div>', unsafe_allow_html=True)


def render_technical_details(label: str, *, expanded: Optional[bool] = None) -> Any:
    """Progressive-disclosure container that collapses for beginners and expands in SRE Mode."""
    should_expand = is_sre_mode() if expanded is None else expanded
    return st.expander(label, expanded=should_expand)


def render_page_header(
    title: str,
    subtitle: str,
    *,
    badges: Optional[Sequence[str]] = None,
    advisory_banner: bool = False,
    step_number: Optional[int] = None,
    why_it_matters: str = "",
    show_glossary: bool = False,
) -> None:
    """Render calm enterprise header, optional 8-step journey rail, and opt-in safety strip."""
    if step_number is not None:
        render_guided_journey(step_number)

    badge_list = list(badges or [])
    if not advisory_banner:
        lock_svg = svg_icon("lock", size=11, color="#94A3B8")
        badge_list.append(
            f'<span class="sentinel-badge sentinel-badge-neutral">{lock_svg} Read-Only · Advisory</span>'
        )
    badges_html = f'<div class="sentinel-header-badges">{"".join(badge_list)}</div>' if badge_list else ""

    step_eyebrow = (
        f'<div class="sentinel-header-eyebrow">Step {step_number} of {len(JOURNEY_STEPS)}</div>'
        if step_number is not None
        else ""
    )
    why_html = (
        f'<p class="sentinel-page-why">{html.escape(why_it_matters)}</p>'
        if why_it_matters
        else ""
    )
    st.markdown(
        f'<div class="sentinel-hero-header">'
        f'<div>{step_eyebrow}<h1 class="sentinel-page-title">{html.escape(title)}</h1>'
        f'<p class="sentinel-page-subtitle">{html.escape(subtitle)}</p>{why_html}</div>'
        f"{badges_html}"
        f"</div>",
        unsafe_allow_html=True,
    )

    if advisory_banner:
        shield = svg_icon("shield", size=13, color="#FBBF24")
        st.markdown(
            f'<div class="sentinel-gov-strip">'
            f'<span class="sentinel-gov-tag">{shield} Safe Mode (Read-Only)</span>'
            f'<span class="sentinel-gov-sep">•</span>'
            f'<span class="sentinel-gov-text">SentinelAI only reads clues and suggests fixes — it never modifies your systems</span>'
            f'<span class="sentinel-gov-sep">•</span>'
            f'<span class="sentinel-gov-text">A human always makes the final call</span>'
            f"</div>",
            unsafe_allow_html=True,
        )

    if show_glossary:
        render_glossary_drawer(expanded=False)


def render_section_title(title: str) -> None:
    """Render a compact dark-theme section heading with subtle accent marker."""
    st.markdown(
        f'<div class="sentinel-section-title">'
        f'<span class="sentinel-section-marker"></span>'
        f"{html.escape(title)}"
        f"</div>",
        unsafe_allow_html=True,
    )
