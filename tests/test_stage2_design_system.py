"""Stage 2 tests: Design system tokens, SVG icons, formatting helpers, badges & buttons."""

from __future__ import annotations

from pathlib import Path

from sentinelai.schemas import FailureDomain
from sentinelai.ui.components.formatting import (
    format_bytes,
    format_duration,
    format_id_pills,
    format_timestamp,
    humanize_domain,
    humanize_runtime_mode,
    humanize_status,
)
from sentinelai.ui.components.icons import AVAILABLE_ICONS, svg_icon
from sentinelai.ui.components.status_badge import (
    approval_status_badge,
    diagnosis_status_badge,
    outcome_badge,
    severity_badge,
    status_badge,
    status_badge_html,
    verdict_badge,
)


def test_all_svg_icons_render_safe_inline_markup() -> None:
    assert len(AVAILABLE_ICONS) >= 20
    for name in AVAILABLE_ICONS:
        markup = svg_icon(name, size=16)
        assert markup.startswith("<svg ")
        assert 'aria-hidden="true"' in markup
        assert "</svg>" in markup
    # Unknown icon falls back gracefully without crashing
    fallback = svg_icon("nonexistent_icon_xyz")
    assert fallback.startswith("<svg ")
    # Color attribute is HTML-escaped
    escaped = svg_icon("shield", color='red" onload="alert(1)')
    assert 'onload="alert(1)"' not in escaped
    assert "&quot;" in escaped


def test_formatting_helpers_humanize_all_values_safely() -> None:
    assert format_timestamp("2026-12-28T20:27:01.665341+00:00") == "Dec 28, 2026 · 20:27 UTC"
    assert format_timestamp("2026-12-29T00:05:00Z") == "Dec 29, 2026 · 00:05 UTC"
    assert format_timestamp(None) == "Unavailable"
    assert format_timestamp("") == "Unavailable"

    # All 12 failure domains produce readable non-snake-case labels
    for domain in FailureDomain:
        label = humanize_domain(domain.value)
        assert "_" not in label
        assert len(label) >= 3

    assert humanize_status("awaiting_approval") == "Awaiting Approval"
    assert humanize_status("false_positive") == "False Positive"
    assert humanize_runtime_mode("deterministic_test_mode") == "Deterministic Test Mode"
    assert humanize_runtime_mode("live_llm") == "Live Gemini Inference"

    assert format_bytes(512) == "512 B"
    assert format_bytes(2048) == "2 KB"
    assert format_bytes(2097152) == "2 MB"
    assert format_bytes(None) == "Unavailable"

    assert format_duration(0.265) == "0.27s"
    assert format_duration(15.0) == "15s"
    assert format_duration(60.0) == "1m"
    assert format_duration(95.0) == "1m 35s"
    assert format_duration(None) == "Unavailable"

    pills = format_id_pills(["EVD-1", "<script>x</script>"], variant="green")
    assert "EVD-1" in pills
    assert "<script>" not in pills
    assert "&lt;script&gt;" in pills
    assert "sentinel-pill-neutral" in format_id_pills([], empty_label="None")


def test_status_badges_render_svg_icons_and_escape_labels() -> None:
    for rendered in (
        severity_badge("SEV1"),
        outcome_badge("VERIFIED"),
        status_badge("awaiting_approval"),
        verdict_badge("genuine_incident"),
        diagnosis_status_badge("confirmed"),
        approval_status_badge("pending"),
        status_badge_html("<img src=x>", variant="red", icon="alert_triangle"),
        status_badge_html("Legacy glyph", variant="green", icon="✓"),
    ):
        assert "<svg " in rendered
        assert "sentinel-badge-" in rendered
    assert "<img src=x>" not in status_badge_html("<img src=x>", variant="red", icon="alert_triangle")


def test_stage2_stylesheet_chrome_buttons_and_tokens() -> None:
    css_path = Path(__file__).resolve().parent.parent / "sentinelai" / "ui" / "styles" / "styles.css"
    css = css_path.read_text(encoding="utf-8")
    # Preserve all tested baseline tokens & sidebar groups
    for token in (
        "#0B1120",
        "#101827",
        "#151F30",
        "#1B293B",
        "#29364B",
        "#F8FAFC",
        "#94A3B8",
        "#34D399",
        "#60A5FA",
        "#FBBF24",
        "#F87171",
        "WORKSPACE",
        "GOVERNANCE",
        "INSIGHTS",
        "SYSTEM",
    ):
        assert token in css
    # Stage 2 upgrades present
    for rule in (
        "[data-testid=\"stAppDeployButton\"]",
        "[data-testid=\"stMainMenu\"]",
        "sentinel-hero-header",
        "sentinel-gov-strip",
        "sentinel-kpi-icon",
        "sentinel-section-marker",
        "stBaseButton-primary",
        "stDownloadButton",
        "tabular-nums",
        "h1 code",
    ):
        assert rule in css
