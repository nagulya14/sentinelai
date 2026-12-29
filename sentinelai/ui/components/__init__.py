"""Reusable presentation components for SentinelAI's dark enterprise SRE dashboard."""

from __future__ import annotations

from sentinelai.ui.components.approval_panel import render_approval_panel
from sentinelai.ui.components.empty_state import render_empty_state
from sentinelai.ui.components.error_state import render_error_state
from sentinelai.ui.components.evidence_card import render_evidence_card
from sentinelai.ui.components.formatting import (
    format_bytes,
    format_duration,
    format_id_pills,
    format_timestamp,
    humanize_domain,
    humanize_runtime_mode,
    humanize_status,
)
from sentinelai.ui.components.header import (
    render_glossary_drawer,
    render_guided_journey,
    render_page_header,
    render_section_title,
    render_technical_details,
)
from sentinelai.ui.components.hypothesis_table import render_hypotheses
from sentinelai.ui.components.icons import AVAILABLE_ICONS, svg_icon
from sentinelai.ui.components.incident_card import render_incident_card
from sentinelai.ui.components.loading_state import render_loading_notice
from sentinelai.ui.components.metric_card import render_kpi_row, render_metric_card
from sentinelai.ui.components.plain_language import (
    JOURNEY_STEPS,
    PLAIN_GLOSSARY,
    clean_source_references,
    dedupe_counted_items,
    detect_data_origin,
    format_sync_freshness,
    is_sre_mode,
    plain_approval_status,
    plain_audit_outcome,
    plain_diagnosis_status,
    plain_domain,
    plain_next_action,
    plain_severity,
    plain_source_name,
    plain_status,
    plain_verdict,
    summarize_connector_health,
)
from sentinelai.ui.components.sidebar import NAV_LABELS, NAV_SECTIONS, render_sidebar
from sentinelai.ui.components.status_badge import (
    approval_status_badge,
    diagnosis_status_badge,
    outcome_badge,
    severity_badge,
    status_badge,
    status_badge_html,
    verdict_badge,
)
from sentinelai.ui.components.timeline import render_timeline

__all__ = [
    "AVAILABLE_ICONS",
    "JOURNEY_STEPS",
    "NAV_LABELS",
    "NAV_SECTIONS",
    "PLAIN_GLOSSARY",
    "approval_status_badge",
    "clean_source_references",
    "dedupe_counted_items",
    "diagnosis_status_badge",
    "detect_data_origin",
    "format_bytes",
    "format_duration",
    "format_id_pills",
    "format_sync_freshness",
    "format_timestamp",
    "humanize_domain",
    "humanize_runtime_mode",
    "humanize_status",
    "is_sre_mode",
    "outcome_badge",
    "plain_approval_status",
    "plain_audit_outcome",
    "plain_diagnosis_status",
    "plain_domain",
    "plain_next_action",
    "plain_severity",
    "plain_source_name",
    "plain_status",
    "plain_verdict",
    "render_approval_panel",
    "render_empty_state",
    "render_error_state",
    "render_evidence_card",
    "render_glossary_drawer",
    "render_guided_journey",
    "render_hypotheses",
    "render_incident_card",
    "render_kpi_row",
    "render_loading_notice",
    "render_metric_card",
    "render_page_header",
    "render_section_title",
    "render_sidebar",
    "render_technical_details",
    "render_timeline",
    "severity_badge",
    "status_badge",
    "status_badge_html",
    "summarize_connector_health",
    "svg_icon",
    "verdict_badge",
]
