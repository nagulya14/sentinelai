"""HTML-escaped semantic status badges with crisp inline Lucide SVG icons."""

from __future__ import annotations

import html

from sentinelai.ui.components.icons import AVAILABLE_ICONS, svg_icon

_ICON_SET = set(AVAILABLE_ICONS)

# Backward-compatible map from legacy Unicode glyphs used in existing pages to Lucide names.
_GLYPH_TO_SVG: dict[str, str] = {
    "●": "activity",
    "◈": "cpu",
    "✓": "check_circle",
    "▲": "alert_triangle",
    "⚑": "shield",
    "○": "info",
    "⬡": "layers",
    "◎": "compass",
    "◐": "clock",
    "✕": "x_circle",
    "?": "help_circle",
    "⚠": "alert_triangle",
    "⊘": "x_circle",
    "◆": "flag",
    "◉": "radio",
    "◇": "info",
    "↻": "clock",
    "⚡": "zap",
    "◷": "clock",
    "▤": "bar_chart",
}


def status_badge_html(label: str, variant: str = "neutral", icon: str = "") -> str:
    """Return safe single-line HTML for a compact semantic pill badge."""
    allowed = {"green", "blue", "amber", "red", "neutral"}
    v = variant if variant in allowed else "neutral"
    safe_label = html.escape(str(label))
    icon_markup = ""
    if icon:
        if icon in _ICON_SET:
            icon_markup = f"{svg_icon(icon, size=12)} "
        elif icon in _GLYPH_TO_SVG:
            icon_markup = f"{svg_icon(_GLYPH_TO_SVG[icon], size=12)} "
        else:
            icon_markup = f"{html.escape(icon)} "
    return f'<span class="sentinel-badge sentinel-badge-{v}">{icon_markup}{safe_label}</span>'


def severity_badge(severity: str) -> str:
    """Map severity string to plain-English semantic pill badge HTML."""
    s = str(severity or "unknown").upper()
    mapping = {
        "SEV1": ("red", "alert_triangle", "Critical (SEV1)"),
        "CRITICAL": ("red", "alert_triangle", "Critical (SEV1)"),
        "SEV2": ("amber", "flag", "High (SEV2)"),
        "HIGH": ("amber", "flag", "High (SEV2)"),
        "SEV3": ("blue", "activity", "Medium (SEV3)"),
        "MEDIUM": ("blue", "activity", "Medium (SEV3)"),
        "SEV4": ("neutral", "info", "Low (SEV4)"),
        "LOW": ("neutral", "info", "Low (SEV4)"),
        "INFO": ("neutral", "info", "Informational"),
    }
    variant, icon_name, label = mapping.get(s, ("neutral", "info", s))
    return status_badge_html(label, variant=variant, icon=icon_name)


def outcome_badge(outcome: str) -> str:
    """Map Evidence Auditor outcome string to plain-English semantic badge HTML."""
    o = str(outcome or "INCONCLUSIVE").upper()
    mapping = {
        "VERIFIED": ("green", "check_circle", "Verified by Evidence"),
        "PARTIALLY_SUPPORTED": ("amber", "clock", "Partially Supported"),
        "UNSUPPORTED": ("red", "x_circle", "Not Supported"),
        "CONTRADICTED": ("red", "alert_triangle", "Contradicted"),
        "INCONCLUSIVE": ("neutral", "help_circle", "Could Not Confirm"),
    }
    variant, icon_name, label = mapping.get(o, ("neutral", "help_circle", o.replace("_", " ").title()))
    return status_badge_html(label, variant=variant, icon=icon_name)


def status_badge(status: str) -> str:
    """Map investigation/incident lifecycle status to plain-English semantic badge HTML."""
    s = str(status or "unknown").lower()
    mapping = {
        "completed": ("green", "check_circle", "Completed"),
        "approved": ("green", "check_circle", "Approved"),
        "awaiting_approval": ("amber", "shield", "Waiting for Approval"),
        "pending": ("amber", "clock", "Pending"),
        "investigating": ("blue", "compass", "Investigating"),
        "detecting": ("blue", "search", "Checking Signal"),
        "diagnosing": ("blue", "activity", "Analyzing Cause"),
        "received": ("blue", "inbox", "Ready to Investigate"),
        "ingested": ("blue", "inbox", "Ready to Investigate"),
        "false_positive": ("neutral", "x_circle", "False Alarm"),
        "inconclusive": ("amber", "help_circle", "Cause Not Confirmed"),
        "rejected": ("red", "x_circle", "Rejected"),
        "failed": ("red", "alert_triangle", "Error"),
        "further_investigation_requested": ("amber", "clock", "More Info Needed"),
    }
    variant, icon_name, label = mapping.get(s, ("neutral", "info", s.replace("_", " ").title()))
    return status_badge_html(label, variant=variant, icon=icon_name)


def verdict_badge(verdict: str) -> str:
    """Map detection verdict to plain-English semantic badge HTML."""
    v = str(verdict or "unknown").lower()
    mapping = {
        "genuine_incident": ("red", "alert_triangle", "Real Problem Detected"),
        "false_alarm": ("green", "x_circle", "False Alarm"),
        "inconclusive": ("amber", "help_circle", "Needs More Info"),
        "pending": ("neutral", "clock", "Not Checked Yet"),
    }
    variant, icon_name, label = mapping.get(v, ("neutral", "info", v.replace("_", " ").title()))
    return status_badge_html(label, variant=variant, icon=icon_name)


def diagnosis_status_badge(diag_status: str) -> str:
    """Map diagnosis certainty status (confirmed / probable / inconclusive)."""
    d = str(diag_status or "inconclusive").lower()
    mapping = {
        "confirmed": ("green", "check_circle", "Confirmed Cause"),
        "probable": ("blue", "clock", "Likely (Not Confirmed)"),
        "inconclusive": ("amber", "help_circle", "Cause Not Confirmed"),
        "unknown": ("neutral", "help_circle", "Cause Not Confirmed"),
    }
    variant, icon_name, label = mapping.get(d, ("neutral", "help_circle", "Cause Not Confirmed"))
    return status_badge_html(label, variant=variant, icon=icon_name)


def approval_status_badge(approval_status: str) -> str:
    """Map human approval package status to plain-English semantic badge HTML."""
    a = str(approval_status or "pending").lower()
    mapping = {
        "approved": ("green", "check_circle", "Approved by Human"),
        "approve": ("green", "check_circle", "Approved by Human"),
        "pending": ("amber", "shield", "Waiting for Decision"),
        "rejected": ("red", "x_circle", "Rejected by Human"),
        "reject": ("red", "x_circle", "Rejected by Human"),
        "request_further_investigation": ("blue", "clock", "More Info Requested"),
        "further_investigation_requested": ("blue", "clock", "More Info Requested"),
    }
    variant, icon_name, label = mapping.get(a, ("neutral", "info", a.replace("_", " ").title()))
    return status_badge_html(label, variant=variant, icon=icon_name)
