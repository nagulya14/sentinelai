"""Presentation-layer formatting helpers for clean enterprise SaaS copy."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any, Sequence

_DOMAIN_LABELS: dict[str, str] = {
    "data_pipeline_failure": "Data Pipeline Failure",
    "schema_data_contract_change": "Schema & Data Contract",
    "sql_transformation_error": "SQL & Transformation",
    "gcp_degradation_misconfig": "GCP Degradation / Config",
    "auth_permission_failure": "Auth & Permissions",
    "connectivity_problem": "Network Connectivity",
    "infra_config_change": "Infra / Config Change",
    "api_failure_rate_limit": "API Failure / Rate Limit",
    "dependency_issue": "Dependency Issue",
    "data_quality_problem": "Data Quality",
    "application_code_defect": "Application Defect",
    "unknown": "Unknown Domain",
}

_STATUS_LABELS: dict[str, str] = {
    "received": "Received",
    "ingested": "Ingested",
    "detecting": "Detecting",
    "investigating": "Investigating",
    "diagnosing": "Diagnosing",
    "auditing": "Auditing",
    "remediating": "Remediation Review",
    "awaiting_approval": "Awaiting Approval",
    "completed": "Completed",
    "approved": "Approved",
    "approve": "Approved",
    "rejected": "Rejected",
    "reject": "Rejected",
    "pending": "Pending",
    "false_positive": "False Positive",
    "false_alarm": "False Alarm",
    "genuine_incident": "Genuine Incident",
    "inconclusive": "Inconclusive",
    "further_investigation_requested": "More Info Requested",
    "request_further_investigation": "More Info Requested",
    "failed": "Failed",
    "confirmed": "Confirmed",
    "probable": "Probable",
    "verified": "Verified",
    "partially_supported": "Partially Supported",
    "unsupported": "Unsupported",
    "contradicted": "Contradicted",
    "unknown": "Unknown",
}

_RUNTIME_LABELS: dict[str, str] = {
    "deterministic_test_mode": "Deterministic Test Mode",
    "live_llm": "Live Gemini Inference",
    "auto": "Auto Mode",
    "unavailable": "Unavailable",
}


def format_timestamp(value: Any, *, include_utc: bool = True) -> str:
    """Format ISO-8601 timestamp into readable UTC text (e.g. 'Dec 28, 2026 · 20:27 UTC')."""
    if value is None or str(value).strip() == "":
        return "Unavailable"
    raw = str(value).strip()
    try:
        normalized = raw.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc)
        month = dt.strftime("%b")
        day = dt.day
        year = dt.year
        hhmm = dt.strftime("%H:%M")
        suffix = " UTC" if include_utc else ""
        return f"{month} {day}, {year} · {hhmm}{suffix}"
    except ValueError:
        return raw[:19].replace("T", " ")


def humanize_domain(domain: Any) -> str:
    """Return human-readable label for a SentinelAI FailureDomain key."""
    if domain is None or str(domain).strip() == "":
        return "Pending"
    key = str(domain).strip().lower()
    if key in _DOMAIN_LABELS:
        return _DOMAIN_LABELS[key]
    return key.replace("_", " ").title()


def humanize_status(status: Any) -> str:
    """Return human-readable label for an incident, audit, verdict, or approval status."""
    if status is None or str(status).strip() == "":
        return "Unknown"
    key = str(status).strip().lower()
    if key in _STATUS_LABELS:
        return _STATUS_LABELS[key]
    return key.replace("_", " ").title()


def humanize_runtime_mode(mode: Any) -> str:
    """Return human-readable label for SentinelAI runtime mode."""
    if mode is None or str(mode).strip() == "":
        return "Unknown"
    key = str(mode).strip().lower()
    if key in _RUNTIME_LABELS:
        return _RUNTIME_LABELS[key]
    return str(mode).replace("_", " ").title()


def format_bytes(num_bytes: Any) -> str:
    """Format raw byte counts into compact human units (e.g. 2097152 -> '2 MB')."""
    if num_bytes is None:
        return "Unavailable"
    try:
        size = float(num_bytes)
    except (TypeError, ValueError):
        return str(num_bytes)
    if size < 0:
        return str(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            if unit == "B" or size.is_integer():
                return f"{int(size)} {unit}"
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} GB"


def format_duration(seconds: Any) -> str:
    """Format seconds into readable duration text (e.g. 0.265 -> '0.27s', 60.0 -> '60s')."""
    if seconds is None:
        return "Unavailable"
    try:
        sec = float(seconds)
    except (TypeError, ValueError):
        return str(seconds)
    if sec < 0:
        return str(seconds)
    if sec >= 60 and sec % 60 == 0:
        return f"{int(sec // 60)}m"
    if sec >= 60:
        mins = int(sec // 60)
        rem = int(round(sec % 60))
        return f"{mins}m {rem}s"
    if sec.is_integer():
        return f"{int(sec)}s"
    return f"{sec:.2f}s"


def format_id_pills(
    ids: Sequence[Any],
    *,
    variant: str = "green",
    empty_label: str = "None",
) -> str:
    """Render sequence of IDs/tags as clean HTML pill chips (HTML-escaped)."""
    allowed = {"green", "blue", "amber", "red", "neutral"}
    v = variant if variant in allowed else "neutral"
    cleaned = [str(item).strip() for item in ids if str(item).strip()]
    if not cleaned:
        return f'<span class="sentinel-pill sentinel-pill-neutral">{html.escape(empty_label)}</span>'
    return "".join(
        f'<span class="sentinel-pill sentinel-pill-{v}">{html.escape(item)}</span>'
        for item in cleaned
    )
