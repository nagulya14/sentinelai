"""Plain-English presentation helpers for SentinelAI.

Translates technical internal codes into language understandable by beginners,
non-technical stakeholders, engineers, and hackathon judges without removing
technical identifiers or modifying backend schemas.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional, Sequence

from sentinelai.ui.components.formatting import format_timestamp, humanize_domain

_VERDICT_MAP: dict[str, str] = {
    "genuine_incident": "Real Problem Detected",
    "false_alarm": "False Alarm",
    "inconclusive": "Needs More Information",
    "pending": "Not Checked Yet",
    "unknown": "Not Checked Yet",
}

_SEVERITY_MAP: dict[str, str] = {
    "SEV1": "Critical (SEV1)",
    "CRITICAL": "Critical (SEV1)",
    "SEV2": "High (SEV2)",
    "HIGH": "High (SEV2)",
    "SEV3": "Medium (SEV3)",
    "MEDIUM": "Medium (SEV3)",
    "SEV4": "Low (SEV4)",
    "LOW": "Low (SEV4)",
    "INFO": "Informational",
    "PENDING": "Not Rated Yet",
    "UNKNOWN": "Not Rated Yet",
}

_DIAGNOSIS_MAP: dict[str, str] = {
    "confirmed": "Confirmed Cause",
    "probable": "Likely Cause (Not Confirmed)",
    "inconclusive": "Cause Not Confirmed",
    "unknown": "Cause Not Confirmed",
    "pending": "Not Diagnosed Yet",
}

_AUDIT_OUTCOME_MAP: dict[str, str] = {
    "VERIFIED": "Verified by Evidence",
    "PARTIALLY_SUPPORTED": "Partially Supported",
    "UNSUPPORTED": "Not Supported by Evidence",
    "CONTRADICTED": "Contradicted by Evidence",
    "INCONCLUSIVE": "Could Not Confirm",
}

_STATUS_MAP: dict[str, str] = {
    "received": "Saved — Ready to Investigate",
    "ingested": "Saved — Ready to Investigate",
    "detecting": "Checking Signal",
    "investigating": "Investigating Clues",
    "diagnosing": "Analyzing Cause",
    "auditing": "Verifying Evidence",
    "remediating": "Drafting Suggested Fix",
    "awaiting_approval": "Waiting for Human Approval",
    "completed": "Completed",
    "approved": "Approved by Human",
    "approve": "Approved by Human",
    "rejected": "Rejected by Human",
    "reject": "Rejected by Human",
    "pending": "Pending",
    "false_positive": "False Alarm",
    "false_alarm": "False Alarm",
    "genuine_incident": "Real Problem Detected",
    "inconclusive": "Cause Not Confirmed",
    "further_investigation_requested": "More Information Requested",
    "request_further_investigation": "More Information Requested",
    "failed": "Investigation Error",
}

_APPROVAL_MAP: dict[str, str] = {
    "pending": "Waiting for Decision",
    "approved": "Approved by Human",
    "approve": "Approved by Human",
    "rejected": "Rejected by Human",
    "reject": "Rejected by Human",
    "request_further_investigation": "More Information Requested",
    "further_investigation_requested": "More Information Requested",
}


def plain_verdict(verdict: Any) -> str:
    """Plain-English label for a detection verdict."""
    key = str(verdict or "pending").strip().lower()
    return _VERDICT_MAP.get(key, key.replace("_", " ").title())


def plain_severity(severity: Any) -> str:
    """Plain-English severity label while preserving SEV level for engineers."""
    key = str(severity or "pending").strip().upper()
    return _SEVERITY_MAP.get(key, key)


def plain_diagnosis_status(status: Any) -> str:
    """Plain-English diagnosis certainty label (never presents unconfirmed as confirmed)."""
    key = str(status or "inconclusive").strip().lower()
    return _DIAGNOSIS_MAP.get(key, "Cause Not Confirmed")


def plain_domain(domain: Any) -> str:
    """Plain-English problem category label."""
    key = str(domain or "").strip().lower()
    if not key or key == "pending":
        return "Category Not Assigned"
    if key == "unknown":
        return "Problem Category Unknown"
    return humanize_domain(key)


def plain_audit_outcome(outcome: Any) -> str:
    """Plain-English label for an independent evidence-verification outcome."""
    key = str(outcome or "INCONCLUSIVE").strip().upper()
    return _AUDIT_OUTCOME_MAP.get(key, key.replace("_", " ").title())


def plain_status(status: Any) -> str:
    """Plain-English incident or investigation lifecycle status."""
    key = str(status or "unknown").strip().lower()
    return _STATUS_MAP.get(key, key.replace("_", " ").title())


def plain_approval_status(status: Any) -> str:
    """Plain-English human approval status."""
    key = str(status or "pending").strip().lower()
    return _APPROVAL_MAP.get(key, key.replace("_", " ").title())


def plain_next_action(
    status: Any,
    *,
    has_investigation: bool = False,
    has_package: bool = False,
) -> str:
    """Return a clear, single-phrase next recommended user action."""
    s = str(status or "").strip().lower()
    if s in {"received", "ingested"} or (not has_investigation and s not in {"false_positive", "approved", "rejected"}):
        return "Run read-only investigation"
    if s == "awaiting_approval" or (has_package and s not in {"approved", "rejected", "further_investigation_requested"}):
        return "Review findings & approve or reject"
    if s == "false_positive":
        return "No action needed (False Alarm)"
    if s == "inconclusive":
        return "Inspect why cause is unconfirmed"
    if s == "further_investigation_requested":
        return "Collect requested information & re-check"
    if s in {"approved", "rejected"}:
        return "Review recorded human decision"
    if s == "failed":
        return "Review error details & retry"
    if s == "completed":
        return "Review completed investigation"
    return "Open workspace for details"


def detect_data_origin(
    runtime_mode: Any,
    title: str = "",
    evidence_items: Optional[Sequence[dict[str, Any]]] = None,
) -> tuple[str, str]:
    """Classify clearly whether data is Demo / Sample Data or Operational Data.

    Returns (label, badge_variant).
    """
    mode = str(runtime_mode or "").lower()
    if "deterministic" in mode or "test" in mode:
        return ("Demo / Sample Data", "amber")
    if "synthetic" in str(title or "").lower() or "demo" in str(title or "").lower():
        return ("Demo / Sample Data", "amber")
    if evidence_items:
        for ev in evidence_items:
            meta = ev.get("metadata") or {}
            prov = str(meta.get("evidence_provenance", "")).lower()
            if "synthetic" in prov or "fixture" in prov or "demo" in prov:
                return ("Demo / Sample Data", "amber")
    return ("Operational Data", "green")


def format_sync_freshness(
    last_sync_utc: Optional[datetime],
    *,
    age_seconds: Optional[float] = None,
    stale_after_seconds: float = 60.0,
) -> tuple[str, bool]:
    """Format the real last-sync UTC timestamp and flag stale data honestly.

    Returns (display_text, is_stale). Never invents a timestamp if none exists.
    """
    if last_sync_utc is None:
        return ("Not synced yet", True)
    if age_seconds is None:
        now = datetime.now(timezone.utc)
        dt = last_sync_utc if last_sync_utc.tzinfo else last_sync_utc.replace(tzinfo=timezone.utc)
        age_seconds = max(0.0, (now - dt).total_seconds())
    ts_str = format_timestamp(last_sync_utc.isoformat())
    if age_seconds > stale_after_seconds:
        mins = int(age_seconds // 60)
        ago = f"{mins}m ago" if mins >= 1 else f"{int(age_seconds)}s ago"
        return (f"{ts_str} (Stale · {ago})", True)
    if age_seconds < 2.0:
        return (f"{ts_str} (Just now)", False)
    return (f"{ts_str} ({int(age_seconds)}s ago)", False)


def summarize_connector_health(cfg: Optional[dict[str, Any]]) -> tuple[int, int, list[str]]:
    """Summarize real read-only source readiness strictly from /health config flags.

    Returns (ready_count, total_count, unavailable_labels).
    """
    if not isinstance(cfg, dict):
        return (0, 7, ["Backend configuration unavailable"])

    sources: list[tuple[str, bool]] = [
        ("Uploaded Files", True),
        ("Application Logs", True),
        ("Config & Infra Snapshots", True),
        ("Read-Only SQLite DB", True),
        ("GitHub API", bool(cfg.get("github_token_configured"))),
        ("Google Cloud Live", bool(cfg.get("gcp_project_configured"))),
        ("REST API Reader", True),
    ]
    ready = sum(1 for _name, ok in sources if ok)
    unavailable = [name for name, ok in sources if not ok]
    return (ready, len(sources), unavailable)


def dedupe_counted_items(items: Sequence[str]) -> list[str]:
    """Deduplicate strings while preserving first-seen order and appending (×N) counts."""
    counts: dict[str, int] = {}
    for raw in items:
        text = str(raw or "").strip()
        if not text:
            continue
        counts[text] = counts.get(text, 0) + 1
    return [f"{text} (×{cnt})" if cnt > 1 else text for text, cnt in counts.items()]


# Ordered 8-step guided journey mapped to canonical NAV_SECTIONS keys.
JOURNEY_STEPS: list[tuple[int, str, str]] = [
    (1, "Home", "Overview"),
    (2, "Report / Pick", "Incident Intake"),
    (3, "Story", "Investigation Center"),
    (4, "Clue Map", "Evidence Graph"),
    (5, "Fact-Check", "Evidence Auditor"),
    (6, "Suggested Fix", "Remediation Recommendations"),
    (7, "Approval", "Human Approval Center"),
    (8, "Records", "History & Audit Trail"),
]

# Plain-English glossary shown on demand (never assumes SRE background).
PLAIN_GLOSSARY: list[tuple[str, str]] = [
    (
        "Incident",
        "A reported problem or unusual alert in a software system, such as a failed job, slowdown, or error spike.",
    ),
    (
        "Severity (Critical / High / Medium / Low)",
        "How urgent the problem is. Critical (SEV1) means severe impact right now; High (SEV2) needs prompt attention.",
    ),
    (
        "Hypothesis (Possible Cause)",
        "An educated guess about what might have caused the problem. A hypothesis is NOT treated as a confirmed fact.",
    ),
    (
        "Evidence (Clues)",
        "Real saved records (logs, files, database snapshots, or alerts) that SentinelAI reads without changing anything.",
    ),
    (
        "Clue Map (Evidence Graph)",
        "A visual summary showing how the problem, possible causes, clues, missing sources, and affected systems connect.",
    ),
    (
        "Fact-Check (Evidence Verification)",
        "An independent rule-based check confirming whether each claim points to real saved clues instead of AI guesswork.",
    ),
    (
        "Suggested Fix (Remediation)",
        "Written advice for a human engineer to consider. SentinelAI NEVER runs commands or applies fixes automatically.",
    ),
    (
        "Human Approval",
        "Your recorded decision (Approve, Reject, or Ask for More Info). Approving saves a record only — it never executes changes.",
    ),
    (
        "Demo Mode vs. Operational Data",
        "Demo / Sample Data uses offline test logic with no live AI billing. Operational Data uses live configured services.",
    ),
    (
        "REST Polling vs. Live Streaming",
        "This dashboard refreshes via on-demand REST requests (with a 15s cache), NOT continuous live push streaming.",
    ),
]


def plain_source_name(raw: Any) -> str:
    """Convert raw connector/source identifiers into plain-English labels."""
    text = str(raw or "").strip()
    if not text:
        return "Unavailable source"
    low = text.lower()
    mapping = {
        "gcp:cloud_logging": "Google Cloud logs",
        "gcp:cloud_monitoring": "Google Cloud metrics",
        "gcp_readonly": "Google Cloud read-only data",
        "gcp": "Google Cloud",
        "github:api": "GitHub API",
        "git_github": "Git / GitHub history",
        "rest:api": "External REST API",
        "rest_api": "External REST API",
        "sql:readonly": "SQLite database",
        "sql_readonly": "SQLite database",
        "application_logs": "Application logs",
        "config_infra": "Config & infrastructure snapshots",
        "uploaded_file": "Uploaded files",
    }
    if low in mapping:
        return mapping[low]
    if low.startswith("gcp:"):
        return "Google Cloud " + low.split(":", 1)[1].replace("_", " ")
    if low.startswith("github:"):
        return "GitHub " + low.split(":", 1)[1].replace("_", " ")
    return text.replace("_", " ").replace(":", " — ")


def clean_source_references(text: Any) -> str:
    """Replace raw connector identifiers inside prose sentences with plain English."""
    cleaned = str(text or "")
    replacements = (
        ("gcp:cloud_logging", "Google Cloud logs"),
        ("gcp:cloud_monitoring", "Google Cloud metrics"),
        ("gcp_readonly", "Google Cloud read-only data"),
        ("github:api", "GitHub API"),
        ("rest:api", "External REST API"),
        ("sql:readonly", "SQLite database"),
    )
    for raw, friendly in replacements:
        cleaned = cleaned.replace(raw, friendly)
    return cleaned


def is_sre_mode() -> bool:
    """Return True when the user enabled 'Show technical details by default (SRE Mode)'."""
    try:
        import streamlit as st

        return bool(st.session_state.get("sre_mode_enabled", False))
    except Exception:
        return False
