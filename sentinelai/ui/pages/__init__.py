"""Page renderers for the SentinelAI dark enterprise SRE dashboard."""

from __future__ import annotations

from sentinelai.ui.pages.approval_center import render_approval_center
from sentinelai.ui.pages.configuration import render_configuration
from sentinelai.ui.pages.insights_usage import render_evaluation_and_usage
from sentinelai.ui.pages.evidence_auditor import render_evidence_intelligence
from sentinelai.ui.pages.evidence_graph import render_evidence_graph
from sentinelai.ui.pages.history import render_investigation_history
from sentinelai.ui.pages.incident_explorer import render_incident_explorer
from sentinelai.ui.pages.investigation import render_investigation_workspace
from sentinelai.ui.pages.overview import render_command_center
from sentinelai.ui.pages.remediation import render_remediation_review

__all__ = [
    "render_approval_center",
    "render_command_center",
    "render_configuration",
    "render_evaluation_and_usage",
    "render_evidence_graph",
    "render_evidence_intelligence",
    "render_incident_explorer",
    "render_investigation_history",
    "render_investigation_workspace",
    "render_remediation_review",
]
