"""SentinelAI — Dark Enterprise SRE Incident Intelligence Dashboard (Streamlit).

Architecture rule: This UI is strictly a presentation layer communicating exclusively
with the FastAPI backend through SentinelApiClient. It never imports storage,
orchestrator, approval service, connectors, agents, or LLM providers directly.
"""

from __future__ import annotations

from typing import Optional

import streamlit as st

from sentinelai.ui.api_client import SentinelApiClient
from sentinelai.ui.components import (
    NAV_SECTIONS,
    render_error_state,
    render_page_header,
    render_sidebar,
)
from sentinelai.ui.pages import (
    render_approval_center,
    render_command_center,
    render_configuration,
    render_evaluation_and_usage,
    render_evidence_graph,
    render_evidence_intelligence,
    render_incident_explorer,
    render_investigation_history,
    render_investigation_workspace,
    render_remediation_review,
)
from sentinelai.ui.styles import inject_theme_css

__all__ = ["NAV_SECTIONS", "render_dashboard"]


def render_dashboard(api_client: Optional[SentinelApiClient] = None) -> None:
    """Main Streamlit render function (accepts injectable SentinelApiClient for testing)."""
    st.set_page_config(
        page_title="SentinelAI — SRE Incident Intelligence",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_theme_css()

    client, health, section, active_id = render_sidebar(api_client)

    if health is None:
        render_page_header(
            "SentinelAI Platform",
            "Enterprise Incident Intelligence & Human Governance Dashboard",
        )
        render_error_state(
            "Backend API Unreachable",
            f"Could not connect to FastAPI backend at {client.base_url}.",
            hint="Start the backend (`uvicorn sentinelai.api.app:create_app --factory --host 127.0.0.1 --port 8000`) and refresh.",
        )
        return

    if section == "Overview":
        render_command_center(client, health)
    elif section == "Incident Intake":
        render_incident_explorer(client)
    elif section == "Investigation Center":
        render_investigation_workspace(client, active_id)
    elif section == "Evidence Graph":
        render_evidence_graph(client, active_id)
    elif section == "Evidence Auditor":
        render_evidence_intelligence(client, active_id)
    elif section == "Remediation Recommendations":
        render_remediation_review(client, active_id)
    elif section == "Human Approval Center":
        render_approval_center(client, active_id)
    elif section == "History & Audit Trail":
        render_investigation_history(client, active_id)
    elif section == "Evaluation & Usage":
        render_evaluation_and_usage(client, health, active_id)
    elif section == "Configuration":
        render_configuration(client, health)
    else:
        render_command_center(client, health)


if __name__ == "__main__":
    render_dashboard()
