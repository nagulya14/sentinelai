"""Specialist agents package for SentinelAI."""

from __future__ import annotations

from sentinelai.agents.detection import DetectionAgent
from sentinelai.agents.diagnosis import DiagnosisAgent
from sentinelai.agents.evidence_auditor import EvidenceAuditor
from sentinelai.agents.investigation import InvestigationAgent
from sentinelai.agents.remediation import RemediationAgent
from sentinelai.agents.models import (
    InvestigationOutput,
    InvestigationPlan,
    PlannedConnectorCall,
)
from sentinelai.agents.prompts import PROMPT_VERSIONS

__all__ = [
    "DetectionAgent",
    "DiagnosisAgent",
    "EvidenceAuditor",
    "InvestigationAgent",
    "InvestigationOutput",
    "InvestigationPlan",
    "PROMPT_VERSIONS",
    "PlannedConnectorCall",
    "RemediationAgent",
]
