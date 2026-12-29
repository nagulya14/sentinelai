"""Modular read-only evidence connectors for SentinelAI."""

from __future__ import annotations

from sentinelai.connectors.base import (
    BaseEvidenceConnector,
    ConnectorQuery,
    ConnectorResult,
    ConnectorStatus,
    EvidenceProvenance,
    extract_iso_timestamp,
)
from sentinelai.connectors.config_files import ConfigInfraConnector
from sentinelai.connectors.gcp import GCPReadOnlyConnector
from sentinelai.connectors.git_github import GitGitHubConnector
from sentinelai.connectors.logs import ApplicationLogConnector
from sentinelai.connectors.registry import ConnectorRegistry
from sentinelai.connectors.rest_api import RestApiConnector
from sentinelai.connectors.sql_readonly import SQLReadOnlyConnector
from sentinelai.connectors.uploaded_files import UploadedFileConnector

__all__ = [
    "ApplicationLogConnector",
    "BaseEvidenceConnector",
    "ConfigInfraConnector",
    "ConnectorQuery",
    "ConnectorRegistry",
    "ConnectorResult",
    "ConnectorStatus",
    "EvidenceProvenance",
    "GCPReadOnlyConnector",
    "GitGitHubConnector",
    "RestApiConnector",
    "SQLReadOnlyConnector",
    "UploadedFileConnector",
    "extract_iso_timestamp",
]
