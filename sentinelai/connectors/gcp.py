"""Read-only GCP connector (honest unavailable reporting + optional exported log files)."""

from __future__ import annotations

import importlib.util
import json
import time
from pathlib import Path
from typing import Optional

from sentinelai.connectors.base import (
    BaseEvidenceConnector,
    ConnectorQuery,
    ConnectorResult,
    ConnectorStatus,
    extract_iso_timestamp,
)
from sentinelai.schemas import EvidenceSourceType, SourceReliability
from sentinelai.security import FilesystemReadOnlyValidator, ReadOnlyViolationError


class GCPReadOnlyConnector(BaseEvidenceConnector):
    """Read-only interface for GCP observability data.

    Never fabricates live GCP results. When credentials, project configuration,
    or Google Cloud client libraries are unavailable, returns ConnectorStatus.UNAVAILABLE
    with an explicit UnavailableSourceRecord.
    """

    name = "read_gcp_readonly"
    description = "Read-only GCP telemetry interface or exported GCP JSON log reader."
    source_type = EvidenceSourceType.GCP_SERVICE

    def __init__(
        self,
        *,
        project_id: Optional[str] = None,
        credentials_path: Optional[str] = None,
        allowed_export_roots: Optional[list[Path]] = None,
        max_bytes: int = 2 * 1024 * 1024,
    ) -> None:
        super().__init__()
        self.project_id = project_id
        self.credentials_path = credentials_path
        self.allowed_export_roots = [Path(r).resolve() for r in (allowed_export_roots or [])]
        self._fs_validator = FilesystemReadOnlyValidator(
            allowed_roots=self.allowed_export_roots,
            reject_symlinks=True,
            max_bytes=max_bytes,
        )

    def _collect_exported_file(self, query: ConnectorQuery, started: float) -> ConnectorResult:
        if not self.allowed_export_roots:
            return self._unavailable_result(
                query=query,
                source_identifier="gcp_export:unconfigured",
                reason="No allowed export roots configured for GCP exported file mode.",
                diagnostic_impact="Cannot read exported GCP log file.",
                started_at=started,
            )

        target = query.target.strip()
        if not target:
            return self._unavailable_result(
                query=query,
                source_identifier="gcp_export:unspecified",
                reason="No exported GCP JSON file path specified.",
                diagnostic_impact="Cannot inspect exported GCP observability data.",
                started_at=started,
            )

        safe_path = self._fs_validator.resolve_and_validate(Path(target))
        if not safe_path.exists():
            return self._unavailable_result(
                query=query,
                source_identifier=str(target),
                reason=f"Exported GCP log file not found: {safe_path.name}",
                diagnostic_impact="GCP cloud log context unavailable.",
                started_at=started,
            )

        raw = self._fs_validator.read_text_readonly(safe_path)
        items = []
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            return self._unavailable_result(
                query=query,
                source_identifier=safe_path.name,
                reason=f"Malformed exported GCP JSON file: {exc}",
                diagnostic_impact="Exported GCP log data could not be parsed.",
                started_at=started,
            )

        entries = parsed if isinstance(parsed, list) else [parsed]
        for idx, entry in enumerate(entries[: query.max_items], start=1):
            serialized = json.dumps(entry, indent=2, sort_keys=True)
            orig_ts = None
            if isinstance(entry, dict):
                ts_val = entry.get("timestamp") or entry.get("receiveTimestamp")
                if isinstance(ts_val, str):
                    orig_ts = extract_iso_timestamp(ts_val)
            items.append(
                self._build_evidence(
                    query=query,
                    source_identifier=f"gcp_export:{safe_path.name}#entry={idx}",
                    raw_content=serialized,
                    source_reliability=(
                        SourceReliability.LOW
                        if query.is_test_fixture
                        else SourceReliability.MEDIUM
                    ),
                    original_timestamp=orig_ts,
                    metadata={
                        "file_name": safe_path.name,
                        "source_mode": "exported_file",
                        "live_gcp_query": False,
                    },
                )
            )

        return ConnectorResult(
            connector_name=self.name,
            source_type=self.source_type,
            status=ConnectorStatus.SUCCESS,
            evidence_items=items,
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            provenance=self._provenance_for(query),
        )

    def _collect_live_gcp(self, query: ConnectorQuery, started: float) -> ConnectorResult:
        service_name = query.target.strip() or "cloud_logging"
        if not self.project_id:
            return self._unavailable_result(
                query=query,
                source_identifier=f"gcp:{service_name}",
                reason="GCP_PROJECT_ID is not configured; live GCP integration unavailable.",
                diagnostic_impact=(
                    "Cannot query live GCP Cloud Logging, Monitoring, or IAM metadata. "
                    "Diagnosis must rely on other available sources."
                ),
                started_at=started,
            )

        if not self.credentials_path or not Path(self.credentials_path).is_file():
            return self._unavailable_result(
                query=query,
                source_identifier=f"gcp:{self.project_id}:{service_name}",
                reason=(
                    "GOOGLE_APPLICATION_CREDENTIALS is not set or points to a missing file; "
                    "cannot authenticate read-only GCP requests."
                ),
                diagnostic_impact="Live GCP telemetry unavailable for root cause confirmation.",
                started_at=started,
            )

        if importlib.util.find_spec("google.cloud.logging") is None:
            return self._unavailable_result(
                query=query,
                source_identifier=f"gcp:{self.project_id}:{service_name}",
                reason=(
                    "Optional dependency 'google-cloud-logging' is not installed in this environment."
                ),
                diagnostic_impact="Live GCP log retrieval unavailable without client library.",
                started_at=started,
            )

        # Even if installed and configured, keep explicit honest status until live query wiring is enabled.
        return self._unavailable_result(
            query=query,
            source_identifier=f"gcp:{self.project_id}:{service_name}",
            reason="Live GCP query execution has not been verified in this environment.",
            diagnostic_impact="Use exported GCP JSON logs or verify live least-privilege IAM access first.",
            started_at=started,
        )

    def collect(self, query: ConnectorQuery) -> ConnectorResult:
        started = time.perf_counter()
        mode = str(query.parameters.get("mode", "live")).strip().lower()
        if mode == "exported_file":
            return self._collect_exported_file(query, started)
        if mode == "live":
            return self._collect_live_gcp(query, started)
        raise ReadOnlyViolationError(
            f"Unsupported GCP connector mode '{mode}'. Allowed: 'live', 'exported_file'."
        )
