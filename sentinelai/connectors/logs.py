"""Read-only connector for application log files within allowed root directories."""

from __future__ import annotations

import time
from pathlib import Path

from sentinelai.connectors.base import (
    BaseEvidenceConnector,
    ConnectorQuery,
    ConnectorResult,
    ConnectorStatus,
    extract_iso_timestamp,
)
from sentinelai.schemas import EvidenceSourceType, SourceReliability
from sentinelai.security import FilesystemReadOnlyValidator


class ApplicationLogConnector(BaseEvidenceConnector):
    """Reads and filters local application log files strictly in read-only mode."""

    name = "read_application_logs"
    description = "Read-only retrieval and filtering of local application logs."
    source_type = EvidenceSourceType.APPLICATION_LOGS

    def __init__(
        self,
        allowed_roots: list[Path],
        *,
        max_bytes: int = 2 * 1024 * 1024,
    ) -> None:
        super().__init__()
        self.allowed_roots = [Path(r).resolve() for r in allowed_roots]
        self.fs_validator = FilesystemReadOnlyValidator(
            allowed_roots=self.allowed_roots,
            reject_symlinks=True,
            max_bytes=max_bytes,
        )

    def collect(self, query: ConnectorQuery) -> ConnectorResult:
        started = time.perf_counter()
        if not self.allowed_roots:
            return self._unavailable_result(
                query=query,
                source_identifier="application_logs:unconfigured",
                reason="No allowed_readonly_file_roots configured for log connector.",
                diagnostic_impact="Cannot inspect local application log files.",
                started_at=started,
            )

        target = query.target.strip()
        if not target:
            return self._unavailable_result(
                query=query,
                source_identifier="application_logs:unspecified",
                reason="No log file path provided in query.target.",
                diagnostic_impact="Application log evidence not collected.",
                started_at=started,
            )

        safe_path = self.fs_validator.resolve_and_validate(Path(target))
        if not safe_path.exists():
            return self._unavailable_result(
                query=query,
                source_identifier=str(target),
                reason=f"Log file does not exist: {safe_path.name}",
                diagnostic_impact="Missing log file limits timeline reconstruction.",
                started_at=started,
            )

        raw_text = self.fs_validator.read_text_readonly(safe_path)
        all_lines = raw_text.splitlines()

        level_filter = str(query.parameters.get("level", "")).strip().upper()
        keyword_filter = str(query.parameters.get("keyword", "")).strip().lower()
        component_filter = str(query.parameters.get("component", "")).strip().lower()
        tail_lines = query.parameters.get("tail_lines")

        indexed_lines = list(enumerate(all_lines, start=1))
        if isinstance(tail_lines, int) and tail_lines > 0:
            indexed_lines = indexed_lines[-tail_lines:]

        filtered: list[tuple[int, str]] = []
        for line_no, line in indexed_lines:
            if not line.strip():
                continue
            if level_filter and level_filter not in line.upper():
                continue
            if keyword_filter and keyword_filter not in line.lower():
                continue
            if component_filter and component_filter not in line.lower():
                continue
            filtered.append((line_no, line))

        selected = filtered[: query.max_items]
        items = [
            self._build_evidence(
                query=query,
                source_identifier=f"{safe_path.name}#line={line_no}",
                raw_content=line,
                source_reliability=SourceReliability.HIGH,
                original_timestamp=extract_iso_timestamp(line),
                metadata={
                    "file_name": safe_path.name,
                    "line_number": line_no,
                    "total_lines_in_file": len(all_lines),
                    "matched_lines_count": len(filtered),
                },
            )
            for line_no, line in selected
        ]

        return ConnectorResult(
            connector_name=self.name,
            source_type=self.source_type,
            status=ConnectorStatus.SUCCESS,
            evidence_items=items,
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            provenance=self._provenance_for(query),
        )
