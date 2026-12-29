"""Read-only connector for user-uploaded evidence files inside the uploads sandbox."""

from __future__ import annotations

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
from sentinelai.security import FilesystemReadOnlyValidator


class UploadedFileConnector(BaseEvidenceConnector):
    """Reads validated uploaded JSON, JSONL, log, YAML, CSV, or text evidence files."""

    name = "read_uploaded_file"
    description = "Read-only access to uploaded incident evidence files within uploads_dir."
    source_type = EvidenceSourceType.UPLOADED_FILE

    def __init__(self, uploads_dir: Path, *, max_bytes: int = 2 * 1024 * 1024) -> None:
        super().__init__()
        self.uploads_dir = Path(uploads_dir).resolve()
        self.fs_validator = FilesystemReadOnlyValidator(
            allowed_roots=[self.uploads_dir],
            reject_symlinks=True,
            max_bytes=max_bytes,
        )

    def collect(self, query: ConnectorQuery) -> ConnectorResult:
        started = time.perf_counter()
        target = query.target.strip()
        if not target:
            return self._unavailable_result(
                query=query,
                source_identifier="uploaded_file:unspecified",
                reason="No uploaded file path specified.",
                diagnostic_impact="Cannot analyze uploaded evidence artifact.",
                started_at=started,
            )

        candidate = Path(target)
        if not candidate.is_absolute():
            candidate = self.uploads_dir / candidate

        # Security check raises ReadOnlyViolationError on traversal, symlink, or oversized file
        safe_path = self.fs_validator.resolve_and_validate(candidate)
        if not safe_path.exists():
            return self._unavailable_result(
                query=query,
                source_identifier=str(target),
                reason=f"Uploaded file not found: {safe_path.name}",
                diagnostic_impact="Uploaded artifact unavailable for root cause verification.",
                started_at=started,
            )

        content = self.fs_validator.read_text_readonly(safe_path)
        ext = safe_path.suffix.lower()
        items = []

        if ext in {".jsonl", ".ndjson"}:
            lines = [line.strip() for line in content.splitlines() if line.strip()]
            for idx, line in enumerate(lines[: query.max_items], start=1):
                orig_ts = extract_iso_timestamp(line)
                items.append(
                    self._build_evidence(
                        query=query,
                        source_identifier=f"{safe_path.name}#line={idx}",
                        raw_content=line,
                        source_reliability=SourceReliability.MEDIUM,
                        original_timestamp=orig_ts,
                        metadata={"file_name": safe_path.name, "line_number": idx},
                    )
                )
        elif ext == ".json":
            parsed_format = "json"
            orig_ts: Optional[object] = None
            try:
                parsed = json.loads(content)
                pretty = json.dumps(parsed, indent=2, sort_keys=True)
                if isinstance(parsed, dict):
                    ts_raw = parsed.get("timestamp") or parsed.get("observed_at")
                    if isinstance(ts_raw, str):
                        orig_ts = extract_iso_timestamp(ts_raw)
            except json.JSONDecodeError:
                pretty = content
                parsed_format = "raw_invalid_json"
            items.append(
                self._build_evidence(
                    query=query,
                    source_identifier=safe_path.name,
                    raw_content=pretty,
                    source_reliability=SourceReliability.MEDIUM,
                    original_timestamp=orig_ts if hasattr(orig_ts, "year") else None,  # type: ignore[arg-type]
                    metadata={"file_name": safe_path.name, "format": parsed_format},
                )
            )
        else:
            items.append(
                self._build_evidence(
                    query=query,
                    source_identifier=safe_path.name,
                    raw_content=content,
                    source_reliability=SourceReliability.MEDIUM,
                    metadata={"file_name": safe_path.name, "extension": ext},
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
