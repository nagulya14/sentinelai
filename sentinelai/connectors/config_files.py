"""Read-only connector for configuration and infrastructure files."""

from __future__ import annotations

import json
import time
from pathlib import Path

from sentinelai.connectors.base import (
    BaseEvidenceConnector,
    ConnectorQuery,
    ConnectorResult,
    ConnectorStatus,
)
from sentinelai.schemas import EvidenceSourceType, SourceReliability
from sentinelai.security import FilesystemReadOnlyValidator

ALLOWED_CONFIG_EXTENSIONS = frozenset(
    {
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".tf",
        ".tfvars",
        ".env",
        ".example",
        ".properties",
        ".xml",
    }
)


class ConfigInfraConnector(BaseEvidenceConnector):
    """Reads configuration and IaC files with strict path validation and secret masking."""

    name = "read_config_infra"
    description = "Read-only inspection of config and infrastructure definition files."
    source_type = EvidenceSourceType.CONFIG_INFRA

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
                source_identifier="config_infra:unconfigured",
                reason="No allowed_readonly_file_roots configured for config connector.",
                diagnostic_impact="Cannot inspect configuration or infrastructure files.",
                started_at=started,
            )

        target = query.target.strip()
        if not target:
            return self._unavailable_result(
                query=query,
                source_identifier="config_infra:unspecified",
                reason="No config file path provided in query.target.",
                diagnostic_impact="Configuration drift or misconfiguration cannot be checked.",
                started_at=started,
            )

        safe_path = self.fs_validator.resolve_and_validate(Path(target))
        if not safe_path.exists():
            return self._unavailable_result(
                query=query,
                source_identifier=str(target),
                reason=f"Configuration file not found: {safe_path.name}",
                diagnostic_impact="Cannot verify configuration settings against incident symptoms.",
                started_at=started,
            )

        raw_content = self.fs_validator.read_text_readonly(safe_path)
        ext = safe_path.suffix.lower()
        meta: dict[str, object] = {
            "file_name": safe_path.name,
            "extension": ext,
            "recognized_config_type": ext in ALLOWED_CONFIG_EXTENSIONS
            or safe_path.name.lower() in {"dockerfile", "docker-compose.yml", ".env.example"},
        }

        if ext == ".json":
            try:
                parsed = json.loads(raw_content)
                if isinstance(parsed, dict):
                    meta["top_level_keys"] = sorted(str(k) for k in parsed.keys())
                masked_parsed, _, _ = self._masker.mask_object(parsed)
                raw_content = json.dumps(masked_parsed, indent=2, sort_keys=True)
            except json.JSONDecodeError:
                meta["json_parse_error"] = True

        item = self._build_evidence(
            query=query,
            source_identifier=safe_path.name,
            raw_content=raw_content,
            source_reliability=SourceReliability.HIGH,
            metadata=meta,
        )

        return ConnectorResult(
            connector_name=self.name,
            source_type=self.source_type,
            status=ConnectorStatus.SUCCESS,
            evidence_items=[item],
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            provenance=self._provenance_for(query),
        )
