"""Read-only SQLite connector enforcing both SQL validation and engine query_only mode."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from sentinelai.connectors.base import (
    BaseEvidenceConnector,
    ConnectorQuery,
    ConnectorResult,
    ConnectorStatus,
)
from sentinelai.schemas import EvidenceSourceType, SourceReliability
from sentinelai.security import (
    FilesystemReadOnlyValidator,
    ReadOnlyViolationError,
    SQLReadOnlyValidator,
    open_sqlite_readonly,
)


class SQLReadOnlyConnector(BaseEvidenceConnector):
    """Inspects allowlisted SQLite databases strictly via read-only connections and queries."""

    name = "query_sql_readonly"
    description = "Read-only SQLite schema inspection and allowlisted SELECT queries."
    source_type = EvidenceSourceType.SQL_DATABASE

    def __init__(
        self,
        allowed_db_roots: list[Path],
        *,
        max_rows: int = 200,
    ) -> None:
        super().__init__()
        self.allowed_db_roots = [Path(r).resolve() for r in allowed_db_roots]
        self.max_rows = max_rows
        self._sql_validator = SQLReadOnlyValidator()
        self._fs_validator = FilesystemReadOnlyValidator(
            allowed_roots=self.allowed_db_roots,
            reject_symlinks=True,
            max_bytes=512 * 1024 * 1024,  # DB files can exceed text read limits
        )

    def collect(self, query: ConnectorQuery) -> ConnectorResult:
        started = time.perf_counter()
        if not self.allowed_db_roots:
            return self._unavailable_result(
                query=query,
                source_identifier="sql_database:unconfigured",
                reason="No allowed_readonly_sql_databases roots configured.",
                diagnostic_impact="Cannot inspect database schemas or run diagnostic SELECT queries.",
                started_at=started,
            )

        target = query.target.strip()
        if not target:
            return self._unavailable_result(
                query=query,
                source_identifier="sql_database:unspecified",
                reason="No database path provided in query.target.",
                diagnostic_impact="SQL evidence not collected.",
                started_at=started,
            )

        safe_db_path = self._fs_validator.resolve_and_validate(Path(target))
        if not safe_db_path.exists():
            return self._unavailable_result(
                query=query,
                source_identifier=str(target),
                reason=f"SQLite database file not found: {safe_db_path.name}",
                diagnostic_impact="Cannot verify schema or data quality in target database.",
                started_at=started,
            )

        mode = str(query.parameters.get("mode", "schema")).strip().lower()
        row_limit = min(query.max_items, self.max_rows)

        if mode == "query":
            sql = str(query.parameters.get("sql", ""))
            # Layer 1: SQL validator (raises ReadOnlyViolationError on mutation attempts)
            validated_sql = self._sql_validator.validate(sql)
            # Layer 2: Engine-level read-only URI (?mode=ro) + PRAGMA query_only = ON
            conn = open_sqlite_readonly(safe_db_path)
            try:
                cursor = conn.execute(validated_sql)
                col_names = [desc[0] for desc in (cursor.description or [])]
                rows = cursor.fetchmany(row_limit)
                records: list[dict[str, Any]] = [dict(zip(col_names, row)) for row in rows]
            finally:
                conn.close()

            item = self._build_evidence(
                query=query,
                source_identifier=f"{safe_db_path.name}#query",
                raw_content=json.dumps(
                    {"sql": validated_sql, "row_count": len(records), "rows": records},
                    indent=2,
                    default=str,
                ),
                source_reliability=SourceReliability.HIGH,
                metadata={
                    "database": safe_db_path.name,
                    "mode": "query",
                    "row_count": len(records),
                    "row_limit": row_limit,
                },
            )
            return ConnectorResult(
                connector_name=self.name,
                source_type=self.source_type,
                status=ConnectorStatus.SUCCESS,
                evidence_items=[item],
                duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
                provenance=self._provenance_for(query),
            )

        if mode == "schema":
            conn = open_sqlite_readonly(safe_db_path)
            try:
                tables = conn.execute(
                    "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
                schema_summary: list[dict[str, Any]] = []
                for tbl_name, create_sql in tables:
                    # Table name comes directly from sqlite_master; quote safely for PRAGMA
                    quoted_name = '"' + str(tbl_name).replace('"', '""') + '"'
                    pragma_sql = f"PRAGMA table_info({quoted_name})"
                    cols = conn.execute(pragma_sql).fetchall()
                    schema_summary.append(
                        {
                            "table": tbl_name,
                            "columns": [
                                {
                                    "cid": c[0],
                                    "name": c[1],
                                    "type": c[2],
                                    "notnull": bool(c[3]),
                                    "pk": bool(c[5]),
                                }
                                for c in cols
                            ],
                            "create_sql": create_sql,
                        }
                    )
            finally:
                conn.close()

            item = self._build_evidence(
                query=query,
                source_identifier=f"{safe_db_path.name}#schema",
                raw_content=json.dumps({"tables": schema_summary}, indent=2),
                source_reliability=SourceReliability.HIGH,
                metadata={
                    "database": safe_db_path.name,
                    "mode": "schema",
                    "table_count": len(schema_summary),
                },
            )
            return ConnectorResult(
                connector_name=self.name,
                source_type=self.source_type,
                status=ConnectorStatus.SUCCESS,
                evidence_items=[item],
                duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
                provenance=self._provenance_for(query),
            )

        raise ReadOnlyViolationError(
            f"Unsupported SQL connector mode '{mode}'. Allowed: 'schema', 'query'."
        )
