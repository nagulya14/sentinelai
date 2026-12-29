"""Unified incident ingestion across manual, file upload, and API/webhook channels.

All incoming signals are validated with Pydantic, masked for secrets/PII before
persistence or file storage, assigned stable incident IDs, and recorded in the
hash-chained audit log.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Optional, Union

from pydantic import BaseModel, Field

from sentinelai.config import Settings
from sentinelai.schemas import (
    AuditEventType,
    IncidentSignal,
    IncidentStatus,
    InputChannel,
    generate_id,
)
from sentinelai.security.masking import SecretMasker
from sentinelai.storage import SentinelDatabase

ALLOWED_UPLOAD_EXTENSIONS = frozenset(
    {".json", ".jsonl", ".ndjson", ".log", ".txt", ".yaml", ".yml", ".csv"}
)


class IncidentIngestionError(ValueError):
    """Raised when an incoming incident submission is malformed or rejected."""


class IncidentPayloadTooLargeError(IncidentIngestionError):
    """Raised when an uploaded incident file exceeds the configured byte limit."""


class ManualIncidentRequest(BaseModel):
    """Manual incident submission payload."""

    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1)
    source_system: str = Field(default="manual_entry", min_length=1)
    environment: str = Field(default="production", min_length=1)
    observed_at: Optional[datetime] = None
    affected_service_hints: list[str] = Field(default_factory=list)
    raw_payload: Union[dict[str, Any], str] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class IngestedIncidentResult(BaseModel):
    """Normalized result returned after persisting an ingested incident."""

    signal: IncidentSignal
    redactions_applied: int = Field(default=0, ge=0)
    saved_upload_path: Optional[str] = None


def _sanitize_filename(filename: str) -> str:
    if not filename or "\x00" in filename:
        raise IncidentIngestionError("Invalid upload filename.")
    if ".." in filename or "/" in filename or "\\" in filename:
        raise IncidentIngestionError(
            "Upload filename must not contain path separators or traversal sequences."
        )
    base = os.path.basename(filename).strip()
    if not base:
        raise IncidentIngestionError("Upload filename is empty after sanitization.")
    safe_base = re.sub(r"[^A-Za-z0-9._\-]", "_", base)
    ext = Path(safe_base).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise IncidentIngestionError(
            f"File extension '{ext or '(none)'}' is not allowed. "
            f"Allowed: {sorted(ALLOWED_UPLOAD_EXTENSIONS)}."
        )
    return safe_base


def _parse_optional_datetime(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value.strip():
        candidate = value.strip()
        if candidate.endswith("Z"):
            candidate = candidate[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(candidate)
        except ValueError:
            return None
    return None


def _extract_service_hints(payload: dict[str, Any]) -> list[str]:
    hints: list[str] = []
    for key in ("affected_service_hints", "services", "affected_components"):
        val = payload.get(key)
        if isinstance(val, list):
            hints.extend(str(item).strip() for item in val if str(item).strip())
        elif isinstance(val, str) and val.strip():
            hints.append(val.strip())
    for key in ("service", "component", "service_name"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            hints.append(val.strip())
    return list(dict.fromkeys(hints))


class IncidentIngestionService:
    """Normalizes, masks, persists, and audits incidents from all three channels."""

    def __init__(self, db: SentinelDatabase, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self._masker = SecretMasker()

    def submit_manual(self, request: ManualIncidentRequest) -> IngestedIncidentResult:
        title_res = self._masker.mask_text(request.title.strip())
        desc_res = self._masker.mask_text(request.description.strip())
        raw_masked, raw_redactions, _ = self._masker.mask_object(request.raw_payload)
        meta_masked, meta_redactions, _ = self._masker.mask_object(request.metadata)

        total_redactions = (
            title_res.redactions_applied
            + desc_res.redactions_applied
            + raw_redactions
            + meta_redactions
        )

        signal = IncidentSignal(
            title=title_res.masked_text,
            description=desc_res.masked_text,
            source_system=request.source_system.strip(),
            input_channel=InputChannel.MANUAL,
            observed_at=request.observed_at,
            raw_payload=raw_masked,
            affected_service_hints=[h.strip() for h in request.affected_service_hints if h.strip()],
            environment=request.environment.strip(),
            metadata={**meta_masked, "redactions_applied": total_redactions},
        )
        self.db.save_incident(signal, status=IncidentStatus.RECEIVED)
        self.db.append_audit_event(
            incident_id=signal.incident_id,
            event_type=AuditEventType.INCIDENT_RECEIVED,
            actor="ingestion_manual",
            summary=f"Manual incident received: {signal.title}",
            details={
                "input_channel": signal.input_channel.value,
                "source_system": signal.source_system,
                "redactions_applied": total_redactions,
            },
        )
        return IngestedIncidentResult(signal=signal, redactions_applied=total_redactions)

    def submit_file_upload(
        self,
        filename: str,
        content_bytes: bytes,
        *,
        title: Optional[str] = None,
        description: Optional[str] = None,
        source_system: str = "file_upload",
        environment: str = "production",
    ) -> IngestedIncidentResult:
        if not content_bytes:
            raise IncidentIngestionError("Uploaded file is empty.")
        if len(content_bytes) > self.settings.max_upload_bytes:
            raise IncidentPayloadTooLargeError(
                f"Uploaded file ({len(content_bytes)} bytes) exceeds limit "
                f"({self.settings.max_upload_bytes} bytes)."
            )

        safe_name = _sanitize_filename(filename)
        ext = Path(safe_name).suffix.lower()

        try:
            text_content = content_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IncidentIngestionError(
                "Uploaded file must be valid UTF-8 text."
            ) from exc

        parsed_obj: Any = None
        if ext == ".json":
            try:
                parsed_obj = json.loads(text_content)
            except json.JSONDecodeError as exc:
                raise IncidentIngestionError(f"Malformed JSON file: {exc}") from exc
            masked_obj, obj_redactions, _ = self._masker.mask_object(parsed_obj)
            sanitized_text = json.dumps(masked_obj, indent=2, sort_keys=True)
            total_redactions = obj_redactions
        elif ext in {".jsonl", ".ndjson"}:
            sanitized_lines: list[str] = []
            total_redactions = 0
            parsed_lines: list[Any] = []
            for idx, line in enumerate(text_content.splitlines(), start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    entry = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise IncidentIngestionError(
                        f"Malformed JSONL at line {idx}: {exc}"
                    ) from exc
                masked_entry, count, _ = self._masker.mask_object(entry)
                total_redactions += count
                parsed_lines.append(masked_entry)
                sanitized_lines.append(json.dumps(masked_entry, sort_keys=True))
            if not sanitized_lines:
                raise IncidentIngestionError("JSONL upload contains no records.")
            parsed_obj = parsed_lines
            sanitized_text = "\n".join(sanitized_lines) + "\n"
        elif ext == ".csv":
            reader = csv.DictReader(io.StringIO(text_content))
            if reader.fieldnames:
                out_buf = io.StringIO()
                writer = csv.DictWriter(out_buf, fieldnames=reader.fieldnames)
                writer.writeheader()
                total_redactions = 0
                parsed_rows: list[dict[str, Any]] = []
                for row in reader:
                    masked_row, row_redactions, _ = self._masker.mask_object(dict(row))
                    total_redactions += row_redactions
                    parsed_rows.append(masked_row)
                    writer.writerow(masked_row)
                sanitized_text = out_buf.getvalue()
                parsed_obj = parsed_rows
            else:
                mask_res = self._masker.mask_text(text_content)
                sanitized_text = mask_res.masked_text
                total_redactions = mask_res.redactions_applied
        else:
            mask_res = self._masker.mask_text(text_content)
            sanitized_text = mask_res.masked_text
            total_redactions = mask_res.redactions_applied

        incident_id = generate_id("INC")
        uploads_dir = self.settings.uploads_dir.resolve()
        uploads_dir.mkdir(parents=True, exist_ok=True)
        saved_path = uploads_dir / f"{incident_id}_{safe_name}"
        saved_path.write_text(sanitized_text, encoding="utf-8")
        file_sha256 = hashlib.sha256(sanitized_text.encode("utf-8")).hexdigest()

        inferred_title = title
        inferred_desc = description
        observed_at: Optional[datetime] = None
        service_hints: list[str] = []

        if isinstance(parsed_obj, dict):
            inferred_title = inferred_title or str(
                parsed_obj.get("title")
                or parsed_obj.get("summary")
                or parsed_obj.get("alert_name")
                or f"Uploaded incident file: {safe_name}"
            )
            inferred_desc = inferred_desc or str(
                parsed_obj.get("description")
                or parsed_obj.get("message")
                or parsed_obj.get("error")
                or f"Incident ingested from uploaded file '{safe_name}'."
            )
            observed_at = _parse_optional_datetime(
                parsed_obj.get("observed_at") or parsed_obj.get("timestamp")
            )
            service_hints = _extract_service_hints(parsed_obj)
        else:
            inferred_title = inferred_title or f"Uploaded incident file: {safe_name}"
            preview = sanitized_text[:400].strip()
            inferred_desc = inferred_desc or (
                f"Incident ingested from uploaded file '{safe_name}'. Preview: {preview}"
            )

        title_res = self._masker.mask_text(inferred_title[:300])
        desc_res = self._masker.mask_text(inferred_desc)
        total_redactions += title_res.redactions_applied + desc_res.redactions_applied

        raw_payload: Union[dict[str, Any], str]
        if isinstance(parsed_obj, dict):
            raw_payload, _, _ = self._masker.mask_object(parsed_obj)
        else:
            raw_payload = sanitized_text[:4000]

        signal = IncidentSignal(
            incident_id=incident_id,
            title=title_res.masked_text,
            description=desc_res.masked_text,
            source_system=source_system.strip() or "file_upload",
            input_channel=InputChannel.FILE_UPLOAD,
            observed_at=observed_at,
            raw_payload=raw_payload,
            affected_service_hints=service_hints,
            environment=environment.strip() or "production",
            metadata={
                "original_filename": safe_name,
                "saved_file_sha256": file_sha256,
                "saved_file_bytes": len(sanitized_text.encode("utf-8")),
                "redactions_applied": total_redactions,
            },
            uploaded_file_paths=[str(saved_path)],
        )
        self.db.save_incident(signal, status=IncidentStatus.RECEIVED)
        self.db.append_audit_event(
            incident_id=signal.incident_id,
            event_type=AuditEventType.INCIDENT_RECEIVED,
            actor="ingestion_file_upload",
            summary=f"File upload incident received: {safe_name}",
            details={
                "input_channel": signal.input_channel.value,
                "filename": safe_name,
                "file_sha256": file_sha256,
                "redactions_applied": total_redactions,
            },
        )
        return IngestedIncidentResult(
            signal=signal,
            redactions_applied=total_redactions,
            saved_upload_path=str(saved_path),
        )

    def submit_webhook(
        self,
        payload: Any,
        *,
        source_system: Optional[str] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> IngestedIncidentResult:
        if not isinstance(payload, dict) or not payload:
            raise IncidentIngestionError("Webhook payload must be a non-empty JSON object.")

        masked_payload, payload_redactions, _ = self._masker.mask_object(payload)
        masked_headers, header_redactions, _ = self._masker.mask_object(headers or {})
        total_redactions = payload_redactions + header_redactions

        raw_title = (
            masked_payload.get("title")
            or masked_payload.get("summary")
            or masked_payload.get("alert_name")
            or masked_payload.get("name")
            or "Webhook incident signal"
        )
        raw_desc = (
            masked_payload.get("description")
            or masked_payload.get("message")
            or masked_payload.get("details")
            or masked_payload.get("error")
            or json.dumps(masked_payload, sort_keys=True)[:1000]
        )
        resolved_source = (
            source_system
            or str(masked_payload.get("source_system") or masked_payload.get("source") or "api_webhook")
        ).strip()
        env = str(masked_payload.get("environment") or "production").strip()
        observed_at = _parse_optional_datetime(
            masked_payload.get("observed_at") or masked_payload.get("timestamp")
        )
        service_hints = _extract_service_hints(masked_payload)

        # Avoid storing sensitive authorization headers even after masking keys
        filtered_headers = {
            k: v
            for k, v in masked_headers.items()
            if k.lower() not in {"authorization", "cookie", "x-api-key"}
        }

        signal = IncidentSignal(
            title=str(raw_title)[:300],
            description=str(raw_desc),
            source_system=resolved_source or "api_webhook",
            input_channel=InputChannel.API_WEBHOOK,
            observed_at=observed_at,
            raw_payload=masked_payload,
            affected_service_hints=service_hints,
            environment=env or "production",
            metadata={
                "webhook_headers": filtered_headers,
                "redactions_applied": total_redactions,
            },
        )
        self.db.save_incident(signal, status=IncidentStatus.RECEIVED)
        self.db.append_audit_event(
            incident_id=signal.incident_id,
            event_type=AuditEventType.INCIDENT_RECEIVED,
            actor="ingestion_api_webhook",
            summary=f"Webhook incident received: {signal.title}",
            details={
                "input_channel": signal.input_channel.value,
                "source_system": signal.source_system,
                "redactions_applied": total_redactions,
            },
        )
        return IngestedIncidentResult(signal=signal, redactions_applied=total_redactions)
