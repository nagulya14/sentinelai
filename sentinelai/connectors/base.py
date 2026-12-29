"""Base contracts for strictly read-only evidence connectors."""

from __future__ import annotations

import re
import time
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

from sentinelai.schemas import (
    EvidenceItem,
    EvidenceSourceType,
    SourceReliability,
    UnavailableSourceRecord,
    utc_now,
)
from sentinelai.security import PromptInjectionGuard, SecretMasker

_ISO_TS_RE = re.compile(
    r"\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b"
)


def extract_iso_timestamp(text: str) -> Optional[datetime]:
    """Best-effort extraction of an ISO-8601 timestamp from log/evidence text."""
    match = _ISO_TS_RE.search(text or "")
    if not match:
        return None
    candidate = match.group(1).replace(" ", "T")
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


class EvidenceProvenance(str, Enum):
    """Explicit distinction between genuinely retrieved evidence and synthetic fixtures."""

    ACTUAL_RETRIEVED = "actual_retrieved"
    SYNTHETIC_TEST_FIXTURE = "synthetic_test_fixture"


class ConnectorStatus(str, Enum):
    """Outcome status of a connector invocation."""

    SUCCESS = "success"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    BLOCKED = "blocked"
    ERROR = "error"


class ConnectorQuery(BaseModel):
    """Structured read-only query sent to a connector."""

    incident_id: str = Field(..., min_length=1)
    target: str = ""
    parameters: dict[str, Any] = Field(default_factory=dict)
    hypothesis_ids: list[str] = Field(default_factory=list)
    max_items: int = Field(default=50, ge=1, le=500)
    is_test_fixture: bool = False


class ConnectorResult(BaseModel):
    """Normalized outcome returned by every read-only evidence connector."""

    connector_name: str
    source_type: EvidenceSourceType
    status: ConnectorStatus
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    unavailable_sources: list[UnavailableSourceRecord] = Field(default_factory=list)
    error_message: Optional[str] = None
    duration_ms: float = Field(default=0.0, ge=0.0)
    provenance: EvidenceProvenance = EvidenceProvenance.ACTUAL_RETRIEVED
    invoked_at: datetime = Field(default_factory=utc_now)


class BaseEvidenceConnector(ABC):
    """Abstract base class for allowlisted, strictly read-only evidence connectors."""

    name: str
    description: str
    source_type: EvidenceSourceType

    def __init__(self) -> None:
        self._masker = SecretMasker()
        self._prompt_guard = PromptInjectionGuard()

    def _provenance_for(self, query: ConnectorQuery) -> EvidenceProvenance:
        return (
            EvidenceProvenance.SYNTHETIC_TEST_FIXTURE
            if query.is_test_fixture
            else EvidenceProvenance.ACTUAL_RETRIEVED
        )

    def _build_evidence(
        self,
        *,
        query: ConnectorQuery,
        source_identifier: str,
        raw_content: str,
        source_reliability: SourceReliability,
        original_timestamp: Optional[datetime] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> EvidenceItem:
        mask_res = self._masker.mask_text(raw_content)
        raw_meta = dict(metadata or {})
        masked_meta, meta_redactions, meta_categories = self._masker.mask_object(raw_meta)
        injection_hit, matched_patterns = self._prompt_guard.detect(mask_res.masked_text)
        sanitized_meta = self._prompt_guard.sanitize_metadata(masked_meta)

        provenance = self._provenance_for(query)
        sanitized_meta["evidence_provenance"] = provenance.value
        if mask_res.redacted_categories or meta_categories:
            sanitized_meta["redacted_categories"] = sorted(
                set(mask_res.redacted_categories) | set(meta_categories)
            )
        if injection_hit:
            sanitized_meta["prompt_injection_patterns"] = matched_patterns

        return EvidenceItem(
            source=self.source_type,
            source_identifier=source_identifier,
            original_timestamp=original_timestamp or extract_iso_timestamp(mask_res.masked_text),
            masked_content=mask_res.masked_text,
            metadata=sanitized_meta,
            associated_incident_id=query.incident_id,
            associated_hypothesis_ids=list(query.hypothesis_ids),
            source_reliability=source_reliability,
            prompt_injection_flagged=injection_hit,
            redactions_applied=mask_res.redactions_applied + meta_redactions,
        )

    def _unavailable_result(
        self,
        *,
        query: ConnectorQuery,
        source_identifier: str,
        reason: str,
        diagnostic_impact: str,
        started_at: float,
    ) -> ConnectorResult:
        masked_reason = self._masker.mask_text(reason).masked_text
        record = UnavailableSourceRecord(
            source=self.source_type,
            source_identifier=source_identifier,
            reason=masked_reason,
            diagnostic_impact=diagnostic_impact,
        )
        return ConnectorResult(
            connector_name=self.name,
            source_type=self.source_type,
            status=ConnectorStatus.UNAVAILABLE,
            unavailable_sources=[record],
            error_message=masked_reason,
            duration_ms=round((time.perf_counter() - started_at) * 1000.0, 2),
            provenance=self._provenance_for(query),
        )

    @abstractmethod
    def collect(self, query: ConnectorQuery) -> ConnectorResult:
        """Execute a strictly read-only evidence collection query."""
