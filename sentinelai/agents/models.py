"""Typed intermediate models for the Investigation Agent."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from sentinelai.graph import EvidenceGraph
from sentinelai.schemas import (
    EvidenceItem,
    Hypothesis,
    ObservableTraceStep,
    TimelineEvent,
    UnavailableSourceRecord,
)


class PlannedConnectorCall(BaseModel):
    """Proposed read-only connector invocation produced during investigation planning."""

    connector_name: str = Field(..., min_length=1)
    target: str = ""
    parameters: dict[str, Any] = Field(default_factory=dict)
    hypothesis_ids: list[str] = Field(default_factory=list)
    rationale: str = ""
    is_test_fixture: bool = False


class InvestigationPlan(BaseModel):
    """Structured output of the Investigation Agent's planning step."""

    hypotheses: list[Hypothesis] = Field(default_factory=list)
    planned_calls: list[PlannedConnectorCall] = Field(default_factory=list)
    component_dependencies: list[tuple[str, str]] = Field(default_factory=list)
    missing_connector_notes: list[str] = Field(default_factory=list)


class InvestigationOutput(BaseModel):
    """Complete evidence-backed output of the Investigation Agent."""

    hypotheses: list[Hypothesis] = Field(default_factory=list)
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    unavailable_sources: list[UnavailableSourceRecord] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    evidence_graph: EvidenceGraph
    connector_calls_executed: int = Field(default=0, ge=0)
    connector_calls_blocked: int = Field(default=0, ge=0)
    limits_reached: list[str] = Field(default_factory=list)
    trace_steps: list[ObservableTraceStep] = Field(default_factory=list)
