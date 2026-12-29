"""Lightweight Evidence & Dependency Graph for incident traceability."""

from __future__ import annotations

from collections import deque
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

from sentinelai.schemas import (
    EvidenceItem,
    Hypothesis,
    IncidentSignal,
    UnavailableSourceRecord,
)


class GraphNodeType(str, Enum):
    """Node types in the SentinelAI evidence graph."""

    INCIDENT = "incident"
    EVIDENCE = "evidence"
    COMPONENT = "component"
    DEPENDENCY = "dependency"
    HYPOTHESIS = "hypothesis"
    UNAVAILABLE_SOURCE = "unavailable_source"


class GraphEdgeType(str, Enum):
    """Typed relationships in the SentinelAI evidence graph."""

    OBSERVED_IN = "observed_in"
    HAS_EVIDENCE = "has_evidence"
    SUPPORTS = "supports"
    CONTRADICTS = "contradicts"
    AFFECTS = "affects"
    DEPENDS_ON = "depends_on"
    MISSING_SOURCE = "missing_source"


class GraphNode(BaseModel):
    """Graph node with typed label and provenance attributes."""

    node_id: str
    node_type: GraphNodeType
    label: str
    attributes: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """Directed graph edge preserving rationale and relationship semantics."""

    source_id: str
    target_id: str
    edge_type: GraphEdgeType
    attributes: dict[str, Any] = Field(default_factory=dict)


class EvidenceGraph(BaseModel):
    """Lightweight graph connecting incidents, evidence, components, deps & hypotheses.

    Invariants:
    - Existing evidence nodes cannot be silently overwritten with different SHA-256 hashes.
    - Contradicting evidence edges are preserved alongside supporting edges.
    - Unavailable sources remain explicitly represented as MISSING_SOURCE nodes/edges.
    """

    nodes: dict[str, GraphNode] = Field(default_factory=dict)
    edges: list[GraphEdge] = Field(default_factory=list)

    def _add_edge_once(
        self,
        source_id: str,
        target_id: str,
        edge_type: GraphEdgeType,
        attributes: Optional[dict[str, Any]] = None,
    ) -> None:
        attrs = dict(attributes or {})
        for existing in self.edges:
            if (
                existing.source_id == source_id
                and existing.target_id == target_id
                and existing.edge_type == edge_type
                and existing.attributes == attrs
            ):
                return
        self.edges.append(
            GraphEdge(
                source_id=source_id,
                target_id=target_id,
                edge_type=edge_type,
                attributes=attrs,
            )
        )

    def add_incident(self, signal: IncidentSignal) -> str:
        node_id = f"incident:{signal.incident_id}"
        self.nodes[node_id] = GraphNode(
            node_id=node_id,
            node_type=GraphNodeType.INCIDENT,
            label=signal.title,
            attributes={
                "incident_id": signal.incident_id,
                "source_system": signal.source_system,
                "input_channel": signal.input_channel.value,
                "environment": signal.environment,
                "observed_at": signal.observed_at.isoformat() if signal.observed_at else None,
                "received_at": signal.received_at.isoformat(),
            },
        )
        for comp in signal.affected_service_hints:
            self.add_component(comp, incident_id=signal.incident_id)
        return node_id

    def add_evidence(self, item: EvidenceItem) -> str:
        node_id = f"evidence:{item.evidence_id}"
        existing = self.nodes.get(node_id)
        if existing is not None:
            existing_hash = existing.attributes.get("content_sha256")
            if existing_hash != item.content_sha256:
                raise ValueError(
                    f"Evidence integrity violation: cannot overwrite '{item.evidence_id}' "
                    f"with different SHA-256 hash."
                )
            return node_id

        self.nodes[node_id] = GraphNode(
            node_id=node_id,
            node_type=GraphNodeType.EVIDENCE,
            label=f"{item.source.value}: {item.source_identifier}",
            attributes={
                "evidence_id": item.evidence_id,
                "source": item.source.value,
                "source_identifier": item.source_identifier,
                "retrieval_timestamp": item.retrieval_timestamp.isoformat(),
                "original_timestamp": (
                    item.original_timestamp.isoformat() if item.original_timestamp else None
                ),
                "source_reliability": item.source_reliability.value,
                "content_sha256": item.content_sha256,
                "evidence_provenance": item.metadata.get("evidence_provenance", "actual_retrieved"),
                "prompt_injection_flagged": item.prompt_injection_flagged,
                "redactions_applied": item.redactions_applied,
                "incident_id": item.associated_incident_id,
            },
        )
        incident_node_id = f"incident:{item.associated_incident_id}"
        if incident_node_id in self.nodes:
            self._add_edge_once(incident_node_id, node_id, GraphEdgeType.HAS_EVIDENCE)
        return node_id

    def add_component(
        self,
        component_name: str,
        *,
        incident_id: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> str:
        clean = component_name.strip()
        node_id = f"component:{clean}"
        if node_id not in self.nodes:
            self.nodes[node_id] = GraphNode(
                node_id=node_id,
                node_type=GraphNodeType.COMPONENT,
                label=clean,
                attributes={"component": clean, **dict(metadata or {})},
            )
        if incident_id is not None:
            incident_node_id = f"incident:{incident_id}"
            if incident_node_id in self.nodes:
                self._add_edge_once(incident_node_id, node_id, GraphEdgeType.AFFECTS)
        return node_id

    def add_dependency(
        self,
        component_name: str,
        depends_on: str,
        *,
        relationship: str = "depends_on",
    ) -> None:
        src_id = self.add_component(component_name)
        dst_clean = depends_on.strip()
        dst_id = f"component:{dst_clean}"
        if dst_id not in self.nodes:
            self.nodes[dst_id] = GraphNode(
                node_id=dst_id,
                node_type=GraphNodeType.DEPENDENCY,
                label=dst_clean,
                attributes={"component": dst_clean},
            )
        self._add_edge_once(
            src_id,
            dst_id,
            GraphEdgeType.DEPENDS_ON,
            attributes={"relationship": relationship},
        )

    def add_hypothesis(self, hypothesis: Hypothesis, *, incident_id: str) -> str:
        node_id = f"hypothesis:{hypothesis.hypothesis_id}"
        self.nodes[node_id] = GraphNode(
            node_id=node_id,
            node_type=GraphNodeType.HYPOTHESIS,
            label=hypothesis.title,
            attributes={
                "hypothesis_id": hypothesis.hypothesis_id,
                "failure_domain": hypothesis.failure_domain.value,
                "status": hypothesis.status.value,
                "score": hypothesis.score,
                "incident_id": incident_id,
            },
        )
        incident_node_id = f"incident:{incident_id}"
        if incident_node_id in self.nodes:
            self._add_edge_once(incident_node_id, node_id, GraphEdgeType.OBSERVED_IN)
        for ev_id in hypothesis.supporting_evidence_ids:
            if f"evidence:{ev_id}" in self.nodes:
                self.link_evidence_to_hypothesis(ev_id, hypothesis.hypothesis_id, supports=True)
        for ev_id in hypothesis.contradicting_evidence_ids:
            if f"evidence:{ev_id}" in self.nodes:
                self.link_evidence_to_hypothesis(ev_id, hypothesis.hypothesis_id, supports=False)
        return node_id

    def link_evidence_to_hypothesis(
        self,
        evidence_id: str,
        hypothesis_id: str,
        *,
        supports: bool,
        rationale: str = "",
    ) -> None:
        ev_node = f"evidence:{evidence_id}"
        hyp_node = f"hypothesis:{hypothesis_id}"
        if ev_node not in self.nodes:
            raise KeyError(f"Evidence node '{evidence_id}' not found in graph.")
        if hyp_node not in self.nodes:
            raise KeyError(f"Hypothesis node '{hypothesis_id}' not found in graph.")
        edge_type = GraphEdgeType.SUPPORTS if supports else GraphEdgeType.CONTRADICTS
        attrs = {"rationale": rationale} if rationale else {}
        self._add_edge_once(ev_node, hyp_node, edge_type, attributes=attrs)

    def add_unavailable_source(
        self,
        incident_id: str,
        record: UnavailableSourceRecord,
    ) -> str:
        node_id = f"unavailable:{incident_id}:{record.source.value}:{record.source_identifier}"
        self.nodes[node_id] = GraphNode(
            node_id=node_id,
            node_type=GraphNodeType.UNAVAILABLE_SOURCE,
            label=f"UNAVAILABLE: {record.source_identifier}",
            attributes={
                "source": record.source.value,
                "source_identifier": record.source_identifier,
                "reason": record.reason,
                "diagnostic_impact": record.diagnostic_impact,
                "checked_at": record.checked_at.isoformat(),
                "incident_id": incident_id,
            },
        )
        incident_node_id = f"incident:{incident_id}"
        if incident_node_id in self.nodes:
            self._add_edge_once(incident_node_id, node_id, GraphEdgeType.MISSING_SOURCE)
        return node_id

    def trace_incident_evidence(self, incident_id: str) -> list[GraphNode]:
        inc_node = f"incident:{incident_id}"
        results: list[GraphNode] = []
        seen: set[str] = set()
        for edge in self.edges:
            if edge.source_id == inc_node and edge.edge_type == GraphEdgeType.HAS_EVIDENCE:
                if edge.target_id in self.nodes and edge.target_id not in seen:
                    seen.add(edge.target_id)
                    results.append(self.nodes[edge.target_id])
        return results

    def get_hypothesis_evidence(self, hypothesis_id: str) -> dict[str, list[GraphNode]]:
        hyp_node = f"hypothesis:{hypothesis_id}"
        supporting: list[GraphNode] = []
        contradicting: list[GraphNode] = []
        for edge in self.edges:
            if edge.target_id != hyp_node:
                continue
            node = self.nodes.get(edge.source_id)
            if node is None:
                continue
            if edge.edge_type == GraphEdgeType.SUPPORTS:
                supporting.append(node)
            elif edge.edge_type == GraphEdgeType.CONTRADICTS:
                contradicting.append(node)
        return {"supporting": supporting, "contradicting": contradicting}

    def get_contradictions(self) -> list[dict[str, Any]]:
        contradictions: list[dict[str, Any]] = []
        for edge in self.edges:
            if edge.edge_type == GraphEdgeType.CONTRADICTS:
                ev_node = self.nodes.get(edge.source_id)
                hyp_node = self.nodes.get(edge.target_id)
                contradictions.append(
                    {
                        "evidence_id": ev_node.attributes.get("evidence_id") if ev_node else edge.source_id,
                        "hypothesis_id": hyp_node.attributes.get("hypothesis_id") if hyp_node else edge.target_id,
                        "rationale": edge.attributes.get("rationale", ""),
                        "content_sha256": ev_node.attributes.get("content_sha256") if ev_node else None,
                    }
                )
        return contradictions

    def trace_dependencies(self, component_name: str) -> list[str]:
        """Cycle-safe BFS returning downstream dependencies of a component."""
        start_id = f"component:{component_name.strip()}"
        if start_id not in self.nodes:
            return []
        visited: set[str] = {start_id}
        ordered_deps: list[str] = []
        queue: deque[str] = deque([start_id])

        while queue:
            current = queue.popleft()
            for edge in self.edges:
                if edge.source_id == current and edge.edge_type == GraphEdgeType.DEPENDS_ON:
                    nxt = edge.target_id
                    if nxt not in visited:
                        visited.add(nxt)
                        node = self.nodes.get(nxt)
                        ordered_deps.append(node.label if node else nxt)
                        queue.append(nxt)
        return ordered_deps

    def get_unavailable_sources(self, incident_id: str) -> list[GraphNode]:
        inc_node = f"incident:{incident_id}"
        return [
            self.nodes[edge.target_id]
            for edge in self.edges
            if edge.source_id == inc_node
            and edge.edge_type == GraphEdgeType.MISSING_SOURCE
            and edge.target_id in self.nodes
        ]

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvidenceGraph:
        return cls.model_validate(data)
