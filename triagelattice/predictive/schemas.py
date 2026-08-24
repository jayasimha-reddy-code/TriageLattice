"""Domain schemas for predictive threat graphs, anomalies, and MITRE mapping."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from triagelattice.schemas_core import iso


class ThreatGraphNode(BaseModel):
    """One node of the threat graph with its current anomaly and centrality scores."""
    id: str
    type: Literal["internal_host", "external_host", "asset"] = "internal_host"
    is_critical: bool = False
    hostname: str | None = None
    tags: list[str] = Field(default_factory=list)
    ml_anomaly_score: float = 0.0
    gnn_compromised_prob: float | None = None
    pagerank_centrality: float = 0.0
    community: int | None = None
    alert_count: int = 0
    inbound_alert_count: int = 0
    outbound_alert_count: int = 0
    unique_peers: int = 0
    unique_dst_ports: int = 0
    severity_sum: float = 0.0
    weighted_degree: float = 0.0
    mitre_techniques: list[str] = Field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    flagged: bool = False


class ThreatGraphEdge(BaseModel):
    """A directed link between two hosts, weighted by recency and alert volume."""
    source: str
    target: str
    weight: float = 1.0
    alert_count: int = 1
    dst_port: int | None = None
    protocol: str = "TCP"


class GraphSnapshot(BaseModel):
    """The whole graph at one instant, as the Attack Graph tab consumes it."""
    taken_at: str = Field(default_factory=iso)
    node_count: int = 0
    edge_count: int = 0
    density: float = 0.0
    nodes: list[ThreatGraphNode] = Field(default_factory=list)
    edges: list[ThreatGraphEdge] = Field(default_factory=list)
    flagged: list[str] = Field(default_factory=list)


class MitreTechnique(BaseModel):
    """One ATT&CK technique matched to an alert, carrying the signature that matched."""
    id: str
    name: str
    tactic: str
    kill_chain: str = "Exploitation"
    weight: float = 0.5
    matched_signature: str | None = None


__all__ = [
    "GraphSnapshot",
    "MitreTechnique",
    "ThreatGraphEdge",
    "ThreatGraphNode",
]
