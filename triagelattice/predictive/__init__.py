"""Subsystem 1 — Predictive / Analysis Engine (report §5.1).

    ingestion  ->  graph (NetworkX)  ->  features  ->  Isolation Forest
               ->  DBSCAN clustering  ->  incident (one per campaign)

This subsystem is entirely deterministic: given the same telemetry it produces
the same incidents, which is what makes the swarm's behaviour reproducible and
the evaluation in Chapter 7 meaningful.
"""

from triagelattice.predictive.schemas import (
    GraphSnapshot,
    MitreTechnique,
    ThreatGraphEdge,
    ThreatGraphNode,
)

__all__ = [
    "GraphSnapshot",
    "MitreTechnique",
    "ThreatGraphEdge",
    "ThreatGraphNode",
]
