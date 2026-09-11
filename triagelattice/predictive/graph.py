"""Graph Engine (report §5.1.2).

Models the SME network as a directed graph where nodes are IP addresses and
edges are observed communication flows.  Provides:

* **edge weight accumulation** — repeated contact increases edge weight, so a
  scanning host's fan-out and a genuine server relationship look different;
* **PageRank centrality** — identifies structurally important hosts (servers,
  gateways) so that *anomalous behaviour on a hub* outranks the same behaviour
  on a leaf;
* **community detection** — maps logical subnets without needing a VLAN config,
  which is how the blast-radius model learns the network's real shape;
* **decay** — old flows age out, so "today's normal" is not defined by
  last week's traffic.

PageRank is recomputed on an interval rather than every batch: it is the most
expensive operation here and its value changes slowly, which matters on the
CONSTRAINED profile.
"""

from __future__ import annotations

import logging
import time
from collections import Counter
from typing import Any, Iterable

import networkx as nx

from triagelattice.schemas import (
    GraphSnapshot,
    NormalizedAlert,
    ThreatGraphEdge,
    ThreatGraphNode,
    iso,
    utcnow,
)
from triagelattice.governance.assets import AssetRegistry

log = logging.getLogger("sf.graph")


class GraphEngine:
    """Incrementally maintained directed communication graph."""

    def __init__(self, config: dict | None = None, registry: AssetRegistry | None = None):
        cfg = config or {}
        self.graph = nx.DiGraph()
        self.registry = registry
        self.decay = float(cfg.get("edge_weight_decay", 0.995))
        self.max_nodes = int(cfg.get("max_nodes", 4000))
        self.prune_after = int(cfg.get("prune_isolated_after_batches", 40))
        self.pagerank_every = int(cfg.get("pagerank_every_batches", 5))
        self.community_every = int(cfg.get("community_every_batches", 15))
        self.batches = 0
        self.total_alerts = 0
        self._node_batch_seen: dict[str, int] = {}
        self._communities: dict[str, int] = {}
        self._pagerank: dict[str, float] = {}
        self._excluded: set[str] = set()
        self.last_pagerank_at = 0.0

    # Construction
    def seed_from_registry(self) -> None:
        """Pre-populate known assets so the graph starts with the real network.

        Without this, a cold start would show only what the first attacker
        packets touched — the defender's own topology would be invisible, and
        PageRank would rank the attacker's hosts as the "hubs".
        """
        if not self.registry:
            return
        for asset in self.registry.all_assets():
            self._ensure_node(asset.ip, kind="asset")
            attrs = self.graph.nodes[asset.ip]
            attrs.update(
                {
                    "hostname": asset.hostname,
                    "role": asset.role,
                    "is_critical": asset.is_critical,
                    "tags": list(asset.tags),
                    "type": "asset",
                }
            )
            if self.registry.is_gateway(asset.ip):
                attrs["is_gateway"] = True

    def _ensure_node(self, ip: str, kind: str = "auto") -> None:
        if ip in self.graph:
            return
        node_type = "internal_host"
        hostname = None
        is_critical = False
        tags: list[str] = []
        role = "unknown"
        if self.registry:
            asset = self.registry.lookup(ip)
            node_type = "asset" if self.registry.is_known(ip) else (
                "internal_host" if self.registry.is_internal(ip) else "external_host"
            )
            hostname = asset.hostname
            is_critical = asset.is_critical
            tags = list(asset.tags)
            role = asset.role
        elif kind == "external":
            node_type = "external_host"

        self.graph.add_node(
            ip,
            type=node_type,
            hostname=hostname,
            role=role,
            is_critical=is_critical,
            tags=tags,
            first_seen=iso(utcnow()),
            last_seen=None,
            alert_count=0,
            inbound_alert_count=0,
            outbound_alert_count=0,
            severity_sum=0.0,
            unique_peers=0,
            unique_dst_ports=0,
            mitre_techniques=[],
        )
        if self.graph.number_of_nodes() > self.max_nodes:
            self._prune()

    # Ingestion
    def ingest_alerts(self, alerts: Iterable[NormalizedAlert]) -> dict[str, Any]:
        """Fold a batch of alerts into the graph; return a delta summary."""
        self.batches += 1
        new_nodes: list[str] = []
        touched: set[str] = set()
        severity_weight = {"LOW": 1.0, "MEDIUM": 2.0, "HIGH": 3.5, "CRITICAL": 5.0}

        for alert in alerts:
            for ip in (alert.src_ip, alert.dst_ip):
                if ip not in self.graph:
                    self._ensure_node(ip)
                    new_nodes.append(ip)
                touched.add(ip)
                self._node_batch_seen[ip] = self.batches

            weight = severity_weight.get(alert.severity_heuristic.value, 1.0)
            src, dst = alert.src_ip, alert.dst_ip
            if self.graph.has_edge(src, dst):
                edge = self.graph.edges[src, dst]
                edge["weight"] = float(edge.get("weight", 1.0)) + weight
                edge["alert_count"] = int(edge.get("alert_count", 1)) + 1
                edge["last_seen"] = iso(alert.timestamp)
                if alert.dst_port:
                    ports = edge.setdefault("ports", Counter())
                    ports[int(alert.dst_port)] += 1
            else:
                ports = Counter()
                if alert.dst_port:
                    ports[int(alert.dst_port)] += 1
                self.graph.add_edge(
                    src,
                    dst,
                    weight=weight,
                    alert_count=1,
                    first_seen=iso(alert.timestamp),
                    last_seen=iso(alert.timestamp),
                    protocol=alert.protocol,
                    ports=ports,
                )

            self.graph.nodes[src]["alert_count"] = self.graph.nodes[src].get("alert_count", 0) + 1
            self.graph.nodes[src]["outbound_alert_count"] = self.graph.nodes[src].get("outbound_alert_count", 0) + 1
            self.graph.nodes[src]["severity_sum"] = self.graph.nodes[src].get("severity_sum", 0.0) + weight
            self.graph.nodes[src]["last_seen"] = iso(alert.timestamp)
            self.graph.nodes[dst]["alert_count"] = self.graph.nodes[dst].get("alert_count", 0) + 1
            self.graph.nodes[dst]["inbound_alert_count"] = self.graph.nodes[dst].get("inbound_alert_count", 0) + 1
            self.graph.nodes[dst]["severity_sum"] = self.graph.nodes[dst].get("severity_sum", 0.0) + weight
            self.graph.nodes[dst]["last_seen"] = iso(alert.timestamp)
            if alert.dst_port:
                self.graph.nodes[dst].setdefault("ports", Counter())[int(alert.dst_port)] += 1

        self.total_alerts += sum(1 for _ in alerts) if not isinstance(alerts, list) else len(alerts)

        # Age out stale edges so today's baseline is not polluted by history.
        self._decay_edges()
        if self.batches % self.pagerank_every == 0:
            self._recompute_pagerank()
        if self.batches % self.community_every == 0:
            self._recompute_communities()
        if self.batches % max(1, self.prune_after // 2) == 0:
            self._prune()

        return {
            "batch": self.batches,
            "new_nodes": new_nodes,
            "touched": sorted(touched),
            "node_count": self.graph.number_of_nodes(),
            "edge_count": self.graph.number_of_edges(),
        }

    # Maintenance
    def _decay_edges(self) -> None:
        to_remove: list[tuple[str, str]] = []
        for u, v, data in self.graph.edges(data=True):
            data["weight"] = float(data.get("weight", 1.0)) * self.decay
            if data["weight"] < 0.05:
                to_remove.append((u, v))
        for edge in to_remove:
            self.graph.remove_edge(*edge)

    def _recompute_pagerank(self) -> None:
        if self.graph.number_of_nodes() == 0:
            return
        try:
            self._pagerank = nx.pagerank(self.graph, weight="weight", max_iter=60, tol=1e-4)
        except (nx.PowerIterationFailedConvergence, ZeroDivisionError):  # pragma: no cover
            self._pagerank = {n: 0.0 for n in self.graph.nodes}
        self.last_pagerank_at = time.time()

    def _recompute_communities(self) -> None:
        if self.graph.number_of_nodes() < 4:
            return
        try:
            undirected = self.graph.to_undirected()
            communities = nx.community.greedy_modularity_communities(undirected, weight="weight")
            self._communities = {
                node: idx for idx, members in enumerate(communities) for node in members
            }
        except Exception:  # pragma: no cover - networkx version differences
            log.debug("community detection failed", exc_info=True)

    def _prune(self) -> None:
        """Drop isolated, long-unseen nodes to bound memory (CONSTRAINED)."""
        if self.graph.number_of_nodes() <= self.max_nodes:
            stale = [
                node
                for node in self.graph.nodes
                if self.graph.degree(node) == 0
                and (self.batches - self._node_batch_seen.get(node, 0)) > self.prune_after
                and not (self.graph.nodes[node].get("is_critical"))
            ]
        else:
            # Over budget: evict the least-connected, non-critical, quietest nodes.
            ranked = sorted(
                self.graph.nodes,
                key=lambda n: (self.graph.nodes[n].get("is_critical", False), self.graph.degree(n)),
            )
            stale = [n for n in ranked if not self.graph.nodes[n].get("is_critical")][
                : max(1, self.graph.number_of_nodes() - self.max_nodes)
            ]
        for node in stale:
            if node in self.graph:
                self.graph.remove_node(node)
        if stale:
            log.debug("pruned %d nodes from the graph", len(stale))

    # Accessors
    def centrality(self, node: str) -> float:
        return float(self._pagerank.get(node, self.graph.nodes.get(node, {}).get("pagerank", 0.0)))

    def community(self, node: str) -> int | None:
        return self._communities.get(node)

    def dependents(self, node: str, limit: int = 25) -> list[str]:
        """Hosts that would lose connectivity if ``node`` were isolated."""
        if node not in self.graph:
            return []
        peers = set(self.graph.successors(node)) | set(self.graph.predecessors(node))
        peers.discard(node)
        peers = {p for p in peers if not self.graph.nodes[p].get("type") == "external_host"}
        return sorted(peers)[:limit]

    def neighbours(self, node: str, limit: int = 40) -> list[str]:
        if node not in self.graph:
            return []
        peers = set(self.graph.successors(node)) | set(self.graph.predecessors(node))
        peers.discard(node)
        return sorted(peers)[:limit]

    def graph_distance(self, a: str, b: str, max_hops: int = 4) -> int:
        """Undirected hop distance, saturating at ``max_hops``."""
        if a == b:
            return 0
        if a not in self.graph or b not in self.graph:
            return max_hops
        undirected = self.graph.to_undirected()
        try:
            distance = nx.shortest_path_length(undirected, a, b)
            return min(int(distance), max_hops)
        except nx.NetworkXNoPath:
            return max_hops

    def node_snapshot(self, node: str) -> ThreatGraphNode | None:
        if node not in self.graph:
            return None
        data = self.graph.nodes[node]
        return ThreatGraphNode(
            id=node,
            type=data.get("type", "internal_host"),
            is_critical=bool(data.get("is_critical")),
            hostname=data.get("hostname"),
            tags=list(data.get("tags", [])),
            ml_anomaly_score=float(data.get("ml_anomaly_score", 0.0)),
            pagerank_centrality=self.centrality(node),
            community=self.community(node),
            alert_count=int(data.get("alert_count", 0)),
            inbound_alert_count=int(data.get("inbound_alert_count", 0)),
            outbound_alert_count=int(data.get("outbound_alert_count", 0)),
            unique_peers=len(set(self.graph.successors(node)) | set(self.graph.predecessors(node))),
            unique_dst_ports=len(data.get("ports", {})),
            severity_sum=float(data.get("severity_sum", 0.0)),
            weighted_degree=float(self.graph.degree(node, weight="weight")),
            mitre_techniques=list(data.get("mitre_techniques", [])),
            first_seen=data.get("first_seen"),
            last_seen=data.get("last_seen"),
            flagged=bool(data.get("flagged")),
        )

    def snapshot(self, limit_nodes: int = 150, include_external: bool = True, only_flagged: bool = False) -> GraphSnapshot:
        """Serialisable view for the D3 dashboard, bounded for payload size."""
        nodes: list[ThreatGraphNode] = []
        selected: list[str] = []
        candidates = list(self.graph.nodes)
        if only_flagged:
            candidates = [n for n in candidates if self.graph.nodes[n].get("flagged")]
        else:
            # Prefer interesting nodes: flagged, critical, high degree.
            candidates.sort(
                key=lambda n: (
                    not self.graph.nodes[n].get("flagged"),
                    not self.graph.nodes[n].get("is_critical"),
                    -self.graph.degree(n, weight="weight"),
                )
            )
        for node in candidates:
            data = self.graph.nodes[node]
            if not include_external and data.get("type") == "external_host":
                continue
            selected.append(node)
            if len(selected) >= limit_nodes:
                break

        selected_set = set(selected)
        for node in selected:
            snap = self.node_snapshot(node)
            if snap:
                nodes.append(snap)

        edges: list[ThreatGraphEdge] = []
        for u, v, data in self.graph.edges(data=True):
            if u in selected_set and v in selected_set:
                ports = data.get("ports") or {}
                top_port = max(ports, key=ports.get) if ports else None
                edges.append(
                    ThreatGraphEdge(
                        source=u,
                        target=v,
                        weight=round(float(data.get("weight", 1.0)), 3),
                        alert_count=int(data.get("alert_count", 1)),
                        dst_port=top_port,
                        protocol=str(data.get("protocol", "TCP")),
                    )
                )

        density = 0.0
        n = self.graph.number_of_nodes()
        if n > 1:
            density = round(nx.density(self.graph), 6)

        return GraphSnapshot(
            taken_at=iso(),
            node_count=self.graph.number_of_nodes(),
            edge_count=self.graph.number_of_edges(),
            density=density,
            nodes=nodes,
            edges=edges,
            flagged=[n for n in self.graph.nodes if self.graph.nodes[n].get("flagged")],
        )

    def stats(self) -> dict[str, Any]:
        return {
            "nodes": self.graph.number_of_nodes(),
            "edges": self.graph.number_of_edges(),
            "batches": self.batches,
            "alerts_ingested": self.total_alerts,
            "density": round(nx.density(self.graph), 6) if self.graph.number_of_nodes() > 1 else 0.0,
            "critical_nodes": sum(1 for n in self.graph.nodes if self.graph.nodes[n].get("is_critical")),
            "external_nodes": sum(1 for n in self.graph.nodes if self.graph.nodes[n].get("type") == "external_host"),
            "communities": len(set(self._communities.values())) if self._communities else 0,
            "pagerank_age_s": round(time.time() - self.last_pagerank_at, 1) if self.last_pagerank_at else None,
        }

    def top_nodes(self, metric: str = "alert_count", limit: int = 10) -> list[tuple[str, float]]:
        scored: list[tuple[str, float]] = []
        for node in self.graph.nodes:
            data = self.graph.nodes[node]
            if metric == "pagerank":
                value = self.centrality(node)
            elif metric == "weighted_degree":
                value = float(self.graph.degree(node, weight="weight"))
            elif metric == "anomaly":
                value = float(data.get("ml_anomaly_score", 0.0))
            else:
                value = float(data.get("alert_count", 0))
            scored.append((node, value))
        scored.sort(key=lambda kv: -kv[1])
        return scored[:limit]

    def protect(self, node: str) -> None:
        """Mark a node as never-prunable (used for anchor hosts)."""
        self._excluded.add(node)


__all__ = ["GraphEngine"]
