"""DBSCAN incident clustering (report §5.1.4, FR4).

The problem: a single Nmap sweep generates thousands of Suricata alerts.  The
LLM swarm must see **one** incident, not 5,000 — both because API cost scales
linearly with calls, and because an analyst cannot triage 5,000 rows.

DBSCAN is the right tool because:

* the number of clusters is unknown in advance (attacks come in any quantity),
* it discovers arbitrarily shaped clusters (a campaign is not a sphere),
* it explicitly labels *noise* — isolated low-severity alerts need no incident
  at all, which is the pipeline's second noise-reduction stage.

Points live in a custom metric space — (time, topology distance, severity) —
rather than raw IP space: two alerts are "close" if they happened near in time,
between near-topology hosts, at similar severity.  This makes the cluster
semantically meaningful instead of merely geometric.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Sequence

import numpy as np

try:
    from sklearn.cluster import DBSCAN

    SKLEARN_AVAILABLE = True
except Exception:  # pragma: no cover
    SKLEARN_AVAILABLE = False

from triagelattice.predictive.graph import GraphEngine
from triagelattice.schemas import NormalizedAlert, Severity, short_hash

log = logging.getLogger("sf.cluster")

# Correlation dimensions, in the order expected by the distance function.
#   0: time (seconds, scaled)   1: topology hops (0..max)   2: severity rank
CORR_DIM = 3


@dataclass
class AlertCluster:
    """A correlated campaign of alerts."""

    cluster_id: int
    alerts: list[NormalizedAlert] = field(default_factory=list)
    is_noise: bool = False
    hosts: set[str] = field(default_factory=set)
    severity: Severity = Severity.LOW
    max_anomaly: float = 0.0
    anchor_host: str = ""
    technique_ids: list[str] = field(default_factory=list)
    member_scores: dict[str, float] = field(default_factory=dict)

    @property
    def size(self) -> int:
        return len(self.alerts)

    @property
    def campaign_key(self) -> str:
        """Stable identity so the same campaign across batches maps to one incident."""
        hosts = sorted(self.hosts)
        techniques = ",".join(sorted(set(self.technique_ids)))
        bucket = int(self.alerts[0].timestamp.timestamp() // 300) if self.alerts else 0
        return short_hash(",".join(hosts[:6]), techniques, bucket)

    def to_dict(self) -> dict:
        return {
            "cluster_id": self.cluster_id,
            "size": self.size,
            "is_noise": self.is_noise,
            "hosts": sorted(self.hosts),
            "severity": self.severity.value,
            "max_anomaly": round(self.max_anomaly, 4),
            "anchor_host": self.anchor_host,
            "techniques": sorted(set(self.technique_ids)),
            "campaign_key": self.campaign_key,
        }


class IncidentClusterer:
    """Wraps DBSCAN over a custom temporal-topological metric."""

    def __init__(
        self,
        graph: GraphEngine,
        config: dict | None = None,
        registry=None,
    ):
        cfg = config or {}
        self.graph = graph
        self.registry = registry
        self.eps = float(cfg.get("eps", 0.55))
        self.min_samples = int(cfg.get("min_samples", 2))
        self.time_scale = float(cfg.get("time_scale_seconds", 90))
        self.topology_hops = int(cfg.get("topology_hops", 3))
        self.last_run: dict[str, Any] = {}


    def build_features(self, alerts: Sequence[NormalizedAlert]) -> np.ndarray:
        """Map each alert into the correlation space."""
        if not alerts:
            return np.zeros((0, CORR_DIM))
        base = min(a.timestamp.timestamp() for a in alerts)
        rows = []
        for alert in alerts:
            dt = (alert.timestamp.timestamp() - base) / self.time_scale
            hops = self.graph.graph_distance(alert.src_ip, alert.dst_ip, self.topology_hops)
            sev = alert.severity_heuristic.rank / 3.0
            rows.append([dt, hops / max(1, self.topology_hops), sev])
        return np.asarray(rows, dtype=float)


    def cluster(
        self,
        alerts: Sequence[NormalizedAlert],
        scores: dict[str, float] | None = None,
        techniques: dict[str, list[str]] | None = None,
    ) -> list[AlertCluster]:
        """Group alerts into campaigns; noise points are returned separately."""
        alerts = list(alerts)
        if not alerts:
            return []

        scores = scores or {}
        techniques = techniques or {}
        data = self.build_features(alerts)

        # DBSCAN must run even for a single alert: with min_samples > 1 the
        # library labels it -1 (noise), which is exactly the semantics the
        # archive stage relies on.  Short-circuiting to the fallback here would
        # silently promote every isolated alert into a triaged incident.
        if SKLEARN_AVAILABLE:
            model = DBSCAN(
                eps=self.eps,
                min_samples=self.min_samples,
                metric="euclidean",
                n_jobs=1,
            )
            labels = model.fit_predict(data)
        else:
            labels = self._fallback_labels(alerts)  # pragma: no cover - sklearn present in prod

        clusters: dict[int, AlertCluster] = {}
        for idx, label in enumerate(labels):
            label = int(label)
            cluster = clusters.setdefault(
                label,
                AlertCluster(cluster_id=label, is_noise=(label == -1)),
            )
            alert = alerts[idx]
            cluster.alerts.append(alert)
            cluster.hosts.add(alert.src_ip)
            cluster.hosts.add(alert.dst_ip)
            if alert.severity_heuristic.rank > cluster.severity.rank:
                cluster.severity = alert.severity_heuristic
            cluster.max_anomaly = max(
                cluster.max_anomaly,
                float(scores.get(alert.src_ip, 0.0)),
                float(scores.get(alert.dst_ip, 0.0)),
            )
            for host in (alert.src_ip, alert.dst_ip):
                if host in scores:
                    cluster.member_scores[host] = max(cluster.member_scores.get(host, 0.0), scores[host])
            cluster.technique_ids.extend(techniques.get(alert.signature_msg, []))

        result = [self._finalise(c) for c in clusters.values()]
        # Deterministic ordering: largest, most severe, most anomalous first.
        result.sort(key=lambda c: (c.is_noise, -c.size, -c.severity.rank, -c.max_anomaly))
        self.last_run = {
            "input_alerts": len(alerts),
            "clusters": sum(1 for c in result if not c.is_noise),
            "noise_points": sum(c.size for c in result if c.is_noise),
            "largest_cluster": max((c.size for c in result if not c.is_noise), default=0),
            "eps": self.eps,
            "min_samples": self.min_samples,
            "algorithm": "DBSCAN" if SKLEARN_AVAILABLE else "fallback-time-bucket",
        }
        return result


    @staticmethod
    def _finalise(cluster: AlertCluster) -> AlertCluster:
        cluster.technique_ids = sorted(set(cluster.technique_ids))
        if not cluster.anchor_host and cluster.member_scores:
            # The anchor is the host with the highest anomaly score in the
            # campaign — the most likely patient zero for the narrative.
            cluster.anchor_host = max(cluster.member_scores.items(), key=lambda kv: kv[1])[0]
        elif not cluster.anchor_host and cluster.alerts:
            cluster.anchor_host = cluster.alerts[0].src_ip
        return cluster

    @staticmethod
    def _fallback_labels(alerts: Sequence[NormalizedAlert]) -> list[int]:  # pragma: no cover
        """Time-bucket fallback if scikit-learn is unavailable."""
        buckets: dict[int, int] = {}
        labels: list[int] = []
        for alert in alerts:
            key = int(alert.timestamp.timestamp() // 120)
            labels.append(buckets.setdefault(key, len(buckets)))
        return labels


    def should_triage(self, cluster: AlertCluster, archive_below: Severity = Severity.LOW) -> tuple[bool, str]:
        """Decide whether a cluster becomes an incident (report §5.1.4).

        * clustered campaigns  -> always triaged
        * isolated noise points -> triaged only if HIGH or above, else archived

        This is noise-reduction stage three, and the one that protects the
        LLM budget: a lone low-severity policy alert must never cost an API call.
        """
        if not cluster.is_noise:
            return True, f"correlated campaign of {cluster.size} alerts"
        if cluster.severity.rank > archive_below.rank:
            return True, f"isolated {cluster.severity.value} alert exceeds the archive threshold"
        return False, f"isolated {cluster.severity.value} noise point archived (below {archive_below.value})"

    def stats(self) -> dict:
        return dict(self.last_run)


__all__ = ["IncidentClusterer", "AlertCluster"]
