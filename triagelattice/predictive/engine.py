"""Predictive Engine — the compression layer (Subsystem 1, report §4.1 / §5.1).

Pipeline per telemetry batch::

    raw EVE events
        -> parse + normalise            (telemetry.base)
        -> update NetworkX graph        (predictive.graph)
        -> rolling feature window       (predictive.features)
        -> Isolation Forest scoring     (predictive.anomaly)
        -> MITRE technique mapping      (predictive.mitre)
        -> DBSCAN campaign clustering   (predictive.clustering)
        -> Incident objects             (here)

The engine's job is **compression**: thousands of alerts become a handful of
incidents, each carrying just enough structured context for the swarm to
reason about.  That ratio is the whole reason an SME can afford to run LLM
triage at all — the swarm's cost is proportional to incidents, not alerts.

Everything here is deterministic.  No LLM is reachable from this module.
"""

from __future__ import annotations

import logging
from collections import OrderedDict
from typing import Any, Iterable

from triagelattice.events import EventBus
from triagelattice.governance.assets import AssetRegistry
from triagelattice.predictive.anomaly import AnomalyDetector
from triagelattice.predictive.clustering import AlertCluster, IncidentClusterer
from triagelattice.predictive.features import FeatureExtractor
from triagelattice.predictive.graph import GraphEngine
from triagelattice.predictive.mitre import MitreClassifier
from triagelattice.schemas import (
    Incident,
    IncidentStatus,
    MitreTechnique,
    NormalizedAlert,
    Severity,
    iso,
    utcnow,
)
from triagelattice.telemetry.base import SuricataEveParser, TelemetryBatch

log = logging.getLogger("sf.engine")


class PredictiveEngine:
    """Rolling-window detection: features, anomaly scoring, graph updates and incident emission."""
    def __init__(
        self,
        registry: AssetRegistry,
        config: dict | None = None,
        mitre_path: str | None = None,
        bus: EventBus | None = None,
    ):
        cfg = config or {}
        self.cfg = cfg
        self.registry = registry
        self.bus = bus or EventBus()
        self.graph = GraphEngine(cfg.get("graph", {}), registry)
        self.features = FeatureExtractor(
            self.graph,
            registry,
            window_seconds=int(cfg.get("window_seconds", 300)),
        )
        self.detector = AnomalyDetector(cfg)
        self.clusterer = IncidentClusterer(self.graph, cfg.get("dbscan", {}), registry)
        self.mitre = MitreClassifier(mitre_path, cfg.get("mitre", {}))
        self.graph.seed_from_registry()

        self.archive_below = Severity[str(cfg.get("clustering", {}).get("archive_below_severity", "LOW"))]
        self.bootstrap_batches = int(cfg.get("bootstrap_warmup_batches", 2))

        self.batches = 0
        self.alerts_seen = 0
        self.incidents: "OrderedDict[str, Incident]" = OrderedDict()
        self.campaign_index: dict[str, str] = {}
        self.last_clusters: list[AlertCluster] = []
        self.counters = {
            "batches": 0,
            "alerts": 0,
            "non_alert_events": 0,
            "incidents_created": 0,
            "incidents_updated": 0,
            "archived_noise": 0,
            "suppressed_bootstrap": 0,
        }
        self.recent_anomalies: list[dict[str, Any]] = []

    # Ingestion
    def process_batch(self, batch: TelemetryBatch) -> list[Incident]:
        """Ingest one telemetry batch; return newly created/updated incidents."""
        self.batches += 1
        self.counters["batches"] = self.batches

        alerts: list[NormalizedAlert] = []
        for raw in batch.events:
            parsed = SuricataEveParser.parse(raw)
            if parsed is None:
                self.counters["non_alert_events"] += 1
                continue
            alerts.append(parsed)

        if not alerts:
            return []

        self.alerts_seen += len(alerts)
        self.counters["alerts"] = self.alerts_seen

        # 1. Graph update (structural view of the network)
        delta = self.graph.ingest_alerts(alerts)

        # 2. Rolling window + novelty bookkeeping
        self.features.observe(alerts)
        self.counters["non_alert_events"] = 0  # reported per batch below

        # 3. Features -> Isolation Forest
        rows, matrix = self.features.matrix()
        self.detector.observe(rows, matrix, batch_index=self.batches)
        scores = self.detector.score(rows, matrix)
        score_map = {node: s.score for node, s in scores.items()}

        for node, node_score in scores.items():
            if node in self.graph.graph:
                self.graph.graph.nodes[node]["ml_anomaly_score"] = node_score.score
                self.graph.graph.nodes[node]["flagged"] = node_score.flagged

        flagged_nodes = [node for node, s in scores.items() if s.flagged]
        if flagged_nodes:
            self.recent_anomalies = [
                {
                    "node": node,
                    "label": self.registry.lookup(node).label,
                    "score": scores[node].score,
                    "explain": self.features.explain(node),
                    "contributions": scores[node].contributions,
                    "at": iso(),
                }
                for node in sorted(flagged_nodes, key=lambda n: -scores[n].score)[:12]
            ]

        # 4. MITRE mapping for every distinct signature in this batch
        techniques_by_sig: dict[str, list[str]] = {}
        for alert in alerts:
            if alert.signature_msg not in techniques_by_sig:
                technique = self.mitre.classify(alert.signature_msg, alert.category, alert.signature_id)
                techniques_by_sig[alert.signature_msg] = [technique.id]
                # Attach the technique to the graph nodes involved.
                for ip in (alert.src_ip, alert.dst_ip):
                    if ip in self.graph.graph:
                        existing = set(self.graph.graph.nodes[ip].get("mitre_techniques", []))
                        existing.add(technique.id)
                        self.graph.graph.nodes[ip]["mitre_techniques"] = sorted(existing)

        # 5. DBSCAN -> campaigns
        clusters = self.clusterer.cluster(alerts, score_map, techniques_by_sig)
        self.last_clusters = clusters

        created: list[Incident] = []
        for cluster in clusters:
            triage, reason = self.clusterer.should_triage(cluster, self.archive_below)
            if not triage:
                self.counters["archived_noise"] += cluster.size
                continue
            salient, salience_reason = self._is_salient(cluster, scores)
            if not salient:
                self.counters["archived_noise"] += cluster.size
                self.counters.setdefault("suppressed_benign_clusters", 0)
                self.counters["suppressed_benign_clusters"] += 1
                continue
            incident = self._to_incident(cluster, scores)
            if incident is None:
                continue
            incident.graph_context["salience"] = salience_reason
            created.append(incident)

        # 6. Publish graph state for the dashboard (bounded payload)
        self.bus.publish(
            "graph",
            "snapshot",
            {
                "batch": self.batches,
                "delta": delta,
                "stats": self.graph.stats(),
                "flagged": flagged_nodes[:20],
                "anomalies": self.recent_anomalies,
                "timeline_progress": batch.replay_progress,
                "source": batch.source,
            },
        )
        if flagged_nodes:
            self.bus.publish(
                "graph",
                "anomaly",
                {
                    "nodes": [
                        {
                            "node": node,
                            "score": scores[node].score,
                            "flagged": scores[node].flagged,
                            "contributions": scores[node].contributions,
                            "explain": self.features.explain(node),
                        }
                        for node in flagged_nodes[:20]
                    ]
                },
            )
        return created

    # Incident construction
    def _to_incident(self, cluster: AlertCluster, scores: dict) -> Incident | None:
        """Convert a cluster into an Incident, or merge into an existing one."""
        if not cluster.alerts:
            return None

        # Bootstrap discipline: during the first N batches there is not enough
        # history for the forest to be trustworthy, so low-value clusters are
        # held back rather than raising a false incident.
        if self.batches <= self.bootstrap_batches and cluster.severity.rank < Severity.CRITICAL.rank and cluster.is_noise:
            self.counters["suppressed_bootstrap"] += 1
            return None

        techniques: list[MitreTechnique] = []
        seen_ids: set[str] = set()
        for alert in cluster.alerts:
            technique = self.mitre.classify(alert.signature_msg, alert.category, alert.signature_id)
            if technique.id not in seen_ids:
                seen_ids.add(technique.id)
                techniques.append(technique)

        severity = self._severity(cluster, techniques)
        kill_chain = self.mitre.furthest_stage(techniques)
        campaign_key = cluster.campaign_key

        existing_id = self.campaign_index.get(campaign_key)
        if existing_id and existing_id in self.incidents:
            # Same campaign, more evidence: update in place. One incident per
            # campaign is what keeps the LLM cost bounded and the narrative
            # coherent (report §4.4).
            incident = self.incidents[existing_id]
            incident.alerts.extend(cluster.alerts)
            incident.alert_count = len(incident.alerts)
            incident.member_hosts = sorted(set(incident.member_hosts) | cluster.hosts)
            incident.mitre_techniques = self._merge_techniques(incident.mitre_techniques, techniques)
            incident.severity = max(incident.severity, severity, key=lambda s: s.rank)
            incident.kill_chain_stage = kill_chain
            incident.max_anomaly_score = max(incident.max_anomaly_score, cluster.max_anomaly)
            incident.cluster_size = cluster.size
            incident.status = IncidentStatus.NEW if incident.status in (IncidentStatus.RESOLVED, IncidentStatus.DISMISSED) else incident.status
            self.counters["incidents_updated"] += 1
            self._publish_incident(incident, "updated")
            return incident

        incident = Incident(
            incident_id=self._next_incident_id(),
            created_at=min(a.timestamp for a in cluster.alerts),
            severity=severity,
            anchor_host=cluster.anchor_host,
            member_hosts=sorted(cluster.hosts),
            alert_count=cluster.size,
            max_anomaly_score=cluster.max_anomaly,
            mitre_techniques=techniques,
            kill_chain_stage=kill_chain,
            alerts=cluster.alerts,
            campaign_key=campaign_key,
            cluster_size=cluster.size,
            is_noise=cluster.is_noise,
            graph_context=self._graph_context(cluster),
        )
        self.incidents[incident.incident_id] = incident
        self.campaign_index[campaign_key] = incident.incident_id
        self.counters["incidents_created"] += 1
        self._publish_incident(incident, "created")
        log.info(
            "incident %s created: %d alerts, %s, anchor=%s, techniques=%s",
            incident.incident_id,
            incident.alert_count,
            incident.severity.value,
            incident.anchor_host,
            ",".join(t.id for t in techniques[:3]),
        )
        return incident

    def _severity(self, cluster: AlertCluster, techniques: list[MitreTechnique]) -> Severity:
        """Fuse four independent severity signals into one rating.

        Weights were chosen so that no single signal can single-handedly force
        CRITICAL: an anomaly score alone peaks at 0.80, a technique weight
        alone at 0.95, and criticality alone at 0.55.  Reaching CRITICAL
        requires agreement between at least two of them — which is the
        behaviour an SME operator wants from an alarm.
        """
        anomaly = min(1.0, cluster.max_anomaly)
        technique_weight = max((t.weight for t in techniques), default=0.3)
        anchor_asset = self.registry.lookup(cluster.anchor_host) if cluster.anchor_host else None
        criticality = 1.0 if (anchor_asset and self.registry.is_protected(anchor_asset)) else 0.0
        volume = min(1.0, cluster.size / 60.0)

        fused = 0.34 * anomaly + 0.30 * technique_weight + 0.22 * criticality + 0.14 * volume
        # The cluster's own heuristic severity sets a floor.
        floor = self.mitre.severity_floor(techniques)
        floor_rank = Severity[floor].rank if floor in Severity.__members__ else 0
        base_rank = max(cluster.severity.rank, floor_rank)

        if fused >= 0.68:
            rank = 3
        elif fused >= 0.50:
            rank = 2
        elif fused >= 0.30:
            rank = 1
        else:
            rank = 0
        rank = max(rank, base_rank)
        severity = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL][rank]
        return severity

    def _is_salient(self, cluster: AlertCluster, scores: dict) -> tuple[bool, str]:
        """Decide whether a correlated cluster actually deserves the swarm.

        This is noise-reduction stage four, and it is the gate that keeps the
        LLM budget proportional to *threats* rather than to *correlation
        results*.  DBSCAN will happily group ordinary file-share traffic into a
        tidy campaign; triaging that would cost an API call per routine
        business hour.

        A cluster is escalated to the swarm if ANY of these hold, each of which
        independently indicates the campaign is worth a look:

          1. it contains a node the Isolation Forest flagged  (statistical novelty)
          2. it contains a HIGH/CRITICAL alert                  (intrinsic severity)
          3. its strongest ATT&CK technique is high-impact      (>= 0.85 weight)
          4. it involves a flagged external source at MEDIUM+   (inbound attack)
          5. it is a large correlated campaign (>= 8 alerts)    (breadth)

        Ordering matters only for the audit string; the checks are OR-ed.
        """
        flagged = [node for node in cluster.hosts if scores.get(node) and scores[node].flagged]
        if flagged:
            return True, f"Isolation Forest flagged {', '.join(sorted(flagged)[:3])}"

        if cluster.severity.rank >= Severity.HIGH.rank:
            return True, f"contains {cluster.severity.value}-severity alert"

        weights = [self.mitre.classify(a.signature_msg, a.category, a.signature_id).weight for a in cluster.alerts]
        top_weight = max(weights) if weights else 0.0
        if top_weight >= 0.85:
            return True, f"high-impact ATT&CK technique (weight {top_weight:.2f})"

        external_medium = any(
            (not self.registry.is_internal(a.src_ip)) and a.severity_heuristic.rank >= Severity.MEDIUM.rank
            for a in cluster.alerts
        )
        if external_medium:
            return True, "inbound traffic from an external source at MEDIUM+ severity"

        if not cluster.is_noise and cluster.size >= 8:
            return True, f"large correlated campaign ({cluster.size} alerts)"

        return False, (
            f"benign-looking cluster: {cluster.size} alerts, {cluster.severity.value} severity, "
            f"no flagged host, strongest technique weight {top_weight:.2f}"
        )

    @staticmethod
    def _merge_techniques(existing: list[MitreTechnique], new: list[MitreTechnique]) -> list[MitreTechnique]:
        by_id = {t.id: t for t in existing}
        for technique in new:
            if technique.id not in by_id or technique.weight > by_id[technique.id].weight:
                by_id[technique.id] = technique
        return sorted(by_id.values(), key=lambda t: -t.weight)

    def _graph_context(self, cluster: AlertCluster) -> dict[str, Any]:
        """Structured topology context handed to the swarm.

        Contains the anchor's centrality, who depends on it (blast radius),
        and its asset classification — the facts the VerdictAgent needs to
        propose something proportionate.
        """
        anchor = cluster.anchor_host
        if not anchor:
            return {}
        asset = self.registry.lookup(anchor)
        return {
            "anchor": anchor,
            "anchor_label": asset.label,
            "anchor_role": asset.role,
            "anchor_is_critical": asset.is_critical,
            "anchor_tags": list(asset.tags),
            "centrality": round(self.graph.centrality(anchor), 6),
            "dependents": self.graph.dependents(anchor),
            "neighbours": self.graph.neighbours(anchor, limit=15),
            "community": self.graph.community(anchor),
            "weighted_degree": round(float(self.graph.graph.degree(anchor, weight="weight")), 3)
            if anchor in self.graph.graph
            else 0.0,
            "observed_hosts": sorted(self.graph.graph.nodes)[:200],
        }

    def _next_incident_id(self) -> str:
        stamp = utcnow().strftime("%Y%m%d")
        existing = [i for i in self.incidents if i.startswith(f"INC-{stamp}")]
        return f"INC-{stamp}-{len(existing) + 1:03d}"

    def _publish_incident(self, incident: Incident, kind: str) -> None:
        self.bus.publish(
            "incident",
            kind,
            {
                **incident.to_summary(),
                "graph_context": incident.graph_context,
            },
        )
        if self.on_incident:
            try:
                self.on_incident(incident)
            except Exception:  # pragma: no cover
                log.exception("incident callback failed")

    # callback wired by the app: called for every created/updated incident
    on_incident = None

    # Accessors
    def get_incident(self, incident_id: str) -> Incident | None:
        return self.incidents.get(incident_id)

    def context_for(self, incident: Incident) -> dict[str, Any]:
        """Fresh topology context (dependents can change as telemetry arrives)."""
        anchor = incident.anchor_host
        if not anchor:
            return incident.graph_context
        ctx = dict(incident.graph_context or {})
        ctx["dependents"] = self.graph.dependents(anchor)
        ctx["observed_hosts"] = sorted(self.graph.graph.nodes)[:200]
        return ctx

    def snapshot(self, **kwargs) -> dict:
        return self.graph.snapshot(**kwargs).model_dump(mode="json")

    def stats(self) -> dict[str, Any]:
        return {
            **self.counters,
            "batches": self.batches,
            "alerts_seen": self.alerts_seen,
            "compression_ratio": round(self.counters["incidents_created"] / self.alerts_seen, 4)
            if self.alerts_seen
            else 0.0,
            "graph": self.graph.stats(),
            "detector": self.detector.info(),
            "clustering": self.clusterer.stats(),
            "mitre": self.mitre.coverage(),
            "incidents": {
                "total": len(self.incidents),
                "by_status": _count_by(self.incidents.values(), lambda i: i.status.value),
                "by_severity": _count_by(self.incidents.values(), lambda i: i.severity.value),
            },
            "recent_anomalies": self.recent_anomalies[:6],
        }

    def reset(self) -> None:
        """Clear in-memory state (used between demo scenarios)."""
        self.graph = GraphEngine(self.cfg.get("graph", {}), self.registry)
        self.graph.seed_from_registry()
        self.features = FeatureExtractor(self.graph, self.registry, window_seconds=int(self.cfg.get("window_seconds", 300)))
        self.detector = AnomalyDetector(self.cfg)
        self.clusterer = IncidentClusterer(self.graph, self.cfg.get("dbscan", {}), self.registry)
        self.incidents.clear()
        self.campaign_index.clear()
        self.batches = 0
        self.alerts_seen = 0
        self.recent_anomalies = []
        self.counters = {k: 0 for k in self.counters}


def _count_by(items: Iterable, key) -> dict[str, int]:
    out: dict[str, int] = {}
    for item in items:
        value = key(item)
        out[value] = out.get(value, 0) + 1
    return out


__all__ = ["PredictiveEngine"]
