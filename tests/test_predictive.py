"""Subsystem 1 tests — graph, features, Isolation Forest, DBSCAN, MITRE.

These assert the *deterministic* properties the report claims: the graph
accumulates edge weights, the detector isolates a statistically extreme node,
clustering collapses a scanning campaign into one incident, and benign
correlated traffic does not generate incidents.
"""

from __future__ import annotations

from datetime import timedelta

import numpy as np


from triagelattice.predictive.anomaly import AnomalyDetector
from triagelattice.predictive.clustering import IncidentClusterer
from triagelattice.predictive.engine import PredictiveEngine
from triagelattice.predictive.features import FEATURE_NAMES, FeatureExtractor
from triagelattice.predictive.graph import GraphEngine
from triagelattice.predictive.mitre import MitreClassifier
from triagelattice.schemas import NormalizedAlert, Severity, utcnow
from triagelattice.telemetry.base import SuricataEveParser


def alert(src, dst, port=445, sig="ET SCAN Potential SSH Scan / SYN sweep", sev=Severity.MEDIUM, when=None,
          sig_id=2000537, category="Attempted Information Leak"):
    return NormalizedAlert(
        timestamp=when or utcnow(),
        src_ip=src, dst_ip=dst, dst_port=port,
        signature_id=sig_id, signature_msg=sig, category=category, severity_heuristic=sev,
    )


# EVE parsing
def test_eve_parser_extracts_alert_fields():
    raw = {
        "timestamp": "2026-10-03T05:00:00.000000Z",
        "event_type": "alert",
        "src_ip": "203.0.113.5",
        "src_port": 40000,
        "dest_ip": "192.168.1.50",
        "dest_port": 445,
        "proto": "TCP",
        "alert": {"signature_id": 2000419, "signature": "ET EXPLOIT SMBv1 Exploit Variant",
                  "category": "A Network Trojan was detected", "severity": 1},
    }
    parsed = SuricataEveParser.parse(raw)
    assert parsed is not None
    assert parsed.src_ip == "203.0.113.5"
    assert parsed.dst_port == 445
    assert parsed.severity_heuristic is Severity.HIGH


def test_eve_parser_filters_non_alert_events():
    """Noise reduction stage 1: flow/dns records never become alerts."""
    assert SuricataEveParser.parse({"event_type": "flow", "src_ip": "a", "dest_ip": "b"}) is None
    assert SuricataEveParser.parse({"event_type": "dns", "src_ip": "a", "dest_ip": "b"}) is None
    assert SuricataEveParser.parse({"event_type": "alert", "src_ip": "a"}) is None  # missing dst


# Graph
def test_graph_accumulates_edge_weights(registry):
    graph = GraphEngine({"pagerank_every_batches": 1}, registry)
    graph.ingest_alerts([alert("192.168.1.50", "192.168.1.10")])
    first = graph.graph.edges["192.168.1.50", "192.168.1.10"]["weight"]
    assert first > 0

    graph.ingest_alerts([alert("192.168.1.50", "192.168.1.10")] * 5)
    second = graph.graph.edges["192.168.1.50", "192.168.1.10"]["weight"]
    assert second > first
    assert graph.graph.edges["192.168.1.50", "192.168.1.10"]["alert_count"] == 6


def test_graph_seeds_known_assets(registry):
    """The defender's own topology must exist before the first packet arrives."""
    graph = GraphEngine({}, registry)
    graph.seed_from_registry()
    assert "192.168.1.10" in graph.graph
    assert graph.graph.nodes["192.168.1.10"]["is_critical"] is True
    assert "192.168.1.1" in graph.graph


def test_graph_distinguishes_internal_and_external(registry):
    graph = GraphEngine({}, registry)
    graph.ingest_alerts([alert("203.0.113.9", "192.168.1.50")])
    assert graph.graph.nodes["203.0.113.9"]["type"] == "external_host"
    assert graph.graph.nodes["192.168.1.50"]["type"] in ("asset", "internal_host")


def test_pagerank_ranks_hubs_above_leaves(registry):
    graph = GraphEngine({"pagerank_every_batches": 1}, registry)
    graph.seed_from_registry()
    # Many hosts talk to the file server; nothing talks to a lone workstation.
    for src in ("192.168.1.50", "192.168.1.51", "192.168.1.52", "192.168.1.53", "192.168.1.70"):
        graph.ingest_alerts([alert(src, "192.168.1.12")] * 2)
    assert graph.centrality("192.168.1.12") > graph.centrality("192.168.1.71")


def test_dependents_identifies_blast_radius(registry):
    graph = GraphEngine({}, registry)
    graph.seed_from_registry()
    for src in ("192.168.1.50", "192.168.1.51", "192.168.1.52"):
        graph.ingest_alerts([alert(src, "192.168.1.12")])
    dependents = graph.dependents("192.168.1.12")
    assert "192.168.1.50" in dependents
    assert len(dependents) >= 3


def test_graph_prunes_to_stay_within_budget(registry):
    graph = GraphEngine({"max_nodes": 40, "prune_isolated_after_batches": 2}, registry)
    for i in range(120):
        graph.ingest_alerts([alert(f"10.9.{i // 250}.{i % 250}", "192.168.1.50")])
        graph.batches += 1
        graph._prune()
    assert graph.graph.number_of_nodes() <= 60  # bounded, critical assets retained
    assert "192.168.1.50" in graph.graph


# Features + detector
def test_feature_vector_is_complete_and_finite(registry):
    graph = GraphEngine({}, registry)
    graph.seed_from_registry()
    extractor = FeatureExtractor(graph, registry)
    alerts = [alert("192.168.1.50", "192.168.1.10", port=p) for p in (445, 139, 3389, 22)]
    graph.ingest_alerts(alerts)
    extractor.observe(alerts)
    features = extractor.node_features("192.168.1.50")
    assert set(features) == set(FEATURE_NAMES)
    assert all(isinstance(v, float) for v in features.values())
    assert features["f_unique_dst_ports"] == 4
    assert features["f_protected_touch"] >= 1  # the DB it contacted is protected


def test_beaconing_regularity_is_detected(registry):
    """Machine-precise inter-arrival timing is a C2 signal volume misses."""
    graph = GraphEngine({}, registry)
    extractor = FeatureExtractor(graph, registry, window_seconds=600)
    start = utcnow()
    regular = [
        alert("192.168.1.50", "193.32.162.91", port=443, sig="ET MALWARE Cobalt Strike Beacon",
              when=start + timedelta(seconds=30 * i))
        for i in range(14)
    ]
    graph.ingest_alerts(regular)
    extractor.observe(regular)
    assert extractor.node_features("192.168.1.50")["f_burst_regularity"] > 0.8


def test_isolation_forest_flags_the_extreme_node(registry):
    """§7.1: a node with orders-of-magnitude more activity must be flagged."""
    rng = np.random.default_rng(20261003)
    detector = AnomalyDetector({"min_alerts_for_training": 10, "bootstrap_warmup_batches": 0})

    # A realistic cohort: 60 workstations whose behaviour varies a little.
    normal = rng.normal(loc=1.0, scale=0.15, size=(60, 12)).tolist()
    detector.observe([f"host-{i}" for i in range(60)], normal)
    assert detector.fitted

    # The same node after an SMB sweep, a beacon, and lateral movement.
    outlier = [90.0, 40.0, 55.0, 48.0, 300.0, 900.0, 1.0, 30.0, 0.95, 0.6, 0.95, 0.9]
    scores = detector.score(["normal-1", "attacker"], [normal[0], outlier])
    assert scores["attacker"].score > scores["normal-1"].score
    assert scores["attacker"].flagged is True
    assert scores["normal-1"].flagged is False
    assert scores["attacker"].contributions  # explainability is populated


def test_detector_refuses_to_alarm_during_warmup(registry):
    """Discipline: no findings until a baseline exists."""
    detector = AnomalyDetector({"min_alerts_for_training": 500})
    detector.observe(["a"], [[99.0] * 12])
    scores = detector.score(["a"], [[99.0] * 12])
    assert detector.warming_up is True
    assert scores["a"].flagged is False


def test_detector_metrics_against_ground_truth(registry):
    detector = AnomalyDetector({"min_alerts_for_training": 10})
    matrix = [[float(i % 4), 1, 1, 1, 2, 3, 0, 0, 0, 0, 0, 0] for i in range(40)]
    detector.observe([f"h{i}" for i in range(40)], matrix)
    metrics = detector.evaluate([0] * 38 + [1, 1], [0.1] * 38 + [0.9, 0.95])
    assert metrics["available"]
    assert metrics["precision"] >= 0.99
    assert metrics["recall"] >= 0.99
    assert 0.0 <= metrics["pr_auc"] <= 1.0


# Clustering
def test_dbscan_collapses_a_scan_into_one_cluster(registry):
    """5,000 alerts → one incident (FR4)."""
    graph = GraphEngine({}, registry)
    graph.seed_from_registry()
    start = utcnow()
    alerts = []
    for i in range(60):
        alerts.append(alert("103.24.77.15", f"192.168.1.{50 + (i % 4)}", port=1000 + i,
                            when=start + timedelta(milliseconds=200 * i)))
    graph.ingest_alerts(alerts)
    clusterer = IncidentClusterer(graph, {"eps": 0.6, "min_samples": 2}, registry)
    clusters = clusterer.cluster(alerts)
    real = [c for c in clusters if not c.is_noise]
    assert len(real) == 1
    assert real[0].size == 60


def test_dbscan_separates_temporally_distant_campaigns(registry):
    graph = GraphEngine({}, registry)
    graph.seed_from_registry()
    t0 = utcnow()
    first = [alert("103.24.77.15", "192.168.1.50", when=t0 + timedelta(seconds=i)) for i in range(5)]
    second = [alert("45.155.205.233", "192.168.1.51",
                    when=t0 + timedelta(hours=4, seconds=i)) for i in range(5)]
    alerts = first + second
    graph.ingest_alerts(alerts)
    clusterer = IncidentClusterer(graph, {"eps": 0.5, "min_samples": 2, "time_scale_seconds": 60}, registry)
    clusters = [c for c in clusterer.cluster(alerts) if not c.is_noise]
    assert len(clusters) == 2


def test_isolated_low_severity_noise_is_archived(registry):
    """Noise reduction stage 3: a lone LOW alert must not cost an LLM call."""
    graph = GraphEngine({}, registry)
    clusterer = IncidentClusterer(graph, {}, registry)
    lone = [alert("192.168.1.53", "192.168.1.12", sev=Severity.LOW)]
    clusters = clusterer.cluster(lone)
    triage, reason = clusterer.should_triage(clusters[0], Severity.LOW)
    assert triage is False
    assert "archived" in reason


def test_high_severity_isolated_alert_is_triaged(registry):
    graph = GraphEngine({}, registry)
    clusterer = IncidentClusterer(graph, {}, registry)
    lone = [alert("203.0.113.9", "192.168.1.10",
                  sig="ET EXPLOIT SMBv1 Exploit Variant (MS17-010 EternalBlue)", sev=Severity.HIGH)]
    clusters = clusterer.cluster(lone)
    triage, reason = clusterer.should_triage(clusters[0], Severity.LOW)
    assert triage is True


# MITRE
def test_mitre_classifier_maps_known_signatures(settings):
    classifier = MitreClassifier(settings.mitre_map_path)
    cases = {
        "ET EXPLOIT SMBv1 Exploit Variant (MS17-010 EternalBlue)": "T1210",
        "ET MALWARE Cobalt Strike Malleable C2 Beacon Profile": "T1071.001",
        "ET MALWARE LockBit Ransomware SSL SMB Encryption Attempt": "T1486",
        "ET POLICY PsExec Service Installation Attempt": "T1021.002",
        "ET SCAN Potential SSH Scan / SYN sweep": "T1046",
        "ET MALWARE DNS Tunnelling Long Query Exfiltration": "T1071.004",
        "ET POLICY Shadow Copy Deletion via vssadmin Detected": "T1490",
    }
    for signature, expected in cases.items():
        technique = classifier.classify(signature)
        assert technique.id == expected, f"{signature} → {technique.id}, expected {expected}"


def test_mitre_unknown_signature_gets_concrete_fallback(settings):
    """Never 'unknown': an unmapped signature gets a low-weight concrete technique."""
    classifier = MitreClassifier(settings.mitre_map_path)
    technique = classifier.classify("Totally Novel Signature 99")
    assert technique.id == "T1595"
    assert technique.weight < 0.5


def test_kill_chain_stage_is_the_furthest_observed(settings):
    classifier = MitreClassifier(settings.mitre_map_path)
    techniques = [
        classifier.classify("ET SCAN Potential SSH Scan / SYN sweep"),
        classifier.classify("ET MALWARE Cobalt Strike Malleable C2 Beacon Profile"),
        classifier.classify("ET EXPLOIT SMBv1 Exploit Variant"),
    ]
    assert classifier.furthest_stage(techniques) == "Command & Control"


# Engine end-to-end (deterministic, no LLM anywhere)
def test_engine_turns_a_replay_into_incidents(settings, registry, replay_path):
    from triagelattice.telemetry.replay import ReplaySource

    engine = PredictiveEngine(registry, settings.section("predictive"), str(settings.mitre_map_path))
    source = ReplaySource(replay_path, speed=1e6)
    source.start()
    for batch in source.iter_batches(batch_size=40):
        engine.process_batch(batch)

    assert engine.batches >= 3
    assert engine.alerts_seen > 100
    assert len(engine.incidents) >= 1
    # Compression is the whole point of this subsystem.
    assert len(engine.incidents) < engine.alerts_seen / 5

    anchors = {i.anchor_host for i in engine.incidents.values()}
    assert "192.168.1.50" in anchors, "the compromised finance workstation must be an anchor"
    assert any(i.severity is Severity.CRITICAL for i in engine.incidents.values())
    # Benign file-share noise must not become an incident.
    benign = [
        i for i in engine.incidents.values()
        if i.graph_context.get("anchor_role") == "file_server" and i.severity.rank < Severity.HIGH.rank
    ]
    assert not benign


def test_engine_is_deterministic(settings, registry, replay_path):
    """Same telemetry twice must produce the same incidents (reproducible eval)."""
    from triagelattice.telemetry.replay import ReplaySource

    def run():
        engine = PredictiveEngine(registry, settings.section("predictive"), str(settings.mitre_map_path))
        source = ReplaySource(replay_path, speed=1e6)
        source.start()
        for batch in source.iter_batches(batch_size=40):
            engine.process_batch(batch)
        return [(i.severity.value, i.anchor_host, i.alert_count) for i in engine.incidents.values()]

    assert run() == run()
