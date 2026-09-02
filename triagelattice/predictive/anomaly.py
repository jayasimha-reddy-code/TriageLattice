"""Anomaly detection — Isolation Forest over graph-aware features (§5.1.3).

Why Isolation Forest for an SME: it is unsupervised (no labelled attack data
exists for a small business), trains in milliseconds on a laptop CPU, is
robust to the heavy-tailed distributions that network features always have,
and produces a *ranking* rather than a hard label — which is exactly what a
triage pipeline wants.

Two refinements over a naive deployment:

1. **Dynamic threshold.**  A fixed score cutoff is wrong for both a quiet
   network and a noisy one.  We threshold on a rolling quantile with an
   absolute floor, so the detector adapts to the deployment's own baseline.
2. **Warm-up discipline.**  Until enough history exists, the model is not
   trusted: the engine stays in bootstrap mode and reports no anomalies rather
   than inventing them.  An unsupervised detector that screams on its first
   batch destroys operator trust permanently.

The module also implements the Chapter-7 evaluation metrics (precision, recall,
F1, PR-AUC) against labelled scenarios, plus the two baselines the report
requires for comparison.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score

    SKLEARN_AVAILABLE = True
except Exception:  # pragma: no cover
    SKLEARN_AVAILABLE = False

from triagelattice.predictive.features import FEATURE_NAMES

log = logging.getLogger("sf.anomaly")


@dataclass
class NodeScore:
    """One node's anomaly score together with the features that produced it."""
    node: str
    score: float  # normalised 0–1, higher = more anomalous
    raw: float = 0.0
    flagged: bool = False
    contributions: list[dict[str, Any]] = field(default_factory=list)


class AnomalyDetector:
    """Isolation Forest wrapper with dynamic thresholding and fallback."""

    def __init__(self, config: dict | None = None):
        cfg = config or {}
        self.contamination = float(cfg.get("contamination", 0.08))
        self.n_estimators = int(cfg.get("n_estimators", 120))
        self.random_state = int(cfg.get("random_state", 1337))
        self.dynamic_threshold = bool(cfg.get("dynamic_threshold", True))
        self.quantile = float(cfg.get("score_threshold_quantile", 0.93))
        self.floor = float(cfg.get("score_threshold_min", 0.55))
        self.min_training = int(cfg.get("min_alerts_for_training", 120))
        self.bootstrap_batches = int(cfg.get("bootstrap_warmup_batches", 2))

        self.model = None
        self.baseline: dict[str, dict[str, float]] = {}
        self.matrix_history: list[np.ndarray] = []
        self.obs_history: list[list[list[float]]] = []
        self.observations = 0
        self.fit_count = 0
        self.threshold = self.floor
        self.last_scores: dict[str, float] = {}


    @property
    def fitted(self) -> bool:
        return self.model is not None

    @property
    def warming_up(self) -> bool:
        return self.observations < self.min_training


    def observe(self, rows: list[str], matrix: Sequence[Sequence[float]], batch_index: int = 0) -> None:
        """Accumulate training data and (re)fit when there is enough of it."""
        if not matrix:
            return
        array = np.asarray(matrix, dtype=float)
        self.observations += int(array.shape[0])
        self.matrix_history.append(array)
        self.obs_history.append([list(map(float, row)) for row in array])
        # Bound memory: keep at most the last 30 batches of training data.
        if len(self.matrix_history) > 30:
            self.matrix_history = self.matrix_history[-30:]
            self.obs_history = self.obs_history[-30:]

        if self.observations >= self.min_training and SKLEARN_AVAILABLE:
            self._fit()
        elif self.observations >= self.min_training and not SKLEARN_AVAILABLE:  # pragma: no cover
            if batch_index % 10 == 1:
                log.warning("scikit-learn unavailable — using deterministic fallback detector")

    def _fit(self) -> None:
        data = np.vstack(self.matrix_history)
        if data.shape[0] < 8:
            return
        # Drop all-zero rows (hosts with no activity) so the forest models
        # *behaviour*, not idleness.
        active = data[np.abs(data).sum(axis=1) > 0]
        if active.shape[0] < 8:
            active = data
        contamination = float(np.clip(self.contamination, 0.01, 0.4))
        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=contamination,
            random_state=self.random_state,
            n_jobs=1,  # single-threaded: avoids 2-core contention on CONSTRAINED
            bootstrap=True,
            max_samples=min(512, active.shape[0]),
        )
        self.model.fit(active)
        self.fit_count += 1
        self.baseline = self._baseline(active)
        log.info(
            "Isolation Forest fitted (n_samples=%d, features=%d, contamination=%.2f)",
            active.shape[0],
            active.shape[1],
            contamination,
        )

    @staticmethod
    def _baseline(data: np.ndarray) -> dict[str, dict[str, float]]:
        """Per-feature mean/std used for explainable contribution analysis."""
        mean = data.mean(axis=0)
        std = data.std(axis=0)
        std[std == 0] = 1.0
        return {
            name: {"mean": float(mean[i]), "std": float(std[i])}
            for i, name in enumerate(FEATURE_NAMES)
            if i < len(mean)
        }


    def score(self, rows: list[str], matrix: Sequence[Sequence[float]]) -> dict[str, NodeScore]:
        """Score each node; returns normalised scores plus feature contributions."""
        if not rows:
            return {}
        data = np.asarray(matrix, dtype=float)

        if self.fitted:
            # decision_function: higher = more normal. Negate for anomaly-ness.
            raw = -self.model.decision_function(data)
            lo, hi = float(raw.min()), float(raw.max())
            normalised = (raw - lo) / (hi - lo) if hi > lo else np.full_like(raw, 0.5)
            # Push through a logistic so the score behaves like a probability
            # and is comparable across batches and across scenarios.
            scores = 1.0 / (1.0 + np.exp(-6.0 * (normalised - 0.5)))
        else:
            raw = np.array([_fallback_score(row) for row in data])
            scores = raw

        if self.dynamic_threshold:
            self.threshold = max(self.floor, float(np.quantile(scores, self.quantile)))

        results: dict[str, NodeScore] = {}
        for idx, node in enumerate(rows):
            value = float(scores[idx])
            flagged = value >= self.threshold and not self.warming_up
            results[node] = NodeScore(
                node=node,
                score=round(value, 4),
                raw=round(float(raw[idx]), 4),
                flagged=flagged,
                contributions=self.contributions(dict(zip(FEATURE_NAMES, data[idx]))) if flagged else [],
            )
        self.last_scores = {node: s.score for node, s in results.items()}
        return results

    def contributions(self, features: dict[str, float], top_k: int = 3) -> list[dict[str, Any]]:
        """Rank features by standardised deviation from the learned baseline."""
        if not self.baseline:
            return []
        out: list[dict[str, Any]] = []
        for name, value in features.items():
            stats = self.baseline.get(name)
            if not stats:
                continue
            z = (value - stats["mean"]) / (stats["std"] or 1.0)
            if abs(z) < 0.75:
                continue
            out.append(
                {
                    "feature": name,
                    "value": round(float(value), 4),
                    "baseline_mean": round(stats["mean"], 4),
                    "z_score": round(float(z), 2),
                    "direction": "elevated" if z > 0 else "suppressed",
                }
            )
        out.sort(key=lambda item: -abs(item["z_score"]))
        return out[:top_k]

    # Chapter 7 evaluation helpers
    def evaluate(self, y_true: Iterable[int], scores: Iterable[float], threshold: float | None = None) -> dict:
        """Precision / Recall / F1 / PR-AUC against a labelled scenario (§7.3)."""
        if not SKLEARN_AVAILABLE:  # pragma: no cover
            return {"available": False, "reason": "scikit-learn not installed"}
        y_true = np.asarray(list(y_true), dtype=int)
        scores = np.asarray(list(scores), dtype=float)
        cutoff = self.threshold if threshold is None else threshold
        y_pred = (scores >= cutoff).astype(int)
        if y_true.sum() == 0:
            return {
                "available": True,
                "note": "no positive labels in this scenario — metrics undefined",
                "threshold": round(float(cutoff), 4),
            }
        return {
            "available": True,
            "threshold": round(float(cutoff), 4),
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
            "pr_auc": round(float(average_precision_score(y_true, scores)), 4),
            "positives": int(y_true.sum()),
            "samples": int(len(y_true)),
            "flagged": int(y_pred.sum()),
        }

    def baseline_volume_threshold(self, rows: list[str], matrix: Sequence[Sequence[float]], k: float = 2.5) -> dict[str, float]:
        """Baseline 1: alert purely on volume (mean + k·std of f_alert_count)."""
        if not matrix:
            return {}
        volume_index = FEATURE_NAMES.index("f_alert_count")
        volumes = np.asarray([row[volume_index] for row in matrix], dtype=float)
        cutoff = float(volumes.mean() + k * (volumes.std() or 1.0))
        return {node: (1.0 if vol > cutoff else 0.0) for node, vol in zip(rows, volumes)}

    def baseline_random(self, rows: list[str], seed: int = 7) -> dict[str, float]:
        """Baseline 2: random classifier at the same positive rate."""
        rng = np.random.default_rng(seed)
        draw = rng.random(len(rows))
        cutoff = float(np.quantile(draw, 1.0 - self.contamination))
        return {node: (1.0 if value >= cutoff else 0.0) for node, value in zip(rows, draw)}

    def info(self) -> dict:
        return {
            "algorithm": "IsolationForest" if SKLEARN_AVAILABLE else "fallback-zscore",
            "fitted": self.fitted,
            "warming_up": self.warming_up,
            "observations": self.observations,
            "fits": self.fit_count,
            "threshold": round(self.threshold, 4),
            "quantile": self.quantile,
            "floor": self.floor,
            "contamination": self.contamination,
            "feature_count": len(FEATURE_NAMES),
            "features": FEATURE_NAMES,
        }


def _fallback_score(features: list[float]) -> float:
    """Deterministic fallback when scikit-learn is unavailable.

    A bounded, monotone combination of the most discriminative features.  It
    is materially worse than the forest but keeps the pipeline demonstrable on
    a machine that cannot install scikit-learn — an explicit requirement of
    the "zero out-of-pocket cost / any laptop" constraint.
    """
    idx = {name: i for i, name in enumerate(FEATURE_NAMES)}
    volume = features[idx["f_alert_count"]]
    peers = features[idx["f_unique_peers"]]
    ports = features[idx["f_unique_dst_ports"]]
    severity = features[idx["f_severity_sum"]]
    novel = features[idx["f_new_peer_ratio"]]
    raw = (
        0.35 * min(1.0, volume / 25.0)
        + 0.25 * min(1.0, peers / 12.0)
        + 0.20 * min(1.0, ports / 15.0)
        + 0.10 * min(1.0, severity / 40.0)
        + 0.10 * novel
    )
    return float(np.clip(raw, 0.0, 1.0))


__all__ = ["AnomalyDetector", "NodeScore", "SKLEARN_AVAILABLE"]
