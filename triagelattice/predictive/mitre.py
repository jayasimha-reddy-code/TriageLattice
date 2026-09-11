"""MITRE ATT&CK classifier (report §5.1.5, FR10 partial).

A deterministic, rule-based signature-to-technique mapper.  It is deliberately
**not** an LLM call:

* it costs nothing and adds no latency to the critical path,
* it works when the LLM budget is exhausted or the provider is down,
* and it gives the LLM agents a *fixed* vocabulary to reason about, which
  measurably improves narrative consistency.

Mapping accuracy is measured against the ground-truth technique each CALDERA
scenario executes (§7.4), so keeping this deterministic also keeps that
metric meaningful.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from triagelattice.schemas import MitreTechnique

log = logging.getLogger("sf.mitre")


class MitreClassifier:
    """Maps alert signatures and context to ATT&CK techniques from ``config/mitre_map.yaml``."""
    def __init__(self, mapping_path: str | Path | None = None, config: dict | None = None):
        cfg = config or {}
        self.fallback_id = str(cfg.get("fallback_technique", "T1595"))
        self.rules: list[dict[str, Any]] = []
        self.kill_chain_order: list[str] = []
        self.severity_map: dict[int, str] = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW"}
        self._technique_index: dict[str, dict] = {}
        self.hits = 0
        self.misses = 0

        if mapping_path and Path(mapping_path).exists():
            self._load(Path(mapping_path))
        else:
            log.warning("MITRE map not found at %s — classifier degraded", mapping_path)


    def _load(self, path: Path) -> None:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for rule in data.get("techniques", []) or []:
            matches = [str(m).lower() for m in rule.get("match", [])]
            if not matches:
                continue
            self.rules.append({**rule, "_matches": matches})
            self._technique_index.setdefault(
                str(rule.get("id")),
                {
                    "id": rule.get("id"),
                    "name": rule.get("name", ""),
                    "tactic": rule.get("tactic", ""),
                    "kill_chain": rule.get("kill_chain", "Exploitation"),
                },
            )
        self.kill_chain_order = [str(s) for s in data.get("kill_chain_order", []) or []]
        self.severity_map = {
            int(k): str(v) for k, v in (data.get("suricata_severity_map", {}) or {}).items()
        } or self.severity_map
        log.info("MITRE classifier loaded %d signature rules, %d techniques", len(self.rules), len(self._technique_index))


    def classify(self, signature_msg: str, category: str = "", signature_id: int = 0) -> MitreTechnique:
        """Map one Suricata signature to an ATT&CK technique."""
        haystack = f"{signature_msg} {category}".lower()
        for rule in self.rules:
            if any(token in haystack for token in rule["_matches"]):
                self.hits += 1
                return MitreTechnique(
                    id=str(rule.get("id")),
                    name=str(rule.get("name", "")),
                    tactic=str(rule.get("tactic", "")),
                    kill_chain=str(rule.get("kill_chain", "Exploitation")),
                    weight=float(rule.get("weight", 0.5)),
                    matched_signature=signature_msg,
                )
        self.misses += 1
        return self.fallback(signature_msg)

    def fallback(self, signature_msg: str = "") -> MitreTechnique:
        """Unmapped signatures become 'Active Scanning' rather than 'unknown'.

        Choosing a concrete low-weight technique keeps the downstream narrative
        coherent; emitting 'unknown' invites the LLM to invent a technique.
        """
        return MitreTechnique(
            id=self.fallback_id,
            name="Active Scanning",
            tactic="Reconnaissance",
            kill_chain="Reconnaissance",
            weight=0.3,
            matched_signature=signature_msg or None,
        )


    def classify_many(self, signature_msgs: list[str]) -> list[MitreTechnique]:
        out: list[MitreTechnique] = []
        seen: set[str] = set()
        for msg in signature_msgs:
            technique = self.classify(msg)
            if technique.id not in seen:
                seen.add(technique.id)
                out.append(technique)
        return out

    def furthest_stage(self, techniques: list[MitreTechnique]) -> str:
        """Kill-chain stage of the most advanced technique observed."""
        if not techniques:
            return "Reconnaissance"
        order = self.kill_chain_order or [
            "Reconnaissance",
            "Weaponisation",
            "Delivery",
            "Exploitation",
            "Lateral Movement",
            "Command & Control",
            "Actions on Objectives",
        ]
        best = "Reconnaissance"
        best_rank = -1
        for technique in techniques:
            stage = technique.kill_chain
            rank = order.index(stage) if stage in order else 0
            if rank > best_rank or (rank == best_rank and technique.weight > 0):
                best_rank = rank
                best = stage
        return best

    def severity_floor(self, techniques: list[MitreTechnique]) -> str:
        """Minimum severity implied by the technique mix.

        A technique with weight ≥ 0.9 (RCE, ransomware, credential dumping)
        cannot be dismissed as a low-severity event even if Suricata's own
        severity field says otherwise.
        """
        top = max((t.weight for t in techniques), default=0.0)
        if top >= 0.95:
            return "CRITICAL"
        if top >= 0.8:
            return "HIGH"
        if top >= 0.5:
            return "MEDIUM"
        return "LOW"

    def coverage(self) -> dict:
        return {
            "rules": len(self.rules),
            "techniques": len(self._technique_index),
            "matched": self.hits,
            "unmatched": self.misses,
            "match_rate": round(self.hits / (self.hits + self.misses), 3) if (self.hits + self.misses) else 0.0,
        }

    def technique_meta(self, technique_id: str) -> dict:
        return self._technique_index.get(technique_id, {})


__all__ = ["MitreClassifier"]
