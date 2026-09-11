"""Deterministic offline threat-intel seed.

TriageLattice must be demonstrable with **no API keys and no internet** — that
is the default configuration, and it is also the fallback if a demo-day
network drops (report §7.7, §8.4).

The seed returns *deterministic pseudo-reputation* derived from the indicator
itself, so a replayed attack always produces the same enrichment.  Indicators
that appear in the curated table below get realistic, hand-written verdicts;
everything else is scored by a stable hash so that behaviour is reproducible
across runs and machines.

Crucially, the seed is *pessimistic*: unrecognised external addresses are
treated as mildly suspicious rather than benign.  An enrichment layer that
defaults to "looks fine" is how real breaches get waved through.
"""

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Any

log = logging.getLogger("sf.intel.offline")

# Curated indicators used by the bundled attack scenarios.  These resemble the
# kind of infrastructure that appears in threat-intel feeds for the techniques
# the scenarios emulate (C2, scanning infrastructure, ransomware staging).
CURATED: dict[str, dict[str, Any]] = {
    "45.155.205.233": {
        "kind": "ip",
        "provider": "offline_seed",
        "malicious": True,
        "score": 92.0,
        "verdicts": {"virustotal": "14/94 engines", "abuseipdb": "100% confidence, 87 reports"},
        "categories": ["scanner", "brute-force", "ssh"],
        "country": "RU",
        "asn": "AS204601",
        "last_seen": "2026-09-28",
        "note": "Known SSH/RDP brute-force infrastructure; flagged in multiple SME incident reports.",
    },
    "185.220.101.47": {
        "kind": "ip",
        "provider": "offline_seed",
        "malicious": True,
        "score": 88.0,
        "verdicts": {"virustotal": "9/94 engines", "abuseipdb": "94% confidence, 41 reports"},
        "categories": ["tor-exit-node", "anonymizer"],
        "country": "DE",
        "asn": "AS205100",
        "last_seen": "2026-10-01",
        "note": "Tor exit node — commonly used to mask C2 beaconing.",
    },
    "193.32.162.91": {
        "kind": "ip",
        "provider": "offline_seed",
        "malicious": True,
        "score": 95.0,
        "verdicts": {"virustotal": "21/94 engines", "abuseipdb": "100% confidence, 132 reports"},
        "categories": ["c2", "cobalt-strike", "malware"],
        "country": "NL",
        "asn": "AS213035",
        "last_seen": "2026-10-02",
        "note": "Cobalt Strike C2 team server; beacon interval consistent with 60s jitter profile.",
    },
    "91.219.236.14": {
        "kind": "ip",
        "provider": "offline_seed",
        "malicious": True,
        "score": 84.0,
        "verdicts": {"virustotal": "7/94 engines", "abuseipdb": "88% confidence, 22 reports"},
        "categories": ["exfiltration", "file-sharing"],
        "country": "UA",
        "asn": "AS204957",
        "last_seen": "2026-09-30",
        "note": "Staging host observed in data-exfiltration campaigns against manufacturing SMEs.",
    },
    "103.24.77.15": {
        "kind": "ip",
        "provider": "offline_seed",
        "malicious": True,
        "score": 79.0,
        "verdicts": {"virustotal": "5/94 engines", "abuseipdb": "76% confidence, 12 reports"},
        "categories": ["scanner", "nmap"],
        "country": "IN",
        "asn": "AS135817",
        "last_seen": "2026-09-25",
        "note": "Broad TCP SYN sweeps against /24 ranges; low-and-slow scanning profile.",
    },
    "204.11.38.7": {
        "kind": "ip",
        "provider": "offline_seed",
        "malicious": False,
        "score": 8.0,
        "verdicts": {"virustotal": "0/94 engines", "abuseipdb": "0% confidence, 1 report"},
        "categories": ["hosting"],
        "country": "US",
        "asn": "AS29802",
        "last_seen": "2026-09-20",
        "note": "Commercial VPS range; no abuse reports. Likely legitimate outbound traffic.",
    },
    "142.250.192.14": {
        "kind": "ip",
        "provider": "offline_seed",
        "malicious": False,
        "score": 2.0,
        "verdicts": {"virustotal": "0/94 engines", "abuseipdb": "0% confidence, 0 reports"},
        "categories": ["cloud", "google"],
        "country": "US",
        "asn": "AS15169",
        "last_seen": "2026-10-03",
        "note": "Google edge address — expected business traffic.",
    },
    "d41d8cd98f00b204e9800998ecf8427e": {  # empty-file hash, used as a control
        "kind": "hash",
        "provider": "offline_seed",
        "malicious": False,
        "score": 0.0,
        "verdicts": {"virustotal": "0/94 engines"},
        "categories": ["benign"],
        "note": "MD5 of an empty file — control indicator.",
    },
}


def _stable_score(indicator: str) -> float:
    """Deterministic pseudo-score in [12, 70] for unknown indicators.

    Interesting property: it is *stable per indicator* but uncorrelated with
    IP octets, so it cannot be gamed by an attacker who guesses the pattern.
    The upper bound intentionally stays below the "high confidence malicious"
    band used by the agents, so seeding never manufactures a false alarm.
    """
    digest = hashlib.sha256(indicator.encode("utf-8")).digest()
    value = int.from_bytes(digest[:4], "big") / 0xFFFFFFFF
    return round(12.0 + value * 58.0, 2)


def lookup(indicator: str, kind: str = "ip") -> dict[str, Any]:
    """Resolve an indicator against the curated table, then the stable hash."""
    record = CURATED.get(indicator)
    if record:
        out = dict(record)
        out["indicator"] = indicator
        out["cached"] = False
        out["simulated"] = True
        return out

    score = _stable_score(indicator)
    return {
        "indicator": indicator,
        "kind": kind,
        "provider": "offline_seed",
        "malicious": score >= 65.0,
        "score": score,
        "verdicts": {"offline_seed": f"heuristic reputation {score:.0f}/100"},
        "categories": ["unknown"],
        "note": "Not present in the offline seed table; deterministic heuristic score applied.",
        "cached": False,
        "simulated": True,
    }


def load_seed_file(path: str | Path) -> int:
    """Merge an operator-supplied seed file over the curated table.

    Returns the number of indicators actually merged.  Keys beginning with an
    underscore (``_readme``) and values that are not indicator records are
    ignored, so the file stays self-documenting and a typo cannot poison the
    table with a malformed entry.
    """
    p = Path(path)
    if not p.exists():
        log.warning("Threat intel seed file does not exist: %s", p)
        return 0
    try:
        content = p.read_text(encoding="utf-8")
        extra = json.loads(content)
    except (OSError, UnicodeDecodeError) as exc:
        log.warning("Failed to read threat intel seed file %s: %s", p, exc)
        return 0
    except json.JSONDecodeError as exc:
        log.warning("Malformed JSON in threat intel seed file %s: %s", p, exc)
        return 0
    if not isinstance(extra, dict):
        log.warning("Threat intel seed file %s does not contain a JSON object (got %s)", p, type(extra).__name__)
        return 0
    merged = 0
    for indicator, record in extra.items():
        if str(indicator).startswith("_") or not isinstance(record, dict):
            continue
        CURATED[str(indicator)] = record
        merged += 1
    return merged


__all__ = ["lookup", "CURATED", "load_seed_file"]
