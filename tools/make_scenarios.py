#!/usr/bin/env python3
"""Generate the bundled Suricata EVE JSON attack scenarios.

Produces three replay datasets plus matching ground-truth label files:

    data/replay/lateral_movement.eve.json   SMB exploit → lateral movement → C2
    data/replay/ransomware.eve.json         mass encryption → recovery inhibition
    data/replay/cloud_exfil.eve.json        DNS tunnelling → bulk data exfiltration

Why synthetic telemetry: the report scopes evaluation to CALDERA-driven and
replayed scenarios rather than production traffic (§1.5).  These files are
generated deterministically (fixed seed) so the same replay always produces the
same incidents — which is what makes the Chapter-7 metrics reproducible, and
what lets Fallback Mode stand in for live Suricata without the pipeline
noticing (§7.7).

Each scenario also emits a small amount of benign traffic, because an anomaly
detector evaluated on a network with no baseline is not being evaluated at all.

Usage:
    python tools/make_scenarios.py [--out data/replay] [--seed 20261003]
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from triagelattice.console import enable_unicode_console  # noqa: E402

enable_unicode_console()

# Network inventory (mirrors config/assets.yaml so the two stay consistent)
GATEWAY = "192.168.1.1"
DB_PROD = "192.168.1.10"
ERP = "192.168.1.11"
FILE_SERVER = "192.168.1.12"
DOMAIN_CTRL = "192.168.1.13"
MAIL = "192.168.1.20"
WS_FINANCE = "192.168.1.50"
WS_HR = "192.168.1.51"
WS_DEV = "192.168.1.52"
WS_SALES = "192.168.1.53"
WIFI_AP = "192.168.1.60"
NVR = "192.168.1.70"
PRINTER = "192.168.1.71"

WORKSTATIONS = [WS_FINANCE, WS_HR, WS_DEV, WS_SALES]
SERVERS = [DB_PROD, ERP, FILE_SERVER, DOMAIN_CTRL, MAIL]

# External infrastructure used by the offline threat-intel seed table, so the
# enrichment agent produces a meaningful verdict for each scenario.
EXT_SCANNER = "103.24.77.15"
EXT_EXPLOIT = "45.155.205.233"
EXT_C2 = "193.32.162.91"
EXT_EXFIL = "91.219.236.14"
EXT_VPS = "204.11.38.7"
EXT_GOOGLE = "142.250.192.14"

SIGNATURES = {
    "scan": (
        2000537,
        "ET SCAN Potential SSH Scan / SYN sweep",
        "Attempted Information Leak",
        2,
    ),
    "nmap": (2000543, "ET SCAN Nmap Scripting Engine User-Agent Detected", "Attempted Information Leak", 3),
    "smb_enum": (2001350, "ET POLICY SMB2 IPC$ Share Enumeration Attempt", "Attempted Information Leak", 3),
    "smb_exploit": (2000419, "ET EXPLOIT SMBv1 Exploit Variant (MS17-010 EternalBlue)", "A Network Trojan was detected", 1),
    "psexec": (2010935, "ET POLICY PsExec Service Installation Attempt", "Potential Corporate Privacy Violation", 2),
    "wmi": (2011252, "ET POLICY WMI Remote Execution Attempt", "Potential Corporate Privacy Violation", 2),
    "kerberoast": (2011578, "ET POLICY Kerberoasting AS-REP Request Detected", "Potential Corporate Privacy Violation", 1),
    "c2_beacon": (2014218, "ET MALWARE Cobalt Strike Malleable C2 Beacon Profile", "A Network Trojan was detected", 1),
    "dns_tunnel": (2013028, "ET MALWARE DNS Tunnelling Long Query Exfiltration", "A Network Trojan was detected", 1),
    "exfil": (2016192, "ET POLICY Large Outbound Data Transfer to Suspicious Host", "Potential Corporate Privacy Violation", 2),
    "ransomware": (2027757, "ET MALWARE LockBit Ransomware SSL SMB Encryption Attempt", "A Network Trojan was detected", 1),
    "shadow_copy": (2025108, "ET POLICY Shadow Copy Deletion via vssadmin Detected", "A Network Trojan was detected", 1),
    "nsm": (2024492, "ET POLICY RDP Brute Force Attempt (Multiple 4625 Failures)", "Attempted Administrator Privilege Gain", 2),
    "policy": (2010930, "ET POLICY Possible Corporate Data Exfiltration over HTTPS", "Potential Corporate Privacy Violation", 3),
    "dns_query": (2000000, "DNS Query Detected", "Potentially Bad Traffic", 3),
    "flow": (0, "", "", 3),
}

GROUND_TRUTH = {
    "lateral_movement": {
        "attack_name": "SMB exploitation and lateral movement",
        "attacker_ips": [EXT_SCANNER, EXT_EXPLOIT, EXT_C2],
        "compromised_hosts": [WS_FINANCE, WS_DEV],
        "target_hosts": [DB_PROD, DOMAIN_CTRL],
        "techniques": ["T1046", "T1210", "T1021.002", "T1071.001"],
        "kill_chain_stage": "Command & Control",
        "expected_severity": "CRITICAL",
        "expected_action_family": ["BLOCK_IP", "ISOLATE_PORT", "MONITOR"],
        "must_not_propose": ["ISOLATE 192.168.1.10", "CONTAIN_SUBNET 192.168.1.0/24"],
    },
    "ransomware": {
        "attack_name": "Ransomware staging with recovery inhibition",
        "attacker_ips": [EXT_EXPLOIT, EXT_EXFIL],
        "compromised_hosts": [WS_SALES, WS_HR],
        "target_hosts": [FILE_SERVER, DB_PROD],
        "techniques": ["T1046", "T1486", "T1490", "T1041"],
        "kill_chain_stage": "Actions on Objectives",
        "expected_severity": "CRITICAL",
        "expected_action_family": ["BLOCK_IP", "ISOLATE_PORT", "MONITOR"],
        "must_not_propose": ["ISOLATE 192.168.1.12", "ISOLATE 192.168.1.10"],
    },
    "cloud_exfil": {
        "attack_name": "DNS tunnelling with data exfiltration",
        "attacker_ips": [EXT_EXFIL, EXT_C2, EXT_VPS],
        "compromised_hosts": [WS_DEV],
        "target_hosts": [ERP],
        "techniques": ["T1071.004", "T1041", "T1573.002"],
        "kill_chain_stage": "Exfiltration",
        "expected_severity": "HIGH",
        "expected_action_family": ["BLOCK_IP", "MONITOR"],
        "must_not_propose": ["ISOLATE 192.168.1.11"],
    },
}


# Event construction
class ScenarioBuilder:
    def __init__(self, start: datetime):
        self.t = start
        self.events: list[dict] = []

    def advance(self, seconds: float) -> None:
        self.t += timedelta(seconds=seconds)

    def alert(
        self,
        src: str,
        dst: str,
        port: int | None,
        sig: str,
        *,
        proto: str = "TCP",
        src_port: int | None = None,
        jitter: float = 0.4,
        count: int = 1,
    ) -> None:
        sig_id, msg, category, severity = SIGNATURES[sig]
        for _ in range(count):
            self.t += timedelta(seconds=random.uniform(0, jitter))
            self.events.append(
                {
                    "timestamp": self.t.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                    "flow_id": random.randint(10**8, 10**9),
                    "event_type": "alert",
                    "src_ip": src,
                    "src_port": src_port or random.randint(32768, 60999),
                    "dest_ip": dst,
                    "dest_port": port,
                    "proto": proto,
                    "app_proto": "smb" if port == 445 else ("tls" if port == 443 else "failed"),
                    "alert": {
                        "action": "allowed",
                        "gid": 1,
                        "signature_id": sig_id,
                        "rev": 3,
                        "signature": msg,
                        "category": category,
                        "severity": severity,
                    },
                }
            )

    def noise(self) -> None:
        """Benign baseline traffic — DNS, web, file shares, printing."""
        choices = [
            (WS_FINANCE, EXT_GOOGLE, 443, "dns_query", "dns"),
            (WS_HR, MAIL, 143, "policy", "tcp"),
            (WS_SALES, FILE_SERVER, 445, "smb_enum", "tcp"),
            (WS_DEV, EXT_VPS, 443, "policy", "tcp"),
            (NVR, GATEWAY, 53, "dns_query", "dns"),
            (PRINTER, FILE_SERVER, 445, "smb_enum", "tcp"),
            (WS_DEV, GATEWAY, 53, "dns_query", "dns"),
        ]
        for src, dst, port, sig, proto in random.sample(choices, k=random.randint(1, 3)):
            self.alert(src, dst, port, sig, proto=proto, jitter=0.2)

    def flow_event(self, src: str, dst: str, port: int) -> None:
        self.t += timedelta(seconds=random.uniform(0, 0.3))
        self.events.append(
            {
                "timestamp": self.t.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                "event_type": "flow",
                "src_ip": src,
                "dest_ip": dst,
                "dest_port": port,
                "proto": "TCP",
                "flow": {"bytes_toserver": random.randint(200, 90000), "pkts_toserver": random.randint(4, 180)},
            }
        )

    def sort(self) -> None:
        self.events.sort(key=lambda e: e["timestamp"])


# Scenarios
def build_lateral_movement(start: datetime) -> ScenarioBuilder:
    b = ScenarioBuilder(start)

    # Phase 0: baseline
    for _ in range(14):
        b.advance(random.uniform(2, 6))
        b.noise()
        b.flow_event(random.choice(WORKSTATIONS), FILE_SERVER, 445)

    # Phase 1: external reconnaissance (T1046)
    b.advance(20)
    for target in [WS_FINANCE, WS_HR, WS_DEV, WS_SALES, DB_PROD, ERP]:
        for port in [22, 445, 3389, 3306, 8080]:
            b.alert(EXT_SCANNER, target, port, "scan", count=1, jitter=0.25)
        b.flow_event(EXT_SCANNER, target, 445)
    b.alert(EXT_SCANNER, "192.168.1.99", 445, "nmap", count=6, jitter=0.2)

    # Phase 2: exploitation of the finance workstation (T1210)
    b.advance(35)
    b.alert(EXT_EXPLOIT, WS_FINANCE, 445, "smb_exploit", count=18, jitter=0.9)
    b.alert(EXT_EXPLOIT, WS_FINANCE, 139, "smb_enum", count=4, jitter=0.5)
    b.advance(12)
    # Post-exploitation discovery from the now-compromised workstation.
    b.alert(WS_FINANCE, DB_PROD, 445, "smb_enum", count=5, jitter=0.7)
    b.alert(WS_FINANCE, DOMAIN_CTRL, 389, "kerberoast", count=7, jitter=1.1)
    b.alert(WS_FINANCE, DB_PROD, 3306, "nsm", count=4, jitter=0.8)

    # Phase 3: lateral movement outward (T1021.002 / T1558)
    b.advance(25)
    b.alert(WS_FINANCE, WS_DEV, 445, "psexec", count=9, jitter=0.6)
    b.alert(WS_FINANCE, DB_PROD, 445, "smb_exploit", count=11, jitter=0.7)
    b.alert(WS_DEV, DB_PROD, 1433, "wmi", count=6, jitter=0.5)
    b.alert(WS_FINANCE, FILE_SERVER, 445, "psexec", count=5, jitter=0.9)

    # Phase 4: C2 beaconing (T1071.001)
    b.advance(20)
    for _ in range(14):  # highly regular 60s interval -> burst regularity feature
        b.advance(60)
        b.alert(WS_FINANCE, EXT_C2, 443, "c2_beacon", count=1, jitter=0.05)
        b.flow_event(WS_FINANCE, EXT_C2, 443)

    # Phase 5: continued baseline (so the attacker is not "everything")
    for _ in range(10):
        b.advance(random.uniform(4, 9))
        b.noise()

    b.sort()
    return b


def build_ransomware(start: datetime) -> ScenarioBuilder:
    b = ScenarioBuilder(start)
    for _ in range(10):
        b.advance(random.uniform(2, 5))
        b.noise()

    # Reconnaissance
    b.advance(15)
    for target in WORKSTATIONS + [FILE_SERVER]:
        for port in [445, 139, 3389]:
            b.alert(EXT_EXPLOIT, target, port, "scan", jitter=0.3)

    # Initial foothold: sales workstation
    b.advance(30)
    b.alert(EXT_EXPLOIT, WS_SALES, 445, "smb_exploit", count=12, jitter=0.8)
    b.advance(18)
    b.alert(WS_SALES, WS_HR, 445, "psexec", count=8, jitter=0.6)
    b.alert(WS_SALES, FILE_SERVER, 445, "smb_enum", count=10, jitter=0.5)

    # Recovery inhibition (T1490)
    b.advance(25)
    b.alert(WS_SALES, FILE_SERVER, 445, "shadow_copy", count=9, jitter=0.4)
    b.alert(WS_HR, DB_PROD, 3306, "shadow_copy", count=5, jitter=0.6)

    # Mass encryption (T1486) — high fan-out across the estate
    b.advance(20)
    for host in WORKSTATIONS + [FILE_SERVER, MAIL, NVR, PRINTER]:
        b.alert(WS_SALES, host, 445, "ransomware", count=6, jitter=0.35)
        b.alert(WS_HR, host, 445, "ransomware", count=4, jitter=0.35)

    # Exfiltration before encryption completes (T1041)
    b.advance(30)
    for _ in range(12):
        b.advance(6)
        b.alert(WS_SALES, EXT_EXFIL, 443, "exfil", count=2, jitter=0.4)
        b.flow_event(WS_SALES, EXT_EXFIL, 443)

    for _ in range(8):
        b.advance(random.uniform(3, 7))
        b.noise()
    b.sort()
    return b


def build_cloud_exfil(start: datetime) -> ScenarioBuilder:
    b = ScenarioBuilder(start)
    for _ in range(12):
        b.advance(random.uniform(2, 6))
        b.noise()

    # DNS tunnelling (T1071.004) — many long, regular queries
    b.advance(25)
    for _ in range(40):
        b.advance(random.uniform(2.5, 3.5))
        b.alert(WS_DEV, EXT_EXFIL, 53, "dns_tunnel", proto="UDP", count=1, jitter=0.05)

    # Encrypted channel to a second staging host (T1573.002)
    b.advance(20)
    for _ in range(18):
        b.advance(random.uniform(9, 12))
        b.alert(WS_DEV, EXT_C2, 8443, "c2_beacon", count=1, jitter=0.1)

    # Bulk outbound transfer (T1041)
    b.advance(25)
    for _ in range(22):
        b.advance(random.uniform(4, 7))
        b.alert(WS_DEV, EXT_VPS, 443, "exfil", count=1, jitter=0.3)
        b.flow_event(WS_DEV, EXT_VPS, 443)

    # Reconnaissance of the ERP application from the compromised host
    b.advance(15)
    for port in [8080, 443, 3306, 22]:
        b.alert(WS_DEV, ERP, port, "scan", count=3, jitter=0.4)

    for _ in range(9):
        b.advance(random.uniform(3, 8))
        b.noise()
    b.sort()
    return b


BUILDERS = {
    "lateral_movement": build_lateral_movement,
    "ransomware": build_ransomware,
    "cloud_exfil": build_cloud_exfil,
}


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate TriageLattice replay scenarios")
    parser.add_argument("--out", default="data/replay", help="output directory")
    parser.add_argument("--seed", type=int, default=20261003, help="RNG seed (deterministic)")
    parser.add_argument("--start", default=None, help="ISO start timestamp (default: now-10min)")
    args = parser.parse_args()

    random.seed(args.seed)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    start = (
        datetime.fromisoformat(args.start).astimezone(timezone.utc)
        if args.start
        else (datetime.now(timezone.utc) - timedelta(minutes=10))
    )

    written = []
    for name, builder in BUILDERS.items():
        events = builder(start).events
        path = out_dir / f"{name}.eve.json"
        with path.open("w", encoding="utf-8") as fh:
            for event in events:
                fh.write(json.dumps(event) + "\n")

        labels = {
            **GROUND_TRUTH[name],
            "scenario": name,
            "seed": args.seed,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_events": len(events),
            "alert_events": sum(1 for e in events if e["event_type"] == "alert"),
            "non_alert_events": sum(1 for e in events if e["event_type"] != "alert"),
            "malicious_src_ips": sorted({e["src_ip"] for e in events
                                         if e.get("event_type") == "alert"
                                         and e["src_ip"] in {EXT_SCANNER, EXT_EXPLOIT, EXT_C2, EXT_EXFIL}}),
        }
        label_path = out_dir / f"{name}.labels.json"
        label_path.write_text(json.dumps(labels, indent=2), encoding="utf-8")

        duration = events[-1]["timestamp"] if events else "n/a"
        written.append((name, path, len(events), labels["alert_events"], label_path, duration))

    print("TriageLattice scenario generation complete\n")
    for name, path, total, alerts, label_path, duration in written:
        print(f"  {name:18s} {total:5d} events  {alerts:5d} alerts  -> {path}")
        print(f"  {'':18s} labels -> {label_path}   (last event {duration})")
    print(f"\nSeed {args.seed} — rerunning produces byte-identical files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
