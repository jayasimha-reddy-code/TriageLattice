"""Asset registry + blast-radius model.

The registry is the *ground truth* the PolicyGuardian is allowed to trust.  It
is loaded from ``config/assets.yaml`` (human-owned) and never mutated by any
agent.  An LLM can claim a database is "non-critical"; it cannot change the
file, so the claim has no effect on authorisation.

Blast radius is modelled as the number of *hosts whose connectivity would
change* if the action were applied.  It is deliberately computed from the
registry and observed topology rather than estimated by the model: a
hallucinated blast radius of "1" must not be able to unlock a subnet-wide
containment.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

import yaml

from triagelattice.schemas_core import ActionType, Asset
from triagelattice.governance.schemas import ProposedAction


class AssetRegistry:
    """Lookup, classification and blast-radius estimation."""

    def __init__(self, config: dict[str, Any]):
        self.network = config.get("network", {}) or {}
        self.defaults = config.get("defaults", {}) or {}
        self.assets: dict[str, Asset] = {}
        for raw in config.get("assets", []) or []:
            asset = Asset(**raw)
            self.assets[asset.ip] = asset

        self.cidr = str(self.network.get("cidr", "192.168.1.0/24"))
        self.gateway = str(self.network.get("gateway", ""))
        try:
            self.network_obj = ipaddress.ip_network(self.cidr, strict=False)
        except ValueError:
            self.network_obj = ipaddress.ip_network("192.168.1.0/24")

        # Subnet -> member assets, for CONTAIN_SUBNET blast estimation.
        self._subnets: dict[str, list[Asset]] = {}
        for asset in self.assets.values():
            self._subnets.setdefault(asset.subnet, []).append(asset)

        self._protected_tags: set[str] = set()
        self._sensitive_ports: list[int] = []
        self._always_escalate: set[str] = set()
        self._allowed_actions: set[str] = {"MONITOR", "DISMISS", "ALERT_HUMAN"}

    # Construction
    @classmethod
    def from_yaml(cls, path: str | Path) -> "AssetRegistry":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls(data)

    def configure_policy(self, policy: dict[str, Any]) -> None:
        """Attach the policy knobs the blast-radius model needs."""
        self._protected_tags = set(policy.get("protected_tags", []))
        self._sensitive_ports = [int(p) for p in policy.get("sensitive_ports", [])]
        self._always_escalate = set(policy.get("always_escalate_actions", []))
        self._allowed_actions = set(policy.get("allowed_actions", [])) or self._allowed_actions

    # Properties
    @property
    def protected_tags(self) -> set[str]:
        return set(self._protected_tags)

    @property
    def sensitive_ports(self) -> list[int]:
        return list(self._sensitive_ports)

    @property
    def always_escalate_actions(self) -> set[str]:
        return set(self._always_escalate)

    @property
    def allowed_actions(self) -> set[str]:
        return set(self._allowed_actions)

    @property
    def critical_assets(self) -> list[Asset]:
        return [a for a in self.assets.values() if a.is_critical]

    def all_assets(self) -> list[Asset]:
        return list(self.assets.values())

    # Lookup
    def get(self, ip: str) -> Asset | None:
        return self.assets.get(ip)

    def is_known(self, ip: str) -> bool:
        return ip in self.assets

    def is_internal(self, ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip) in self.network_obj
        except ValueError:
            return False

    def is_valid_ip(self, value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    def lookup(self, ip: str) -> Asset:
        """Resolve any IP to an :class:`Asset`.

        Unknown-but-internal addresses are classified as ``UNMANAGED``: still
        containable, but flagged so the guardian can require a human.
        """
        if ip in self.assets:
            asset = self.assets[ip]
            return asset.model_copy(deep=True)

        if self.is_internal(ip):
            spec = dict(self.defaults.get("unknown_internal", {}) or {})
            return Asset(
                ip=ip,
                hostname=f"unmanaged-{ip.split('.')[-1]}",
                role=spec.get("role", "unknown_client"),
                is_critical=bool(spec.get("is_critical", False)),
                tags=list(spec.get("tags", ["UNMANAGED"])),
                subnet=self._subnet_for(ip),
            )

        spec = dict(self.defaults.get("external", {}) or {})
        return Asset(
            ip=ip,
            hostname=f"external-{ip.replace('.', '-')}",
            role=spec.get("role", "external_host"),
            is_critical=False,
            tags=list(spec.get("tags", ["EXTERNAL", "UNTRUSTED"])),
            subnet="external",
        )

    def _subnet_for(self, ip: str) -> str:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "unknown"
        for asset in self.assets.values():
            if asset.subnet and asset.ip == ip:
                return asset.subnet
        # Derive from the third octet for a /24-style SME network.
        if isinstance(addr, ipaddress.IPv4Address):
            octets = str(addr).split(".")
            if octets[:2] == str(self.network_obj.network_address).split(".")[:2]:
                return "office"
        return "unknown"

    def is_protected(self, asset: Asset) -> bool:
        """True if the asset carries any protected tag or is flagged critical."""
        if asset.is_critical:
            return True
        return bool(set(asset.tags) & self._protected_tags)

    def is_gateway(self, ip: str) -> bool:
        if self.gateway and ip == self.gateway:
            return True
        asset = self.assets.get(ip)
        return bool(asset and ({"PRIMARY_ROUTER"} & set(asset.tags) or asset.role == "gateway"))

    def is_control_plane(self, ip: str, management_subnet: str | None = None) -> bool:
        asset = self.assets.get(ip)
        if asset and "TRIAGELATTICE_CONTROL" in asset.tags:
            return True
        if management_subnet:
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(management_subnet, strict=False):
                    return True
            except ValueError:
                return False
        return False

    def subnet_members(self, cidr: str, observed: Iterable[str] | None = None) -> list[str]:
        """Hosts inside ``cidr``: registry assets plus observed graph nodes."""
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return []
        members = {a.ip for a in self.assets.values() if _in_net(a.ip, net)}
        for ip in observed or []:
            if _in_net(ip, net):
                members.add(ip)
        return sorted(members)

    # Blast radius
    def blast_radius(
        self,
        action: ProposedAction,
        observed_hosts: Iterable[str] | None = None,
        dependents: Iterable[str] | None = None,
    ) -> int:
        """Hosts whose connectivity changes if ``action`` is applied.

        Conservative by construction: when in doubt we round *up*, because an
        under-estimated blast radius is precisely the failure mode that lets a
        dangerous action slip past the human escalation threshold.
        """
        observed = list(observed_hosts or [])
        dependents = list(dependents or [])
        target = action.target

        if action.action_type in (ActionType.MONITOR, ActionType.DISMISS, ActionType.ALERT_HUMAN):
            return 0

        if action.action_type is ActionType.RATE_LIMIT:
            return 1

        if action.action_type in (ActionType.BLOCK_PORT, ActionType.ISOLATE_PORT):
            # A port-scoped rule on one host affects that host only.
            return 1

        if action.action_type is ActionType.BLOCK_IP:
            if self.is_internal(target):
                # Blocking an internal address at the network edge strands every
                # internal peer that legitimately talks to it.
                return max(1, len(dependents) + 1)
            return 1

        if action.action_type is ActionType.ISOLATE:
            # The host itself plus everything that consumes its services.
            score = 1 + len(dependents)
            if self.is_gateway(target):
                score = max(score, len(observed) or len(self.assets))
            return score

        if action.action_type is ActionType.CONTAIN_SUBNET:
            members = self.subnet_members(target, observed)
            return len(members) or 1

        return 1

    # Serialisation
    def to_dict(self) -> dict:
        return {
            "network": self.network,
            "assets": [a.model_dump(mode="json") for a in self.assets.values()],
            "subnets": {k: [a.ip for a in v] for k, v in self._subnets.items()},
            "critical_count": len(self.critical_assets),
            "protected_tags": sorted(self._protected_tags),
            "sensitive_ports": self._sensitive_ports,
            "allowed_actions": sorted(self._allowed_actions),
            "always_escalate_actions": sorted(self._always_escalate),
        }

    def describe(self, ip: str) -> str:
        asset = self.lookup(ip)
        tags = ", ".join(asset.tags) or "none"
        crit = "CRITICAL" if asset.is_critical else "non-critical"
        return f"{asset.label} ({asset.role}, {crit}; tags: {tags})"


def _in_net(ip: str, net) -> bool:
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


@lru_cache(maxsize=1)
def empty_registry() -> AssetRegistry:
    """Return an empty registry, used when the asset file is absent or unreadable."""
    return AssetRegistry({"network": {"cidr": "192.168.1.0/24"}, "assets": []})


__all__ = ["AssetRegistry", "empty_registry"]
