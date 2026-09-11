"""Configuration loading for TriageLattice.

Resolution order (later wins):
    1. config/default.yaml            — shipped defaults
    2. --config <path>                — operator overrides
    3. SF_* environment variables     — deployment / secret injection

Secrets (LLM API keys, threat-intel keys) are *never* read from the shipped
YAML: the project ships with no credentials in source control.  Two sources
supply them instead, in precedence order —

    1. the session vault (`triagelattice.llm.credentials.CredentialVault`), a
       key an operator handed to a running process through the Settings tab.
       In memory only: never written, never returned, gone when the process is;
    2. the environment (`GROQ_API_KEY`, `MISTRAL_API_KEY`, …), which is the
       right answer for a deployment and survives a restart;
    3. `intel.api_keys.*` in a config file, still honoured for compatibility
       and still documented as discouraged.
"""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar, Mapping

import yaml

# Repository root = two levels up from this file (triagelattice/triagelattice/config.py)
ROOT = Path(__file__).resolve().parent.parent

# Environment variables that map onto nested config keys, e.g.
#   TL_LLM__PROVIDER=groq        -> llm.provider
#   TL_POLICY__MAX_BLAST_RADIUS=5 -> policy.max_blast_radius
ENV_PREFIX = "TL_"
ENV_PREFIXES = ("TL_", "SF_")
_NESTED_SEP = "__"


def _deep_merge(base: dict, overlay: Mapping[str, Any]) -> dict:
    """Recursively merge ``overlay`` into ``base`` (overlay wins)."""
    for key, value in overlay.items():
        if isinstance(value, Mapping) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def _coerce(text: str) -> Any:
    """Turn an environment string into a YAML scalar where possible."""
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        return text


#: Operator-facing variable names that are not the native ``SF_*`` spelling.
#: `ENABLE_DEMO_MODE=false` is the form the deployment guide documents, so it is
#: read as an alias for `demo.enabled` rather than left to the reader to
#: translate.  Aliases are applied *before* the `SF_*` pass, so the native name
#: wins when both are set.
ENV_ALIASES: dict[str, str] = {
    "ENABLE_DEMO_MODE": "demo.enabled",
    "SF_TELEMETRY_MODE": "telemetry.mode",
    "SF_EVE_PATH": "telemetry.file_path",
}


def _apply_env_overrides(cfg: dict, environ: Mapping[str, str]) -> dict:
    for alias, dotted in ENV_ALIASES.items():
        if alias in environ and environ[alias] != "":
            node: Any = cfg
            parts = dotted.split(".")
            for part in parts[:-1]:
                node = node.setdefault(part, {})
            node[parts[-1]] = _coerce(environ[alias])
    # Apply legacy SF_ overrides first, then TL_ overrides (TL_ takes precedence)
    for pfx in ("SF_", "TL_"):
        for raw_key, raw_value in environ.items():
            if not raw_key.startswith(pfx):
                continue
            path = raw_key[len(pfx) :].lower().split(_NESTED_SEP)
            node: Any = cfg
            for part in path[:-1]:
                node = node.setdefault(part, {})
                if not isinstance(node, dict):  # pragma: no cover - defensive
                    break
            else:
                node[path[-1]] = _coerce(raw_value)
    return cfg


#: Conventional API-key variable names per provider.  Anything unlisted falls
#: back to ``<PROVIDER>_API_KEY``, so a new provider needs no edit here to work —
#: the table exists to document the *aliases* an operator is likely to have
#: exported already.  `triagelattice.llm.router.PROVIDER_ENV` publishes these to
#: the Settings tab; a test asserts the two tables agree, because a UI that names
#: a variable the loader never reads is worse than a UI that names none.
API_KEY_ENV: dict[str, tuple[str, ...]] = {
    "virustotal": ("VIRUSTOTAL_API_KEY", "SF_VIRUSTOTAL_API_KEY"),
    "abuseipdb": ("ABUSEIPDB_API_KEY", "SF_ABUSEIPDB_API_KEY"),
    "otx": ("OTX_API_KEY", "SF_OTX_API_KEY"),
    "groq": ("GROQ_API_KEY", "SF_GROQ_API_KEY"),
    "mistral": ("MISTRAL_API_KEY", "SF_MISTRAL_API_KEY"),
    "openai": ("OPENAI_API_KEY", "SF_OPENAI_API_KEY"),
    "anthropic": ("ANTHROPIC_API_KEY", "SF_ANTHROPIC_API_KEY"),
    # Not a model provider: a Slack/Discord incoming-webhook URL is a bearer
    # credential for a channel, so it resolves through the same three sources as
    # an API key rather than through a fourth mechanism of its own.
    "webhook": ("SF_WEBHOOK_URL", "SLACK_WEBHOOK_URL", "DISCORD_WEBHOOK_URL"),
}


@dataclass
class Settings:
    """Typed accessor over the merged configuration tree.

    Kept intentionally thin: ``raw`` exposes the full tree for sections that
    are consumed whole (``llm``, ``intel``, …).  Dotted helpers remove the
    repetitive ``cfg["a"]["b"]`` noise from the rest of the codebase.
    """

    raw: dict = field(default_factory=dict)
    root: Path = ROOT
    source_files: list[str] = field(default_factory=list)
    #: Optional `CredentialVault`.  Deliberately typed `Any` so this module stays
    #: free of any import from the LLM package — configuration is read by the
    #: policy engine, the detector and the CLI, none of which should pull a
    #: provider adapter into their import graph to look up a key.
    credentials: Any = None

    # Generic dotted access
    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.raw
        for part in dotted.split("."):
            if not isinstance(node, Mapping) or part not in node:
                return default
            node = node[part]
        return node

    def section(self, name: str) -> dict:
        value = self.raw.get(name, {})
        return copy.deepcopy(value) if isinstance(value, Mapping) else {}

    # Path helpers
    def path(self, dotted: str, default: str | None = None) -> Path:
        value = self.get(dotted, default)
        if value is None:
            raise KeyError(f"required path config key missing: {dotted}")
        p = Path(str(value))
        return p if p.is_absolute() else (self.root / p)

    # Convenience properties
    @property
    def app_name(self) -> str:
        return str(self.get("app.name", "TriageLattice"))

    @property
    def version(self) -> str:
        return str(self.get("app.version", "0.0.0"))

    @property
    def db_path(self) -> Path:
        return self.path("app.db_path", "data/triagelattice.db")

    @property
    def audit_path(self) -> Path:
        return self.path("app.audit_path", "data/audit/audit_log.jsonl")

    @property
    def assets_path(self) -> Path:
        return self.path("app.asset_registry", "config/assets.yaml")

    @property
    def mitre_map_path(self) -> Path:
        return self.path("app.mitre_map", "config/mitre_map.yaml")

    def ensure_dirs(self) -> None:
        """Create every directory the runtime writes into."""
        for target in (self.db_path, self.audit_path):
            target.parent.mkdir(parents=True, exist_ok=True)
        (self.root / str(self.get("app.data_dir", "data"))).mkdir(parents=True, exist_ok=True)

    # Api key access
    API_KEY_ENV: ClassVar[dict[str, tuple[str, ...]]] = API_KEY_ENV

    def api_key(self, provider: str) -> str:
        """Resolve a provider API key from the session vault, then the environment.

        This is the single choke point every provider already goes through, which
        is exactly why the vault is consulted *here* rather than in each adapter:
        a provider that can read a key from the environment can read one an
        operator pasted into the Settings tab, with no adapter knowing that the
        two are different things.
        """
        key = str(provider or "").lower().strip()
        vault = getattr(self, "credentials", None)
        if vault is not None:
            try:
                value = vault.get(key)
            except Exception:  # noqa: BLE001 — a broken vault must not break inference
                value = ""
            if value:
                return value.strip()
        for name in self.API_KEY_ENV.get(key, (f"{key.upper()}_API_KEY",)):
            value = os.environ.get(name, "").strip()
            if value:
                return value
        # last resort: config file (documented as discouraged)
        return str(self.get(f"intel.api_keys.{provider}", "") or "").strip()

    def api_key_source(self, provider: str) -> str | None:
        """Where `api_key()` found the credential — a word, never the value.

        The Settings tab shows an operator *that* a key is configured and *from
        where*, because "the environment has one" and "this browser session has
        one" are operationally different answers: only the second disappears on
        restart.  Disclosure stops there.
        """
        key = str(provider or "").lower().strip()
        vault = getattr(self, "credentials", None)
        if vault is not None:
            try:
                if vault.get(key):
                    return "session"
            except Exception:  # noqa: BLE001
                pass
        for name in self.API_KEY_ENV.get(key, (f"{key.upper()}_API_KEY",)):
            if os.environ.get(name, "").strip():
                return "environment"
        if str(self.get(f"intel.api_keys.{provider}", "") or "").strip():
            return "config"
        return None

    def describe(self) -> dict:
        return {
            "name": self.app_name,
            "version": self.version,
            "sources": self.source_files,
            "llm_provider": self.get("llm.provider", "offline"),
            "policy_max_blast_radius": self.get("policy.max_blast_radius", 3),
            "budget_limit_usd": self.get("llm.budget.limit_usd", 0),
        }


def load_settings(
    config_path: str | os.PathLike[str] | None = None,
    overrides: Mapping[str, Any] | None = None,
    environ: Mapping[str, str] | None = None,
    root: Path | None = None,
) -> Settings:
    """Build the effective :class:`Settings` object."""
    root = Path(root) if root else ROOT
    sources: list[str] = []

    default_file = root / "config" / "default.yaml"
    cfg: dict = {}
    if default_file.exists():
        cfg = yaml.safe_load(default_file.read_text(encoding="utf-8")) or {}
        sources.append(str(default_file))

    if config_path:
        overlay = yaml.safe_load(Path(config_path).read_text(encoding="utf-8")) or {}
        _deep_merge(cfg, overlay)
        sources.append(str(config_path))

    if overrides:
        _deep_merge(cfg, overrides)

    _apply_env_overrides(cfg, environ if environ is not None else os.environ)

    settings = Settings(raw=cfg, root=root, source_files=sources)
    settings.ensure_dirs()
    return settings
