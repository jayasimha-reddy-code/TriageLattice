"""Session-scoped provider credentials — held in memory, never written down.

The default credential source is the environment: `Settings.api_key()` reads a
conventional variable name, so a key survives a restart and never touches this
project's disk.  That is the right default and it is unchanged.

But an operator running the cockpit from a packaged build cannot set an
environment variable per demo, and a configuration file that holds a live API
key is a file that gets copied, zipped and mailed.  So the Settings tab can hand
a key to a *running* server — and this is where it lives:

* in memory, in this object, for the lifetime of the process;
* not in `config/*.yaml`, not in SQLite, not in the audit chain, not in a log
  line, and not in any HTTP response — the API publishes *presence* and
  *source* (`"session"` / `"environment"`), never material;
* discarded when the process exits, forgettable on demand.

The class is deliberately tiny and dependency-free: a store with this much
authority should be readable in one sitting.
"""

from __future__ import annotations

import logging

log = logging.getLogger("sf.llm.credentials")

#: Sources a credential can come from, in precedence order.  Published to the
#: UI as a word so an operator can tell "this deployment holds a key" from
#: "somebody pasted one into this browser session five minutes ago".
SOURCE_SESSION = "session"
SOURCE_ENV = "environment"
SOURCE_NONE = None


class CredentialVault:
    """In-memory provider credentials, scoped to one server process.

    There is exactly one rule this class exists to keep: **a key goes in and
    never comes out.**  `get()` returns it to the router (which needs it to sign
    a request); every other method is a boolean, a source label, or a name.  A
    key is never logged, never echoed, and never serialised.
    """

    def __init__(self) -> None:
        self._keys: dict[str, str] = {}
        self._set_count = 0
        self._forget_count = 0

    # -- writes ----------------------------------------------------------------#
    def put(self, provider: str, key: str) -> bool:
        """Store a key for ``provider``. Returns False for an empty or invalid value.

        An empty or whitespace-only value is rejected without storing (storing it
        would make `has()` true and send `Authorization: Bearer ` on calls).
        To drop an existing credential, call ``forget(provider)``.
        """
        name = str(provider or "").lower().strip()
        value = (key or "").strip()
        if not name or not value:
            return False
        self._keys[name] = value
        self._set_count += 1
        # Deliberately not the value, and deliberately not its length either:
        # both are small hints, and there is no operational question that needs
        # either one answered.
        log.info("provider credential accepted for '%s' (held in memory only)", name)
        return True

    def forget(self, provider: str) -> bool:
        """Drop a session key.  An environment key is untouched by design."""
        name = str(provider or "").lower().strip()
        existed = self._keys.pop(name, None) is not None
        if existed:
            self._forget_count += 1
            log.info("session credential for '%s' forgotten", name)
        return existed

    def forget_all(self) -> int:
        count = len(self._keys)
        self._keys.clear()
        self._forget_count += count
        if count:
            log.info("all session credentials forgotten (%d)", count)
        return count

    # -- reads -----------------------------------------------------------------#
    def get(self, provider: str) -> str:
        """The key itself — for the router, and nowhere else."""
        return self._keys.get(str(provider or "").lower().strip(), "")

    def has(self, provider: str) -> bool:
        return bool(self.get(provider))

    @property
    def providers(self) -> list[str]:
        """Which providers currently hold a *session* credential (names only)."""
        return sorted(self._keys)

    @property
    def stats(self) -> dict[str, int]:
        return {"held": len(self._keys), "set": self._set_count, "forgotten": self._forget_count}


__all__ = ["CredentialVault", "SOURCE_ENV", "SOURCE_NONE", "SOURCE_SESSION"]
