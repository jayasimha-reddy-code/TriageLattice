"""CISA Known Exploited Vulnerabilities (KEV) catalogue client and offline mirror."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import time
from typing import Any, Iterable

import httpx

from triagelattice.integrations.common import (
    CVE_RE,
    EXPLOIT_ALIASES,
    KEV_TTL_SECONDS,
    _USER_AGENT,
    _now_ms,
    log,
)


class KevCatalog:
    """The CISA Known Exploited Vulnerabilities catalogue.

    **This is the one call that is not on the triage path, on purpose.**  The
    catalogue is a 1.7 MB JSON document; fetching it per incident would be
    absurd, and fetching it under a 2.0 s ceiling would fail on a slow link for
    no benefit.  So it is fetched *once* — at startup, in the background — and
    every triage afterwards is a set lookup in memory with no network at all.
    That is what makes the severity elevation instant and what makes it work
    with the cable unplugged: the catalogue is mirrored to
    ``data/cisa_kev.json`` and the mirror is what a cold, offline start reads.

    ``timeout_seconds`` for this client defaults to 20 s.  The prompt's 2.0 s
    ceiling governs *API calls made while triaging*; a single background fetch
    of a static file is a different kind of call, and pretending otherwise
    would mean shipping a feature that is correct and never loads.
    """

    name = "cisa-kev"
    URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(
        self,
        timeout: float = 20.0,
        ttl_seconds: float = KEV_TTL_SECONDS,
        mirror_path: Path | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        url: str | None = None,
    ):
        self.timeout = float(timeout)
        self.ttl = float(ttl_seconds)
        self.mirror_path = mirror_path
        self.transport = transport
        self.url = url or self.URL
        self._index: dict[str, dict[str, Any]] = {}
        self.catalog_version: str | None = None
        self.released: str | None = None
        self.loaded_at: float | None = None
        self.source: str | None = None  # live | mirror
        self.last_error: str | None = None
        self.last_latency_ms: float | None = None
        self.refreshes = 0

    # -- state -------------------------------------------------------------- #
    @property
    def loaded(self) -> bool:
        return bool(self._index)

    @property
    def count(self) -> int:
        return len(self._index)

    @property
    def age_seconds(self) -> float | None:
        return None if self.loaded_at is None else round(time.time() - self.loaded_at, 1)

    def stale(self) -> bool:
        return self.loaded_at is None or (time.time() - self.loaded_at) > self.ttl

    # -- loading ------------------------------------------------------------ #
    def load_mirror(self) -> bool:
        """Read the on-disk copy.  Returns True when an index was built."""
        if not self.mirror_path:
            return False
        try:
            if not Path(self.mirror_path).exists():
                return False
            payload = json.loads(Path(self.mirror_path).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"mirror unreadable: {type(exc).__name__}"
            return False
        return self._ingest(payload, source="mirror")

    def _ingest(self, payload: dict[str, Any], source: str) -> bool:
        rows = payload.get("vulnerabilities")
        if not isinstance(rows, list) or not rows:
            self.last_error = "catalogue contained no vulnerabilities"
            return False
        index: dict[str, dict[str, Any]] = {}
        for row in rows:
            cve = str(row.get("cveID") or "").upper().strip()
            if not cve:
                continue
            index[cve] = {
                "cve": cve,
                "vendor": row.get("vendorProject"),
                "product": row.get("product"),
                "name": row.get("vulnerabilityName"),
                "date_added": row.get("dateAdded"),
                "due_date": row.get("dueDate"),
                "ransomware": row.get("knownRansomwareCampaignUse"),
                "cwes": row.get("cwes") or [],
            }
        if not index:
            self.last_error = "no usable CVE records in the catalogue"
            return False
        self._index = index
        self.catalog_version = str(payload.get("catalogVersion") or "") or None
        self.released = str(payload.get("dateReleased") or "") or None
        self.loaded_at = time.time()
        self.source = source
        self.last_error = None
        return True

    async def refresh(self, force: bool = False) -> dict[str, Any]:
        """Fetch the catalogue if it is missing or older than the TTL."""
        if not force and self.loaded and not self.stale():
            return self.snapshot()
        started = _now_ms()
        self.refreshes += 1
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout,
                headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
                transport=self.transport,
                follow_redirects=True,
            ) as client:
                resp = await asyncio.wait_for(
                    client.get(self.url), timeout=self.timeout * 1.5
                )
            latency = _now_ms() - started
            self.last_latency_ms = round(latency, 1)
            if resp.status_code >= 400:
                self.last_error = f"HTTP {resp.status_code} from cisa.gov"
            else:
                if self._ingest(resp.json(), source="live"):
                    self._write_mirror(resp.content)
        except asyncio.TimeoutError:
            self.last_error = f"timeout after {self.timeout:.0f}s fetching the catalogue"
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"{type(exc).__name__}: {exc}"[:160]

        if not self.loaded:
            # Live fetch failed and nothing is cached — the mirror is the whole
            # reason this feature survives an air-gapped demo.
            self.load_mirror()
        return self.snapshot()

    def _write_mirror(self, raw: bytes) -> None:
        if not self.mirror_path:
            return
        try:
            path = Path(self.mirror_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_bytes(raw)
            tmp.replace(path)  # atomic: a half-written mirror is worse than none
        except Exception as exc:  # noqa: BLE001
            log.debug("could not write the KEV mirror: %s", exc)

    # -- matching ----------------------------------------------------------- #
    def candidates(self, text: str) -> list[tuple[str, str]]:
        """Every CVE this text could be referring to: ids first, then aliases.

        Returns ``(cve, how)`` pairs so a match can be reported as
        ``CVE-2017-0144 via MS17-010`` rather than as an unexplained claim.
        """
        blob = str(text or "")
        found: list[tuple[str, str]] = []
        seen: set[str] = set()
        for raw in CVE_RE.findall(blob):
            cve = raw.upper()
            if cve not in seen:
                seen.add(cve)
                found.append((cve, "cve"))
        lowered = blob.lower()
        for alias, cve in EXPLOIT_ALIASES.items():
            if alias in lowered and cve not in seen:
                seen.add(cve)
                found.append((cve, f"alias:{alias}"))
        return found

    def match_texts(self, texts: Iterable[str]) -> list[dict[str, Any]]:
        """Which of these strings name a vulnerability being exploited today."""
        if not self.loaded:
            return []
        hits: list[dict[str, Any]] = []
        seen: set[str] = set()
        for text in texts:
            for cve, how in self.candidates(text):
                if cve in seen:
                    continue
                record = self._index.get(cve)
                if not record:
                    continue
                seen.add(cve)
                hits.append({**record, "matched_via": how, "matched_text": str(text)[:160]})
        return hits

    def snapshot(self) -> dict[str, Any]:
        return {
            "provider": self.name,
            "loaded": self.loaded,
            "entries": self.count,
            "catalog_version": self.catalog_version,
            "released": self.released,
            "source": self.source,
            "age_seconds": self.age_seconds,
            "stale": self.stale(),
            "latency_ms": self.last_latency_ms,
            "error": self.last_error,
            "url": self.url,
        }


__all__ = ["KevCatalog"]
