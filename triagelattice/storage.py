"""SQLite persistence.

One embedded database holds everything durable:

    incidents            current run state, queryable by the dashboard
    reports              final Explainer output (schema 5)
    policy_decisions     every PolicyGuardian verdict, APPROVE *and* DENY
    trace_events         the Decision Trace timeline
    escalations          HITL queue with persistent state (FR9)
    intel_cache          threat-intel responses with TTL
    runs                 one row per pipeline execution, for latency metrics
    executions           Safe Action Executor records
    assets               snapshot of the asset registry

SQLite is deliberate: it is serverless, zero-cost, ships with Python, and
survives a backend restart — which is what "persistent state" for HITL
escalations actually requires (an escalation raised before a crash must still
be reviewable after a restart).
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable

from triagelattice.schemas import HUMAN_OWNED_STATUSES, iso, json_dumps

log = logging.getLogger("sf.storage")

_DEFAULT_FALLBACK = object()


def _safe_json_loads(
    raw: Any, default: Any = _DEFAULT_FALLBACK, record_id: str | None = None
) -> Any:
    """Safely deserialize a JSON payload from storage with logging and fallback."""
    fallback = {} if default is _DEFAULT_FALLBACK else default
    if raw is None or raw == "":
        return fallback
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        if record_id:
            log.warning("Corrupted JSON payload in storage record %s: %s", record_id, exc)
        else:
            log.warning("Corrupted JSON payload in storage: %s", exc)
        return fallback

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS incidents (
    incident_id     TEXT PRIMARY KEY,
    run_id          TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT,
    status          TEXT NOT NULL,
    severity        TEXT NOT NULL,
    anchor_host     TEXT,
    alert_count     INTEGER DEFAULT 0,
    anomaly_score   REAL DEFAULT 0,
    kill_chain      TEXT,
    techniques      TEXT DEFAULT '[]',
    payload         TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_status  ON incidents(status);

-- One row per thing that happened *to* an incident: created, status change,
-- analyst note, export.  Deliberately its own table rather than a field on
-- `incidents`: a note must survive a re-triage, and a replay of the same
-- scenario reuses the day's incident ids, so anything stored inside the
-- incident payload is overwritten by the next run.  This is the analyst's
-- memory, and it is append-only.
CREATE TABLE IF NOT EXISTS incident_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    at          TEXT NOT NULL,
    kind        TEXT NOT NULL,           -- created | status | note | export | engine
    actor       TEXT NOT NULL,           -- "analyst (analyst)" or "system"
    summary     TEXT NOT NULL,
    detail      TEXT DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_incident_events ON incident_events(incident_id, id);

CREATE TABLE IF NOT EXISTS reports (
    incident_id     TEXT PRIMARY KEY,
    run_id          TEXT,
    generated_at    TEXT NOT NULL,
    severity        TEXT,
    provider        TEXT,
    cost_usd        REAL DEFAULT 0,
    tokens          INTEGER DEFAULT 0,
    payload         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_decisions (
    decision_id     TEXT PRIMARY KEY,
    run_id          TEXT,
    incident_id     TEXT,
    timestamp       TEXT NOT NULL,
    action_summary  TEXT,
    rule_evaluated  TEXT,
    decision        TEXT NOT NULL,
    reason          TEXT,
    blast_radius    INTEGER DEFAULT 0,
    retry_index     INTEGER DEFAULT 0,
    payload         TEXT
);
CREATE INDEX IF NOT EXISTS idx_pol_dec_incident ON policy_decisions(incident_id);
CREATE INDEX IF NOT EXISTS idx_pol_dec_decision ON policy_decisions(decision);

CREATE TABLE IF NOT EXISTS trace_events (
    id              TEXT PRIMARY KEY,
    run_id          TEXT,
    incident_id     TEXT,
    node            TEXT,
    agent           TEXT,
    kind            TEXT,
    title           TEXT,
    detail          TEXT,
    duration_ms     REAL DEFAULT 0,
    llm_used        INTEGER DEFAULT 0,
    payload         TEXT
);
CREATE INDEX IF NOT EXISTS idx_trace_run ON trace_events(run_id, id);

CREATE TABLE IF NOT EXISTS escalations (
    id              TEXT PRIMARY KEY,
    incident_id     TEXT,
    run_id          TEXT,
    created_at      TEXT NOT NULL,
    resolved_at     TEXT,
    status          TEXT NOT NULL DEFAULT 'PENDING',
    severity        TEXT,
    action_summary  TEXT,
    reason          TEXT,
    blast_radius    INTEGER DEFAULT 0,
    decided_by      TEXT,
    payload         TEXT
);
CREATE INDEX IF NOT EXISTS idx_esc_status ON escalations(status, created_at DESC);

CREATE TABLE IF NOT EXISTS intel_cache (
    indicator       TEXT PRIMARY KEY,
    kind            TEXT,
    fetched_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    provider        TEXT,
    malicious       INTEGER DEFAULT 0,
    score           REAL DEFAULT 0,
    payload         TEXT
);
CREATE INDEX IF NOT EXISTS idx_intel_expiry ON intel_cache(expires_at);

CREATE TABLE IF NOT EXISTS runs (
    run_id          TEXT PRIMARY KEY,
    incident_id     TEXT,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    status          TEXT,
    latency_s       REAL DEFAULT 0,
    retries         INTEGER DEFAULT 0,
    tokens          INTEGER DEFAULT 0,
    cost_usd        REAL DEFAULT 0,
    provider        TEXT,
    verdict         TEXT,
    payload         TEXT
);

CREATE TABLE IF NOT EXISTS executions (
    execution_id    TEXT PRIMARY KEY,
    run_id          TEXT,
    incident_id     TEXT,
    executed_at     TEXT NOT NULL,
    action          TEXT,
    mode            TEXT,
    applied         INTEGER DEFAULT 0,
    diff            TEXT,
    payload         TEXT
);

CREATE TABLE IF NOT EXISTS assets (
    ip              TEXT PRIMARY KEY,
    hostname        TEXT,
    role            TEXT,
    is_critical     INTEGER DEFAULT 0,
    tags            TEXT,
    subnet          TEXT,
    services        TEXT
);

CREATE TABLE IF NOT EXISTS kv (
    key             TEXT PRIMARY KEY,
    value           TEXT
);
"""


class Database:
    """Small synchronous SQLite wrapper — one connection per thread."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.RLock()
        self._init_schema()

    # Connection management
    @property
    def conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, check_same_thread=False, timeout=15)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn = conn
        return conn

    def _init_schema(self) -> None:
        with self._write_lock:
            self.conn.executescript(SCHEMA)
            self.conn.commit()

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    # Generic helpers
    @staticmethod
    def _bind(params: Any) -> Any:
        """Bind parameters without destroying a Mapping.

        ``tuple({"a": 1})`` is ``("a",)`` — so a caller that hands a dict to
        ``execute`` alongside ``:named`` placeholders used to get a row of
        column *names* back, with no error raised anywhere.  A mapping is passed
        through so SQLite binds it by name; everything else becomes a tuple.
        """
        if isinstance(params, dict):
            return params
        if isinstance(params, (list, tuple)):
            return tuple(params)
        return params

    def execute(self, sql: str, params: Any = ()) -> sqlite3.Cursor:
        with self._write_lock:
            cur = self.conn.execute(sql, self._bind(params))
            self.conn.commit()
            return cur

    def executemany(self, sql: str, rows: Iterable[Iterable[Any]]) -> None:
        with self._write_lock:
            self.conn.executemany(sql, [self._bind(r) for r in rows])
            self.conn.commit()

    def query(self, sql: str, params: Any = ()) -> list[dict]:
        cur = self.conn.execute(sql, self._bind(params))
        return [dict(row) for row in cur.fetchall()]

    def query_one(self, sql: str, params: Iterable[Any] = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def upsert(self, table: str, key_cols: list[str], values: dict[str, Any]) -> None:
        cols = list(values.keys())
        placeholders = ",".join("?" for _ in cols)
        updates = ",".join(f"{c}=excluded.{c}" for c in cols if c not in key_cols)
        sql = (
            f"INSERT INTO {table} ({','.join(cols)}) VALUES ({placeholders}) "
            f"ON CONFLICT({','.join(key_cols)}) DO UPDATE SET {updates}"
        )
        self.execute(sql, [values[c] for c in cols])

    # Domain writers
    def save_incident(self, incident: dict) -> None:
        """Write an incident row, without trampling an operator's work.

        The engine re-saves an incident every time a batch adds evidence to it,
        and a replayed scenario reuses the day's incident ids — so this is the
        exact seam where an analyst's INVESTIGATING would be reset to NEW.  A
        status a person set is kept; the evidence around it is updated as usual.
        """
        incident_id = incident["incident_id"]
        existing = self.query_one("SELECT status FROM incidents WHERE incident_id=?", (incident_id,))
        status = incident.get("status", "NEW")
        if existing is not None:
            stored = (existing.get("status") or "").strip().upper()
            # `last_status_actor` is the authority once an event exists: a
            # RESOLVED an analyst set is as human-owned as INVESTIGATING.
            actor = self.last_status_actor(incident_id)
            if stored and (stored in HUMAN_OWNED_STATUSES or (actor and actor != "system")):
                status = stored
        self.upsert(
            "incidents",
            ["incident_id"],
            {
                "incident_id": incident_id,
                "run_id": incident.get("run_id"),
                "created_at": incident.get("created_at", iso()),
                "updated_at": iso(),
                "status": status,
                "severity": incident.get("severity", "MEDIUM"),
                "anchor_host": incident.get("anchor_host", ""),
                "alert_count": incident.get("alert_count", 0),
                "anomaly_score": incident.get("max_anomaly_score", 0.0),
                "kill_chain": incident.get("kill_chain_stage", ""),
                "techniques": json_dumps(incident.get("techniques", [])),
                "payload": json_dumps(incident),
            },
        )
        if existing is None:
            self.add_incident_event(
                incident_id,
                kind="created",
                actor="system",
                summary=(
                    f"Incident created — {(incident.get('severity') or 'MEDIUM')} severity, "
                    f"{incident.get('alert_count', 0)} alert(s), anchor {incident.get('anchor_host') or 'unknown'}"
                ),
                detail={"severity": incident.get("severity"), "run_id": incident.get("run_id")},
            )

    def update_incident_status(
        self,
        incident_id: str,
        status: str,
        extra: dict | None = None,
        actor: str = "system",
        note: str = "",
    ) -> None:
        """Move an incident to ``status`` and record the move in its timeline.

        The event is written here rather than by each caller, because the
        *engine* also moves incidents (TRIAGING → RESOLVED as it works) and a
        timeline with only the human half of the story is not a timeline.
        """
        previous = self.query_one("SELECT status FROM incidents WHERE incident_id=?", (incident_id,))
        before = (previous or {}).get("status")
        self.execute(
            "UPDATE incidents SET status=?, updated_at=? WHERE incident_id=?",
            (status, iso(), incident_id),
        )
        if before != status:
            self.add_incident_event(
                incident_id,
                kind="status",
                actor=actor,
                summary=(
                    f"{before or 'unknown'} → {status}"
                    + (f" — {note}" if note else "")
                ),
                detail={"from": before, "to": status, "note": note},
            )
        if extra:
            row = self.query_one("SELECT payload FROM incidents WHERE incident_id=?", (incident_id,))
            if row:
                payload = _safe_json_loads(row["payload"], default={}, record_id=incident_id)
                payload.update(extra)
                self.execute(
                    "UPDATE incidents SET payload=? WHERE incident_id=?",
                    (json_dumps(payload), incident_id),
                )

    # incident timeline
    def add_incident_event(
        self,
        incident_id: str,
        *,
        kind: str,
        actor: str,
        summary: str,
        detail: dict | None = None,
    ) -> dict:
        """Append one entry to an incident's timeline.  Returns the row."""
        record = {
            "incident_id": incident_id,
            "at": iso(),
            "kind": str(kind),
            "actor": str(actor or "system"),
            "summary": str(summary or "")[:2000],
            "detail": json_dumps(detail or {}),
        }
        cur = self.execute(
            "INSERT INTO incident_events (incident_id, at, kind, actor, summary, detail)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            [
                record["incident_id"],
                record["at"],
                record["kind"],
                record["actor"],
                record["summary"],
                record["detail"],
            ],
        )
        return {"id": cur.lastrowid, **record}

    def list_incident_events(self, incident_id: str, limit: int = 300) -> list[dict]:
        """The timeline, oldest first — a narrative reads forwards."""
        rows = self.query(
            "SELECT * FROM incident_events WHERE incident_id=? ORDER BY id ASC LIMIT ?",
            (incident_id, max(1, int(limit))),
        )
        for row in rows:
            row["detail"] = _safe_json_loads(
                row.get("detail"), default={}, record_id=str(row.get("id"))
            )
        return rows

    def last_status_actor(self, incident_id: str) -> str | None:
        """Who moved this incident last — the engine, or a person."""
        row = self.query_one(
            "SELECT actor FROM incident_events WHERE incident_id=? AND kind='status'"
            " ORDER BY id DESC LIMIT 1",
            (incident_id,),
        )
        return row["actor"] if row else None

    def incident_status_counts(self) -> dict[str, int]:
        """Counts per status — the worklist badges."""
        rows = self.query("SELECT status, COUNT(*) AS n FROM incidents GROUP BY status")
        return {str(r["status"] or "UNKNOWN"): int(r["n"]) for r in rows}

    def save_report(self, incident_id: str, report: dict) -> None:
        self.upsert(
            "reports",
            ["incident_id"],
            {
                "incident_id": incident_id,
                "run_id": report.get("run_id"),
                "generated_at": report.get("generated_at", iso()),
                "severity": report.get("severity", "MEDIUM"),
                "provider": report.get("provider", "offline"),
                "cost_usd": report.get("cost_usd", 0.0),
                "tokens": report.get("tokens_used", 0),
                "payload": json_dumps(report),
            },
        )

    def save_policy_decision(self, decision: dict) -> None:
        # `action_summary` is derived from the nested proposal when absent, so
        # the column is always queryable (the dashboard filters on it).
        summary = decision.get("action_summary")
        if not summary:
            action = decision.get("proposed_action") or {}
            if isinstance(action, dict):
                summary = " ".join(
                    str(part)
                    for part in (
                        action.get("action_type", ""),
                        action.get("target", ""),
                        f"port={action['port']}" if action.get("port") else "",
                    )
                    if part
                )
            else:
                summary = str(action)
        self.upsert(
            "policy_decisions",
            ["decision_id"],
            {
                "decision_id": decision["decision_id"],
                "run_id": decision.get("run_id"),
                "incident_id": decision.get("incident_id"),
                "timestamp": decision.get("timestamp", iso()),
                "action_summary": summary or "",
                "rule_evaluated": decision.get("rule_evaluated", ""),
                "decision": decision.get("decision", ""),
                "reason": decision.get("reason", ""),
                "blast_radius": decision.get("blast_radius", 0),
                "retry_index": decision.get("retry_index", 0),
                "payload": json_dumps(decision),
            },
        )

    def save_trace(self, trace: dict) -> None:
        self.upsert(
            "trace_events",
            ["id"],
            {
                "id": trace["id"],
                "run_id": trace.get("run_id"),
                "incident_id": trace.get("incident_id"),
                "node": trace.get("node", ""),
                "agent": trace.get("agent", ""),
                "kind": trace.get("kind", "output"),
                "title": trace.get("title", ""),
                "detail": trace.get("detail", ""),
                "duration_ms": trace.get("duration_ms", 0.0),
                "llm_used": 1 if trace.get("llm_used") else 0,
                "payload": json_dumps(trace.get("payload", {})),
            },
        )

    def save_escalation(self, esc: dict) -> None:
        # Never nest: a caller that hands us a database row (which already has a
        # `payload` column) must not end up with payload-inside-payload, because
        # that silently discards the action the escalation describes.
        esc = {k: v for k, v in esc.items() if k != "payload"}
        self.upsert(
            "escalations",
            ["id"],
            {
                "id": esc["id"],
                "incident_id": esc.get("incident_id"),
                "run_id": esc.get("run_id"),
                "created_at": esc.get("created_at", iso()),
                "resolved_at": esc.get("resolved_at"),
                "status": esc.get("status", "PENDING"),
                "severity": esc.get("severity", "HIGH"),
                "action_summary": esc.get("action_summary", ""),
                "reason": esc.get("reason", ""),
                "blast_radius": esc.get("blast_radius", 0),
                "decided_by": esc.get("decided_by"),
                "payload": json_dumps(esc),
            },
        )

    def save_run(self, run: dict) -> None:
        self.upsert(
            "runs",
            ["run_id"],
            {
                "run_id": run["run_id"],
                "incident_id": run.get("incident_id"),
                "started_at": run.get("started_at", iso()),
                "finished_at": run.get("finished_at"),
                "status": run.get("status", "RUNNING"),
                "latency_s": run.get("latency_s", 0.0),
                "retries": run.get("retries", 0),
                "tokens": run.get("tokens", 0),
                "cost_usd": run.get("cost_usd", 0.0),
                "provider": run.get("provider", "offline"),
                "verdict": run.get("verdict"),
                "payload": json_dumps(run),
            },
        )

    def save_execution(self, ex: dict) -> None:
        self.upsert(
            "executions",
            ["execution_id"],
            {
                "execution_id": ex["execution_id"],
                "run_id": ex.get("run_id"),
                "incident_id": ex.get("incident_id"),
                "executed_at": ex.get("executed_at", iso()),
                # `action` is a nested object; store its summary for querying and
                # the full record in `payload` (SQLite binds scalars only).
                "action": (
                    ex["action"].get("summary")
                    if isinstance(ex.get("action"), dict)
                    else str(ex.get("action", ""))
                )
                or "",
                "mode": ex.get("mode", "simulated"),
                "applied": 1 if ex.get("applied") else 0,
                "diff": json_dumps(ex.get("diff", [])),
                "payload": json_dumps(ex),
            },
        )

    def save_assets(self, assets: list[dict]) -> None:
        self.execute("DELETE FROM assets")
        self.executemany(
            "INSERT INTO assets (ip,hostname,role,is_critical,tags,subnet,services) "
            "VALUES (?,?,?,?,?,?,?)",
            [
                (
                    a["ip"],
                    a.get("hostname"),
                    a.get("role"),
                    1 if a.get("is_critical") else 0,
                    json_dumps(a.get("tags", [])),
                    a.get("subnet"),
                    json_dumps(a.get("services", [])),
                )
                for a in assets
            ],
        )

    # Kv
    def set_kv(self, key: str, value: Any) -> None:
        self.upsert("kv", ["key"], {"key": key, "value": json_dumps(value)})

    def get_kv(self, key: str, default: Any = None) -> Any:
        row = self.query_one("SELECT value FROM kv WHERE key=?", (key,))
        if not row:
            return default
        return _safe_json_loads(row["value"], default=default, record_id=f"kv:{key}")

    # Intel cache
    def get_intel(self, indicator: str) -> dict | None:
        row = self.query_one("SELECT * FROM intel_cache WHERE indicator=?", (indicator,))
        if not row:
            return None
        if row["expires_at"] < iso():
            self.execute("DELETE FROM intel_cache WHERE indicator=?", (indicator,))
            return None
        row["payload"] = _safe_json_loads(
            row["payload"], default={}, record_id=f"intel:{indicator}"
        )
        return row

    def put_intel(self, record: dict) -> None:
        self.upsert(
            "intel_cache",
            ["indicator"],
            {
                "indicator": record["indicator"],
                "kind": record.get("kind", "ip"),
                "fetched_at": record.get("fetched_at", iso()),
                "expires_at": record["expires_at"],
                "provider": record.get("provider", ""),
                "malicious": 1 if record.get("malicious") else 0,
                "score": record.get("score", 0.0),
                "payload": json_dumps(record.get("payload", {})),
            },
        )

    # Read models for the api
    def list_incidents(self, limit: int = 50) -> list[dict]:
        return self.query(
            "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,)
        )

    def get_incident(self, incident_id: str) -> dict | None:
        row = self.query_one("SELECT * FROM incidents WHERE incident_id=?", (incident_id,))
        if row and row.get("payload"):
            row["data"] = _safe_json_loads(
                row["payload"], default={}, record_id=incident_id
            )
        return row

    def get_report(self, incident_id: str) -> dict | None:
        row = self.query_one("SELECT payload FROM reports WHERE incident_id=?", (incident_id,))
        return _safe_json_loads(row["payload"], default=None, record_id=f"report:{incident_id}") if row else None

    def get_trace(self, run_id: str, limit: int = 300) -> list[dict]:
        rows = self.query(
            "SELECT * FROM trace_events WHERE run_id=? ORDER BY rowid ASC LIMIT ?",
            (run_id, limit),
        )
        for row in rows:
            row["payload"] = _safe_json_loads(
                row.get("payload"), default={}, record_id=str(row.get("id"))
            )
        return rows

    def get_decisions(self, incident_id: str | None = None, limit: int = 100) -> list[dict]:
        if incident_id:
            rows = self.query(
                "SELECT * FROM policy_decisions WHERE incident_id=? ORDER BY timestamp DESC LIMIT ?",
                (incident_id, limit),
            )
        else:
            rows = self.query(
                "SELECT * FROM policy_decisions ORDER BY timestamp DESC LIMIT ?", (limit,)
            )
        for row in rows:
            row["payload"] = _safe_json_loads(
                row.get("payload"), default={}, record_id=str(row.get("decision_id"))
            )
        return rows

    def list_escalations(self, status: str | None = "PENDING") -> list[dict]:
        if status:
            rows = self.query(
                "SELECT * FROM escalations WHERE status=? ORDER BY created_at DESC", (status,)
            )
        else:
            rows = self.query("SELECT * FROM escalations ORDER BY created_at DESC LIMIT 200")
        for row in rows:
            row["payload"] = _safe_json_loads(
                row.get("payload"), default={}, record_id=str(row.get("id"))
            )
        return rows

    def get_run(self, run_id: str) -> dict | None:
        return self.query_one("SELECT * FROM runs WHERE run_id=?", (run_id,))

    def metrics(self) -> dict:
        """Aggregates for the dashboard KPI strip and Chapter-8 evaluation."""
        total = self.query_one("SELECT COUNT(*) c FROM incidents") or {"c": 0}
        by_status = {
            r["status"]: r["c"]
            for r in self.query(
                "SELECT status, COUNT(*) c FROM incidents GROUP BY status"
            )
        }
        by_sev = {
            r["severity"]: r["c"]
            for r in self.query(
                "SELECT severity, COUNT(*) c FROM incidents GROUP BY severity"
            )
        }
        decisions = self.query_one(
            "SELECT COUNT(*) c, "
            "SUM(CASE WHEN decision='DENY' THEN 1 ELSE 0 END) den, "
            "SUM(CASE WHEN decision='ESCALATE' THEN 1 ELSE 0 END) esc, "
            "SUM(CASE WHEN decision='APPROVE' THEN 1 ELSE 0 END) app "
            "FROM policy_decisions"
        ) or {}
        runs = self.query_one(
            "SELECT COUNT(*) c, AVG(latency_s) avg_s, MAX(latency_s) max_s, "
            "SUM(cost_usd) cost, SUM(tokens) tokens FROM runs"
        ) or {}
        pending = self.query_one(
            "SELECT COUNT(*) c FROM escalations WHERE status='PENDING'"
        ) or {"c": 0}
        return {
            "incidents_total": total["c"],
            "incidents_by_status": by_status,
            "incidents_by_severity": by_sev,
            "policy": {
                "total": decisions.get("c", 0) or 0,
                "denied": decisions.get("den", 0) or 0,
                "escalated": decisions.get("esc", 0) or 0,
                "approved": decisions.get("app", 0) or 0,
            },
            "runs": {
                "total": runs.get("c", 0) or 0,
                "avg_latency_s": round(runs.get("avg_s") or 0.0, 2),
                "max_latency_s": round(runs.get("max_s") or 0.0, 2),
                "cost_usd": round(runs.get("cost") or 0.0, 6),
                "tokens": runs.get("tokens") or 0,
            },
            "pending_escalations": pending["c"],
        }


__all__ = ["Database", "SCHEMA"]
