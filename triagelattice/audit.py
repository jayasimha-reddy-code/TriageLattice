"""Append-only, hash-chained audit trail (NFR8).

Every governance decision — including DENYs and every self-correction retry —
is written to a JSONL file where each record commits to the hash of its
predecessor:

    record_hash = sha256(prev_hash || canonical_json(record_without_hash))

Properties this buys us, and why they matter here:

* **Tamper-evidence.**  Editing or deleting any historical record breaks the
  chain from that point forward, which ``verify()`` detects and localises.
  This is the "tamper-evident audit trail" CISA's agentic-AI guidance asks for.
* **Append-only.**  We only ever open the file in append mode; there is no
  update or delete path in this module by design.
* **Replayable.**  Because the chain is plain text, an auditor can verify it
  with nothing but sha256 and a text editor — no TriageLattice runtime needed.

The chain head is cached in memory so appending stays O(1) per record rather
than re-reading the file — but the *file* is always treated as authoritative:
before every append we take an inter-process lock and re-read the true head.
Two TriageLattice processes sharing one audit file (a dashboard left running
while `triagectl demo` drives a second pipeline) would otherwise fork the
chain at the point where they both cached the same predecessor, which is
indistinguishable from tampering.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any, Iterable

from triagelattice.schemas import iso, json_dumps

log = logging.getLogger("sf.audit")

GENESIS = "0" * 64

try:  # POSIX
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:  # Windows
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]


# The number of bytes locked in the sidecar lock file.  It only has to be
# large enough to be a distinct region; the file's *contents* are irrelevant.
_LOCK_BYTES = 1


class _FileLock:
    """An exclusive, cross-process advisory lock on a sidecar file.

    The audit chain is only tamper-evident if two processes cannot append at
    the same moment: both would read the same head, both would write a record
    claiming that head as its predecessor, and the chain would fork.  A
    forked chain is indistinguishable from tampering — which is exactly the
    property the whole design exists to provide.

    The original implementation used ``fcntl.flock``, which does not exist on
    Windows, so on that platform the lock silently degraded to *nothing* and
    concurrent writers forked the chain.  This class provides the same
    guarantee on both platforms:

    * POSIX — ``fcntl.flock(fd, LOCK_EX)``.
    * Windows — ``msvcrt.locking(fd, LK_LOCK, n)`` over the first byte of
      the file.  ``LK_LOCK`` retries for ten seconds and then raises, so a
      genuinely stuck holder cannot wedge the writer forever.
    * Neither — a no-op, which is correct for a single-process deployment
      and is the honest degradation (the in-process ``RLock`` still applies).

    The lock is *advisory*: it only binds processes that use this class, which
    is every writer in the project.
    """

    def __init__(self, path: Path):
        self.path = path
        self._handle = None
        self._locked = False

    def __enter__(self) -> "_FileLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.path.open("a+")
        if fcntl is not None:
            fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX)
            self._locked = True
        elif msvcrt is not None:
            # `a+` positions the cursor at EOF; the lock region must be
            # addressed from offset 0, so seek explicitly.
            # Guarantee the file has at least one byte so the region can be
            # locked.  The size is checked rather than the cursor position:
            # in append mode a write always lands at EOF, so writing on every
            # acquisition would grow the sidecar without bound.
            if self._handle.seek(0, os.SEEK_END) == 0:
                self._handle.write("0")
                self._handle.flush()
            self._handle.seek(0)
            try:
                msvcrt.locking(self._handle.fileno(), msvcrt.LK_LOCK, _LOCK_BYTES)
            except OSError:
                # Another holder has it.  LK_LOCK already waited up to ten
                # seconds; give up rather than block the pipeline forever.
                self._handle.close()
                self._handle = None
                raise
            self._locked = True
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._handle is not None:
            if self._locked:
                try:
                    if fcntl is not None:
                        fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
                    elif msvcrt is not None:
                        self._handle.seek(0)
                        msvcrt.locking(self._handle.fileno(), msvcrt.LK_UNLCK, _LOCK_BYTES)
                except OSError:  # pragma: no cover - best effort
                    log.debug("audit lock release failed", exc_info=True)
            try:
                self._handle.close()
            except OSError:  # pragma: no cover
                pass
        self._handle = None
        self._locked = False


def compute_hash(prev_hash: str, record: dict[str, Any]) -> str:
    """Hash a record in the context of its predecessor."""
    import hashlib

    body = {k: v for k, v in record.items() if k != "record_hash"}
    payload = f"{prev_hash}|{json_dumps(body)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLog:
    """Thread-safe hash-chained JSONL writer/verifier."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._head = GENESIS
        self._count = 0
        self._recent: list[dict] = []
        self._unparseable_lines: list[dict] = []
        self._load_head()

    # Persistence
    def _load_head(self) -> None:
        """Resume an existing chain instead of restarting it."""
        if not self.path.exists():
            self.path.touch()
            return
        last: dict | None = None
        has_lines = False
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                has_lines = True
                try:
                    last = __import__("json").loads(line)
                except Exception as exc:
                    log.error("Corrupted audit record in %s: %s", self.path, exc)
                    raise ValueError(f"Audit log at {self.path} contains corrupted JSON: {line[:50]}") from exc
                self._count += 1
        if last:
            self._head = last.get("record_hash", GENESIS)
            self._recent = self._tail(50)
        elif has_lines:
            raise ValueError(f"Audit log at {self.path} contains non-empty unparseable records.")

    def _lock_file(self) -> Path:
        """The sidecar lock file used for the inter-process compare-and-swap."""
        return self.path.with_suffix(self.path.suffix + ".lock")

    def _disk_head(self) -> tuple[str, int]:
        """Read the authoritative (head_hash, seq) from the end of the file.

        Only the last few kilobytes are read, and a torn final line (a crash
        mid-write) is skipped rather than treated as the head.
        """
        if not self.path.exists():
            return GENESIS, 0
        size = self.path.stat().st_size
        if size == 0:
            return GENESIS, 0
        window = min(size, 65536)
        with self.path.open("rb") as fh:
            fh.seek(size - window)
            blob = fh.read().decode("utf-8", errors="replace")
        for line in reversed(blob.splitlines()):
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                record = json.loads(line)
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                log.warning("Unparseable record during _disk_head scan: %s", exc)
                continue
            return str(record.get("record_hash", GENESIS)), int(record.get("seq", 0))
        if size > 0:
            raise ValueError(f"Audit log at {self.path} is corrupted: non-empty file with no valid records.")
        return GENESIS, 0

    def _tail(self, n: int) -> list[dict]:
        lines = self.path.read_text(encoding="utf-8").splitlines()
        out = []
        for line in lines[-n:]:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except (json.JSONDecodeError, TypeError, ValueError) as exc:
                    log.warning("Audit record JSON decode error in _tail: %s (line: %.60s)", exc, line)
                    continue
        return out

    # Writes
    def append(self, event_type: str, payload: dict[str, Any], **meta: Any) -> dict:
        """Append one record and return it (including its chain hashes).

        The read-modify-write of the chain head is done under an exclusive
        inter-process lock so concurrent appenders *serialise* instead of
        forking the chain.
        """
        with _FileLock(self._lock_file()):
            with self._lock:
                head, last_seq = self._disk_head()
                if head != self._head:
                    log.debug("audit head moved on disk (%s -> %s)", self._head[:12], head[:12])
                    self._head = head
                self._count = last_seq

                record: dict[str, Any] = {
                    "seq": last_seq + 1,
                    "timestamp": iso(),
                    "event_type": event_type,
                    "payload": payload,
                    "prev_hash": head,
                }
                record.update({k: v for k, v in meta.items() if v is not None})
                record["record_hash"] = compute_hash(head, record)

                line = json.dumps(record, sort_keys=True, default=str) + "\n"
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())

                self._head = record["record_hash"]
                self._count = record["seq"]
                self._recent.append(record)
                if len(self._recent) > 200:
                    self._recent = self._recent[-200:]
                return record

    def decision(self, decision_dict: dict, **meta: Any) -> dict:
        """Convenience wrapper for PolicyGuardian decisions (schema 4)."""
        return self.append("policy_decision", decision_dict, **meta)

    # Reads
    @property
    def head(self) -> str:
        return self._head

    @property
    def count(self) -> int:
        return self._count

    def read_all(self, limit: int | None = None) -> list[dict]:
        records: list[dict] = []
        if not self.path.exists():
            return records
        self._unparseable_lines = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                raw = line.strip()
                if not raw:
                    continue
                try:
                    records.append(json.loads(raw))
                except (json.JSONDecodeError, TypeError, ValueError) as exc:
                    log.warning(
                        "Audit record JSON decode error at line %d in %s: %s (line: %.60s)",
                        line_no,
                        self.path,
                        exc,
                        raw,
                    )
                    self._unparseable_lines.append(
                        {"line_no": line_no, "raw": raw, "error": str(exc)}
                    )
                    continue
        return records[-limit:] if limit else records

    def recent(self, limit: int = 50) -> list[dict]:
        with self._lock:
            return list(self._recent[-limit:])

    # Verification
    def verify(self, records: Iterable[dict] | None = None) -> dict:
        """Re-walk the chain and confirm every link.

        Returns a report rather than raising, because an integrity failure is
        itself something the dashboard must be able to *display*.
        """
        unparseable: list[dict] = []
        if records is None:
            self._unparseable_lines = []
            records = self.read_all()
            unparseable = list(self._unparseable_lines)
        else:
            records = list(records)

        if unparseable:
            return {
                "valid": False,
                "checked": 0,
                "total": len(records),
                "unparseable_records": len(unparseable),
                "broken_at_line": unparseable[0]["line_no"],
                "detail": (
                    f"Audit log contains {len(unparseable)} unparseable/corrupted record(s) "
                    f"starting at line {unparseable[0]['line_no']}."
                ),
            }

        prev = GENESIS
        checked = 0
        for idx, record in enumerate(records, start=1):
            stored = record.get("record_hash")
            expected = compute_hash(prev, record)
            if stored != expected:
                return {
                    "valid": False,
                    "checked": checked,
                    "total": len(records),
                    "broken_at_seq": record.get("seq", idx),
                    "expected": expected,
                    "found": stored,
                    "detail": (
                        "Chain integrity violated — a record was modified, "
                        "reordered or removed."
                    ),
                }
            prev = stored
            checked += 1
        return {
            "valid": True,
            "checked": checked,
            "total": len(records),
            "head": prev,
            "detail": "All records verified against the chain head.",
        }

    def self_test_tamper(self, index: int | None = None) -> dict:
        """Demonstration helper: prove the chain detects modification.

        Used by ``/api/audit/verify?tamper_demo=true``, ``triagectl
        audit-verify --tamper`` and the test-suite, so the tamper-evidence claim
        is *demonstrated* rather than merely asserted.

        Care is needed about *what* gets modified.  The classic demonstration —
        rewrite a DENY as an APPROVE — is a no-op on a record that already says
        APPROVE, and the chain then verifies legitimately.  A naive
        implementation would report "invalid as expected" while proving nothing,
        which is precisely the kind of claim an audit trail must not make.  So
        the mutation is chosen per record, and the result is only reported after
        confirming the bytes actually changed *and* that verification noticed.
        """
        records = self.read_all()
        if not records:
            return {
                "valid": True, "checked": 0, "total": 0, "tamper_detected": False,
                "detail": "empty chain — nothing to tamper with",
            }

        order = range(len(records)) if index is None else [index]
        for offset in order:
            position = offset % len(records)
            candidate = records[position]
            payload = dict(candidate.get("payload") or {})
            before = json_dumps(payload)
            original = payload.get("decision")
            if isinstance(original, str) and original.upper() != "APPROVE":
                payload["decision"] = "APPROVE"
                what = f"flipped payload.decision {original} → APPROVE"
            else:
                # Nothing policy-shaped to invert: append a probe field instead.
                payload["_tamper_probe"] = "modified"
                what = "appended a field to payload"
            if json_dumps(payload) == before:
                continue

            tampered = [dict(r) for r in records]
            tampered[position] = {**candidate, "payload": payload}
            result = self.verify(tampered)
            detected = not result.get("valid", False)
            result["tamper_detected"] = detected
            result["tampered_seq"] = candidate.get("seq")
            result["demonstration"] = (
                f"{what} on seq={candidate.get('seq')}; verification reported "
                + (
                    f"INVALID at seq={result.get('broken_at_seq')}, as expected"
                    if detected
                    else "INTACT — tamper-evidence FAILED (investigate immediately)"
                )
            )
            return result

        return {  # pragma: no cover - unreachable for well-formed records
            "valid": True, "checked": len(records), "total": len(records),
            "tamper_detected": False,
            "detail": "no record could be modified for the demonstration",
        }


__all__ = ["AuditLog", "compute_hash", "GENESIS"]
