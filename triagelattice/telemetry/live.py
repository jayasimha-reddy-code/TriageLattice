"""Live Suricata source — UDP JSON listener (FULL / HIGH_END profiles).

The recommended deployment runs Suricata in Docker with::

    outputs:
      - eve-log:
          enabled: yes
          type: unix_dgram           # or file
          filetype: json
          # the sidecar forwards each line to TriageLattice over UDP

Operating-system caveat: an ``AF_PACKET`` capture socket inside a Docker
Desktop / WSL2 container does **not** see the Windows or LAN host's traffic —
it only sees the container's own veth interface.  Using Suricata's own
``read`` mode over a mounted pcap is therefore the reliable path on a laptop.
This module implements the transport (UDP or TCP JSON lines) and leaves the
capture decision to the deployment docs, because pretending a container can
sniff the host NIC is the single most common way this class of project fails
on demo day.
"""

from __future__ import annotations

import logging
import socket
import threading
import time
from collections import deque
from typing import Deque

from triagelattice.telemetry.base import SuricataEveParser, TelemetryBatch, TelemetrySource

log = logging.getLogger("sf.telemetry.live")


class LiveSuricataSource(TelemetrySource):
    """Listens for Suricata EVE JSON on UDP and TCP, gated on the hardware profile."""
    kind = "live"

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8555,
        protocol: str = "udp",
        name: str = "live",
    ):
        super().__init__(name=name)
        self.host = host
        self.port = port
        self.protocol = protocol.lower()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._buffer: Deque[dict] = deque(maxlen=20000)
        self._lock = threading.Lock()
        self._listener_ready = threading.Event()
        self.peer: tuple | None = None

    # Lifecycle
    def start(self) -> None:
        super().start()
        self._stop.clear()
        if self.protocol == "tcp":
            self._thread = threading.Thread(target=self._serve_tcp, name="sf-live-tcp", daemon=True)
        else:
            self._thread = threading.Thread(target=self._serve_udp, name="sf-live-udp", daemon=True)
        self._thread.start()
        self._listener_ready.wait(timeout=2.0)

    def stop(self) -> None:
        super().stop()
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    # Transports
    def _serve_udp(self) -> None:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self.port))
            sock.settimeout(0.5)
            self._sock = sock
            log.info("live telemetry listening on udp://%s:%d", self.host, self.port)
            self._listener_ready.set()
            while not self._stop.is_set():
                try:
                    data, addr = sock.recvfrom(262144)
                except socket.timeout:
                    continue
                except OSError:
                    break
                self.peer = addr
                self._ingest(data)
        except OSError as exc:
            log.error("cannot bind udp %s:%d — %s", self.host, self.port, exc)
            self._listener_ready.set()

    def _serve_tcp(self) -> None:
        try:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((self.host, self.port))
            server.listen(4)
            server.settimeout(0.5)
            self._sock = server
            log.info("live telemetry listening on tcp://%s:%d", self.host, self.port)
            self._listener_ready.set()
            while not self._stop.is_set():
                try:
                    conn, addr = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                self.peer = addr
                with conn:
                    conn.settimeout(0.5)
                    pending = b""
                    while not self._stop.is_set():
                        try:
                            chunk = conn.recv(65536)
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        if not chunk:
                            break
                        pending += chunk
                        while b"\n" in pending:
                            line, pending = pending.split(b"\n", 1)
                            self._ingest(line)
        except OSError as exc:
            log.error("cannot bind tcp %s:%d — %s", self.host, self.port, exc)
            self._listener_ready.set()

    def _ingest(self, data: bytes) -> None:
        for line in data.decode("utf-8", errors="replace").splitlines():
            obj = SuricataEveParser.parse_line(line)
            if obj is None:
                self.stats.parse_errors += 1
                continue
            with self._lock:
                self._buffer.append(obj)
            self.stats.events += 1
            if obj.get("event_type") == "alert":
                self.stats.alerts += 1

    # Batching
    def next_batch(self, batch_size: int = 50, timeout_s: float = 1.0) -> TelemetryBatch | None:
        if not self._started:
            return None
        deadline = time.monotonic() + timeout_s
        events: list[dict] = []
        while len(events) < batch_size and time.monotonic() < deadline:
            with self._lock:
                while self._buffer and len(events) < batch_size:
                    events.append(self._buffer.popleft())
            if not events:
                time.sleep(0.25)
        if not events:
            return None
        self.stats.batches += 1
        return self._make_batch(events)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "endpoint": f"{self.protocol}://{self.host}:{self.port}",
            "peer": self.peer,
            "running": self.running,
            "queue_depth": len(self._buffer),
            "stats": self.stats.to_dict(),
        }


__all__ = ["LiveSuricataSource"]
