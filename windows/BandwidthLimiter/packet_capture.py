"""Windows packet capture/enforcement via WinDivert (pydivert) — Phase 2/3.

How a packet gets attributed to an app (best effort, documented limitation):
WinDivert does not tell us the owning PID, so we build an index from
psutil.net_connections(): (local_ip, local_port, remote_ip, remote_port,
protocol) -> exe, refresh it periodically, and match each diverted packet
against it. UDP flows without an exact remote match fall back to
(local_ip, local_port, protocol) -> exe.

Enforcement: the matched exe's token bucket decides a delay; delayed
packets are slept on (in the capture thread, v1 limitation) then re-injected
with packet.send(). A 0 KB/s rule drops the packet instead.

Importing this module never requires pydivert: it is imported lazily in
start(), and availability/problems are reported via `backend_status()`.
Must run as Administrator (WinDivert driver) on Windows.
"""

import math
import os
import socket
import struct
import threading
import time

import psutil

PROTO_TCP = 6
PROTO_UDP = 17


# --------------------------------------------------------------------------
# Pure helpers (unit-testable without Windows/pydivert)
# --------------------------------------------------------------------------

def build_owner_index(connections, pid_to_exe):
    """Build lookup indexes from psutil connection namedtuples/dicts.

    `connections`: iterable with .laddr/.raddr/.type/.pid (psutil objects)
    or dicts with the same keys. Returns (exact, by_local) dicts mapping
    to exe paths (connections whose pid has no known exe are skipped).
    """
    exact, by_local = {}, {}
    for conn in connections:
        get = (lambda k: conn.get(k)) if isinstance(conn, dict) else (lambda k: getattr(conn, k, None))
        pid = get("pid")
        exe = pid_to_exe.get(pid) if pid is not None else None
        if not exe:
            continue
        proto = PROTO_TCP if get("type") == socket.SOCK_STREAM else PROTO_UDP
        laddr, raddr = get("laddr"), get("raddr")
        if not laddr:
            continue
        lport = laddr.port if hasattr(laddr, "port") else laddr[1]
        lip = laddr.ip if hasattr(laddr, "ip") else laddr[0]
        by_local[(lip, lport, proto)] = exe
        if raddr:
            rport = raddr.port if hasattr(raddr, "port") else raddr[1]
            rip = raddr.ip if hasattr(raddr, "ip") else raddr[0]
            exact[(lip, lport, rip, rport, proto)] = exe
    return exact, by_local


def match_owner(src_ip, src_port, dst_ip, dst_port, proto, exact, by_local):
    """Return (exe, direction) for a packet, or (None, None).

    Outbound (we sent it): src tuple matches a local socket -> upload.
    Inbound: dst tuple is the local socket -> download.
    """
    exe = exact.get((src_ip, src_port, dst_ip, dst_port, proto)) or by_local.get((src_ip, src_port, proto))
    if exe:
        return exe, "upload"
    exe = exact.get((dst_ip, dst_port, src_ip, src_port, proto)) or by_local.get((dst_ip, dst_port, proto))
    if exe:
        return exe, "download"
    return None, None


class TrafficStats:
    """Per-exe byte/packet counters, thread-safe."""

    def __init__(self):
        self._lock = threading.Lock()
        self._data = {}

    def record(self, exe, direction, nbytes):
        key = (exe, direction)
        with self._lock:
            entry = self._data.setdefault(key, {"packets": 0, "bytes": 0})
            entry["packets"] += 1
            entry["bytes"] += int(nbytes)

    def snapshot(self):
        """{exe: {"download": {packets, bytes}, "upload": {...}}}"""
        with self._lock:
            exes = {k[0] for k in self._data}
            return {
                exe: {
                    "download": dict(self._data.get((exe, "download"), {"packets": 0, "bytes": 0})),
                    "upload": dict(self._data.get((exe, "upload"), {"packets": 0, "bytes": 0})),
                }
                for exe in exes
            }


def backend_status():
    """(available, human-readable reason) for the WinDivert backend."""
    import sys

    if not sys.platform.startswith("win"):
        return False, "WinDivert backend is Windows-only (this is the linux/ folder's sibling build)"
    try:
        import pydivert  # noqa: F401
    except ImportError:
        return False, "pydivert is not installed — run: pip install -r requirements.txt"
    from settings import is_admin

    if not is_admin():
        return False, "not running as Administrator — WinDivert needs an elevated token; use run.bat"
    return True, "WinDivert ready (pydivert installed, administrator)"


# --------------------------------------------------------------------------
# Capture loop
# --------------------------------------------------------------------------

class WinDivertCapture:
    """Divert tcp/udp packets, attribute them, delay/drop per RateLimiter."""

    FILTER = "tcp or udp"

    def __init__(self, limiter, on_packet=None, refresh_interval=2.0):
        self.limiter = limiter
        self.on_packet = on_packet
        self.refresh_interval = refresh_interval
        self.stats = TrafficStats()
        self._stop = threading.Event()
        self._thread = None
        self._exact, self._by_local = {}, {}
        self._last_refresh = 0.0
        self.last_error = None

    # -- owner index -------------------------------------------------------
    def _refresh_owners(self):
        pid_to_exe = {}
        for proc in (p.info for p in psutil.process_iter(["pid", "exe"])):
            try:
                if proc.get("exe"):
                    pid_to_exe[proc["pid"]] = proc["exe"]
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            conns = []
        self._exact, self._by_local = build_owner_index(conns, pid_to_exe)
        self._last_refresh = time.monotonic()

    # -- lifecycle ----------------------------------------------------------
    def start(self):
        ok, reason = backend_status()
        if not ok:
            self.last_error = reason
            raise RuntimeError(reason)
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="windivert-capture", daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
            self._thread = None

    def is_running(self):
        return bool(self._thread and self._thread.is_alive())

    # -- main loop ----------------------------------------------------------
    def _run(self):
        import pydivert

        self._refresh_owners()
        try:
            with pydivert.WinDivert(self.FILTER) as wdivert:
                while not self._stop.is_set():
                    try:
                        packet = wdivert.recv()
                    except Exception:
                        break  # handle closed on stop/driver error
                    self._handle(wdivert, packet, pydivert)
        except Exception as exc:  # driver failed to load, etc.
            self.last_error = f"WinDivert failed: {exc}"
            if self.on_packet:
                self.on_packet(None, None, 0, str(exc))

    def _handle(self, wdivert, packet, pydivert_mod):
        if time.monotonic() - self._last_refresh >= self.refresh_interval:
            self._refresh_owners()
        src_ip, dst_ip = packet.src_ip, packet.dst_ip
        src_port, dst_port = packet.src_port or 0, packet.dst_port or 0
        proto = PROTO_TCP if getattr(packet, "protocol", None) == socket.IPPROTO_TCP else PROTO_UDP
        exe, direction = match_owner(src_ip, src_port, dst_ip, dst_port, proto, self._exact, self._by_local)
        raw_len = len(packet.raw)
        if exe:
            self.stats.record(exe, direction, raw_len)
            if self.on_packet:
                self.on_packet(exe, direction, raw_len, None)
            wait = self.limiter.decide(exe, raw_len, direction) if self.limiter else 0.0
            if math.isinf(wait):
                return  # 0 KB/s rule: drop, do not re-inject
            if wait > 0:
                time.sleep(wait)  # v1: delays the whole recv loop (see README)
        packet.send()
