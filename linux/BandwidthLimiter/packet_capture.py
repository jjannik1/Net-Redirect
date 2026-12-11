"""Linux packet capture via AF_PACKET raw sockets — Phase 2 (monitor).

Honest v1 scope: this backend *observes* traffic, attributes each
packet to an executable, and updates per-app statistics (the GUI live
stats + headless --capture mode use it). It does NOT yet enforce limits
on Linux: unlike Windows/WinDivert there is no safe "sleep then
re-inject" for packets seen on AF_PACKET (they have already been
delivered). Real Linux enforcement needs NFQUEUE (nftables queue +
netfilterqueue) or tc/eBPF per-cgroup classes — see TcEnforcer below
and README "Roadmap". The token-bucket logic itself (limiter.py) is
complete and unit-tested, and identical to the Windows build.

Attribution (best effort, same approach as Windows): build an index
from psutil.net_connections():
(local_ip, local_port, remote_ip, remote_port, protocol) -> exe,
falling back to (local_ip, local_port, protocol) -> exe, refresh every
few seconds. Needs root or CAP_NET_RAW (sudo / setcap). Importing this
module never opens a socket; problems surface via backend_status().
"""

import math
import shutil
import socket
import struct
import threading
import time

import psutil

PROTO_TCP = 6
PROTO_UDP = 17
ETH_P_IP = 0x0800
ETH_P_8021Q = 0x8100


# --------------------------------------------------------------------------
# Pure helpers (unit-testable without root/network)
# --------------------------------------------------------------------------

def build_owner_index(connections, pid_to_exe):
    """Build lookup indexes from psutil connection namedtuples/dicts.

    Returns (exact, by_local) dicts mapping to exe paths (connections
    whose pid has no known exe are skipped).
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
    """Per-exe byte/packet counters, thread-safe (same API as Windows)."""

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


# -- packet parsing --------------------------------------------------------

def parse_ipv4_packet(data):
    """Parse an IPv4 packet (no Ethernet header).

    Returns dict {src_ip, dst_ip, protocol, sport, dport, total_len,
    header_len} or None if not (well-formed) IPv4 TCP/UDP. Ports are 0
    for other protocols / truncated headers.
    """
    if not data or len(data) < 20:
        return None
    version, ihl = data[0] >> 4, data[0] & 0x0F
    if version != 4 or ihl < 5:
        return None
    header_len = ihl * 4
    if len(data) < header_len:
        return None
    total_len = struct.unpack("!H", data[2:4])[0]
    proto = data[9]
    src_ip = socket.inet_ntoa(data[12:16])
    dst_ip = socket.inet_ntoa(data[16:20])
    sport = dport = 0
    if proto in (PROTO_TCP, PROTO_UDP) and len(data) >= header_len + 4:
        sport, dport = struct.unpack("!HH", data[header_len:header_len + 4])
    return {
        "src_ip": src_ip, "dst_ip": dst_ip, "protocol": proto,
        "sport": sport, "dport": dport,
        "total_len": total_len or len(data), "header_len": header_len,
    }


def parse_ethernet_frame(frame):
    """Return the IPv4 packet bytes of an Ethernet frame, or None.

    Handles one 802.1Q VLAN tag. Non-IP ethertypes return None.
    """
    if not frame or len(frame) < 14:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    offset = 14
    if ethertype == ETH_P_8021Q:
        if len(frame) < 18:
            return None
        ethertype = struct.unpack("!H", frame[16:18])[0]
        offset = 18
    if ethertype != ETH_P_IP:
        return None
    return frame[offset:]


def backend_status():
    """(available, human-readable reason) for the AF_PACKET backend."""
    import sys

    if not sys.platform.startswith("linux"):
        return False, "AF_PACKET backend is Linux-only (see the windows/ build for Windows)"
    if not hasattr(socket, "AF_PACKET"):
        return False, "this Python has no AF_PACKET support"
    from settings import is_admin

    if not is_admin():
        return (False, "raw capture needs root/CAP_NET_RAW — run with "
                       "`sudo -E python3 main.py --capture`, or grant the "
                       "capability (see README)")
    return True, "AF_PACKET ready (root/CAP_NET_RAW present)"


def enforcement_status() -> str:
    """What limiting does on Linux in v1: nothing yet (monitor-only)."""
    return ("monitor-only: Linux v1 observes/attributes traffic but does "
            "not delay it yet — enforcement needs NFQUEUE or tc/eBPF "
            "(see README Roadmap); token-bucket logic is ready in limiter.py")


class TcEnforcer:
    """Placeholder for the planned Linux enforcement path.

    Real per-process limiting on Linux would put the app's PIDs in a
    cgroup and shape that cgroup with `tc` (htb + cgroup/eBPF filter),
    or divert via nftables NFQUEUE. v1 does not run any tc commands —
    apply() always reports unsupported so nothing silently half-applies.
    """

    def available(self):
        return shutil.which("tc") is not None

    def apply(self, exe, pids, download_kb_s=None, upload_kb_s=None):
        """Return (applied: bool, reason: str). Never applies anything in v1."""
        if not pids:
            return False, f"no running PIDs found for {exe}"
        return False, ("tc/cgroup enforcement is planned but not wired in "
                       "v1; run the Windows build for enforced limiting today")


# --------------------------------------------------------------------------
# Capture loop
# --------------------------------------------------------------------------

class LinuxPacketCapture:
    """Sniff IP packets on AF_PACKET, attribute them, update stats.

    Same lifecycle/API as the Windows WinDivertCapture:
    start()/stop()/is_running(), .stats, .limiter, .last_error.
    """

    enforcing = False  # v1 Linux is monitor-only (see enforcement_status)

    def __init__(self, limiter=None, on_packet=None, refresh_interval=2.0, interface=None):
        self.limiter = limiter
        self.on_packet = on_packet
        self.refresh_interval = refresh_interval
        self.interface = interface
        self.stats = TrafficStats()
        self._stop = threading.Event()
        self._thread = None
        self._sock = None
        self._exact, self._by_local = {}, {}
        self._last_refresh = 0.0
        self.last_error = None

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

    def start(self):
        ok, reason = backend_status()
        if not ok:
            self.last_error = reason
            raise RuntimeError(reason)
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="afpacket-capture", daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread:
            self._thread.join(timeout=3)
            self._thread = None

    def is_running(self):
        return bool(self._thread and self._thread.is_alive())

    def _run(self):
        self._refresh_owners()
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                 socket.htons(0x0003))  # ETH_P_ALL
            if self.interface:
                sock.bind((self.interface, 0))
            sock.settimeout(0.5)
            self._sock = sock
        except Exception as exc:
            self.last_error = f"AF_PACKET socket failed: {exc}"
            if self.on_packet:
                self.on_packet(None, None, 0, str(exc))
            return
        while not self._stop.is_set():
            try:
                frame = sock.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self._handle(frame)
        try:
            sock.close()
        except OSError:
            pass

    def _handle(self, frame):
        ip_packet = parse_ethernet_frame(frame)
        if ip_packet is None:
            return
        info = parse_ipv4_packet(ip_packet)
        if info is None:
            return
        if time.monotonic() - self._last_refresh >= self.refresh_interval:
            self._refresh_owners()
        exe, direction = match_owner(info["src_ip"], info["sport"],
                                     info["dst_ip"], info["dport"],
                                     info["protocol"], self._exact, self._by_local)
        if exe:
            nbytes = info["total_len"]
            self.stats.record(exe, direction, nbytes)
            if self.on_packet:
                self.on_packet(exe, direction, nbytes, None)
            # NOTE: limiter.decide() is intentionally not enforced here —
            # AF_PACKET-observed packets cannot be delayed/re-injected
            # safely. See enforcement_status()/README.
