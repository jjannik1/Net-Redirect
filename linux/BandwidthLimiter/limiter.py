"""Token-bucket bandwidth limiting (Phase 3 logic, platform independent).

The bucket itself does no I/O: `consume()` returns how long the caller
should wait before forwarding a packet. The platform packet backends
(windows/packet_capture.py, linux/packet_capture.py) act on that decision:
wait >= 0 -> sleep then forward, math.inf -> drop (0 KB/s = blocked).
"""

import math
import os
import threading
import time

from settings import KB


class TokenBucket:
    """Thread-safe token bucket.

    rate_bytes_per_sec: None = unlimited, 0 = blocked, >0 = that rate.
    Tokens may go negative (a reservation); the deficit yields the wait.
    """

    def __init__(self, rate_bytes_per_sec=None, capacity_bytes=None, clock=time.monotonic):
        if rate_bytes_per_sec is not None and rate_bytes_per_sec < 0:
            raise ValueError("rate must be >= 0 or None")
        self.rate = rate_bytes_per_sec
        # Default burst = 1 second worth of traffic, at least 1 byte.
        self.capacity = capacity_bytes if capacity_bytes is not None else (
            int(rate_bytes_per_sec) if rate_bytes_per_sec else 1
        )
        self._tokens = float(self.capacity)
        self._last = clock()
        self._clock = clock
        self._lock = threading.Lock()

    def consume(self, nbytes) -> float:
        """Reserve `nbytes`; return seconds to wait before forwarding.

        Returns math.inf when the rate is 0 (blocked), 0.0 when unlimited.
        """
        if self.rate is None:
            return 0.0
        if self.rate == 0:
            return math.inf
        nbytes = max(0, int(nbytes))
        with self._lock:
            now = self._clock()
            elapsed = max(0.0, now - self._last)
            self._last = now
            self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
            self._tokens -= nbytes
            if self._tokens >= 0:
                return 0.0
            return -self._tokens / self.rate


def _norm(exe):
    return os.path.normpath(exe).lower() if exe else ""


class RateLimiter:
    """Per-executable upload/download buckets built from database rules."""

    DIRECTIONS = ("download", "upload")

    def __init__(self, rules=()):
        self._lock = threading.Lock()
        self._buckets = {}  # norm exe -> {"download": TokenBucket, "upload": TokenBucket}
        self.apply_rules(rules)

    def apply_rules(self, rules):
        """(Re)build all buckets from an iterable of Rule/dict-like objects."""
        buckets = {}
        for rule in rules:
            data = rule.to_dict() if hasattr(rule, "to_dict") else dict(rule)
            if not data.get("enabled", True):
                continue
            buckets[_norm(data["exe"])] = {
                "download": TokenBucket(_kb_to_bps(data.get("download_kb_s"))),
                "upload": TokenBucket(_kb_to_bps(data.get("upload_kb_s"))),
            }
        with self._lock:
            self._buckets = buckets

    def set_limit(self, exe, download_kb_s=None, upload_kb_s=None, enabled=True):
        with self._lock:
            if not enabled:
                self._buckets.pop(_norm(exe), None)
                return
            self._buckets[_norm(exe)] = {
                "download": TokenBucket(_kb_to_bps(download_kb_s)),
                "upload": TokenBucket(_kb_to_bps(upload_kb_s)),
            }

    def remove_limit(self, exe):
        with self._lock:
            self._buckets.pop(_norm(exe), None)

    def has_limit(self, exe) -> bool:
        with self._lock:
            return _norm(exe) in self._buckets

    def decide(self, exe, nbytes, direction) -> float:
        """Seconds to wait for this packet; math.inf = drop, 0.0 = go now.

        Unknown/unlimited executables always return 0.0.
        """
        if direction not in self.DIRECTIONS:
            raise ValueError(f"direction must be one of {self.DIRECTIONS}")
        with self._lock:
            entry = self._buckets.get(_norm(exe))
        if entry is None:
            return 0.0
        return entry[direction].consume(nbytes)

    def wait_for(self, exe, nbytes, direction, sleep=time.sleep) -> float:
        """decide() + sleep. Returns the wait (math.inf if blocked)."""
        wait = self.decide(exe, nbytes, direction)
        if wait and math.isfinite(wait):
            sleep(wait)
        return wait


def _kb_to_bps(kb_s):
    return None if kb_s is None else float(kb_s) * KB
