"""Background engine (Phase 4): capture+limiting independent of the GUI.

The GUI process owns the window; the *engine* owns the packet backend.
Run it standalone so limiting survives closing the window:

    python main.py --serve            # foreground service (Ctrl+C/SIGTERM stops)
    # Windows: install-autostart.ps1 registers it as a logon scheduled task
    # Linux:   install-service.sh registers a systemd --user service

The engine polls the SQLite rules file and reloads the limiter in place
when it changes, so rules edited in the (separate) GUI apply live —
the backend keeps running, only the token buckets are rebuilt.
Note: a reload resets bucket token state (bursts refill), which is
fine at rule-edit frequency.
"""

import os
import threading
import time

from database import Database
from limiter import RateLimiter
from packet_capture import backend_status


def _default_backend_factory(limiter):
    from packet_capture import WinDivertCapture

    return WinDivertCapture(limiter)


def _log(msg):
    print(f"[netredirect-engine] {msg}", flush=True)


class Engine:
    """Owns one packet backend + RateLimiter; reloads rules from the DB."""

    def __init__(self, db=None, backend_factory=None, poll_interval=2.0, log=_log):
        self.db = db or Database()
        self.limiter = RateLimiter(self.db.get_rules())
        self.backend_factory = backend_factory or _default_backend_factory
        self.poll_interval = poll_interval
        self.log = log
        self.backend = None
        self._sig = None  # (mtime_ns, size) of the DB file at last reload

    # -- rules -------------------------------------------------------------
    def _db_signature(self):
        try:
            st = os.stat(self.db.db_path)
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def reload_rules(self, force=False) -> bool:
        """Rebuild buckets from the DB if it changed (or force). Returns changed."""
        sig = self._db_signature()
        if not force and sig == self._sig:
            return False
        self._sig = sig
        rules = self.db.get_rules()
        self.limiter.apply_rules(rules)
        if self.backend is not None:
            self.backend.limiter = self.limiter
        self.log(f"loaded {len(rules)} rule(s)")
        return True

    def poll_once(self) -> bool:
        return self.reload_rules()

    # -- lifecycle ----------------------------------------------------------
    def start(self):
        ok, reason = backend_status()
        # Injected factories (tests) may use backends that need no platform
        # privileges; only enforce the real backend's requirements then.
        if self.backend_factory is _default_backend_factory and not ok:
            raise RuntimeError(f"backend unavailable: {reason}")
        self.log(f"backend: {reason}")
        self.reload_rules(force=True)
        self.backend = self.backend_factory(self.limiter)
        self.backend.start()
        self.log("capture/limiting started")
        return self

    def stop(self):
        if self.backend is not None:
            self.backend.stop()
            self.backend = None
            self.log("capture/limiting stopped")

    def is_running(self):
        return self.backend is not None and self.backend.is_running()

    def serve(self, stop_event=None):
        """Start, then loop reloading rules until stopped. Returns 0.

        Blocks until Ctrl+C (KeyboardInterrupt) or stop_event is set
        (SIGTERM handler in main.py sets it). Always stops the backend.
        """
        stop_event = stop_event or threading.Event()
        self.start()
        try:
            while not stop_event.wait(self.poll_interval):
                try:
                    self.poll_once()
                except Exception as exc:  # a bad DB read must not kill the engine
                    self.log(f"rule reload failed (continuing): {exc}")
        except KeyboardInterrupt:
            self.log("interrupted")
        finally:
            self.stop()
        return 0


def run_serve(db=None, poll_interval=2.0) -> int:
    """Entry point for `main.py --serve` (service/autostart use)."""
    import signal

    engine = Engine(db=db, poll_interval=poll_interval)
    stop_event = threading.Event()

    def _on_signal(signum, _frame):
        engine.log(f"signal {signum} received, stopping")
        stop_event.set()

    for sig in (signal.SIGTERM, getattr(signal, "SIGINT", None)):
        if sig is not None:
            try:
                signal.signal(sig, _on_signal)
            except (ValueError, OSError):
                pass  # not main thread etc.; KeyboardInterrupt fallback still works
    try:
        return engine.serve(stop_event)
    except RuntimeError as exc:
        engine.log(str(exc))
        return 1
