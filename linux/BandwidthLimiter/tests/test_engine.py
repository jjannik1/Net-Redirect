"""Engine tests: background lifecycle + live rule reload (fake backend).

Run: python -m unittest discover -s tests -v
No admin/root, Windows, pydivert, or Qt needed — backend is injected.
"""

import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from database import Database, Rule   # noqa: E402
from engine import Engine             # noqa: E402


class FakeBackend:
    def __init__(self, limiter):
        self.limiter = limiter
        self.started = False
        self.stopped = False

    def start(self):
        self.started = True
        return self

    def stop(self):
        self.stopped = True

    def is_running(self):
        return self.started and not self.stopped


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "settings.db")
        self.db = Database(self.db_path)
        self.fake = FakeBackend(None)
        self.engine = Engine(
            db=self.db,
            backend_factory=lambda limiter: setattr(self.fake, "limiter", limiter) or self.fake,
            poll_interval=0.01,
            log=lambda _m: None,
        )

    def tearDown(self):
        self.engine.stop()
        self.tmp.cleanup()

    def test_start_stop_lifecycle(self):
        self.engine.start()
        self.assertTrue(self.fake.started)
        self.assertTrue(self.engine.is_running())
        self.engine.stop()
        self.assertTrue(self.fake.stopped)
        self.assertFalse(self.engine.is_running())

    def test_poll_reloads_rules_added_externally(self):
        self.engine.start()
        self.assertFalse(self.engine.limiter.has_limit("/usr/bin/app"))
        Database(self.db_path).add_or_update_rule(
            Rule("/usr/bin/app", download_kb_s=100, upload_kb_s=None))
        self.assertTrue(self.engine.poll_once())
        self.assertTrue(self.engine.limiter.has_limit("/usr/bin/app"))
        # Reload must not restart the backend.
        self.assertFalse(self.fake.stopped)
        self.assertIs(self.fake.limiter, self.engine.limiter)

    def test_poll_no_change_without_db_change(self):
        self.engine.start()
        self.assertFalse(self.engine.poll_once())

    def test_serve_stops_cleanly_when_event_set(self):
        stop_event = threading.Event()

        def stopper():
            stop_event.set()

        timer = threading.Timer(0.05, stopper)
        timer.start()
        self.assertEqual(self.engine.serve(stop_event), 0)
        timer.join()
        self.assertTrue(self.fake.stopped)


if __name__ == "__main__":
    unittest.main()
