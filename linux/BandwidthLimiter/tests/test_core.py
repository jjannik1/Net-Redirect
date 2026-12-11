"""Stdlib unittest suite: token bucket, SQLite rules, owner matching.

Run from this folder:  python -m unittest discover -s tests -v
No Windows, pydivert, PyQt6, admin, or network needed.
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from database import Database, Rule                       # noqa: E402
from limiter import RateLimiter, TokenBucket              # noqa: E402
from packet_capture import build_owner_index, match_owner  # noqa: E402


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class TokenBucketTests(unittest.TestCase):
    def test_unlimited_never_waits(self):
        self.assertEqual(TokenBucket(None).consume(10**6), 0.0)

    def test_zero_rate_blocks(self):
        import math
        self.assertTrue(math.isinf(TokenBucket(0).consume(1)))

    def test_burst_within_capacity_then_waits(self):
        clock = FakeClock()
        bucket = TokenBucket(1000, capacity_bytes=1000, clock=clock)
        self.assertEqual(bucket.consume(1000), 0.0)          # drain the burst
        wait = bucket.consume(500)                            # 500 B deficit @1000 B/s
        self.assertAlmostEqual(wait, 0.5)
        clock.now += 1.0                                      # time refills
        self.assertEqual(bucket.consume(500), 0.0)

    def test_negative_rate_rejected(self):
        with self.assertRaises(ValueError):
            TokenBucket(-1)


class RateLimiterTests(unittest.TestCase):
    RULES = [
        Rule(r"C:\Apps\chrome.exe", download_kb_s=100, upload_kb_s=50),
        Rule(r"C:\Apps\blocked.exe", download_kb_s=0, upload_kb_s=None),
        Rule(r"C:\Apps\off.exe", download_kb_s=10, enabled=False),
    ]

    def setUp(self):
        self.limiter = RateLimiter(self.RULES)

    def test_unknown_app_unlimited(self):
        self.assertEqual(self.limiter.decide(r"C:\Apps\other.exe", 9999, "download"), 0.0)

    def test_case_insensitive_exe_match(self):
        self.assertTrue(self.limiter.has_limit(r"c:\apps\CHROME.EXE"))

    def test_zero_limit_blocks_only_that_direction(self):
        import math
        self.assertTrue(math.isinf(self.limiter.decide(r"C:\Apps\blocked.exe", 1, "download")))
        self.assertEqual(self.limiter.decide(r"C:\Apps\blocked.exe", 10**6, "upload"), 0.0)

    def test_disabled_rule_not_applied(self):
        self.assertFalse(self.limiter.has_limit(r"C:\Apps\off.exe"))

    def test_bad_direction_rejected(self):
        with self.assertRaises(ValueError):
            self.limiter.decide(r"C:\Apps\chrome.exe", 1, "sideways")


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(os.path.join(self.tmp.name, "test.db"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_crud_roundtrip(self):
        self.db.add_or_update_rule(Rule(r"C:\Apps\chrome.exe", download_kb_s=100, upload_kb_s=None))
        rule = self.db.get_rule(r"c:\apps\CHROME.exe")  # case-insensitive
        self.assertEqual((rule.download_kb_s, rule.upload_kb_s), (100.0, None))
        self.db.add_or_update_rule(Rule(r"C:\Apps\chrome.exe", download_kb_s=200))
        self.assertEqual(self.db.get_rule(r"C:\Apps\chrome.exe").download_kb_s, 200.0)
        self.assertTrue(self.db.remove_rule(r"C:\Apps\chrome.exe"))
        self.assertIsNone(self.db.get_rule(r"C:\Apps\chrome.exe"))
        self.assertFalse(self.db.remove_rule(r"C:\Apps\chrome.exe"))

    def test_negative_limit_rejected(self):
        with self.assertRaises(ValueError):
            Rule(r"C:\Apps\x.exe", download_kb_s=-5)


class OwnerMatchingTests(unittest.TestCase):
    def setUp(self):
        conns = [
            {"pid": 42, "type": 1, "laddr": ("10.0.0.5", 51000), "raddr": ("93.184.216.34", 443)},
            {"pid": 43, "type": 2, "laddr": ("10.0.0.5", 5353), "raddr": ("8.8.8.8", 53)},
            {"pid": 99, "type": 1, "laddr": ("10.0.0.5", 22), "raddr": ("10.0.0.9", 22)},
        ]
        import socket
        conns[0]["type"], conns[1]["type"] = socket.SOCK_STREAM, socket.SOCK_DGRAM
        pids = {42: r"C:\Apps\chrome.exe", 43: r"C:\Apps\dns.exe"}  # pid 99 unknown exe
        self.exact, self.by_local = build_owner_index(conns, pids)

    def test_outbound_is_upload(self):
        exe, direction = match_owner("10.0.0.5", 51000, "93.184.216.34", 443, 6, self.exact, self.by_local)
        self.assertEqual((exe.endswith("chrome.exe"), direction), (True, "upload"))

    def test_inbound_is_download(self):
        exe, direction = match_owner("93.184.216.34", 443, "10.0.0.5", 51000, 6, self.exact, self.by_local)
        self.assertEqual(direction, "download")

    def test_udp_fallback_by_local_port(self):
        exe, direction = match_owner("10.0.0.5", 5353, "1.1.1.1", 53, 17, self.exact, self.by_local)
        self.assertEqual(direction, "upload")

    def test_unattributed_packet(self):
        self.assertEqual(
            match_owner("10.0.0.5", 40000, "1.2.3.4", 80, 6, self.exact, self.by_local),
            (None, None),
        )


if __name__ == "__main__":
    unittest.main()
