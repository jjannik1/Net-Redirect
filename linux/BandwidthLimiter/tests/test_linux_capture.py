"""Linux-backend tests: packet parsing, backend status, AF_PACKET capture.

Run from this folder:  python3 -m unittest discover -s tests -v
No root, network, or PyQt6 needed; live-capture test skips unless root.
"""

import os
import socket
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from packet_capture import (  # noqa: E402
    LinuxPacketCapture,
    TcEnforcer,
    backend_status,
    parse_ethernet_frame,
    parse_ipv4_packet,
)


def make_ipv4(src="10.0.0.5", dst="93.184.216.34", proto=6, sport=51000, dport=443):
    ihl = 5
    header = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl, 0, ihl * 4 + 8, 0x1234, 0x4000, 64, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return header + struct.pack("!HH", sport, dport) + b"\x00" * 4


def make_frame(ip_packet, ethertype=0x0800, vlan=False):
    eth = b"\xaa" * 6 + b"\xbb" * 6
    if vlan:
        eth += struct.pack("!HH", 0x8100, 0x0001)  # tag + PCP/DEI/VID
    return eth + struct.pack("!H", ethertype) + ip_packet


class ParseTests(unittest.TestCase):
    def test_tcp_ipv4(self):
        info = parse_ipv4_packet(make_ipv4())
        self.assertEqual(info["src_ip"], "10.0.0.5")
        self.assertEqual(info["dst_ip"], "93.184.216.34")
        self.assertEqual((info["sport"], info["dport"]), (51000, 443))
        self.assertEqual(info["protocol"], 6)
        self.assertEqual(info["total_len"], 28)

    def test_udp_ipv4(self):
        info = parse_ipv4_packet(make_ipv4(proto=17, sport=5353, dport=53))
        self.assertEqual(info["protocol"], 17)
        self.assertEqual(info["dport"], 53)

    def test_non_tcp_udp_ports_zero(self):
        info = parse_ipv4_packet(make_ipv4(proto=1))  # ICMP
        self.assertEqual((info["sport"], info["dport"]), (0, 0))

    def test_rejects_garbage(self):
        self.assertIsNone(parse_ipv4_packet(b""))
        self.assertIsNone(parse_ipv4_packet(b"\x60" + b"\x00" * 30))  # IPv6 version nibble
        self.assertIsNone(parse_ipv4_packet(b"\x44" + b"\x00" * 30))  # IHL < 5

    def test_ethernet_and_vlan(self):
        raw = make_ipv4()
        self.assertEqual(parse_ethernet_frame(make_frame(raw)), raw)
        self.assertEqual(parse_ethernet_frame(make_frame(raw, vlan=True)), raw)

    def test_non_ip_frame_rejected(self):
        self.assertIsNone(parse_ethernet_frame(make_frame(make_ipv4(), ethertype=0x0806)))  # ARP
        self.assertIsNone(parse_ethernet_frame(b"short"))


class BackendStatusTests(unittest.TestCase):
    def test_reason_is_nonempty_and_platform_specific(self):
        ok, reason = backend_status()
        self.assertIsInstance(ok, bool)
        self.assertTrue(reason)
        if not sys.platform.startswith("linux"):
            self.assertFalse(ok)

    def test_tc_enforcer_never_applies_in_v1(self):
        applied, reason = TcEnforcer().apply("/usr/bin/x", [123], 100, 50)
        self.assertFalse(applied)
        self.assertTrue(reason)
        applied, _ = TcEnforcer().apply("/usr/bin/x", [], 100, 50)
        self.assertFalse(applied)

    def test_capture_is_monitor_only(self):
        self.assertFalse(LinuxPacketCapture.enforcing)


@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0,
                     "live AF_PACKET capture needs root")
class LiveCaptureTests(unittest.TestCase):
    def test_start_stop_and_stats_shape(self):
        cap = LinuxPacketCapture().start()
        try:
            self.assertTrue(cap.is_running())
            self.assertIsInstance(cap.stats.snapshot(), dict)
        finally:
            cap.stop()
        self.assertFalse(cap.is_running())


if __name__ == "__main__":
    unittest.main()
