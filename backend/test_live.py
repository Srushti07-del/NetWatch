"""Exercise the capture worker without opening a network adapter."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scapy.all import Ether, IP, UDP, Raw
from starlette.requests import Request

import live


class CaptureTest(unittest.TestCase):
    def test_window_and_restart_history(self):
        packets = [Ether(dst="02:00:00:00:00:01", src="02:00:00:00:00:02")/IP(src="192.168.1.2", dst="192.168.1.3")/UDP(sport=49000, dport=port)/Raw(b"x"*100)
                   for port in range(100, 104)]

        def batch(**kwargs):
            self.assertEqual(kwargs["filter"], "udp")
            live.stop.set()
            return packets

        request = Request({"type": "http", "scheme": "http", "path": "/", "query_string": b"",
                           "headers": [(b"host", b"localhost"), (b"x-netwatch", b"control")]})
        with TemporaryDirectory() as folder, patch.object(live, "DB", Path(folder)/"test.db"), \
                patch.object(live, "interfaces", return_value=["test"]), \
                patch.object(live, "sniff", side_effect=batch), patch.object(live, "snapshot", None):
            live.start(live.Options(interface="test", filter="udp", ports=3, size=100), request)
            live.worker.join(10)
            self.assertFalse(live.finish(request)["running"])
            self.assertIsNone(live.failure)
            self.assertEqual(len(live.snapshot["packets"]), 4)
            live.snapshot = None
            report, = live.history()
            self.assertEqual(report["total_packets"], 4)
            self.assertEqual({e["eventType"] for e in report["security_events"]}, {"port_scan", "anomaly"})


if __name__ == "__main__":
    unittest.main()
