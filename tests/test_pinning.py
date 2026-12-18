"""Tests for the IP-pinning canary (detects SNI-remapping local proxies)."""

import unittest
from unittest import mock

from geoscout import net, scanner


def _resp(san, text=""):
    return {"status": 200, "cert_san": san, "text": text}


class PinningTests(unittest.TestCase):
    def test_remapped_when_canary_ip_serves_canary_host(self):
        with mock.patch.object(scanner.net, "request", return_value=_resp(["example.com", "*.example.com"])):
            result = scanner.detect_ip_pinning(timeout=1)
        self.assertEqual(result["mode"], "remapped")
        self.assertIn("SNI", result["detail"])

    def test_direct_when_canary_ip_serves_itself(self):
        with mock.patch.object(scanner.net, "request", return_value=_resp(["dns.google"])):
            result = scanner.detect_ip_pinning(timeout=1)
        self.assertEqual(result["mode"], "direct")

    def test_wildcard_san_does_not_cover_canary(self):
        with mock.patch.object(scanner.net, "request", return_value=_resp(["*.google.com"])):
            result = scanner.detect_ip_pinning(timeout=1)
        self.assertEqual(result["mode"], "direct")

    def test_unknown_when_probe_fails(self):
        with mock.patch.object(scanner.net, "request", side_effect=net.NetError("tcp", "timeout")):
            result = scanner.detect_ip_pinning(timeout=1)
        self.assertEqual(result["mode"], "unknown")
        self.assertIn("tcp", result["detail"])


if __name__ == "__main__":
    unittest.main()
