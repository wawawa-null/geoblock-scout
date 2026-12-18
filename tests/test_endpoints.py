import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from geoscout import endpoints


class VerdictTests(unittest.TestCase):
    def test_plain_when_real_address(self):
        self.assertEqual(endpoints.verdict(["104.18.32.47"], {"104.18.32.47", "172.64.155.209"}), "plain")

    def test_proxy_when_foreign_address(self):
        self.assertEqual(endpoints.verdict(["191.217.212.117"], {"104.18.32.47"}), "proxy")

    def test_fake_when_isp_stub(self):
        self.assertEqual(endpoints.verdict(["8.6.112.5", "8.47.69.5"], {"104.18.32.47"}), "fake")

    def test_dead_for_null_route(self):
        self.assertEqual(endpoints.verdict(["0.0.0.0"], set()), "dead")

    def test_dead_for_empty(self):
        self.assertEqual(endpoints.verdict([], set()), "dead")

    def test_fake_wins_over_proxy(self):
        self.assertEqual(endpoints.verdict(["8.47.69.0", "1.2.3.4"], set()), "fake")


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.catalog = Path(__file__).resolve().parent.parent / "config" / "endpoints.toml"

    def test_repo_catalog_parses(self):
        entries = endpoints.load_catalog(self.catalog)
        self.assertGreater(len(entries), 20)
        ids = [entry["id"] for entry in entries]
        self.assertEqual(len(ids), len(set(ids)), "duplicate endpoint ids")
        for entry in entries:
            self.assertIn(entry["kind"], endpoints.KINDS)
            self.assertTrue(entry["target"])

    def test_unknown_kind_rejected(self):
        tmp = Path(__file__).resolve().parent / "_endpoints_bad.toml"
        tmp.write_text('[[endpoints]]\nid = "x"\nkind = "dnssec"\ntarget = "1.1.1.1"\n', encoding="utf-8")
        try:
            with self.assertRaises(ValueError):
                endpoints.load_catalog(tmp)
        finally:
            tmp.unlink()


class QTests(unittest.TestCase):
    def test_parses_q_json(self):
        payload = [
            {
                "time": 123_000_000,
                "replies": [
                    {
                        "answer": [
                            {"hdr": {"rrtype": 1}, "a": "104.18.32.47"},
                            {"hdr": {"rrtype": 5}, "target": "chatgpt.com."},
                            {"hdr": {"rrtype": 1}, "a": "172.64.155.209"},
                        ]
                    }
                ],
            }
        ]
        proc = mock.Mock(returncode=0, stdout=json.dumps(payload), stderr="")
        with mock.patch("subprocess.run", return_value=proc):
            answers, rtt = endpoints._q_query("q", "https://dns.google/dns-query", "chatgpt.com", 5)
        self.assertEqual(answers, ["104.18.32.47", "172.64.155.209"])
        self.assertEqual(rtt, 123)

    def test_q_failure_surfaces_stderr(self):
        proc = mock.Mock(returncode=1, stdout="", stderr="FATA[0000] exchange failed")
        with mock.patch("subprocess.run", return_value=proc):
            with self.assertRaises(RuntimeError):
                endpoints._q_query("q", "https://x/dns-query", "a.example", 5)


class HostTests(unittest.TestCase):
    def test_host_with_port(self):
        self.assertEqual(endpoints._host_of("https://dns.geohide.ru:444/dns-query"), "dns.geohide.ru")

    def test_host_without_scheme(self):
        self.assertEqual(endpoints._host_of("dns.google:853"), "dns.google")


class ScriptTests(unittest.TestCase):
    def test_renders_all_kinds(self):
        entries = [
            {"id": "a", "kind": "doh", "target": "https://dns.google/dns-query"},
            {"id": "b", "kind": "dot", "target": "dns.google"},
            {"id": "c", "kind": "doq", "target": "dns.geohide.ru"},
            {"id": "d", "kind": "udp", "target": "83.220.169.155"},
        ]
        script = endpoints.render_q_script(entries, domain="claude.ai", timeout=4)
        self.assertIn('"@https://dns.google/dns-query"', script)
        self.assertIn('"@tls://dns.google"', script)
        self.assertIn('"@quic://dns.geohide.ru"', script)
        self.assertIn('"@83.220.169.155"', script)
        self.assertIn("DOMAIN=\"${1:-claude.ai}\"", script)
        self.assertIn("--timeout 4s", script)


class BypassListTests(unittest.TestCase):
    def test_writes_smart_only_and_compacts(self):
        report = {
            "generated_at": "2026-12-13T00:00:00+05:00",
            "domains": ["chatgpt.com", "claude.ai"],
            "endpoints": [
                {
                    "id": "smart1",
                    "kind": "doh",
                    "target": "https://x/dns-query",
                    "state": "smart",
                    "rtt_ms": 10,
                    "results": [
                        {"answers": ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"]},
                        {"answers": ["1.1.1.1"]},
                    ],
                    "note": "n",
                },
                {
                    "id": "plain1",
                    "kind": "doh",
                    "target": "https://y/dns-query",
                    "state": "plain",
                    "rtt_ms": 20,
                    "results": [{"answers": ["104.18.32.47"]}, {"answers": ["160.79.104.10"]}],
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            text = endpoints.write_bypass_doh(Path(tmp) / "bypass-doh.txt", report).read_text(encoding="utf-8")
        self.assertIn("smart1", text)
        self.assertNotIn("plain1", text)
        self.assertIn("1.1.1.1,2.2.2.2,3.3.3.3,+1", text)


if __name__ == "__main__":
    unittest.main()
