import json
import tempfile
import unittest
from pathlib import Path

from geoscout import exporters


def fake_report() -> dict:
    return {
        "tool": "geoblock-scout",
        "version": "0.1.0",
        "generated_at": "2026-12-08T15:00:00+05:00",
        "run": {
            "host": "test",
            "platform": "test",
            "egress": {"ip": "203.0.113.10", "loc": "RU", "colo": "ARN", "warp": "off"},
            "params": {
                "services": 1,
                "resolvers_total": 2,
                "resolvers_ok": 1,
                "resolvers_used": 1,
                "max_resolvers": 8,
                "timeout_s": 6.0,
                "workers": 4,
                "elapsed_s": 1.0,
            },
        },
        "resolvers": [
            {"id": "cloudflare", "url": "https://cloudflare-dns.com/dns-query", "ip": "1.1.1.1", "ok": True, "rtt_ms": 30, "rcode": 0},
            {"id": "dead", "url": "https://dead.example/dns-query", "ip": "192.0.2.1", "ok": False, "stage": "tcp", "error": "timeout"},
        ],
        "services": [
            {
                "id": "openai-api",
                "name": "OpenAI API",
                "domain": "api.openai.com",
                "path": "/v1/models",
                "egress": {"ip": "2.2.2.2", "loc": "NL", "colo": "AMS", "warp": "on"},
                "summary": {"verdict": "ok_auth", "best_ip": "172.66.0.243", "resolver": "cloudflare", "rtt_ms": 500, "note": "auth"},
                "dns_answers": {"cloudflare": ["172.66.0.243"]},
                "dns_consensus": ["172.66.0.243"],
                "results": [
                    {
                        "service": "openai-api",
                        "resolver": "cloudflare",
                        "resolver_url": "https://cloudflare-dns.com/dns-query",
                        "ip": "172.66.0.243",
                        "verdict": "ok_auth",
                        "note": "auth",
                        "status": 401,
                        "rtt_ms": 500,
                        "tcp_ms": 100,
                        "tls_ms": 100,
                    }
                ],
            }
        ],
        "recommendations": {
            "doh": [{"id": "cloudflare", "url": "https://cloudflare-dns.com/dns-query", "ip": "1.1.1.1", "rtt_ms": 30}],
            "dns_static": {"api.openai.com": "172.66.0.243"},
            "service_ips": [
                {"service": "openai-api", "domain": "api.openai.com", "ip": "172.66.0.243", "resolver": "cloudflare", "verdict": "ok_auth"}
            ],
        },
    }


class ExporterTests(unittest.TestCase):
    def test_export_all(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            paths = exporters.export_all(out, fake_report())
            names = {path.name for path in paths}
            self.assertTrue(
                {
                    "report.json",
                    "probes.csv",
                    "resolvers.csv",
                    "doh-working.txt",
                    "doh-urls.txt",
                    "service-ips.txt",
                    "dns-static.txt",
                    "bypass-dns.txt",
                    "summary.md",
                }.issubset(names)
            )
            for path in paths:
                self.assertTrue(path.exists() and path.stat().st_size > 0, path)

            data = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(data["services"][0]["summary"]["verdict"], "ok_auth")

            # scan must not touch the published lists: those come from publish
            for name in ("doh.txt", "dns.txt", "meta.json"):
                self.assertFalse((out / name).exists(), name)

            summary = (out / "summary.md").read_text(encoding="utf-8")
            self.assertIn("openai-api", summary)
            self.assertIn("## Services", summary)

            bypass = (out / "bypass-dns.txt").read_text(encoding="utf-8")
            self.assertIn("api.openai.com  172.66.0.243", bypass)
            self.assertIn("не обход геоблока", bypass)


if __name__ == "__main__":
    unittest.main()
