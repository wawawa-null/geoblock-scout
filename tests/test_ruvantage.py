"""Tests for the RU-vantage filter: only resolvers that really bypass RU blocking."""

from __future__ import annotations

import unittest

from geoscout import publish, ruvantage

TRUTH = {"chatgpt.com": {"104.18.32.47", "172.64.155.209"}}
POISON = ["chatgpt.com"]


def _report() -> dict:
    return {
        "resolvers": [
            {"id": "good", "url": "https://good.example/dns-query", "ip": "9.9.9.9", "ok": True,
             "rtt_ms": 100, "agreement": 1, "services_resolved": 1, "suspect": False},
            {"id": "google", "url": "https://dns.google/dns-query", "ip": "8.8.8.8", "ok": True,
             "rtt_ms": 10, "agreement": 1, "services_resolved": 1, "suspect": False},
            {"id": "stub", "url": "https://stub.example/dns-query", "ip": "6.6.6.6", "ok": True,
             "rtt_ms": 20, "agreement": 1, "services_resolved": 1, "suspect": False},
            {"id": "deadru", "url": "https://deadru.example/dns-query", "ip": "5.5.5.5", "ok": True,
             "rtt_ms": 30, "agreement": 1, "services_resolved": 1, "suspect": False},
        ],
        "services": [{"domain": "chatgpt.com", "dns_consensus": sorted(TRUTH["chatgpt.com"])}],
    }


# Новая структура: {resolver: {"dns": {domain: {http, ips}}, "http": {domain: {ip, http, blocked}}}}
RU = {
    "good": {"dns": {"chatgpt.com": {"http": "200", "ips": ["104.18.32.47"]}},
             "http": {}},
    "google": {"dns": {"chatgpt.com": {"http": "200", "ips": ["8.47.69.5"]}},
               "http": {}},
    "stub": {"dns": {"chatgpt.com": {"http": "200", "ips": ["191.217.212.117"]}},
             "http": {}},
    "deadru": {"dns": {"chatgpt.com": {"http": "000", "ips": []}},
               "http": {}},
}


class TestIsHonest(unittest.TestCase):
    def test_rejects_isp_stub_and_empty(self) -> None:
        self.assertFalse(ruvantage.is_honest([], None))
        self.assertFalse(ruvantage.is_honest(["8.47.69.5"], None))
        self.assertFalse(ruvantage.is_honest(["8.6.112.0"], None))

    def test_rejects_answer_that_is_not_the_consensus(self) -> None:
        self.assertFalse(ruvantage.is_honest(["191.217.212.117"], TRUTH["chatgpt.com"]))
        self.assertTrue(ruvantage.is_honest(["104.18.32.47"], TRUTH["chatgpt.com"]))


class TestRuFilter(unittest.TestCase):
    def test_deny_ids_removes_mass_market(self) -> None:
        urls = publish.select_doh(
            _report(), deny_ids=["google"], ru=RU, ru_domains=POISON, truth=TRUTH
        )
        self.assertNotIn("https://dns.google/dns-query", urls)
        self.assertIn("https://good.example/dns-query", urls)

    def test_drops_stub_and_blocked_from_ru(self) -> None:
        urls = publish.select_doh(_report(), ru=RU, ru_domains=POISON, truth=TRUTH)
        self.assertEqual(urls, ["https://good.example/dns-query"])

    def test_without_ru_probe_nothing_changes(self) -> None:
        urls = publish.select_doh(_report())
        self.assertEqual(len(urls), 4)

    def test_plain_filter(self) -> None:
        ru_plain = {
            "9.9.9.9": {"dns": {"chatgpt.com": ["104.18.32.47"]}},
            "8.8.8.8": {"dns": {"chatgpt.com": ["8.47.69.5"]}},
        }
        kept = publish.select_plain(
            _report(), probe=False, ru=ru_plain, ru_domains=POISON, ru_truth=TRUTH
        )
        self.assertEqual(kept, ["9.9.9.9"])


if __name__ == "__main__":
    unittest.main()
