"""Tests for the published list format (doh.txt / dns.txt / meta.json)."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from geoscout import publish


def _report() -> dict:
    return {
        "resolvers": [
            {"id": "fast", "url": "https://fast.example/dns-query", "ip": "9.9.9.9", "ok": True,
             "rtt_ms": 100, "agreement": 15, "services_resolved": 15, "suspect": False},
            {"id": "slow", "url": "https://slow.example/dns-query", "ip": "8.8.8.8", "ok": True,
             "rtt_ms": 900, "agreement": 14, "services_resolved": 15, "suspect": False},
            {"id": "poison", "url": "https://poison.example/dns-query", "ip": "7.7.7.7", "ok": True,
             "rtt_ms": 50, "agreement": 3, "services_resolved": 15, "suspect": True},
            {"id": "lowagree", "url": "https://low.example/dns-query", "ip": "6.6.6.6", "ok": True,
             "rtt_ms": 60, "agreement": 4, "services_resolved": 15, "suspect": False},
            {"id": "dead", "url": "https://dead.example/dns-query", "ip": "5.5.5.5", "ok": False},
        ],
        "services": [
            {"domain": "chatgpt.com", "dns_consensus": ["104.18.32.47", "172.64.155.209"]},
        ],
    }


class TestSelectDoh(unittest.TestCase):
    def test_filters_suspect_low_agreement_and_dead(self) -> None:
        urls = publish.select_doh(_report())
        self.assertEqual(urls, ["https://fast.example/dns-query", "https://slow.example/dns-query"])

    def test_respects_max_items(self) -> None:
        self.assertEqual(len(publish.select_doh(_report(), max_items=1)), 1)

    def test_rejects_non_https_and_long_urls(self) -> None:
        rep = _report()
        rep["resolvers"].append({"url": "http://plain.example/dns-query", "ok": True, "rtt_ms": 10,
                                 "agreement": 15, "services_resolved": 15})
        self.assertNotIn("http://plain.example/dns-query", publish.select_doh(rep))

    def test_rejects_urls_with_whitespace_or_too_short(self) -> None:
        rep = _report()
        rep["resolvers"] += [
            {"url": "https://space example/dns-query", "ok": True, "rtt_ms": 10,
             "agreement": 15, "services_resolved": 15},
            {"url": "https://ab", "ok": True, "rtt_ms": 11, "agreement": 15, "services_resolved": 15},
        ]
        urls = publish.select_doh(rep)
        self.assertNotIn("https://space example/dns-query", urls)
        self.assertNotIn("https://ab", urls)

    def test_silent_resolver_is_dropped_when_consensus_exists(self) -> None:
        """services_resolved == 0 must not slip through while a consensus is available."""
        rep = _report()
        rep["resolvers"].append({"url": "https://mute.example/dns-query", "ok": True, "rtt_ms": 5,
                                 "agreement": 0, "services_resolved": 0, "suspect": False})
        self.assertNotIn("https://mute.example/dns-query", publish.select_doh(rep))

    def test_silent_resolver_kept_when_report_has_no_consensus(self) -> None:
        rep = {"resolvers": [{"url": "https://mute.example/dns-query", "ok": True, "rtt_ms": 5,
                              "agreement": 0, "services_resolved": 0}],
               "services": [{"domain": "chatgpt.com", "dns_consensus": []}]}
        self.assertEqual(publish.select_doh(rep), ["https://mute.example/dns-query"])


class TestSelectPlain(unittest.TestCase):
    def test_without_probe_uses_working_bootstrap_ips(self) -> None:
        ips = publish.select_plain(_report(), probe=False)
        self.assertEqual(ips, ["9.9.9.9", "8.8.8.8", "6.6.6.6"])

    def test_rejects_long_url_and_accepts_boundary(self) -> None:
        long_url = "https://" + "a" * 191 + "/p"      # 201 символ
        self.assertEqual(len(long_url), 201)
        rep = _report()
        rep["resolvers"].append({"url": long_url, "ok": True, "rtt_ms": 5,
                                 "agreement": 1.0, "services_resolved": 1, "suspect": False})
        self.assertNotIn(long_url, publish.select_doh(rep))
        ok_url = "https://" + "a" * 190 + "/p"        # 200 символов — граница включительно
        self.assertEqual(len(ok_url), 200)
        rep["resolvers"].append({"url": ok_url, "ok": True, "rtt_ms": 6,
                                 "agreement": 1.0, "services_resolved": 1, "suspect": False})
        self.assertIn(ok_url, publish.select_doh(rep))

    def test_probe_requires_consensus_and_no_fake_prefix(self) -> None:
        original = publish.probe_udp53
        answers = {
            "9.9.9.9": ["104.18.32.47"],
            "8.8.8.8": ["8.6.112.0"],          # fake-IP answer -> rejected
            "6.6.6.6": [],                      # dead port 53 -> rejected
        }
        publish.probe_udp53 = lambda ip, name, timeout=3.0: answers.get(ip, [])
        try:
            self.assertEqual(publish.select_plain(_report(), probe=True), ["9.9.9.9"])
        finally:
            publish.probe_udp53 = original

    def test_any_consensus_returns_domain_and_ips(self) -> None:
        rep = _report()
        rep["services"] = [{"domain": "chatgpt.com", "dns_consensus": []},
                           {"domain": "other.example", "dns_consensus": ["1.1.1.1"]}]
        self.assertEqual(publish._any_consensus(rep), ("other.example", ["1.1.1.1"]))

    def test_any_consensus_skips_service_without_domain(self) -> None:
        rep = {"resolvers": [], "services": [{"dns_consensus": ["1.1.1.1"]}]}
        self.assertEqual(publish._any_consensus(rep), ("", []))

    def test_probe_without_any_consensus_publishes_nothing(self) -> None:
        rep = _report()
        rep["services"] = [{"domain": "chatgpt.com", "dns_consensus": []}]
        self.assertEqual(publish.select_plain(rep, probe=True), [])

    def test_probe_falls_back_to_other_service_consensus(self) -> None:
        rep = _report()
        rep["services"] = [
            {"domain": "chatgpt.com", "dns_consensus": []},
            {"domain": "other.example", "dns_consensus": ["1.1.1.1"]},
        ]
        seen: list[str] = []

        def fake_probe(ip: str, name: str, timeout: float = 3.0) -> list[str]:
            seen.append(name)
            # отвечает только тот, кого спросили про домен консенсуса
            return ["1.1.1.1"] if (ip == "9.9.9.9" and name == "other.example") else []

        original = publish.probe_udp53
        publish.probe_udp53 = fake_probe
        try:
            self.assertEqual(publish.select_plain(rep, probe=True), ["9.9.9.9"])
            self.assertIn("other.example", seen)
            self.assertNotIn("chatgpt.com", seen)
        finally:
            publish.probe_udp53 = original


class TestRender(unittest.TestCase):
    def test_meta_matches_file_contents(self) -> None:
        doh_text, dns_text, meta = publish.render(
            ["https://a.example/dns-query"], ["9.9.9.9"], "2026-12-13T12:00:00+0500", ttl_hours=6
        )
        self.assertEqual(meta["doh_count"], 1)
        self.assertEqual(meta["dns_count"], 1)
        self.assertEqual(meta["doh_bytes"], len(doh_text.encode("utf-8")))
        self.assertEqual(meta["dns_bytes"], len(dns_text.encode("utf-8")))
        self.assertEqual(meta["doh_sha256"], hashlib.sha256(doh_text.encode("utf-8")).hexdigest())
        self.assertEqual(meta["dns_sha256"], hashlib.sha256(dns_text.encode("utf-8")).hexdigest())
        self.assertEqual(meta["ttl_hours"], 6)
        self.assertEqual(doh_text.count("https://"), 1)
        self.assertNotIn("/ip dns", doh_text)

    def test_empty_lists_still_render_valid_files(self) -> None:
        doh_text, dns_text, meta = publish.render([], [], "2026-12-13T12:00:00+0500")
        self.assertEqual(meta["doh_count"], 0)
        self.assertTrue(doh_text.startswith("#"))
        self.assertTrue(dns_text.startswith("#"))


class TestWriteRouterLists(unittest.TestCase):
    def test_writes_three_files_with_lf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            paths = publish.write_lists(out, _report(), probe_plain=False)
            names = sorted(p.name for p in paths)
            self.assertEqual(names, [publish.DNS_FILE, publish.DOH_FILE, publish.META_FILE])
            self.assertEqual([p.name for p in out.glob("*.tmp")], [])   # атомарная запись без хвостов
            doh_text = (out / publish.DOH_FILE).read_text(encoding="utf-8")
            self.assertNotIn("\r", doh_text)
            self.assertIn("https://fast.example/dns-query", doh_text)
            meta = json.loads((out / publish.META_FILE).read_text(encoding="utf-8"))
            self.assertEqual(meta["schema"], publish.SCHEMA)
            self.assertGreater(meta["doh_count"], 0)
            self.assertEqual(meta["doh_bytes"], len(doh_text.encode("utf-8")))


if __name__ == "__main__":
    unittest.main()
