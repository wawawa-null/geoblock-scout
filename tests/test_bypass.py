"""Bypass selection: a resolver is published only if the service really opens from RU."""

from __future__ import annotations

import pathlib
import unittest
from unittest import mock

from geoscout import publish, services as svc_mod

CONFIG = pathlib.Path(__file__).resolve().parent.parent / "config"


def _report(*resolvers):
    return {"resolvers": list(resolvers)}


class SelectBypassTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        services, _resolvers, cls.defaults = svc_mod.load_config(CONFIG)
        cls.service_map = {svc["id"]: svc for svc in services}
        cls.targets = [
            {"id": "chatgpt", "domain": "chatgpt.com", "path": "/"},
            {"id": "claude", "domain": "claude.ai", "path": "/"},
        ]

    def _run(self, dns, http, report):
        with mock.patch.object(publish.ruvantage, "probe_doh", return_value=dns), mock.patch.object(
            publish.ruvantage, "probe_http", return_value=http
        ):
            return publish.select_bypass(
                report,
                self.targets,
                "ru-host",
                service_map=self.service_map,
                defaults=self.defaults,
            )

    def test_smart_dns_that_opens_services_is_picked(self):
        report = _report(
            {"id": "smart", "url": "https://smart.example/dns-query", "ok": True, "rtt_ms": 100},
            {"id": "geo", "url": "https://geo.example/dns-query", "ok": True, "rtt_ms": 50},
        )
        dns = {
            "smart": {
                "chatgpt.com": {"http": "200", "ips": ["10.8.0.1"]},
                "claude.ai": {"http": "200", "ips": ["10.8.0.2"]},
            },
            "geo": {
                "chatgpt.com": {"http": "200", "ips": ["104.18.32.47"]},
                "claude.ai": {"http": "200", "ips": ["160.79.104.10"]},
            },
        }
        http = [
            {"rid": "smart", "domain": "chatgpt.com", "ip": "10.8.0.1", "status": "200", "body": "<html>ChatGPT</html>"},
            {"rid": "smart", "domain": "claude.ai", "ip": "10.8.0.2", "status": "200", "body": "<html>Claude</html>"},
            {"rid": "geo", "domain": "chatgpt.com", "ip": "104.18.32.47", "status": "403",
             "body": "OpenAI services are not available in your country"},
            {"rid": "geo", "domain": "claude.ai", "ip": "160.79.104.10", "status": "200",
             "body": "App unavailable in region"},
        ]
        out = self._run(dns, http, report)
        self.assertEqual(out["doh"], ["https://smart.example/dns-query"])
        self.assertIn("https://smart.example/dns-query", out["details"])
        self.assertNotIn("https://geo.example/dns-query", out["details"])

    def test_challenge_counts_as_open_but_dead_ip_does_not(self):
        report = _report(
            {"id": "chal", "url": "https://chal.example/dns-query", "ok": True, "rtt_ms": 10},
            {"id": "dead", "url": "https://dead.example/dns-query", "ok": True, "rtt_ms": 20},
        )
        dns = {
            "chal": {
                "chatgpt.com": {"http": "200", "ips": ["10.8.0.1"]},
                "claude.ai": {"http": "200", "ips": ["10.8.0.2"]},
            },
            "dead": {
                "chatgpt.com": {"http": "200", "ips": ["10.8.0.3"]},
                "claude.ai": {"http": "200", "ips": ["10.8.0.4"]},
            },
        }
        http = [
            {"rid": "chal", "domain": "chatgpt.com", "ip": "10.8.0.1", "status": "403", "body": "Just a moment..."},
            {"rid": "chal", "domain": "claude.ai", "ip": "10.8.0.2", "status": "200", "body": "Claude"},
            {"rid": "dead", "domain": "chatgpt.com", "ip": "10.8.0.3", "status": "000", "body": ""},
            {"rid": "dead", "domain": "claude.ai", "ip": "10.8.0.4", "status": "000", "body": ""},
        ]
        out = self._run(dns, http, report)
        self.assertEqual(out["doh"], ["https://chal.example/dns-query"])

    def test_resolver_must_open_every_target(self):
        report = _report({"id": "half", "url": "https://half.example/dns-query", "ok": True, "rtt_ms": 10})
        dns = {
            "half": {
                "chatgpt.com": {"http": "200", "ips": ["10.8.0.1"]},
                "claude.ai": {"http": "200", "ips": ["10.8.0.2"]},
            }
        }
        http = [
            {"rid": "half", "domain": "chatgpt.com", "ip": "10.8.0.1", "status": "200", "body": "ok"},
            {"rid": "half", "domain": "claude.ai", "ip": "10.8.0.2", "status": "200", "body": "not available in your region"},
        ]
        out = self._run(dns, http, report)
        self.assertEqual(out["doh"], [])

    def test_no_ru_host_means_no_bypass_selection(self):
        report = _report({"id": "smart", "url": "https://smart.example/dns-query", "ok": True, "rtt_ms": 10})
        out = publish.select_bypass(report, self.targets, "")
        self.assertEqual(out["doh"], [])


if __name__ == "__main__":
    unittest.main()


class SelectBypassPlainTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        services, _resolvers, cls.defaults = svc_mod.load_config(CONFIG)
        cls.service_map = {svc["id"]: svc for svc in services}
        cls.targets = [
            {"id": "chatgpt", "domain": "chatgpt.com", "path": "/"},
            {"id": "claude", "domain": "claude.ai", "path": "/"},
        ]

    def _run(self, dns, http, ips):
        with mock.patch.object(publish.ruvantage, "probe_plain", return_value=dns), mock.patch.object(
            publish.ruvantage, "probe_http", return_value=http
        ):
            return publish.select_bypass_plain(
                ips, self.targets, "ru-host", service_map=self.service_map, defaults=self.defaults
            )

    def test_plain_smart_dns_is_picked_and_honest_is_dropped(self):
        dns = {
            "10.0.0.1": {"chatgpt.com": ["31.31.207.68"], "claude.ai": ["31.31.207.68"]},
            "10.0.0.2": {"chatgpt.com": ["104.18.32.47"], "claude.ai": ["160.79.104.10"]},
        }
        http = [
            {"rid": "10.0.0.1", "domain": "chatgpt.com", "ip": "31.31.207.68", "status": "200", "body": "ChatGPT"},
            {"rid": "10.0.0.1", "domain": "claude.ai", "ip": "31.31.207.68", "status": "403", "body": "Just a moment..."},
            {"rid": "10.0.0.2", "domain": "chatgpt.com", "ip": "104.18.32.47", "status": "403",
             "body": "not available in your country"},
            {"rid": "10.0.0.2", "domain": "claude.ai", "ip": "160.79.104.10", "status": "200",
             "body": "App unavailable in region"},
        ]
        out = self._run(dns, http, ["10.0.0.2", "10.0.0.1"])
        self.assertEqual(out["ips"], ["10.0.0.1"])

    def test_no_answers_and_no_ru_host_give_nothing(self):
        out = self._run({}, [], ["10.0.0.1"])
        self.assertEqual(out["ips"], [])
        out = publish.select_bypass_plain(["10.0.0.1"], self.targets, "")
        self.assertEqual(out["ips"], [])
