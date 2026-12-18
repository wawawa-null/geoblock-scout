"""Discovery state: source health, cool-down, persistence, meta-search."""

from __future__ import annotations

import pathlib
import tempfile
import unittest
from unittest import mock

from geoscout import discover


class DiscoverStateTest(unittest.TestCase):
    def _state(self):
        return {"runs": 0, "sources": {}, "repos_seen": [], "endpoints": {}}

    def test_source_failures_are_counted_and_cooled_down(self):
        state = self._state()

        def boom(url, timeout):
            raise OSError("503")

        with mock.patch.object(discover, "_fetch", side_effect=boom), mock.patch.object(
            discover, "meta_sources", return_value=[]
        ):
            for _ in range(discover.SKIP_AFTER_FAILS):
                discover.fetch_resolvers(state=state, meta=False)
            calls = []
            state["sources"][discover.SOURCES[0]]["last_run"] = state["runs"] - 1
            with mock.patch.object(discover, "_fetch", side_effect=lambda u, t: calls.append(u) or ""):
                discover.fetch_resolvers(state=state, meta=False)
        self.assertNotIn(discover.SOURCES[0], calls)
        self.assertEqual(state["sources"][discover.SOURCES[0]]["fails"], discover.SKIP_AFTER_FAILS)

    def test_endpoints_persist_across_runs_and_die_after_two_dead_marks(self):
        state = self._state()
        page = "see https://smart.example/dns-query and https://not-a-resolver.example/x"
        with mock.patch.object(discover, "_fetch", side_effect=lambda u, t: page if u == discover.SOURCES[0] else ""):
            first = discover.fetch_resolvers(state=state, meta=False)
        self.assertEqual([x["url"] for x in first], ["https://smart.example/dns-query"])
        # second run: source returns nothing, endpoint still in the pool
        with mock.patch.object(discover, "_fetch", return_value=""):
            second = discover.fetch_resolvers(state=state, meta=False)
        self.assertIn("https://smart.example/dns-query", [x["url"] for x in second])
        url = "https://smart.example/dns-query"
        discover.record_results(state, [{"id": "pub-01", "ok": False}], {"pub-01": url})
        discover.record_results(state, [{"id": "pub-01", "ok": False}], {"pub-01": url})
        with mock.patch.object(discover, "_fetch", return_value=""):
            third = discover.fetch_resolvers(state=state, meta=False)
        self.assertNotIn(url, [x["url"] for x in third])

    def test_record_results_resets_dead_counter_on_success(self):
        state = self._state()
        url = "https://smart.example/dns-query"
        discover.record_results(state, [{"id": "pub-01", "ok": False}], {"pub-01": url})
        discover.record_results(state, [{"id": "pub-01", "ok": True}], {"pub-01": url})
        self.assertEqual(state["endpoints"][url]["dead"], 0)
        self.assertEqual(state["endpoints"][url]["ok"], 1)

    def test_meta_search_adds_unknown_repos_once(self):
        state = self._state()
        repos = [
            {"full_name": "someone/fresh-smart-dns", "default_branch": "main", "stargazers_count": 10},
            {"full_name": "tiny/one-star", "default_branch": "main", "stargazers_count": 1},
        ]
        with mock.patch.object(discover, "_github_repos", return_value=repos):
            first = discover.meta_sources(state, 1.0)
            second = discover.meta_sources(state, 1.0)
        self.assertIn("https://raw.githubusercontent.com/someone/fresh-smart-dns/main/README.md", first)
        self.assertNotIn("tiny/one-star", " ".join(first))
        self.assertEqual(second, [])
        self.assertIn("someone/fresh-smart-dns", state["repos_seen"])

    def test_state_roundtrip(self):
        state = {"runs": 3, "sources": {"a": {"ok": 1}}, "repos_seen": ["x/y"], "endpoints": {"https://a.b/dns-query": {"ok": 2}}}
        with tempfile.TemporaryDirectory() as tmp:
            discover.save_state(pathlib.Path(tmp), state)
            loaded = discover.load_state(pathlib.Path(tmp))
        self.assertEqual(loaded["runs"], 3)
        self.assertIn("https://a.b/dns-query", loaded["endpoints"])
        self.assertEqual(discover.load_state(None)["runs"], 0)


if __name__ == "__main__":
    unittest.main()


class PruneStateTest(unittest.TestCase):
    def test_bypass_result_prunes_non_smart_endpoints(self):
        import pathlib as _pl
        import tempfile as _tmp
        from geoscout import publish as _pub

        with _tmp.TemporaryDirectory() as tmp:
            out = _pl.Path(tmp)
            state = {"runs": 1, "sources": {}, "repos_seen": [], "endpoints": {
                "https://good.example/dns-query": {"ok": 1, "dead": 0},
                "https://plain.example/dns-query": {"ok": 1, "dead": 0},
            }}
            discover.save_state(out, state)
            details = {"https://good.example/dns-query": {}, "https://plain.example/dns-query": {}}
            _pub.prune_discover_state(out, ["https://good.example/dns-query"], details)
            _pub.prune_discover_state(out, ["https://good.example/dns-query"], details)
            got = discover.load_state(out)["endpoints"]
        self.assertTrue(got["https://good.example/dns-query"].get("smart"))
        self.assertEqual(got["https://good.example/dns-query"]["dead"], 0)
        self.assertEqual(got["https://plain.example/dns-query"]["dead"], 2)
        self.assertFalse(got["https://plain.example/dns-query"]["smart"])
