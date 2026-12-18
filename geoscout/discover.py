"""Automatic DoH endpoint discovery from public curated lists (best effort).

Two layers:

* curated ``SOURCES`` — lists known to publish DoH/smart-DNS endpoints;
* meta-search — GitHub repository search for fresh smart-DNS projects, whose
  raw README / provider files are then scraped like any other source.

A small state file (``<out>/discovered.json``) remembers per-source health
(ok/fails) and every endpoint ever found, so dead sources are cooled down and
endpoints survive between runs instead of being rediscovered from scratch.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import USER_AGENT

SOURCES = [
    # RU-focused lists that publish smart-DNS / geoblock-bypass endpoints
    "https://raw.githubusercontent.com/Kam300/KodVsego-SmartDNS/main/docs/PROVIDERS.md",
    "https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/README.md",
    "https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/README.ru.md",
    "https://raw.githubusercontent.com/vpnsvpns/Prihs/main/README.md",
    "https://raw.githubusercontent.com/szanko02/QuickDNS/main/res/default_profiles.json",
    "https://raw.githubusercontent.com/neiroseti-ai/hb-ai-xbox-dns/main/README.md",
]

# Meta-search: GitHub repository search queries for fresh smart-DNS projects.
META_QUERIES = (
    "smart dns обход",
    "smart dns геоблок",
    "smart dns chatgpt",
    "dns обход chatgpt",
    "dns для chatgpt gemini claude",
    "doh dns обход блокировок",
)
META_FILES = (
    "README.md",
    "README.ru.md",
    "docs/PROVIDERS.md",
    "res/default_profiles.json",
)

URL_RE = re.compile(r"https://[^\s`'\"<>()\[\]{}|]+", re.IGNORECASE)
PATH_HINTS = ("/dns-query", "/dns_query", "/query", "/resolve")

# A source that failed this many times in a row is skipped for a while.
SKIP_AFTER_FAILS = 3
SKIP_RETRY_RUNS = 10
STATE_FILE = "discovered.json"

# Hosts that are documentation/marketing, not resolvers.
SKIP_HOSTS = (
    "github.com",
    "raw.githubusercontent.com",
    "www.ietf.org",
    "datatracker.ietf.org",
    "tools.ietf.org",
    "developers.cloudflare.com",
    "support.mozilla.org",
    "example.com",
    "example.org",
)


def _fetch(url: str, timeout: float) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        charset = resp.headers.get_content_charset() or "utf-8"
        return resp.read(2_000_000).decode(charset, "replace")


def _looks_like_doh(url: str) -> bool:
    low = url.lower()
    if any(host in low for host in SKIP_HOSTS):
        return False
    tail = low.split("://", 1)[-1]
    if "/" not in tail:
        return False
    path = "/" + tail.split("/", 1)[1]
    return any(hint in path for hint in PATH_HINTS)


# --- persistent discovery state --------------------------------------------------


def load_state(out_dir: Path | None) -> dict:
    """Read ``<out>/discovered.json``; a missing/broken file starts a fresh state."""
    state = {"runs": 0, "sources": {}, "repos_seen": [], "endpoints": {}}
    if not out_dir:
        return state
    path = Path(out_dir) / STATE_FILE
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return state
    if isinstance(loaded, dict):
        for key in state:
            state[key] = loaded.get(key, state[key])
    return state


def save_state(out_dir: Path | None, state: dict) -> Path | None:
    if not out_dir:
        return None
    path = Path(out_dir) / STATE_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return path


def _source_allowed(state: dict, url: str) -> bool:
    info = (state.get("sources") or {}).get(url) or {}
    if int(info.get("fails", 0)) < SKIP_AFTER_FAILS:
        return True
    # cooled down: retry every SKIP_RETRY_RUNS runs
    return int(state.get("runs", 0)) - int(info.get("last_run", 0)) >= SKIP_RETRY_RUNS


# --- meta-search: fresh repositories --------------------------------------------


def _github_repos(query: str, timeout: float, per_page: int = 10) -> list[dict]:
    url = "https://api.github.com/search/repositories?" + urllib.parse.urlencode(
        {"q": query, "sort": "updated", "order": "desc", "per_page": per_page}
    )
    req = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    return [item for item in data.get("items", []) if isinstance(item, dict)]


def meta_sources(state: dict, timeout: float) -> list[str]:
    """Find new candidate sources via GitHub search; remember seen repositories."""
    seen = list(state.get("repos_seen") or [])
    out: list[str] = []
    for query in META_QUERIES:
        try:
            repos = _github_repos(query, timeout)
        except (urllib.error.URLError, OSError, ValueError) as exc:  # type: ignore[attr-defined]
            print(f"[discover] meta search failed: {query}: {exc}", file=sys.stderr)
            continue
        for repo in repos:
            full = str(repo.get("full_name") or "")
            if not full or full in seen:
                continue
            if int(repo.get("stargazers_count") or 0) < 3:
                continue
            seen.append(full)
            branch = str(repo.get("default_branch") or "main")
            for name in META_FILES:
                out.append(f"https://raw.githubusercontent.com/{full}/{branch}/{name}")
    state["repos_seen"] = seen
    return out


# --- scraping --------------------------------------------------------------------


def fetch_resolvers(
    timeout: float = 15.0, state: dict | None = None, meta: bool = True
) -> list[dict]:
    """Return [{'id','url','source'}] candidates scraped from public lists.

    ``state`` (if given) is updated in place: per-source health counters and the
    registry of discovered endpoints.  Sources that keep failing are skipped for
    a while, meta-search adds new ones as repositories appear; endpoints found on
    earlier runs stay in the pool while they are not marked dead.
    """
    if state is None:
        state = {"runs": 0, "sources": {}, "repos_seen": [], "endpoints": {}}
    state["runs"] = int(state.get("runs", 0)) + 1
    run = state["runs"]
    sources = list(SOURCES)
    if meta:
        sources += [s for s in meta_sources(state, timeout) if s not in sources]
    health = state.setdefault("sources", {})
    endpoints = state.setdefault("endpoints", {})
    found: dict[str, str] = {}
    for source in sources:
        if not _source_allowed(state, source):
            continue
        info = health.setdefault(source, {"ok": 0, "fails": 0, "last": "", "last_run": 0})
        info["last_run"] = run
        try:
            text = _fetch(source, timeout)
        except (urllib.error.URLError, OSError, ValueError) as exc:  # type: ignore[attr-defined]
            info["fails"] = int(info.get("fails", 0)) + 1
            info["last"] = f"error: {exc}"
            print(f"[discover] source failed: {source}: {exc}", file=sys.stderr)
            continue
        info["ok"] = int(info.get("ok", 0)) + 1
        info["fails"] = 0
        info["last"] = "ok"
        for match in URL_RE.finditer(text):
            url = match.group(0).rstrip(".,;:")
            url = url.split("#", 1)[0].split(",", 1)[0].rstrip(".,;:")
            if not _looks_like_doh(url):
                continue
            entry = endpoints.setdefault(
                url, {"source": source, "first_seen": run, "last_seen": run, "ok": 0, "dead": 0}
            )
            # an endpoint that keeps failing the bypass check is never re-tested
            if int(entry.get("dead", 0)) >= 2:
                continue
            if url not in found:
                found[url] = source
            entry["last_seen"] = run
            entry["source"] = source
    # endpoints from earlier runs stay in the pool while they are not marked dead
    for url, entry in endpoints.items():
        if url not in found and int(entry.get("dead", 0)) < 2:
            found[url] = str(entry.get("source") or "cached")
    return [
        {"id": f"pub-{index + 1:02d}", "url": url, "source": src}
        for index, (url, src) in enumerate(found.items())
    ]


def record_results(state: dict | None, resolver_results: list[dict], id_to_url: dict[str, str]) -> None:
    """Update endpoint health from a resolver test run (ok -> alive, else dead)."""
    if not state:
        return
    endpoints = state.setdefault("endpoints", {})
    for item in resolver_results:
        url = id_to_url.get(str(item.get("id")))
        if not url:
            continue
        entry = endpoints.setdefault(
            url, {"source": "", "first_seen": 0, "last_seen": 0, "ok": 0, "dead": 0}
        )
        if item.get("ok"):
            entry["ok"] = int(entry.get("ok", 0)) + 1
            entry["dead"] = 0
        else:
            entry["dead"] = int(entry.get("dead", 0)) + 1
