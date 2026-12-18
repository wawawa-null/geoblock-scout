"""Service profiles, config loading and response classification."""

from __future__ import annotations

import tomllib
from pathlib import Path

VERDICTS = (
    "ok",            # endpoint answers as expected
    "ok_auth",       # endpoint reachable, credentials required (401/429 etc.)
    "challenge",     # bot protection wall (Cloudflare etc.), not a geo block
    "geo_block",     # explicit country/region restriction
    "http_error",    # unexpected HTTP status
    "unreachable",   # tcp/tls level failure
)


def load_toml(path: Path) -> dict:
    with path.open("rb") as fh:
        return tomllib.load(fh)


def load_config(config_dir: Path) -> tuple[list[dict], list[dict], dict]:
    services_doc = load_toml(config_dir / "services.toml")
    resolver_doc = load_toml(config_dir / "doh.toml")
    services = services_doc.get("services", [])
    resolvers = resolver_doc.get("resolvers", [])
    defaults = {**resolver_doc.get("defaults", {}), **services_doc.get("defaults", {})}
    ids = [svc["id"] for svc in services]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate service ids in services.toml")
    rids = [res["id"] for res in resolvers]
    if len(rids) != len(set(rids)):
        raise ValueError("duplicate resolver ids in doh.toml")
    return services, resolvers, defaults


def _any_substring(haystack: str, needles: list[str]) -> str | None:
    low = haystack.lower()
    for needle in needles:
        if needle.lower() in low:
            return needle
    return None


def classify(service: dict, defaults: dict, status: int | None, headers: dict, text: str, stage: str | None = None) -> tuple[str, str]:
    """Return (verdict, note). Rules are evaluated in order, then defaults."""
    if stage:
        return "unreachable", stage

    header_blob = "\n".join(f"{k}: {v}" for k, v in headers.items())
    for rule in service.get("rules", []):
        if "status" in rule and status not in rule["status"]:
            continue
        if "body_contains" in rule and not _any_substring(text, rule["body_contains"]):
            continue
        if "header_contains" in rule and not _any_substring(header_blob, rule["header_contains"]):
            continue
        return rule.get("verdict", "http_error"), rule.get("note", "")

    challenge_marker = _any_substring(text, defaults.get("challenge_body", []))
    cf_mitigated = headers.get("cf-mitigated", "").lower()
    if status in (403, 503) and (challenge_marker or cf_mitigated == "challenge"):
        return "challenge", f"bot protection ({challenge_marker or 'cf-mitigated'})"

    geo_marker = _any_substring(text, defaults.get("geo_body", []))
    if geo_marker:
        return "geo_block", f"geo restriction marker: {geo_marker}"

    if status in (200, 201, 204, 301, 302, 303, 307, 308):
        return "ok", ""
    if status == 401:
        return "ok_auth", "credentials required"
    if status == 429:
        return "ok_auth", "rate limited"
    if status == 451:
        return "geo_block", "HTTP 451 (legal restriction)"
    if status == 403:
        return "http_error", "HTTP 403 without geo/challenge markers"
    return "http_error", f"HTTP {status}"


def probe_path(service: dict) -> str:
    return service.get("path", "/")


def trace_enabled(service: dict) -> bool:
    return bool(service.get("trace", True))
