"""Measurements from a Russian vantage point (``ssh $GEOSCOUT_RU_SSH``).

The published lists must work *inside Russia*, so every candidate is probed
from a host on a Russian ISP (no proxy).  Two different questions are answered:

* **honest resolver** — returns the real CDN addresses (no ISP stub, agreement
  with the consensus).  Such a resolver fixes DNS hijacking only; a service that
  geoblocks by IP stays closed.
* **bypass resolver (smart DNS)** — returns the address of its own SNI proxy, so
  an HTTP request to that IP *with the service SNI* reaches the service from a
  foreign exit node and the geo-block page never appears.  This is what the
  published list must contain.

Transport is plain ``curl`` on the remote host; bodies are shipped back
base64-encoded and classified locally with the service rules.
"""

from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path

from . import dns_wire
from .endpoints import FAKE_PREFIXES

DEFAULT_SSH = os.environ.get("GEOSCOUT_RU_SSH", "ru-host")
REMOTE_SCRIPT = "/tmp/geoscout-ru-probe.sh"

DEFAULT_DENY_IDS = (
    "google",
    "quad9",
    "quad9-unfiltered",
    "adguard",
    "adguard-unfiltered",
    "mullvad",
    "cloudflare",
    "cloudflare-family",
    "cloudflare-dns",
    "wlrus",
    "yandex",
)
DEFAULT_POISON_DOMAINS = ("chatgpt.com", "www.perplexity.ai", "grok.com")
GEO_BLOCK_MARKERS = (
    "not supported in your country",
    "not supported in your region",
    "unavailable in your country",
    "not yet supported in your country",
    "not available in your region",
    "not available in your country",
    "app unavailable",
    "does not support your region",
    "unsupported_country",
)


def ssh_run(host: str, script_text: str, timeout: int = 600) -> str:
    """Upload a POSIX shell script to ``host`` and run it, returning stdout."""
    tmp = Path(__file__).resolve().parent.parent / "out" / "ru-probe.sh"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.write_text(script_text, encoding="utf-8", newline="\n")
    subprocess.run(["scp", "-O", "-q", str(tmp), f"{host}:{REMOTE_SCRIPT}"], check=True)
    proc = subprocess.run(
        ["ssh", host, f"sh {REMOTE_SCRIPT}"], capture_output=True, text=True, timeout=timeout
    )
    return proc.stdout


# --- DoH queries ---------------------------------------------------------------


def build_script(resolvers: list[dict], domains: list[str]) -> str:
    """Shell script: one DNS wire-format GET per (resolver, domain)."""
    lines = ["#!/bin/sh"]
    for res in resolvers:
        rid = res["id"]
        url = res["url"]
        sep = "&" if "?" in url else "?"
        for dom in domains:
            tok = base64.urlsafe_b64encode(dns_wire.build_query(dom, "A")).rstrip(b"=").decode()
            lines.append(
                "printf 'DNS|{rid}|{dom}|%s|' \"$(curl -sS -m 8 -H 'accept: application/dns-message' "
                "'{url}{sep}dns={tok}' -o /tmp/gsq.bin -w '%{{http_code}}' 2>/dev/null)\"; "
                "base64 -w0 /tmp/gsq.bin 2>/dev/null | tr -d '\\n'; echo".format(
                    rid=rid, dom=dom, url=url, sep=sep, tok=tok
                )
            )
    return "\n".join(lines) + "\n"


def probe_doh(
    resolvers: list[dict], domains: list[str], ssh_host: str = DEFAULT_SSH
) -> dict[str, dict[str, dict]]:
    """Query every resolver from RU; returns ``{rid: {domain: {http, ips}}}``."""
    stdout = ssh_run(ssh_host, build_script(resolvers, domains))
    out: dict[str, dict[str, dict]] = {}
    for line in stdout.splitlines():
        parts = line.split("|")
        if len(parts) < 5 or parts[0] != "DNS":
            continue
        rid, dom, http, b64 = parts[1], parts[2], parts[3], parts[4]
        ips: list[str] = []
        try:
            ips = dns_wire.addresses(dns_wire.parse_response(base64.b64decode(b64)))
        except Exception:  # noqa: BLE001 - a broken body is just "no answer"
            pass
        out.setdefault(rid, {})[dom] = {"http": http, "ips": ips}
    return out


# --- HTTP probes through a resolver-provided IP --------------------------------


def build_http_script(jobs: list[dict]) -> str:
    """Shell script: ``curl --resolve`` for each (rid, domain, ip, path)."""
    lines = ["#!/bin/sh"]
    for job in jobs:
        rid = job["rid"].replace("|", "-")
        dom = job["domain"]
        ip = job["ip"]
        path = job.get("path") or "/"
        lines.append(
            "printf 'HTTP|{rid}|{dom}|{ip}|%s|' \"$(curl -s -m 10 -L --resolve {dom}:443:{ip} "
            "'https://{dom}{path}' -o /tmp/gspage.bin -w '%{{http_code}}' 2>/dev/null)\"; "
            "head -c 2000 /tmp/gspage.bin 2>/dev/null | base64 -w0; echo".format(
                rid=rid, dom=dom, ip=ip, path=path
            )
        )
    return "\n".join(lines) + "\n"


def probe_http(jobs: list[dict], ssh_host: str = DEFAULT_SSH) -> list[dict]:
    """Fetch each target through the given IP from RU; returns rows with body text."""
    if not jobs:
        return []
    stdout = ssh_run(ssh_host, build_http_script(jobs))
    out: list[dict] = []
    for line in stdout.splitlines():
        parts = line.split("|")
        if len(parts) < 6 or parts[0] != "HTTP":
            continue
        rid, dom, ip, status, b64 = parts[1], parts[2], parts[3], parts[4], parts[5]
        body = ""
        try:
            body = base64.b64decode(b64).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            pass
        out.append({"rid": rid, "domain": dom, "ip": ip, "status": status, "body": body})
    return out


# --- plain DNS (port 53) -------------------------------------------------------


def build_plain_script(ips: list[str], domains: list[str]) -> str:
    lines = ["#!/bin/sh"]
    for ip in ips:
        for dom in domains:
            lines.append(
                "printf '%%s|%%s|%%s\\n' '%s' '%s' " % (ip, dom)
                # sed, not awk: "$2" inside "$( ... )" would be expanded by the calling shell
                + "\"$(nslookup %s %s 2>/dev/null | sed -n 's/^Address: //p;s/^Address:[[:space:]]*//p' | grep -v '^%s' | tr '\\n' ',')\";"
                % (dom, ip, ip)
            )
    return "\n".join(lines) + "\n"


def probe_plain(
    ips: list[str], domains: list[str], ssh_host: str = DEFAULT_SSH
) -> dict[str, dict[str, list[str]]]:
    """Plain UDP:53 answers from RU; returns ``{ip: {domain: [addrs]}}``."""
    stdout = ssh_run(ssh_host, build_plain_script(ips, domains))
    out: dict[str, dict[str, list[str]]] = {}
    for line in stdout.splitlines():
        parts = line.split("|")
        if len(parts) < 3:
            continue
        ip, dom, joined = parts[0], parts[1], parts[2]
        addrs = [a for a in joined.replace(",", " ").split() if a]
        out.setdefault(ip, {})[dom] = addrs
    return out


# --- honesty helpers (kept for the honest list) --------------------------------


def is_honest(addrs: list[str], truth: set[str] | None = None) -> bool:
    """True when the answer is a real address: not empty, not an ISP stub."""
    if not addrs:
        return False
    if any(addr.startswith(FAKE_PREFIXES) for addr in addrs):
        return False
    if truth and not (set(addrs) & truth):
        return False
    return True


def doh_bypasses(
    per_domain: dict[str, dict],
    domains: list[str],
    truth: dict[str, set[str]] | None = None,
) -> bool:
    """Every probed domain must be answered honestly from RU."""
    for dom in domains:
        entry = per_domain.get(dom) or {}
        if str(entry.get("http")) != "200":
            return False
        if not is_honest(list(entry.get("ips") or []), (truth or {}).get(dom)):
            return False
    return bool(domains)


def plain_bypasses(
    per_domain: dict[str, list[str]],
    domains: list[str],
    truth: dict[str, set[str]] | None = None,
) -> bool:
    for dom in domains:
        if not is_honest(list(per_domain.get(dom) or []), (truth or {}).get(dom)):
            return False
    return bool(domains)


def bypasses(res_data: dict, domains: list[str], truth: dict[str, set[str]] | None = None) -> bool:
    """Honest-resolver check for one resolver; accepts flat or ``{"dns": ...}`` data."""
    dns_data = res_data.get("dns") if isinstance(res_data.get("dns"), dict) else res_data
    for dom in domains:
        entry = dns_data.get(dom)
        if entry is None:
            return False
        ips = entry if isinstance(entry, list) else entry.get("ips", [])
        if not is_honest(list(ips), (truth or {}).get(dom)):
            return False
    return bool(domains)
