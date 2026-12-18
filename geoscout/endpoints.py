"""Probe a catalog of DNS endpoints: DoH, DoT, DoQ (via ``q``) and plain UDP.

The point is to tell a *smart DNS* (answers blocked domains with the IP of its
own SNI proxy, so the service sees a foreign client) from a *plain resolver*
(returns the real CDN address, so the geo-block stays).

Usage:  python -m geoscout endpoints --timeout 6
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

from . import dns_wire, doh, services as svc_mod

# Addresses the ISP injects for blocked domains: they mean "answer is forged".
FAKE_PREFIXES = ("8.6.112.", "8.47.69.")
KINDS = ("doh", "dot", "doq", "udp")


def find_q(explicit: str | None = None) -> str | None:
    """Locate the `q` CLI (used for DoQ and HTTP/2-only DoH endpoints)."""
    if explicit:
        return explicit
    env = os.environ.get("Q_BIN")
    if env and Path(env).is_file():
        return env
    return shutil.which("q")


def _bootstrap(host: str, timeout: float, attempts: int = 2) -> str | None:
    if host.replace(".", "").isdigit():
        return host
    for _ in range(attempts):
        try:
            res = doh.query("https://dns.google/dns-query", "8.8.8.8", host, timeout=timeout)
            answers = res.get("answers") or []
            if answers:
                return answers[0]
        except Exception:
            continue
    return None


def _read_exact(sock: ssl.SSLSocket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise OSError("connection closed by peer")
        buf += chunk
    return buf


def _dot_query(host: str, name: str, timeout: float = 6.0, ip: str | None = None, port: int = 853) -> tuple[list[str], int]:
    addr = ip or _bootstrap(host, timeout)
    if not addr:
        raise OSError(f"cannot bootstrap {host}")
    pkt = dns_wire.build_query(name, 1)
    frame = len(pkt).to_bytes(2, "big") + pkt
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Answers matter here, not PKI: pinned IP + SNI may legitimately be handled
    # by a local transparent proxy, so a strict chain check would be a false alarm.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    started = time.perf_counter()
    raw = socket.create_connection((addr, port), timeout=timeout)
    try:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(frame)
            length = int.from_bytes(_read_exact(tls, 2), "big")
            payload = _read_exact(tls, length)
    finally:
        raw.close()
    rtt = int(round((time.perf_counter() - started) * 1000))
    return dns_wire.addresses(dns_wire.parse_response(payload)), rtt


def _udp_query(ip: str, name: str, timeout: float = 6.0, port: int = 53) -> tuple[list[str], int]:
    pkt = dns_wire.build_query(name, 1)
    started = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(pkt, (ip, port))
        data, _ = sock.recvfrom(4096)
    rtt = int(round((time.perf_counter() - started) * 1000))
    return dns_wire.addresses(dns_wire.parse_response(data)), rtt


def _q_query(q_bin: str, server: str, name: str, timeout: float = 6.0) -> tuple[list[str], int]:
    cmd = [
        q_bin,
        f"--server={server}",
        "--type=A",
        "--format=json",
        f"--timeout={int(timeout)}s",
        name,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 10, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        raise RuntimeError(detail[0] if detail else f"q exited {proc.returncode}")
    data = json.loads(proc.stdout)
    entry = data[0]
    replies = entry.get("replies") or []
    answers: list[str] = []
    for rr in (replies[0].get("answer") or []) if replies else []:
        if "a" in rr:
            answers.append(rr["a"])
    rtt = int(round((entry.get("time") or 0) / 1_000_000))
    return answers, rtt


def _host_of(target: str) -> str:
    if "://" not in target:
        return target.split(":")[0]
    return urlsplit(target).hostname or target


def check(entry: dict, domain: str, timeout: float = 6.0, q_bin: str | None = None) -> dict:
    kind = entry["kind"]
    target = entry["target"]
    started = time.perf_counter()
    try:
        if kind == "doh":
            ip = entry.get("bootstrap") or _bootstrap(_host_of(target), timeout)
            if not ip:
                raise OSError(f"cannot bootstrap {target}")
            answers: list[str] = []
            rtt = 0
            last_exc: Exception | None = None
            for _attempt in range(2):
                try:
                    res = doh.query(target, ip, domain, timeout=timeout)
                    answers = res.get("answers") or []
                    rtt = int(res.get("rtt_ms") or 0)
                    last_exc = None
                except Exception as exc:  # noqa: BLE001 - retried once, then surfaced
                    last_exc = exc
                    answers = []
                if answers:
                    break
            if not answers and q_bin:
                try:
                    answers, rtt = _q_query(q_bin, target, domain, timeout)
                except Exception as exc:  # noqa: BLE001 - keep the DoH error if any
                    last_exc = exc
            if not answers and last_exc is not None:
                raise last_exc
        elif kind == "dot":
            host, _, port_s = target.partition(":")
            answers, rtt = _dot_query(host, domain, timeout, entry.get("bootstrap"), int(port_s or 853))
        elif kind == "doq":
            if not q_bin:
                raise RuntimeError("DoQ requires the `q` CLI (set Q_BIN or install q)")
            answers, rtt = _q_query(q_bin, f"quic://{target}", domain, timeout)
        elif kind == "udp":
            answers, rtt = _udp_query(target, domain, timeout)
        else:
            raise ValueError(f"unknown kind {kind!r}")
        return {"ok": True, "answers": answers, "rtt_ms": rtt, "error": None}
    except Exception as exc:  # noqa: BLE001 - one endpoint must not kill the run
        return {
            "ok": False,
            "answers": [],
            "rtt_ms": int(round((time.perf_counter() - started) * 1000)),
            "error": f"{type(exc).__name__}: {str(exc)[:140]}",
        }


def verdict(answers: list[str], truth: set[str]) -> str:
    """plain = real CDN address, proxy = not the real one, fake = ISP stub, dead = nothing."""
    if not answers:
        return "dead"
    if all(addr in ("0.0.0.0", "::") for addr in answers):
        return "dead"
    if any(addr.startswith(FAKE_PREFIXES) for addr in answers):
        return "fake"
    if truth and set(answers) & truth:
        return "plain"
    return "proxy"


def render_q_script(entries: list[dict], domain: str = "chatgpt.com", timeout: float = 6.0) -> str:
    """Bash script for the `q` CLI (package `q` on entware or a downloaded release binary)."""
    lines = [
        "#!/bin/bash",
        "# generated by: python -m geoscout endpoints --q-script tools/check-dns.sh",
        "# needs the `q` CLI: opkg install q (entware) or a release binary from natesales/q",
        "# usage: bash check-dns.sh [domain]",
        "",
        "SERVERS=(",
    ]
    for entry in entries:
        if entry["kind"] == "doh":
            server = "@" + entry["target"]
        elif entry["kind"] == "dot":
            server = "@tls://" + entry["target"]
        elif entry["kind"] == "doq":
            server = "@quic://" + entry["target"]
        else:
            server = "@" + entry["target"]
        lines.append(f'  "{server}"  # {entry["id"]}')
    lines += [
        ")",
        "",
        f'DOMAIN="${{1:-{domain}}}"',
        'Q="${Q_BIN:-q}"',
        "",
        'for s in "${SERVERS[@]}"; do',
        '  echo "====== $s"',
        f'  "$Q" --timeout {int(timeout)}s A "$s" "$DOMAIN" --short || echo "  failed"',
        "done",
        "",
    ]
    return "\n".join(lines)


def _compact(addresses: list[str], limit: int = 3) -> str:
    if not addresses:
        return "-"
    if len(addresses) <= limit:
        return ",".join(addresses)
    return ",".join(addresses[:limit]) + f",+{len(addresses) - limit}"


def write_bypass_doh(path: Path, report: dict) -> Path:
    """List of endpoints whose DNS answers point at their own SNI proxy (real bypass)."""
    smart = [entry for entry in report["endpoints"] if entry["state"] == "smart"]
    lines = [
        "# smart DNS: на домены AI отвечают IP своего SNI-прокси => геоблок обходится",
        f"# {report['generated_at']} geoblock-scout endpoints; домены: {', '.join(report['domains'])}",
        "# id  kind  target  rtt_ms  chatgpt  claude  note",
    ]
    for entry in sorted(smart, key=lambda row: row.get("rtt_ms") or 10**6):
        results = entry["results"]
        chatgpt = _compact(results[0]["answers"])
        claude = _compact(results[1]["answers"]) if len(results) > 1 else "-"
        note = f"  # {entry['note']}" if entry.get("note") else ""
        lines.append(f"{entry['id']}  {entry['kind']}  {entry['target']}  {entry.get('rtt_ms') or '-'}  {chatgpt}  {claude}{note}")
    lines += ["", "# state=plain в endpoints.json — честные резолверы: отдают настоящий IP, обхода нет"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return path


def load_catalog(path: Path) -> list[dict]:
    doc = svc_mod.load_toml(path)
    entries = []
    for item in doc.get("endpoints", []):
        kind = item.get("kind", "doh")
        if kind not in KINDS:
            raise ValueError(f"endpoint {item.get('id')!r}: unknown kind {kind!r}")
        if not item.get("target"):
            raise ValueError(f"endpoint {item.get('id')!r}: missing target")
        entries.append(
            {
                "id": item.get("id") or item["target"],
                "kind": kind,
                "target": item["target"],
                "bootstrap": item.get("bootstrap"),
                "note": item.get("note", ""),
            }
        )
    return entries


def run(
    catalog_path: Path,
    timeout: float = 6.0,
    workers: int = 16,
    domains: tuple[str, ...] = ("chatgpt.com", "claude.ai"),
    q_bin: str | None = None,
) -> dict:
    entries = load_catalog(catalog_path)
    q_path = find_q(q_bin)

    truth: dict[str, set[str]] = {}
    for domain in domains:
        try:
            res = doh.query("https://dns.google/dns-query", "8.8.8.8", domain, timeout=timeout)
            truth[domain] = set(res.get("answers") or [])
        except Exception:
            truth[domain] = set()

    def probe(entry: dict) -> dict:
        results = [check(entry, domain, timeout, q_path) for domain in domains]
        marks = [verdict(r["answers"], truth[domain]) for r, domain in zip(results, domains)]
        same = len({tuple(sorted(r["answers"])) for r in results}) == 1
        if all(m == "plain" for m in marks):
            state = "plain"
        elif all(m == "proxy" for m in marks):
            state = "smart"
        elif any(m == "fake" for m in marks):
            state = "fake"
        elif all(m == "dead" for m in marks):
            state = "dead"
        else:
            state = "odd"
        return {
            **entry,
            "results": results,
            "marks": marks,
            "state": state,
            "same_answer": same,
            "rtt_ms": results[0]["rtt_ms"],
        }

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        rows = list(pool.map(probe, entries))

    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "q": q_path,
        "domains": list(domains),
        "truth": {domain: sorted(addrs) for domain, addrs in truth.items()},
        "endpoints": rows,
    }
