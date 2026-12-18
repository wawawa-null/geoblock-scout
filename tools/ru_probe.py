"""Probe every configured DoH resolver FROM the RU vantage ($GEOSCOUT_RU_SSH) and report answers.

Usage: PYTHONPATH=. python tools/ru_probe.py [domain ...]
Writes out/ru-probe.json: {resolver_id: {domain: {http, ips}}}
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from geoscout import dns_wire, services as svc  # noqa: E402

SSH_HOST = os.environ.get("GEOSCOUT_RU_SSH", "ru-host")
REMOTE = "/tmp/geoscout-ru-probe.sh"


def build_script(resolvers: list[dict], domains: list[str]) -> str:
    lines = ["#!/bin/sh"]
    for r in resolvers:
        for dom in domains:
            tok = base64.urlsafe_b64encode(dns_wire.build_query(dom, "A")).rstrip(b"=").decode()
            url = r["url"]
            sep = "&" if "?" in url else "?"
            rid = r["id"]
            lines.append(
                "printf '%s|%s|%%s|' \"$(curl -sS -m 8 -H 'accept: application/dns-message' "
                "'%s%sdns=%s' -o /tmp/gsq.bin -w '%%{http_code}' 2>/dev/null)\"; "
                "base64 -w0 /tmp/gsq.bin 2>/dev/null | tr -d '\\n'; echo" % (rid, dom, url, sep, tok)
            )
    return "\n".join(lines) + "\n"


def main() -> int:
    _, resolvers, _ = svc.load_config(ROOT / "config")
    domains = sys.argv[1:] or ["chatgpt.com", "www.perplexity.ai", "grok.com"]
    local = ROOT / "out" / "ru-probe.sh"
    local.parent.mkdir(parents=True, exist_ok=True)
    local.write_text(build_script(resolvers, domains), encoding="utf-8", newline="\n")

    subprocess.run(["scp", "-O", "-q", str(local), f"{SSH_HOST}:{REMOTE}"], check=True)
    proc = subprocess.run(
        ["ssh", SSH_HOST, f"sh {REMOTE}"], capture_output=True, text=True, timeout=300
    )

    out: dict[str, dict[str, dict]] = {}
    for line in proc.stdout.splitlines():
        parts = line.split("|")
        if len(parts) < 4:
            continue
        rid, dom, http, b64 = parts[0], parts[1], parts[2], parts[3]
        ips: list[str] = []
        try:
            ips = dns_wire.addresses(dns_wire.parse_response(base64.b64decode(b64)))
        except Exception:  # noqa: BLE001
            pass
        out.setdefault(rid, {})[dom] = {"http": http, "ips": ips}

    (ROOT / "out" / "ru-probe.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
    )
    for rid, per in out.items():
        cells = "  ".join(
            f"{d.replace('www.', '')}={','.join(v['ips']) or '-'}(h{v['http']})" for d, v in per.items()
        )
        print(f"{rid:20s} {cells}")
    if proc.stderr.strip():
        print("stderr:", proc.stderr[:300], file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
