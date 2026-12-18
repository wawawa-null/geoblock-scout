"""Machine-readable lists of tested DNS resolvers.

geoscout finds public DoH/plain resolvers, checks them live and writes three files:

``doh.txt``
    DoH endpoint URLs, one per line, ``#`` starts a comment line.

``dns.txt``
    Plain DNS (UDP:53) resolver IPv4 addresses, one per line, ``#`` comment.

``meta.json``
    Flat, one-level JSON for audit/CI: schema, version, generated_at, ttl,
    per-file name/count/bytes/sha256 — so a human or CI can spot a truncated
    or stale publication.

Only resolvers that survived the live checks are exported:

* DoH — ``ok``, not ``suspect``, DNS-consensus agreement at or above
  ``min_agreement_ratio``, and (when a RU vantage is used) answering the
  ISP-poisoned domains with real addresses *from Russia*;
* plain DNS — the bootstrap IP is probed over UDP:53 and must return answers
  that agree with the consensus, otherwise it is dropped (a DoH resolver's IP
  does not necessarily serve port 53).
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import time
from pathlib import Path

from . import dns_wire, ruvantage, services as svc_mod
from . import discover
from .endpoints import FAKE_PREFIXES

SCHEMA = "geoblock-scout-v1"
DOH_FILE = "doh.txt"
DNS_FILE = "dns.txt"
META_FILE = "meta.json"


def _norm(url: str) -> str:
    return url.strip()


def _has_consensus(report: dict) -> bool:
    return any(svc.get("dns_consensus") for svc in report.get("services", []))


def _rtt(res: dict) -> int:
    value = res.get("rtt_ms")
    if isinstance(value, (int, float)) and value > 0:
        return int(value)
    return 10**6


def select_doh(
    report: dict,
    max_items: int = 12,
    min_agreement_ratio: float = 0.5,
    deny_ids: tuple[str, ...] | list[str] = (),
    ru: dict[str, dict[str, dict]] | None = None,
    ru_domains: list[str] | None = None,
    truth: dict[str, set[str]] | None = None,
) -> list[str]:
    """Working DoH endpoints, best (lowest RTT) first, without DNS-poisoning suspects.

    When the report carries a DNS consensus, a resolver that resolved nothing
    (``services_resolved == 0``) cannot be proven honest and is dropped: silence
    is not agreement.

    ``ru`` is a RU-vantage probe (``ruvantage.probe_doh``).  When given, a
    resolver must answer *every* poison domain from Russia with real addresses:
    endpoints blocked by the ISP (no answer) and resolvers that hand back the
    ``8.6.112.x``/``8.47.69.x`` stubs are dropped.  ``deny_ids`` removes
    mass-market resolvers that never bypass anything.
    """
    has_truth = _has_consensus(report)
    deny = {str(x) for x in deny_ids}
    picked: list[tuple[int, str]] = []
    for res in report.get("resolvers", []):
        if not res.get("ok") or res.get("suspect"):
            continue
        rid = str(res.get("id") or "")
        if rid in deny:
            continue
        url = _norm(str(res.get("url") or ""))
        if not url.startswith("https://") or len(url) < 11 or len(url) > 200:
            continue
        if any(ch.isspace() for ch in url):
            continue
        resolved = res.get("services_resolved") or 0
        if has_truth:
            if resolved <= 0:
                continue
            ratio = float(res.get("agreement") or 0) / float(resolved)
            if ratio < min_agreement_ratio:
                continue
        if ru is not None:
            domains = list(ru_domains or [])
            if not domains or not ruvantage.bypasses(ru.get(rid) or {}, domains, truth):
                continue
        picked.append((_rtt(res), url))
    picked.sort()
    out: list[str] = []
    for _prio, url in picked:
        if url not in out:
            out.append(url)
        if len(out) >= max_items:
            break
    return out


# Verdicts that mean "the service answered as a user would see it":
# a geo-block page, a dead/silent IP or an unexpected HTTP error is a failure,
# a bot-protection challenge is fine (a browser solves it).
BYPASS_OK_VERDICTS = ("ok", "ok_auth", "challenge")


def _verdict(
    service_map: dict[str, dict] | None,
    target_by_domain: dict[str, dict],
    row: dict,
    defaults: dict | None,
) -> str:
    t = target_by_domain.get(str(row.get("domain")))
    service = (service_map or {}).get(str(t.get("id"))) if t else None
    try:
        status = int(row.get("status"))
    except (TypeError, ValueError):
        status = None
    verdict, _note = svc_mod.classify(service or {}, defaults or {}, status, {}, str(row.get("body") or ""))
    return verdict


def select_bypass(
    report: dict,
    targets: list[dict],
    ssh_host: str,
    service_map: dict[str, dict] | None = None,
    defaults: dict | None = None,
    max_items: int = 12,
) -> dict:
    """DoH resolvers that actually *open* the target services from Russia.

    A resolver qualifies only when, queried from the Russian vantage:

    1. the DoH endpoint answers (HTTP 200) for every target domain;
    2. for at least one IP it returned, an HTTPS request with the service SNI
       reaches the service without a geo-block page (verdict ok / ok_auth /
       challenge).

    That is the definition of a working smart DNS: the answer is the address of
    its own SNI proxy, so the site sees a foreign client.
    """
    resolvers = [
        r
        for r in report.get("resolvers", [])
        if r.get("ok") and str(r.get("url") or "").startswith("https://")
    ]
    if not resolvers or not targets or not ssh_host:
        return {"doh": [], "details": {}, "candidates": len(resolvers)}
    domains = [str(t["domain"]) for t in targets if t.get("domain")]
    if not domains:
        return {"doh": [], "details": {}, "candidates": len(resolvers)}

    dns = ruvantage.probe_doh(
        [{"id": str(r["id"]), "url": str(r["url"])} for r in resolvers], domains, ssh_host=ssh_host
    )
    jobs: list[dict] = []
    for res in resolvers:
        rid = str(res["id"])
        for t in targets:
            entry = (dns.get(rid) or {}).get(str(t["domain"])) or {}
            if str(entry.get("http")) != "200":
                continue
            ips = [ip for ip in (entry.get("ips") or []) if ip and ip != "0.0.0.0"]
            for ip in ips[:2]:
                jobs.append(
                    {"rid": rid, "domain": str(t["domain"]), "ip": ip, "path": str(t.get("path") or "/")}
                )
    rows = ruvantage.probe_http(jobs, ssh_host=ssh_host) if jobs else []
    # one retry for jobs whose connection died (000 / empty): proxy IPs are flaky
    answered = {(r["rid"], r["domain"], r["ip"]) for r in rows if str(r.get("status")) not in ("", "000", "None")}
    retry = [j for j in jobs if (j["rid"], j["domain"], j["ip"]) not in answered]
    if retry:
        rows += ruvantage.probe_http(retry, ssh_host=ssh_host)
    target_by_domain = {str(t["domain"]): t for t in targets}
    opened: dict[str, dict[str, list[dict]]] = {}
    for row in rows:
        verdict = _verdict(service_map, target_by_domain, row, defaults)
        try:
            status = int(row.get("status"))
        except (TypeError, ValueError):
            status = None
        if verdict in BYPASS_OK_VERDICTS:
            opened.setdefault(str(row["rid"]), {}).setdefault(str(row["domain"]), []).append(
                {"ip": row.get("ip"), "verdict": verdict, "status": status}
            )

    # every resolver's per-domain verdicts (for diagnostics: near misses are visible)
    seen: dict[str, dict[str, list[dict]]] = {}
    for row in rows:
        url = _norm(next(str(r["url"]) for r in resolvers if str(r["id"]) == str(row["rid"])))
        seen.setdefault(url, {}).setdefault(str(row["domain"]), []).append(
            {
                "ip": row.get("ip"),
                "status": row.get("status"),
                "verdict": _verdict(service_map, target_by_domain, row, defaults),
            }
        )
    picked: list[tuple[int, str]] = []
    details: dict[str, dict] = {}
    for res in resolvers:
        rid = str(res["id"])
        got = opened.get(rid) or {}
        if all(d in got for d in domains):
            url = _norm(str(res["url"]))
            if url not in details:
                details[url] = got
                picked.append((_rtt(res), url))
    picked.sort()
    urls: list[str] = []
    for _prio, url in picked:
        if url not in urls:
            urls.append(url)
        if len(urls) >= max_items:
            break
    return {"doh": urls, "details": details, "seen": seen, "candidates": len(resolvers)}


def select_bypass_plain(
    ips: list[str],
    targets: list[dict],
    ssh_host: str,
    service_map: dict[str, dict] | None = None,
    defaults: dict | None = None,
    max_items: int = 16,
) -> dict:
    """Plain IPv4 smart-DNS servers that open the target services from Russia.

    Same criterion as :func:`select_bypass`, but the resolver is queried over
    UDP:53 from the Russian vantage: take the A records it returns for every
    target domain and try HTTPS (SNI) to those addresses.
    """
    candidates = sorted({str(ip).strip() for ip in ips if str(ip).strip()})
    domains = [str(t["domain"]) for t in targets if t.get("domain")]
    if not candidates or not domains or not ssh_host:
        return {"ips": [], "details": {}, "candidates": len(candidates)}
    dns = ruvantage.probe_plain(candidates, domains, ssh_host=ssh_host)
    jobs: list[dict] = []
    for ip in candidates:
        for t in targets:
            addrs = [a for a in ((dns.get(ip) or {}).get(str(t["domain"])) or []) if a and a != "0.0.0.0"]
            for addr in addrs[:2]:
                jobs.append(
                    {"rid": ip, "domain": str(t["domain"]), "ip": addr, "path": str(t.get("path") or "/")}
                )
    rows = ruvantage.probe_http(jobs, ssh_host=ssh_host) if jobs else []
    answered = {(r["rid"], r["domain"], r["ip"]) for r in rows if str(r.get("status")) not in ("", "000", "None")}
    retry = [j for j in jobs if (j["rid"], j["domain"], j["ip"]) not in answered]
    if retry:
        rows += ruvantage.probe_http(retry, ssh_host=ssh_host)
    target_by_domain = {str(t["domain"]): t for t in targets}
    opened: dict[str, dict[str, list[dict]]] = {}
    seen: dict[str, dict[str, list[dict]]] = {}
    for row in rows:
        verdict = _verdict(service_map, target_by_domain, row, defaults)
        try:
            status = int(row.get("status"))
        except (TypeError, ValueError):
            status = None
        item = {"ip": row.get("ip"), "verdict": verdict, "status": status}
        seen.setdefault(str(row["rid"]), {}).setdefault(str(row["domain"]), []).append(item)
        if verdict in BYPASS_OK_VERDICTS:
            opened.setdefault(str(row["rid"]), {}).setdefault(str(row["domain"]), []).append(item)
    picked = [ip for ip in candidates if all(d in (opened.get(ip) or {}) for d in domains)]
    details = {ip: opened[ip] for ip in picked}
    return {"ips": picked[:max_items], "details": details, "seen": seen, "candidates": len(candidates)}


def _consensus(report: dict, domain: str) -> list[str]:
    for svc in report.get("services", []):
        if svc.get("domain") == domain:
            return [str(ip) for ip in (svc.get("dns_consensus") or [])]
    return []


def _any_consensus(report: dict) -> tuple[str, list[str]]:
    """First non-empty DNS consensus in the report as ``(domain, ips)``.

    The domain matters: fallback answers must be probed against the domain the
    consensus belongs to, otherwise honest resolvers get filtered out.
    """
    for svc in report.get("services", []):
        ips = [str(ip) for ip in (svc.get("dns_consensus") or [])]
        dom = str(svc.get("domain") or "").strip()
        if ips and dom:
            return dom, ips
    return "", []


def probe_udp53(ip: str, name: str, timeout: float = 3.0) -> list[str]:
    """Ask a plain resolver (UDP:53) for A records; empty list on any failure."""
    qid = int(time.time() * 1000) & 0xFFFF
    payload = dns_wire.build_query(name, "A", qid)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(payload, (ip, 53))
        data, _addr = sock.recvfrom(4096)
        msg = dns_wire.parse_response(data)
        if msg.get("rcode") not in (0, None):
            return []
        return dns_wire.addresses(msg)
    except (OSError, ValueError):
        return []
    finally:
        sock.close()


def select_plain(
    report: dict,
    max_items: int = 16,
    probe: bool = True,
    probe_domain: str = "chatgpt.com",
    timeout: float = 3.0,
    ru: dict[str, dict[str, list[str]]] | None = None,
    ru_domains: list[str] | None = None,
    ru_truth: dict[str, set[str]] | None = None,
) -> list[str]:
    """Plain-53 resolvers that answer honestly (agree with DNS consensus)."""
    truth = set(_consensus(report, probe_domain))
    target_domain = probe_domain
    if probe and not truth:
        target_domain, fallback = _any_consensus(report)
        truth = set(fallback)
    if probe and not truth:
        # без эталона проверять нечего: не публикуем вслепую
        return []
    candidates: list[str] = []
    for res in report.get("resolvers", []):
        if not res.get("ok") or res.get("suspect"):
            continue
        ip = str(res.get("ip") or "").strip()
        if ip and ip not in candidates and not ip.startswith(FAKE_PREFIXES):
            candidates.append(ip)
    if ru is not None:
        domains = list(ru_domains or [])
        candidates = [
            ip
            for ip in candidates
            if domains and ruvantage.bypasses(ru.get(ip) or {}, domains, ru_truth)
        ]
    if not probe:
        return candidates[:max_items]
    out: list[str] = []
    for ip in candidates:
        answers = probe_udp53(ip, target_domain, timeout=timeout)
        if not answers:
            continue
        if any(addr.startswith(FAKE_PREFIXES) for addr in answers):
            continue
        if not (set(answers) & truth):
            continue
        out.append(ip)
        if len(out) >= max_items:
            break
    return out


def render(
    doh: list[str],
    dns: list[str],
    generated_at: str,
    ttl_hours: int = 12,
    extra_meta: dict | None = None,
) -> tuple[str, str, dict]:
    """Build the three file bodies; ``meta`` is the parsed JSON object."""
    stamp = f"# generated_at={generated_at} count="

    doh_lines = ["# geoblock-scout doh v1", stamp + str(len(doh))]
    doh_lines += doh
    doh_text = "\n".join(doh_lines) + "\n"

    dns_lines = ["# geoblock-scout dns v1", stamp + str(len(dns))]
    dns_lines += dns
    dns_text = "\n".join(dns_lines) + "\n"

    doh_bytes = len(doh_text.encode("utf-8"))
    dns_bytes = len(dns_text.encode("utf-8"))
    meta = {
        "schema": SCHEMA,
        "version": 1,
        "generated_at": generated_at,
        "ttl_hours": ttl_hours,
        "doh_file": DOH_FILE,
        "doh_count": len(doh),
        "doh_bytes": doh_bytes,
        "doh_sha256": hashlib.sha256(doh_text.encode("utf-8")).hexdigest(),
        "dns_file": DNS_FILE,
        "dns_count": len(dns),
        "dns_bytes": dns_bytes,
        "dns_sha256": hashlib.sha256(dns_text.encode("utf-8")).hexdigest(),
    }
    if extra_meta:
        meta.update(extra_meta)
    return doh_text, dns_text, meta


def prune_discover_state(out_dir: Path, good: list[str], details: dict) -> None:
    """Feed the bypass result back into out/discovered.json.

    Endpoints that answered DoH but did not open the services are counted as dead;
    two such runs remove them from the pool, so only smart DNS stay in rotation.
    """
    state = discover.load_state(out_dir)
    endpoints = state.get("endpoints") or {}
    good_set = set(good)
    changed = False
    for url in details:
        entry = endpoints.get(url)
        if entry is None:
            continue
        changed = True
        if url in good_set:
            entry["ok"] = int(entry.get("ok", 0)) + 1
            entry["dead"] = 0
            entry["smart"] = True
        else:
            entry["dead"] = int(entry.get("dead", 0)) + 1
            entry["smart"] = False
    if changed:
        discover.save_state(out_dir, state)


def write_lists(
    out_dir: Path,
    report: dict,
    max_doh: int = 12,
    max_dns: int = 16,
    min_agreement_ratio: float = 0.5,
    probe_plain: bool = True,
    ttl_hours: int = 12,
    probe_timeout: float = 3.0,
    deny_ids: tuple[str, ...] | list[str] = (),
    ru_ssh: str | None = None,
    ru_domains: list[str] | None = None,
    bypass_targets: list[dict] | None = None,
    service_map: dict[str, dict] | None = None,
    defaults: dict | None = None,
    plain_candidates: list[str] | None = None,
) -> list[Path]:
    """Write doh.txt / dns.txt / meta.json into ``out_dir``; returns written paths.

    When ``ru_ssh`` is set, every candidate is re-probed on that Russian host
    (``ssh <host>``) and kept only if it answers the poison domains with real
    addresses *from Russia* — that is what "bypasses the geoblock" means here.
    """
    generated_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    ru_doh = ru_plain = None
    ru_truth: dict[str, set[str]] = {}
    poison = list(ru_domains or [])
    if ru_ssh:
        poison = poison or list(ruvantage.DEFAULT_POISON_DOMAINS)
        ru_truth = {
            dom: set(_consensus(report, dom)) for dom in poison
        }
        ru_truth = {k: v for k, v in ru_truth.items() if v}
        ru_resolvers = [
            {"id": str(r.get("id") or ""), "url": str(r.get("url") or "")}
            for r in report.get("resolvers", [])
            if r.get("ok") and not r.get("suspect") and str(r.get("id") or "") not in set(deny_ids)
        ]
        if ru_resolvers:
            ru_doh = ruvantage.probe_doh(ru_resolvers, poison, ssh_host=ru_ssh)
        deny_set = {str(x) for x in deny_ids}
        candidates = [
            str(r.get("ip") or "").strip()
            for r in report.get("resolvers", [])
            if r.get("ok")
            and not r.get("suspect")
            and str(r.get("ip") or "").strip()
            and str(r.get("id") or "") not in deny_set
        ]
        deny_ips = {
            str(r.get("ip") or "").strip()
            for r in report.get("resolvers", [])
            if str(r.get("id") or "") in deny_set and str(r.get("ip") or "").strip()
        }
        uniq = sorted({ip for ip in candidates if not ip.startswith(FAKE_PREFIXES)})
        if uniq:
            ru_plain = ruvantage.probe_plain(uniq, poison, ssh_host=ru_ssh)
        if ru_plain is not None:
            for ip in deny_ips:
                ru_plain.pop(ip, None)
    honest_doh = select_doh(
        report,
        max_items=max_doh,
        min_agreement_ratio=min_agreement_ratio,
        deny_ids=deny_ids,
        ru=ru_doh,
        ru_domains=poison,
        truth=ru_truth or None,
    )
    bypass_info: dict | None = None
    if ru_ssh and bypass_targets:
        bypass_info = select_bypass(
            report,
            bypass_targets,
            ru_ssh,
            service_map=service_map,
            defaults=defaults,
            max_items=max_doh,
        )
        doh = list(bypass_info["doh"])
    else:
        doh = list(honest_doh)
    if bypass_info is not None:
        pool = list(plain_candidates or [])
        plain_info = select_bypass_plain(
            pool, bypass_targets or [], ru_ssh, service_map=service_map, defaults=defaults, max_items=max_dns
        )
        dns = list(plain_info["ips"])
        bypass_info["plain"] = plain_info
    else:
        dns = select_plain(
            report,
            max_items=max_dns,
            probe=probe_plain and ru_plain is None,
            timeout=probe_timeout,
            ru=ru_plain,
            ru_domains=poison,
            ru_truth=ru_truth or None,
        )
    if bypass_info is not None:
        prune_discover_state(out_dir, list(doh), dict(bypass_info.get("details") or {}))
    extra: dict = {"mode": "bypass" if bypass_info is not None else "honest"}
    if bypass_info is not None:
        extra["bypass_candidates"] = bypass_info.get("candidates", 0)
        extra["bypass_ok"] = len(doh)
        plain_meta = bypass_info.get("plain") or {}
        extra["bypass_plain_candidates"] = plain_meta.get("candidates", 0)
        extra["bypass_plain_ok"] = len(dns)
    doh_text, dns_text, meta = render(doh, dns, generated_at, ttl_hours=ttl_hours, extra_meta=extra)

    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, text in ((DOH_FILE, doh_text), (DNS_FILE, dns_text)):
        paths.append(_write_atomic(out_dir / name, text))
    if bypass_info is not None:
        honest_lines = ["# geoblock-scout doh-honest v1", f"# generated_at={generated_at} count={len(honest_doh)}"]
        honest_lines += honest_doh
        paths.append(_write_atomic(out_dir / "doh-honest.txt", "\n".join(honest_lines) + "\n"))
        details_path = out_dir / "bypass-details.json"
        paths.append(
            _write_atomic(details_path, json.dumps(bypass_info, ensure_ascii=False, indent=1) + "\n")
        )
    paths.append(_write_atomic(out_dir / META_FILE, json.dumps(meta, ensure_ascii=False, indent=1) + "\n"))
    return paths


def _write_atomic(path: Path, text: str) -> Path:
    """Write via a temp file + os.replace so a live HTTP reader never sees a half file."""
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)
    return path
