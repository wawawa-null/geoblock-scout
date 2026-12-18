"""Scan orchestration: egress, resolver health, DNS truth, end-to-end service probes."""

from __future__ import annotations

import concurrent.futures as futures
import datetime as dt
import platform
import sys
import time
from pathlib import Path

from . import __version__, discover, doh, net, services as svc_mod

VERDICT_ORDER = ["ok", "ok_auth", "challenge", "http_error", "geo_block", "unreachable"]


def log(message: str) -> None:
    print(f"[{dt.datetime.now():%H:%M:%S}] {message}", file=sys.stderr, flush=True)


def _first_system_ip(host: str) -> str | None:
    ips = doh.system_ips(host)
    return ips[0] if ips else None


def _parse_trace(text: str) -> dict | None:
    data = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            data[key.strip()] = value.strip()
    if "loc" not in data:
        return None
    return {
        "ip": data.get("ip"),
        "loc": data.get("loc"),
        "colo": data.get("colo"),
        "warp": data.get("warp"),
    }


def detect_egress(timeout: float = 8.0) -> dict | None:
    """Best-effort: what the network looks like from this host (Cloudflare trace)."""
    for host in ("www.cloudflare.com", "cloudflare.com"):
        ip = _first_system_ip(host)
        if not ip:
            continue
        try:
            resp = net.request(ip, host, "/cdn-cgi/trace", timeout=timeout, body_limit=4096)
        except net.NetError:
            continue
        if resp["status"] == 200:
            trace = _parse_trace(resp["text"])
            if trace:
                trace["source"] = host
                return trace
    return None


def trace_egress(ip: str, host: str, timeout: float) -> dict | None:
    try:
        resp = net.request(ip, host, "/cdn-cgi/trace", timeout=timeout, body_limit=4096)
    except net.NetError:
        return None
    if resp["status"] != 200:
        return None
    return _parse_trace(resp["text"])


# A host that can never legitimately serve example.com: Google Public DNS.
CANARY_IP = "8.8.8.8"
CANARY_HOST = "example.com"


def detect_ip_pinning(timeout: float = 8.0) -> dict:
    """Check whether raw sockets really reach the IP we pin.

    A local proxy with SNI sniffing (mihomo/clash TUN, transparent gateway)
    rewrites the destination by hostname, so a "pinned-IP" probe silently
    measures the proxy path instead. Ask an IP that cannot serve the canary
    host: if it presents a certificate for that host, pinning is broken.
    """
    try:
        resp = net.request(CANARY_IP, CANARY_HOST, "/", timeout=timeout, body_limit=4096)
    except net.NetError as exc:
        return {"mode": "unknown", "detail": f"{exc.stage}: {exc.message}"}
    san = resp.get("cert_san") or []
    serves_canary = any(name == CANARY_HOST or (name.startswith("*.") and CANARY_HOST.endswith(name[1:])) for name in san)
    if serves_canary or CANARY_HOST in resp.get("text", ""):
        return {
            "mode": "remapped",
            "detail": f"{CANARY_IP} presented a certificate for {CANARY_HOST}: local proxy rewrites destinations by SNI",
        }
    return {"mode": "direct", "detail": f"{CANARY_IP} answered with its own certificate"}


def test_resolvers(resolvers: list[dict], timeout: float, workers: int) -> list[dict]:
    with futures.ThreadPoolExecutor(max_workers=min(workers, max(1, len(resolvers)))) as pool:
        results = list(pool.map(lambda res: doh.test_resolver(res, timeout=timeout), resolvers))
    results.sort(key=lambda item: (not item.get("ok"), item.get("rtt_ms") or 99999))
    return results


def _consensus(dns_map: dict) -> list[str]:
    """Most common answer set across resolvers: the likely truthful resolution."""
    counts: dict[tuple, int] = {}
    for result in dns_map.values():
        if result.get("ok") and result.get("answers"):
            key = tuple(sorted(result["answers"]))
            counts[key] = counts.get(key, 0) + 1
    if not counts:
        return []
    best_key = max(counts.items(), key=lambda item: item[1])[0]
    return list(best_key)


def _resolve_for_service(service: dict, resolver: dict, timeout: float) -> dict:
    result = doh.query(resolver["url"], resolver["ip"], service["domain"], timeout=timeout)
    return {"service": service["id"], "resolver": resolver["id"], "dns": result}


def _probe(service: dict, resolver: dict, ip: str, timeout: float) -> dict:
    path = svc_mod.probe_path(service)
    started = time.perf_counter()
    try:
        resp = net.request(ip, service["domain"], path, timeout=timeout, body_limit=65536)
    except net.NetError as exc:
        return {
            "service": service["id"],
            "resolver": resolver["id"],
            "resolver_url": resolver["url"],
            "ip": ip,
            "verdict": "unreachable",
            "note": exc.stage,
            "status": None,
            "rtt_ms": int((time.perf_counter() - started) * 1000),
            "error_stage": exc.stage,
            "error": exc.message,
        }
    verdict, note = svc_mod.classify(
        service,
        {},
        resp["status"],
        resp["headers"],
        resp["text"],
    )
    return {
        "service": service["id"],
        "resolver": resolver["id"],
        "resolver_url": resolver["url"],
        "ip": ip,
        "verdict": verdict,
        "note": note,
        "status": resp["status"],
        "rtt_ms": resp["total_ms"],
        "tcp_ms": resp["tcp_ms"],
        "tls_ms": resp["tls_ms"],
        "tls_version": resp["tls_version"],
        "cf_ray": bool(resp["headers"].get("cf-ray")),
        "server": resp["headers"].get("server", ""),
    }


def _needs_trace(probe: dict) -> bool:
    return bool(probe.get("cf_ray")) or probe.get("server") == "cloudflare"


def run(
    config_dir: Path,
    out_dir: Path,
    service_ids: list[str] | None = None,
    max_resolvers: int = 8,
    workers: int = 48,
    timeout: float = 6.0,
    discover_file: Path | None = None,
    discover_sources: bool = False,
) -> dict:
    started = time.perf_counter()
    services, resolvers, defaults = svc_mod.load_config(config_dir)
    if service_ids:
        wanted = {item.strip() for item in service_ids if item.strip()}
        unknown = wanted - {svc["id"] for svc in services}
        if unknown:
            raise SystemExit(f"unknown service ids: {', '.join(sorted(unknown))}")
        services = [svc for svc in services if svc["id"] in wanted]

    if discover_file:
        extra = []
        for line in discover_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            url = line.split()[0]
            if line.startswith("http"):
                extra.append({"id": f"discovered-{len(extra)}", "url": url, "ips": []})
        resolvers.extend(extra)
        log(f"added {len(extra)} resolvers from {discover_file}")

    discover_state = discover.load_state(out_dir)
    known = {res["url"] for res in resolvers}
    extra_found: list[dict] = []
    if discover_sources:
        log("discovering public DoH endpoints...")
        extra_found = discover.fetch_resolvers(state=discover_state)
    else:
        # endpoints discovered on earlier runs stay in the pool while alive
        extra_found = [
            {"url": url, "source": str(entry.get("source") or "cached")}
            for url, entry in (discover_state.get("endpoints") or {}).items()
            if int(entry.get("dead", 0)) < 2
        ]
    added = 0
    for item in extra_found:
        if item["url"] in known:
            continue
        known.add(item["url"])
        added += 1
        resolvers.append({"id": f"pub-{added:02d}", "url": item["url"], "ips": [], "source": item.get("source", "")})
    if discover_sources or added:
        log(f"discovered endpoints: {added}")

    log(f"config: {len(services)} services, {len(resolvers)} DoH resolvers")

    egress = detect_egress(timeout)
    if egress:
        log(f"egress: {egress.get('ip')} ({egress.get('loc')}) colo={egress.get('colo')}")

    pinning = detect_ip_pinning(timeout)
    if pinning["mode"] == "remapped":
        log(f"WARNING: IP pinning is remapped by a local proxy ({pinning['detail']})")
        log("         results reflect domain routing, not direct IP reachability")
    else:
        log(f"ip pinning: {pinning['mode']} ({pinning['detail']})")

    log("testing DoH resolvers...")
    resolver_results = test_resolvers(resolvers, timeout, workers)
    if any(r.get("id", "").startswith("pub-") for r in resolvers):
        discover.record_results(discover_state, resolver_results, {r["id"]: r["url"] for r in resolvers if str(r.get("id", "")).startswith("pub-")})
        discover.save_state(out_dir, discover_state)
    working = [item for item in resolver_results if item.get("ok")]
    log(f"DoH ok: {len(working)}/{len(resolvers)}")
    dns_resolvers = working[: max(12, max_resolvers * 2)]

    # DNS truth: resolve every service domain through every working resolver.
    log(f"resolving domains via {len(dns_resolvers)} resolvers...")
    dns_jobs = [(svc, res) for svc in services for res in dns_resolvers]
    with futures.ThreadPoolExecutor(max_workers=min(workers, max(1, len(dns_jobs)))) as pool:
        dns_results = list(pool.map(lambda job: _resolve_for_service(job[0], job[1], timeout), dns_jobs))

    dns_by_service: dict[str, dict[str, dict]] = {svc["id"]: {} for svc in services}
    for item in dns_results:
        dns_by_service[item["service"]][item["resolver"]] = item["dns"]

    consensus_by_service = {svc["id"]: _consensus(dns_by_service[svc["id"]]) for svc in services}

    # Rank resolvers by consensus agreement; probe only through the most trustworthy.
    resolver_success: dict[str, int] = {}
    for svc_map in dns_by_service.values():
        for rid, result in svc_map.items():
            if result.get("ok"):
                resolver_success[rid] = resolver_success.get(rid, 0) + 1

    resolver_agreement: dict[str, int] = {item["id"]: 0 for item in working}
    for svc in services:
        consensus = set(consensus_by_service[svc["id"]])
        if not consensus:
            continue
        for rid, result in dns_by_service[svc["id"]].items():
            if rid in resolver_agreement and set(result.get("answers") or []) & consensus:
                resolver_agreement[rid] += 1

    services_with_consensus = sum(1 for answers in consensus_by_service.values() if answers)
    for item in working:
        item["agreement"] = resolver_agreement.get(item["id"], 0)
        item["services_resolved"] = resolver_success.get(item["id"], 0)
        item["suspect"] = bool(
            services_with_consensus
            and item["services_resolved"] >= 5
            and item["agreement"] < services_with_consensus / 2
        )

    ranking = sorted(
        working,
        key=lambda item: (
            -resolver_agreement.get(item["id"], 0),
            -resolver_success.get(item["id"], 0),
            item.get("rtt_ms") or 99999,
        ),
    )
    probe_resolvers = ranking[:max_resolvers]
    log(f"probing via {len(probe_resolvers)} trusted resolvers: {', '.join(r['id'] for r in probe_resolvers)}")

    # End-to-end probes over each resolver-returned IP.
    probe_jobs = []
    for svc in services:
        for res in probe_resolvers:
            answers = dns_by_service[svc["id"]].get(res["id"], {})
            if not answers.get("ok"):
                continue
            for ip in answers.get("answers", [])[:3]:
                probe_jobs.append((svc, res, ip))

    log(f"probing {len(probe_jobs)} (service, resolver, ip) combos...")
    with futures.ThreadPoolExecutor(max_workers=min(workers, max(1, len(probe_jobs)))) as pool:
        probe_results = list(pool.map(lambda job: _probe(job[0], job[1], job[2], timeout), probe_jobs))

    probes_by_service: dict[str, list[dict]] = {svc["id"]: [] for svc in services}
    for item in probe_results:
        probes_by_service[item["service"]].append(item)

    # Per-service egress country via Cloudflare trace (works on CF-fronted hosts).
    log("checking per-service egress (cdn-cgi/trace)...")
    trace_jobs = []
    for svc in services:
        candidates = [p for p in probes_by_service[svc["id"]] if _needs_trace(p)]
        if candidates:
            best = min(candidates, key=lambda p: p.get("rtt_ms") or 99999)
            trace_jobs.append((svc, best["ip"]))
    trace_map: dict[str, dict] = {}
    if trace_jobs:
        with futures.ThreadPoolExecutor(max_workers=min(workers, max(1, len(trace_jobs)))) as pool:
            traces = list(pool.map(lambda job: (job[0]["id"], trace_egress(job[1], job[0]["domain"], timeout)), trace_jobs))
        trace_map = {svc_id: trace for svc_id, trace in traces if trace}

    # Aggregate.
    service_reports = []
    for svc in services:
        probes = probes_by_service[svc["id"]]
        dns_map = dns_by_service[svc["id"]]
        consensus = set(consensus_by_service[svc["id"]])
        ordered = sorted(
            probes,
            key=lambda p: (
                VERDICT_ORDER.index(p["verdict"]) if p["verdict"] in VERDICT_ORDER else 99,
                0 if p["ip"] in consensus else 1,
                p.get("rtt_ms") or 99999,
            ),
        )
        best = ordered[0] if ordered else None
        summary_verdict = best["verdict"] if best else "unreachable"
        service_reports.append(
            {
                "id": svc["id"],
                "name": svc.get("name", svc["id"]),
                "domain": svc["domain"],
                "path": svc_mod.probe_path(svc),
                "egress": trace_map.get(svc["id"]),
                "summary": {
                    "verdict": summary_verdict,
                    "best_ip": best["ip"] if best else None,
                    "resolver": best["resolver"] if best else None,
                    "rtt_ms": best.get("rtt_ms") if best else None,
                    "note": best.get("note", "") if best else "",
                },
                "dns_answers": {
                    rid: result.get("answers", [])
                    for rid, result in dns_map.items()
                    if result.get("ok")
                },
                "dns_consensus": consensus_by_service[svc["id"]],
                "results": ordered,
            }
        )
        label = best["verdict"] if best else "no-probe"
        log(f"  {svc['id']:<15} {label:<12} {best['ip'] if best else '-':<16} via {best['resolver'] if best else '-'}")

    # DoH recommendations: consensus agreement first, then latency.
    trustworthy = [item for item in ranking if not item.get("suspect")] or ranking
    doh_recommendations = [
        {"id": item["id"], "url": item["url"], "ip": item["ip"], "rtt_ms": item["rtt_ms"]}
        for item in trustworthy[:3]
    ]

    dns_static = {}
    service_ips = []
    for svc_report in service_reports:
        consensus = set(svc_report.get("dns_consensus") or [])
        candidates = [
            p for p in svc_report["results"] if p["verdict"] in ("ok", "ok_auth", "challenge")
        ]
        best = next((p for p in candidates if p["ip"] in consensus), candidates[0] if candidates else None)
        if best:
            dns_static[svc_report["domain"]] = best["ip"]
            service_ips.append(
                {
                    "service": svc_report["id"],
                    "domain": svc_report["domain"],
                    "ip": best["ip"],
                    "resolver": best["resolver"],
                    "verdict": best["verdict"],
                }
            )

    report = {
        "tool": "geoblock-scout",
        "version": __version__,
        "generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "run": {
            "host": platform.node(),
            "platform": platform.platform(),
            "egress": egress,
            "ip_pinning": pinning,
            "params": {
                "services": len(services),
                "resolvers_total": len(resolvers),
                "resolvers_ok": len(working),
                "resolvers_used": len(probe_resolvers),
                "max_resolvers": max_resolvers,
                "timeout_s": timeout,
                "workers": workers,
                "elapsed_s": round(time.perf_counter() - started, 1),
            },
        },
        "resolvers": resolver_results,
        "services": service_reports,
        "recommendations": {
            "doh": doh_recommendations,
            "dns_static": dns_static,
            "service_ips": service_ips,
        },
    }
    return report
