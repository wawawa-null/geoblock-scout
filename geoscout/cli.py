"""Command line interface: geoscout scan | resolvers | probe | services."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, doh, endpoints, exporters, net, publish, ruvantage, scanner, services as svc_mod


def _default_config_dir() -> Path:
    repo_config = Path(__file__).resolve().parent.parent / "config"
    if repo_config.is_dir():
        return repo_config
    return Path("config")


def _setup_stdout() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


def _load_defaults(config_dir: Path) -> dict:
    try:
        _services, _resolvers, defaults = svc_mod.load_config(config_dir)
        return defaults
    except (OSError, ValueError):
        return {}


def cmd_scan(args: argparse.Namespace) -> int:
    report = scanner.run(
        config_dir=args.config,
        out_dir=args.out,
        service_ids=args.services.split(",") if args.services else None,
        max_resolvers=args.max_resolvers,
        workers=args.workers,
        timeout=args.timeout,
        discover_file=args.discover_file,
        discover_sources=args.discover,
    )
    paths = exporters.export_all(args.out, report)

    if not args.quiet:
        egress = report["run"].get("egress") or {}
        params = report["run"]["params"]
        print("")
        print(f"egress          : {egress.get('ip', '?')} ({egress.get('loc', '?')})")
        print(f"DoH resolvers   : {params['resolvers_ok']}/{params['resolvers_total']} working, {params['resolvers_used']} used")
        print(f"elapsed         : {params['elapsed_s']} s")
        print("")
        print(f"{'service':<16} {'verdict':<12} {'best ip':<18} {'resolver':<14} {'egress':<8} rtt")
        for svc in report["services"]:
            summary = svc["summary"]
            trace = svc.get("egress") or {}
            print(
                f"{svc['id']:<16} {summary['verdict']:<12} {str(summary.get('best_ip') or '-'):<18} "
                f"{str(summary.get('resolver') or '-'):<14} {str(trace.get('loc') or '-'):<8} "
                f"{str(summary.get('rtt_ms') or '-')} ms"
            )
        print("")
        print("DoH recommended:")
        for item in report["recommendations"]["doh"]:
            print(f"  {item['id']:<16} {item['url']}  {item.get('ip')}  {item.get('rtt_ms')} ms")
        print("")
        print("artifacts:")
        for path in paths:
            print(f"  {path}")
    return 0


def cmd_resolvers(args: argparse.Namespace) -> int:
    _services, resolvers, _defaults = svc_mod.load_config(args.config)
    results = scanner.test_resolvers(resolvers, args.timeout, args.workers)
    print(f"{'id':<16} {'ok':<4} {'ip':<18} {'rtt':<7} url")
    for item in results:
        print(
            f"{item['id']:<16} {'yes' if item.get('ok') else 'no':<4} "
            f"{str(item.get('ip') or '-'):<18} {str(item.get('rtt_ms') or '-') + ' ms':<7} {item['url']}"
        )
    return 0 if any(item.get("ok") for item in results) else 1


def cmd_probe(args: argparse.Namespace) -> int:
    defaults = _load_defaults(args.config)
    try:
        resp = net.request(args.ip, args.domain, args.path, timeout=args.timeout)
    except net.NetError as exc:
        print(f"FAIL {exc.stage}: {exc.message}")
        return 1
    verdict, note = svc_mod.classify({}, defaults, resp["status"], resp["headers"], resp["text"])
    print(f"ip        : {args.ip}")
    print(f"domain    : {args.domain}")
    print(f"status    : HTTP {resp['status']} {resp['reason']}")
    print(f"verdict   : {verdict} ({note})")
    print(f"timing    : tcp {resp['tcp_ms']} ms, tls {resp['tls_ms']} ms, total {resp['total_ms']} ms")
    cf_ray = resp["headers"].get("cf-ray")
    if cf_ray:
        print(f"cf-ray    : {cf_ray}")
    body = resp["text"].replace("\r", " ").replace("\n", " ")[:300]
    print(f"body      : {body}")
    return 0


def cmd_services(args: argparse.Namespace) -> int:
    services, _resolvers, _defaults = svc_mod.load_config(args.config)
    print(f"{'id':<16} {'domain':<36} path")
    for svc in services:
        print(f"{svc['id']:<16} {svc['domain']:<36} {svc_mod.probe_path(svc)}")
    return 0


def cmd_endpoints(args: argparse.Namespace) -> int:
    catalog = args.config / "endpoints.toml"
    report = endpoints.run(
        catalog,
        timeout=args.timeout,
        workers=args.workers,
        domains=tuple(d.strip() for d in args.domains.split(",") if d.strip()),
        q_bin=args.q,
    )
    order = {"smart": 0, "plain": 1, "odd": 2, "fake": 3, "dead": 4}
    rows = sorted(report["endpoints"], key=lambda r: (order.get(r["state"], 9), r["id"]))
    if args.q_script:
        script = endpoints.render_q_script(endpoints.load_catalog(catalog), timeout=args.timeout)
        args.q_script.parent.mkdir(parents=True, exist_ok=True)
        args.q_script.write_text(script, encoding="utf-8", newline="\n")
        print(f"q script   : {args.q_script}")
    print(f"q CLI      : {report['q'] or 'not found (DoQ / H2-only DoH skipped)'}")
    for domain, addrs in report["truth"].items():
        print(f"truth {domain:<22} {', '.join(addrs) or '?'}")
    print("")
    print(f"{'state':<6} {'id':<16} {'kind':<5} {'rtt':>6}  {'chatgpt':<26} {'claude':<26} note")
    for row in rows:
        cg = row["results"][0]
        cl = row["results"][1] if len(row["results"]) > 1 else {"answers": [], "error": None}
        cg_txt = ",".join(cg["answers"])[:25] if cg["answers"] else (cg["error"] or "-")[:25]
        cl_txt = ",".join(cl["answers"])[:25] if cl["answers"] else "-"
        rtt = row.get("rtt_ms")
        note = row.get("note", "")
        if row["state"] == "smart" and not row.get("same_answer"):
            note = f"per-domain nodes; {note}"
        print(
            f"{row['state']:<6} {row['id']:<16} {row['kind']:<5} "
            f"{(str(rtt) + 'ms') if rtt else '-':>6}  {cg_txt:<26} {cl_txt:<26} {note[:40]}"
        )
    if args.json:
        args.json.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
        bypass = endpoints.write_bypass_doh(args.json.parent / "bypass-doh.txt", report)
        print(f"\njson -> {args.json}")
        print(f"bypass -> {bypass}")
    return 0


def _local_env(name: str) -> str:
    """$NAME or the value from the git-ignored .geoscout.env next to the package."""
    if os.environ.get(name):
        return os.environ[name]
    env_file = _default_config_dir().parent / ".geoscout.env"
    try:
        lines = env_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    for line in lines:
        line = line.strip()
        if line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip() == name:
            return value.strip()
    return ""


def _plain_candidates(config_dir: Path) -> list[str]:
    """Plain IPv4 smart-DNS candidates from ``config/plain.toml`` (if present)."""
    path = Path(config_dir) / "plain.toml"
    try:
        doc = svc_mod.load_toml(path)
    except (OSError, ValueError):
        return []
    return [str(ip).strip() for ip in (doc.get("ips") or []) if str(ip).strip()]


def cmd_publish(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"error: cannot read report {report_path}: {exc}", file=sys.stderr)
        return 1
    services, _resolvers, defaults = svc_mod.load_config(args.config)
    ru_ssh = None if args.no_ru_check else (args.ru_ssh or _local_env("GEOSCOUT_RU_SSH")).strip()
    if not args.no_ru_check and not ru_ssh:
        print(
            "bypass verification needs a Russian host: set GEOSCOUT_RU_SSH (or --ru-ssh <host>); "
            "refusing to publish a list that does not open the services",
            file=sys.stderr,
        )
        return 2
    service_by_id = {svc["id"]: svc for svc in services}
    bypass_ids = [x.strip() for x in (args.bypass_services or "").split(",") if x.strip()]
    bypass_targets = [
        {"id": svc["id"], "domain": svc["domain"], "path": svc_mod.probe_path(svc)}
        for svc in (service_by_id.get(i) for i in bypass_ids)
        if svc
    ]
    paths = publish.write_lists(
        args.out,
        report,
        max_doh=args.max_doh,
        max_dns=args.max_dns,
        min_agreement_ratio=args.min_agreement_ratio,
        probe_plain=not args.no_plain_probe,
        ttl_hours=args.ttl_hours,
        probe_timeout=args.timeout,
        deny_ids=[x for x in args.deny_ids.split(",") if x],
        ru_ssh=ru_ssh,
        ru_domains=[x for x in args.ru_domains.split(",") if x],
        bypass_targets=bypass_targets,
        service_map=service_by_id,
        defaults=defaults,
        plain_candidates=_plain_candidates(args.config),
    )
    meta = json.loads((args.out / publish.META_FILE).read_text(encoding="utf-8"))
    if not args.quiet:
        for path in paths:
            print(f"written: {path}")
        print("")
        print(f"mode         : {meta.get('mode', 'honest')}")
        print(f"DoH urls     : {meta['doh_count']}")
        if meta.get("mode") == "bypass":
            print(f"bypass cands : {meta.get('bypass_candidates', 0)}")
        print(f"plain IPv4   : {meta['dns_count']}")
        print(f"generated_at : {meta['generated_at']}")
    if meta["doh_count"] == 0 and meta["dns_count"] == 0:
        print("warning: both lists are empty, nothing to publish", file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="geoscout",
        description="Find working DoH resolvers and real service IPs, verify AI services end-to-end.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--config", type=Path, default=_default_config_dir(), help="config dir (default: %(default)s)")
        p.add_argument("--timeout", type=float, default=6.0, help="per-stage network timeout, seconds")
        p.add_argument("--workers", type=int, default=48, help="parallel workers")

    scan = sub.add_parser("scan", help="full scan: DoH health, DNS truth, service probes, export")
    add_common(scan)
    scan.add_argument("--out", type=Path, default=Path("out"), help="output dir (default: out)")
    scan.add_argument("--services", default="", help="comma-separated service ids (default: all)")
    scan.add_argument("--max-resolvers", type=int, default=8, help="how many working DoH resolvers to use for DNS+probes")
    scan.add_argument("--discover", action="store_true", help="scrape public lists for extra DoH endpoints")
    scan.add_argument("--discover-file", type=Path, default=None, help="file with extra DoH URLs, one per line")
    scan.add_argument("--quiet", action="store_true", help="only write artifacts")
    scan.set_defaults(func=cmd_scan)

    resolvers = sub.add_parser("resolvers", help="only test the DoH resolver pool")
    add_common(resolvers)
    resolvers.set_defaults(func=cmd_resolvers)

    probe = sub.add_parser("probe", help="manual single probe: IP + SNI/Host + path")
    add_common(probe)
    probe.add_argument("--domain", required=True)
    probe.add_argument("--ip", required=True)
    probe.add_argument("--path", default="/")
    probe.set_defaults(func=cmd_probe)

    services_cmd = sub.add_parser("services", help="list configured services")
    add_common(services_cmd)
    services_cmd.set_defaults(func=cmd_services)

    endpoints_cmd = sub.add_parser("endpoints", help="probe DoH/DoT/DoQ/UDP endpoints: smart-dns vs plain resolver")
    add_common(endpoints_cmd)
    endpoints_cmd.add_argument("--domains", default="chatgpt.com,claude.ai", help="probe domains (default: %(default)s)")
    endpoints_cmd.add_argument("--q", default=None, help="path to the `q` CLI (DoQ and HTTP/2-only DoH)")
    endpoints_cmd.add_argument("--json", type=Path, default=None, help="write full report to this file")
    endpoints_cmd.add_argument("--q-script", type=Path, default=None, help="also write a ready bash script for `q`")
    endpoints_cmd.set_defaults(func=cmd_endpoints)
    publish_cmd = sub.add_parser("publish", help="render doh.txt / dns.txt / meta.json from a scan report")
    add_common(publish_cmd)
    publish_cmd.add_argument("--report", type=Path, default=Path("out/report.json"), help="scan report json (default: %(default)s)")
    publish_cmd.add_argument("--out", type=Path, default=Path("out"), help="output dir (default: %(default)s)")
    publish_cmd.add_argument("--max-doh", type=int, default=12, help="max DoH urls (default: %(default)s)")
    publish_cmd.add_argument("--max-dns", type=int, default=16, help="max plain IPv4 (default: %(default)s)")
    publish_cmd.add_argument("--min-agreement-ratio", type=float, default=0.5, help="DNS consensus ratio (default: %(default)s)")
    publish_cmd.add_argument("--no-plain-probe", action="store_true", help="skip UDP:53 verification of plain resolvers")
    publish_cmd.add_argument("--ttl-hours", type=int, default=12, help="advertised freshness (default: %(default)s)")
    publish_cmd.add_argument(
        "--ru-ssh",
        default=os.environ.get("GEOSCOUT_RU_SSH", ""),
        help="Russian host to probe resolvers from (ssh alias or $GEOSCOUT_RU_SSH; default: ru-host; empty = off)",
    )
    publish_cmd.add_argument(
        "--no-ru-check", action="store_true", help="do not re-probe resolvers from a Russian network"
    )
    publish_cmd.add_argument(
        "--bypass-services",
        default="chatgpt,claude,gemini-web",
        help="services a resolver must actually open from RU to be published (ids from services.toml)",
    )
    publish_cmd.add_argument(
        "--ru-domains",
        default="chatgpt.com,www.perplexity.ai,grok.com",
        help="domains poisoned by the ISP; a resolver must answer all of them honestly (default: %(default)s)",
    )
    publish_cmd.add_argument(
        "--deny-ids", default=",".join(ruvantage.DEFAULT_DENY_IDS),
        help="comma-separated resolver ids never to publish (default: mass-market DoH)",
    )
    publish_cmd.add_argument("--quiet", action="store_true", help="write files only")
    publish_cmd.set_defaults(func=cmd_publish)
    return parser


def main(argv: list[str] | None = None) -> int:
    _setup_stdout()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
