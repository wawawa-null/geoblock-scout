"""DoH (RFC 8484) client and resolver health checks."""

from __future__ import annotations

import base64
import socket
import time
from urllib.parse import urlsplit

from . import dns_wire, net


def split_url(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError(f"invalid DoH url: {url}")
    return parts.hostname, parts.path or "/dns-query"


def system_ips(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET)
    except OSError:
        return []
    out: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        ip = sockaddr[0]
        if ip not in out:
            out.append(ip)
    return out


def query(url: str, ip: str, name: str, qtype: str = "A", timeout: float = 8.0) -> dict:
    """Send one DoH query (POST, GET fallback). Returns {ok, rtt_ms, answers, ...}."""
    host, path = split_url(url)
    packet = dns_wire.build_query(name, qtype)
    started = time.perf_counter()

    def _parse(resp: dict) -> dict:
        if resp["status"] != 200:
            return {"ok": False, "stage": "http", "status": resp["status"], "error": f"HTTP {resp['status']}"}
        try:
            msg = dns_wire.parse_response(resp["body_raw"])
        except ValueError as exc:
            return {"ok": False, "stage": "parse", "error": str(exc)}
        return {
            "ok": True,
            "rtt_ms": int((time.perf_counter() - started) * 1000),
            "rcode": msg["rcode"],
            "rcode_name": msg["rcode_name"],
            "answers": dns_wire.addresses(msg),
            "cnames": dns_wire.cnames(msg),
            "msg": msg,
        }

    try:
        resp = net.request(
            ip,
            host,
            path,
            method="POST",
            headers={
                "Content-Type": "application/dns-message",
                "Accept": "application/dns-message",
            },
            body=packet,
            timeout=timeout,
            body_limit=65535,
        )
    except net.NetError as exc:
        return {"ok": False, "stage": exc.stage, "error": exc.message, "rtt_ms": int((time.perf_counter() - started) * 1000)}

    if resp["status"] != 200:  # GET is mandatory in RFC 8484; some endpoints reject POST
        token = base64.urlsafe_b64encode(packet).rstrip(b"=").decode()
        try:
            get_resp = net.request(
                ip,
                host,
                f"{path}?dns={token}",
                method="GET",
                headers={"Accept": "application/dns-message"},
                timeout=timeout,
                body_limit=65535,
            )
        except net.NetError:
            get_resp = None
        if get_resp is not None and get_resp["status"] == 200:
            resp = get_resp

    return _parse(resp)


def test_resolver(resolver: dict, control: str = "example.com", timeout: float = 8.0) -> dict:
    """Check that a resolver answers a control query. Tries its bootstrap IPs in order."""
    host, _path = split_url(resolver["url"])
    ips = list(resolver.get("ips") or [])
    if not ips:
        ips = system_ips(host)
    if not ips:
        return {
            "id": resolver["id"],
            "url": resolver["url"],
            "ok": False,
            "stage": "bootstrap",
            "error": "no bootstrap IP: system DNS failed",
        }

    last: dict = {"ok": False, "stage": "bootstrap", "error": "no candidates"}
    for ip in ips[:3]:
        last = query(resolver["url"], ip, control, timeout=timeout)
        if last.get("ok"):
            return {
                "id": resolver["id"],
                "url": resolver["url"],
                "ip": ip,
                "ok": True,
                "rtt_ms": last["rtt_ms"],
                "rcode": last.get("rcode"),
                "answers": last.get("answers", []),
            }
    return {
        "id": resolver["id"],
        "url": resolver["url"],
        "ip": ips[0] if ips else None,
        "ok": False,
        "stage": last.get("stage"),
        "error": last.get("error"),
        "rtt_ms": last.get("rtt_ms"),
    }
