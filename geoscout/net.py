"""TCP/TLS/HTTP transport pinned to a specific IP with controlled SNI and Host.

This is the core of the "precise" probe: we connect to the IP a DoH resolver
returned, present the real hostname in SNI (so the certificate is verified
against it), and request a real path with a matching Host header.
"""

from __future__ import annotations

import re
import socket
import ssl
import time

from . import USER_AGENT


class NetError(Exception):
    """A probe failed at a specific stage: tcp, tls, tls_cert, http, read."""

    def __init__(self, stage: str, message: str):
        super().__init__(f"{stage}: {message}")
        self.stage = stage
        self.message = message


def _elapsed_ms(start: float) -> int:
    return int((time.perf_counter() - start) * 1000)


def _tcp(ip: str, port: int, timeout: float) -> socket.socket:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
    except OSError as exc:
        sock.close()
        raise NetError("tcp", f"{type(exc).__name__}: {exc}") from exc
    return sock


def _tls(sock: socket.socket, server_hostname: str, timeout: float, alpn: list[str] | None = None) -> ssl.SSLSocket:
    ctx = ssl.create_default_context()
    if alpn:
        ctx.set_alpn_protocols(alpn)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    try:
        return ctx.wrap_socket(sock, server_hostname=server_hostname, do_handshake_on_connect=True)
    except ssl.SSLCertVerificationError as exc:
        raise NetError("tls_cert", str(exc)) from exc
    except (ssl.SSLError, OSError) as exc:
        raise NetError("tls", f"{type(exc).__name__}: {exc}") from exc


def _dechunk(raw: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(raw):
        line_end = raw.find(b"\r\n", pos)
        if line_end < 0:
            break
        size_line = raw[pos:line_end].split(b";")[0].strip()
        try:
            size = int(size_line, 16)
        except ValueError:
            break
        pos = line_end + 2
        if size == 0:
            break
        out += raw[pos : pos + size]
        pos += size + 2
    return bytes(out)


def _parse_head(head: bytes) -> tuple[str, int, str, dict[str, str], str]:
    text = head.decode("latin1")
    lines = text.split("\r\n")
    status_line = lines[0] if lines else ""
    match = re.match(r"HTTP/(\d\.\d)\s+(\d{3})\s*(.*)", status_line)
    if not match:
        raise NetError("http", f"malformed status line: {status_line[:80]!r}")
    version, code, reason = match.group(1), int(match.group(2)), match.group(3)
    headers: dict[str, str] = {}
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if sep:
            headers[key.strip().lower()] = value.strip()
    return version, code, reason, headers, text


def _exchange(sock: ssl.SSLSocket, payload: bytes, timeout: float, body_limit: int) -> tuple[bytes, bool]:
    sock.sendall(payload)
    buf = bytearray()
    truncated = False
    cap = body_limit + 131072  # headers + body
    while True:
        try:
            chunk = sock.recv(16384)
        except socket.timeout:
            truncated = True
            break
        except OSError as exc:
            if buf:
                truncated = True
                break
            raise NetError("read", f"{type(exc).__name__}: {exc}") from exc
        if not chunk:
            break
        buf += chunk
        if len(buf) >= cap:
            truncated = True
            break
        if b"\r\n\r\n" in buf:
            head, _, body = bytes(buf).partition(b"\r\n\r\n")
            _, code, _, headers, _ = _parse_head(head)
            length = headers.get("content-length", "")
            if length.isdigit() and len(body) >= min(int(length), body_limit):
                break
            if "chunked" in headers.get("transfer-encoding", "").lower():
                if body.rstrip().endswith(b"0"):
                    break
    return bytes(buf), truncated


def request(
    ip: str,
    host: str,
    path: str = "/",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
    body_limit: int = 65536,
    port: int = 443,
) -> dict:
    """Perform an HTTPS request to `ip` while presenting `host` in SNI/Host.

    Returns a dict with status, headers, body text and timings.
    Raises NetError(stage=...) on tcp/tls/cert/http failures.
    """
    started = time.perf_counter()
    sock = _tcp(ip, port, timeout)
    tcp_ms = _elapsed_ms(started)
    tls_started = time.perf_counter()
    try:
        tls = _tls(sock, host, timeout, alpn=["http/1.1"])
    except NetError:
        sock.close()
        # Some endpoints (e.g. CZ.NIC ODVR) refuse any ALPN offer: retry without ALPN.
        sock = _tcp(ip, port, timeout)
        try:
            tls = _tls(sock, host, timeout)
        except NetError:
            sock.close()
            raise
    tls_ms = _elapsed_ms(tls_started)

    try:
        cert = tls.getpeercert() or {}
        issuer = " / ".join(part for rdn in cert.get("issuer", ()) for part in rdn[0] if part[0] == "organizationName") or ""
        san = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]

        send_headers: dict[str, str] = {
            "Host": host,
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if body is not None:
            send_headers["Content-Length"] = str(len(body))
        send_headers.update(headers or {})

        head_text = f"{method} {path} HTTP/1.1\r\n" + "".join(
            f"{key}: {value}\r\n" for key, value in send_headers.items()
        ) + "\r\n"
        payload = head_text.encode("latin1") + (body or b"")

        raw, truncated = _exchange(tls, payload, timeout, body_limit)
    finally:
        try:
            tls.close()
        except OSError:
            pass

    head, sep, rest = raw.partition(b"\r\n\r\n")
    if not sep:
        raise NetError("http", "no header terminator in response")
    version, code, reason, response_headers, raw_headers = _parse_head(head)

    chunked = "chunked" in response_headers.get("transfer-encoding", "").lower()
    body_bytes = _dechunk(rest) if chunked else rest
    body_bytes = body_bytes[:body_limit]

    return {
        "ip": ip,
        "host": host,
        "path": path,
        "method": method,
        "status": code,
        "reason": reason,
        "http_version": version,
        "headers": response_headers,
        "raw_headers": raw_headers,
        "body_raw": body_bytes,
        "text": body_bytes.decode("utf-8", "replace"),
        "truncated": truncated or len(rest) > body_limit,
        "tcp_ms": tcp_ms,
        "tls_ms": tls_ms,
        "total_ms": _elapsed_ms(started),
        "tls_version": tls.version(),
        "cert_issuer": issuer,
        "cert_san": san[:8],
    }
