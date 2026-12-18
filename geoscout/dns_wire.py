"""Minimal DNS wire-format codec (RFC 1035) for DoH (RFC 8484).

Supports A / AAAA / CNAME answers and name decompression. No dependencies.
"""

from __future__ import annotations

import secrets
import socket
import struct

QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "TXT": 16, "AAAA": 28}
RCODE = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}


def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("idna") if any(ord(ch) > 127 for ch in label) else label.encode("ascii")
        if len(raw) > 63:
            raise ValueError(f"label too long: {label!r}")
        out.append(len(raw))
        out += raw
    out.append(0)
    return bytes(out)


def build_query(name: str, qtype: int | str = QTYPE["A"], qid: int | None = None) -> bytes:
    if isinstance(qtype, str):
        qtype = QTYPE[qtype.upper()]
    qid = secrets.randbits(16) if qid is None else qid & 0xFFFF
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD=1
    return header + encode_name(name) + struct.pack(">HH", qtype, 1)


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    """Read a possibly-compressed domain name. Returns (name, next_offset)."""
    labels: list[str] = []
    end: int | None = None
    hops = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated name")
        length = data[offset]
        if length == 0:
            return ".".join(labels), (end if end is not None else offset + 1)
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated compression pointer")
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if end is None:
                end = offset + 2
            hops += 1
            if hops > 16:
                raise ValueError("compression loop")
            offset = ptr
            continue
        if offset + 1 + length > len(data):
            raise ValueError("truncated label")
        labels.append(data[offset + 1 : offset + 1 + length].decode("utf-8", "replace"))
        offset += 1 + length


def parse_response(data: bytes) -> dict:
    if len(data) < 12:
        raise ValueError("short DNS message")
    qid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack(">HHHHHH", data[:12])
    rcode = flags & 0xF
    offset = 12
    questions = []
    for _ in range(qdcount):
        qname, offset = _read_name(data, offset)
        qtype, qclass = struct.unpack(">HH", data[offset : offset + 4])
        offset += 4
        questions.append({"name": qname, "type": qtype, "class": qclass})

    answers = []
    for _ in range(ancount):
        aname, offset = _read_name(data, offset)
        rtype, _rclass, ttl, rdlength = struct.unpack(">HHIH", data[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(data):
            raise ValueError("truncated rdata")
        rdata = data[offset : offset + rdlength]
        rec: dict = {"name": aname, "type": rtype, "ttl": ttl}
        if rtype == QTYPE["A"] and rdlength == 4:
            rec["address"] = socket.inet_ntoa(rdata)
        elif rtype == QTYPE["AAAA"] and rdlength == 16:
            rec["address"] = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype == QTYPE["CNAME"]:
            rec["target"], _ = _read_name(data, offset)
        answers.append(rec)
        offset += rdlength

    return {
        "id": qid,
        "rcode": rcode,
        "rcode_name": RCODE.get(rcode, str(rcode)),
        "questions": questions,
        "answers": answers,
    }


def addresses(msg: dict) -> list[str]:
    """Ordered unique A/AAAA addresses from a parsed message."""
    out: list[str] = []
    for rec in msg.get("answers", []):
        addr = rec.get("address")
        if addr and addr not in out:
            out.append(addr)
    return out


def cnames(msg: dict) -> list[str]:
    out: list[str] = []
    for rec in msg.get("answers", []):
        target = rec.get("target")
        if target and target not in out:
            out.append(target)
    return out
