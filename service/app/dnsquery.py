"""Minimal stdlib DNS TXT resolver (UDP) — no external dependencies.

Just enough to verify a consent challenge: query a resolver for the TXT
records of a name and return their concatenated strings. The resolver
defaults to the first nameserver in /etc/resolv.conf, else 8.8.8.8.
"""
from __future__ import annotations

import os
import random
import socket
import struct


def _default_resolver() -> str:
    try:
        with open("/etc/resolv.conf") as fh:
            for line in fh:
                parts = line.split()
                if parts and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return "8.8.8.8"


def _build_query(name: str) -> bytes:
    tid = random.randbytes(2)
    header = tid + b"\x01\x00"                      # recursion desired
    header += b"\x00\x01\x00\x00\x00\x00\x00\x00"   # one question
    qname = b"".join(
        bytes([len(p)]) + p.encode("ascii")
        for p in name.strip(".").split(".")) + b"\x00"
    return header + qname + b"\x00\x10\x00\x01"      # TXT, IN


def _read_name(msg: bytes, offset: int) -> tuple[str, int]:
    parts: list[str] = []
    while True:
        length = msg[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:                    # compression pointer
            ptr = struct.unpack_from("!H", msg, offset)[0] & 0x3FFF
            sub, _ = _read_name(msg, ptr)
            parts.append(sub)
            offset += 2
            break
        parts.append(msg[offset + 1:offset + 1 + length].decode("latin-1"))
        offset += 1 + length
    return ".".join(p for p in parts if p), offset


def _read_exact(sock, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise OSError("connection closed")
        data += chunk
    return data


def _query_tcp(name: str, server: str, timeout: float) -> bytes:
    q = _build_query(name)
    with socket.create_connection((server, 53), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!H", len(q)) + q)
        length = struct.unpack("!H", _read_exact(sock, 2))[0]
        return _read_exact(sock, length)


def txt_records(name: str, server: str | None = None,
                timeout: float = 3.0) -> list[str]:
    """All TXT strings for `name` (CNAME answers skipped, TXT collected).

    Handles truncated UDP answers the resolver way: re-asks over TCP.
    """
    server = server or _default_resolver()
    msg = b""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(_build_query(name), (server, 53))
            msg, _ = sock.recvfrom(65535)
        flags = struct.unpack_from("!H", msg, 2)[0]
        if (flags >> 9) & 1:                       # TC: truncated over UDP
            msg = _query_tcp(name, server, timeout)
    except (socket.timeout, OSError):
        try:
            msg = _query_tcp(name, server, timeout)
        except (socket.timeout, OSError):
            return []
    qdcount, ancount = struct.unpack_from("!HH", msg, 4)
    offset = 12
    for _ in range(qdcount):
        _, offset = _read_name(msg, offset)
        offset += 4
    records: list[str] = []
    for _ in range(ancount):
        _, offset = _read_name(msg, offset)
        rtype, _rclass, _ttl, rdlen = struct.unpack_from("!HHIH", msg, offset)
        offset += 10  # H(2)+H(2)+I(4)+H(2)
        rdata = msg[offset:offset + rdlen]
        offset += rdlen
        if rtype == 0x10:                            # TXT
            chunks, p = [], 0
            while p < len(rdata):
                ln = rdata[p]
                chunks.append(rdata[p + 1:p + 1 + ln].decode("latin-1"))
                p += 1 + ln
            records.append("".join(chunks))
    return records


def challenge_name(domain: str) -> str:
    """The DNS name a consent challenge is published under."""
    return f"_permesso-verify.{domain.strip('.').lower()}"
