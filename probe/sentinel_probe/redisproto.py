"""A tiny RESP2 client for the data-store reads (probe 2.0, plan 05 Task 16). Only the read-only commands of
ALLOWED leave the probe (guard runs before anything is sent); every reply is parsed with hard caps on line,
bulk, array size and depth, so a hostile or broken server never makes the probe allocate or wait without end.
RESP3 is never asked for (no HELLO) and is refused when it arrives."""
from __future__ import annotations

import socket

TIMEOUT = 5.0            # every connect and recv
MAX_LINE = 65536         # one RESP line (type byte to CRLF)
MAX_BULK = 1 << 20       # one bulk string
MAX_ITEMS = 10000        # one array
MAX_DEPTH = 2            # SCAN reply = array of [cursor, array]
CONFIG_NAMES = ("maxmemory", "maxmemory-policy", "dir", "dbfilename", "protected-mode", "appendonly", "save",
                "bind", "timeout", "tcp-keepalive")
ALLOWED = ("AUTH", "SELECT", "INFO", "DBSIZE", "SCAN", "TYPE", "STRLEN", "GETRANGE", "CONFIG")
ERROR_MAX = 300


class ProtocolError(Exception):
    """Malformed or oversized reply; the connection is closed after it."""


class RespError(Exception):
    """A "-ERR ..." reply; .text = the first 300 chars of the line."""

    def __init__(self, text: str):
        super().__init__(text)
        self.text = text


def encode(args: list) -> bytes:
    """A RESP array of bulk strings."""
    out = [b"*%d\r\n" % len(args)]
    for a in args:
        a = a if isinstance(a, bytes) else str(a).encode()
        out.append(b"$%d\r\n%s\r\n" % (len(a), a))
    return b"".join(out)


def _line(f) -> bytes:
    raw = f.readline(MAX_LINE + 1)
    if not raw.endswith(b"\r\n") or len(raw) > MAX_LINE:
        raise ProtocolError("bad or oversized line")
    return raw[:-2]


def _length(text: bytes) -> int:
    if text == b"-1":
        return -1
    if not text or len(text) > 10 or not text.isdigit():
        raise ProtocolError("bad length")
    return int(text)


def read_reply(f, depth: int = 0):
    """One RESP2 reply from f (readline(limit) and read(n))."""
    line = _line(f)
    if not line:
        raise ProtocolError("empty line")
    kind, rest = line[:1], line[1:]
    if kind == b"+":
        return rest.decode("utf-8", "replace")
    if kind == b"-":
        raise RespError(rest.decode("utf-8", "replace")[:ERROR_MAX])
    if kind == b":":
        body = rest[1:] if rest[:1] == b"-" else rest
        if not body or len(body) > 20 or not body.isdigit():
            raise ProtocolError("bad integer")
        return int(rest)
    if kind == b"$":
        n = _length(rest)
        if n < 0:
            return None
        if n > MAX_BULK:
            raise ProtocolError("bulk too large")
        data = f.read(n + 2)
        if len(data) != n + 2 or data[-2:] != b"\r\n":
            raise ProtocolError("bad bulk")
        return data[:-2]
    if kind == b"*":
        n = _length(rest)
        if n < 0:
            return None
        if n > MAX_ITEMS:
            raise ProtocolError("array too large")
        if depth >= MAX_DEPTH:
            raise ProtocolError("array too deep")
        return [read_reply(f, depth + 1) for _ in range(n)]
    raise ProtocolError("unknown reply type")


def _digits(text: str, most: int = 20) -> bool:
    return text.isdigit() and len(text) <= most


def guard(args: list) -> None:
    """ValueError("command not allowed") unless args is one of the read-only shapes the probe uses."""
    if not args:
        raise ValueError("command not allowed")
    a = [x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x) for x in args]
    cmd, rest = a[0].upper(), a[1:]
    ok = False
    if cmd == "AUTH":
        ok = len(rest) in (1, 2)
    elif cmd == "SELECT":
        ok = len(rest) == 1 and _digits(rest[0], 5)
    elif cmd == "INFO":
        ok = len(rest) <= 1 and all(x.isalnum() for x in rest)
    elif cmd == "DBSIZE":
        ok = not rest
    elif cmd in ("TYPE", "STRLEN"):
        ok = len(rest) == 1
    elif cmd == "SCAN":
        ok = (len(rest) == 1 and _digits(rest[0])) or (len(rest) == 3 and _digits(rest[0])
                                                        and rest[1].upper() == "COUNT" and _digits(rest[2], 6))
    elif cmd == "GETRANGE":
        ok = len(rest) == 3 and rest[1] == "0" and _digits(rest[2], 3) and int(rest[2]) <= 199
    elif cmd == "CONFIG":
        ok = len(rest) == 2 and rest[0].upper() == "GET" and rest[1] in CONFIG_NAMES
    if cmd not in ALLOWED or not ok:
        raise ValueError("command not allowed")


class Conn:
    def __init__(self, sock: socket.socket):
        sock.settimeout(TIMEOUT)
        self.sock = sock
        self.f = sock.makefile("rb")

    @classmethod
    def tcp(cls, host: str, port: int) -> "Conn":
        return cls(socket.create_connection((host, int(port)), timeout=TIMEOUT))

    @classmethod
    def unix(cls, path: str) -> "Conn":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(TIMEOUT)
        try:
            s.connect(path)
        except OSError:
            s.close()
            raise
        return cls(s)

    def call(self, *args):
        """guard, send, read one reply; RespError for an error reply, ProtocolError closes the connection."""
        guard(list(args))
        self.sock.sendall(encode(list(args)))
        try:
            return read_reply(self.f)
        except ProtocolError:
            self.close()
            raise

    def close(self) -> None:
        for x in (self.f, self.sock):
            try:
                x.close()
            except OSError:
                pass
