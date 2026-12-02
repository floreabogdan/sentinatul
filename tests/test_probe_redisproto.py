import io
import socket
import time

import pytest

from tests import probeload

R = probeload.load().v2["redisproto"]


def rd(data: bytes):
    return R.read_reply(io.BytesIO(data))


def test_resp_values():
    assert rd(b"+OK\r\n") == "OK" and rd(b":42\r\n") == 42 and rd(b"$-1\r\n") is None and rd(b"*-1\r\n") is None
    assert rd(b"$3\r\na\r\n\r\n") == b"a\r\n"                       # binary-safe bulk
    assert rd(b"*2\r\n$1\r\n0\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n") == [b"0", [b"a", b"b"]]
    with pytest.raises(R.RespError) as e:
        rd(b"-NOPERM this user has no permissions\r\n")
    assert e.value.text.startswith("NOPERM")
    assert R.encode([b"INFO"]) == b"*1\r\n$4\r\nINFO\r\n"


@pytest.mark.parametrize("data", [
    b"$999999999999\r\n", b"$99999999\r\n", b"$-2\r\n", b"$abc\r\n", b"$3\r\nabcXY", b"$3\r\nab",
    b"*99999999\r\n", b"*1\r\n*1\r\n*1\r\n:1\r\n", b"+" + b"x" * 70000, b"%1\r\n", b"_\r\n", b"", b":12a\r\n",
    b"*2\r\n$1\r\na\r\n",
])
def test_resp_hostile_frames(data):
    with pytest.raises(R.ProtocolError):
        rd(data)


def test_resp_parse_is_linear():
    big = b"*10000\r\n" + b"$10\r\n0123456789\r\n" * 10000
    t = time.monotonic()
    assert len(rd(big)) == 10000
    assert time.monotonic() - t < 1.0


@pytest.mark.parametrize("args", [
    ["FLUSHALL"], ["SET", "a", "b"], ["EVAL", "return 1", "0"], ["CONFIG", "SET", "dir", "/tmp"],
    ["CONFIG", "GET", "requirepass"], ["CONFIG", "GET", "*"], ["SCAN", "0", "MATCH", "*"], ["GETRANGE", "k", "0", "-1"],
    ["MODULE", "LOAD", "x"], ["SLAVEOF", "a", "1"], [],
])
def test_guard_refuses(args):
    with pytest.raises(ValueError, match="command not allowed"):
        R.guard(args)


def test_guard_allows_the_catalogue_ops():
    for args in (["AUTH", "pw"], ["SELECT", "1"], ["INFO"], ["DBSIZE"], ["SCAN", "0", "COUNT", "1000"],
                 ["TYPE", "k"], ["STRLEN", "k"], ["GETRANGE", "k", "0", "199"], ["CONFIG", "GET", "save"]):
        R.guard(args)


def test_conn_call_over_socketpair():
    a, b = socket.socketpair()
    b.sendall(b"$5\r\nhello\r\n")
    c = R.Conn(a)
    assert c.call("INFO") == b"hello"
    assert b.recv(100) == b"*1\r\n$4\r\nINFO\r\n"
    with pytest.raises(ValueError):
        c.call("FLUSHALL")
    b.setblocking(False)
    with pytest.raises(BlockingIOError):                     # nothing was sent for the refused command
        b.recv(100)
    c.close()
    b.close()
