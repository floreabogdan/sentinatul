import json
import time
import pytest
from tests import probeload

CID = "a" * 64


@pytest.fixture
def T(tmp_path, monkeypatch):
    legacy = probeload.load()
    kit, tail = legacy.v2["kit"], legacy.v2["tail"]
    monkeypatch.setattr(legacy, "HOST_ROOT", str(tmp_path))
    d = tmp_path / "var/lib/docker/containers" / CID
    d.mkdir(parents=True)
    log = d / f"{CID}-json.log"
    calls = []
    def sh(argv, **kw):
        calls.append(argv)
        if argv[:2] == ["docker", "ps"]:
            return 0, b"shop-php\nshop-db\n", ""
        if argv[:2] == ["docker", "inspect"] and "{{.LogPath}}" in argv:
            return 0, f"/var/lib/docker/containers/{CID}/{CID}-json.log\n".encode(), ""
        if argv[:2] == ["docker", "inspect"]:
            return 0, (b"journald\n" if argv[-1] == "shop-db" else b"json-file\n"), ""
        if argv[:2] == ["docker", "logs"]:
            return 0, b"2026-11-27T12:00:01Z out one\n", "2026-11-27T12:00:00Z err zero\n"
        return 127, b"", "not found"
    monkeypatch.setattr(kit, "sh", sh)
    ctx = kit.make_ctx("read", {"reads": ["tail"]}, None, str(tmp_path), "collect", legacy)
    return legacy, kit, tail, ctx, log, calls


def jl(msg, stream="stdout", t="2026-11-27T12:00:00.1Z"):
    return json.dumps({"log": msg + "\n", "stream": stream, "time": t}) + "\n"


def test_tail_json_file(T):
    legacy, kit, tail, ctx, log, calls = T
    log.write_text("".join(jl(f"line {i}") for i in range(10)) + jl("\x1b[31mboom\x1b[0m", "stderr"))
    got = tail.tail(ctx, {"container": "shop-php", "lines": 3})
    assert got["driver"] == "json-file" and got["truncated"] is False
    assert [(e["s"], e["m"]) for e in got["lines"]] == [("o", "line 8"), ("o", "line 9"), ("e", "boom")]
    assert not any(a[:2] == ["docker", "logs"] for a in calls)


def test_tail_other_driver_uses_docker_logs(T):
    legacy, kit, tail, ctx, log, calls = T
    got = tail.tail(ctx, {"container": "shop-db", "lines": 50})
    assert got["driver"] == "journald"
    assert [(e["s"], e["m"]) for e in got["lines"]] == [("e", "err zero"), ("o", "out one")]
    assert ["docker", "logs", "--tail", "50", "--timestamps", "shop-db"] in calls


def test_tail_huge_line_and_no_newline(T):
    legacy, kit, tail, ctx, log, calls = T
    log.write_text(jl("x" * (3 << 20)) + jl("small one") + jl("small two") + '{"log":"half wri')
    got = tail.tail(ctx, {"container": "shop-php", "lines": 1000})
    assert [e["m"] for e in got["lines"]] == ["small one", "small two"] and got["truncated"] is True
    log.write_text(jl("only")[:-1])                       # a complete record, no final newline
    assert [e["m"] for e in tail.tail(ctx, {"container": "shop-php", "lines": 5})["lines"]] == ["only"]


def test_tail_redacts_and_cuts(T):
    legacy, kit, tail, ctx, log, calls = T
    log.write_text(jl("password=hunter2 here") + jl("-----BEGIN PRIVATE KEY-----") + jl("MIIEv") +
                   jl("-----END PRIVATE KEY-----") + jl("y" * 5000) + jl("bell\x07tab\x01"))
    ms = [e["m"] for e in tail.tail(ctx, {"container": "shop-php", "lines": 10})["lines"]]
    assert "hunter2" not in " ".join(ms) and "MIIEv" not in " ".join(ms)
    assert len(ms) == 6 and len(ms[4]) == 2000 and ms[5] == "belltab"


@pytest.mark.parametrize("p", [{}, {"container": "shop-php"}, {"container": "../x", "lines": 5},
                               {"container": "shop-php", "lines": 0}, {"container": "shop-php", "lines": 1001},
                               {"container": "shop-php", "lines": True}, {"container": "shop-php", "lines": "5"},
                               {"container": "shop-php", "lines": 5, "x": 1}])
def test_tail_bad_params(T, p):
    legacy, kit, tail, ctx, log, calls = T
    with pytest.raises(kit.Refused, match="bad params"):
        tail.tail(ctx, p)


def test_tail_unknown_container_and_no_docker(T, monkeypatch):
    legacy, kit, tail, ctx, log, calls = T
    with pytest.raises(kit.Refused, match="no such container"):
        tail.tail(ctx, {"container": "other", "lines": 5})
    monkeypatch.setattr(kit, "sh", lambda argv, **kw: (127, b"", "docker: not found"))
    with pytest.raises(kit.Refused):                       # non-root dry run: refusal, never another exception
        tail.tail(ctx, {"container": "shop-php", "lines": 5})


def test_tail_parser_linear_time(T):
    legacy, kit, tail, ctx, log, calls = T
    log.write_text(jl("\x1b[" * 300000 + "a") + jl("\x1b[1;" * 200000))
    t = time.monotonic()
    tail.tail(ctx, {"container": "shop-php", "lines": 10})
    assert time.monotonic() - t < 2.0
