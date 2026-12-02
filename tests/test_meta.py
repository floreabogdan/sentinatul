import json

import pytest

from sentinel import db, meta, servers
from sentinel.db import connect
from tests.test_phase23 import settings_for


@pytest.fixture
def reg(monkeypatch):
    monkeypatch.setattr(meta, "_MEMBERS", {})
    return meta


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, _token = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    yield c, s, servers.get(c, sid), tmp_path / "unpacked"
    c.close()


def _bundle(root, files: dict[str, bytes]):
    for n, b in files.items():
        (root / n).parent.mkdir(parents=True, exist_ok=True)
        (root / n).write_bytes(b)
    return {"identity": {"collected_at": "2026-11-28T10:00:00Z"}, "files": [{"path": n} for n in files]}


def test_register_and_caps(reg):
    meta.register(meta.Member("meta/probe.json", 256 << 10, lambda *a: None))
    meta.register(meta.Member("meta/docs/", 64 << 10, lambda *a: None))
    assert meta.caps() == {"meta/probe.json": 256 << 10, "meta/docs/": 64 << 10}
    assert meta.cap_for("meta/docs/shop/README.md") == 64 << 10 and meta.cap_for("meta/new.json") == meta.DEFAULT_MAX
    with pytest.raises(ValueError):
        meta.register(meta.Member("meta/probe.json", 1, lambda *a: None))
    with pytest.raises(ValueError):
        meta.register(meta.Member("audit.json", 1, lambda *a: None))


def test_one_failing_handler_rolls_back_alone(reg, env):
    conn, settings, server, tmp_path = env
    def good(c, st, srv, path, name, at):
        db.kv_set(c, "t:good", at)
    def bad(c, st, srv, path, name, at):
        db.kv_set(c, "t:bad", "half")
        raise ValueError("schema 1 expected")
    meta.register(meta.Member("meta/a.json", 1 << 10, good))
    meta.register(meta.Member("meta/b.json", 1 << 10, bad))
    man = _bundle(tmp_path, {"meta/a.json": b"{}", "meta/b.json": b"{}", "meta/c.json": b"{}"})
    out = meta.receive(conn, settings, server, tmp_path, man)
    assert out == {"meta/a.json": "ok", "meta/b.json": "ValueError: schema 1 expected", "meta/c.json": "no handler"}
    assert db.kv_get(conn, "t:good") == "2026-11-28T10:00:00Z" and db.kv_get(conn, "t:bad") is None
    errs = json.loads(db.kv_get(conn, "meta_errors:" + server["slug"]))
    assert errs == [{"member": "meta/b.json", "msg": "ValueError: schema 1 expected"}]


def test_receive_never_raises_and_skips_symlinks(reg, env):
    conn, settings, server, tmp_path = env
    meta.register(meta.Member("meta/a.json", 1 << 10, lambda *a: (_ for _ in ()).throw(KeyError("x"))))
    (tmp_path / "meta").mkdir(parents=True)
    (tmp_path / "meta" / "a.json").symlink_to("/etc/passwd")
    assert meta.receive(conn, settings, server, tmp_path, {"files": [{"path": "meta/a.json"}, "junk", 7]}) == {}
    assert meta.receive(conn, settings, server, tmp_path, {"probe_version": "1.9.0", "files": []}) == {}
    assert meta.receive(conn, settings, server, tmp_path, "not a manifest") == {}


def test_load_json_limits(tmp_path):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"a": [[[[[[[[[[[[[1]]]]]]]]]]]]]}))
    with pytest.raises(ValueError, match="nested deeper than 12"):
        meta.load_json(p, 1 << 10)
    p.write_text(json.dumps({"a": "x" * 100}))
    with pytest.raises(ValueError, match="over 50 bytes"):
        meta.load_json(p, 50)
    p.write_bytes(b"\xff{")
    with pytest.raises(ValueError):
        meta.load_json(p, 50)
    p.write_text('{"schema": 1}')
    assert meta.load_json(p, 50) == {"schema": 1}


def test_helpers():
    assert meta.s("ab\x00c", 10) == "abc" and meta.s("abc", 2) == "" and meta.s(5, 9) == ""
    assert meta.i(5, 0, 9) == 5 and meta.i(True, 0, 9) is None and meta.i(10, 0, 9) is None
    assert meta.lst([1, 2, 3], 2) == [1, 2] and meta.lst("abc", 2) == []
    assert meta.name("shop-php_1.x") == "shop-php_1.x" and meta.name("../x") == "" and meta.name("a" * 129) == ""
