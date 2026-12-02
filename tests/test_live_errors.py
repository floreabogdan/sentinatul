import json
from sentinel import liveerrors
from tests.live_fixture import live_db

NAME, T = "meta/errors.json", "2026-11-28T10:00:00+00:00"


def kinds(c): return [r["kind"] for r in c.execute("SELECT kind FROM events ORDER BY id")]


def err(sig, count, project="shop", sample="Exception: boom"):
    return {"project": project, "source": "var/log/exception.log", "sig": sig, "sample": sample, "count": count,
            "first": "2026-11-28T09:00:00+00:00", "last": "2026-11-28T09:59:00+00:00"}


def feed(tmp_path, c, s, srv, *rows, doc=None):
    p = tmp_path / "errors.json"
    p.write_text(json.dumps(doc if doc is not None else {"schema": 1, "errors": list(rows), "truncated": []}))
    liveerrors.on_errors(c, s, srv, p, NAME, T)
    c.commit()


def test_baseline_then_error_new_once(tmp_path):
    s, c, srv = live_db(tmp_path)
    feed(tmp_path, c, s, srv, err("a" * 16, 9))
    assert kinds(c) == []
    assert tuple(c.execute("SELECT state, count FROM error_sigs WHERE sig = ?", ("a" * 16,)).fetchone()) == ("known", 9)
    feed(tmp_path, c, s, srv, err("b" * 16, 2), err("a" * 16, 1))
    assert kinds(c) == []
    feed(tmp_path, c, s, srv, err("b" * 16, 1))
    assert kinds(c) == ["error_new"]
    row = c.execute("SELECT severity, scope FROM events WHERE kind = 'error_new'").fetchone()
    assert (row["severity"], row["scope"]) == ("medium", "shop")
    feed(tmp_path, c, s, srv, err("b" * 16, 5))
    assert kinds(c) == ["error_new"]
    assert c.execute("SELECT count FROM error_sigs WHERE sig = ?", ("b" * 16,)).fetchone()[0] == 8


def test_muted_never_raises(tmp_path):
    s, c, srv = live_db(tmp_path)
    feed(tmp_path, c, s, srv)                                   # baseline: empty
    feed(tmp_path, c, s, srv, err("c" * 16, 1))
    c.execute("UPDATE error_sigs SET state = 'muted' WHERE sig = ?", ("c" * 16,))
    feed(tmp_path, c, s, srv, err("c" * 16, 10))
    assert kinds(c) == [] and liveerrors.signatures(c, srv["id"], "shop") == []


def test_hostile_errors(tmp_path):
    s, c, srv = live_db(tmp_path)
    feed(tmp_path, c, s, srv, doc={"schema": 1, "errors": "nope"})
    bad = [err("XYZ", 3), err("d" * 16, "9"), err("e" * 16, 3, project="../etc"), "x",
           err("f" * 16, 3, sample="s" * 5000)] + [err(f"{k:016x}", 1) for k in range(1000)]
    feed(tmp_path, c, s, srv, *bad)
    rows = {r["sig"]: r for r in c.execute("SELECT * FROM error_sigs")}
    assert "XYZ" not in rows and ("d" * 16) not in rows
    assert rows["e" * 16]["project_key"] == "" and len(rows["f" * 16]["sample"]) == 300
    assert len(rows) == 300
