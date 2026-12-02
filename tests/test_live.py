import json, pytest
from sentinel import live
from tests.live_fixture import live_db, beat_body

def raw(doc): return json.dumps(doc).encode()

def test_receive_stores_clean_beat(tmp_path):
    s, c, srv = live_db(tmp_path)
    doc = beat_body(probe={"version": "x" * 10_000, "seq": "nine", "rss_kib": 41200},
                    host={"load": [0.4, "a", 9e99], "disks": [{"mount": "/", "used_pct": 71}] * 1000})
    out = live.receive(c, s, srv, raw(doc), now=1_764_238_622)
    assert out["ok"] is True
    b = live.last_beat(c, srv["id"])
    assert b["at"] == 1_764_238_622
    assert len(b["probe"]["version"]) == 32 and b["probe"]["seq"] is None and b["probe"]["rss_kib"] == 41200
    assert b["host"]["load"] == [0.4] and len(b["host"]["disks"]) == 32
    assert b["keys"] == ["containers", "events", "events_truncated", "host", "probe", "schema", "sites"]

def test_keeps_newest_300(tmp_path):
    s, c, srv = live_db(tmp_path)
    for k in range(305):
        live.receive(c, s, srv, raw(beat_body()), now=1_000_000 + k * 240)
    rows = c.execute("SELECT COUNT(*), MIN(at) FROM probe_beats WHERE server_id = ?", (srv["id"],)).fetchone()
    assert rows[0] == 300 and rows[1] == 1_000_000 + 5 * 240

def test_part_error_is_isolated(tmp_path, monkeypatch):
    s, c, srv = live_db(tmp_path)
    def boom(*a): raise RuntimeError("x")
    monkeypatch.setitem(live.PARTS, "sites", boom)
    out = live.receive(c, s, srv, raw(beat_body()), now=1_764_238_622)
    assert out["parts"]["sites"] == "error"
    assert live.last_beat(c, srv["id"]) is not None

@pytest.mark.parametrize("body", [b"not json", b"[1]", b'{"a":' * 13 + b"1" + b"}" * 13,
                                  '{"a": "\xff"}'.encode("latin-1")])
def test_parse_rejects(body):
    with pytest.raises(live.BeatError):
        live.parse(body)

def test_containers_part_hostile(tmp_path):
    s, c, srv = live_db(tmp_path)
    good = {"name": "shop-php", "state": "running", "health": "healthy", "cpu": 12.5, "mem": 734003200,
            "mem_limit": 2147483648, "rx": 1200000, "tx": 800000, "pids": 14}
    rows = [good, {"name": "../etc", "cpu": 1}, {"name": "shop-cron", "cpu": "12%", "state": "<b>"}] + \
           [dict(good, name=f"c{k}") for k in range(600)]
    out = live.receive(c, s, srv, raw(beat_body(containers=rows)), now=1_764_238_622)
    assert out["parts"]["containers"] == "ok"
    n = c.execute("SELECT COUNT(*) FROM container_samples WHERE server_id = ?", (srv["id"],)).fetchone()[0]
    assert n == 500
    cron = c.execute("SELECT cpu FROM container_samples WHERE container = 'shop-cron'").fetchone()
    assert cron["cpu"] is None
    st = live.container_states(c, srv["id"])
    assert st["shop-php"] == {"state": "running", "health": "healthy"} and st["shop-cron"]["state"] == ""
    assert "../etc" not in st


def test_beat_seconds_clamped(tmp_path):
    s, c, srv = live_db(tmp_path)
    at = 1_800_000_000
    for i, bad in enumerate(("NaN", -1, 1e309, float("nan"), [1], True, 601, 10 ** 400)):
        doc = beat_body(probe={"version": "2.0.0", "seq": 9, "rss_kib": 41200, "beat_seconds": bad})
        assert live.receive(c, s, srv, json.dumps(doc).encode(), now=at + 300 * i)["ok"] is True
        assert live.last_beat(c, srv["id"])["probe"]["beat_seconds"] is None
    doc = beat_body(probe={"version": "2.0.0", "seq": 9, "rss_kib": 41200, "beat_seconds": 3.25})
    assert live.receive(c, s, srv, json.dumps(doc).encode(), now=at + 3000)["ok"] is True
    assert live.last_beat(c, srv["id"])["probe"]["beat_seconds"] == 3.25
