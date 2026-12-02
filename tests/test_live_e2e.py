import dataclasses
import gzip
import json
import time
from contextlib import closing

from sentinel import db, live
from tests import probeload
from tests.test_probe_api import api  # noqa: F401  the fixture


def test_probe_body_is_accepted_by_sentinel(api, monkeypatch):
    P = probeload.load(); v = P.v2
    for name, part in (("dockerevents", {"events": [{"t": int(time.time()), "action": "start", "container": "shop-php",
                                                    "image": "shop:1", "exit": None}], "events_truncated": False}),
                       ("stats", {"containers": [{"name": "shop-php", "state": "running", "health": "", "restarts": 0,
                                                  "cpu": 1.0, "mem": 1, "mem_limit": 2, "rx": 0, "tx": 0, "pids": 1}]}),
                       ("sites", {"sites": []})):
        parts = v["kit"].registry()["beat"]
        monkeypatch.setitem(parts, name, dataclasses.replace(parts[name], fn=lambda ctx, p=part: dict(p)))
    monkeypatch.setattr(v["kit"], "probe_mode", lambda lg: "root")
    doc = v["beat"].body({"server": "meridian"}, api["data"], True, time.time())
    r = api["tc"].post("/api/probe/v1/beat", content=gzip.compress(json.dumps(doc).encode()),
                       headers={"Authorization": f"Bearer {api['meridian']}", "Content-Encoding": "gzip",
                                "Content-Type": "application/json"})
    assert r.status_code == 200 and r.json()["parts"]["containers"] == "ok"
    with closing(db.connect(api["s"].db_path)) as c:
        assert c.execute("SELECT COUNT(*) FROM container_samples").fetchone()[0] == 1
        assert c.execute("SELECT last_beat_at FROM servers WHERE slug = 'meridian'").fetchone()[0]


def test_old_probe_server_is_untouched(api):
    with closing(db.connect(api["s"].db_path)) as c:
        srv = c.execute("SELECT * FROM servers WHERE slug = 'meridian'").fetchone()
        assert live.silent(c, api["s"], srv, now=int(time.time()) + 7200) is False
        assert live.beat_covers(c, srv) is False
        ev = [("container_stopped", "high", "t", "", "", None, "server")]
        assert live.filter_health(c, srv, ev) == ev
        assert c.execute("SELECT COUNT(*) FROM events WHERE kind = 'probe_silent'").fetchone()[0] == 0


def test_minimal_beat_is_accepted(api):
    r = api["tc"].post("/api/probe/v1/beat", content=gzip.compress(b'{"schema": 1, "at": 1}'),
                       headers={"Authorization": f"Bearer {api['meridian']}", "Content-Encoding": "gzip"})
    assert r.status_code == 200 and r.json()["ok"] is True
