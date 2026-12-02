import json

import pytest

from sentinel import db as sdb, meta, metaprobe, servers
from sentinel.db import connect
from tests.test_phase23 import settings_for
from tests.test_probe_api import api, bundle, db, post  # noqa: F401  (api is a fixture)

DOC = {"schema": 1, "version": "2.0.0", "seq": 9, "mode": "user", "features": ["meta", "x y"],
       "reads": ["tail", "shell"], "parts": [{"name": "topology", "group": "collector", "on": True,
                                             "status": "ok", "seconds": 0.83},
                                            {"name": "../x", "group": "collector"},
                                            {"name": "beat", "group": "beat", "on": False, "status": "weird"}],
       "log_sources": [{"id": "nginx-access", "type": "nginx"}], "outbox": {"files": 1, "bytes": 10},
       "config_problems": ["unknown key 'recipies'"]}


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    yield c, s, servers.get(c, sid), tmp_path
    c.close()


def test_registered():
    assert meta.caps()["meta/probe.json"] == 256 << 10


def test_clean_and_view(env):
    c, s, srv, tmp = env
    assert metaprobe.view(c, s, srv) is None                         # a 1.9 probe: nothing yet
    (tmp / "probe.json").write_text(json.dumps(DOC))
    metaprobe.handle(c, s, srv, tmp / "probe.json", "meta/probe.json", "2026-11-28T10:00:00Z")
    v = metaprobe.view(c, s, srv)
    assert v["mode"] == "user" and v["features"] == ["meta"] and v["reads"] == ["tail"]
    assert v["parts"] == [{"name": "topology", "group": "collector", "on": True, "status": "ok", "seconds": 0.8},
                          {"name": "beat", "group": "beat", "on": False, "status": "error", "seconds": 0.0}]
    assert v["log_sources"] == [{"id": "nginx-access", "type": "nginx", "site": ""}]
    assert v["recipes"] == [] and v["protected_containers"] == [] and v["collected_at"] == "2026-11-28T10:00:00Z"


def test_wrong_schema_raises(env):
    c, s, srv, tmp = env
    (tmp / "probe.json").write_text('{"schema": 2}')
    with pytest.raises(ValueError):
        metaprobe.handle(c, s, srv, tmp / "probe.json", "meta/probe.json", "x")


@pytest.mark.parametrize("raw", [
    json.dumps({"schema": 1, "parts": [[[[[[[[[[[[[[1]]]]]]]]]]]]]]}),
    json.dumps({"schema": 1, "version": "v" * 100000, "parts": "nope", "runs": {"a": 1}, "outbox": [1],
                "features": [None, 7, {"x": 1}], "config_problems": [{"x": "y"}] * 1000}),
    json.dumps({"schema": 1, "parts": [{"name": "p%d" % n, "group": "collector", "seconds": 1e308}
                                       for n in range(4000)]}),
    "\x00garbage",
])
def test_probe_meta_hostile(api, raw):
    r = post(api["tc"], api["meridian"], bundle(files={"meta/probe.json": raw.encode()}))
    assert r.status_code == 200, r.text                                # the upload is accepted whatever probe.json holds
    with db(api) as c:
        v = metaprobe.view(c, api["s"], servers.get(c, api["meridian_id"]))
        errs = json.loads(sdb.kv_get(c, "meta_errors:meridian"))
    assert v is None or (len(v["parts"]) <= 200 and all(p["seconds"] <= 3600 for p in v["parts"])
                         and len(v["version"]) <= 32 and all(isinstance(x, str) for x in v["config_problems"]))
    assert v is not None or errs[0]["member"] == "meta/probe.json"


def test_part_not_run_in_this_bundle_is_not_an_error():
    from sentinel import metaprobe
    doc = {"parts": [{"name": "tail", "group": "read", "on": True, "status": ""},
                     {"name": "stats", "group": "beat", "on": True, "status": None}]}
    assert [p["status"] for p in metaprobe.clean(doc)["parts"]] == ["not run", "error"]
