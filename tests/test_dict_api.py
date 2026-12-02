# tests/test_dict_api.py
import json
from contextlib import closing

from sentinel import db, servers, trafficdict
from tests.test_probe_api import api  # noqa: F401 (fixture)

V2 = {"version": "2.0.0", "commands": ["pause", "decommission", "set-token", "rescan", "dict"], "mode": "root"}
V19 = {"version": "1.9.0", "commands": ["pause", "decommission", "set-token", "rescan"]}

def _get(api, path, **headers):
    return api["tc"].get(path, headers={"Authorization": f"Bearer {api['meridian']}", **headers})

def test_dict_download_and_etag(api):
    r = _get(api, "/api/probe/v1/dict")
    assert r.status_code == 200 and len(r.content) <= trafficdict.MAX_BYTES
    doc = r.json()
    assert set(doc) == {"version", "domains", "gtm", "emails", "paths"} and "/.env" in doc["paths"]
    assert r.headers["ETag"] == f'"{doc["version"]}"'
    r2 = _get(api, "/api/probe/v1/dict", **{"If-None-Match": r.headers["ETag"]})
    assert r2.status_code == 304 and r2.content == b""
    with closing(db.connect(api["s"].db_path)) as c:
        assert servers.get(c, api["meridian_id"])["dict_version"] == doc["version"]

def test_dict_needs_a_probe_token(api):
    assert api["tc"].get("/api/probe/v1/dict").status_code == 401
    assert api["tc"].get("/api/probe/v1/dict", headers={"Authorization": "Bearer nope"}).status_code == 401

def test_header_only_for_probes_that_list_dict(api):
    poll = lambda st: _get(api, "/api/probe/v1/actions", **{"X-Probe-Status": json.dumps(st)})
    r = poll(V2)
    with closing(db.connect(api["s"].db_path)) as c:
        assert r.headers["X-Probe-Dict"] == str(trafficdict.version(c))
    assert "X-Probe-Dict" not in poll(V19).headers
    with closing(db.connect(api["s"].db_path)) as c:
        c.execute("UPDATE servers SET probe_command = 'pause' WHERE id = ?", (api["meridian_id"],)); c.commit()
    assert "X-Probe-Dict" not in poll(V2).headers
