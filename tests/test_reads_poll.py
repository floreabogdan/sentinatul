import json
from contextlib import closing
from sentinel import db, reads, servers
from tests.test_probe_api import api  # noqa: F401
from tests.test_reads import echo_kind

V2 = {"version": "2.0.0", "commands": ["pause", "reads", "again"], "reads": ["tail"], "mode": "root"}
V19 = {"version": "1.9.0", "commands": ["pause", "decommission", "set-token", "rescan"]}


def poll(api, status):
    return api["tc"].get("/api/probe/v1/actions", headers={
        "Authorization": f"Bearer {api['meridian']}", "X-Probe-Status": json.dumps(status, separators=(",", ":"))})


def queue(api):
    echo_kind()
    with closing(db.connect(api["s"].db_path)) as c:
        return reads.request(c, api["s"], servers.get(c, api["meridian_id"]), "echo", {"container": "shop-php"}, None)


def test_v2_probe_gets_reads_and_again(api):
    poll(api, V2)
    rid = queue(api)
    r = poll(api, V2)
    assert r.status_code == 200 and set(r.json()) == {"items", "reads"}
    assert [x["id"] for x in r.json()["reads"]] == [rid]
    assert r.headers["X-Probe-Again"] == "5"          # handed out, still watched
    assert poll(api, V2).json()["reads"] == []


def test_19_probe_body_unchanged(api):
    poll(api, V19)
    queue(api)
    r = poll(api, V19)
    assert r.json() == {"items": []} and "X-Probe-Again" not in r.headers


def test_plain_user_probe_no_again(api):
    queue(api)
    r = poll(api, dict(V2, mode="user"))
    assert len(r.json()["reads"]) == 1 and "X-Probe-Again" not in r.headers


def test_paused_server_gets_nothing(api):
    queue(api)
    with closing(db.connect(api["s"].db_path)) as c:
        c.execute("UPDATE servers SET probe_command = 'pause' WHERE id = ?", (api["meridian_id"],)); c.commit()
    r = poll(api, V2)
    assert r.json() == {"items": []} and "X-Probe-Again" not in r.headers


import gzip


def answer(api, rid, body, token=None, raw=False):
    data = body if raw else gzip.compress(json.dumps(body).encode())
    return api["tc"].post(f"/api/probe/v1/reads/{rid}", content=data,
                          headers={"Authorization": f"Bearer {token or api['meridian']}", "Content-Encoding": "gzip"})


def test_answer_roundtrip(api):
    poll(api, V2); rid = queue(api); poll(api, V2)
    assert answer(api, rid, {"ok": True, "data": {"n": 4}}).json() == {"ok": True}
    assert answer(api, rid, {"ok": True, "data": {"n": 4}}).status_code == 409
    with closing(db.connect(api["s"].db_path)) as c:
        assert reads.get(c, api["meridian_id"], rid)["result"] == {"n": 4}


def test_answer_hostile(api):
    poll(api, V2); rid = queue(api); poll(api, V2)
    assert answer(api, "../../etc", {"ok": True}).status_code in (400, 404)
    assert answer(api, rid, b"\x1f\x8b\x08junk", raw=True).status_code == 400
    assert answer(api, rid, b"{not json", raw=True).status_code == 400
    bomb = gzip.compress(b'{"ok": true, "data": {"pad": "' + b"a" * (9 << 20) + b'"}}')
    assert answer(api, rid, bomb, raw=True).status_code == 413
    assert answer(api, rid, b"x" * ((1 << 20) + 1), raw=True).status_code == 413
    assert answer(api, "20261127-00000000", {"ok": True}).status_code == 404
    assert api["tc"].post(f"/api/probe/v1/reads/{rid}", content=b"{}").status_code == 401


def test_answer_other_servers_read_404(api):
    poll(api, V2); rid = queue(api); poll(api, V2)
    with closing(db.connect(api["s"].db_path)) as c:
        _, token = servers.add(c, "third", "Third", "192.0.2.30", 22)
    assert answer(api, rid, {"ok": True, "data": {"n": 1}}, token=token).status_code == 404
