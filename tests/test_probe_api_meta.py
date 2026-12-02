import json

from sentinel import db as sdb, meta
from tests.test_probe_api import api, bundle, db, post, probe_dirs, row  # noqa: F401  (api is a fixture)


def test_meta_member_is_accepted_and_kept(api):
    body = bundle(files={"meta/probe.json": b'{"schema": 1}', "meta/new-part.json": b"{}"})
    r = post(api["tc"], api["meridian"], body)
    assert r.status_code == 200, r.text
    stamp = probe_dirs(api, "meridian")[0]
    assert (api["data"] / "probe" / "meridian" / stamp / "meta" / "new-part.json").exists()


def test_meta_member_over_its_cap_is_rejected(api):
    big = b'{"x": "' + b"a" * (meta.DEFAULT_MAX + 10) + b'"}'
    r = post(api["tc"], api["meridian"], bundle(files={"meta/unknown.json": big}))
    assert r.status_code == 400 and "meta/unknown.json over 256 KB" in r.text
    assert probe_dirs(api, "meridian") == []


def test_failed_handler_keeps_audit_ingest(api, monkeypatch):
    monkeypatch.setattr(meta, "_MEMBERS", {})
    def boom(conn, settings, server, path, name, at):
        conn.execute("UPDATE servers SET name = 'half-written' WHERE id = ?", (server["id"],))
        raise RuntimeError("handler bug")
    meta.register(meta.Member("meta/boom.json", 1 << 10, boom))
    r = post(api["tc"], api["meridian"], bundle(files={"meta/boom.json": b"{}"}))
    assert r.status_code == 200 and r.json() == {"ok": True, "indicators": "none"}
    srv = row(api, api["meridian_id"])
    assert srv["last_upload_at"] and srv["name"] == "MERIDIAN"            # 1.x ingest kept, the handler's write rolled back
    with db(api) as c:
        assert c.execute("SELECT COUNT(*) FROM ssh_keys WHERE server_id = ?", (api["meridian_id"],)).fetchone()[0]
        errs = json.loads(sdb.kv_get(c, "meta_errors:meridian"))
    assert errs == [{"member": "meta/boom.json", "msg": "RuntimeError: handler bug"}]


def test_a_1_9_bundle_has_no_meta_and_clears_old_errors(api):
    with db(api) as c:
        sdb.kv_set(c, "meta_errors:meridian", '[{"member": "meta/x.json", "msg": "old"}]')
        c.commit()
    assert post(api["tc"], api["meridian"], bundle()).status_code == 200
    with db(api) as c:
        assert sdb.kv_get(c, "meta_errors:meridian") == "[]"
