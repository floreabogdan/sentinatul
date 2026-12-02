import json
from contextlib import closing
from sentinel import db
from tests.test_phase23 import audit
from tests.test_probe_api import api, bundle, post  # noqa: F401


def at(t):
    def tamper(m):
        m["identity"]["collected_at"] = t
    return tamper


def again(api):
    with closing(db.connect(api["s"].db_path)) as c:
        c.execute("UPDATE servers SET last_upload_at = NULL")
        c.commit()


def col(api, name):
    with closing(db.connect(api["s"].db_path)) as c:
        return c.execute(f"SELECT {name} FROM servers WHERE slug = 'meridian'").fetchone()[0]


def test_old_audit_is_validated_then_dropped(api, monkeypatch):
    import sentinel.hostaudit as ha
    assert post(api["tc"], api["meridian"], bundle()).status_code == 200
    first = col(api, "audit_collected_at")
    again(api)
    calls = []
    monkeypatch.setattr(ha, "ingest", lambda *a, **k: calls.append(1))
    old = bundle(files={"audit.json": b'{"schema": 1, "collected_at": "2020-01-01T00:00:00+00:00"}'})
    r = post(api["tc"], api["meridian"], old)
    assert r.status_code == 200 and r.json() == {"ok": True, "stale": True, "indicators": "none"}
    assert calls == [] and col(api, "audit_collected_at") == first
    assert len(list((api["data"] / "uploads" / "meridian").glob("*.tar.gz"))) == 1
    assert len([d for d in (api["data"] / "probe" / "meridian").iterdir() if d.is_dir()]) == 1


def test_old_audit_new_inventory_is_kept(api):
    assert post(api["tc"], api["meridian"], bundle(kind="inventory", tamper=at("2026-11-24T10:00:00+00:00"))).status_code == 200
    again(api)
    r = post(api["tc"], api["meridian"], bundle(kind="inventory", tamper=at("2026-11-25T10:00:00+00:00"),
                                            files={"audit.json": b'{"schema": 1, "collected_at": "2020-01-01T00:00:00+00:00"}'}))
    assert r.status_code == 200 and "stale" not in r.json()
    assert col(api, "inventory_collected_at") == "2026-11-25T10:00:00+00:00"
    assert len(list((api["data"] / "scan-queue").glob("meridian-*.json"))) == 2
    again(api)
    r = post(api["tc"], api["meridian"], bundle(kind="inventory", tamper=at("2026-11-25T10:00:00+00:00"),
                                            files={"audit.json": b'{"schema": 1, "collected_at": "2020-01-01T00:00:00+00:00"}'}))
    assert r.json()["stale"] is True
    assert len(list((api["data"] / "scan-queue").glob("meridian-*.json"))) == 2


def test_garbage_times_are_never_stale(api):
    junk = {"audit.json": json.dumps(audit(collected_at="yesterday")).encode()}
    assert post(api["tc"], api["meridian"], bundle(files=junk, tamper=at("yesterday"))).status_code == 200
    again(api)
    r = post(api["tc"], api["meridian"], bundle(files=junk, tamper=at("yesterday")))
    assert r.status_code == 200 and "stale" not in r.json()
