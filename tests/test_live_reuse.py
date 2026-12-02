import hashlib
from contextlib import closing

import pytest

from sentinel import db
from tests.test_probe_api import api, bundle, post  # noqa: F401

BIG = b"x" * 70_000
SHA = hashlib.sha256(BIG).hexdigest()


def at(t):
    def tamper(m):
        m["identity"]["collected_at"] = t
    return tamper


def again(api):
    with closing(db.connect(api["s"].db_path)) as c:
        c.execute("UPDATE servers SET last_upload_at = NULL")
        c.commit()


def ask(api, files):
    return api["tc"].post("/api/probe/v1/upload/plan", json={"files": files},
                          headers={"Authorization": f"Bearer {api['meridian']}"})


def first(api):
    assert post(api["tc"], api["meridian"], bundle(kind="inventory", files={"images/abc/big": BIG},
                                               tamper=at("2026-11-24T10:00:00+00:00"))).status_code == 200
    again(api)


def slim(name="images/abc/big", sha=SHA, size=len(BIG), t="2026-11-25T10:00:00+00:00"):
    def tamper(m):
        at(t)(m)
        m["files"].append({"path": name, "size": size, "sha256": sha, "reuse": True})
    return bundle(kind="inventory", tamper=tamper)


def test_plan_lists_only_matching_files(api):
    first(api)
    r = ask(api, [{"name": "images/abc/big", "size": len(BIG), "sha256": SHA},
                  {"name": "images/abc/big", "size": len(BIG), "sha256": "0" * 64},
                  {"name": "../etc/passwd", "size": 1, "sha256": SHA}, {"name": "audit.json", "size": 1, "sha256": SHA}])
    assert r.status_code == 200 and r.json() == {"have": [SHA]}
    assert ask(api, "nope").status_code == 400


def test_slim_bundle_is_completed(api):
    first(api)
    assert post(api["tc"], api["meridian"], slim()).status_code == 200
    newest = sorted(d for d in (api["data"] / "probe" / "meridian").iterdir() if d.is_dir())[-1]
    assert (newest / "images/abc/big").read_bytes() == BIG


@pytest.mark.parametrize("kw", [{"name": "images/abc/other"}, {"sha": "0" * 64}, {"name": "audit.json"},
                                {"name": "samples/" + "a" * 64}, {"name": "images/../../x"}, {"size": 5}])
def test_bad_reuse_is_refused(api, kw):
    first(api)
    r = post(api["tc"], api["meridian"], slim(**kw))
    assert r.status_code == 400 and "Bundle refused: reuse" in r.text


def test_reuse_without_inventory_is_refused(api):
    r = post(api["tc"], api["meridian"], slim())
    assert r.status_code == 400 and "reuse images/abc/big" in r.text
