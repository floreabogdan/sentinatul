# tests/test_datastore_server.py
import datetime as dt
import json

import pytest

from sentinel import datastore, reads
from tests.roles_fixture import user
from tests.test_reads import T0, rc  # noqa: F401  (fixture of Task 3)

STORES = [{"store": "mysql", "role": "db", "from": "env.php", "host": "db", "port": 3306, "name": "magento",
           "user_set": True, "password_set": True, "target": ""},
          {"store": "redis", "role": "cache", "from": "env.php", "host": "redis", "port": 6379, "name": "1",
           "user_set": False, "password_set": True, "target": ""}]


def add_project(c, sid=1, key="alpha", name="alpha", kind="magento2", stores=STORES):
    c.execute("INSERT INTO projects(server_id, key, name, path, kind, facts, first_seen, last_seen)"
              " VALUES(?, ?, ?, ?, ?, ?, ?, ?)", (sid, key, name, f"/srv/{name}", kind,
                                                  json.dumps({"stores": stores}), "2026-11-01", "2026-11-27"))
    c.commit()


def answer(c, s, srv, rid, results, target="shop-db", now=T0):
    return reads.finish(c, s, srv, rid, {"ok": True, "data": {"target": target, "results": results}}, now=now)


def admins(*names):
    return {"id": "magento.admins", "status": "ok", "error": "",
            "rows": [[n, f"{n}@shop.example", "2026-01-01", None, "1"] for n in names]}


def test_checks_for_and_clean(rc):
    s, c, srv = rc
    add_project(c)
    assert [r["id"] for r in datastore.checks_for("wordpress", "mysql")][-2:] == ["wordpress.admins",
                                                                                 "wordpress.options_scripts"]
    assert "magento.admins" not in [r["id"] for r in datastore.checks_for("laravel", "mysql")]
    p = datastore.project_of(c, 1, "alpha")
    assert datastore.stores_of(p) == ["mysql", "redis"]
    assert datastore.clean_checks(p, "mysql", ["magento.admins", "mysql.version"]) == ["mysql.version",
                                                                                     "magento.admins"]
    for bad in (["wordpress.admins"], ["redis.info"], ["DROP TABLE x"], [], ["mysql.version"] * 21):
        with pytest.raises(ValueError):
            datastore.clean_checks(p, "mysql", bad)


def test_run_needs_datastore_perm(rc):
    s, c, srv = rc
    add_project(c)
    rid = datastore.run(c, s, srv, "alpha", "mysql", ["mysql.version"], user(c, "mm"), now=T0)
    assert reads.get(c, 1, rid)["params"] == {"project": "alpha", "store": "mysql", "checks": ["mysql.version"]}
    for who in ("dd", "vv"):
        with pytest.raises(PermissionError):
            datastore.run(c, s, srv, "alpha", "mysql", ["mysql.version"], user(c, who))


def test_new_admin_is_a_finding_and_an_event(rc):
    s, c, srv = rc
    add_project(c)
    for i, names in enumerate((("admin",), ("admin", "hacker"))):
        t = T0 + dt.timedelta(minutes=i)
        rid = datastore.run(c, s, srv, "alpha", "mysql", ["magento.admins"], None, now=t)
        reads.pending(c, srv, now=t)
        assert answer(c, s, srv, rid, [admins(*names)], now=t) == 200
    r = datastore.latest(c, 1, "alpha", "magento.admins")
    assert r["status"] == "finding" and r["findings"] == ["new admin hacker"]
    ev = c.execute("SELECT kind, severity, scope, title FROM events WHERE source = 'datastore'").fetchall()
    assert [tuple(e) for e in ev] == [("datastore_finding", "high", "alpha",
                                        "alpha: Magento admin users: new admin hacker")]


@pytest.mark.parametrize("bad", [
    {"target": "x", "results": [dict(admins("a"), id="mysql.version")]},             # not the requested check
    {"target": "x", "results": [dict(admins("a"), status="finding")]},
    {"target": "x", "results": [dict(admins("a"), rows=[["a"]])]},                     # wrong column count
    {"target": "x", "results": [dict(admins("a"), rows=[[{"x": 1}, "", "", "", ""]])]},
    {"target": "x", "results": [dict(admins("a"), rows=[["a" * 201, "", "", "", ""]])]},
    {"target": "x", "results": [dict(admins("a"), rows=[["a", "", "", "", ""]] * 201)]},
    {"target": "x" * 129, "results": [admins("a")]},
    {"results": [admins("a")]},
])
def test_on_result_hostile(rc, bad):
    s, c, srv = rc
    add_project(c)
    rid = datastore.run(c, s, srv, "alpha", "mysql", ["magento.admins"], None, now=T0)
    reads.pending(c, srv, now=T0)
    assert reads.finish(c, s, srv, rid, {"ok": True, "data": bad}, now=T0) == 200
    assert reads.get(c, 1, rid)["state"] == "failed"
    assert c.execute("SELECT COUNT(*) FROM datastore_results").fetchone()[0] == 0


def test_redis_config_and_payment_findings(rc):
    s, c, srv = rc
    assert datastore.findings(c, "redis.config", [["dir", "/var/spool/cron/crontabs"], ["dbfilename", "root"]],
                              None) == ["dump directory is /var/spool/cron/crontabs", "dump file is named root"]
    assert datastore.findings(c, "magento.payment_changes", [["payment/checkmo/active", "default:0", "x"]],
                              None) == ["payment setting changed: payment/checkmo/active (default:0)"]
    assert datastore.findings(c, "magento.admins", [["a", "", "", None, "1"]], None) == []   # first run = baseline


def test_results_keep_newest_20(rc):
    s, c, srv = rc
    add_project(c)
    for i in range(23):
        t = T0 + dt.timedelta(minutes=i)
        rid = datastore.run(c, s, srv, "alpha", "mysql", ["mysql.version"], None, now=t)
        reads.pending(c, srv, now=t)
        answer(c, s, srv, rid, [{"id": "mysql.version", "status": "ok", "rows": [["10.11.6"]], "error": ""}], now=t)
    assert c.execute("SELECT COUNT(*) FROM datastore_results").fetchone()[0] == 20
    assert [r["id"] for r in datastore.results(c, 1, "alpha", "mysql")] == ["mysql.version"]


def test_save_plan_audits_and_revalidates(rc):
    s, c, srv = rc
    add_project(c)
    assert datastore.save_plan(c, srv, "alpha", "redis", ["redis.config", "redis.info"], True,
                               user(c, "own"), "10.0.0.1") == ["redis.info", "redis.config"]
    assert datastore.plan_of(c, 1, "alpha", "redis")["weekly"] is True
    with pytest.raises(ValueError):
        datastore.save_plan(c, srv, "alpha", "redis", ["mysql.version"], False, user(c, "own"))
    a = c.execute("SELECT action, detail FROM audit WHERE action = 'datastore plan'").fetchall()
    assert [tuple(x) for x in a] == [("datastore plan", "alpha redis: redis.info,redis.config weekly=1")]
