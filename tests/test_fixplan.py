"""Fix planner (remedies instead of CVEs) and the admin Status page."""
import datetime as dt
import json

import pytest

from sentinel import fixplan, importer, mailer, servers, status
from sentinel.db import connect, kv_set
from tests.test_sentinel import login, make_owner, vuln, write_run
from tests.test_servers_web import web  # noqa: F401  (fixture: admin bob, viewer ana, servers staging + meridian)


def lock_run(inbox, name="r1"):
    """nginx image: openssl with two CVEs fixed in different versions, zlib without a fix;
    a composer.lock with one guzzle CVE."""
    d = write_run(inbox, name, {
        "nginx:1.2": [vuln("CVE-A", pkg="openssl", installed="3.0.1", fixed="3.0.5", sev="CRITICAL"),
                      vuln("CVE-B", pkg="openssl", installed="3.0.1", fixed="3.0.12", sev="HIGH"),
                      vuln("CVE-C", pkg="zlib", installed="1.2", fixed="", sev="HIGH")],
        "/var/www/foo/composer.lock": [vuln("CVE-D", pkg="guzzlehttp/guzzle", installed="7.4.0", fixed="7.4.5")],
    })
    meta = json.loads((d / "meta.json").read_text())
    meta["scans"][1]["kind"] = "lockfile"
    (d / "meta.json").write_text(json.dumps(meta))
    return d


def test_version_helpers():
    assert fixplan.version_key("3.0.12") > fixplan.version_key("3.0.5")
    assert fixplan.version_key("1:1.0") > fixplan.version_key("2.0")              # Debian epoch wins
    assert fixplan.version_key("1.2-3ubuntu1") < fixplan.version_key("1.2-4")
    assert fixplan.version_key("1.0rc1") < fixplan.version_key("1.0.0")
    assert fixplan.version_key("abc") is None and fixplan.version_key("") is None
    # several branches listed: the one above the installed version
    assert fixplan.needed_fix("3.0.1", "1.1.1w, 3.0.12") == "3.0.12"
    assert fixplan.needed_fix("1.1.1a", "1.1.1w, 3.0.12") == "1.1.1w"
    assert fixplan.needed_fix("1.0", "") == ""
    assert fixplan.smallest_clearing({"3.0.5", "3.0.12"}) == ("3.0.12", [])
    assert fixplan.smallest_clearing({"3.0.5", "main-branch"}) == ("", ["3.0.5", "main-branch"])


def test_grouping(tmp_path):
    c = connect(tmp_path / "t.db")
    importer.import_run(c, lock_run(tmp_path / "in"))
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES('CVE-D', 1, 0.4)")
    plan = fixplan.build(c, 1)
    assert (plan["total"], plan["cleared"], plan["nofix_findings"]) == (4, 3, 1)
    img = next(r for r in plan["remedies"] if r["kind"] == "image")
    assert img["cves"] == 2 and len(img["pkgs"]) == 1
    assert img["pkgs"][0]["to"] == "3.0.12"                 # max of the needed versions clears both
    assert img["action"] == "Update image nginx:1.2 (openssl to ≥ 3.0.12)"
    lock = next(r for r in plan["remedies"] if r["kind"] == "lockfile")
    assert lock["action"] == "composer update guzzlehttp/guzzle to ≥ 7.4.5 in /var/www/foo/composer.lock"
    assert lock["kev"] == 1 and lock["epss"] == 0.4 and lock["by_prio"][1] == 1
    assert plan["remedies"][0] is lock                       # the P1 (KEV) remedy comes first
    assert [(g["pkg"], g["cves"]) for g in plan["nofix"]] == [("zlib", 1)]
    assert "Top fixes: composer update guzzlehttp/guzzle" in fixplan.top_line(plan)
    assert fixplan.build(c, 2)["remedies"] == []             # another server sees nothing
    c.close()


def test_fixplan_page_scoped(web):  # noqa: F811
    tc, s = web
    login(tc, "ana")
    page = tc.get("/fixplan").text
    assert "Fix plan" in page and "Update image nginx:1" in page and "php:8" not in page
    assert "updates</b> clear" in page and "No fix available yet" in page
    page = tc.get("/fixplan?server=meridian").text            # viewer: no access, stays local
    assert "php:8" not in page and "No access to that server." in page
    for q in ("all=1", "all=yes", "all=%00", "server=", "server=nope&all=1"):
        assert tc.get(f"/fixplan?{q}").status_code == 200, q


def test_fixplan_admin_switch_and_findings_pkg_filter(web):  # noqa: F811
    tc, _ = web
    login(tc, "bob")
    page = tc.get("/fixplan?server=meridian").text
    assert "Update image php:8" in page and "nginx:1" not in page
    page = tc.get("/fixplan?server=redwood-staging").text
    assert 'href="/s/redwood-staging/fixplan/' in page              # ui-redesign: cards open the remedy page
    r = tc.get("/findings?pkg=openssl&p=4")
    assert r.status_code == 200 and "CVE-2026-1111" in r.text
    assert "CVE-2026-1111" not in tc.get("/findings?pkg=nope&p=4").text


def test_status_admin_only(web):  # noqa: F811
    tc, s = web
    login(tc, "ana")
    assert tc.get("/admin/status").status_code == 403
    assert "/admin/status" not in tc.get("/").text


def test_status_page(web, tmp_path):  # noqa: F811
    tc, s = web
    make_owner(s.db_path, "bob")        # the status page is the owner's
    c = connect(s.db_path)
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=5)).isoformat(timespec="seconds")
    c.execute("UPDATE servers SET last_upload_at = ?, probe_version = '1.4.2' WHERE slug = 'meridian'", (old,))
    kv_set(c, "digest_last", dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
    c.commit()
    c.close()
    q = s.db_path.parent / "scan-queue"
    q.mkdir(exist_ok=True)
    (q / "meridian-1.json").write_text("{}")
    login(tc, "bob")
    page = tc.get("/admin/status").text
    assert "Sentinel status" in page and "MERIDIAN corp" in page and "1.4.2" in page
    assert "Last probe upload" in page and "late" in page and "1 pending" in page


@pytest.fixture
def day_max_30(monkeypatch):
    """The default day limit, whatever the environment says (requested before `web`, which builds Settings)."""
    monkeypatch.setenv("SENTINEL_MAIL_DAY_MAX", "30")


def test_status_page_counts_mails(day_max_30, web):  # noqa: F811
    tc, s = web
    assert s.mail_day_max == 30
    make_owner(s.db_path, "bob")
    c = connect(s.db_path)
    mailer.record(c, "event", "x@y.z", 1, "hello mail")
    c.commit()
    c.close()
    login(tc, "bob")
    page = tc.get("/admin/status").text
    assert 'id="mail"' in page and "hello mail" in page and "1 of 30 event mails and reminders today" in page


def test_status_rows_flags_stale():
    now = dt.datetime(2026, 11, 24, 12, tzinfo=dt.timezone.utc)
    assert status.item("x", "2026-11-23T05:00:00+00:00", status.RUN_STALE, now)["stale"] is True
    assert status.item("x", "2026-11-24T11:00:00+00:00", status.RUN_STALE, now)["stale"] is False
    assert status.item("x", None, status.RUN_STALE, now)["stale"] is True
    assert status.item("x", None, status.RUN_STALE, now, applies=False)["stale"] is False
    assert status.item("x", "garbage", None, now)["age"] == "never"
    assert status.scan_queue(__import__("pathlib").Path("/nonexistent-sentinel"), now)["exists"] is False


def test_digest_has_top_fixes(tmp_path):
    c = connect(tmp_path / "t.db")
    importer.import_run(c, lock_run(tmp_path / "in"))
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES('CVE-D', 1, 0.4)")
    subject, text, html = mailer.build_digest(c, "1970-01-01T00:00:00+00:00", "https://s.test",
                                              server=servers.local(c))
    assert "Top fixes: composer update guzzlehttp/guzzle to ≥ 7.4.5" in text
    assert "https://s.test/s/redwood-staging/fixplan" in text and "see Fix plan" in html
    c.close()


def test_version_pre_releases_sort_below_release():
    k = fixplan.version_key
    assert k("4.0.0-beta.2") < k("4.0.0") and k("1.0.0-beta") < k("1.0.0")
    assert k("1.0~rc1") < k("1.0") and k("2:1.2-1~deb12u1") < k("2:1.2-1")
    assert k("1.0.0-alpha") < k("1.0.0-beta") < k("1.0.0-rc.1") < k("1.0.0") < k("1.0.1")
    assert k("1.1.1w") > k("1.1.1") and k("1.2-3ubuntu1") > k("1.2-3")
    assert k("1.0~1") > k("1.0~rc")                     # mixed ~ tokens never raise
    assert fixplan.smallest_clearing({"4.0.0-beta.2", "4.0.0"}) == ("4.0.0", [])


def test_digest_survives_fixplan_failure(tmp_path, monkeypatch):
    from sentinel.config import Settings
    c = connect(tmp_path / "t.db")
    importer.import_run(c, lock_run(tmp_path / "in"))
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES('CVE-D', 1, 0.4)")
    c.commit()
    calls = []

    def boom(conn, sid):
        calls.append(sid)
        raise RuntimeError("fix plan broke")
    monkeypatch.setattr(fixplan, "build", boom)
    subject, text, html = mailer.build_digest(c, "1970-01-01T00:00:00+00:00", "https://s.test")
    assert "new urgent" in subject and "Top fixes" not in text and "see Fix plan" not in html
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append(to))
    s = Settings(db_path=tmp_path / "t.db", inbox=tmp_path, secret_key="k" * 40, ai_url="",
                 mail_to=("a@x.test", "b@x.test"))
    calls.clear()
    mailer.send_digest(c, s)
    assert sent == [["a@x.test"], ["b@x.test"]]
    assert calls == [1]                                  # built once per server, not per recipient
    c.close()


def test_short_pre_releases():
    k = fixplan.version_key
    assert k("1.0a1") < k("1.0b2") < k("1.0rc1") < k("1.0") < k("1.0.1")      # PEP 440
    assert k("3.0.0-M1") < k("3.0.0") and k("3.0-M2") > k("3.0-M1")              # Maven milestones
    assert k("1.1.1a") > k("1.1.1") and k("1.1.1w") > k("1.1.1a")                # openssl letters stay later
    assert k("2.4-1+b1") > k("2.4-1")                                            # Debian binNMU too
    assert fixplan.smallest_clearing({"1.0a1", "1.0"}) == ("1.0", [])


def test_same_package_twice_in_a_target():
    pk = [{"pkg": "lodash", "to": "4.17.21"}, {"pkg": "lodash", "to": "4.17.21"}]
    assert fixplan.action("image", "app:1", pk) == "Update image app:1 (lodash (2 installs))"
    assert fixplan.action("lockfile", "/x/package-lock.json", pk) == "npm update lodash (2 installs) in /x/package-lock.json"
    assert fixplan.action("os", "host", pk) == "Upgrade lodash (2 installs) on the host"
    assert fixplan.action("image", "app:1", pk[:1] + [{"pkg": "zlib", "to": ""}]) == "Update image app:1 (2 packages)"


def test_blank_fixed_is_no_fix(tmp_path):
    c = connect(tmp_path / "t.db")
    importer.import_run(c, write_run(tmp_path / "in", "r1", {"nginx:1.2": [
        vuln("CVE-E", pkg="openssl", installed="3.0.1", fixed=" , ,")]}))
    assert c.execute("SELECT fixed FROM findings").fetchone()[0] == ""        # /findings?fix=1 agrees
    plan = fixplan.build(c, 1)
    assert plan["cleared"] == 0 and plan["nofix_findings"] == 1
    c.close()


def test_status_lists_feeds(web):  # noqa: F811
    tc, s = web
    make_owner(s.db_path, "bob")
    c = connect(s.db_path)
    t = lambda h: (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=h)).isoformat(timespec="seconds")  # noqa: E731
    c.execute("INSERT INTO feed_state(name, url, fetched_at, ok, rows, ok_at) VALUES('nuclei', 'u', ?, 1, 321, ?)",
              (t(3), t(3)))
    c.execute("INSERT INTO feed_state(name, url, fetched_at, ok, error, rows, ok_at)"
              " VALUES('endoflife', 'u', ?, 0, 'HTTP 503 <b>', 9500, ?)", (t(1), t(60)))
    c.commit()
    rows = {r["label"]: r for r in status.feed_rows(c, dt.datetime.now(dt.timezone.utc))}
    c.close()
    assert rows["Feed nuclei"]["stale"] is False and "321 rows" in rows["Feed nuclei"]["note"]
    assert rows["Feed endoflife"]["stale"] is True and rows["Feed endoflife"]["failed"] is True
    assert "failed: HTTP 503" in rows["Feed endoflife"]["note"]
    login(tc, "bob")
    page = tc.get("/admin/status").text
    assert "Feed nuclei" in page and "Feed endoflife" in page and "HTTP 503 &lt;b&gt;" in page
    assert page.index("KEV / EPSS") < page.index("Feed endoflife")


# ---------- ui-redesign B5: stable remedy id, effort, one remedy with its CVEs ----------

def test_rid_stable_and_per_server():
    import re
    assert fixplan.rid(1, "image", "nginx:1.25") == fixplan.rid(1, "image", "nginx:1.25")
    assert fixplan.rid(1, "image", "nginx:1.25") != fixplan.rid(2, "image", "nginx:1.25")
    assert fixplan.rid(1, "image", "nginx:1.25") != fixplan.rid(1, "lockfile", "nginx:1.25")
    assert re.fullmatch(r"[0-9a-f]{12}", fixplan.rid(1, "kernel", "linux"))


def test_effort_levels():
    assert fixplan.effort([{"installed": "1.25.3", "to": "1.27.1"}]) == "minor"
    assert fixplan.effort([{"installed": "1.25.3", "to": "1.25.4"}]) == "patch"
    assert fixplan.effort([{"installed": "1.25.3", "to": "2.0"}, {"installed": "3.0.1", "to": "3.0.2"}]) == "major"
    assert fixplan.effort([{"installed": "1:1.2", "to": "2:1.2"}]) == "major"            # epoch
    assert fixplan.effort([{"installed": "1.2-3", "to": "1.2-4"}]) == "patch"            # Debian revision
    assert fixplan.effort([{"installed": "abc", "to": ""}]) == ""
    assert fixplan.effort([]) == ""


def test_build_gives_rid_and_effort(tmp_path):
    c = connect(tmp_path / "t.db")
    importer.import_run(c, lock_run(tmp_path / "in"))
    for r in fixplan.build(c, 1)["remedies"]:
        assert r["rid"] == fixplan.rid(1, r["kind"], r["target"]) and r["effort"] in ("major", "minor", "patch", "")
    c.close()


def test_get_lists_cves_and_respects_scope(tmp_path):
    from tests.roles_fixture import roles_app
    app, s, c = roles_app(tmp_path)
    r0 = fixplan.build(c, 1)["remedies"][0]
    got = fixplan.get(c, 1, r0["rid"])
    assert got["tid"] == r0["tid"] and got["action"] == r0["action"]
    assert got["cves"] and got["cves"][0]["priority"] == min(x["priority"] for x in got["cves"])
    assert {"vuln_id", "priority", "kev", "epss", "pkg", "installed", "to"} <= set(got["cves"][0])
    assert fixplan.get(c, 1, r0["rid"], tids=[-1]) is None          # outside the user's scope
    assert fixplan.get(c, 1, r0["rid"], tids=[r0["tid"]])["tid"] == r0["tid"]
    assert fixplan.get(c, 2, r0["rid"]) is None                      # another server
    assert fixplan.get(c, 1, "0" * 12) is None


def test_get_leaves_out_cves_without_a_fix(tmp_path):
    c = connect(tmp_path / "t.db")
    importer.import_run(c, lock_run(tmp_path / "in"))
    plan = fixplan.build(c, 1)
    nofix = {g["tid"] for g in plan["nofix"]}
    for r in plan["remedies"]:
        got = fixplan.get(c, 1, r["rid"])
        assert len({x["vuln_id"] for x in got["cves"]}) == r["cves"]
        if r["tid"] in nofix:
            assert "zlib" not in {x["pkg"] for x in got["cves"]}
    c.close()


def test_rid_survives_rescan(tmp_path):
    c = connect(tmp_path / "t.db")
    importer.import_run(c, lock_run(tmp_path / "in", "r1"))
    before = {r["rid"] for r in fixplan.build(c, 1)["remedies"]}
    importer.import_run(c, lock_run(tmp_path / "in", "r2"))
    assert {r["rid"] for r in fixplan.build(c, 1)["remedies"]} == before and before
    c.close()


# ---------- ui-redesign B6: Fix plan cards ----------

def test_fixplan_cards_link_to_detail(tmp_path):
    from tests.roles_fixture import as_user, roles_app
    app, _, c = roles_app(tmp_path)
    html = as_user(app, "own").get("/s/redwood-staging/fixplan").text
    rid = fixplan.build(c, 1)["remedies"][0]["rid"]
    assert 'class="fx-fix' in html and f'href="/s/redwood-staging/fixplan/{rid}"' in html
    assert 'href="/s/redwood-staging/project/alpha"' in html and "<table" in html     # nofix table stays


def test_fixplan_cards_scoped_for_viewer(tmp_path):
    from tests.roles_fixture import as_user, roles_app
    app, _, c = roles_app(tmp_path)
    html = as_user(app, "vv").get("/s/redwood-staging/fixplan?all=1").text
    beta = fixplan.rid(1, "image", "beta-php")
    assert "beta" not in html and beta not in html and fixplan.rid(1, "image", "alpha-php") in html


# ---------- ui-redesign B7: a page per remedy ----------

def _rid_of(c, target_name):
    t = c.execute("SELECT kind, name FROM targets WHERE server_id = 1 AND name = ?", (target_name,)).fetchone()
    return fixplan.rid(1, t["kind"], t["name"])


def test_fixplan_detail_ok(tmp_path):
    from tests.roles_fixture import as_user, roles_app
    app, _, c = roles_app(tmp_path)
    html = as_user(app, "own").get(f"/s/redwood-staging/fixplan/{_rid_of(c, 'alpha-php')}").text
    assert ">Fix plan</a>" in html and "/s/redwood-staging/vuln/" in html and "alpha-php" in html
    assert "/s/redwood-staging/update?pkg=pkg-a" in html and "/s/redwood-staging/findings?target=" in html
    assert 'href="/s/redwood-staging/project/alpha"' in html


def test_fixplan_detail_404_outside_scope(tmp_path):
    from tests.roles_fixture import as_user, roles_app
    app, _, c = roles_app(tmp_path)
    assert as_user(app, "vv").get(f"/s/redwood-staging/fixplan/{_rid_of(c, 'beta-php')}").status_code == 404
    own = as_user(app, "own")
    assert own.get("/s/redwood-staging/fixplan/000000000000").status_code == 404
    assert own.get(f"/s/meridian/fixplan/{_rid_of(c, 'alpha-php')}").status_code == 404     # other server
    assert as_user(app, "out").get(f"/s/redwood-staging/fixplan/{_rid_of(c, 'alpha-php')}").status_code == 404


def test_fixplan_detail_buttons_by_role(tmp_path):
    from tests.roles_fixture import as_user, roles_app
    app, _, c = roles_app(tmp_path)
    path = f"/s/redwood-staging/fixplan/{_rid_of(c, 'alpha-php')}"
    mm = as_user(app, "mm").get(path).text
    assert 'value="update_container"' in mm and 'action="/s/redwood-staging/actions/propose"' in mm
    assert 'name="csrf"' in mm and "Mails go to" in mm
    assert 'value="update_container"' not in as_user(app, "vv").get(path).text
    assert "Mails go to" not in as_user(app, "dd").get(path).text   # dd lacks "members"
