"""coverage (ideas-sentinelone U7/U8): what was scanned ("never looked" is not "clean") and which probes need
attention (silent, stale, no root audit, old version)."""
from __future__ import annotations

import datetime as dt
import json

import pytest
from fastapi.testclient import TestClient

from sentinel import access, auth, coverage, hostaudit, importer, insights, servers
from sentinel.db import LOCAL_SERVER, connect
from tests.test_phase23 import settings_for, write_audit
from tests.test_probe_updates import add_release
from tests.test_sentinel import login, member, write_infra_run

NOW = dt.datetime(2026, 11, 25, 12, 0, tzinfo=dt.timezone.utc)


def iso(delta: dt.timedelta) -> str:
    return (NOW - delta).isoformat(timespec="seconds")


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))
    c.commit()
    hostaudit._cache.clear()
    insights._cache.clear()             # keyed by server id + run ids: the same in every fresh test DB
    yield s, c
    c.close()


def items(s, c, sid=LOCAL_SERVER, now=NOW):
    return {i.key: i for i in coverage.of_server(c, s, servers.get(c, sid), now=now)}


def test_never_scanned_is_not_clean(env):
    s, c = env
    got = coverage.of_server(c, s, servers.get(c, LOCAL_SERVER), now=NOW)
    assert [(i.key, i.state, i.value) for i in got] == [("scan", "none", "not scanned yet")]
    assert coverage.summary(got) == "none"


def test_coverage_counts_images_and_projects(env, tmp_path):
    s, c = env
    importer.import_run(c, write_infra_run(tmp_path / "inbox"))
    got = items(s, c)
    # the infra run scans shop-php but not the running nginxproxy/nginx-proxy image; no host target
    assert (got["images"].state, got["images"].value) == ("partial", "1/2")
    assert "nginxproxy/nginx-proxy" in got["images"].hint
    assert (got["lockfiles"].state, got["lockfiles"].value) == ("ok", "1/1 projects")
    assert got["packages"].state == "none"
    assert got["audit"].state == "none" and "sentinel-audit.timer" in got["audit"].hint
    assert "lynis" not in got                         # no audit: nothing to say about Lynis yet


def test_project_without_lockfile_shows_not_scanned(env, tmp_path):
    s, c = env
    d = write_infra_run(tmp_path / "inbox")
    meta = json.loads((d / "meta.json").read_text())
    meta["projects"].append({"name": "blog", "path": "/var/www/docker/blog", "lockfiles": []})
    (d / "meta.json").write_text(json.dumps(meta))
    importer.import_run(c, d)
    got = items(s, c)["lockfiles"]
    assert (got.state, got.value) == ("partial", "1/2 projects") and "blog" in got.hint


def test_root_audit_and_lynis(env, tmp_path):
    s, c = env
    importer.import_run(c, write_infra_run(tmp_path / "inbox"))
    write_audit(s, {"collected_at": iso(dt.timedelta(hours=1)), "as_root": True,
                    "lynis": {"hardening_index": 71}})
    got = items(s, c)
    assert got["audit"].state == "ok" and got["lynis"].state == "ok"
    hostaudit._cache.clear()
    insights._cache.clear()             # keyed by server id + run ids: the same in every fresh test DB
    write_audit(s, {"collected_at": iso(dt.timedelta(hours=5)), "as_root": False})
    got = items(s, c)
    assert (got["audit"].state, got["audit"].value) == ("partial", "not root")
    assert got["lynis"].state == "none" and "/opt/lynis" in got["lynis"].hint


def test_sees_all_only_full_scope():
    assert coverage.sees_all(access.FULL)
    assert not coverage.sees_all(access.NOTHING)
    assert not coverage.sees_all(access.Scope(None, True, frozenset({"shop"})))
    assert not coverage.sees_all(access.Scope(frozenset({1}), True, None))


# ---------- needs attention ----------
IPS = iter(f"45.148.10.{n}" for n in range(10, 250))


def probe(c, slug, **cols):
    sid, _ = servers.add(c, slug, slug, next(IPS), 22, by=None)
    if cols:
        c.execute(f"UPDATE servers SET {', '.join(f'{k} = ?' for k in cols)} WHERE id = ?", (*cols.values(), sid))
        c.commit()
    return sid


def test_reasons_of_each_kind(env):
    s, c = env
    fresh = dict(last_upload_at=iso(dt.timedelta(minutes=10)), last_inventory_at=iso(dt.timedelta(hours=2)))
    silent = probe(c, "silent")
    stale = probe(c, "stale", last_upload_at=iso(dt.timedelta(hours=5)), last_inventory_at=iso(dt.timedelta(hours=2)))
    good = probe(c, "good", **fresh)
    audit = hostaudit.audit_dir(s, servers.get(c, good))
    audit.mkdir(parents=True)
    (audit / "audit.json").write_text(json.dumps({"collected_at": iso(dt.timedelta(minutes=10)), "as_root": True}))
    noroot = probe(c, "noroot", **fresh)
    old = probe(c, "old", **fresh, probe_info=json.dumps({"release_seq": 1}))
    for sid in (good, old):
        d = hostaudit.audit_dir(s, servers.get(c, sid))
        d.mkdir(parents=True, exist_ok=True)
        (d / "audit.json").write_text(json.dumps({"collected_at": iso(dt.timedelta(minutes=10)), "as_root": True}))
    reasons = {sid: coverage.reasons_of(c, s, servers.get(c, sid), NOW, latest_seq=3)
               for sid in (silent, stale, good, noroot, old, LOCAL_SERVER)}
    assert reasons[silent] == ["silent"]
    assert reasons[stale] == ["stale", "no-root-audit"]
    assert reasons[good] == []
    assert reasons[noroot] == ["no-root-audit"]
    assert reasons[old] == ["old-version"]
    assert reasons[LOCAL_SERVER] == []                # the old collector has no probe to watch


def test_attention_skips_paused_and_hosts_not_seen(env):
    s, c = env
    silent = probe(c, "silent")
    paused = probe(c, "paused")
    c.execute("UPDATE servers SET probe_command = 'pause', probe_info = ? WHERE id = ?",
              (json.dumps({"state": "paused"}), paused))
    c.commit()
    assert servers.health(servers.get(c, paused), NOW)["paused"]
    visible = [servers.get(c, i) for i in (silent, paused)]
    full = {silent: access.FULL, paused: access.FULL}
    got = coverage.attention(c, s, visible, full, NOW)
    assert [(a["key"], [x["slug"] for x in a["servers"]]) for a in got] == [("silent", ["silent"])]
    projects_only = {silent: access.Scope(None, False, frozenset({"shop"}))}
    assert coverage.attention(c, s, visible, projects_only, NOW) == []


# ---------- pages ----------
@pytest.fixture
def web(tmp_path):
    s = settings_for(tmp_path)
    from sentinel.web import create_app
    app = create_app(s)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))
    auth.create_user(c, "dev", "a-long-enough-password", "viewer")
    c.commit()
    importer.import_run(c, write_infra_run(tmp_path / "inbox"))
    probe(c, "quiet-one")
    hostaudit._cache.clear()
    insights._cache.clear()             # keyed by server id + run ids: the same in every fresh test DB
    yield TestClient(app), s, c
    c.close()


def test_fleet_shows_attention_and_coverage_to_owner(web):
    tc, s, c = web
    login(tc)
    page = tc.get("/fleet").text                                       # Fleet is the home page (ui-redesign)
    assert "Probes that need attention" in page and 'href="/fleet?attention=silent"' in page
    assert "lockfiles <b>1/1 projects</b>" in page and "images <b>1/2</b>" in page
    assert 'href="/s/redwood-staging/targets"' in page and 'href="/s/quiet-one/settings/probe"' in page     # the fix: the probe settings
    only = tc.get("/fleet?attention=silent").text
    assert "Probes: silent" in only and "quiet-one" in only
    main = only[only.index('id="servers"'):only.index('Stale data uses')]
    assert 'href="/s/redwood-staging/"' not in main                # the filter keeps only the silent probe
    assert '<a class="nm" href="/s/quiet-one/"' in main
    both = tc.get("/fleet?attention=1").text                           # ui-redesign's own filter is untouched
    assert "Servers that need attention" in both and "Showing only" not in both


def test_project_member_sees_no_coverage_nor_attention(web):
    tc, s, c = web
    sid = c.execute("SELECT id FROM servers WHERE slug = 'quiet-one'").fetchone()[0]
    member(c, "dev", LOCAL_SERVER, role="viewer", items=["shop"])         # projects only, no host
    member(c, "dev", sid, role="viewer", items=["shop"])
    login(tc, "dev")
    page = tc.get("/fleet").text
    assert "Probes that need attention" not in page and "projects ⚠" not in page and "1/1 projects" not in page
    home = tc.get("/s/redwood-staging/").text
    assert "Security overview" in home and 'class="covline"' not in home


def test_dashboard_coverage_for_owner(web):
    tc, s, c = web
    login(tc)
    home = tc.get("/s/redwood-staging/").text
    assert 'class="covline"' in home and "images <b>1/2</b>" in home
    assert 'href="/s/redwood-staging/targets"' in home
