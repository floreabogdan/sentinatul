"""Fixes from the roles-core review: each test asserts the leak or the wrong grant found there is gone."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

from sentinel import access, ai, hostaudit, insights, mailer
from sentinel.config import SUPERADMIN_EMAIL
from sentinel.db import LEGACY_NOTE_HASH, connect, now
from tests.roles_fixture import A_CVE, B_CVE, M_CVE, as_user, make_roles_db, roles_app, user
from tests.test_roles_admin import post

OLD_TEXT = "Fix beta-php first, its site beta.example is public."


def _note(c, key, text, input_hash, done_at=None):
    c.execute("INSERT INTO ai_notes(key, kind, status, text, input_hash, done_at, requested_at)"
              " VALUES(?, ?, 'done', ?, ?, ?, ?)", (key, key.split(":")[0], text, input_hash, done_at or now(), now()))
    c.commit()


# ---------------------------------------------------------------- I1 legacy vuln notes

def test_legacy_vuln_note_hidden_from_limited_users(tmp_path):
    """A vuln note written with the old prompt named targets and projects of redwood-staging: only someone
    who sees all of redwood-staging reads it until it is rewritten (on visit, or by the planner)."""
    app, s, c = roles_app(tmp_path, ai_url="http://127.0.0.1:9")
    _note(c, f"vuln:{A_CVE}", OLD_TEXT, LEGACY_NOTE_HASH)
    for name in ("vv", "vs"):
        tc = as_user(app, name)
        assert "beta-php" not in tc.get(f"/vuln/{A_CVE}").text
        r = tc.get(f"/ai/note?key=vuln:{A_CVE}")
        assert r.status_code == 200 and "beta-php" not in r.text
    # the viewer's visit queued the rewrite; the old text stays in the row (hidden) while it waits
    n = ai.note(c, f"vuln:{A_CVE}")
    assert n["status"] == "pending" and n["text"] == OLD_TEXT
    for name in ("mm", "dd", "own"):                # they see every project of redwood-staging
        assert "beta-php" in as_user(app, name).get(f"/ai/note?key=vuln:{A_CVE}").text


def test_old_prompt_note_is_stale_not_restamped(tmp_path):
    """The re-stamp is gone: a note whose input no longer matches today's prompt is stale, and the
    planner rewrites it at refresh priority (last in line), a few at a time."""
    s, c = make_roles_db(tmp_path, ai_url="http://127.0.0.1:9")
    _note(c, f"vuln:{A_CVE}", OLD_TEXT, "0123456789abcdef", done_at="2026-01-01T00:00:00+00:00")
    assert ai.stale(c, s, ai.note(c, f"vuln:{A_CVE}"))
    assert ai.note(c, f"vuln:{A_CVE}")["input_hash"] == "0123456789abcdef"
    import datetime as dt
    ai.plan(c, s, at=dt.datetime(2026, 11, 27, 1, 0, tzinfo=dt.timezone.utc))   # 03:00 Bucharest: night window
    n = ai.note(c, f"vuln:{A_CVE}")
    assert n["status"] == "pending" and n["prio"] == ai.PRIO_REFRESH
    assert not hasattr(ai, "_vuln_prompt_v1")


def test_roles_migration_marks_vuln_notes_legacy(tmp_path):
    """Notes already re-stamped on prod carry today's hash but the old text: the roles migration marks
    every written vuln and update note legacy, once; other notes keep their hash."""
    s, c = make_roles_db(tmp_path)
    _note(c, f"vuln:{A_CVE}", OLD_TEXT, ai._hash(ai.vuln_prompt(c, A_CVE)))
    _note(c, "update:pkg-a", "fine", "x")
    _note(c, "update:redwood-staging:pkg-b", OLD_TEXT, "y")          # old per-server key
    _note(c, "host:checks", "fine", "z")
    c.execute("DROP TABLE user_projects")
    c.execute("DROP TABLE server_members")
    c.commit()
    c.close()
    c = connect(s.db_path)
    assert ai.note(c, f"vuln:{A_CVE}")["input_hash"] == LEGACY_NOTE_HASH
    assert ai.note(c, "update:pkg-a")["input_hash"] == LEGACY_NOTE_HASH
    assert ai.note(c, "update:redwood-staging:pkg-b")["input_hash"] == LEGACY_NOTE_HASH
    assert ai.note(c, "host:checks")["input_hash"] == "z"
    c.execute("UPDATE ai_notes SET input_hash = 'new' WHERE key = ?", (f"vuln:{A_CVE}",))
    c.commit()
    c.close()
    c = connect(s.db_path)                          # second start: nothing marked again
    assert ai.note(c, f"vuln:{A_CVE}")["input_hash"] == "new"


def test_legacy_update_note_hidden_from_limited_users(tmp_path):
    """Update notes are shared like vuln notes: a legacy one (marked by the migration) and an old
    per-server 'update:<slug>:<pkg>' one are hidden from who does not see all of redwood-staging, on the
    package page and from the polling endpoint; who sees all still reads them."""
    app, s, c = roles_app(tmp_path, ai_url="http://127.0.0.1:9")
    _note(c, "update:pkg-a", OLD_TEXT, LEGACY_NOTE_HASH)
    old_key = "update:redwood-staging:pkg-a"
    _note(c, old_key, OLD_TEXT, "0123456789abcdef")
    assert ai.hidden(c, s, ai.note(c, "update:pkg-a")) and ai.hidden(c, s, ai.note(c, old_key))
    for name in ("vv", "vs"):
        tc = as_user(app, name)
        r = tc.get("/update?pkg=pkg-a")
        assert r.status_code == 200 and "beta-php" not in r.text
        r = tc.get("/ai/note?key=update:pkg-a")
        assert r.status_code == 200 and "beta-php" not in r.text
    for name in ("mm", "dd", "own"):                # they see every project of redwood-staging
        tc = as_user(app, name)
        assert "beta-php" in tc.get("/update?pkg=pkg-a").text
        assert "beta-php" in tc.get("/ai/note?key=update:pkg-a").text


# ---------------------------------------------------------------- I2 audit text

def test_member_audit_describes_only_the_changed_server(tmp_path):
    """mm manages redwood-staging only: the audit row of his change must not tell him out's role on meridian."""
    app, s, c = roles_app(tmp_path)
    out = user(c, "out")
    access.set_member(c, out["id"], 1, "viewer", "test")
    tc = as_user(app, "mm")
    assert post(tc, f"/admin/users/{out['id']}/member", server_id=1, role="developer").status_code == 303
    assert post(tc, f"/admin/users/{out['id']}/projects", server_id=1, items="alpha").status_code == 303
    rows = [r[0] for r in c.execute("SELECT detail FROM audit WHERE action IN ('member set', 'projects assigned')")]
    assert len(rows) == 2 and not any("meridian" in r for r in rows), rows
    assert "redwood-staging: developer [alpha]" in rows[1]
    assert "meridian" not in tc.get("/audit").text


# ---------------------------------------------------------------- I3 digest totals

def test_digest_totals_for_a_viewer_are_his_projects(tmp_path):
    """The alpha-only viewer's digest counts and scores alpha, not the whole server."""
    s, c = make_roles_db(tmp_path)
    access.set_scopes(c, user(c, "vv")["id"], 1, {"*"})
    c.commit()
    rec = dict(mailer.recipients(c, s, None))
    assert rec["vv@redwood.example"] == {"alpha"}
    subject, text, html = mailer.build_digest(c, "1970-01-01", s.base_url, rec["vv@redwood.example"])
    snap = insights.snapshot(c, 1)
    mine = snap.restrict(access.view_scope(c, user(c, "vv"), {"id": 1}))
    assert mine.total.counts != snap.total.counts             # the fixture really differs
    assert f"Open now: P1 {mine.total.counts[1]}, P2 {mine.total.counts[2]}" in text
    assert f"Risk score {mine.total.score}." in text
    assert B_CVE not in text and B_CVE not in html and "beta" not in html.lower()
    full = mailer.build_digest(c, "1970-01-01", s.base_url, None)          # everything (e.g. SENTINEL_MAIL_TO)
    assert f"Open now: P1 {snap.total.counts[1]}" in full[1]


# ---------------------------------------------------------------- I4 roles-check gains / losses

CHECK = Path(__file__).resolve().parent.parent / "deploy" / "roles-check.py"


def _pre_roles_db(tmp_path):
    """A pre-roles DB: alix owner, bob admin, ana viewer on redwood-staging, cli viewer on meridian only."""
    s, c = make_roles_db(tmp_path)
    c.execute("DROP TABLE user_projects")
    c.execute("DROP TABLE server_members")
    c.execute("DELETE FROM users")
    for uid, name, role, email in ((1, "alix", "admin", SUPERADMIN_EMAIL), (2, "bob", "admin", "bob@redwood.example"),
                                   (3, "ana", "viewer", "ana@redwood.example"), (4, "cli", "viewer", "cli@x.ro")):
        c.execute("INSERT INTO users(id, username, pw_hash, role, email) VALUES(?, ?, 'x', ?, ?)", (uid, name, role, email))
    c.executemany("INSERT INTO user_servers(user_id, server_id) VALUES(?, ?)", [(3, 1), (4, 2)])
    c.commit()
    c.close()
    return Path(s.db_path)


def _check(db, *extra):
    r = subprocess.run([sys.executable, str(CHECK), str(db), "--mail-to", "ops@x.ro", *extra],
                       capture_output=True, text=True, timeout=120)
    return r.returncode, json.loads(r.stdout), r.stderr


def test_roles_check_reports_gains_and_losses(tmp_path):
    src = _pre_roles_db(tmp_path)
    db = tmp_path / "copy.db"
    shutil.copy(src, db)
    code, rep, err = _check(db)
    assert code == 1 and "cli gains redwood-staging" in err and "--accept-gains" in err
    u = rep["users"]
    assert u["cli"]["gained"] == {"redwood-staging": "developer"} and u["cli"]["lost"] == ["meridian"]
    assert u["bob"]["gained"] == {} and u["bob"]["lost"] == ["meridian"]
    assert u["ana"]["gained"] == {} and u["ana"]["lost"] == [] and u["alix"]["lost"] == []
    assert rep["gains"] == [{"user": "cli", "server": "redwood-staging", "role": "developer"}]
    db2 = tmp_path / "copy2.db"
    shutil.copy(src, db2)
    code, rep, err = _check(db2, "--accept-gains")
    assert code == 0 and rep["migrated"] is True and rep["gains"]


# ---------------------------------------------------------------- minors

def test_vuln_page_of_a_cve_only_on_other_servers_is_404(tmp_path):
    """M_CVE exists only on meridian: a member of redwood-staging alone must not read its title there."""
    app, s, c = roles_app(tmp_path)
    for name in ("dn", "mm", "vv"):
        r = as_user(app, name).get(f"/vuln/{M_CVE}")
        assert r.status_code == 404, name
    assert as_user(app, "own").get(f"/vuln/{M_CVE}").status_code == 200   # sees meridian: title + "not here"


def test_ip_dossier_events_are_project_scoped(tmp_path):
    """vh sees the host only: an event of project beta naming the IP stays out of his IP page."""
    app, s, c = roles_app(tmp_path)
    for title, scope in (("beta-secret-site hit by 203.0.113.7", "beta"), ("ssh probe from 203.0.113.7", None)):
        c.execute("INSERT INTO events(ts, source, kind, severity, title, detail, server_id, scope)"
                  " VALUES(?, 'web', 'test', 'high', ?, '', 1, ?)", (now(), title, scope))
    c.commit()
    page = as_user(app, "vh").get("/ip/203.0.113.7").text
    assert "beta-secret-site" not in page and "ssh probe from" in page
    assert "beta-secret-site" in as_user(app, "mm").get("/ip/203.0.113.7").text


def _invite(tc, name, roles):
    assert post(tc, "/admin/users/invite", username=name, email=f"{name}@x.ro", roles=roles).status_code in (200, 303)


def test_invite_sets_old_admin_column_only_for_every_server_manager(tmp_path):
    """invites.role / users.role are read by the pre-roles code after a rollback: 'admin' there means
    every server with every right, so only an invite that is manager on every enabled server gets it."""
    app, s, c = roles_app(tmp_path)
    _invite(as_user(app, "mm"), "newmgr", ["1:manager"])
    own = as_user(app, "own")
    _invite(own, "onemgr", ["1:manager", "2:viewer"])
    _invite(own, "allmgr", ["1:manager", "2:manager"])
    got = dict(c.execute("SELECT username, role FROM invites"))
    assert got == {"newmgr": "viewer", "onemgr": "viewer", "allmgr": "admin"}


def test_manager_sees_only_his_servers_in_pending_invites(tmp_path):
    """An invite to redwood-staging and meridian shows to mm (redwood-staging) without the meridian grant."""
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    _invite(own, "both", ["1:viewer", "2:developer"])
    mm = as_user(app, "mm")
    page = mm.get("/admin/users").text
    assert "both" in page
    meridian = c.execute("SELECT name FROM servers WHERE id = 2").fetchone()[0]
    assert "redwood-staging · viewer" in page and meridian not in page
    assert f"{meridian} · developer" in own.get("/admin/users").text


def test_key_notes_are_per_server(tmp_path):
    """A manager's note on a key of his server must not show on another server with the same key."""
    s, c = make_roles_db(tmp_path)
    data = {"ssh_keys": [{"user": "dev", "fingerprint": "SHA256:same", "type": "ed25519", "comment": "x"}]}
    hostaudit.set_note(c, "SHA256:same", "meridian client laptop", "out", server_id=2)
    assert hostaudit.keys(data, c, 2)[0]["note"]["note"] == "meridian client laptop"
    assert not hostaudit.keys(data, c, 1)[0].get("note")
    hostaudit.set_note(c, "SHA256:same", "", "out", server_id=2)
    assert not hostaudit.keys(data, c, 2)[0].get("note")


def test_roles_migration_copies_key_notes_where_the_key_is(tmp_path):
    """Old notes (one per fingerprint, shown everywhere) go to every server that has the key, else local."""
    s, c = make_roles_db(tmp_path)
    c.execute("DROP TABLE user_projects")
    c.execute("DROP TABLE server_members")
    c.execute("DELETE FROM server_key_notes")
    c.executemany("INSERT INTO key_notes(fingerprint, note, updated_by, updated_at) VALUES(?, ?, 'alix', '2026-01-01')",
                  [("SHA256:both", "deploy key"), ("SHA256:gone", "old laptop")])
    c.executemany("INSERT INTO ssh_keys(server_id, fingerprint, user, first_seen) VALUES(?, ?, 'dev', '')",
                  [(1, "SHA256:both"), (2, "SHA256:both")])
    c.commit()
    c.close()
    c = connect(s.db_path)
    got = {(r[0], r[1]): r[2] for r in c.execute("SELECT server_id, fingerprint, note FROM server_key_notes")}
    assert got == {(1, "SHA256:both"): "deploy key", (2, "SHA256:both"): "deploy key", (1, "SHA256:gone"): "old laptop"}


def test_is_manager_anywhere_matches_managed_servers(tmp_path):
    """One rule for the Users menu, the user-admin pages and the AI quota: the owner, or a manager of a
    server he can see (a manager role on a disabled server gives nothing)."""
    s, c = make_roles_db(tmp_path)
    assert access.is_manager_anywhere(c, user(c, "own")) and ai.quota(c, user(c, "own")) is None
    assert access.is_manager_anywhere(c, user(c, "mm")) and ai.quota(c, user(c, "mm")) is None
    out = user(c, "out")
    access.set_member(c, out["id"], 2, "manager", "test")
    assert access.is_manager_anywhere(c, out) and ai.quota(c, out) is None
    c.execute("UPDATE servers SET enabled = 0 WHERE id = 2")
    c.commit()
    assert not access.managed_servers(c, out)
    assert not access.is_manager_anywhere(c, out) and ai.quota(c, out) == ai.QUOTA_LIMIT
    assert not access.is_manager_anywhere(c, user(c, "dd")) and not access.is_manager_anywhere(c, None)
