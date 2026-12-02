"""Multi-server part 2: per-user server access, projects per server (= mail list), My projects."""
import json
import re

import pytest
from fastapi.testclient import TestClient

from sentinel.config import SUPERADMIN_EMAIL
from sentinel import access, auth, hostaudit, importer, insights, mailer, servers
from sentinel.db import connect
from tests.test_phase23 import settings_for
from tests.test_sentinel import csrf, login, member, vuln, write_run

SERVERS = ((1, "redwood-staging", "shop", "CVE-2026-1111"),
           (2, "meridian", "secret", "CVE-2026-2222"),
           (3, "birch", "zzbirchproj", "CVE-2026-3333"))


def project_run(inbox, slug, project, cve):
    d = write_run(inbox, f"r-{slug}", {f"{project}-php": [vuln(cve, sev="CRITICAL")]})
    meta = json.loads((d / "meta.json").read_text())
    meta.update(schema=2, projects=[{"name": project, "path": f"/var/www/docker/{project}", "lockfiles": []}],
                containers=[{"name": f"{project}-php", "image": f"{project}-php", "project": project,
                             "status": "Up", "workdir": f"/var/www/docker/{project}", "ports": ""}])
    if slug != "redwood-staging":
        meta["server"] = slug
    (d / "meta.json").write_text(json.dumps(meta))
    return d


def uid_of(c, name):
    return c.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()[0]


@pytest.fixture
def web(tmp_path):
    s = settings_for(tmp_path, ai_url="http://ai.local", smtp_host="smtp", smtp_from="a@b.c",
                     mail_to=("ops@redwood.example",))
    c = connect(s.db_path)
    auth.create_user(c, "bob", "a-long-enough-password", "admin")
    auth.create_user(c, "ana", "a-long-enough-password", "viewer", server_ids=(1,))
    access.set_projects(c, c.execute("SELECT id FROM users WHERE username = 'ana'").fetchone()[0], 1, {"*"}, "test")   # roles: all projects, as before
    auth.create_user(c, "dan", "a-long-enough-password", "viewer", server_ids=(1,))
    access.set_projects(c, c.execute("SELECT id FROM users WHERE username = 'dan'").fetchone()[0], 1, {"*"}, "test")   # roles: all projects, as before
    c.execute("UPDATE users SET email = username || '@redwood.example'")
    for sid, slug, _, _ in SERVERS[1:]:
        c.execute("INSERT INTO servers(id, slug, name, expected_ports, enabled) VALUES(?, ?, ?, '80,443', 1)",
                  (sid, slug, slug.upper()))
        member(c, "bob", sid)
    c.commit()
    insights._cache.clear()
    hostaudit._cache.clear()
    for sid, slug, project, cve in SERVERS:
        inbox = tmp_path / "in" if sid == 1 else tmp_path / "in" / slug
        importer.import_run(c, project_run(inbox, slug, project, cve))
    ana = uid_of(c, "ana")
    access.set_member(c, ana, 2, "viewer", "test")      # ana: redwood-staging + meridian, not birch
    access.set_scopes(c, ana, 2, {"secret"})
    access.set_scopes(c, ana, 1, {"shop"})
    access.set_projects(c, ana, 2, {"secret", "server"}, "test")   # roles: her projects (each server has one)
    access.set_projects(c, ana, 1, {"shop", "server"}, "test")     # and the host pages, as before
    c.commit()
    c.close()
    from sentinel.web import create_app
    return TestClient(create_app(s)), s


def test_viewer_with_two_servers_sees_both_and_nothing_else(web):
    tc, s = web
    c = connect(s.db_path)
    ana = c.execute("SELECT * FROM users WHERE username = 'ana'").fetchone()
    dan = c.execute("SELECT * FROM users WHERE username = 'dan'").fetchone()
    assert [r["slug"] for r in servers.visible(c, ana)] == ["redwood-staging", "meridian"]
    assert [r["slug"] for r in servers.visible(c, dan)] == ["redwood-staging"]
    servers.set_enabled(c, 2, False)                       # a disabled server disappears for viewers too
    assert [r["slug"] for r in servers.visible(c, ana)] == ["redwood-staging"]
    servers.set_enabled(c, 2, True)
    c.close()

    login(tc, "ana")
    page = tc.get("/findings?server=meridian").text
    assert "CVE-2026-2222" in page and "CVE-2026-1111" not in page
    assert 'href="/s/meridian/fixplan"' in page and "/s/birch/" not in page
    page = tc.get("/findings?server=birch").text           # no access: stays on meridian (the session's)
    assert "No access to that server." in page and "CVE-2026-3333" not in page and "CVE-2026-2222" in page
    for path in ("/", "/areas", "/mine", "/targets", "/timeline", "/host", "/threats", "/eol", "/fixplan",
                 "/accepted", "/actions", "/access", "/map", "/ip/203.0.113.9"):
        page = tc.get(f"{path}{'&' if '?' in path else '?'}server=birch").text
        if path != "/mine":                                  # /mine is a fleet page now: ?server= is ignored
            assert "No access to that server." in page, path
        assert "zzbirchproj" not in page, path              # birch's project / image never shows
    # roles: a CVE that is not on her targets is a 404 (it looked like the session server's page before)
    r = tc.get("/vuln/CVE-2026-3333?server=birch")
    assert r.status_code == 404 and "zzbirchproj" not in r.text
    assert tc.get("/project/zzbirchproj?server=birch").status_code == 404
    assert tc.get("/project/secret?server=meridian").status_code == 200

    page = tc.get("/software?q=ope&all=1").text           # every server *she* sees, not birch
    assert "MERIDIAN" in page and "BIRCH" not in page
    fleet = tc.get("/fleet").text
    assert "MERIDIAN" in fleet and "BIRCH" not in fleet and "birch" not in fleet
    assert 'href="/s/meridian/"' in fleet and 'href="/s/redwood-staging/"' in fleet    # cards; her projects: /mine

    # AI on projects: other server's project 404 (not even its existence), a visible one may be asked for
    page = tc.get("/").text
    assert tc.post("/ai/request", data={"key": "project:birch:zzbirchproj", "csrf": csrf(page)}).status_code == 404
    assert tc.get("/ai/note?key=project:birch:zzbirchproj").status_code == 404
    assert tc.post("/ai/request", data={"key": "project:meridian:secret", "csrf": csrf(page)}).status_code == 200
    assert tc.get("/ai/note?key=project:meridian:secret").status_code == 200
    assert tc.get("/ai/note?key=host:birch:checks").status_code == 404
    assert tc.get("/ai/note?key=vuln:CVE-2026-3333").status_code == 404
    assert tc.get("/ai/note?key=vuln:CVE-2026-2222").status_code == 200


def test_my_projects_page(web):
    tc, s = web
    login(tc, "ana")
    page = tc.get("/mine").text                    # a fleet page: every server, each in its own group
    assert "My projects" in page and "/s/meridian/project/secret" in page
    assert "/s/redwood-staging/project/shop" in page and "/s/redwood-staging/project/secret" not in page
    c = connect(s.db_path)                         # roles: a developer without projects
    access.set_member(c, uid_of(c, "dan"), 1, "developer", "test")
    access.set_projects(c, uid_of(c, "dan"), 1, set(), "test")
    c.close()
    login(tc, "dan")                               # nothing picked: an empty list that says so
    page = tc.get("/mine").text
    assert "/project/shop" not in page and "/s/redwood-staging/projects" in page
    assert "/project/shop" in tc.get("/areas").text          # Projects still lists every project


def test_login_landing(web):
    tc, _ = web
    page = tc.get("/login").text
    r = tc.post("/login", data={"username": "ana", "password": "a-long-enough-password", "csrf": csrf(page)},
                follow_redirects=False)
    page = tc.get(r.headers["location"]).text
    secret = re.search(r"<code>([A-Z2-7]+)</code>", page).group(1)
    import pyotp
    r = tc.post(r.headers["location"], data={"code": pyotp.TOTP(secret).now(), "csrf": csrf(page)},
                follow_redirects=False)
    assert r.headers["location"] == "/"     # "/" decides: Fleet for 2+ servers
    other = TestClient(tc.app)
    page = other.get("/login").text
    r = other.post("/login", data={"username": "dan", "password": "a-long-enough-password", "csrf": csrf(page)},
                   follow_redirects=False)
    page = other.get(r.headers["location"]).text
    secret = re.search(r"<code>([A-Z2-7]+)</code>", page).group(1)
    r = other.post(r.headers["location"], data={"code": pyotp.TOTP(secret).now(), "csrf": csrf(page)},
                   follow_redirects=False)
    assert r.headers["location"] == "/"                        # one server: straight in, as before


def test_member_changes_are_manager_only_audited(web):
    """Was test_grant_and_revoke_are_admin_only_audited (the /servers grant/revoke route is gone)."""
    tc, s = web
    c = connect(s.db_path)
    ana, dan, bob = uid_of(c, "ana"), uid_of(c, "dan"), uid_of(c, "bob")
    c.close()
    login(tc, "dan")
    page = tc.get("/").text
    assert tc.post(f"/admin/users/{dan}/member", data={"server_id": 3, "role": "viewer",
                                                        "csrf": csrf(page)}).status_code == 403
    assert tc.post(f"/admin/users/{dan}/notify", data={"server_id": 1, "scope": "*",
                                                        "csrf": csrf(page)}).status_code == 403
    login(tc, "bob")
    page = tc.get(f"/admin/users/{ana}").text
    assert "MERIDIAN" in page and "secret" in page and f'action="/admin/users/{ana}/member"' in page
    assert tc.post(f"/admin/users/{ana}/member", data={"server_id": 2, "role": "none"}).status_code in (400, 403)
    tc.post(f"/admin/users/{ana}/member", data={"server_id": 2, "role": "none", "csrf": csrf(page)})
    tc.post(f"/admin/users/{dan}/member", data={"server_id": 3, "role": "viewer", "csrf": csrf(page)})
    tc.post(f"/admin/users/{dan}/projects", data={"server_id": 3, "items": "zzbirchproj", "csrf": csrf(page)})
    tc.post(f"/admin/users/{dan}/notify", data={"server_id": 3, "scope": ["zzbirchproj", "nope"], "csrf": csrf(page)})
    c = connect(s.db_path)
    vis = {n: [r["slug"] for r in servers.visible(c, c.execute("SELECT * FROM users WHERE username = ?",
                                                                 (n,)).fetchone())] for n in ("ana", "dan", "bob")}
    assert vis == {"ana": ["redwood-staging"], "dan": ["redwood-staging", "birch"],
                   "bob": ["redwood-staging", "meridian", "birch"]}
    assert access.projects(c, ana, 2) == set()               # removed server: its projects go too
    assert access.projects(c, dan, 3) == {"zzbirchproj"} and access.scopes(c, dan, 3) == {"zzbirchproj"}
    assert "ana@redwood.example" not in dict(mailer.recipients(c, s, servers.get(c, 2)))
    log = [(r["action"], r["detail"]) for r in c.execute("SELECT action, detail FROM audit ORDER BY id")]
    assert ("member removed", "ana -meridian: none") in log           # only the changed server is described
    assert ("member set", "dan on birch: none → viewer: birch: viewer [-]") in log
    assert ("mail list changed", "dan on birch: zzbirchproj") in log
    c.close()
    login(tc, "ana")
    assert "No access to that server." in tc.get("/findings?server=meridian").text
    assert tc.get("/ai/note?key=project:meridian:secret").status_code == 404


def test_scopes_need_server_access(web):
    tc, s = web
    c = connect(s.db_path)
    dan = uid_of(c, "dan")
    c.close()
    login(tc, "bob")
    page = tc.get(f"/admin/users/{dan}").text
    tc.post(f"/admin/users/{dan}/notify", data={"server_id": 3, "scope": "zzbirchproj", "csrf": csrf(page)})
    c = connect(s.db_path)
    assert access.scopes(c, dan, 3) == set()
    c.close()


def test_mail_recipients_per_server(web):
    _, s = web
    c = connect(s.db_path)
    bob, dan = uid_of(c, "bob"), uid_of(c, "dan")
    access.set_scopes(c, bob, 3, {"*"})
    access.set_scopes(c, dan, 3, {"*"})              # a scope without access (hand-made): no mail
    access.set_scopes(c, dan, 1, {"server"})         # dan's projects are '*': the host is not among them
    c.commit()
    rec = {srv["slug"]: mailer.recipients(c, s, srv) for srv in servers.enabled(c)}
    assert rec["redwood-staging"] == [("ana@redwood.example", {"shop"}), ("ops@redwood.example", {"*"})]
    assert rec["meridian"] == [("ana@redwood.example", {"secret"}), ("ops@redwood.example", {"*"})]
    assert rec["birch"] == [("bob@redwood.example", {"*"}), ("ops@redwood.example", {"*"})]
    assert mailer.subject_prefix(servers.get(c, 2)) == "[MERIDIAN]"
    c.close()


def test_invite_with_servers_and_projects(web):
    tc, s = web
    login(tc, "bob")
    page = tc.get("/admin/users/invite").text
    assert 'value="3:viewer"' in page and 'value="3:zzbirchproj"' in page
    r = tc.post("/admin/users/invite", data={"username": "eva", "email": "eva@redwood.example",
                                             "roles": ["1:none", "2:viewer", "3:viewer"],
                                             "proj": ["3:zzbirchproj", "2:*", "1:shop"], "csrf": csrf(page)})
    assert "MERIDIAN" in r.text and "BIRCH" in r.text           # pending invite shows its servers
    link = re.search(r"(/invite/[A-Za-z0-9_-]+)", r.text).group(1)
    other = TestClient(tc.app)
    page = other.get(link).text
    other.post(link, data={"password": "eva-long-password!", "password2": "eva-long-password!",
                           "csrf": csrf(page)}, follow_redirects=False)
    c = connect(s.db_path)
    eva = c.execute("SELECT * FROM users WHERE username = 'eva'").fetchone()
    assert [r["slug"] for r in servers.visible(c, eva)] == ["meridian", "birch"]
    assert access.all_scopes(c, eva["id"]) == {2: {"*"}, 3: {"zzbirchproj"}}     # 1:shop dropped: no access there
    assert access.memberships(c, eva["id"]) == {2: "viewer", 3: "viewer"}
    assert access.projects(c, eva["id"], 2) == {"*"} and access.projects(c, eva["id"], 3) == {"zzbirchproj"}
    c.close()


def test_invite_viewer_without_servers_gets_local_and_legacy_invites(web):
    tc, s = web
    login(tc, "bob")
    page = tc.get("/admin/users").text
    r = tc.post("/admin/users/invite", data={"username": "ion", "email": "", "roles": "1:viewer", "csrf": csrf(page)})
    link = re.search(r"(/invite/[A-Za-z0-9_-]+)", r.text).group(1)
    c = connect(s.db_path)
    c.execute("UPDATE invites SET access = NULL WHERE username = 'ion'")    # an invite sent before part 2
    c.commit()
    c.close()
    other = TestClient(tc.app)
    page = other.get(link).text
    other.post(link, data={"password": "ion-long-password!", "password2": "ion-long-password!",
                           "csrf": csrf(page)}, follow_redirects=False)
    c = connect(s.db_path)
    ion = c.execute("SELECT * FROM users WHERE username = 'ion'").fetchone()
    assert [r["slug"] for r in servers.visible(c, ion)] == ["redwood-staging"]
    c.close()


def test_viewer_without_servers_gets_a_friendly_page(web):
    tc, s = web
    c = connect(s.db_path)
    access.remove_member(c, uid_of(c, "dan"), 1)
    c.close()
    login(tc, "dan")
    for path in ("/findings", "/", "/mine"):
        r = tc.get(path)
        assert r.status_code == 403 and "No servers yet" in r.text and 'href="/me"' in r.text, path
    assert tc.get("/me").status_code == 200


def test_revoking_the_last_server_warns(web):
    tc, s = web
    c = connect(s.db_path)
    dan = uid_of(c, "dan")
    c.close()
    login(tc, "bob")
    page = tc.get(f"/admin/users/{dan}").text
    r = tc.post(f"/admin/users/{dan}/member", data={"server_id": 1, "role": "none", "csrf": csrf(page)})
    assert "no server left" in r.text
    c = connect(s.db_path)
    c.execute("UPDATE servers SET enabled = 0 WHERE id = 3")
    c.commit()
    c.close()
    assert tc.post(f"/admin/users/{dan}/member", data={"server_id": 3, "role": "viewer",
                                                        "csrf": csrf(page)}).status_code == 404   # disabled


# ---------- review fixes: a viewer WITHOUT the local server ----------

ALERT_COLS = "uuid, created_at, label, severity, ip, targets, paths, server_id"


@pytest.fixture
def remote_only(web):
    """eva sees meridian only; the same IP attacked redwood-staging (local alert) and has an action on meridian."""
    tc, s = web
    c = connect(s.db_path)
    auth.create_user(c, "eva", "a-long-enough-password", "viewer", server_ids=(2,))
    access.set_projects(c, uid_of(c, "eva"), 2, {"*", "server"}, "test")    # roles: all of meridian, as before
    for uuid, label, sid in (("a-local", "LOCALSHOP-ATTACK", 1), ("a-meridian", "MERIDIAN-ATTACK", 2)):
        c.execute(f"INSERT INTO cs_alerts({ALERT_COLS}) VALUES(?, '2026-11-24T10:00:00+00:00', ?, 'high',"
                  " '198.51.100.7', '[]', '[]', ?)", (uuid, label, sid))
    c.execute(f"INSERT INTO cs_alerts({ALERT_COLS}) VALUES('a-only', '2026-11-24T10:00:00+00:00', 'X', 'high',"
              " '198.51.100.8', '[]', '[]', 1)")
    for key in ("host:checks", "threat:198.51.100.7"):
        c.execute("INSERT INTO ai_notes(key, kind, status, text) VALUES(?, 'x', 'done', 'SECRET-REVIEW-TEXT')", (key,))
    c.execute("INSERT INTO actions(id, kind, params, summary, proposed_by, proposed_at, server_id)"
              " VALUES('act-meridian', 'ban_ip', '{\"ip\": \"198.51.100.7\", \"hours\": 24}', 'Ban 198.51.100.7',"
              " 'bob', '2026-11-24T10:00:00+00:00', 2)")
    c.execute("INSERT INTO actions(id, kind, params, summary, proposed_by, proposed_at, server_id)"
              " VALUES('act-local', 'ban_ip', '{\"ip\": \"198.51.100.7\", \"hours\": 24}', 'Ban 198.51.100.7',"
              " 'bob', '2026-11-24T10:00:00+00:00', 1)")
    c.commit()
    c.close()
    login(tc, "eva")
    return tc, s


def test_remote_only_viewer_pages(remote_only):
    tc, _ = remote_only
    for path in ("/", "/findings", "/areas", "/mine", "/targets", "/host", "/threats", "/timeline", "/eol",
                 "/actions", "/access", "/map", "/fleet", "/software?q=ope&all=1", "/ip/198.51.100.7",
                 "/findings?server=redwood-staging", "/project/shop?server=redwood-staging"):
        r = tc.get(path)
        assert r.status_code in (200, 404), path
        assert "CVE-2026-1111" not in r.text and "LOCALSHOP-ATTACK" not in r.text, path
        assert "/project/shop" not in r.text, path
    assert "CVE-2026-2222" in tc.get("/findings").text
    assert tc.get("/project/shop?server=redwood-staging").status_code == 404


def test_remote_only_viewer_ai_keys(remote_only):
    tc, _ = remote_only
    page = tc.get("/").text
    for key in ("host:checks", "threat:198.51.100.7", "threat:198.51.100.8", "threat:203.0.113.1",
                "host:redwood-staging:checks", "vuln:CVE-2026-1111", "project:shop", "project:redwood-staging:shop"):
        assert tc.get(f"/ai/note?key={key}").status_code == 404, key
        assert tc.post("/ai/request", data={"key": key, "csrf": csrf(page)}).status_code == 404, key
    assert tc.get("/ai/note?key=host:meridian:checks").status_code == 200
    assert tc.get("/ai/note?key=vuln:CVE-2026-2222").status_code == 200


def test_remote_only_viewer_action_page(remote_only):
    tc, _ = remote_only
    page = tc.get("/actions/act-meridian").text
    assert "MERIDIAN-ATTACK" in page and "LOCALSHOP-ATTACK" not in page          # alerts of the action's server
    assert "SECRET-REVIEW-TEXT" not in page                                  # review covers redwood-staging
    assert tc.get("/actions/act-local").status_code == 404


def test_admin_sees_threat_review(remote_only):
    tc, _ = remote_only
    login(tc, "bob")
    assert "SECRET-REVIEW-TEXT" in tc.get("/actions/act-local").text
    assert tc.get("/ai/note?key=threat:198.51.100.7").status_code == 200
    assert tc.get("/ai/note?key=host:checks").status_code == 200


def test_demote_does_not_bring_back_old_grants(web):
    tc, s = web
    c = connect(s.db_path)
    ana = uid_of(c, "ana")
    c.close()
    login(tc, "bob")
    page = tc.get(f"/admin/users/{ana}").text
    tc.post(f"/admin/users/{ana}/member", data={"server_id": 2, "role": "none", "csrf": csrf(page)})
    tc.post(f"/admin/users/{ana}/member", data={"server_id": 1, "role": "manager", "csrf": csrf(page)})
    tc.post(f"/admin/users/{ana}/member", data={"server_id": 1, "role": "viewer", "csrf": csrf(page)})
    c = connect(s.db_path)
    u = c.execute("SELECT * FROM users WHERE id = ?", (ana,)).fetchone()
    assert [r["slug"] for r in servers.visible(c, u)] == ["redwood-staging"]   # a role is per server
    assert access.memberships(c, ana) == {1: "viewer"}
    assert access.projects(c, ana, 1) == {"shop", "server"}      # kept across the role change
    assert access.projects(c, ana, 2) == set()                   # meridian projects gone with meridian
    assert "ana@redwood.example" not in dict(mailer.recipients(c, settings_for(s.db_path.parent), servers.get(c, 2)))
    c.close()


def test_only_the_owner_edits_the_owners_projects(web):
    tc, s = web
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))
    owner = uid_of(c, "alix")
    access.set_scopes(c, owner, 2, {"*"})
    c.commit()
    c.close()
    login(tc, "bob")
    page = tc.get(f"/admin/users/{owner}").text
    tc.post(f"/admin/users/{owner}/notify", data={"server_id": 2, "scope": [], "csrf": csrf(page)})
    c = connect(s.db_path)
    assert access.scopes(c, owner, 2) == {"*"}
    c.close()


def test_me_page_lists_servers_and_projects(web):
    tc, _ = web
    login(tc, "ana")
    page = tc.get("/me").text
    assert "MERIDIAN" in page and "secret" in page and "shop" in page and "BIRCH" not in page
    assert 'action="/admin/users/' not in page                 # read only


# ---------- migration: part-1 database → part 2, nobody sees more than before ----------

def part1_db(path):
    """A database in the part-1 shape: no user_servers / user_scopes, mail scopes in user_notify."""
    c = connect(path)
    c.execute("DROP TABLE user_scopes")
    c.execute("DROP TABLE user_servers")
    c.execute("DROP TABLE server_members")          # roles came later: both migrations run on connect
    c.execute("DROP TABLE user_projects")
    for sid, slug in ((2, "meridian"), (3, "birch")):
        c.execute("INSERT INTO servers(id, slug, name, enabled) VALUES(?, ?, ?, 1)", (sid, slug, slug))
    c.execute("INSERT INTO servers(id, slug, name, enabled) VALUES(4, 'old', 'old', 0)")
    users = (("alix", "admin", ["*"]), ("tavi", "admin", ["*"]), ("robert", "admin", ["mageb2b", "oakdale"]),
             ("marco", "admin", []), ("stefan", "viewer", ["shop", "server"]), ("marius", "viewer", []))
    for i, (name, role, scopes) in enumerate(users, start=10):
        c.execute("INSERT INTO users(id, username, pw_hash, role, email) VALUES(?, ?, 'x', ?, ?)",
                  (i, name, role, SUPERADMIN_EMAIL if name == "alix" else f"{name}@redwood.example"))
        for sc in scopes:
            c.execute("INSERT INTO user_notify(user_id, scope) VALUES(?, ?)", (i, sc))
    c.commit()
    return c


def part1_visible(c, user):
    """The part-1 rule, verbatim: admins see every enabled server, everyone else the local one."""
    return servers.enabled(c) if user["role"] == "admin" else [servers.local(c)]


def part1_recipients(c, server_id):
    """Part-1 mail rule: local server = every user_notify row; remote = admins with '*'."""
    q = ("SELECT u.email, n.scope FROM users u JOIN user_notify n ON n.user_id = u.id"
         " WHERE u.email IS NOT NULL AND u.email <> ''")
    if server_id != 1:
        q += " AND u.role = 'admin' AND n.scope = '*'"
    out = {}
    for r in c.execute(q):
        out.setdefault(r["email"], set()).add(r["scope"])
    return out


def test_migration_preserves_access_exactly(tmp_path):
    path = tmp_path / "old.db"
    c = part1_db(path)
    users = c.execute("SELECT * FROM users ORDER BY id").fetchall()
    before_vis = {u["username"]: [s["slug"] for s in part1_visible(c, u)] for u in users}
    before_mail = {sid: part1_recipients(c, sid) for sid in (1, 2, 3)}
    c.close()

    c = connect(path)                                   # the upgrade: migrate_access, then migrate_roles
    users = c.execute("SELECT * FROM users ORDER BY id").fetchall()
    after_vis = {u["username"]: [s["slug"] for s in servers.visible(c, u)] for u in users}
    for name, slugs in after_vis.items():               # nobody sees more than before; roles: the owner
        assert set(slugs) <= set(before_vis[name])      # everything, everyone else the local server only
        assert slugs == (before_vis[name] if name == "alix" else ["redwood-staging"]), name
    s = settings_for(tmp_path)
    for sid in (1, 2, 3):
        after = {a: sc for a, sc in mailer.recipients(c, s, servers.get(c, sid))}
        if sid == 1:                                    # the local server: the same mail as before
            assert after == before_mail[sid], sid
        else:                                           # remote: only the owner keeps it (no members yet)
            assert after == {SUPERADMIN_EMAIL: {"*"}} and SUPERADMIN_EMAIL in before_mail[sid], sid
    assert c.execute("SELECT COUNT(*) FROM user_notify").fetchone()[0] == 6      # left as it was (rollback)
    rows = sorted(tuple(r) for r in c.execute("SELECT user_id, server_id, scope FROM user_scopes"))
    c.close()

    c = connect(path)                                   # idempotent: a second start changes nothing
    assert sorted(tuple(r) for r in c.execute("SELECT user_id, server_id, scope FROM user_scopes")) == rows
    c.close()


def test_new_server_keeps_admins_with_everything(tmp_path):
    c = part1_db(tmp_path / "old.db")
    c.close()
    c = connect(tmp_path / "old.db")
    sid, _ = servers.add(c, "newbox", "newbox", "10.0.0.9", 22, by="alix")
    s = settings_for(tmp_path)
    got = {a for a, _ in mailer.recipients(c, s, servers.get(c, sid))}
    assert got == {SUPERADMIN_EMAIL}                 # the owner's '*' is copied; members are added by hand
    c.close()
