"""Roles core: per-server memberships (manager / developer / viewer) and assigned projects."""
import pytest

from sentinel import access, auth
from sentinel.db import connect, migrate_roles


def _user(c, name, role, email=None):
    uid = auth.create_user(c, name, "a-long-enough-password", role)
    c.execute("UPDATE users SET email = ? WHERE id = ?", (email or f"{name}@redwood.example", uid))
    c.commit()
    return uid


def _server(c, sid, slug):
    c.execute("INSERT INTO servers(id, slug, name, expected_ports, enabled) VALUES(?, ?, ?, '80,443', 1)",
              (sid, slug, slug.upper()))
    c.commit()


def _pre_roles(tmp_path):
    """A database in the shape it had before roles: no server_members / user_projects tables."""
    c = connect(tmp_path / "s.db")
    _server(c, 2, "meridian")
    alix = _user(c, "alix", "admin", auth.SUPERADMIN_EMAIL)
    bob = _user(c, "bob", "admin")
    ana = _user(c, "ana", "viewer")
    c.execute("INSERT INTO user_servers(user_id, server_id) VALUES(?, 2)", (ana,))
    c.executemany("INSERT INTO user_scopes(user_id, server_id, scope) VALUES(?, ?, ?)",
                  [(ana, 2, "*"), (ana, 1, "shop")])
    c.execute("DROP TABLE server_members")
    c.execute("DROP TABLE user_projects")
    c.commit()
    return c, alix, bob, ana


def _snapshot(c):
    return (sorted(map(tuple, c.execute("SELECT * FROM user_scopes"))),
            sorted(map(tuple, c.execute("SELECT * FROM user_servers"))),
            sorted(map(tuple, c.execute("SELECT id, role FROM users"))))


def test_migration_maps_users(tmp_path):
    c, alix, bob, ana = _pre_roles(tmp_path)
    before = _snapshot(c)
    assert migrate_roles(c) is True
    assert access.memberships(c, alix) == {}
    assert access.memberships(c, bob) == {1: "developer"}
    assert access.memberships(c, ana) == {1: "developer"}
    for uid in (alix, bob, ana):
        for sid in (1, 2):
            assert access.projects(c, uid, sid) == set()
    assert _snapshot(c) == before
    row = c.execute("SELECT added_by, added_at FROM server_members WHERE user_id = ?", (bob,)).fetchone()
    assert row["added_by"] == "migration" and row["added_at"]


def test_migration_runs_once(tmp_path):
    c, alix, bob, ana = _pre_roles(tmp_path)
    assert migrate_roles(c) is True
    access.set_member(c, bob, 2, "manager", "test")
    rows = sorted(map(tuple, c.execute("SELECT user_id, server_id, role FROM server_members")))
    assert migrate_roles(c) is False
    assert sorted(map(tuple, c.execute("SELECT user_id, server_id, role FROM server_members"))) == rows
    c.close()
    c = connect(tmp_path / "s.db")                   # connect() runs it again: still nothing changes
    assert sorted(map(tuple, c.execute("SELECT user_id, server_id, role FROM server_members"))) == rows


def test_fresh_db_has_tables_and_no_rows(tmp_path):
    c = connect(tmp_path / "s.db")
    names = {r[0] for r in c.execute("SELECT name FROM sqlite_master")}
    assert {"server_members", "user_projects", "server_members_server"} <= names
    assert c.execute("SELECT COUNT(*) FROM server_members").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM user_projects").fetchone()[0] == 0
    assert migrate_roles(c) is False


def test_set_member_and_remove(tmp_path):
    c = connect(tmp_path / "s.db")
    _server(c, 2, "meridian")
    ana = _user(c, "ana", "viewer")
    with pytest.raises(ValueError):
        access.set_member(c, ana, 1, "admin", "test")
    with pytest.raises(ValueError):
        access.set_member(c, ana, 1, "superuser", "test")
    assert access.memberships(c, ana) == {}
    access.set_member(c, ana, 1, "viewer", "test")
    access.set_member(c, ana, 2, "developer", "test")
    access.set_member(c, ana, 1, "manager", "test")             # upsert
    assert access.memberships(c, ana) == {1: "manager", 2: "developer"}
    assert [(r["username"], r["role"]) for r in access.members(c, 2)] == [("ana", "developer")]
    access.set_projects(c, ana, 1, {"shop", "server"}, "test")
    access.set_projects(c, ana, 2, {"*"}, "test")
    access.set_projects(c, ana, 1, {"shop"}, "test")            # replace
    assert access.projects(c, ana, 1) == {"shop"}
    c.execute("INSERT INTO user_scopes(user_id, server_id, scope) VALUES(?, 1, 'shop')", (ana,))
    c.commit()
    assert access.remove_member(c, ana, 1) is True
    assert access.remove_member(c, ana, 1) is False
    assert access.memberships(c, ana) == {2: "developer"}
    assert access.projects(c, ana, 1) == set() and access.projects(c, ana, 2) == {"*"}
    assert c.execute("SELECT COUNT(*) FROM user_scopes WHERE user_id = ?", (ana,)).fetchone()[0] == 1
    c.execute("DELETE FROM users WHERE id = ?", (ana,))         # deleting the account drops its rows
    c.commit()
    assert c.execute("SELECT COUNT(*) FROM server_members").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM user_projects").fetchone()[0] == 0


def test_create_user_roles(tmp_path):
    c = connect(tmp_path / "s.db")
    _server(c, 2, "meridian")
    bob = _user(c, "bob", "admin")
    eva = auth.create_user(c, "eva", "a-long-enough-password", "viewer", server_ids=[2])
    ana = _user(c, "ana", "viewer")
    assert access.memberships(c, bob) == {1: "manager", 2: "manager"}
    assert access.memberships(c, eva) == {2: "viewer"}
    assert access.memberships(c, ana) == {}
    assert c.execute("SELECT COUNT(*) FROM user_servers").fetchone()[0] == 0


def test_member_cli(tmp_path, monkeypatch, capsys):
    db = tmp_path / "s.db"
    c = connect(db)
    _server(c, 2, "meridian")
    ana = _user(c, "ana", "viewer")
    c.close()
    monkeypatch.setenv("SENTINEL_DB", str(db))
    from sentinel.__main__ import main
    assert main(["member", "ana", "meridian", "manager"]) == 0
    assert "meridian: manager" in capsys.readouterr().out
    c = connect(db)
    assert access.memberships(c, ana) == {2: "manager"}
    row = c.execute("SELECT action, server_id FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    assert row["server_id"] == 2 and row["action"] == "member set"
    c.close()
    assert main(["member", "ana", "meridian", "none"]) == 0
    c = connect(db)
    assert access.memberships(c, ana) == {}
    with pytest.raises(SystemExit):
        main(["member", "nobody", "meridian", "viewer"])
    with pytest.raises(SystemExit):
        main(["member", "ana", "nowhere", "viewer"])


# ---------- Task 2: policy ----------
from sentinel import insights, servers  # noqa: E402
from tests.roles_fixture import make_roles_db, user  # noqa: E402


def _tid(c, name):
    return c.execute("SELECT id FROM targets WHERE name = ?", (name,)).fetchone()[0]


def test_can_matrix(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = servers.get(c, 1)
    ta, tb, th = _tid(c, "alpha-php"), _tid(c, "beta-php"), _tid(c, "host-os")
    with pytest.raises(ValueError):
        access.can(c, user(c, "own"), srv, "invent")
    want = {   # perm: who may (on redwood-staging); everyone else not
        "host_view": {"own", "mm", "dd", "dn", "vh"},
        "host_act": {"own", "mm"},
        "members": {"own", "mm"},
        "audit_server": {"own", "mm"},
        "probe_key": {"own", "mm"},
        "server_settings": {"own"},
        "ai": {"own", "mm", "dd", "dn", "vv", "vs", "vh", "v0"},
    }
    names = ["own", "mm", "dd", "dn", "vv", "vs", "vh", "v0", "out"]
    for perm, who in want.items():
        got = {n for n in names if access.can(c, user(c, n), srv, perm)}
        assert got == who, perm
    acts = {n for n in names if access.can(c, user(c, n), srv, "container_act", container="alpha-php")}
    assert acts == {"own", "mm", "dd"}
    acts = {n for n in names if access.can(c, user(c, n), srv, "container_act", container="beta-php")}
    assert acts == {"own", "mm"}
    assert not access.can(c, user(c, "dd"), srv, "container_act", container=None)
    assert not access.can(c, user(c, "dd"), srv, "container_act", container="nope")
    for tid, who in ((ta, {"own", "mm", "dd"}), (tb, {"own", "mm"}), (th, {"own", "mm"}),
                     (None, {"own", "mm"})):
        got = {n for n in names if access.can(c, user(c, n), srv, "accept", target_id=tid)}
        assert got == who, tid
    # out is a member of meridian only: every perm there follows his viewer role, redwood-staging nothing
    meridian = servers.get(c, 2)
    assert access.can(c, user(c, "out"), meridian, "ai") and not access.can(c, user(c, "out"), meridian, "host_view")
    assert access.member_role(c, user(c, "out"), 1) is None
    assert access.member_role(c, user(c, "own"), 2) == "superuser"
    assert access.member_role(c, None, 1) is None
    assert access.is_manager_anywhere(c, user(c, "mm")) and not access.is_manager_anywhere(c, user(c, "dd"))


def test_view_scope(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = servers.get(c, 1)
    snap = insights.snapshot(c, 1)
    ta, tb, th = _tid(c, "alpha-php"), _tid(c, "beta-php"), _tid(c, "host-os")
    full = access.Scope(None, True, None)
    assert access.view_scope(c, user(c, "own"), srv, False) == full
    assert access.view_scope(c, user(c, "mm"), srv, False) == full
    dd = access.view_scope(c, user(c, "dd"), srv, False)
    assert dd.tids == frozenset(snap.scope_tids({"alpha", "server"})) and ta in dd.tids and th in dd.tids
    assert tb not in dd.tids and dd.host and dd.projects == {"alpha"} and dd.limited
    assert access.view_scope(c, user(c, "dd"), srv, True) == full
    assert access.view_scope(c, user(c, "dn"), srv, False) == full          # no projects: all
    vv = access.view_scope(c, user(c, "vv"), srv, False)
    assert vv.tids == {ta} and not vv.host and vv.projects == {"alpha"}
    vs = access.view_scope(c, user(c, "vs"), srv, False)
    assert vs.tids == {ta, tb} and not vs.host and vs.projects == {"alpha", "beta"}
    vh = access.view_scope(c, user(c, "vh"), srv, False)
    assert vh.host and th in vh.tids and ta not in vh.tids and vh.projects == frozenset()
    v0 = access.view_scope(c, user(c, "v0"), srv, False)
    assert v0.tids == frozenset() and not v0.host and v0.projects == frozenset()
    out = access.view_scope(c, user(c, "out"), srv, True)
    assert out.tids == frozenset() and not out.host and out.projects == frozenset()
    assert access.perm_scope(c, user(c, "dd"), srv) == full
    assert access.own_scope(c, user(c, "dd"), srv).tids == dd.tids
    assert access.own_scope(c, user(c, "dn"), srv).tids == frozenset()     # acting needs projects


def test_viewer_scope_ignores_show_all(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = servers.get(c, 1)
    for n in ("vv", "vs", "vh", "v0"):
        assert access.view_scope(c, user(c, n), srv, True) == access.view_scope(c, user(c, n), srv, False), n
        assert access.perm_scope(c, user(c, n), srv) == access.view_scope(c, user(c, n), srv, False), n


def test_visible_servers(tmp_path):
    s, c = make_roles_db(tmp_path)
    slugs = lambda n: [r["slug"] for r in access.visible_servers(c, user(c, n))]  # noqa: E731
    assert slugs("own") == ["redwood-staging", "meridian"]
    assert slugs("vv") == ["redwood-staging"] and slugs("out") == ["meridian"]
    assert access.visible_servers(c, None) == []
    servers.set_enabled(c, 2, False)
    assert slugs("own") == ["redwood-staging"] and slugs("out") == []
    assert [r["slug"] for r in servers.visible(c, user(c, "vv"))] == ["redwood-staging"]
