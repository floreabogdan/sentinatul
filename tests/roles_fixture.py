"""Shared fixture for the roles tests: one server with two projects (alpha, beta) and a host target,
a second server (meridian), and one user per role."""
import json

from sentinel import access, auth, hostaudit, importer, insights
from sentinel.db import connect
from tests.test_phase23 import settings_for
from tests.test_sentinel import vuln, write_run

PW = "a-long-enough-password"
A_CVE, B_CVE, H_CVE, M_CVE = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0009", "CVE-2099-0005"
# who: (role on redwood-staging or None, projects there, role on meridian or None)
USERS = {
    "mm": ("manager", set(), None),
    "dd": ("developer", {"alpha"}, None),
    "dn": ("developer", set(), None),            # developer without projects
    "vv": ("viewer", {"alpha"}, None),
    "vs": ("viewer", {"*"}, None),
    "vh": ("viewer", {"server"}, None),
    "v0": ("viewer", set(), None),               # viewer without projects: sees nothing
    "out": (None, set(), "viewer"),              # not a member of redwood-staging
}


def two_project_run(inbox, slug=None):
    d = write_run(inbox, f"r-{slug or 'local'}", {
        "alpha-php": [vuln(A_CVE, pkg="pkg-a", sev="CRITICAL")],
        "beta-php": [vuln(B_CVE, pkg="pkg-b", sev="CRITICAL")],
        "host-os": [vuln(H_CVE, pkg="pkg-h", sev="CRITICAL")]})
    meta = json.loads((d / "meta.json").read_text())
    meta["scans"][2]["kind"] = "host"
    meta.update(schema=2, projects=[{"name": n, "path": f"/var/www/docker/{n}", "lockfiles": []}
                                    for n in ("alpha", "beta")],
                containers=[{"name": f"{n}-php", "image": f"{n}-php", "project": n, "status": "Up",
                             "workdir": f"/var/www/docker/{n}", "ports": ""} for n in ("alpha", "beta")])
    (d / "meta.json").write_text(json.dumps(meta))
    return d


def meridian_run(inbox):
    d = write_run(inbox, "r-meridian", {"gamma-php": [vuln(M_CVE, pkg="pkg-m", sev="CRITICAL")]})
    meta = json.loads((d / "meta.json").read_text())
    meta.update(schema=2, server="meridian",
                projects=[{"name": "gamma", "path": "/var/www/docker/gamma", "lockfiles": []}],
                containers=[{"name": "gamma-php", "image": "gamma-php", "project": "gamma", "status": "Up",
                             "workdir": "/var/www/docker/gamma", "ports": ""}])
    (d / "meta.json").write_text(json.dumps(meta))
    return d


def make_roles_db(tmp_path, **kw):
    s = settings_for(tmp_path, **kw)
    c = connect(s.db_path)
    c.execute("INSERT INTO servers(id, slug, name, expected_ports, enabled) VALUES(2, 'meridian', 'MERIDIAN corp',"
              " '80,443', 1)")
    c.commit()
    own = auth.create_user(c, "own", PW, "admin")
    c.execute("UPDATE users SET email = ? WHERE id = ?", (auth.SUPERADMIN_EMAIL, own))
    c.execute("DELETE FROM server_members WHERE user_id = ?", (own,))      # the owner has no rows
    for name, (role, items, meridian) in USERS.items():
        uid = auth.create_user(c, name, PW, "viewer")
        # every test user is Redwood staff; a test that needs an external client clears it (see make_client)
        c.execute("UPDATE users SET email = ?, staff = 1 WHERE id = ?", (f"{name}@redwood.example", uid))
        if role:
            access.set_member(c, uid, 1, role, "test")
            access.set_projects(c, uid, 1, items, "test")
        if meridian:
            access.set_member(c, uid, 2, meridian, "test")
            access.set_projects(c, uid, 2, {"*"}, "test")
    c.commit()
    insights._cache.clear()
    hostaudit._cache.clear()
    importer.import_run(c, two_project_run(tmp_path / "in"))
    importer.import_run(c, meridian_run(tmp_path / "in" / "meridian"))
    return s, c


def make_client(c, name="out"):
    """Turn a test user into an external client (users.staff = 0): sees only his own name next to IPs."""
    c.execute("UPDATE users SET staff = 0 WHERE username = ?", (name,))
    c.commit()


def user(c, name):
    return c.execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()


def roles_app(tmp_path, **kw):
    """(app, settings, conn) on make_roles_db; log users in with as_user."""
    from sentinel.web import create_app
    s, c = make_roles_db(tmp_path, **kw)
    return create_app(s), s, c


def as_user(app, name, ip=None):
    from fastapi.testclient import TestClient

    from tests.test_sentinel import login
    tc = TestClient(app, client=(ip, 50000)) if ip else TestClient(app)
    tc.secret = login(tc, name, PW)      # the TOTP secret, for approving actions
    return tc
