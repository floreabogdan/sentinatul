import itertools
import json
import re

import pyotp
import pytest
from fastapi.testclient import TestClient

from sentinel import access, auth, importer
from sentinel.config import Settings
from sentinel.db import connect


def member(c, username, sid, role="manager", items=None):
    """Fixture helper: give a user a role (and optionally assigned projects) on a server."""
    from sentinel import access
    uid = c.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()[0]
    access.set_member(c, uid, sid, role, "test")
    if items is not None:
        access.set_projects(c, uid, sid, items, "test")
    return uid


def make_owner(db_path, username):
    """Fixture helper: turn a test admin into the owner account (servers, status, account-wide changes)."""
    from sentinel.config import SUPERADMIN_EMAIL
    c = connect(db_path)
    c.execute("UPDATE users SET email = ? WHERE username = ?", (SUPERADMIN_EMAIL, username))
    c.commit()
    c.close()


def vuln(vid, pkg="openssl", installed="1.0", fixed="1.1", sev="HIGH"):
    return {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": installed, "FixedVersion": fixed,
            "Severity": sev, "Title": f"{vid} title", "CVSS": {"nvd": {"V3Score": 7.5}}}


def write_run(inbox, name, reports, failed=()):
    d = inbox / name
    d.mkdir(parents=True)
    scans = []
    for i, (target, vulns) in enumerate(reports.items()):
        f = f"r{i}.json"
        (d / f).write_text(json.dumps({"Metadata": {"OS": {"Family": "debian", "Name": "12.8"}},
                                       "Results": [{"Vulnerabilities": vulns}]}))
        scans.append({"kind": "image", "name": target, "file": f, "ok": True})
    for target in failed:
        scans.append({"kind": "image", "name": target, "ok": False, "error": "boom"})
    (d / "meta.json").write_text(json.dumps({"hostname": "test", "collected_at": "2026-11-23T10:00:00Z",
                                             "scans": scans}))
    return d


@pytest.fixture
def conn(tmp_path, monkeypatch):
    # every import gets its own timestamp, even inside the same second
    ticks = (f"2026-11-23T10:{m:02d}:00+00:00" for m in itertools.count())
    monkeypatch.setattr(importer, "now", lambda: next(ticks))
    c = connect(tmp_path / "t.db")
    yield c
    c.close()


def prio(conn, vid):
    return conn.execute("SELECT MIN(priority) FROM v_findings WHERE vuln_id = ?", (vid,)).fetchone()[0]


def test_priority_rules(conn, tmp_path):
    write_run(tmp_path, "r1", {"img": [
        vuln("CVE-1", sev="LOW"),                    # KEV -> P1 whatever the severity
        vuln("CVE-2", sev="CRITICAL", fixed=""),     # critical, likely exploited -> P1
        vuln("CVE-3", sev="CRITICAL"),               # critical with a fix -> P2
        vuln("CVE-4", sev="HIGH"),                   # high, EPSS 6% -> P2
        vuln("CVE-5", sev="HIGH", fixed=""),         # plain high -> P3
        vuln("CVE-6", sev="MEDIUM"),                 # -> P4
    ]})
    importer.import_run(conn, tmp_path / "r1")
    conn.executemany("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES(?, ?, ?)",
                     [("CVE-1", 1, 0.001), ("CVE-2", 0, 0.2), ("CVE-4", 0, 0.06), ("CVE-5", 0, 0.01)])
    assert [prio(conn, f"CVE-{i}") for i in range(1, 7)] == [1, 1, 2, 2, 3, 4]


def test_public_exploit_with_fix_is_p2(conn, tmp_path):
    write_run(tmp_path, "r1", {"img": [
        vuln("CVE-11", sev="HIGH"),                  # exploit + high + fix -> P2
        vuln("CVE-12", sev="HIGH", fixed=""),        # exploit, no fix -> stays P3
        vuln("CVE-13", sev="MEDIUM"),                # exploit, medium -> stays P4
        vuln("CVE-14", sev="CRITICAL", fixed=""),    # exploit + KEV -> still P1
        vuln("CVE-15", sev="HIGH"),                  # high + fix, no exploit -> P3
        vuln("CVE-16", sev="HIGH"),                  # empty exploit string -> P3
    ]})
    importer.import_run(conn, tmp_path / "r1")
    conn.executemany("INSERT INTO vuln_meta(vuln_id, kev, exploit) VALUES(?, ?, ?)",
                     [("CVE-11", 0, "edb"), ("CVE-12", 0, "msf"), ("CVE-13", 0, "msf,nuclei"),
                      ("CVE-14", 1, "nuclei"), ("CVE-16", 0, "")])
    assert [prio(conn, f"CVE-{i}") for i in range(11, 17)] == [2, 3, 4, 1, 3, 3]


def test_existing_db_gets_the_new_priority_view(conn, tmp_path):
    from sentinel import db
    write_run(tmp_path, "r1", {"img": [vuln("CVE-11", sev="HIGH")]})
    importer.import_run(conn, tmp_path / "r1")
    conn.execute("INSERT INTO vuln_meta(vuln_id, exploit) VALUES('CVE-11', 'msf')")
    # put back the views as they were before the exploit rule
    rule = "\n              OR (f.severity IN ('CRITICAL', 'HIGH') AND f.fixed <> '' AND COALESCE(m.exploit, '') <> '')"
    assert rule in db.SCHEMA
    views = db.SCHEMA[db.SCHEMA.index("DROP VIEW IF EXISTS v_findings_due"):].replace(rule, "")
    conn.executescript(views)
    assert prio(conn, "CVE-11") == 3
    conn.close()
    again = connect(tmp_path / "t.db")
    assert prio(again, "CVE-11") == 2
    again.close()


def test_import_is_idempotent_and_tracks_fixes(conn, tmp_path):
    write_run(tmp_path, "r1", {"a": [vuln("CVE-1"), vuln("CVE-2")], "b": [vuln("CVE-3")]})
    assert importer.import_run(conn, tmp_path / "r1")["new"] == 3
    assert importer.import_run(conn, tmp_path / "r1")["skipped"]

    # CVE-1 fixed on a, b scan failed (keeps its findings), new CVE-4 appears
    write_run(tmp_path, "r2", {"a": [vuln("CVE-2"), vuln("CVE-4")]}, failed=["b"])
    res = importer.import_run(conn, tmp_path / "r2")
    assert res["new"] == 1
    open_ = {r[0] for r in conn.execute("SELECT vuln_id FROM v_findings")}
    assert open_ == {"CVE-2", "CVE-3", "CVE-4"}
    assert conn.execute("SELECT resolved_at IS NOT NULL FROM findings WHERE vuln_id = 'CVE-1'").fetchone()[0]

    # b disappears entirely -> no longer counted
    write_run(tmp_path, "r3", {"a": [vuln("CVE-2")]})
    importer.import_run(conn, tmp_path / "r3")
    assert {r[0] for r in conn.execute("SELECT vuln_id FROM v_findings")} == {"CVE-2"}


def test_password_rules_and_lockout(conn):
    with pytest.raises(ValueError):
        auth.create_user(conn, "alix", "short")
    auth.create_user(conn, "Alix", "a-long-enough-password", "admin")
    assert auth.check_password(conn, "alix", "a-long-enough-password")[0] is not None
    for _ in range(auth.MAX_FAILED):
        assert auth.check_password(conn, "alix", "wrong-password!!")[0] is None
    user, reason = auth.check_password(conn, "alix", "a-long-enough-password")
    assert user is None and reason == "locked"


def test_totp_no_replay(conn):
    uid = auth.create_user(conn, "bob", "a-long-enough-password")
    secret = auth.new_totp_secret()
    code = pyotp.TOTP(secret).now()
    assert auth.verify_totp(conn, uid, secret, code)
    assert not auth.verify_totp(conn, uid, secret, code)
    assert not auth.verify_totp(conn, uid, secret, "12345")


@pytest.fixture
def client(tmp_path):
    settings = Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)
    from sentinel.web import create_app
    app = create_app(settings)
    c = connect(settings.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))   # the owner
    c.commit()
    c.close()
    return TestClient(app), settings


def csrf(html):
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def test_login_flow_with_2fa(client):
    tc, settings = client
    assert 'data-test="landing-login"' in tc.get("/", follow_redirects=False).text     # anonymous /: landing page
    assert tc.get("/me", follow_redirects=False).headers["location"] == "/login"

    page = tc.get("/login").text
    r = tc.post("/login", data={"username": "alix", "password": "nope-nope-nope", "csrf": csrf(page)})
    assert r.status_code == 401
    r = tc.post("/login", data={"username": "alix", "password": "a-long-enough-password", "csrf": "bad"})
    assert r.status_code == 400

    page = tc.get("/login").text
    r = tc.post("/login", data={"username": "alix", "password": "a-long-enough-password", "csrf": csrf(page)},
                follow_redirects=False)
    assert r.headers["location"] == "/2fa/setup"
    # password alone does not open the app
    assert tc.get("/me", follow_redirects=False).status_code == 303

    page = tc.get("/2fa/setup").text
    secret = re.search(r"<code>([A-Z2-7]+)</code>", page).group(1)
    r = tc.post("/2fa/setup", data={"code": pyotp.TOTP(secret).now(), "csrf": csrf(page)}, follow_redirects=False)
    assert r.headers["location"] == "/"
    home = tc.get("/")
    assert home.status_code == 200 and "No data yet" in tc.get("/s/redwood-staging/").text
    assert "default-src 'self'" in home.headers["content-security-policy"]
    for path in ("/findings?p=4", "/targets", "/audit"):
        assert tc.get(path).status_code == 200, path

    tc.post("/logout", data={"csrf": csrf(home.text)})
    assert tc.get("/me", follow_redirects=False).status_code == 303


def login(tc, username="alix", password="a-long-enough-password", secret=None):
    page = tc.get("/login").text
    r = tc.post("/login", data={"username": username, "password": password, "csrf": csrf(page)},
                follow_redirects=False)
    page = tc.get(r.headers["location"]).text
    if secret is None:
        secret = re.search(r"<code>([A-Z2-7]+)</code>", page).group(1)
    r = tc.post(r.headers["location"], data={"code": pyotp.TOTP(secret).now(), "csrf": csrf(page)},
                follow_redirects=False)
    assert r.headers["location"] in ("/", "/fleet")    # /fleet: more than one server (part 2)
    return secret


def write_infra_run(inbox):
    """A schema-2 run: one public shop project with a container and a lockfile."""
    d = write_run(inbox, "r1", {"shop-php": [vuln("CVE-1", sev="CRITICAL", fixed=""), vuln("CVE-2")],
                                "/var/www/docker/shop/composer.lock": [vuln("CVE-3", pkg="guzzle")]})
    meta = json.loads((d / "meta.json").read_text())
    meta["scans"][1]["kind"] = "lockfile"
    meta["scans"][1].update(project="shop", path="/var/www/docker/shop")
    meta.update(schema=2, os="debian 12", kernel_info={"release": "6.1.0-1-amd64", "version": "6.1.1-1"},
                projects=[{"name": "shop", "path": "/var/www/docker/shop", "lockfiles": ["composer.lock"]}],
                containers=[{"name": "shop-php", "image": "shop-php", "project": "shop", "status": "Up",
                             "workdir": "/var/www/docker/shop", "virtual_host": "shop.example.com",
                             "networks": ["nginx-proxy"], "ports": ""},
                            {"name": "proxy", "image": "nginxproxy/nginx-proxy", "project": "proxy",
                             "status": "Up", "ports": "0.0.0.0:443->443/tcp"}],
                listeners=[{"addr": "0.0.0.0", "port": 443, "public": True},
                           {"addr": "0.0.0.0", "port": 2222, "public": True}],
                ssh_ports=[2222])
    (d / "meta.json").write_text(json.dumps(meta))
    return d


def test_pages_with_data(client, tmp_path):
    tc, settings = client
    c = connect(settings.db_path)
    importer.import_run(c, write_infra_run(tmp_path / "inbox"))
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES('CVE-1', 0, 0.9)")
    c.commit()
    c.close()
    login(tc)
    home = tc.get("/s/redwood-staging/").text
    assert "Security overview" in home and "shop" in home
    m = tc.get("/map").text
    assert "/project/shop" in m and "shop.example.com" in m and ":2222" in m
    assert "/project/shop" in tc.get("/areas").text
    area = tc.get("/project/shop/vulns").text
    assert "CVE-1" in area and "composer.lock" in tc.get("/project/shop/containers").text
    old = tc.get("/areas/shop?x=1", follow_redirects=False)  # old links keep working
    assert old.status_code == 307 and old.headers["location"] == "/s/redwood-staging/project/shop?x=1"
    assert "CVE-1" in tc.get("/areas/shop").text
    assert "CVE-3" in tc.get("/findings?area=shop&p=4").text
    assert "CVE-3" not in tc.get("/findings?area=shop&kind=image&p=4").text
    for path in ("/vuln/CVE-1", "/targets", "/audit", "/admin/users"):
        assert tc.get(path).status_code == 200, path
    assert tc.get("/areas/nope").status_code == 404
    assert tc.get("/project/nope").status_code == 404


def test_invite_accept_and_delete(client, tmp_path):
    tc, settings = client
    login(tc)
    page = tc.get("/admin/users").text
    r = tc.post("/admin/users/invite", data={"username": "maria", "email": "", "roles": "1:viewer",
                                             "csrf": csrf(page)})
    link = re.search(r"(/invite/[A-Za-z0-9_-]+)", r.text).group(1)

    other = TestClient(tc.app)
    page = other.get(link).text
    assert "maria" in page
    r = other.post(link, data={"password": "maria-long-password", "password2": "maria-long-password",
                               "csrf": csrf(page)}, follow_redirects=False)
    assert r.headers["location"] == "/2fa/setup"
    assert other.get(link).status_code == 410            # one use only
    secret = re.search(r"<code>([A-Z2-7]+)</code>", other.get("/2fa/setup").text).group(1)
    page = other.get("/2fa/setup").text
    r = other.post("/2fa/setup", data={"code": pyotp.TOTP(secret).now(), "csrf": csrf(page)},
                   follow_redirects=False)
    assert r.headers["location"] == "/" and other.get("/").status_code == 200

    c = connect(settings.db_path)
    uid = c.execute("SELECT id FROM users WHERE username = 'maria'").fetchone()[0]
    me = c.execute("SELECT id FROM users WHERE username = 'alix'").fetchone()[0]
    c.close()
    page = tc.get("/admin/users").text
    tc.post(f"/admin/users/{me}/delete", data={"csrf": csrf(page)})
    tc.post(f"/admin/users/{uid}/delete", data={"csrf": csrf(page)})
    c = connect(settings.db_path)
    assert [r[0] for r in c.execute("SELECT username FROM users")] == ["alix"]
    c.close()


def test_viewer_cannot_admin(client):
    tc, settings = client
    c = connect(settings.db_path)
    auth.create_user(c, "view", "a-long-enough-password", "viewer", server_ids=(1,))
    access.set_projects(c, c.execute("SELECT id FROM users WHERE username = 'view'").fetchone()[0], 1, {"*"}, "test")   # roles: all projects, as before
    c.close()
    login(tc, "view")
    assert tc.get("/admin/users").status_code == 403
    page = tc.get("/").text
    assert tc.post("/admin/users/invite", data={"username": "x1", "role": "admin",
                                                "csrf": csrf(page)}).status_code == 403


def test_digest_html(conn, tmp_path):
    from sentinel import mailer
    importer.import_run(conn, write_infra_run(tmp_path / "inbox"))
    conn.execute("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES('CVE-1', 1, 0.9)")
    subject, text, html = mailer.build_digest(conn, "2000-01-01", "https://s.example")
    assert subject == "[redwood-staging] 1 new urgent vulnerabilities (1 P1)"
    assert "CVE-1" in text and "CVE-1" in html and "https://s.example/s/redwood-staging/vuln/CVE-1" in html


def test_findings_and_audit_are_paged_and_sorted(client, tmp_path):
    tc, settings = client
    c = connect(settings.db_path)
    importer.import_run(c, write_infra_run(tmp_path / "inbox"))
    for i in range(130):
        c.execute("INSERT INTO audit(ts, username, ip, action, detail) VALUES(?, 'bob', '1.2.3.4', 'note', ?)",
                  (f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}", f"entry {i}"))
    c.commit()
    total = c.execute("SELECT COUNT(DISTINCT vuln_id) FROM v_findings").fetchone()[0]
    c.close()
    login(tc)
    page = tc.get("/findings?p=4&per=25").text
    assert f"of <b>{total}</b> vulnerabilities" in page and 'sortlink' in page
    ids = list(dict.fromkeys(re.findall(r'href="/s/redwood-staging/vuln/([^"#]+)"', tc.get("/findings?p=4&sort=vuln&dir=asc").text)))
    assert ids == sorted(ids) and len(ids) == total
    assert list(dict.fromkeys(re.findall(r'href="/s/redwood-staging/vuln/([^"#]+)"', tc.get("/findings?p=4&sort=vuln&dir=desc").text))) == ids[::-1]
    assert tc.get("/findings?p=4&sort=drop table&page=999").status_code == 200       # unknown sort / page clamp
    a1 = tc.get("/audit?per=50").text
    assert "entry 129" in a1 and "entry 79" not in a1 and "page=3" in a1
    a3 = tc.get("/audit?per=50&page=3").text
    assert "entry 0<" in a3 and "entry 129" not in a3
    assert "entry 7<" in tc.get("/audit?q=entry+7").text and "entry 8<" not in tc.get("/audit?q=entry+7").text
