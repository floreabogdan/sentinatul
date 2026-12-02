"""Multi-server part 1, task 4: server registry, probe tokens, config.json, CLI and the Servers admin page."""
import datetime as dt
import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel import auth, servers
from sentinel.config import Settings
from sentinel.db import connect
from tests.test_sentinel import csrf, login

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def conn(tmp_path):
    c = connect(tmp_path / "s.db")
    yield c
    c.close()


def settings_for(tmp_path):
    return Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False,
                    base_url="https://sentinel.example")


@pytest.fixture
def web(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    auth.create_user(c, "bob", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'bob'", (auth.SUPERADMIN_EMAIL,))   # the owner
    auth.create_user(c, "ana", "a-long-enough-password", "viewer")
    c.close()
    from sentinel.web import create_app
    return TestClient(create_app(s)), s


def test_add_returns_token_once_and_stores_hash(conn):
    sid, token = servers.add(conn, "meridian", "MERIDIAN", "5.6.7.8", 38501, roots=["/var/www"], ban="nginx",
                             actions=["remove_key", "ban_ip"], note="corporate")
    assert token.startswith("sp_") and len(token) > 40
    row = servers.get(conn, sid)
    assert row["token_hash"] == servers.token_hash(token) and token not in tuple(str(v) for v in row)
    assert row["expected_ports"] == "80,443,38501" and row["variant"] == "full" and row["enabled"] == 1
    assert servers.by_token(conn, token)["id"] == sid
    assert servers.by_token(conn, "sp_x") is None and servers.by_token(conn, "") is None
    a = conn.execute("SELECT * FROM audit WHERE action = 'server added'").fetchone()
    assert "meridian" in a["detail"] and token not in a["detail"]
    with pytest.raises(servers.ServerError):
        servers.add(conn, "meridian", "again", "5.6.7.9", 22)             # slug taken
    for bad in ({"slug": "Bad_Slug"}, {"slug": "latest"}, {"slug": "redwood-staging"}, {"variant": "local"}, {"ban": "iptables"}, {"actions": ["rm_rf"]},
                {"ssh_port": 0}, {"address": "not-an-ip"}, {"roots": ["relative/path"]}):
        args = {"slug": "birch", "name": "birch", "address": "1.2.3.4", "ssh_port": 22, **bad}
        with pytest.raises(servers.ServerError):
            servers.add(conn, **args)
    assert servers.by_slug(conn, "birch") is None


def test_probe_config_and_health(conn, tmp_path):
    sid, token = servers.add(conn, "meridian", "MERIDIAN", "5.6.7.8", 38501, roots=["/var/www"], ban="nginx",
                             actions=["ban_ip"])
    cfg = servers.probe_config(settings_for(tmp_path), servers.get(conn, sid), token)
    assert cfg == {"server": "meridian", "url": "https://sentinel.example", "token": token,
                   "project_roots": ["/var/www"], "docker": True, "max_upload_mb": 50, "actions": ["ban_ip"],
                   "protected_ips": ["66.77.77.30", "11.22.33.44", "5.6.7.8"], "protected_keys": [],
                   "ban": "nginx", "updates": "manual",
                   "indicators": {"enabled": False, "send_samples": False, "magento_db": False,
                                  "expected_ports": [80, 443, 38501]},
                   "logs": [], "image_libs": True, "image_libs_max_new": 5, "backups": []}
    now = dt.datetime(2026, 11, 24, 12, 0, tzinfo=dt.timezone.utc)
    ago = lambda **kw: (now - dt.timedelta(**kw)).isoformat(timespec="seconds")
    conn.execute("UPDATE servers SET last_upload_at = ?, last_inventory_at = ?, last_poll_at = ?, probe_sha256 = ?"
                 " WHERE id = ?", (ago(hours=1), ago(hours=20), ago(minutes=2), servers.release_sha256() or "x", sid))
    h = servers.health(servers.get(conn, sid), now=now)
    assert h == {"audit_stale": False, "inventory_stale": False, "outdated": False, "poll_stale": False,
                 "paused": False}
    conn.execute("UPDATE servers SET last_upload_at = ?, last_inventory_at = ?, last_poll_at = ? WHERE id = ?",
                 (ago(hours=4), ago(hours=31), ago(minutes=6), sid))
    h = servers.health(servers.get(conn, sid), now)
    assert h["audit_stale"] and h["inventory_stale"] and h["poll_stale"]
    servers.release_sha256.cache_clear()
    probe = tmp_path / "sentinel-probe.py"
    probe.write_text("print('probe')\n")
    orig = servers.RELEASE
    servers.RELEASE = probe
    try:
        assert servers.release_sha256() and servers.health(servers.get(conn, sid), now)["outdated"]
    finally:
        servers.RELEASE = orig
        servers.release_sha256.cache_clear()
    assert not any(servers.health(servers.local(conn), now).values())     # the local server does not upload


def test_rotate_and_disable_invalidate_token(conn):
    sid, token = servers.add(conn, "meridian", "MERIDIAN", "5.6.7.8", 22)
    new = servers.rotate(conn, sid)
    assert new != token and servers.by_token(conn, token) is None and servers.by_token(conn, new)["id"] == sid
    servers.set_enabled(conn, sid, False)
    assert servers.by_token(conn, new) is None
    servers.set_enabled(conn, sid, True)
    assert servers.by_token(conn, new)["id"] == sid
    servers.update(conn, sid, name="MERIDIAN 2", note="n", actions=["remove_key"], project_roots=["/srv"],
                   expected_ports="80,443,2222", ban="firewall")
    row = servers.get(conn, sid)
    assert (row["name"], row["note"], json.loads(row["actions"]), json.loads(row["project_roots"]),
            row["expected_ports"], row["ban"]) == ("MERIDIAN 2", "n", ["remove_key"], ["/srv"], "80,443,2222", "firewall")
    with pytest.raises(servers.ServerError):
        servers.update(conn, sid, token_hash="x")
    with pytest.raises(servers.ServerError):
        servers.update(conn, sid, expected_ports="80,http")


def test_local_server_cannot_be_disabled(conn, web):
    for call in (lambda: servers.set_enabled(conn, 1, False), lambda: servers.rotate(conn, 1)):
        with pytest.raises(servers.ServerError):
            call()
    assert servers.local(conn)["enabled"] == 1 and servers.local(conn)["token_hash"] is None
    assert servers.by_token(conn, "") is None
    tc, s = web
    login(tc, "bob")
    page = tc.get("/admin/servers/1").text
    assert 'action="/admin/servers/1/disable"' not in page and 'action="/admin/servers/1/rotate"' not in page
    tok = csrf(page)
    for path in ("disable", "rotate"):
        tc.post(f"/admin/servers/1/{path}", data={"csrf": tok})
    c = connect(s.db_path)
    row = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    c.close()
    assert row["enabled"] == 1 and row["token_hash"] is None


def test_split_roots():
    assert servers.split_roots("/var/www\n/srv, /opt/a  /b") == ["/var/www", "/srv", "/opt/a", "/b"]
    assert servers.split_roots("  ") == []


def test_cli_server_add_prints_config(tmp_path):
    env = {**os.environ, "SENTINEL_DB": str(tmp_path / "cli.db"), "SENTINEL_BASE_URL": "https://sentinel.example"}

    def cli(*args):
        return subprocess.run([sys.executable, "-m", "sentinel", "server", *args], cwd=ROOT, env=env,
                              capture_output=True, text=True, timeout=60)

    r = cli("add", "meridian", "--name", "MERIDIAN", "--address", "5.6.7.8", "--ssh-port", "38501", "--roots", "/var/www",
            "/srv", "--ban", "nginx", "--actions", "remove_key,ban_ip", "--note", "corporate")
    assert r.returncode == 0, r.stderr
    # staging-on-probe review R2-1: by default the key goes to a private file; stdout gets only its path
    path = Path(r.stdout.strip())
    assert "sp_" not in r.stdout + r.stderr and path.parent == tmp_path / "probe-configs"
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700
    cfg = json.loads(path.read_text())
    assert cfg["server"] == "meridian" and cfg["token"].startswith("sp_") and cfg["url"] == "https://sentinel.example"
    assert cfg["project_roots"] == ["/var/www", "/srv"] and cfg["actions"] == ["remove_key", "ban_ip"]
    r2 = cli("rotate", "--stdout", "meridian")                     # --stdout: the config itself, asked for explicitly
    assert r2.returncode == 0 and json.loads(r2.stdout)["token"] not in (cfg["token"], "")
    assert cli("disable", "meridian").returncode == 0
    out = cli("list").stdout
    assert "meridian" in out and "redwood-staging" in out and "disabled" in out and "sp_" not in out
    assert cli("enable", "meridian").returncode == 0
    bad = cli("disable", "redwood-staging")
    assert bad.returncode != 0 and bad.stdout == ""
    assert cli("add", "meridian", "--name", "x", "--address", "1.2.3.4", "--ssh-port", "22").returncode != 0
    assert cli("add", "other", "--name", "x", "--address", "1.2.3.4", "--ssh-port", "22",
               "--ban", "iptables").returncode != 0


def test_servers_page_admin_only(web):
    tc, s = web
    login(tc, "ana")
    assert tc.get("/admin/servers").status_code == 403
    assert tc.get("/admin/servers/1").status_code == 404
    tc.post("/logout", data={"csrf": csrf(tc.get("/").text)})
    login(tc, "bob")
    page = tc.get("/admin/servers").text
    assert "redwood-staging" in page and 'href="/admin/servers"' in page
    r = tc.post("/admin/servers/add", data={"csrf": csrf(page), "slug": "meridian", "name": "MERIDIAN", "address": "5.6.7.8",
                                            "ssh_port": "38501", "variant": "full", "roots": "/var/www, /srv",
                                            "ban": "nginx", "actions": ["remove_key", "ban_ip"], "note": "corporate"})
    assert r.status_code == 200
    # probe-fleet B11: the key in its own box, config.json without it (install bundle flow)
    m = re.search(r'id="probe-key-value" class="result">(sp_[^<]+)<', r.text)
    assert m and "<pre" in r.text and "data-copy" in r.text and '"token": ""' in html.unescape(r.text)
    assert "/opt/sentinel-probe/config.json" in r.text and "/etc/sentinel-probe" not in r.text
    token = m.group(1)
    page = tc.get("/admin/servers").text
    assert "MERIDIAN" in page and "5.6.7.8" in page and token not in page
    c = connect(s.db_path)
    assert json.loads(servers.by_slug(c, "meridian")["project_roots"]) == ["/var/www", "/srv"]
    c.close()
    assert "language packages inside images not scanned" in tc.get("/admin/servers/2").text
    c = connect(s.db_path)
    sid = servers.by_slug(c, "meridian")["id"]
    five = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=5, minutes=1)).isoformat(timespec="seconds")
    c.execute("UPDATE servers SET last_upload_at = ?, probe_version = '1.4.2' WHERE id = ?", (five, sid))
    c.commit()
    c.close()
    page = tc.get("/admin/servers").text
    assert "<b>5h ago</b>" in page and "late" in page and "1.4.2" in page   # upload limit is 3h
    assert "<b>5h ago</b>" in tc.get(f"/admin/servers/{sid}").text
    c = connect(s.db_path)
    c.execute("UPDATE servers SET last_upload_at = '2099-01-01T00:00:00+00:00' WHERE id = ?", (sid,))
    c.commit()
    c.close()
    page = tc.get("/admin/servers").text
    assert "in the future" not in page and "2099-01-01 00:00" in page   # clock skew: exact time, no "ago"
    detail = tc.get(f"/admin/servers/{sid}").text
    assert token not in detail and f'action="/admin/servers/{sid}/key"' in detail    # new key: tests/test_probe_key.py
    assert tc.post(f"/admin/servers/{sid}/rotate", data={"csrf": csrf(detail)}).status_code in (404, 405)
    tc.post(f"/admin/servers/{sid}/edit", data={"csrf": csrf(detail), "name": "MERIDIAN corp", "address": "5.6.7.8",
                                                "note": "n2", "expected_ports": "80,443,38501", "roots": "/var/www",
                                                "ban": "nginx", "actions": ["ban_ip"]})
    tc.post(f"/admin/servers/{sid}/disable", data={"csrf": csrf(detail)})
    c = connect(s.db_path)
    row = servers.get(c, sid)
    assert row["name"] == "MERIDIAN corp" and row["enabled"] == 0 and json.loads(row["actions"]) == ["ban_ip"]
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action LIKE 'server%'").fetchone()[0] >= 3   # added, edited, disabled
    c.close()
    # a bad form is refused without creating anything
    r = tc.post("/admin/servers/add", data={"csrf": csrf(detail), "slug": "X!", "name": "x", "address": "1.2.3.4",
                                            "ssh_port": "22"}, follow_redirects=True)
    assert "sp_" not in r.text and "Slug" in r.text
