"""staging-on-probe: the probe on redwood-staging, Sentinel's own host (server 1).

servers.is_local keeps answering "Sentinel runs here" (CrowdSec, AI keys, lifecycle buttons); the new
servers.uses_probe answers the transport question (request files for the root agent vs the probe API)."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from sentinel import actions, auth, hostaudit, servers
from sentinel.db import LOCAL_SERVER, connect, migrate_collector
from tests.test_phase23 import settings_for

ALL = ["remove_key", "ban_ip", "unban_ip", "restart_container", "update_container"]
STATUS = {"version": "1.3.0", "actions": ALL, "ban": {"method": "nginx-proxy", "active": True},
          "update_container": "enabled", "release_seq": 2}


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))
    c.commit()
    hostaudit._cache.clear()
    yield s, c
    c.close()


def local_on_probe(c, token="sp_local-token"):
    """Server 1 switched to the probe the way `server use-probe` does it (A6), with a 1.3 status."""
    c.execute("UPDATE servers SET collector = 'probe', token_hash = ?, actions = ?, ban = 'nginx-proxy'"
              " WHERE id = 1", (servers.token_hash(token), json.dumps(ALL)))
    c.commit()
    servers.record_status(c, servers.get(c, LOCAL_SERVER), status=STATUS)
    return servers.get(c, LOCAL_SERVER)


def user(c, name="alix"):
    return c.execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()


# ---------- A1: collector column, uses_probe, transport ----------

def test_migrate_collector_local_is_collector(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 22)
    assert [tuple(r) for r in c.execute("SELECT id, collector FROM servers ORDER BY id")] == [(1, "collector"), (sid, "probe")]
    c.close()
    # an older DB without the column: the local server stays on the collector, the remote ones get 'probe'
    raw = sqlite3.connect(s.db_path)
    raw.execute("ALTER TABLE servers DROP COLUMN collector")
    raw.commit()
    raw.close()
    c = connect(s.db_path)
    assert {r[0]: r[1] for r in c.execute("SELECT id, collector FROM servers")} == {1: "collector", sid: "probe"}
    migrate_collector(c)                       # idempotent: a second run changes nothing
    c.execute("UPDATE servers SET collector = 'probe' WHERE id = 1")
    migrate_collector(c)
    assert c.execute("SELECT collector FROM servers WHERE id = 1").fetchone()[0] == "probe"
    c.close()


def test_uses_probe_remote_true_local_false(env):
    s, c = env
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 22)
    assert servers.uses_probe(servers.get(c, sid))
    assert not servers.uses_probe(servers.get(c, LOCAL_SERVER))
    assert not servers.uses_probe(None)                 # None means "the local server" everywhere
    assert servers.uses_probe(local_on_probe(c))


def test_by_token_matches_local_when_uses_probe(env):
    s, c = env
    local_on_probe(c, "sp_abc")
    assert servers.by_token(c, "sp_abc")["id"] == LOCAL_SERVER
    assert servers.by_token(c, "sp_other") is None


def test_by_token_ignores_local_with_collector(env):
    s, c = env
    c.execute("UPDATE servers SET token_hash = ? WHERE id = 1", (servers.token_hash("sp_abc"),))
    c.commit()
    assert servers.by_token(c, "sp_abc") is None        # a stray hash on the collector row opens nothing


def test_local_probe_actions_go_to_pending_for(env, monkeypatch):
    s, c = env
    local = local_on_probe(c)
    monkeypatch.setattr(actions.auth, "step_up", lambda *a, **k: "ok")
    assert actions.allowed(local) == tuple(ALL)           # what the probe reports ∩ what Sentinel enables
    aid = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7", "hours": 24}, "alix", server=local)
    actions.approve(c, s, aid, user(c), "123456")
    items = actions.pending_for(c, s, servers.get(c, LOCAL_SERVER))
    assert [(i["id"], i["kind"]) for i in items] == [(aid, "ban_ip")]
    assert actions.record_result(c, servers.get(c, LOCAL_SERVER), aid, True, "banned")
    assert actions.get(c, aid)["status"] == "done"


def test_approve_local_probe_writes_no_request_file(env, monkeypatch):
    s, c = env
    local = local_on_probe(c)
    monkeypatch.setattr(actions.auth, "step_up", lambda *a, **k: "ok")
    aid = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7", "hours": 24}, "alix", server=local)
    actions.approve(c, s, aid, user(c), "123456")
    rid = hostaudit.request_removal(c, s, {"user": "dev", "fingerprint": "SHA256:x"}, "alix", local)
    assert not (s.host_dir / "requests").exists() or not list((s.host_dir / "requests").iterdir())
    assert actions.get(c, aid)["status"] == "queued"
    assert tuple(c.execute("SELECT status, server_id FROM key_requests WHERE id = ?", (rid,)).fetchone()) == ("pending", 1)
    # the collector way is unchanged: a request file for the root agent
    c.execute("UPDATE servers SET collector = 'collector' WHERE id = 1")
    c.commit()
    aid2 = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.8", "hours": 24}, "alix")
    actions.approve(c, s, aid2, user(c), "123456")
    assert (s.host_dir / "requests" / f"{aid2}.json").exists()
    assert actions.pending_for(c, s, servers.get(c, LOCAL_SERVER)) == []


def test_write_request_refused_when_uses_probe(env):
    s, c = env
    local = local_on_probe(c)
    with pytest.raises(hostaudit.TransportError):
        hostaudit.write_request(s, "r1", {"action": "ban_ip"}, server=local)
    assert not (s.host_dir / "requests").exists()
    c.execute("UPDATE servers SET collector = 'collector' WHERE id = 1")
    c.commit()
    hostaudit.write_request(s, "r2", {"action": "ban_ip"}, server=servers.get(c, LOCAL_SERVER))  # collector path
    assert (s.host_dir / "requests" / "r2.json").exists()
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 22)
    with pytest.raises(hostaudit.TransportError):          # a remote server never gets a file here
        hostaudit.write_request(s, "r3", {"action": "ban_ip"}, server=servers.get(c, sid))


def test_is_local_unchanged(env):
    s, c = env
    local = local_on_probe(c)
    assert servers.is_local(local) and servers.is_local(None)
    assert servers.lifecycle(local) == "active"
    with pytest.raises(servers.ServerError):              # never disabled, never archived, no lifecycle buttons
        servers.set_enabled(c, LOCAL_SERVER, False)
    # a new probe key: since review I2 also for the local server once it uses the probe (test_rotate_local_...)


def test_expire_delivered_covers_local_on_probe(env, monkeypatch):
    s, c = env
    local = local_on_probe(c)
    monkeypatch.setattr(actions.auth, "step_up", lambda *a, **k: "ok")
    aid = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7", "hours": 24}, "alix", server=local)
    actions.approve(c, s, aid, user(c), "123456")
    actions.pending_for(c, s, servers.get(c, LOCAL_SERVER))
    c.execute("UPDATE actions SET delivered_at = '2000-01-01T00:00:00+00:00' WHERE id = ?", (aid,))
    c.commit()
    assert actions.expire_delivered(c) == 1
    assert actions.get(c, aid)["status"] == "failed"


# ---------- A2: the local probe config ----------

def local_config(s, c):
    return servers.probe_config(s, servers.get(c, LOCAL_SERVER), "sp_t")


def test_probe_config_local_has_proxy_certs_lynis(env):
    s, c = env
    cfg = local_config(s, c)
    assert cfg["server"] == "redwood-staging" and cfg["project_roots"] == ["/var/www/docker", "/var/www/utils"]
    assert cfg["proxy_conf"] == "/var/www/utils/nginxProxy/conf" and cfg["proxy_container"] == "proxy-nginx-proxy"
    assert cfg["cert_dirs"] == ["/var/www/utils/nginxProxy/certs", "/etc/letsencrypt/live", "/etc/nginx/ssl",
                                "/etc/apache2/ssl"]
    assert cfg["lynis"] == "/opt/lynis"
    assert cfg["protected_ips"] == ["66.77.77.30", "11.22.33.44"]


def test_probe_config_local_all_actions_nginx_proxy(env):
    s, c = env
    cfg = local_config(s, c)
    assert cfg["actions"] == ALL and cfg["ban"] == "nginx-proxy"
    cfg["cert_dirs"].append("/x")                                  # a copy: the module constant stays
    assert "/x" not in servers.LOCAL_PROBE["cert_dirs"]


def test_probe_config_local_updates_manual(env):
    s, c = env
    assert servers.get(c, LOCAL_SERVER)["update_policy"] == "auto"      # Redwood's own server
    object.__setattr__(s, "probe_auto_update", True)
    assert local_config(s, c)["updates"] == "manual"                # the canary: only Update now


def test_probe_config_remote_unchanged(env):
    s, c = env
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 22, roots=["/var/www"], ban="nginx", actions=["ban_ip"])
    cfg = servers.probe_config(s, servers.get(c, sid), "sp_t")
    assert set(cfg) - {"indicators", "logs", "image_libs", "image_libs_max_new", "backups"} == {"server", "url", "token", "project_roots", "docker", "max_upload_mb", "actions",
                        "protected_ips", "protected_keys", "ban", "updates"}
    assert cfg["actions"] == ["ban_ip"] and cfg["ban"] == "nginx" and cfg["project_roots"] == ["/var/www"]


def test_probe_config_loads_in_probe(env, tmp_path):
    from tests.test_probe import PROBE, _load
    probe = _load(PROBE, "sentinel_probe_local_cfg")
    s, c = env
    p = tmp_path / "config.json"
    p.write_text(json.dumps(local_config(s, c)))
    cfg = probe.load_config(str(p), dry_run=True)
    assert cfg["lynis"] == "/opt/lynis" and cfg["updates"] == "manual"
    agent = probe.make_agent(cfg, state=tmp_path / "state", own=[], runner=lambda *a, **k: (0, ""))
    assert type(agent.ban).__name__ == "NginxProxyBan"
    assert "11.22.33.44" in agent.protect and "66.77.77.30" in agent.protect


# ---------- A3: the shadow probe rs-shadow ----------

def test_add_shadow_creates_rs_shadow_once(env):
    s, c = env
    sid, token = servers.add_shadow(c, s, by="alix")
    sh = servers.get(c, sid)
    assert sh["slug"] == "rs-shadow" and sh["name"] == "redwood-staging (shadow)" and sh["shadow_of"] == LOCAL_SERVER
    assert sh["enabled"] == 1 and sh["address"] == "" and sh["collector"] == "probe"
    assert servers.is_shadow(sh) and not servers.is_shadow(servers.get(c, LOCAL_SERVER))
    assert servers.by_token(c, token)["id"] == sid and sh["token_hash"] != token          # only the hash kept
    with pytest.raises(servers.ServerError, match="already exists"):
        servers.add_shadow(c, s)
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'server added' AND server_id = ?",
                     (sid,)).fetchone()[0] == 1
    # the owner's mail scopes are not copied: no mail about the shadow
    assert c.execute("SELECT COUNT(*) FROM user_scopes WHERE server_id = ?", (sid,)).fetchone()[0] == 0
    # the label of 11.22.33.44 stays redwood-staging
    assert servers.address_labels(c)["11.22.33.44"].startswith("redwood-staging")
    assert "redwood-staging (shadow)" not in servers.address_labels(c).values()


def test_shadow_config_has_no_actions_no_ban(env):
    s, c = env
    sid, token = servers.add_shadow(c, s)
    cfg = servers.probe_config(s, servers.get(c, sid), token)
    assert cfg["server"] == "rs-shadow" and cfg["token"] == token
    assert cfg["actions"] == [] and cfg["ban"] == "none" and cfg["updates"] == "manual"
    assert cfg["project_roots"] == ["/var/www/docker", "/var/www/utils"] and cfg["lynis"] == "/opt/lynis"
    assert cfg["cert_dirs"][0] == "/var/www/utils/nginxProxy/certs"
    assert {"66.77.77.30", "11.22.33.44"} <= set(cfg["protected_ips"])
    # even a probe that claims it can act gets nothing: the server row allows no action
    servers.record_status(c, servers.get(c, sid), status=STATUS)
    assert actions.allowed(servers.get(c, sid)) == ()
    with pytest.raises(actions.ActionError):
        actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7"}, "alix", server=servers.get(c, sid))


def test_shadow_not_in_fleet_or_mails(env):
    from sentinel import access, accessreq, importer
    s, c = env
    sid, _ = servers.add_shadow(c, s)
    meridian, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 22)
    assert [r["slug"] for r in servers.enabled(c)] == ["redwood-staging", "meridian"]
    assert sid not in {r["id"] for r in access.visible_servers(c, user(c))}               # not even the owner
    auth.create_user(c, "dev", "a-long-enough-password", "viewer")
    c.execute("INSERT INTO server_members(user_id, server_id, role) SELECT id, ?, 'manager' FROM users"
              " WHERE username = 'dev'", (sid,))      # a stray membership still shows nothing
    c.commit()
    assert sid not in {r["id"] for r in access.visible_servers(c, user(c, "dev"))}
    assert sid not in {r["id"] for r in access.managed_servers(c, user(c))}
    assert sid not in {r["id"] for r in accessreq.requestable(c, user(c, "dev"))}
    # the admin list (owner only) still has it, and its uploads are imported (parity reads them)
    assert sid in {r["id"] for r in servers.listing(c)}
    run = s.inbox / "rs-shadow" / "20261125T100000Z"
    run.mkdir(parents=True)
    (run / "meta.json").write_text(json.dumps({"server": "rs-shadow"}))
    assert run in importer.latest_runs(c, s.inbox)


def test_shadow_audit_dir_separate_from_data_host(env):
    s, c = env
    sid, _ = servers.add_shadow(c, s)
    assert hostaudit.audit_dir(s, servers.get(c, sid)) == s.host_dir / "servers" / "rs-shadow"
    assert hostaudit.audit_dir(s, servers.get(c, LOCAL_SERVER)) == s.host_dir


def test_shadow_counts_for_canary_servers(env):
    from sentinel import probeupdates
    s, c = env
    sid, _ = servers.add_shadow(c, s)
    servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 22)
    assert [r["slug"] for r in probeupdates.canary_servers(c, "redwood-staging")] == ["redwood-staging", "rs-shadow"]


def test_cli_add_shadow_prints_token_once(tmp_path):
    import os
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    env = {**os.environ, "SENTINEL_DB": str(tmp_path / "cli.db"), "SENTINEL_BASE_URL": "https://sentinel.example"}

    def cli(*args):
        return subprocess.run([sys.executable, "-m", "sentinel", "server", *args], cwd=root, env=env,
                              capture_output=True, text=True, timeout=60)

    r = cli("add-shadow")
    assert r.returncode == 0, r.stderr
    assert "sp_" not in r.stdout + r.stderr                       # review R2-1: only the file's path is printed
    cfg = json.loads(Path(r.stdout.strip()).read_text())
    assert cfg["server"] == "rs-shadow" and cfg["token"].startswith("sp_") and cfg["actions"] == []
    again = cli("add-shadow")
    assert again.returncode != 0 and "sp_" not in again.stdout + again.stderr
    out = cli("list").stdout
    assert "rs-shadow" in out and cfg["token"] not in out
    c = sqlite3.connect(tmp_path / "cli.db")
    assert c.execute("SELECT token_hash FROM servers WHERE slug = 'rs-shadow'").fetchone()[0] == \
        servers.token_hash(cfg["token"])


def test_shadow_events_never_mailed(env):
    from sentinel import mailer
    s, c = env
    object.__setattr__(s, "mail_to", ["ops@example.org"])
    sid, _ = servers.add_shadow(c, s)
    c.execute("INSERT INTO events(ts, source, kind, severity, title, server_id) VALUES(?, 'host', 'ssh_key_added', 'high', 'k', ?)",
              ("2026-11-25T10:00:00+00:00", sid))
    c.commit()
    assert mailer.send_events(c, s) == "rs-shadow: shadow, not mailed"
    assert c.execute("SELECT notified_at FROM events WHERE server_id = ?", (sid,)).fetchone()[0]


# ---------------------------------------------------------------- A6: server use-probe [--back]

def test_use_probe_sets_collector_and_token(env):
    s, c = env
    token = servers.use_probe(c, s, LOCAL_SERVER, by="alix")
    local = servers.get(c, LOCAL_SERVER)
    assert token.startswith("sp_") and local["collector"] == "probe" and servers.uses_probe(local)
    assert servers.by_token(c, token)["id"] == LOCAL_SERVER
    assert json.loads(local["actions"]) == ALL and local["ban"] == "nginx-proxy"
    # review I2: a second run is refused (it would kill the installed probe's key); `server rotate` is the way
    with pytest.raises(servers.ServerError, match="already uses the probe.*server rotate redwood-staging"):
        servers.use_probe(c, s, LOCAL_SERVER)
    assert servers.by_token(c, token)["id"] == LOCAL_SERVER


def test_rotate_local_only_on_the_probe(env):
    """review I2: redwood-staging gets a new probe key with `server rotate` once it uses the probe, never before."""
    s, c = env
    with pytest.raises(servers.ServerError, match="cannot be given a probe token"):
        servers.rotate(c, LOCAL_SERVER)
    token = servers.use_probe(c, s, LOCAL_SERVER)
    new = servers.rotate(c, LOCAL_SERVER, by="alix")
    assert servers.by_token(c, token) is None and servers.by_token(c, new)["id"] == LOCAL_SERVER
    assert c.execute("SELECT detail FROM audit WHERE action = 'server token rotated'").fetchone()[0] == "redwood-staging"


@pytest.mark.parametrize("argv", [["server", "add-shadow"], ["server", "use-probe", "redwood-staging"],
                                  ["server", "rotate", "redwood-staging"],
                                  ["server", "add", "web-9", "--name", "W", "--address", "192.0.2.9",
                                   "--ssh-port", "22"]])
def test_cli_writes_the_key_to_a_private_file(env, monkeypatch, capsys, argv):
    """review R2-1: the commands making a new key never print it (with `docker compose exec -T` there is no
    terminal to detect): the config goes to a new 600 file in data/probe-configs/ (700), stdout is its path."""
    from sentinel import __main__ as cli
    s, c = env
    monkeypatch.setenv("SENTINEL_DB", str(s.db_path))
    if argv[1] == "rotate":
        servers.use_probe(c, s, LOCAL_SERVER)
    cli.main(argv)
    out, err = capsys.readouterr()
    path = Path(out.strip())
    assert "sp_" not in out + err and "install it, then delete it" in err
    assert path.parent == s.db_path.parent / "probe-configs"
    assert path.stat().st_mode & 0o777 == 0o600 and path.parent.stat().st_mode & 0o777 == 0o700
    token = json.loads(path.read_text())["token"]
    assert servers.by_token(c, token) is not None


def test_cli_stdout_prints_the_config_only_when_asked(env, monkeypatch, capsys):
    from sentinel import __main__ as cli
    s, c = env
    monkeypatch.setenv("SENTINEL_DB", str(s.db_path))
    cli.main(["server", "add-shadow", "--stdout"])
    cfg = json.loads(capsys.readouterr().out)
    assert cfg["server"] == "rs-shadow" and servers.by_token(c, cfg["token"])["slug"] == "rs-shadow"
    assert not (s.db_path.parent / "probe-configs").exists()


def test_key_files_older_than_a_day_are_deleted(env):
    """review R3-2: a key file nobody installed (or a hand-run command left) is gone after 24 h, in every watch
    round and in `sync`; the audit names the files, never their content."""
    import os
    import time
    from sentinel import watch
    s, c = env
    folder = servers.key_dir(s)
    assert servers.prune_key_files(c, s) == 0            # no folder yet: nothing to do
    folder.mkdir(mode=0o700)
    old, new = folder / "rs-shadow-20261123T040000000000Z.json", folder / "redwood-staging-20261125T040000000000Z.json"
    for p in (old, new):
        p.write_text('{"token": "sp_secret"}')
    other = folder / "notes.txt"
    other.write_text("x")
    day_ago = time.time() - 25 * 3600
    os.utime(old, (day_ago, day_ago))
    os.utime(other, (day_ago, day_ago))
    out = watch.run_once(s, mail=False)
    assert out["key_files_deleted"] == 1
    assert not old.exists() and new.exists() and other.exists()
    detail = c.execute("SELECT detail FROM audit WHERE action = 'probe key files deleted'").fetchone()[0]
    assert old.name in detail and "sp_secret" not in detail and new.name not in detail
    assert watch.run_once(s, mail=False).get("key_files_deleted") is None     # nothing left to delete
    os.utime(new, (day_ago, day_ago))
    assert servers.prune_key_files(c, s) == 1 and not new.exists()


def test_sync_deletes_old_key_files(env, monkeypatch, capsys):
    import os
    import time
    from sentinel import __main__ as cli
    s, c = env
    monkeypatch.setenv("SENTINEL_DB", str(s.db_path))
    monkeypatch.setenv("SENTINEL_INBOX", str(s.inbox))
    cli.main(["server", "add-shadow"])
    path = Path(capsys.readouterr().out.strip())
    day_ago = time.time() - 25 * 3600
    os.utime(path, (day_ago, day_ago))
    with pytest.raises(SystemExit):        # no collector run in this empty inbox: sync stops after the prune
        cli.main(["sync", "--no-mail"])
    assert not path.exists() and '"probe_key_files_deleted": 1' in capsys.readouterr().out


def test_use_probe_disables_shadow(env):
    s, c = env
    sid, shadow_token = servers.add_shadow(c, s)
    servers.use_probe(c, s, LOCAL_SERVER)
    shadow = servers.get(c, sid)
    assert shadow["enabled"] == 0 and not servers.is_archived(shadow)       # kept for the parity report
    assert servers.by_token(c, shadow_token) is None               # its uploads are refused from now on


def test_switch_clears_shadow_key_and_keeps_it_disabled(env):
    """review I3: at the switch rs-shadow loses its key, and cannot be enabled again while redwood-staging uses the
    probe (CLI and web share set_enabled); after --back it can (the runbook gives it a new key then)."""
    s, c = env
    sid, shadow_token = servers.add_shadow(c, s)
    servers.use_probe(c, s, LOCAL_SERVER)
    assert servers.get(c, sid)["token_hash"] is None
    with pytest.raises(servers.ServerError, match="stays disabled while redwood-staging uses the probe"):
        servers.set_enabled(c, sid, True)
    assert servers.get(c, sid)["enabled"] == 0 and servers.by_token(c, shadow_token) is None
    servers.use_probe(c, s, LOCAL_SERVER, back=True)
    servers.set_enabled(c, sid, True)
    new = servers.rotate(c, sid)
    assert servers.by_token(c, new)["id"] == sid and servers.by_token(c, shadow_token) is None


def test_web_enable_shadow_refused_after_switch(tmp_path):
    from fastapi.testclient import TestClient
    from sentinel.web import create_app
    from tests.test_sentinel import csrf, login
    s = settings_for(tmp_path)
    app = create_app(s)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))
    c.commit()
    sid, _ = servers.add_shadow(c, s)
    servers.use_probe(c, s, LOCAL_SERVER)
    tc = TestClient(app)
    login(tc)
    r = tc.post(f"/admin/servers/{sid}/enable", data={"csrf": csrf(tc.get("/admin/servers").text)},
                follow_redirects=False)
    assert r.status_code == 303
    assert "stays disabled" in tc.get(r.headers["location"]).text
    assert servers.get(c, sid)["enabled"] == 0
    c.close()


def test_use_probe_refuses_with_pending_request_files(env, monkeypatch):
    s, c = env
    (s.host_dir / "requests").mkdir()
    (s.host_dir / "requests" / "a1.json").write_text("{}")
    with pytest.raises(servers.ServerError, match="request file"):
        servers.use_probe(c, s, LOCAL_SERVER)
    assert servers.get(c, LOCAL_SERVER)["collector"] == "collector"
    (s.host_dir / "requests" / "a1.json").unlink()
    # approved on the collector, the root agent's result not synced yet: it would reach the probe too
    monkeypatch.setattr(actions.auth, "step_up", lambda *a, **k: "ok")
    aid = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7", "hours": 24}, "alix")
    actions.approve(c, s, aid, user(c), "123456")
    (s.host_dir / "requests" / f"{aid}.json").unlink()            # the root agent took it, no result yet
    with pytest.raises(servers.ServerError, match="no result yet"):
        servers.use_probe(c, s, LOCAL_SERVER)
    assert servers.get(c, LOCAL_SERVER)["collector"] == "collector"


def test_use_probe_back_restores(env, monkeypatch):
    s, c = env
    token = servers.use_probe(c, s, LOCAL_SERVER)
    servers.record_status(c, servers.get(c, LOCAL_SERVER), status=STATUS)
    monkeypatch.setattr(actions.auth, "step_up", lambda *a, **k: "ok")
    aid = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7", "hours": 24}, "alix", server=servers.get(c, 1))
    actions.approve(c, s, aid, user(c), "123456")
    assert servers.use_probe(c, s, LOCAL_SERVER, back=True) is None
    local = servers.get(c, LOCAL_SERVER)
    assert local["collector"] == "collector" and local["token_hash"] is None and not servers.uses_probe(local)
    assert servers.by_token(c, token) is None
    a = actions.get(c, aid)
    assert a["status"] == "failed" and "old collector" in a["result"]       # never re-sent, never run twice
    assert actions.pending_for(c, s, local) == []


def test_use_probe_back_refused_on_the_collector(env, monkeypatch):
    """review I1: --back while server 1 is already on the collector (run twice, or before the switch) changes
    nothing: an approved collector action keeps its request file and stays open, the root agent runs it."""
    s, c = env
    monkeypatch.setattr(actions.auth, "step_up", lambda *a, **k: "ok")
    aid = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7", "hours": 24}, "alix")
    actions.approve(c, s, aid, user(c), "123456")
    status = actions.get(c, aid)["status"]
    with pytest.raises(servers.ServerError, match="already uses the old collector"):
        servers.use_probe(c, s, LOCAL_SERVER, back=True)
    assert actions.get(c, aid)["status"] == status and status in actions.OPEN
    assert (s.host_dir / "requests" / f"{aid}.json").exists()
    assert not c.execute("SELECT 1 FROM audit WHERE action = 'server collector'").fetchone()


def test_use_probe_audited(env):
    s, c = env
    servers.add_shadow(c, s)
    servers.use_probe(c, s, LOCAL_SERVER, by="alix", ip="66.77.77.30")
    servers.use_probe(c, s, LOCAL_SERVER, by="alix", back=True)
    log = [tuple(r) for r in c.execute("SELECT action, detail, server_id FROM audit WHERE action IN"
                                       " ('server collector', 'server disabled') ORDER BY id")]
    assert log[0] == ("server collector", "redwood-staging: switched to the probe (new probe key)", 1)
    assert log[1][0] == "server disabled" and log[1][1].startswith("rs-shadow")
    assert log[2] == ("server collector", "redwood-staging: back to the old collector", 1)


def test_use_probe_only_local(env):
    s, c = env
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    with pytest.raises(servers.ServerError, match="Only the local server"):
        servers.use_probe(c, s, sid)
    shadow, _ = servers.add_shadow(c, s)
    with pytest.raises(servers.ServerError, match="Only the local server"):
        servers.use_probe(c, s, shadow)


def test_cli_use_probe(tmp_path):
    import os
    import subprocess
    import sys
    from pathlib import Path
    s = settings_for(tmp_path)
    connect(s.db_path).close()
    env_ = {**os.environ, "SENTINEL_DB": str(s.db_path), "SENTINEL_HOST_DIR": str(s.host_dir),
            "SENTINEL_BASE_URL": "https://sentinel.example"}
    root = Path(__file__).resolve().parent.parent
    run = lambda *a: subprocess.run([sys.executable, "-m", "sentinel", "server", "use-probe", *a], cwd=root,  # noqa: E731
                                    env=env_, capture_output=True, text=True, timeout=60)
    out = run("redwood-staging")
    assert out.returncode == 0, out.stderr
    assert "sp_" not in out.stdout + out.stderr
    cfg = json.loads(Path(out.stdout.strip()).read_text())
    assert cfg["server"] == "redwood-staging" and cfg["token"].startswith("sp_") and cfg["ban"] == "nginx-proxy"
    back = run("redwood-staging", "--back")
    assert back.returncode == 0 and "old collector again" in back.stdout
    assert run("nope").returncode != 0


# ---------------------------------------------------------------- A7: server 1's data from the probe

def _runs(s, c, images_meta=True):
    from tests.test_parity import BASE, report, vuln, write_run
    collector = write_run(s.inbox, "20261124T043000Z", BASE)                       # the old collector's last run
    probe_scans = dict(BASE)                                                       # images by OS packages only
    probe = write_run(s.inbox / "redwood-staging", "20261125T050000Z", probe_scans, server="redwood-staging")
    imgs = {k: v for k, v in BASE.items() if k[0] == "image"}
    imgs[("image", "nginx:1.27")] = report([vuln("CVE-2", "libc", "CRITICAL")], [vuln("CVE-L", "lodash", "HIGH")])
    images = write_run(s.inbox, "20261125T043000Z", imgs)
    meta = json.loads((images / "meta.json").read_text())
    meta["images_only"] = images_meta
    meta["collected_at"] = servers._now()
    (images / "meta.json").write_text(json.dumps(meta))
    (s.inbox / "latest").symlink_to(images.name)
    return collector, probe, images


def test_latest_runs_local_probe_uses_probe_dir(env):
    from sentinel import importer
    s, c = env
    collector, probe, images = _runs(s, c)
    local_on_probe(c)
    found = importer.latest_runs(c, s.inbox)
    assert found[:2] == [probe.resolve(), images.resolve()]
    importer.import_run(c, collector)
    assert importer.import_run(c, probe)["run"] == "redwood-staging/20261125T050000Z"      # apart from the collector's
    assert importer.run_server(c, collector.resolve(), {})[1] == "20261124T043000Z"


def test_latest_runs_local_collector_unchanged(env):
    from sentinel import importer
    s, c = env
    collector, probe, images = _runs(s, c)
    found = importer.latest_runs(c, s.inbox)
    assert probe.resolve() not in found and found[0] == images.resolve()


def test_local_image_run_merged_when_probe(env):
    from sentinel import importer
    s, c = env
    collector, probe, images = _runs(s, c)
    local_on_probe(c)
    importer.import_run(c, collector)
    importer.import_run(c, images)                       # the bridge: images with their libraries
    importer.import_run(c, probe)                        # host, kernel, lockfiles; its images are skipped
    active = {(r["kind"], r["name"]) for r in c.execute("SELECT kind, name FROM targets WHERE server_id = 1 AND active = 1")}
    assert active == {("host", "redwood-staging"), ("kernel", "6.1.0-28-amd64"), ("image", "nginx:1.27"),
                      ("image", "redis:7"), ("lockfile", "shop/composer.lock")}
    lib = c.execute("SELECT resolved_at FROM findings WHERE vuln_id = 'CVE-L'").fetchone()
    assert lib is not None and lib["resolved_at"] is None              # not resolved by the probe's run
    # the next images-only run does not touch host/kernel/lockfile targets either
    from tests.test_parity import write_run
    again = write_run(s.inbox, "20261126T043000Z", {})
    meta = json.loads((again / "meta.json").read_text())
    meta.update(images_only=True, scans=[{"kind": "image", "name": "nginx:1.27", "file": "x.json", "ok": False,
                                          "error": "timeout"}])
    (again / "meta.json").write_text(json.dumps(meta))
    importer.import_run(c, again)
    still = {(r["kind"], r["name"]) for r in c.execute("SELECT kind, name FROM targets WHERE server_id = 1 AND active = 1")}
    assert still == active - {("image", "redis:7")}


def test_probe_run_owns_images_without_bridge(env):
    from sentinel import importer
    s, c = env
    collector, probe, images = _runs(s, c, images_meta=False)      # no images-only run: the probe has them all
    local_on_probe(c)
    importer.import_run(c, probe)
    kinds = {r[0] for r in c.execute("SELECT kind FROM targets WHERE server_id = 1 AND active = 1")}
    assert kinds == {"host", "kernel", "image", "lockfile"}


def test_snapshot_ignores_images_only_meta(env):
    from sentinel import importer, insights
    s, c = env
    collector, probe, images = _runs(s, c)
    local_on_probe(c)
    importer.import_run(c, probe)
    importer.import_run(c, images)
    assert insights.Snapshot(c, 1).run["dir"] == "redwood-staging/20261125T050000Z"


def test_host_page_local_probe_shows_probe_audit(env):
    s, c = env
    local = local_on_probe(c)
    (s.host_dir / "audit.json").write_text(json.dumps({"collected_at": servers._now(), "as_root": True,
                                                       "hostname": "redwood-staging"}))
    assert hostaudit.audit_dir(s, local) == s.host_dir              # the probe's upload lands where the page reads
    data = hostaudit.load(s, local)
    assert data["hostname"] == "redwood-staging"
    missing = hostaudit.checks(None, s, local)[0]
    assert "sentinel-probe.timer" in missing["detail"]
    assert "sentinel-audit.timer" in hostaudit.checks(None, s, None)[0]["detail"]
    h = servers.health(local)
    assert h["audit_stale"] is True                                 # on the probe: its lights count now
    c.execute("UPDATE servers SET collector = 'collector' WHERE id = 1")
    c.commit()
    assert servers.health(servers.get(c, 1))["audit_stale"] is False


def test_status_and_fleet_show_local_probe(env):
    import datetime as dt
    from sentinel import access, fleet, status
    s, c = env
    local = local_on_probe(c)
    now = dt.datetime.now(dt.timezone.utc)
    row = status.server_rows(c, [local], now)[0]
    assert row["version"] == "1.3.0" and row["local"] is False
    f = fleet.row(c, s, local, now, access.NOTHING)
    assert f["kind"] == "local probe"


def test_cli_probe_release_bundle(tmp_path):
    """A10: on Sentinel's own host the runbook takes the install bundle from the CLI (same bytes as
    GET /probe/install-<seq>.tar: the newest release not yanked), never through a terminal."""
    import hashlib
    import os
    import subprocess
    import sys
    from pathlib import Path
    from sentinel import probereleases
    from tests.test_probe_install_tar import members, with_release
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    env = {**os.environ, "SENTINEL_DB": str(s.db_path)}
    run = lambda: subprocess.run([sys.executable, "-m", "sentinel", "probe-release", "bundle"],  # noqa: E731
                                 cwd=Path(__file__).resolve().parent.parent, env=env, capture_output=True,
                                 timeout=60)
    assert run().returncode != 0
    with_release(s, c, 7)
    with_release(s, c, 8)
    out = run()
    assert out.returncode == 0 and out.stdout == probereleases.install_tar(s, 8)
    assert hashlib.sha256(out.stdout).hexdigest() in out.stderr.decode()
    assert not any("config" in name for name in members(out.stdout))
    c.execute("UPDATE probe_releases SET yanked_at = 'x' WHERE seq = 8")
    c.commit()
    assert members(run().stdout)["sentinel-probe.py"][1] == b"sentinel-probe.py of seq 7\n"


def test_actions_page_local_probe_reads_like_a_remote(env):
    """Review M2: after the switch the actions page of redwood-staging speaks of its probe, not of the root agent."""
    from fastapi.testclient import TestClient
    from sentinel.web import create_app
    from tests.test_sentinel import login
    s, c = env
    tc = TestClient(create_app(s))
    login(tc, "alix")
    page = tc.get("/actions").text
    assert "root agent on the host" in page and "fetches it at the next poll" not in page
    local_on_probe(c)
    page = tc.get("/actions").text
    assert "fetches it at the next poll" in page and "root agent" not in page
    assert "Enabled on" in page and "ban_ip" in page


def test_shadow_requests_go_to_the_owner(env):
    """Review M6: a stray manager row on rs-shadow never makes that manager an approver (as managed_servers)."""
    from sentinel import accessreq
    s, c = env
    sid, _ = servers.add_shadow(c, s)
    auth.create_user(c, "mm", "a-long-enough-password", "admin")
    c.execute("INSERT OR REPLACE INTO server_members(server_id, user_id, role) VALUES(?, (SELECT id FROM users"
              " WHERE username = 'mm'), 'manager')", (sid,))
    c.commit()
    assert [u["username"] for u in accessreq.approvers(c, sid)] == ["alix"]
