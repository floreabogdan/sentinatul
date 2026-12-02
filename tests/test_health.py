"""Sentinel side of probe 1.7: protections and health events, the status card, the Health strip, container outbound
rows, the watched backups setting."""
from __future__ import annotations

import datetime as dt
import json

import pytest

from sentinel import access, health, hostaudit, indicators, servers
from sentinel.db import connect
from tests.roles_fixture import as_user, roles_app
from tests.test_phase23 import audit, settings_for
from tests.test_sentinel import csrf

T0 = dt.datetime(2026, 11, 26, 10, 0, tzinfo=dt.timezone.utc)
GB = 1 << 30


def iso(t):
    return t.isoformat(timespec="seconds")


def prot(**over):
    p = {"v": 1, "collected_at": iso(T0), "as_root": True, "crowdsec": True, "bouncer_procs": ["crowdsec-firewa"],
         "fail2ban": True, "dockerd": True, "procs_visible": True, "docker_tcp": [], "docker_tls": False,
         "bouncers": [{"name": "fw", "type": "x", "last_pull": iso(T0 - dt.timedelta(minutes=1)), "valid": True}],
         "ruleset": {"tool": "nft", "rules": 12, "hash": "a" * 16},
         "timers": {"mode": "systemd", "units": {"sentinel-probe.timer": "enabled",
                                                 "sentinel-probe-poll.timer": "enabled"}}}
    p.update(over)
    return p


def hlth(t=T0, **over):
    h = {"v": 1, "collected_at": iso(t), "now": int(t.timestamp()),
         "disks": [{"path": "/", "total": 100 * GB, "avail": 50 * GB, "inodes": 1000, "inodes_avail": 900}],
         "mem": {"MemTotal": 8 * GB, "MemAvailable": 4 * GB, "oom_kill": 0, "boot_id": "b1"},
         "containers": [{"name": "shop-php", "state": "running", "health": "healthy", "restarts": 0, "exit": 0,
                         "image": "php:8.3", "image_id": "sha256:1", "project": "shop"}],
         "ntp": True, "clock": {"skew": 1.0, "at": int(t.timestamp())},
         "backups": [{"name": "db", "glob": "/bk/*.gz", "count": 3, "newest": int(t.timestamp()) - 3600,
                      "newest_size": 1000, "total_size": 3000}]}
    h.update(over)
    return h


def full(t=T0, p=None, h=None, **over):
    return audit(collected_at=iso(t), protections=p if p is not None else prot(collected_at=iso(t)),
                 health=h if h is not None else hlth(t), **over)


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 22)
    return s, c, servers.get(c, sid)


def host_events(c, sid):
    return [dict(r) for r in c.execute("SELECT kind, severity, title FROM events WHERE server_id = ? AND source = 'host'"
                                       " ORDER BY id", (sid,))]


def kinds(c, sid):
    return [e["kind"] for e in host_events(c, sid)]


# ---------------------------------------------------------------- events

def test_old_probe_audit_records_nothing(env):
    s, c, srv = env
    assert health.ingest(c, audit(), srv, srv["id"], iso(T0)) == []
    assert health.state(c, srv) == {}


def test_first_audit_is_baseline_then_protection_off_is_one_high_event(env):
    s, c, srv = env
    hostaudit.ingest(c, full(), s, srv)
    assert kinds(c, srv["id"]) == []
    t1 = T0 + dt.timedelta(hours=1)
    off = prot(collected_at=iso(t1), crowdsec=False, bouncer_procs=[], fail2ban=False, bouncers=[],
               ruleset={"tool": "nft", "rules": 0, "hash": "b" * 16})
    hostaudit.ingest(c, full(t1, p=off), s, srv)
    ev = [e for e in host_events(c, srv["id"]) if e["kind"] == "protection_off"]
    assert len(ev) == 1 and ev[0]["severity"] == "high"
    for name in ("CrowdSec", "CrowdSec bouncer", "fail2ban", "firewall rules"):
        assert name in ev[0]["title"]
    t2 = t1 + dt.timedelta(hours=1)                    # still off: no new event
    hostaudit.ingest(c, full(t2, p=dict(off, collected_at=iso(t2))), s, srv)
    assert kinds(c, srv["id"]).count("protection_off") == 1
    lights = {l["label"]: l["state"] for l in health.card(c, srv, full(t2, p=off), now=t2)}
    assert lights["CrowdSec"] == lights["fail2ban"] == lights["Firewall"] == "bad"


def test_plain_user_audit_does_not_turn_protections_off(env):
    s, c, srv = env
    hostaudit.ingest(c, full(), s, srv)
    t1 = T0 + dt.timedelta(hours=1)
    blind = prot(collected_at=iso(t1), as_root=False, procs_visible=False, crowdsec=False, fail2ban=False,
                 bouncer_procs=[], bouncers=None, ruleset=None)
    hostaudit.ingest(c, full(t1, p=blind, as_root=False), s, srv)
    assert "protection_off" not in kinds(c, srv["id"])
    assert health.state(c, srv)["prot"]["crowdsec"] is True          # kept from the audit that could see it


def test_docker_api_tcp_is_critical_even_on_the_first_audit(env):
    s, c, srv = env
    hostaudit.ingest(c, full(p=prot(docker_tcp=["tcp://0.0.0.0:2375"])), s, srv)
    ev = host_events(c, srv["id"])
    assert [(e["kind"], e["severity"]) for e in ev] == [("docker_api_tcp", "critical")]      # Batch 17 #8
    assert "tcp://0.0.0.0:2375" in ev[0]["title"]
    t1 = T0 + dt.timedelta(hours=1)
    hostaudit.ingest(c, full(t1, p=prot(collected_at=iso(t1), docker_tcp=["tcp://0.0.0.0:2375"])), s, srv)
    assert kinds(c, srv["id"]).count("docker_api_tcp") == 1          # the same host again: no new mail


def test_container_events(env):
    s, c, srv = env
    base = hlth()
    base["containers"] += [{"name": "redis", "state": "running", "health": "", "restarts": 0, "project": "shop"},
                           {"name": "worker", "state": "running", "health": "", "restarts": 1, "project": "shop"}]
    hostaudit.ingest(c, full(h=base), s, srv)
    t1 = T0 + dt.timedelta(hours=1)
    h1 = hlth(t1, containers=[
        {"name": "shop-php", "state": "running", "health": "unhealthy", "restarts": 0, "project": "shop"},
        {"name": "redis", "state": "exited", "health": "", "restarts": 0, "exit": 137, "project": "shop"},
        {"name": "worker", "state": "running", "health": "", "restarts": 3, "project": "shop"},
        {"name": "miner", "state": "running", "health": "", "restarts": 0, "image": "xmrig:latest"},
        {"name": "shop-cron", "state": "running", "health": "", "restarts": 0, "project": "shop"}])
    hostaudit.ingest(c, full(t1, h=h1), s, srv)
    ev = {e["kind"]: e for e in host_events(c, srv["id"])}
    assert set(ev) == {"container_unhealthy", "container_stopped", "container_restarting", "container_new"}
    assert "exit code 137" in ev["container_stopped"]["title"]
    assert "miner" in ev["container_new"]["title"] and "shop-cron" not in ev["container_new"]["title"]
    assert all(e["severity"] == "medium" for e in ev.values())
    t2 = t1 + dt.timedelta(hours=1)                    # docker did not answer: nothing forgotten, nothing new
    hostaudit.ingest(c, full(t2, h=hlth(t2, containers=None)), s, srv)
    assert set(health.state(c, srv)["containers"]) == {"shop-php", "redis", "worker", "miner", "shop-cron"}
    assert len(host_events(c, srv["id"])) == 4


def test_restart_loop_is_one_event_a_day(env):
    s, c, srv = env

    def at(hours, restarts):
        t = T0 + dt.timedelta(hours=hours)
        h = hlth(t, containers=[{"name": "queue", "state": "running", "health": "", "restarts": restarts,
                                 "project": "shop"}])
        hostaudit.ingest(c, full(t, h=h), s, srv)
        return [e["title"] for e in host_events(c, srv["id"]) if e["kind"] == "container_restarting"]

    assert at(0, 160) == []                                   # baseline
    assert at(1, 163) == ["Container queue is restarting"]
    assert len(at(2, 164)) == 1 and len(at(3, 170)) == 1      # same loop: not again
    assert len(at(26, 240)) == 2                              # a day later it still restarts: once more
    detail = c.execute("SELECT detail FROM events WHERE kind = 'container_restarting' ORDER BY id DESC").fetchone()[0]
    assert detail == "240 restart(s), 77 since the last notice"
    assert len(at(27, 0)) == 2                                # recreated under the same name: the count is back to 0
    assert len(at(28, 5)) == 3                                # a new loop: said at once, counted from the new container
    detail = c.execute("SELECT detail FROM events WHERE kind = 'container_restarting' ORDER BY id DESC").fetchone()[0]
    assert detail == "5 restart(s)"


def test_many_container_changes_make_one_event(env):
    s, c, srv = env
    names = [f"c{i}" for i in range(8)]
    hostaudit.ingest(c, full(h=hlth(containers=[{"name": n, "state": "running", "project": "p"} for n in names])),
                     s, srv)
    t1 = T0 + dt.timedelta(hours=1)
    hostaudit.ingest(c, full(t1, h=hlth(t1, containers=[{"name": n, "state": "exited", "project": "p"}
                                                         for n in names])), s, srv)
    assert kinds(c, srv["id"]) == ["containers"]


def test_oom_kill_delta_same_boot_only(env):
    s, c, srv = env
    hostaudit.ingest(c, full(), s, srv)
    t1 = T0 + dt.timedelta(hours=1)
    hostaudit.ingest(c, full(t1, h=hlth(t1, mem={"MemTotal": 8 * GB, "MemAvailable": GB, "oom_kill": 2,
                                                 "boot_id": "b1"})), s, srv)
    t2 = t1 + dt.timedelta(hours=1)                    # rebooted: the counter starts again, no event
    hostaudit.ingest(c, full(t2, h=hlth(t2, mem={"MemTotal": 8 * GB, "MemAvailable": GB, "oom_kill": 1,
                                                 "boot_id": "b2"})), s, srv)
    ev = [e for e in host_events(c, srv["id"]) if e["kind"] == "oom_kill"]
    assert len(ev) == 1 and ev[0]["title"].startswith("2 process(es)")


def test_magento_left_production(env):
    s, c, srv = env
    shop = {"path": "/var/www/docker/shop", "mode": "production"}
    hostaudit.ingest(c, full(posture={"magento": [shop]}), s, srv)
    t1 = T0 + dt.timedelta(hours=1)
    hostaudit.ingest(c, full(t1, posture={"magento": [dict(shop, mode="developer")]}), s, srv)
    ev = [e for e in host_events(c, srv["id"]) if e["kind"] == "magento_mode"]
    assert len(ev) == 1 and ev[0]["severity"] == "high" and "developer" in ev[0]["title"]


def test_backup_stopped_and_shrank(env):
    s, c, srv = env
    hostaudit.ingest(c, full(), s, srv)
    t = T0
    for i, size in enumerate((1000, 1100, 1050)):      # three more nightly backups of a normal size
        t = T0 + dt.timedelta(days=i + 1)
        b = [{"name": "db", "glob": "/bk/*.gz", "count": 3, "newest": int(t.timestamp()) - 60, "newest_size": size,
              "total_size": 3000}]
        hostaudit.ingest(c, full(t, h=hlth(t, backups=b)), s, srv)
    assert not [k for k in kinds(c, srv["id"]) if k.startswith("health_backup")]
    t = t + dt.timedelta(days=1)
    small = [{"name": "db", "glob": "/bk/*.gz", "count": 3, "newest": int(t.timestamp()) - 60, "newest_size": 200,
              "total_size": 3000}]
    hostaudit.ingest(c, full(t, h=hlth(t, backups=small)), s, srv)
    assert "health_backup_size" in kinds(c, srv["id"])
    t = t + dt.timedelta(days=2)                       # the same file two days later: the backup stopped
    hostaudit.ingest(c, full(t, h=hlth(t, backups=small)), s, srv)
    ev = [e for e in host_events(c, srv["id"]) if e["kind"] == "health_backup"]
    assert len(ev) == 1 and ev[0]["severity"] == "high" and "stopped" in ev[0]["title"]
    hostaudit.ingest(c, full(t + dt.timedelta(hours=1), h=hlth(t + dt.timedelta(hours=1), backups=small)), s, srv)
    assert kinds(c, srv["id"]).count("health_backup") == 1           # raised once, while it lasts
    hs = health.strip(c, srv, full(t, h=hlth(t, backups=small)))
    assert hs["backups"][0]["ok"] is False and any("stopped" in a["title"] for a in hs["alerts"])


def test_disk_low_trend_clock_ntp(env):
    s, c, srv = env
    hostaudit.ingest(c, full(), s, srv)
    t1 = T0 + dt.timedelta(days=1)                     # 50 GB -> 30 GB in a day: full in 1.5 days
    disks = [{"path": "/", "total": 100 * GB, "avail": 30 * GB, "inodes": 1000, "inodes_avail": 50},
             {"path": "/var/lib/docker", "total": 100 * GB, "avail": 5 * GB}]
    hostaudit.ingest(c, full(t1, h=hlth(t1, disks=disks, ntp=False, clock={"skew": -95.0})), s, srv)
    ev = {e["kind"]: e for e in host_events(c, srv["id"])}
    assert ev["health_disk"]["severity"] == "high" and "/var/lib/docker" in ev["health_disk"]["title"]
    assert ev["health_disk_trend"]["severity"] == "medium" and "full in about 1.5 days" in ev["health_disk_trend"]["title"]
    assert ev["health_inodes"]["severity"] == "high"
    assert ev["health_clock"]["severity"] == "medium" and "95 s behind" in ev["health_clock"]["title"]
    assert ev["health_ntp"]["severity"] == "low"
    hs = health.strip(c, srv, full(t1, h=hlth(t1, disks=disks, ntp=False, clock={"skew": -95.0})))
    assert [d["low"] for d in hs["disks"]] == [False, True] and hs["skew"] == -95.0 and hs["ntp"] is False
    assert hs["alerts"][0]["severity"] == "high"


def test_samples_pruned_after_30_days(env):
    s, c, srv = env
    hostaudit.ingest(c, full(), s, srv)
    t = T0 + dt.timedelta(days=31)
    hostaudit.ingest(c, full(t, h=hlth(t)), s, srv)
    ats = {r[0] for r in c.execute("SELECT at FROM health_samples WHERE server_id = ?", (srv["id"],))}
    assert ats == {iso(t)}


# ---------------------------------------------------------------- card and strip

def test_card_eight_lights(env):
    s, c, srv = env
    data = full()
    hostaudit.ingest(c, data, s, srv)
    lights = health.card(c, srv, data, now=T0 + dt.timedelta(minutes=5))
    assert [l["label"] for l in lights] == list(health.LIGHTS)
    st = {l["label"]: l["state"] for l in lights}
    assert st == {"CrowdSec": "ok", "Bouncer": "ok", "fail2ban": "ok", "Firewall": "ok", "Updates/reboot": "ok",
                  "IoCs": "off", "Health": "ok", "Probe": "ok"}
    stale = {l["label"]: l["state"] for l in health.card(c, srv, data, now=T0 + dt.timedelta(hours=30))}
    assert stale["Probe"] == "bad"


def test_card_before_probe_17_and_without_audit(env):
    s, c, srv = env
    st = {l["label"]: l["state"] for l in health.card(c, srv, audit(collected_at=iso(T0)), now=T0)}
    assert st["CrowdSec"] == "off" and st["Health"] == "off" and st["fail2ban"] == "ok"  # fail2ban-client jails
    assert st["Firewall"] == "warn"                                                     # INPUT ACCEPT, as root
    assert {l["state"] for l in health.card(c, srv, None)} == {"off"}
    assert health.strip(c, srv, audit()) is None


def test_card_iocs_and_updates(env):
    s, c, srv = env
    c.execute("UPDATE servers SET ind_enabled = 1 WHERE id = ?", (srv["id"],))
    c.commit()
    srv = servers.get(c, srv["id"])
    data = full(updates={"security": 2, "reboot_required": True})
    st = {l["label"]: l for l in health.card(c, srv, data, now=T0)}
    assert st["IoCs"]["state"] == "ok" and st["Updates/reboot"]["state"] == "warn"
    assert "2 security update(s)" in st["Updates/reboot"]["detail"] and "reboot" in st["Updates/reboot"]["detail"]


def test_bouncer_stale_pull_without_process_is_off(env):
    s, c, srv = env
    p = prot(bouncer_procs=[], bouncers=[{"name": "fw", "last_pull": iso(T0 - dt.timedelta(hours=3)), "valid": True}])
    assert health.protections_on(full(p=p))["bouncer"] is False
    assert health.protections_on(full(p=prot(timers={"mode": "cron", "cron": False})))["timers"] is False


# ---------------------------------------------------------------- outbound rows (for intel feeds)

def test_outbound_rows_stored_and_cleaned(env):
    s, c, srv = env
    data = {"schema": 1, "collected_at": iso(T0), "user": "root", "as_root": True, "areas": {}, "findings": [],
            "critical": [], "overflow": 0,
            "outbound": [{"ip": "8.8.8.8", "port": 4444, "container": "shop-php"},
                         {"ip": "1.1.1.1", "port": 443, "container": ""},
                         {"ip": "10.0.0.5", "port": 3306, "container": "x"},          # private: not stored
                         {"ip": "8.8.8.8", "port": 0, "container": "x"},              # bad port
                         {"ip": "8.8.8.8", "port": 443, "container": "bad name;"},     # bad container
                         "junk"]}
    indicators.ingest(c, srv, data, [])
    rows = indicators.outbound_peers(c, srv["id"])
    assert {(r["container"], r["ip"], r["port"]) for r in rows} == {("shop-php", "8.8.8.8", 4444), ("", "1.1.1.1", 443)}
    assert indicators.outbound_peers(c) and indicators.outbound_peers(c, since="2999-01-01") == []
    data.pop("outbound")                               # an older probe: the table is left alone
    indicators.ingest(c, srv, data, [])
    assert len(indicators.outbound_peers(c, srv["id"])) == 2


# ---------------------------------------------------------------- backups setting

def test_parse_backups():
    ok, bad = servers.parse_backups("db: /var/backups/db-*.sql.gz\n\n/srv/media.tar\nrel: backups/*.gz\n")
    assert ok == [{"name": "db", "glob": "/var/backups/db-*.sql.gz"}, {"name": "media.tar", "glob": "/srv/media.tar"}]
    assert bad == ["rel: backups/*.gz"]


def test_backups_setting_saved_and_in_probe_config(tmp_path):
    app, s, c = roles_app(tmp_path)
    mm = c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0]
    access.set_member(c, mm, 2, "manager", "test")
    c.commit()
    for who, code in (("dd", 403), ("mm", 303), ("own", 303)):
        tc = as_user(app, who)
        page = tc.get("/me", follow_redirects=True).text
        r = tc.post("/admin/servers/2/backups", data={"csrf": csrf(page), "backups": f"db: /bk/{who}-*.gz"},
                    follow_redirects=False)
        assert r.status_code == code, who
    cfg = servers.probe_config(s, servers.get(c, 2), "t")
    assert cfg["backups"] == [{"name": "db", "glob": "/bk/own-*.gz"}]
    page = tc.get("/me", follow_redirects=True).text          # tc: the owner, the last of the loop
    r = tc.post("/admin/servers/2/backups", data={"csrf": csrf(page), "backups": "relative/*.gz"},
                follow_redirects=False)
    assert r.status_code == 303
    assert servers.probe_config(s, servers.get(c, 2), "t")["backups"] == [{"name": "db", "glob": "/bk/own-*.gz"}]
    assert tc.post("/admin/servers/1/backups", data={"csrf": csrf(page), "backups": "/x"},
                   follow_redirects=False).status_code in (400, 403)
    html = tc.get("/admin/servers/2", follow_redirects=True).text
    assert 'action="/admin/servers/2/backups"' in html and "/bk/own-*.gz" in html


def test_config_without_backups_column_value(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, _ = servers.add(c, "xb", "XB", "192.0.2.30", 22)
    assert servers.probe_config(s, servers.get(c, sid), "t")["backups"] == []
    json.dumps(servers.probe_config(s, servers.get(c, sid), "t"))


# ---------------------------------------------------------------- pages

def test_card_and_strip_render(tmp_path):
    app, s, c = roles_app(tmp_path)                    # has a scan, so the Overview is not the empty state
    tc = as_user(app, "own")
    now = dt.datetime.now(dt.timezone.utc)
    h = hlth(now, disks=[{"path": "/", "total": 100 * GB, "avail": 5 * GB}])
    (s.host_dir / "audit.json").write_text(json.dumps(full(now, p=prot(collected_at=iso(now)), h=h)))
    hostaudit._cache.clear()
    host = tc.get("/s/redwood-staging/host").text
    assert 'data-test="protections"' in host and 'data-test="health-strip"' in host
    for label in health.LIGHTS:
        assert f'data-light="{label}"' in host
    assert 'id="health"' in host and 'id="protections"' in host
    over = tc.get("/s/redwood-staging/").text
    assert 'data-test="health-strip"' in over and "/s/redwood-staging/host#health" in over
    fleet = tc.get("/fleet").text
    assert 'data-test="lights"' in fleet and "/s/redwood-staging/host#hardening" in fleet
    vv = as_user(app, "vv").get("/fleet").text                       # no host_view: no lights
    assert 'data-test="lights"' not in vv
    (s.host_dir / "audit.json").write_text(json.dumps(audit()))       # before probe 1.7: no strip, still a card
    hostaudit._cache.clear()
    host = tc.get("/s/redwood-staging/host").text
    assert 'data-test="health-strip"' not in host and 'data-test="protections"' in host
