"""Phase 2 (host audit) and phase 3 (CrowdSec) tests."""
import copy
import dataclasses
import datetime as dt
import json
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest
from fastapi.testclient import TestClient

from sentinel import auth, hostaudit, mailer, threats, watch
from sentinel.config import Settings
from sentinel.db import connect

from tests.test_sentinel import login

FIXTURES = Path(__file__).parent / "fixtures"


def iso(t):
    return t.isoformat(timespec="seconds")


def audit(**over):
    now = dt.datetime.now(dt.timezone.utc)
    d = {
        "schema": 1, "collected_at": iso(now), "hostname": "test", "as_root": True,
        "users": [{"name": "root", "uid": 0, "login_shell": True}, {"name": "dev", "uid": 1000, "login_shell": True}],
        "ssh_keys": [
            {"user": "dev", "file": "/home/dev/.ssh/authorized_keys", "mtime": "2026-01-01T00:00:00+00:00",
             "type": "ED25519", "bits": 256, "fingerprint": "SHA256:aaa", "comment": "alix@laptop", "options": "",
             "restricted": False},
            {"user": "dev", "file": "/home/dev/.ssh/authorized_keys", "mtime": "2026-01-01T00:00:00+00:00",
             "type": "RSA", "bits": 2048, "fingerprint": "SHA256:old", "comment": "", "options": "",
             "restricted": False}],
        "sudo": {"rules": [{"file": "/etc/sudoers.d/dev", "rule": "dev ALL=(ALL) NOPASSWD:ALL", "nopasswd": True}],
                 "groups": {"sudo": ["dev"], "docker": ["dev"]}},
        "sshd": {"passwordauthentication": "no", "permitrootlogin": "no", "maxauthtries": "3",
                 "match": [{"match": "Address 192.0.2.1", "file": "/etc/ssh/sshd_config.d/x.conf",
                            "settings": {"passwordauthentication": "yes", "permitrootlogin": "yes"}}]},
        "logins": {"days": 90, "by_key": {"SHA256:aaa": {"count": 3, "last": iso(now), "last_ip": "198.51.100.1",
                                                         "ips": ["198.51.100.1"]}},
                   "by_user": {}, "accepted": [{"ts": iso(now - dt.timedelta(hours=1)), "user": "dev",
                                                "ip": "198.51.100.1", "method": "publickey",
                                                "fingerprint": "SHA256:aaa"}],
                   "failed": {"total_24h": 12, "total_7d": 40, "ips_24h": 3, "ips_7d": 5,
                              "top_ips_7d": [["203.0.113.9", 30]], "top_users_7d": [["root", 25]],
                              "hourly_24h": [[now.strftime("%Y-%m-%dT%H:00"), 12]]}},
        "fail2ban": {"jails": [{"jail": "sshd", "banned_now": 2, "banned_total": 9}]},
        "listeners": [{"proto": "tcp", "addr": "0.0.0.0", "port": 443, "public": True, "process": ""},
                      {"proto": "tcp", "addr": "127.0.0.1", "port": 5432, "public": False, "process": ""}],
        "firewall": {"iptables_input_policy": "ACCEPT"},
        "updates": {"packages": [], "security": 0, "lists_updated": iso(now), "reboot_required": False},
        "certs": [{"cn": "shop.example.com", "expires": iso(now + dt.timedelta(days=40)), "days_left": 40}],
        "lynis": None,
    }
    d.update(over)
    return d


def settings_for(tmp_path, **kw):
    host = tmp_path / "host"
    host.mkdir(exist_ok=True)
    return Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False,
                    host_dir=host, expected_ports=(80, 443, 52723), **kw)


def write_audit(s, data):
    (s.host_dir / "audit.json").write_text(json.dumps(data))


def test_host_checks_and_change_events(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    first = audit()
    assert hostaudit.ingest(c, first, s) == 0          # baseline: no events
    checks = {ch["title"]: ch["level"] for ch in hostaudit.checks(first, s)}
    assert checks["SSH: keys only"] == "good"
    assert checks["1 sudo rule(s) without password"] == "warn"
    assert checks["SSH passwords + root login allowed for Match Address 192.0.2.1"] == "warn"
    assert "1 SSH key(s) unused for 90 days" in checks                 # SHA256:old, never used
    keys = {k["fingerprint"]: k for k in hostaudit.keys(first, c)}
    assert keys["SHA256:aaa"]["level"] == "good"
    assert {f for _, f in keys["SHA256:old"]["flags"]} >= {"RSA 2048 bits", "no comment: whose key is it?"}

    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=5)
    second = copy.deepcopy(first)
    second["collected_at"] = iso(later)
    second["ssh_keys"].append({**first["ssh_keys"][0], "user": "root", "fingerprint": "SHA256:new",
                               "comment": "who@where", "file": "/root/.ssh/authorized_keys"})
    second["ssh_keys"] = [k for k in second["ssh_keys"] if k["fingerprint"] != "SHA256:old"]
    second["listeners"].append({"proto": "tcp", "addr": "0.0.0.0", "port": 8080, "public": True, "process": ""})
    second["sudo"]["rules"].append({"file": "/etc/sudoers.d/x", "rule": "x ALL=(ALL) ALL", "nopasswd": False})
    second["logins"]["accepted"].append({"ts": iso(later), "user": "dev", "ip": "192.0.2.50",
                                         "method": "publickey", "fingerprint": "SHA256:aaa"})
    second["logins"]["accepted"].append({"ts": iso(later), "user": "root", "ip": "198.51.100.1",
                                         "method": "publickey", "fingerprint": "SHA256:new"})
    assert hostaudit.ingest(c, second, s) == 6
    assert hostaudit.ingest(c, second, s) == 0          # same audit twice: nothing new
    kinds = {r["kind"]: r["severity"] for r in c.execute("SELECT * FROM events")}
    assert kinds == {"ssh_key_added": "high", "ssh_key_removed": "low", "port_opened": "high",
                     "sudo_added": "high", "login_new_ip": "medium", "root_login": "high"}
    checks = {ch["title"]: ch["level"] for ch in hostaudit.checks(second, s)}
    assert checks["1 unexpected public port(s)"] == "bad"


def test_first_root_audit_after_partial_is_baseline(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    assert hostaudit.ingest(c, audit(as_root=False, ssh_keys=[]), s) == 0
    later = audit(collected_at=iso(dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=1)))
    assert hostaudit.ingest(c, later, s) == 0


def test_crowdsec_alerts_dedup_and_classify(tmp_path):
    c = connect(tmp_path / "t.db")
    alerts = json.loads((FIXTURES / "crowdsec-alerts.json").read_text())
    assert threats.store(c, alerts) == 2
    assert threats.store(c, alerts) == 0                     # same uuids: ignored
    again = copy.deepcopy(alerts)
    for a in again:
        a["uuid"] += "-2"
    assert threats.store(c, again) == 0                      # same IP + scenario within 6 h: no new event
    assert c.execute("SELECT COUNT(*) FROM cs_alerts").fetchone()[0] == 4
    rows = threats.recent(c, ip="203.0.113.7")
    assert {r["label"] for r in rows} == {"Magento admin brute force", "Probing for Magento secrets"}
    assert rows[0]["targets"] == ["sentinel.preview.example"]
    assert threats.classify("crowdsecurity/ssh-bf")[0] == "low"
    assert threats.classify("crowdsecurity/CVE-2023-23752")[0] == "high"


def test_lapi_poll(tmp_path):
    alerts = json.loads((FIXTURES / "crowdsec-alerts.json").read_text())
    seen = []

    def handler(req: httpx.Request):
        seen.append(req.url.path)
        if req.url.path == "/v1/watchers/login":
            assert json.loads(req.content) == {"machine_id": "sentinel", "password": "pw"}
            return httpx.Response(200, json={"token": "jwt", "expire": "x"})
        assert req.headers["authorization"] == "Bearer jwt"
        assert req.url.params["since"] == "168h"
        return httpx.Response(200, json=alerts)

    s = settings_for(tmp_path, crowdsec_url="http://cs:8080", crowdsec_password="pw")
    lapi = threats.Lapi(s, httpx.Client(base_url=s.crowdsec_url, transport=httpx.MockTransport(handler)))
    out = watch.run_once(s, lapi, mail=False)
    assert out == {"crowdsec_events": 2}
    assert seen == ["/v1/watchers/login", "/v1/alerts"]


def test_event_mail_throttle(tmp_path, monkeypatch):
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",))
    c = connect(s.db_path)
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append((subject, html)))
    hostaudit.add_event(c, "host", "port_opened", "medium", "New public listener tcp/8080", "", "/host")
    hostaudit.add_event(c, "host", "ssh_key_removed", "low", "SSH key removed", "", "/access")
    c.commit()
    assert mailer.send_events(c, s, "test") == "[redwood-staging] New public listener tcp/8080"
    assert "tcp/8080" in sent[0][1] and "SSH key removed" not in sent[0][1]
    hostaudit.add_event(c, "host", "port_opened", "medium", "New public listener tcp/9090")
    c.commit()
    assert mailer.send_events(c, s) == "throttled"
    assert mailer.send_events(c, s) == "throttled"
    hostaudit.add_event(c, "host", "root_login", "high", "Root logged in")
    c.commit()
    assert mailer.send_events(c, s) == "throttled"          # high waits 5 min too
    c.execute("UPDATE kv SET v = '2000-01-01T00:00:00+00:00' WHERE k = 'events_mailed'")
    assert mailer.send_events(c, s) == "[redwood-staging] 2 security events, 1 high"
    assert mailer.send_events(c, s) == "nothing new"


def test_medium_only_mail_at_most_once_a_day(tmp_path, monkeypatch):
    from sentinel.db import kv_get, kv_set
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",))
    c = connect(s.db_path)
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: None)

    def rewind(hours):
        k = [r["k"] for r in c.execute("SELECT k FROM kv WHERE k LIKE 'events_mailed%'")][0]
        kv_set(c, k, (dt.datetime.fromisoformat(kv_get(c, k)) - dt.timedelta(hours=hours)).isoformat())
        c.commit()

    def event(sev, title):
        hostaudit.add_event(c, "host", "port_opened", sev, title, "", "/host")
        c.commit()

    event("medium", "first")
    assert mailer.send_events(c, s, "test") == "[redwood-staging] first"     # nothing was mailed before: at once
    event("medium", "second")
    rewind(2)
    assert mailer.send_events(c, s, "test") == "throttled"                 # 2 h later: still waits
    event("high", "third")
    assert mailer.send_events(c, s, "test") == "[redwood-staging] 2 security events, 1 high"   # rides along
    event("medium", "fourth")
    rewind(25)
    assert mailer.send_events(c, s, "test") == "[redwood-staging] fourth"    # a day later


@pytest.fixture
def client2(tmp_path):
    s = settings_for(tmp_path)
    from sentinel.web import create_app
    app = create_app(s)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.close()
    return TestClient(app), s


def test_server_pages(client2):
    tc, s = client2
    login(tc)
    for path in ("/access", "/host", "/threats"):
        r = tc.get(path)
        assert r.status_code == 200 and "No host audit yet" in r.text or path == "/threats", path
    assert "CrowdSec is not connected" in tc.get("/threats").text

    write_audit(s, audit())
    c = connect(s.db_path)
    threats.store(c, json.loads((FIXTURES / "crowdsec-alerts.json").read_text()))
    c.close()
    acc = tc.get("/access").text
    assert "alix@laptop" in acc and "198.51.100.1" in acc and "NOPASSWD" in acc
    host = tc.get("/host").text
    assert "shop.example.com" in host and "tcp/443" in host
    th = tc.get("/threats?days=90").text
    assert "Magento admin brute force" in th and "203.0.113.7" in th
    assert "redwood/magento-probing" not in tc.get("/threats?days=90&sev=high").text
    assert "redwood/magento-probing" in th
    home = tc.get("/s/redwood-staging/").text
    assert "Server &amp; attacks" in home or "No data yet" in home


def test_audit_parses_key_fingerprint():
    import importlib.util
    spec = importlib.util.spec_from_file_location("audit", Path(__file__).parent.parent / "collector" / "sentinel-audit.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    line = ("2026-11-23T13:48:15+0000 h sshd[1]: Accepted publickey for dev from 172.17.0.2 port 57766 ssh2: "
            "ECDSA SHA256:lvTWjUP0niN6b875DGssN4LXveVvtSUW04PsXhx6xKA")
    assert m.RE_ACCEPT.search(line).groups() == ("publickey", "dev", "172.17.0.2", "ECDSA",
                                                 "SHA256:lvTWjUP0niN6b875DGssN4LXveVvtSUW04PsXhx6xKA")


def test_new_port_names_the_process_and_ephemeral_udp_waits(tmp_path):
    s = settings_for(tmp_path)                       # expected ports 80, 443, 52723 (inside the ephemeral range)
    c = connect(s.db_path)
    t0 = dt.datetime(2026, 11, 27, 6, 0, tzinfo=dt.timezone.utc)

    def port(proto, n, process=""):
        return {"proto": proto, "addr": "0.0.0.0", "port": n, "public": True, "process": process}

    def run(hours, *listeners, **over):
        hostaudit.ingest(c, audit(collected_at=iso(t0 + dt.timedelta(hours=hours)), listeners=list(listeners),
                                  **over), s)
        return [(r["severity"], r["title"]) for r in
                c.execute("SELECT severity, title FROM events WHERE kind = 'port_opened' ORDER BY id")]

    def pending():
        return json.loads(hostaudit.kv_get(c, hostaudit._kv("host_state", None)))["pending_ports"]

    web, node = port("tcp", 443), port("tcp", 8080, "node")
    assert run(0, web, port("udp", 53998, "named")) == []                  # baseline
    assert run(1, web, node, port("udp", 41000, "named")) == [("high", "New public listener tcp/8080 (node)")]
    # (a) the same process on another random port every hourly audit: nothing
    for h, n in ((2, 44000), (3, 47000), (4, 50000)):
        assert len(run(h, web, node, port("udp", n, "named"))) == 1
    # (c) a new process whose socket is gone at the next audit: nothing, and nothing left pending
    assert len(run(5, web, node, port("udp", 50000, "named"), port("udp", 33000, "dig"))) == 1
    assert pending() == ["udp/ephemeral (dig)"]
    assert len(run(6, web, node, port("udp", 50000, "named"))) == 1
    assert pending() == []
    # (b) a new process present two audits in a row, on two ports: one medium event naming it
    assert len(run(7, web, node, port("udp", 50000, "named"), port("udp", 41000, "openvpn"))) == 1
    got = run(8, web, node, port("udp", 50000, "named"), port("udp", 42000, "openvpn"))
    assert got[1:] == [("medium", "New UDP socket on a random high port (openvpn)")]
    assert len(run(9, web, node, port("udp", 50000, "named"), port("udp", 43000, "openvpn"))) == 2   # said once
    # no process name
    run(10, web, node, port("udp", 50000, "named"), port("udp", 43000, "openvpn"), port("udp", 45000))
    got = run(11, web, node, port("udp", 50000, "named"), port("udp", 43000, "openvpn"), port("udp", 46000))
    assert got[2:] == [("medium", "New UDP socket on a random high port (unknown process)")]
    rest = (web, node, port("udp", 50000, "named"), port("udp", 43000, "openvpn"), port("udp", 46000))
    # (d) an expected port inside the range is told at once
    assert run(12, *rest, port("udp", 52723))[3:] == [("medium", "New public listener udp/52723")]
    # a UDP port below the range is a service: at once
    assert run(13, *rest, port("udp", 52723), port("udp", 1194))[4:] == [("high", "New public listener udp/1194")]
    # the probe may send the kernel's real range
    assert len(run(14, *rest, port("udp", 52723), port("udp", 1194), port("udp", 20000, "x"),
                   ephemeral=[10000, 65535])) == 5


def test_ephemeral_udp_state_from_an_older_sentinel_is_a_baseline(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    t0 = dt.datetime(2026, 11, 27, 6, 0, tzinfo=dt.timezone.utc)
    udp = {"proto": "udp", "addr": "0.0.0.0", "port": 40000, "public": True, "process": "named"}
    hostaudit.ingest(c, audit(collected_at=iso(t0)), s)
    key = hostaudit._kv("host_state", None)
    state = json.loads(hostaudit.kv_get(c, key))
    del state["ephemeral_udp"], state["pending_ports"]
    hostaudit.kv_set(c, key, json.dumps(state))
    for h in (1, 2):
        hostaudit.ingest(c, audit(collected_at=iso(t0 + dt.timedelta(hours=h)), listeners=[udp]), s)
    assert c.execute("SELECT COUNT(*) FROM events WHERE kind = 'port_opened'").fetchone()[0] == 0


def test_root_login_is_graded(tmp_path):
    from sentinel import keyowners
    from sentinel.config import trusted_name
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    assert trusted_name(s, "66.77.77.30") == "Redwood VPN"          # the default trusted network
    uid = c.execute("INSERT INTO users(username, pw_hash, role) VALUES('alix', 'x', 'viewer')").lastrowid
    keyowners.assign(c, "SHA256:alix", uid, "test")
    t0 = dt.datetime(2026, 11, 27, 6, 0, tzinfo=dt.timezone.utc)

    def login(minutes, ip, method, fp=""):
        return {"ts": iso(t0 + dt.timedelta(minutes=minutes)), "user": "root", "ip": ip, "method": method,
                "fingerprint": fp}

    hostaudit.ingest(c, audit(collected_at=iso(t0), logins={"accepted": [], "by_key": {}, "failed": {}}), s)
    hostaudit.ingest(c, audit(collected_at=iso(t0 + dt.timedelta(hours=1)), logins={
        "by_key": {}, "failed": {}, "accepted": [
        login(10, "66.77.77.30", "password"),
        login(15, "66.77.77.30", "publickey", "SHA256:alix"),
        login(20, "66.77.77.30", "publickey", "SHA256:unknown"),
        login(30, "203.0.113.9", "publickey", "SHA256:alix"),
        login(40, "198.51.100.1", "publickey", "SHA256:unknown"),
        login(50, "198.51.100.1", "password"),
        login(60, "2001:db8::1", "password")]}), s)
    got = [(r["severity"], r["title"], r["ref"]) for r in
           c.execute("SELECT severity, title, ref FROM events WHERE kind = 'root_login' ORDER BY id")]
    assert got == [
        # trusted network: a password or a key nobody owns is mailed (medium), a known person's key is not
        ("medium", "Root logged in over SSH from 66.77.77.30 (Redwood VPN) with a password", "/ip/66.77.77.30"),
        ("low", "Root logged in over SSH from 66.77.77.30 (Redwood VPN) with alix's key", "/ip/66.77.77.30"),
        ("medium", "Root logged in over SSH from 66.77.77.30 (Redwood VPN) with an unknown key", "/ip/66.77.77.30"),
        ("medium", "Root logged in over SSH from 203.0.113.9 with alix's key", "/ip/203.0.113.9"),
        ("high", "Root logged in over SSH from 198.51.100.1 with an unknown key", "/ip/198.51.100.1"),
        ("high", "Root logged in over SSH from 198.51.100.1 with a password", "/ip/198.51.100.1"),
        ("high", "Root logged in over SSH from 2001:db8::1 with a password", "/ip/2001%3Adb8%3A%3A1")]


def test_access_events_link_to_their_object(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    t0 = dt.datetime(2026, 11, 27, 6, 0, tzinfo=dt.timezone.utc)
    first = audit(collected_at=iso(t0), logins={"accepted": [], "by_key": {}, "failed": {}})
    hostaudit.ingest(c, first, s)
    old = first["ssh_keys"][0]
    key = {**old, "fingerprint": "SHA256:new+key/x"}
    second = audit(collected_at=iso(t0 + dt.timedelta(hours=1)), ssh_keys=[key],
                   logins={"by_key": {}, "failed": {}, "accepted": [
                       {"ts": iso(t0 + dt.timedelta(minutes=30)), "user": first["ssh_keys"][0]["user"],
                        "ip": "203.0.113.77", "method": "publickey", "fingerprint": "SHA256:aaa"}]})
    hostaudit.ingest(c, second, s)
    refs = {r["kind"]: r["ref"] for r in c.execute("SELECT kind, ref FROM events")}
    assert refs["ssh_key_added"] == "/access/key?fp=SHA256%3Anew%2Bkey%2Fx"
    removed = {r["ref"] for r in c.execute("SELECT ref FROM events WHERE kind = 'ssh_key_removed'")}
    assert f"/access/key?fp={quote(old['fingerprint'], safe='')}" in removed
    assert refs["login_new_ip"] == "/ip/203.0.113.77"
