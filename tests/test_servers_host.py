"""Multi-server part 1, task 3: host audit, events, mail, AI and watcher per server."""
import dataclasses
import json
import re

import pytest

from sentinel import ai, hostaudit, importer, insights, mailer, servers
from sentinel.db import connect, kv_get
from tests.test_phase23 import audit, settings_for
from tests.test_sentinel import vuln, write_run

KEY = {"user": "dev", "file": "/home/dev/.ssh/authorized_keys", "mtime": "2026-01-01T00:00:00+00:00",
       "type": "ED25519", "bits": 256, "comment": "x@y", "options": "", "restricted": False}


def key(fp, **kw):
    return {**KEY, "fingerprint": fp, **kw}


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("ops@redwood.example",))
    c = connect(s.db_path)
    c.execute("INSERT INTO servers(id, slug, name, expected_ports) VALUES(2, 'meridian', 'meridian', '80,443,38501')")
    c.commit()
    insights._cache.clear()
    hostaudit._cache.clear()
    yield c, s
    c.close()


def write(s, data, server=None):
    d = hostaudit.audit_dir(s, server)
    d.mkdir(parents=True, exist_ok=True)
    (d / "audit.json").write_text(json.dumps(data))


def test_remote_audit_is_separate(env):
    c, s = env
    meridian = servers.get(c, 2)
    assert hostaudit.audit_dir(s, meridian) == s.host_dir / "servers" / "meridian"
    assert hostaudit.audit_dir(s) == s.host_dir
    write(s, audit(ssh_keys=[key("SHA256:local")]))
    write(s, audit(hostname="meridian", ssh_keys=[key("SHA256:remote")]), meridian)
    local, remote = hostaudit.load(s), hostaudit.load(s, meridian)
    assert local["hostname"] == "test" and remote["hostname"] == "meridian"
    assert hostaudit.load(s)["hostname"] == "test"        # the cache keeps both
    hostaudit.ingest(c, local, s)
    state = kv_get(c, "host_state")
    hostaudit.ingest(c, remote, s, meridian)
    assert {(r["server_id"], r["fingerprint"]) for r in c.execute("SELECT * FROM ssh_keys")} == {
        (1, "SHA256:local"), (2, "SHA256:remote")}
    assert kv_get(c, "host_state:meridian") and kv_get(c, "host_audit_at:meridian")
    assert kv_get(c, "host_state") == state
    later = audit(hostname="meridian", collected_at="2099-01-01T00:00:00+00:00",
                  ssh_keys=[key("SHA256:remote"), key("SHA256:new")])
    assert hostaudit.ingest(c, later, s, meridian) == 1
    ev = c.execute("SELECT * FROM events").fetchall()
    assert [(e["server_id"], e["kind"]) for e in ev] == [(2, "ssh_key_added")]
    assert "new ssh key" in ev[0]["title"].lower()
    # keys and requests are per server
    assert all(k["first_seen"] for k in hostaudit.keys(later, c, 2))
    assert hostaudit.keys(later, c)[0]["first_seen"] is None      # local rows do not leak into server 2
    hostaudit.request_removal(c, s, {"user": "dev", "fingerprint": "SHA256:new"}, "alix", meridian)
    assert not (s.host_dir / "requests").exists()                  # remote: no request file for the root agent
    assert [r["server_id"] for r in hostaudit.key_requests(c, server_id=2)] == [2]
    assert hostaudit.key_requests(c) == []
    assert {k["fingerprint"]: k["pending"] for k in hostaudit.keys(later, c, 2)} == {
        "SHA256:remote": False, "SHA256:new": True}


def test_expected_ports_per_server(env):
    c, s = env
    meridian = servers.get(c, 2)
    assert servers.expected_ports(s, servers.local(c)) == (80, 443, 52723)
    assert servers.expected_ports(s, meridian) == (80, 443, 38501)
    data = audit(listeners=[{"proto": "tcp", "addr": "0.0.0.0", "port": 38501, "public": True, "process": "sshd"}])
    ports = [ch for ch in hostaudit.checks(data, s, meridian) if ch["area"] == "ports" and ch["level"] == "bad"]
    assert ports == []
    ports = [ch for ch in hostaudit.checks(data, s) if ch["area"] == "ports" and ch["level"] == "bad"]
    assert ports and "38501" in ports[0]["detail"]
    assert hostaudit.summary(data, s, meridian)["bad"] < hostaudit.summary(data, s)["bad"]


def test_mail_subject_and_recipients(env, monkeypatch):
    c, s = env
    for uid, name, role, mail, scope in ((10, "boss", "admin", "boss@redwood.example", "*"),
                                         (11, "view", "viewer", "view@redwood.example", "*"),
                                         (12, "ana", "viewer", "ana@redwood.example", "shop")):
        c.execute("INSERT INTO users(id, username, pw_hash, role, email) VALUES(?, ?, 'x', ?, ?)", (uid, name, role, mail))
        c.execute("INSERT INTO user_scopes(user_id, server_id, scope) VALUES(?, 1, ?)", (uid, scope))
        c.execute("INSERT INTO server_members(user_id, server_id, role) VALUES(?, 1, ?)",
                  (uid, "manager" if role == "admin" else "viewer"))
        c.executemany("INSERT INTO user_projects(user_id, server_id, item) VALUES(?, 1, ?)",
                      [(uid, "*"), (uid, "server")])      # all projects and the host: gets host mails
    # roles: mail per server needs a membership there; boss manages meridian too
    c.execute("INSERT INTO server_members(user_id, server_id, role) VALUES(10, 2, 'manager')")
    c.execute("INSERT INTO user_scopes(user_id, server_id, scope) VALUES(10, 2, '*')")
    c.commit()
    meridian = servers.get(c, 2)
    assert mailer.subject_prefix(meridian) == "[meridian]"
    assert mailer.recipients(c, s, meridian) == [("boss@redwood.example", {"*"}), ("ops@redwood.example", {"*"})]
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append((to, subject)))
    hostaudit.add_event(c, "host", "port_opened", "high", "New public listener tcp/8080", server_id=2)
    hostaudit.add_event(c, "host", "root_login", "high", "Root logged in")
    c.commit()
    mailer.send_events(c, s)
    assert sorted(sent) == sorted([
        (["boss@redwood.example"], "[meridian] New public listener tcp/8080"),
        (["ops@redwood.example"], "[meridian] New public listener tcp/8080"),
        (["boss@redwood.example"], "[redwood-staging] Root logged in"),
        (["ops@redwood.example"], "[redwood-staging] Root logged in"),
        (["view@redwood.example"], "[redwood-staging] Root logged in")])
    assert kv_get(c, "events_mailed") and kv_get(c, "events_mailed:meridian")
    assert c.execute("SELECT COUNT(*) FROM events WHERE notified_at IS NULL").fetchone()[0] == 0


def test_digest_per_server_links(env, monkeypatch, tmp_path):
    c, s = env
    inbox = tmp_path / "inbox"
    importer.import_run(c, write_run(inbox, "20261124T100000Z", {"a": [vuln("CVE-LOCAL", sev="CRITICAL")]}))
    d = write_run(inbox / "meridian", "20261124T100000Z", {"a": [vuln("CVE-REMOTE", sev="CRITICAL")]})
    (d / "meta.json").write_text(json.dumps({**json.loads((d / "meta.json").read_text()), "server": "meridian"}))
    importer.import_run(c, d)
    c.execute("INSERT INTO vuln_meta(vuln_id, kev) VALUES('CVE-LOCAL', 1), ('CVE-REMOTE', 1)")
    c.commit()
    subject, text, html = mailer.build_digest(c, "2000-01-01", "https://x", server=servers.get(c, 2))
    assert subject.startswith("[meridian] ")
    assert "CVE-REMOTE" in text and "CVE-LOCAL" not in text
    # ui-redesign A11: server pages are linked under /s/<slug>/
    assert "https://x/s/meridian/vuln/CVE-REMOTE" in text and "https://x/s/meridian/" in html and "?server=" not in text
    real = insights.snapshot
    def snap(conn, sid=1):
        out = real(conn, sid)
        out.areas = [{"key": "shop", "name": "shop", "score": 5, "counts": {1: 1, 2: 0, 3: 0, 4: 0}}]
        return out
    monkeypatch.setattr(insights, "snapshot", snap)
    _, _, html = mailer.build_digest(c, "2000-01-01", "https://x", server=servers.get(c, 2))
    assert 'href="https://x/s/meridian/project/shop"' in html and "/areas/" not in html   # hot project link
    monkeypatch.undo()
    subject, text, _ = mailer.build_digest(c, "2000-01-01", "https://x")
    assert subject.startswith("[redwood-staging] ") and "CVE-REMOTE" not in text
    sent = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append(subject))
    mailer.send_digest(c, s)
    assert sorted(sent) == ["[meridian] 1 new urgent vulnerabilities (1 P1)",
                            "[redwood-staging] 1 new urgent vulnerabilities (1 P1)"]
    assert kv_get(c, "digest_last") and kv_get(c, "digest_last:meridian")
    # the local server: /s/<slug>/ links too (ui-redesign A11) and its old hostname line
    subject, text, html = mailer.build_digest(c, "2000-01-01", "https://x")
    assert "https://x/s/redwood-staging/vuln/CVE-LOCAL" in text
    assert "?server=" not in text and "?server=" not in html


def test_digest_commits_each_server(env, monkeypatch, tmp_path):
    c, s = env
    inbox = tmp_path / "inbox"
    importer.import_run(c, write_run(inbox, "20261124T100000Z", {"a": [vuln("CVE-LOCAL", sev="CRITICAL")]}))
    d = write_run(inbox / "meridian", "20261124T100000Z", {"a": [vuln("CVE-REMOTE", sev="CRITICAL")]})
    (d / "meta.json").write_text(json.dumps({**json.loads((d / "meta.json").read_text()), "server": "meridian"}))
    importer.import_run(c, d)
    c.execute("INSERT INTO vuln_meta(vuln_id, kev) VALUES('CVE-LOCAL', 1), ('CVE-REMOTE', 1)")
    c.commit()

    def send(st, subject, text, html=None, to=None):
        if subject.startswith("[meridian]"):
            raise RuntimeError("smtp down")
    monkeypatch.setattr(mailer, "send", send)
    with pytest.raises(RuntimeError):
        mailer.send_digest(c, s)
    c.rollback()
    assert kv_get(c, "digest_last") and not kv_get(c, "digest_last:meridian")   # local is not mailed again


def test_event_mail_links_and_buttons(env, monkeypatch):
    c, s = env
    html = {}
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, h=None, to=None: html.setdefault(subject, h))
    hostaudit.add_event(c, "host", "port_opened", "high", "Remote listener", ref="/host", server_id=2)
    hostaudit.add_event(c, "host", "root_login", "high", "Local root login", ref="/access")
    c.commit()
    mailer.send_events(c, s)
    remote, local = html["[meridian] Remote listener"], html["[redwood-staging] Local root login"]
    assert f'href="{s.base_url}/s/meridian/triage"' in remote and "/s/meridian/host" in remote     # logs-part5
    assert "Open the triage queue" in local and f'href="{s.base_url}/s/redwood-staging/triage"' in local
    assert f'href="{s.base_url}/s/redwood-staging/timeline"' in local
    assert "?server=" not in local


def test_ai_system_prompt_per_server(env):
    c, s = env
    local = ai.system_prompt(s, "host:checks")
    assert local == ai.SYSTEM.format(lang=s.ai_lang) == ai.system_prompt(s, "vuln:CVE-1")
    remote = ai.system_prompt(s, "host:meridian:checks")
    assert "staging" not in remote.lower() and "debian 12" not in remote.lower() and "redwood" not in remote.lower()
    assert "SECURITY RULE" in remote


def test_ai_host_keys(env):
    c, s = env
    meridian = servers.get(c, 2)
    assert ai.RE_KEY.match("host:meridian:checks") and ai.RE_KEY.match("host:checks")
    assert not ai.RE_KEY.match("host:../x:checks")
    assert ai.host_key(servers.local(c)) == "host:checks" and ai.host_key(meridian) == "host:meridian:checks"
    write(s, audit(hostname="meridian", sshd={"passwordauthentication": "yes"}), meridian)
    prompt = ai.build_prompt(c, s, "host:meridian:checks")
    blocks = [b.split("</data>")[0] for b in (prompt or "").split("<data>")[1:]]
    assert any("SSH accepts passwords" in b for b in blocks)
    assert "redwood" not in prompt.lower() and "meridian" in prompt
    assert ai.build_prompt(c, s, "host:checks") is None          # no local audit yet
    assert ai.build_prompt(c, s, "host:nope:checks") is None
    assert ("host:meridian:checks", ai.PRIO_NORMAL) in list(ai.candidates(c, s))


def test_world_writable_compose_is_a_check(env):
    c, s = env
    f = {"path": "/var/www/corporate/docker-compose.yml", "mode": "0777", "owner": "marco"}
    found = [ch for ch in hostaudit.checks(audit(compose_files=[f]), s) if ch["area"] == "docker"]
    assert [ch["level"] for ch in found] == ["warn"] and "docker-compose.yml" in found[0]["detail"]
    assert not [ch for ch in hostaudit.checks(audit(compose_files=[{**f, "mode": "0644"}]), s) if ch["area"] == "docker"]


@pytest.mark.parametrize("entry, others", [
    ({"mode": "0666"}, True),
    ({"mode": "0644", "group": "dev"}, False),
    ({"mode": "0664", "group": "docker", "group_members": ["dev"]}, False),
    ({"mode": "0664", "group": "root", "group_members": []}, False),
    ({"mode": "0664", "group": "www", "group_members": ["root", "dev"]}, False),     # dev is in docker
    ({"mode": "0664", "group": "www", "group_members": ["marco"]}, True),
    ({"mode": "0664", "group": "www"}, True),                                        # members unknown
])
def test_compose_writability_rule(entry, others):
    assert bool(hostaudit.writable_by_others(entry, docker_members=["dev"])) is others


def test_digest_summary_system_prompt(env):
    c, s = env
    s = dataclasses.replace(s, ai_url="http://ai")
    seen = []

    class Client:
        def post(self, url, json):
            seen.append(json["messages"][0]["content"])

            class R:
                def raise_for_status(self):
                    pass

                def json(self):
                    return {"choices": [{"message": {"content": "ok"}}]}
            return R()
    assert ai.summarize_digest(s, "text", Client(), servers.get(c, 2)) == "ok"
    assert ai.summarize_digest(s, "text", Client()) == "ok"
    assert ai.summarize_digest(s, "text", Client(), servers.local(c)) == "ok"
    remote, local, local2 = seen
    assert "staging" not in remote.lower() and "redwood" not in remote.lower()
    assert local == local2 == ai.SYSTEM.format(lang=s.ai_lang)
