"""Task 10: the probe side of remote actions (poll, local re-checks, run as owner, ban methods, compose rule).

Every command goes through a fake runner that records its argv; nothing here touches the real firewall,
nginx, docker or another user's files. The root-only test (remove_key as the key's owner) runs in a
throwaway container:

  docker run --rm -v "$PWD":/src:ro -e PYTHONDONTWRITEBYTECODE=1 python:3.9-slim sh -c \
    'cd /src && pip -q install pytest && python -m pytest -q tests/test_probe.py tests/test_probe_actions.py \
     -p no:cacheprovider -k "not build_is_current and not python39"'
"""
import base64
import datetime as dt
import grp as real_grp
import hashlib
import http.server
import importlib.util
import json
import os
import pwd as real_pwd
import shutil
import tempfile
import threading
import types
from pathlib import Path

import pytest

from tests import probeload
ROOT = Path(__file__).resolve().parent.parent
PROBE = ROOT / "probe" / "sentinel-probe.py"
NOW = dt.datetime(2026, 11, 24, 12, 0, tzinfo=dt.timezone.utc)
RID = "20261124110000-abcd1234"
CHAIN = "SENTINEL-BAN"


@pytest.fixture(scope="module")
def probe():
    mod = probeload.load(PROBE, "sentinel_probe_actions")
    return mod


def keyline(seed: str, comment: str = ""):
    """A syntactically valid ed25519 public key line and its SHA256 fingerprint (computed here, not by the probe)."""
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + hashlib.sha256(seed.encode()).digest()
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} {comment or seed}\n", fp


PROTECTED_LINE, PROTECTED_FP = keyline("installer", "sentinel-installer")


def ts(delta_hours: float) -> str:
    return (NOW + dt.timedelta(hours=delta_hours)).isoformat(timespec="seconds")


def item(kind="ban_ip", params=None, **kw):
    it = {"id": RID, "kind": kind, "params": {"ip": "45.148.10.7", "hours": 24} if params is None else params,
          "approved_by": "alix", "approved_at": ts(-1), "expires_at": ts(23)}
    it.update(kw)
    return it


class Runner:
    """Records (argv, user); answers from `answers` (first matching prefix wins), else (0, "")."""

    def __init__(self, answers=None):
        self.calls, self.users, self.answers = [], [], list(answers or [])

    def __call__(self, cmd, timeout=120, keep=1500, user=None):
        self.calls.append(list(cmd))
        self.users.append(user)
        for prefix, res in self.answers:
            if cmd[:len(prefix)] == prefix:
                return res(cmd) if callable(res) else res
        return 0, ""


class FakeBan:
    name = "firewall"
    where = "test"

    def __init__(self, state=None):
        self.published, self.state = [], state

    def publish(self, blocks):
        done = json.loads((self.state / "done-ids.json").read_text()) if self.state else {}
        self.published.append((dict(blocks), set(done)))
        return True, "rules loaded"

    def active(self):
        return True

    def trusted(self):
        return []

    def present(self):
        return True


class FakeHttp:
    def __init__(self, items=None, body=None):
        self.body = body if body is not None else json.dumps({"items": items or []}).encode()
        self.gets, self.posts = [], []

    def __call__(self, method, path, body=None, headers=None):
        if method == "GET":
            self.gets.append((path, dict(headers or {})))
            return 200, self.body
        self.posts.append((path, body))
        return 200, b'{"ok": true}'


def cfg_for(**kw):
    c = {"server": "birch", "url": "https://sentinel.example.com", "token": "sp_TEST", "project_roots": [],
         "docker": True, "max_upload_mb": 50, "actions": ["ban_ip", "unban_ip", "restart_container", "remove_key"],
         "protected_ips": ["66.77.77.30", "11.22.33.44"], "protected_keys": [PROTECTED_FP], "ban": "firewall"}
    c.update(kw)
    return c


def agent_for(probe, tmp_path, runner, ban=None, **kw):
    return probe.Agent(tmp_path / "state", protect=["66.77.77.30", "11.22.33.44"], runner=runner,
                       ban=ban or FakeBan(), own=["11.22.33.66"], **kw)


# ---------------------------------------------------------------- re-validation of every item

REFUSALS = [
    ("protected ip", item(params={"ip": "66.77.77.30", "hours": 24}), "protected"),
    ("own address", item(params={"ip": "11.22.33.66", "hours": 24}), "protected"),
    ("private", item(params={"ip": "10.0.0.1", "hours": 24}), "private"),
    ("wide range", item(params={"ip": "45.148.0.0/16", "hours": 24}), "too wide"),
    ("kind not in config", item("update_container", {"container": "shop-php"}), "not enabled"),
    ("replayed id", item(), "already run"),
    ("old approval", item(approved_at=ts(-25)), "older than 24 h"),
    ("expired", item(expires_at=ts(-0.1)), "expired"),
    ("extra key", dict(item(), extra="x"), "malformed"),
    ("extra param", item(params={"ip": "45.148.10.7", "hours": 24, "x": 1}), "parameters"),
    ("hours True", item(params={"ip": "45.148.10.7", "hours": True}), "duration"),
    ("protected key", item("remove_key", {"user": "alix", "fingerprint": PROTECTED_FP}), "protected"),
    ("bad user", item("remove_key", {"user": "../root", "fingerprint": PROTECTED_FP}), "user"),
    ("bad container", item("restart_container", {"container": "-rm"}), "container"),
    ("injection", item(params={"ip": "45.148.10.8; deny all", "hours": 24}), "not an IP"),
]


@pytest.mark.parametrize("label,it,why", REFUSALS, ids=[r[0] for r in REFUSALS])
def test_probe_refusals(probe, tmp_path, monkeypatch, label, it, why):
    runner, ban = Runner(), FakeBan()
    ag = agent_for(probe, tmp_path, runner, ban)
    state = tmp_path / "state"
    state.mkdir()
    if label == "replayed id":
        (state / "done-ids.json").write_text(json.dumps({RID: ts(-2)}))
    monkeypatch.setattr(probe, "remove_key", lambda *a, **k: pytest.fail("remove_key must not run"))
    web = FakeHttp([it])
    assert probe.poll(cfg_for(), state=state, agent=ag, http=web, now=NOW) == 0
    assert len(web.posts) == 1, web.posts
    path, body = web.posts[0]
    assert path == f"/api/probe/v1/actions/{RID}/result"
    assert body["ok"] is False and why in body["output"], body
    assert runner.calls == [] and ban.published == []


def test_probe_runs_a_valid_ban_and_records_the_id_first(probe, tmp_path, capsys):
    runner = Runner()
    state = tmp_path / "state"
    state.mkdir()
    ban = FakeBan(state)
    ag = agent_for(probe, tmp_path, runner, ban)
    web = FakeHttp([item()])
    assert probe.poll(cfg_for(), state=state, agent=ag, http=web, now=NOW) == 0
    blocks, done_then = ban.published[-1]
    assert "45.148.10.7" in blocks and RID in done_then          # done-ids.json written BEFORE running
    assert web.posts[0][1]["ok"] is True
    status = json.loads(web.gets[0][1]["X-Probe-Status"])
    assert status["actions"] == ["ban_ip", "unban_ip", "restart_container", "remove_key"]
    assert status["ban"] == {"method": "firewall", "active": True}
    assert '", "' not in web.gets[0][1]["X-Probe-Status"]        # compact header
    assert '": ' not in web.gets[0][1]["X-Probe-Status"]
    out = capsys.readouterr().out
    assert RID in out and "ban_ip" in out                        # journal line

    web = FakeHttp([item()])                                     # Sentinel hands it out again: replay
    probe.poll(cfg_for(), state=state, agent=ag, http=web, now=NOW)
    assert web.posts[0][1]["ok"] is False and "already run" in web.posts[0][1]["output"]


def test_done_ids_expire_after_90_days(probe, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    (state / "done-ids.json").write_text(json.dumps({"old-one-00000": ts(-24 * 91), "new-one-00000": ts(-24)}))
    probe.poll(cfg_for(), state=state, agent=agent_for(probe, tmp_path, Runner(), FakeBan(state)),
               http=FakeHttp([item()]), now=NOW)
    assert set(json.loads((state / "done-ids.json").read_text())) == {"new-one-00000", RID}


@pytest.mark.parametrize("body", [b"not json", b'{"items": [], "more": 1}', b'{"items": {}}', b"[]",
                                  json.dumps({"items": [{}] * 101}).encode()])
def test_poll_answer_must_have_the_fixed_shape(probe, tmp_path, body, capsys):
    web = FakeHttp(body=body)
    rc = probe.poll(cfg_for(), state=tmp_path, agent=agent_for(probe, tmp_path, Runner()), http=web, now=NOW)
    assert rc == 1 and web.posts == []
    assert "dropped" in capsys.readouterr().out


def test_item_without_a_usable_id_is_only_logged(probe, tmp_path, capsys):
    web = FakeHttp([{"id": "../x", "kind": "ban_ip"}, "junk"])
    probe.poll(cfg_for(), state=tmp_path, agent=agent_for(probe, tmp_path, Runner()), http=web, now=NOW)
    assert web.posts == [] and "malformed" in capsys.readouterr().out


def test_poll_over_http_to_a_local_sentinel(probe, tmp_path):
    seen = {}

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen["get"] = (self.path, self.headers.get("Authorization"), self.headers.get("X-Probe-Status"))
            body = json.dumps({"items": [item(params={"ip": "10.0.0.1", "hours": 24})]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            seen["post"] = (self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cfg = cfg_for(url=f"http://127.0.0.1:{srv.server_port}")
        assert probe.poll(cfg, state=tmp_path, agent=agent_for(probe, tmp_path, Runner()), now=NOW) == 0
    finally:
        srv.shutdown()
    assert seen["get"][0] == "/api/probe/v1/actions" and seen["get"][1] == "Bearer sp_TEST"
    assert json.loads(seen["get"][2])["version"] == probe.PROBE_VERSION
    assert seen["post"][0] == f"/api/probe/v1/actions/{RID}/result" and seen["post"][1]["ok"] is False


def test_poll_refuses_plain_http_to_a_remote_host(probe, tmp_path):
    rc = probe.poll(cfg_for(url="http://sentinel.example.com"), state=tmp_path,
                    agent=agent_for(probe, tmp_path, Runner()), now=NOW)
    assert rc == 1


def test_status_is_configured_and_available(probe, tmp_path):
    all5 = ["remove_key", "ban_ip", "unban_ip", "restart_container", "update_container"]
    runner = Runner([(["docker", "compose", "version"], (1, "docker: 'compose' is not a docker command"))])
    st = probe.status(cfg_for(actions=all5 + ["format_disk"]), agent=agent_for(probe, tmp_path, runner))
    assert st["actions"] == ["remove_key", "ban_ip", "unban_ip", "restart_container"]
    assert st["update_container"] == "docker compose v2 missing"
    st = probe.status(cfg_for(actions=all5, ban="none"),
                      agent=agent_for(probe, tmp_path, Runner(), probe.NoBan()))
    assert st["actions"] == ["remove_key", "restart_container", "update_container"]
    assert st["ban"] == {"method": "none", "active": False} and st["update_container"] == "ok"
    st = probe.status(cfg_for(actions=["ban_ip"]), agent=agent_for(probe, tmp_path, Runner()))
    assert st["update_container"] == "not enabled in the config"


# ---------------------------------------------------------------- remove_key: lockout guard, run as owner

def fake_pwd(probe, monkeypatch, entries):
    db = {e.pw_name: e for e in entries}

    def getpwnam(name):
        if name in db:
            return db[name]
        raise KeyError(name)
    monkeypatch.setattr(probe, "pwd", types.SimpleNamespace(
        getpwnam=getpwnam, getpwuid=real_pwd.getpwuid, getpwall=real_pwd.getpwall, struct_passwd=real_pwd.struct_passwd))


def test_last_key_guard(probe, tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    only, fp = keyline("bob-laptop")
    other, _ = keyline("bob-desktop")
    ak = home / ".ssh" / "authorized_keys"
    ak.write_text(only)
    me = real_pwd.getpwuid(os.getuid())
    fake_pwd(probe, monkeypatch, [real_pwd.struct_passwd(("bob", "x", me.pw_uid, me.pw_gid, "", str(home), "/bin/bash"))])
    shadow = tmp_path / "shadow"
    shadow.write_text("root:$6$abc:19000:0:99999:7:::\nbob:!:19000:0:99999:7:::\n")
    monkeypatch.setattr(probe, "SHADOW", str(shadow))
    monkeypatch.setattr(probe, "run_out", lambda cmd, *a, **k: (0, "port 22\npasswordauthentication yes\n"))
    backups = tmp_path / "bak"

    ok, detail = probe.remove_key("bob", fp, backups, guard=True)
    assert not ok and detail == "refused: last key of bob and no password login"
    assert ak.read_text() == only and not backups.exists()

    ok, detail = probe.remove_key("bob", fp, backups, guard=False)            # the local agent: no guard
    assert ok and ak.read_text() == ""
    ak.write_text(only)

    shadow.write_text("bob:$6$salt$hash:19000:0:99999:7:::\n")               # bob can log in with a password ...
    assert probe.remove_key("bob", fp, backups, guard=True)[0]
    ak.write_text(only)
    monkeypatch.setattr(probe, "run_out", lambda cmd, *a, **k: (0, "passwordauthentication no\n"))
    assert not probe.remove_key("bob", fp, backups, guard=True)[0]            # ... unless sshd forbids it
    monkeypatch.setattr(probe, "run_out", lambda cmd, *a, **k: (0, "authenticationmethods publickey\n"))
    assert not probe.remove_key("bob", fp, backups, guard=True)[0]            # ... or allows keys only
    monkeypatch.setattr(probe, "run_out", lambda cmd, *a, **k: (255, "sshd: not found"))
    assert not probe.remove_key("bob", fp, backups, guard=True)[0]            # sshd -T unknown: fails closed
    sshd = lambda text: monkeypatch.setattr(probe, "run_out", lambda cmd, *a, **k: (0, text))
    sshd("authenticationmethods any\n")
    assert not probe.remove_key("bob", fp, backups, guard=True)[0]            # passwordauthentication not said: unknown
    sshd("passwordauthentication yes\nauthenticationmethods publickey,password\n")
    assert not probe.remove_key("bob", fp, backups, guard=True)[0]            # password only as a second factor
    sshd("passwordauthentication yes\nauthenticationmethods publickey,password password\n")
    assert probe.remove_key("bob", fp, backups, guard=True)[0]                # a password-only list exists
    ak.write_text(only)
    seen = []
    monkeypatch.setattr(probe, "run_out", lambda cmd, *a, **k: seen.append(cmd) or
                        (0, "passwordauthentication yes\nauthenticationmethods any\n"))
    assert probe.remove_key("bob", fp, backups, guard=True)[0]
    assert seen[0][:3] == ["sshd", "-T", "-C"] and "user=bob" in seen[0][3]  # Match blocks applied for bob
    ak.write_text(only)

    rhome = tmp_path / "root"
    (rhome / ".ssh").mkdir(parents=True)
    rak = rhome / ".ssh" / "authorized_keys"
    rak.write_text(only)
    fake_pwd(probe, monkeypatch, [real_pwd.struct_passwd(("root", "x", me.pw_uid, me.pw_gid, "", str(rhome), "/bin/bash"))])
    shadow.write_text("root:$6$salt$hash:19000:0:99999:7:::\n")
    sshd("permitrootlogin without-password\npasswordauthentication yes\nauthenticationmethods any\n")
    ok, detail = probe.remove_key("root", fp, backups, guard=True)              # the default prohibit-password
    assert not ok and detail == "refused: last key of root and no password login"
    sshd("passwordauthentication yes\nauthenticationmethods any\n")
    assert not probe.remove_key("root", fp, backups, guard=True)[0]           # permitrootlogin unknown
    sshd("permitrootlogin yes\npasswordauthentication yes\nauthenticationmethods any\n")
    assert probe.remove_key("root", fp, backups, guard=True)[0] and rak.read_text() == ""
    fake_pwd(probe, monkeypatch, [real_pwd.struct_passwd(("bob", "x", me.pw_uid, me.pw_gid, "", str(home), "/bin/bash"))])

    ak.write_text(only + other)                                               # a second key stays
    ok, detail = probe.remove_key("bob", fp, backups, guard=True)
    assert ok, detail
    assert ak.read_text() == other


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root (run in the python:3.9-slim container, see the docstring)")
def test_remove_key_as_owner(probe, monkeypatch):
    base = Path(tempfile.mkdtemp(dir="/tmp"))
    try:
        os.chmod(base, 0o755)
        home = base / "bob"
        ssh = home / ".ssh"
        ssh.mkdir(parents=True)
        drop, fp = keyline("bob-old")
        keep, _ = keyline("bob-new")
        ak = ssh / "authorized_keys"
        ak.write_text(drop + keep)
        for p, mode in ((home, 0o700), (ssh, 0o700), (ak, 0o600)):
            os.chown(p, 4242, 4242)
            os.chmod(p, mode)
        bob = real_pwd.struct_passwd(("bob", "x", 4242, 4242, "", str(home), "/bin/bash"))
        evil_home = base / "eve"
        evil_home.mkdir()
        (evil_home / ".ssh").symlink_to(ssh)
        os.chown(evil_home, 4243, 4243)
        eve = real_pwd.struct_passwd(("eve", "x", 4243, 4243, "", str(evil_home), "/bin/bash"))
        fake_pwd(probe, monkeypatch, [bob, eve])

        ok, detail = probe.remove_key("bob", fp, None, as_owner=True, guard=True)
        assert ok, detail
        st = os.stat(ak)
        assert (st.st_uid, st.st_gid, st.st_mode & 0o777) == (4242, 4242, 0o600)
        assert ak.read_text() == keep
        baks = [p for p in ssh.iterdir() if p.name != "authorized_keys"]
        assert len(baks) == 1 and baks[0].read_text() == drop + keep              # backup: the user's, 600
        bst = os.stat(baks[0])
        assert (bst.st_uid, bst.st_mode & 0o777) == (4242, 0o600)

        ok, detail = probe.remove_key("eve", fp, None, as_owner=True)
        assert not ok and ".ssh" in detail
        assert ak.read_text() == keep
    finally:
        shutil.rmtree(base)


# ---------------------------------------------------------------- firewall ban

class FakeIptables:
    """A tiny model of iptables/ip6tables: chains with rule lists; only the commands the probe may use."""

    def __init__(self, docker=True):
        self.tables = {"iptables": {"INPUT": [["-p", "tcp", "--dport", "22", "-j", "ACCEPT"]],
                                    "FORWARD": [], "OUTPUT": []},
                       "ip6tables": {"INPUT": [], "FORWARD": [], "OUTPUT": []}}
        if docker:
            self.tables["iptables"]["DOCKER-USER"] = [["-j", "RETURN"]]
        self.calls = []

    def __call__(self, cmd, timeout=120, keep=1500, user=None):
        self.calls.append(list(cmd))
        t = self.tables[cmd[0]]
        assert cmd[1] == "-w"
        op, chain, rest = cmd[2], cmd[3], cmd[4:]
        if op == "-N":
            if chain in t:
                return 1, "iptables: Chain already exists."
            t[chain] = []
            return 0, ""
        if chain not in t:
            return 1, "iptables: No chain/target/match by that name."
        if op == "-L":
            return 0, f"Chain {chain}"
        if op == "-S":
            return 0, "\n".join([f"-N {chain}"] + [" ".join(["-A", chain] + r) for r in t[chain]])
        if op == "-F":
            t[chain] = []
        elif op == "-X":
            del t[chain]
        elif op == "-A":
            t[chain].append(rest)
        elif op == "-I":
            t[chain].insert(int(rest[0]) - 1, rest[1:])
        elif op == "-C":
            return (0, "") if rest in t[chain] else (1, "iptables: Bad rule.")
        elif op == "-D":
            t[chain].remove(rest)
        else:
            raise AssertionError(f"unexpected iptables op {cmd}")
        return 0, ""


def test_firewall_ban_commands(probe):
    fw = FakeIptables()
    ban = probe.FirewallBan(fw)
    ok, detail = ban.publish({"203.0.113.7": {"until": None, "id": RID}})
    assert ok, detail
    v4 = ["iptables", "-w"]
    assert fw.calls == [v4 + ["-S", CHAIN], v4 + ["-N", CHAIN], v4 + ["-F", CHAIN], v4 + ["-A", CHAIN, "-s", "203.0.113.7/32", "-j", "DROP"],
                        v4 + ["-C", "INPUT", "-j", CHAIN], v4 + ["-I", "INPUT", "1", "-j", CHAIN],
                        v4 + ["-L", "DOCKER-USER", "-n"],
                        v4 + ["-C", "DOCKER-USER", "-j", CHAIN], v4 + ["-I", "DOCKER-USER", "1", "-j", CHAIN],
                        ["ip6tables", "-w", "-S", CHAIN]]
    t = fw.tables["iptables"]
    assert t["INPUT"] == [["-j", CHAIN], ["-p", "tcp", "--dport", "22", "-j", "ACCEPT"]]
    assert t["DOCKER-USER"] == [["-j", CHAIN], ["-j", "RETURN"]]
    assert t[CHAIN] == [["-s", "203.0.113.7/32", "-j", "DROP"]]
    assert CHAIN not in fw.tables["ip6tables"]
    assert not any("-P" in c for c in fw.calls) and ban.active()

    fw.calls.clear()
    ok, _ = ban.publish({"203.0.113.7": {}})                                  # unchanged: no flush, no window
    assert ok and not [c for c in fw.calls if c[2] in ("-F", "-A", "-N", "-I")]
    ok, _ = ban.publish({"203.0.113.7": {}, "2001:db8::/64": {}})           # every poll: same chain, no new jumps
    assert ok and t["INPUT"].count(["-j", CHAIN]) == 1
    assert fw.tables["ip6tables"][CHAIN] == [["-s", "2001:db8::/64", "-j", "DROP"]]
    assert fw.tables["ip6tables"]["INPUT"] == [["-j", CHAIN]]

    ok, _ = ban.publish({})                                                   # unban: flushed, jumps stay
    assert ok and t[CHAIN] == [] and fw.tables["ip6tables"][CHAIN] == []
    assert t["INPUT"][0] == ["-j", CHAIN] and t["DOCKER-USER"][0] == ["-j", CHAIN]

    fw.calls.clear()
    ok, _ = ban.remove()
    assert ok
    v4ops = [c[2:4] for c in fw.calls if c[0] == "iptables" and c[2] in ("-D", "-F", "-X")]
    assert v4ops == [["-D", "INPUT"], ["-D", "DOCKER-USER"], ["-F", CHAIN], ["-X", CHAIN]]
    assert t["INPUT"] == [["-p", "tcp", "--dport", "22", "-j", "ACCEPT"]] and t["DOCKER-USER"] == [["-j", "RETURN"]]
    assert CHAIN not in t and CHAIN not in fw.tables["ip6tables"] and not ban.active()


def test_firewall_ban_without_docker_and_on_failure(probe):
    fw = FakeIptables(docker=False)
    ban = probe.FirewallBan(fw)
    assert ban.publish({"45.148.10.7": {}})[0]
    assert fw.tables["iptables"]["INPUT"][0] == ["-j", CHAIN] and ban.active()
    assert ban.publish({})[0] and probe.FirewallBan(Runner([(["ip6tables"], (1, "no"))])).publish({})[0]
    broken = probe.FirewallBan(Runner([(["iptables", "-w", "-A"], (2, "iptables: Bad argument"))]))
    ok, detail = broken.publish({"45.148.10.7": {}})
    assert not ok and "Bad argument" in detail


def test_agent_with_firewall_reapplies_on_every_poll(probe, tmp_path):
    fw = FakeIptables()
    ag = agent_for(probe, tmp_path, Runner(), probe.FirewallBan(fw))
    ok, detail = ag.ban_ip({"ip": "45.148.10.7", "hours": 24}, RID, {"approved_by": "alix"})
    assert ok and "WARNING" not in detail
    fw.tables["iptables"] = {"INPUT": [], "FORWARD": [], "OUTPUT": [], "DOCKER-USER": []}     # a reboot
    probe.poll(cfg_for(), state=tmp_path / "state", agent=ag, http=FakeHttp([]), now=NOW)
    assert fw.tables["iptables"][CHAIN] == [["-s", "45.148.10.7/32", "-j", "DROP"]]
    assert fw.tables["iptables"]["INPUT"] == [["-j", CHAIN]]


# ---------------------------------------------------------------- nginx ban (host nginx, meridian)

def test_nginx_ban_rollback(probe, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    deny = state / "nginx-deny.conf"
    deny.write_text("deny 1.2.3.4;\n")
    runner = Runner([(["nginx", "-t"], (1, "nginx: [emerg] unexpected end of file"))])
    ban = probe.NginxBan(deny, runner)
    ok, detail = ban.publish({"45.148.10.7": {"until": None, "id": RID}})
    assert not ok and "undone" in detail and "emerg" in detail
    assert deny.read_text() == "deny 1.2.3.4;\n"
    assert ["nginx", "-s", "reload"] not in runner.calls

    runner = Runner([(["nginx", "-T"], (0, f"# configuration file /etc/nginx/nginx.conf:\nhttp {{\n"
                                           f"    include {deny};\n    set_real_ip_from 173.245.48.0/20;\n}}\n"))])
    ban = probe.NginxBan(deny, runner)
    ok, detail = ban.publish({"45.148.10.7": {"until": None, "id": RID}, "91.92.240.0/24": {}})
    assert ok, detail
    text = deny.read_text()
    assert text.startswith("#") and "deny 45.148.10.7;" in text and "deny 91.92.240.0/24;" in text
    assert runner.calls[:2] == [["nginx", "-t"], ["nginx", "-s", "reload"]]
    assert [p.read_text() for p in (state / "backups").iterdir()] == ["deny 1.2.3.4;\n"]
    assert oct(deny.stat().st_mode & 0o777) == "0o644"
    assert ban.active() and ban.trusted() == ["173.245.48.0/20"]
    assert not probe.NginxBan(state / "other.conf", runner).active()

    ag = agent_for(probe, tmp_path, Runner(), ban)
    assert "protected" in ag.protected(probe.Agent.network("173.245.48.10")[0])    # trusted proxy of nginx -T


def test_nginx_ban_reload_failure_and_unknown_trusted_proxies(probe, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    deny = state / "nginx-deny.conf"
    deny.write_text("deny 1.2.3.4;\n")
    runner = Runner([(["nginx", "-s", "reload"], (1, "nginx: [error] invalid PID number"))])
    ban = probe.NginxBan(deny, runner)
    ok, detail = ban.publish({"45.148.10.7": {}})
    assert not ok and "undone" in detail
    assert deny.read_text() == "deny 1.2.3.4;\n"                       # file agrees with the running nginx
    assert not (state / "backups").exists()

    broken = probe.NginxBan(deny, Runner([(["nginx", "-T"], (1, "nginx: [emerg] cannot load"))]))
    assert broken.trusted() is None and not broken.active()
    ag = agent_for(probe, tmp_path, Runner(), broken)
    ok, detail = ag.ban_ip({"ip": "45.148.10.7", "hours": 24}, RID, {})
    assert not ok and "nginx -T failed" in detail                       # fails closed
    web = FakeHttp([item()])
    probe.poll(cfg_for(ban="nginx"), state=state, agent=ag, http=web, now=NOW)
    assert web.posts[0][1]["ok"] is False and "nginx -T failed" in web.posts[0][1]["output"]


def test_sentinel_address_is_always_protected(probe, tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "ALWAYS_PROTECTED", ("11.22.33.44",))      # empty by default; a fork sets its own
    ag = probe.make_agent(cfg_for(protected_ips=[]), tmp_path, own=[], runner=Runner())
    assert "11.22.33.44" in ag.protected(probe.Agent.network("11.22.33.44")[0])
    assert ag.protected(probe.Agent.network("45.148.10.7")[0]) is None


def test_log_lines_cannot_be_forged(probe, tmp_path, capsys):
    web = FakeHttp([item(params={"ip": "10.0.0.1", "hours": 24}, approved_by="alix\naction 1 done: fake")])
    probe.poll(cfg_for(), state=tmp_path, agent=agent_for(probe, tmp_path, Runner()), http=web, now=NOW)
    out = capsys.readouterr().out
    assert not [l for l in out.splitlines() if l.startswith("action 1")]
    assert "alix action 1 done: fake" in out


def test_no_ban_method(probe, tmp_path):
    ag = agent_for(probe, tmp_path, Runner(), probe.NoBan())
    ok, detail = ag.ban_ip({"ip": "45.148.10.7", "hours": 24}, RID, {})
    assert not ok and detail == "IP blocking is not set up on this server"


def test_uninstall_ban(probe, tmp_path):
    fw = FakeIptables()
    probe.FirewallBan(fw).publish({"45.148.10.7": {}})
    assert probe.uninstall_ban(cfg_for(), tmp_path, runner=fw) == 0
    assert CHAIN not in fw.tables["iptables"]
    deny = tmp_path / "nginx-deny.conf"
    deny.write_text("deny 45.148.10.7;\n")
    runner = Runner()
    assert probe.uninstall_ban(cfg_for(ban="nginx"), tmp_path, runner=runner) == 0
    assert not [l for l in deny.read_text().splitlines() if l.startswith("deny")]
    assert ["nginx", "-s", "reload"] in runner.calls


# ---------------------------------------------------------------- update_container: who runs docker compose

class FakeDocker(Runner):
    def __init__(self, wd, compose_ok=True):
        super().__init__()
        self.wd, self.compose_ok = wd, compose_ok

    def __call__(self, cmd, timeout=120, keep=1500, user=None):
        super().__call__(cmd, timeout, keep, user)
        if cmd[:3] == ["docker", "compose", "version"]:
            return (0, "Docker Compose version v2.29.1") if self.compose_ok else (1, "unknown command")
        if cmd[:2] == ["docker", "inspect"]:
            return 0, json.dumps({"com.docker.compose.project": "shop", "com.docker.compose.service": "php",
                                  "com.docker.compose.project.working_dir": self.wd,
                                  "com.docker.compose.project.config_files": f"{self.wd}/compose.yaml"})
        if "config" in cmd:
            return 0, json.dumps({"services": {"php": {"build": {"context": self.wd, "dockerfile": "Dockerfile"}}}})
        return 0, ""


def fake_accounts(probe, monkeypatch, owner: str, owner_uid: int, docker_members):
    me = os.getuid()
    owner_pw = real_pwd.struct_passwd((owner, "x", owner_uid, os.getgid(), "", "/home/" + owner, "/bin/bash"))

    def getpwuid(uid):
        if uid == me:
            return owner_pw
        return real_pwd.getpwuid(uid)

    def getgrnam(name):
        if name == "docker":
            return real_grp.struct_group(("docker", "x", 998, list(docker_members)))
        raise KeyError(name)

    def getgrgid(gid):
        return real_grp.struct_group(("staff", "x", gid, []))
    monkeypatch.setattr(probe, "pwd", types.SimpleNamespace(getpwuid=getpwuid, getpwnam=real_pwd.getpwnam,
                                                            getpwall=lambda: [], struct_passwd=real_pwd.struct_passwd))
    monkeypatch.setattr(probe, "grp", types.SimpleNamespace(getgrnam=getgrnam, getgrgid=getgrgid, getgrall=lambda: []))


def shop(tmp_path):
    wd = tmp_path / "shop"
    wd.mkdir()
    (wd / "compose.yaml").write_text("services: {}\n")
    (wd / "Dockerfile").write_text("FROM php:8.3-fpm\n")
    for p in (wd / "compose.yaml", wd / "Dockerfile"):
        os.chmod(p, 0o644)
    os.chmod(wd, 0o755)
    return wd


def update(probe, tmp_path, runner):
    ag = agent_for(probe, tmp_path, runner, probe.NoBan(), as_owner=True)
    return ag.update_container({"container": "shop-php"}, RID, {})


def compose_calls(fake):
    return [(c, u) for c, u in zip(fake.calls, fake.users) if c[:2] == ["docker", "compose"] and "version" not in c]


def test_update_ownership_rule(probe, tmp_path, monkeypatch):
    wd = shop(tmp_path)
    fake_accounts(probe, monkeypatch, "marco", os.getuid() or 4242, ["marco"])
    fake = FakeDocker(str(wd))
    ok, detail = update(probe, tmp_path, fake)
    assert ok, detail
    calls = compose_calls(fake)
    assert [c[c.index("-f") + 2:] for c, _ in calls] == [["config", "--format", "json"], ["build", "--pull", "php"],
                                                         ["up", "-d", "--no-deps", "php"]]
    assert [u for _, u in calls] == ["marco"] * 3

    fake_accounts(probe, monkeypatch, "marco", os.getuid() or 4242, [])     # not in the docker group
    fake = FakeDocker(str(wd))
    ok, detail = update(probe, tmp_path, fake)
    assert not ok and "docker group" in detail and compose_calls(fake) == []

    fake_accounts(probe, monkeypatch, "root", 0, [])                        # all files belong to root
    fake = FakeDocker(str(wd))
    ok, detail = update(probe, tmp_path, fake)
    assert ok, detail
    assert {u for _, u in compose_calls(fake)} == {None}

    os.chmod(wd / "compose.yaml", 0o777)                                    # world-writable compose file
    fake = FakeDocker(str(wd))
    ok, detail = update(probe, tmp_path, fake)
    assert not ok and "world-writable" in detail and compose_calls(fake) == []
    os.chmod(wd / "compose.yaml", 0o644)

    os.chmod(wd / "Dockerfile", 0o666)                                      # world-writable Dockerfile
    fake = FakeDocker(str(wd))
    ok, detail = update(probe, tmp_path, fake)
    assert not ok and "Dockerfile" in detail and not any("build" in c or "up" in c for c, _ in compose_calls(fake))
    os.chmod(wd / "Dockerfile", 0o644)

    real = tmp_path / "real.yaml"                                           # symlinked compose file
    real.write_text("services: {}\n")
    (wd / "compose.yaml").unlink()
    (wd / "compose.yaml").symlink_to(real)
    fake = FakeDocker(str(wd))
    ok, detail = update(probe, tmp_path, fake)
    assert not ok and "symlink" in detail and compose_calls(fake) == []


def test_update_needs_compose_v2(probe, tmp_path, monkeypatch):
    wd = shop(tmp_path)
    fake_accounts(probe, monkeypatch, "root", 0, [])
    fake = FakeDocker(str(wd), compose_ok=False)
    ok, detail = update(probe, tmp_path, fake)
    assert not ok and "docker compose v2 missing" in detail and compose_calls(fake) == []


def test_compose_identity(probe, tmp_path, monkeypatch):
    wd = shop(tmp_path)
    fake_accounts(probe, monkeypatch, "marco", os.getuid() or 4242, ["marco"])
    pw, why = probe.compose_identity([str(wd / "compose.yaml")], [str(wd / "Dockerfile")])
    assert pw.pw_name == "marco", why
    os.chmod(wd / "compose.yaml", 0o664)                                    # group staff has no members: fine
    assert probe.compose_identity([str(wd / "compose.yaml")], [])[0] is not None
    pw, why = probe.compose_identity([str(wd / "missing.yaml")], [])
    assert pw is None and "missing.yaml" in why
    os.chmod(wd, 0o777)                                                     # anyone can swap the file
    pw, why = probe.compose_identity([str(wd / "compose.yaml")], [])
    assert pw is None and "world-writable" in why


def owned_by(monkeypatch, probe, target, uid):
    """Make os.stat/os.lstat report `uid` as the owner of `target` (a non-root test cannot chown)."""
    real_stat, real_lstat = os.stat, os.lstat

    def fake(real):
        def f(path, *a, **k):
            st = real(path, *a, **k)
            if str(path) == str(target):
                return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, uid, st.st_gid,
                                       st.st_size, int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))
            return st
        return f
    monkeypatch.setattr(probe.os, "stat", fake(real_stat))
    monkeypatch.setattr(probe.os, "lstat", fake(real_lstat))


def test_compose_dir_owned_by_a_non_docker_user_is_refused(probe, tmp_path, monkeypatch):
    """I1: a root-owned compose file in a 0755 dir owned by www-data: www-data can rename the file
    away and drop in its own while the update runs, so it is refused."""
    wd = shop(tmp_path)
    fake_accounts(probe, monkeypatch, "root", 0, [])
    owned_by(monkeypatch, probe, wd, 33)
    ww = real_pwd.struct_passwd(("www-data", "x", 33, 33, "", "/var/www", "/usr/sbin/nologin"))
    getpwuid = probe.pwd.getpwuid
    monkeypatch.setattr(probe.pwd, "getpwuid", lambda uid: ww if uid == 33 else getpwuid(uid))
    pw, why = probe.compose_identity([str(wd / "compose.yaml")])
    assert pw is None and f"{wd} belongs to www-data" in why
    fake = FakeDocker(str(wd))
    ok, detail = update(probe, tmp_path, fake)
    assert not ok and "www-data" in detail and compose_calls(fake) == []
    pw, why = probe.compose_identity([], dirs=[str(wd)])                    # the project dir itself (M6)
    assert pw is None and "www-data" in why


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root (run in the python:3.9-slim container, see the docstring)")
def test_compose_dir_owner_for_real(probe, monkeypatch):
    base = Path(tempfile.mkdtemp(dir="/tmp"))
    try:
        os.chmod(base, 0o755)
        wd = base / "shop"
        wd.mkdir(mode=0o755)
        (wd / "compose.yaml").write_text("services: {}\n")
        os.chmod(wd / "compose.yaml", 0o644)
        assert probe.compose_identity([str(wd / "compose.yaml")])[0].pw_uid == 0
        os.chown(wd, 4243, 4243)
        pw, why = probe.compose_identity([str(wd / "compose.yaml")])
        assert pw is None and "4243" in why
    finally:
        shutil.rmtree(base)


def test_compose_include_and_env_files(probe, tmp_path, monkeypatch):
    wd = shop(tmp_path)
    fake_accounts(probe, monkeypatch, "root", 0, [])
    (wd / "compose.yaml").write_text("include:\n  - ../other/compose.yaml\nservices: {}\n")
    fake = FakeDocker(str(wd))
    ok, detail = update(probe, tmp_path, fake)
    assert not ok and "include" in detail and compose_calls(fake) == []
    (wd / "compose.yaml").write_text("services:\n  php:\n    extends:\n      file: ../base.yaml\n      service: php\n")
    ok, detail = update(probe, tmp_path, FakeDocker(str(wd)))
    assert not ok and "extends" in detail
    for text in ("services:\n  php: {extends: {service: base, file: ../base.yaml}}\n",
                 "services:\n  php:\n    extends:\n      service: base\n      \"file\": ../base.yaml\n",
                 "x-extends: &e\n  file: ../base.yaml\nservices:\n  php:\n    extends: *e\n"):
        (wd / "compose.yaml").write_text(text)
        ok, detail = update(probe, tmp_path, FakeDocker(str(wd)))
        assert not ok and "extends" in detail, text
    (wd / "compose.yaml").write_text("services: {}\n")

    (wd / "app.env").write_text("A=1\n")
    os.chmod(wd / "app.env", 0o666)

    class WithEnv(FakeDocker):
        def __call__(self, cmd, timeout=120, keep=1500, user=None):
            res = super().__call__(cmd, timeout, keep, user)
            if "config" in cmd:
                return 0, json.dumps({"services": {"php": {"image": "php:8.3", "env_file": [
                    {"path": str(wd / "app.env"), "required": True}]}}})
            return res
    fake = WithEnv(str(wd))
    ok, detail = update(probe, tmp_path, fake)
    assert not ok and "app.env" in detail and not any("pull" in c or "up" in c for c, _ in compose_calls(fake))
    os.chmod(wd / "app.env", 0o644)
    fake = WithEnv(str(wd))
    ok, detail = update(probe, tmp_path, fake)
    assert ok, detail
    assert [c[c.index("-f") + 2:] for c, _ in compose_calls(fake)][1] == ["pull", "php"]


# ---------------------------------------------------------------- update_container: Agent.pre_update (2.0 rollback)

IMAGE_ANSWER = (["docker", "inspect", "--type", "container", "--format", "{{.Image}}"], (0, "sha256:" + "a" * 64 + "\n"))


def compose_answers(wd):
    """The answers of the update happy path (FakeDocker): the compose labels and `config --format json`."""
    return [(["docker", "compose", "version"], (0, "Docker Compose version v2.29.1")),
            (["docker", "inspect"], (0, json.dumps({"com.docker.compose.project": "shop",
                                                    "com.docker.compose.service": "php",
                                                    "com.docker.compose.project.working_dir": str(wd),
                                                    "com.docker.compose.project.config_files": f"{wd}/compose.yaml"}))),
            (["docker", "compose", "-p"], lambda cmd: (0, json.dumps({"services": {"php": {"image": "shop-php"}}}))
             if "config" in cmd else (0, ""))]


def test_update_calls_pre_update_and_survives_its_failure(probe, tmp_path):
    wd = shop(tmp_path)
    runner = Runner(answers=[IMAGE_ANSWER] + compose_answers(wd))     # first matching prefix wins: {{.Image}} first
    agent = agent_for(probe, tmp_path, runner)
    seen = []
    agent.pre_update = lambda c, s, i: seen.append((c, s, i)) or (_ for _ in ()).throw(OSError("disk full"))
    ok, out = agent.update_container({"container": "shop-php"}, "20261127-abcdef01", {})
    assert seen == [("shop-php", "php", "sha256:" + "a" * 64)]
    assert ok and out.endswith(" (rollback record failed: disk full)")
    assert [c for c in runner.calls if "pull" in c or "build" in c]          # the update still ran


def test_root_agent_update_has_no_pre_update(tmp_path):
    spec = importlib.util.spec_from_file_location("audit_pre_update", ROOT / "collector" / "sentinel-audit.py")
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    assert audit.Agent.pre_update is None
    wd = shop(tmp_path)
    runner = Runner(answers=[IMAGE_ANSWER] + compose_answers(wd))
    agent = audit.Agent(tmp_path / "state", runner=runner, ban=FakeBan())
    ok, out = agent.update_container({"container": "shop-php"}, "20261127-abcdef01", {})
    assert ok and "rollback record" not in out, out
    assert not [c for c in runner.calls if "{{.Image}}" in c]
    assert [c for c in runner.calls if "pull" in c]
