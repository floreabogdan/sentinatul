"""SSH key notes and removals asked from the web UI, applied by the root audit script."""
import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from sentinel import access, auth
from sentinel.db import connect

from tests.test_phase23 import audit, client2, settings_for, write_audit  # noqa: F401 (fixture)
from tests.test_sentinel import login

FP = "SHA256:" + "A" * 43


def csrf_of(html):
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def keyed_audit():
    a = audit()
    a["ssh_keys"][0]["fingerprint"] = FP
    a["logins"]["by_key"] = {FP: a["logins"]["by_key"]["SHA256:aaa"]}
    return a


def test_note_and_removal_request(client2, tmp_path):
    tc, s = client2
    write_audit(s, keyed_audit())
    login(tc)
    page = tc.get("/access").text
    assert "/access/keys/remove" not in page and 'name="note"' in page      # removing lives on the key's page
    assert "/access/key?fp=" in page
    kp = tc.get("/access/key", params={"fp": FP}).text
    assert "/access/keys/remove" in kp and 'id="remove"' in kp
    tok = csrf_of(page)

    r = tc.post("/access/keys/note", data={"csrf": tok, "fingerprint": FP, "note": "Alix  – laptop, deploys"})
    assert r.status_code == 200 and "Alix – laptop, deploys" in r.text
    assert tc.post("/access/keys/note", data={"csrf": tok, "fingerprint": "SHA256:nope", "note": "x"}).status_code == 404

    r = tc.post("/access/keys/remove", data={"csrf": tok, "fingerprint": FP, "key_user": "dev"})
    assert "sent to the server" in r.text and "removal pending" in r.text
    reqs = list((s.host_dir / "requests").glob("*.json"))
    assert len(reqs) == 1
    assert json.loads(reqs[0].read_text()) == {"action": "remove_key", "user": "dev", "fingerprint": FP,
                                                "requested_by": "alix"}
    r = tc.post("/access/keys/remove", data={"csrf": tok, "fingerprint": FP, "key_user": "dev"})
    assert "already pending" in r.text
    assert tc.post("/access/keys/remove", data={"csrf": tok, "fingerprint": FP, "key_user": "root"}).status_code == 404

    # the root audit answers
    (s.host_dir / "results").mkdir()
    (s.host_dir / "results" / f"{reqs[0].stem}.json").write_text(json.dumps({"ok": True, "detail": "removed"}))
    page = tc.get("/access").text
    assert "removal pending" not in page and ">removed<" in page
    assert not list((s.host_dir / "results").glob("*.json"))

    # viewers see the note but cannot change anything
    c = connect(s.db_path)
    bob = auth.create_user(c, "bob", "another-long-password", "viewer", server_ids=(1,))
    access.set_projects(c, bob, 1, {"*", "server"}, "test")      # roles: the host pages, as before
    c.close()
    tv = TestClient(tc.app)
    login(tv, "bob", "another-long-password")
    page = tv.get("/access").text
    assert "Alix – laptop, deploys" in page and "/access/keys/remove" not in page and 'name="note"' not in page
    assert "/access/keys/remove" not in tv.get("/access/key", params={"fp": FP}).text
    assert tv.post("/access/keys/note", data={"csrf": csrf_of(page), "fingerprint": FP, "note": "x"}).status_code == 403


@pytest.fixture
def auditmod():
    spec = importlib.util.spec_from_file_location("audit", Path(__file__).parent.parent / "collector" / "sentinel-audit.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def keypair(tmp_path, name):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(tmp_path / name)], check=True)
    pub = (tmp_path / f"{name}.pub").read_text().strip()
    fp = subprocess.run(["ssh-keygen", "-lf", str(tmp_path / f"{name}.pub")], capture_output=True, text=True).stdout.split()[1]
    return pub, fp


def test_apply_requests_removes_only_that_key(tmp_path, monkeypatch, auditmod):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    keep, keep_fp = keypair(tmp_path, "keep")
    drop, drop_fp = keypair(tmp_path, "drop")
    ak = home / ".ssh" / "authorized_keys"
    ak.write_text(f"# team keys\n{keep}\nfrom=\"10.0.0.1\" {drop}\n")
    ak.chmod(0o600)
    fake = SimpleNamespace(pw_dir=str(home), pw_shell="/bin/bash", pw_uid=os.getuid())

    def getpwnam(u):
        if u != "dev":
            raise KeyError(u)
        return fake
    monkeypatch.setattr(auditmod.pwd, "getpwnam", getpwnam)
    out, state = tmp_path / "out", tmp_path / "state"
    (out / "requests").mkdir(parents=True)
    reqs = {"20261124000001-aaaa": {"action": "remove_key", "user": "dev", "fingerprint": drop_fp},
            "20261124000002-bbbb": {"action": "add_key", "user": "dev", "fingerprint": keep_fp},
            "20261124000003-cccc": {"action": "remove_key", "user": "ghost", "fingerprint": keep_fp},
            "20261124000004-dddd": {"action": "remove_key", "user": "dev", "fingerprint": "SHA256:../../x"}}
    for rid, body in reqs.items():
        (out / "requests" / f"{rid}.json").write_text(json.dumps(body))

    assert auditmod.apply_requests(out, None, state) == 4
    assert ak.read_text() == f"# team keys\n{keep}\n"
    assert oct(ak.stat().st_mode & 0o777) == "0o600"
    res = {p.stem: json.loads(p.read_text()) for p in (out / "results").glob("*.json")}
    assert res["20261124000001-aaaa"]["ok"] is True
    assert [r["ok"] for k, r in sorted(res.items())][1:] == [False, False, False]
    assert "unknown action" in res["20261124000002-bbbb"]["detail"]
    assert not list((out / "requests").glob("*.json"))
    backup = list((state / "key-backups").iterdir())
    assert len(backup) == 1 and drop in backup[0].read_text()

    # a symlinked .ssh is never followed
    (home / ".ssh").rename(home / "real")
    (home / ".ssh").symlink_to(home / "real")
    (out / "requests" / "20261124000005-eeee.json").write_text(
        json.dumps({"action": "remove_key", "user": "dev", "fingerprint": keep_fp}))
    auditmod.apply_requests(out, None, state)
    assert json.loads((out / "results" / "20261124000005-eeee.json").read_text())["ok"] is False
    assert keep in (home / "real" / "authorized_keys").read_text()


def test_key_page_shows_whose_it_is_and_its_logins(client2):
    tc, s = client2
    a = keyed_audit()
    a["logins"]["accepted"] = [{"ts": "2026-11-20T08:00:00+00:00", "user": "dev", "ip": "198.51.100.1",
                                "method": "publickey", "fingerprint": FP}]
    write_audit(s, a)
    login(tc)
    page = tc.get("/access").text
    assert "/access/key?fp=SHA256%3A" in page
    tok = csrf_of(page)
    tc.post("/access/keys/note", data={"csrf": tok, "fingerprint": FP, "note": "Marco – CI deploys"})
    r = tc.get("/access/key", params={"fp": FP})
    assert r.status_code == 200
    assert "Marco – CI deploys" in r.text and "2026-11-20 08:00" in r.text and "198.51.100.1" in r.text
    assert "Where it opens a door" in r.text and "/home/dev" in r.text
    assert tc.get("/access/key", params={"fp": "SHA256:nope"}).status_code == 404


def test_failed_tries_and_bans_on_access(client2):
    tc, s = client2
    a = audit()
    a["logins"]["failed"]["recent"] = [{"ts": "2026-11-25T23:52:00+00:00", "user": "oracle", "ip": "203.0.113.9"}]
    a["fail2ban"] = {"jails": [{"jail": "sshd", "banned_now": 1, "banned_total": 3, "banned_ips": ["203.0.113.9"]}]}
    a["blocklist"] = {"entries": [{"net": "192.0.2.5", "until": "2026-12-01T00:00:00+00:00", "id": "", "by": "alix"}]}
    write_audit(s, a)
    login(tc)
    page = tc.get("/access").text
    failed = page.split('data-test="failed-rows"')[1].split("</table>")[0]
    assert "2026-11-25 23:52" in failed and "oracle" in failed and "203.0.113.9" in failed
    bans = page.split('data-test="ban-rows"')[1].split("</table>")[0]
    assert "fail2ban · sshd" in bans and "Sentinel · approved by alix" in bans and "192.0.2.5" in bans
    assert 'href="#bans"' in page.split('data-test="access-stats"')[1].split('data-tabs')[0]


def test_say_whose_key_it_is_and_see_it_on_the_user_page(client2):
    from sentinel import hostaudit, servers
    tc, s = client2
    write_audit(s, keyed_audit())
    c = connect(s.db_path)
    hostaudit.ingest(c, keyed_audit(), s, servers.get(c, 1))          # the watcher does this on import
    c.commit()
    login(tc)
    page = tc.get("/access/key", params={"fp": FP}).text
    assert '/access/key/owner"' in page
    r = tc.post("/access/key/owner", data={"csrf": csrf_of(page), "fp": FP, "user_id": "1"})
    assert r.status_code == 200 and "<b>alix</b>'s key" in r.text
    assert tc.post("/access/key/owner", data={"csrf": csrf_of(page), "fp": "SHA256:nope", "user_id": "1"}).status_code == 404
    assert tc.post("/access/key/owner", data={"csrf": csrf_of(page), "fp": FP, "user_id": "999"}).status_code == 404
    user_page = tc.get("/admin/users/1").text
    keys = user_page.split('data-panel="keys"')[1].split('data-panel="signins"')[0]
    assert "/access/key?fp=SHA256%3A" in keys and ": dev</a>" in keys
    signins = user_page.split('data-panel="signins"')[1].split('data-panel="activity"')[0]
    assert 'id="login-ips"' in signins          # the test client is not an IP: nothing stored
    assert "key owner set" in user_page.split('data-panel="activity"')[1]
