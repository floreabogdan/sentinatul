"""Known-compromised SSH keys (sentinel/badkeys.py): the vendored list, the event, the red flag."""
import gzip

from sentinel import badkeys, hostaudit
from sentinel.db import connect

from tests.test_keys import keyed_audit
from tests.test_phase23 import client2, settings_for, write_audit  # noqa: F401 (fixture)
from tests.test_sentinel import login

FP = "SHA256:" + "A" * 43             # tests.test_keys.FP


def test_vendored_list_has_a_known_published_key():
    # webkeys/2024/0xdf.gitlab.io.tZq.key, fingerprint by `ssh-keygen -y -f key | ssh-keygen -lf -`
    fp = "SHA256:63i7ZodQZUuaCALUAv63/OaMObcbk9HRipsP9GPVQdU"
    assert badkeys.lookup([fp, "SHA256:" + "B" * 43, "SHA256:short"]) == {fp: "web"}
    assert "keypairvuln@" in badkeys.version()


def test_compromised_key_event_once_and_flag(client2, tmp_path, monkeypatch):
    tc, s = client2
    lst = tmp_path / "bad.txt.gz"
    with gzip.open(lst, "wt") as f:
        f.write(f"# Sources: test@1\n{FP[7:23]} git\n")
    monkeypatch.setattr(badkeys, "FILE", lst)
    c = connect(s.db_path)
    a = keyed_audit()
    write_audit(s, a)
    assert hostaudit.ingest(c, a, s) == 1                 # the first audit is a baseline, a published key is not
    ev = c.execute("SELECT * FROM events WHERE kind = 'ssh_key_compromised'").fetchone()
    assert ev["severity"] == "critical" and "dev" in ev["title"] and ev["ref"].startswith("/access/key?fp=SHA256%3A")
    a["collected_at"] = "2099-01-01T00:00:00+00:00"
    assert hostaudit.ingest(c, a, s) == 0                 # once per server and account
    login(tc)
    assert "compromised key" in tc.get("/access").text
    kp = tc.get("/access/key", params={"fp": FP}).text
    assert 'data-test="badkey"' in kp and "badkeys list “git”" in kp
