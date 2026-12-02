import dataclasses

import httpx
from sentinel import feeds
from tests.roles_fixture import make_roles_db

KEY = "TESTKEY0123456789"

def _feed(parse=lambda conn, p: 3):
    return feeds.Feed("t-abuse", "https://x.test/v2/files/exports/<KEY>/hostfile.txt", "t.txt", parse,
                      resolve=lambda s: f"https://x.test/v2/files/exports/{s.abusech_key}/hostfile.txt"
                      if s.abusech_key else "")

def _client(status, seen):
    def h(req):
        seen.append(str(req.url))
        return httpx.Response(status, text="127.0.0.1\tbad.test\n")
    return httpx.Client(transport=httpx.MockTransport(h))

def test_real_url_requested_placeholder_stored(tmp_path):
    s, c = make_roles_db(tmp_path)
    s = dataclasses.replace(s, abusech_key=KEY)
    seen = []
    out = feeds.fetch(c, _feed(), tmp_path, _client(200, seen), settings=s)
    assert out["rows"] == 3 and seen == [f"https://x.test/v2/files/exports/{KEY}/hostfile.txt"]
    row = c.execute("SELECT * FROM feed_state WHERE name = 't-abuse'").fetchone()
    assert KEY not in " ".join(str(v) for v in tuple(row)) and "<KEY>" in row["url"]

def test_error_text_scrubbed(tmp_path, caplog):
    s, c = make_roles_db(tmp_path)
    s = dataclasses.replace(s, abusech_key=KEY)
    def boom(conn, p):
        raise ValueError(f"bad line in https://x.test/v2/files/exports/{KEY}/hostfile.txt")
    out = feeds.fetch(c, _feed(boom), tmp_path, _client(200, []), settings=s)
    row = c.execute("SELECT error FROM feed_state WHERE name = 't-abuse'").fetchone()
    assert KEY not in row["error"] and "<KEY>" in row["error"] and KEY not in out["error"]
    assert KEY not in caplog.text

def test_no_key_means_off(tmp_path):
    s, c = make_roles_db(tmp_path)
    s = dataclasses.replace(s, abusech_key="")
    seen = []
    assert feeds.fetch(c, _feed(), tmp_path, _client(200, seen), settings=s) == {"feed": "t-abuse", "skipped": "off"}
    assert seen == [] and c.execute("SELECT COUNT(*) FROM feed_state WHERE name = 't-abuse'").fetchone()[0] == 0

def test_scrub_ignores_empty_secret(tmp_path):
    s, _ = make_roles_db(tmp_path)
    assert feeds.scrub("plain text", dataclasses.replace(s, abusech_key="")) == "plain text"
    assert feeds.scrub(f"x {KEY} y", dataclasses.replace(s, abusech_key=KEY)) == "x <KEY> y"
