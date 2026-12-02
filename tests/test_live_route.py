import gzip, json
from contextlib import closing
from sentinel import db, servers
from tests.live_fixture import beat_body
from tests.test_probe_api import api  # noqa: F401

def send(tc, token, body: bytes, gzipped=True):
    data = gzip.compress(body) if gzipped else body
    return tc.post("/api/probe/v1/beat", content=data,
                   headers={"Authorization": f"Bearer {token}", "Content-Encoding": "gzip" if gzipped else "identity"})

def test_beat_ok_then_too_soon(api):
    r = send(api["tc"], api["meridian"], json.dumps(beat_body()).encode())
    assert r.status_code == 200 and r.json()["ok"] is True
    r2 = send(api["tc"], api["meridian"], json.dumps(beat_body()).encode())
    assert r2.status_code == 429 and r2.headers["Retry-After"] == "120"

def test_beat_gzip_bomb_413(api):
    bomb = b'{"pad": "' + b"a" * (10 << 20) + b'"}'
    r = send(api["tc"], api["meridian"], bomb)
    assert r.status_code == 413
    with closing(db.connect(api["s"].db_path)) as c:
        assert c.execute("SELECT COUNT(*) FROM probe_beats").fetchone()[0] == 0

def test_beat_bad_json_400_and_no_token_401(api):
    assert send(api["tc"], api["meridian"], b"{nope").status_code == 400
    assert api["tc"].post("/api/probe/v1/beat", content=b"{}").status_code == 401

def test_feature_word_beat():
    assert "beat" in servers.PROBE_FEATURES
    assert servers.COMMANDS_MAX >= 16
    st = servers.clean_status({"commands": ["pause", "decommission", "set-token", "rescan", "meta", "beat",
                                            "reads", "again", "dict"]})
    assert servers.supports(st, "beat")
