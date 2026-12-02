# tests/test_probe_dictsync.py
import json
import os
import time

import pytest
from tests import probeload

DOC = {"version": 7, "domains": ["skim.test", "Bad Host", "x" * 300, 5], "gtm": ["GTM-TST0A1", "gtm-lower"],
       "emails": ["drop01@mailbox.test", "no-at"], "paths": ["/.env", "/a{1,9}", "/customer/address_file/upload"],
       "extra": "ignored"}

@pytest.fixture
def D(monkeypatch, tmp_path):
    legacy = probeload.load()
    ds = legacy.v2["dictsync"]
    calls = []
    def http(cfg, method, path, body=None, headers=None, limit=1 << 20, timeout=60):
        calls.append((method, path, dict(headers or {})))
        return calls_answer[0]
    calls_answer = [(200, json.dumps(DOC).encode(), {})]
    monkeypatch.setattr(ds, "_http", http)
    return legacy, ds, tmp_path, calls, calls_answer

CFG = {"server": "t", "url": "https://s", "token": "x"}

def test_parse_dict_version():
    live = probeload.load().v2["live"]
    assert live.parse_dict_version("41") == "41"
    assert live.parse_dict_version("4x") is None and live.parse_dict_version("1" * 13) is None
    assert live.parse_dict_version(None) is None

def test_dictsync_drops_bad_values(D):
    legacy, ds, state, calls, ans = D
    ds.step(CFG, state, {"status": 200, "dict": "7"})
    got = ds.load(state)
    assert got["version"] == 7 and got["domains"] == {"skim.test"} and got["gtm"] == {"GTM-TST0A1"}
    assert got["emails"] == {"drop01@mailbox.test"} and got["paths"] == {"/.env", "/customer/address_file/upload"}
    assert oct((state / "dict.json").stat().st_mode & 0o777) == "0o600"
    assert (state / "dict.etag").read_text() == '"7"'

def test_dictsync_fetches_only_when_due(D):
    legacy, ds, state, calls, ans = D
    ds.step(CFG, state, {"dict": None})
    assert calls == []                                   # an old server: no header, no download
    ds.step(CFG, state, {"dict": "7"})
    ds.step(CFG, state, {"dict": "7"})
    assert len(calls) == 1                               # same version, fresh file
    old = time.time() - ds.MAX_AGE - 10
    os.utime(state / "dict.json", (old, old))
    ans[0] = (304, b"", {})
    ds.step(CFG, state, {"dict": "7"})
    assert calls[-1][2]["If-None-Match"] == '"7"' and (state / "dict.json").stat().st_mtime > old + 5

def test_dictsync_keeps_old_file_on_error(D):
    legacy, ds, state, calls, ans = D
    ds.step(CFG, state, {"dict": "7"})
    for bad in ((500, b"", {}), (200, b"{not json", {}), (200, b"[]", {}), (413, b"", {}), (0, b"", {})):
        ans[0] = bad
        ds.step(CFG, state, {"dict": "8"})               # must not raise
        assert ds.load(state)["version"] == 7

def test_dictsync_off_in_config(D):
    legacy, ds, state, calls, ans = D
    ds.step(dict(CFG, dict=False), state, {"dict": "7"})
    assert calls == []
    out = {"commands": ["pause"]}
    ds.status_extra(out, dict(CFG, dict=False), state)
    assert out["commands"] == ["pause"]
    ds.status_extra(out, CFG, state)
    assert out["commands"] == ["pause", "dict"]

def test_dict_step_is_registered():
    live = probeload.load().v2["live"]
    assert "dict" in live.STEPS
