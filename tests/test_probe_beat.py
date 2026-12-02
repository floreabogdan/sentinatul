import dataclasses
import gzip
import json

import pytest

from tests import probeload


@pytest.fixture
def B(tmp_path, monkeypatch):
    P = probeload.load(); v = P.v2
    monkeypatch.setattr(v["kit"], "probe_mode", lambda lg: "root")
    sent = []
    def http_raw(cfg, path, data, headers=None, limit=1 << 16, timeout=60):
        sent.append((path, json.loads(gzip.decompress(data)), headers)); return (200, {}, b'{"ok": true}')
    monkeypatch.setattr(P, "_http_raw", http_raw)
    for name, part in (("dockerevents", {"events": [], "events_truncated": False, "_cursor": 999}),
                       ("stats", {"containers": [{"name": "a"}], "_stats_pos": 0}),
                       ("sites", {"sites": [{"site": "a.ro"}], "_site_pos": 3})):
        beat_parts = v["kit"].registry()["beat"]            # plan 01: the module's own dict, Part is frozen
        monkeypatch.setitem(beat_parts, name, dataclasses.replace(beat_parts[name], fn=lambda ctx, p=part: dict(p)))
    v["live"].CURRENT.update(cfg={"server": "t", "url": "https://s", "token": "x"}, state=tmp_path)
    return P, v, sent, tmp_path


def ok(**kw):
    return dict({"status": 200, "paused": False, "decommission": False, "again": None, "reads": [], "dict": None}, **kw)


def test_beat_body_send_and_commit(B):
    P, v, sent, st = B
    v["live"].poll_end(ok())
    path, doc, headers = sent[0]
    assert path == "/api/probe/v1/beat" and headers["Content-Encoding"] == "gzip"
    assert doc["schema"] == 1 and doc["probe"]["version"] == probeload.VERSION and doc["containers"] == [{"name": "a"}]
    assert not [k for k in doc if k.startswith("_")]
    saved = v["statefiles"].read_json(st, "beat.json", {})
    assert saved["cursor"] == 999 and saved["site_pos"] == 3 and saved["at"] > 0
    v["live"].poll_end(ok())
    assert len(sent) == 1                                  # not due for 240 s


def test_failed_beat_keeps_cursor_and_retries_after_120(B, monkeypatch):
    P, v, sent, st = B
    monkeypatch.setattr(P, "_http_raw", lambda *a, **k: (503, {}, b""))
    v["beat"].step(v["live"].CURRENT["cfg"], st, ok())
    saved = v["statefiles"].read_json(st, "beat.json", {})
    assert "cursor" not in saved and saved["tried"] > 0
    assert v["beat"].due(st, saved["tried"] + 60) is False and v["beat"].due(st, saved["tried"] + 121) is True


def test_skip_rules(B, monkeypatch):
    P, v, sent, st = B
    ran = []
    monkeypatch.setitem(v["live"].STEPS, "outbox", lambda cfg, state, r: ran.append("outbox"))
    for r in (ok(paused=True), ok(decommission=True)):
        v["live"].poll_end(r)
    assert sent == [] and ran == []
    v["live"].poll_end(ok(status=500))
    assert sent == [] and ran == ["outbox"]


def test_plain_user_sends_only_probe_host_sites(B, monkeypatch):
    P, v, sent, st = B
    monkeypatch.setattr(v["kit"], "probe_mode", lambda lg: "user")
    v["live"].CURRENT["cfg"]["beat"] = True
    v["live"].poll_end(ok())
    assert set(sent[0][1]) == {"schema", "at", "probe", "host", "sites"}


def test_poll_main_runs_one_poll_then_steps(B, monkeypatch):
    P, v, sent, st = B
    monkeypatch.setattr(P, "poll", lambda *a, **k: (P.LAST_POLL.update(ok()), 0)[1])
    assert v["live"].poll_main(None) == 0 and len(sent) == 1


def test_status_word(B):
    P, v, sent, st = B
    out = {"commands": ["pause"]}
    v["beat"].add_word(out, {"beat": True}, st)
    assert out["commands"] == ["pause", "beat"]
    out = {"commands": ["pause"]}; v["beat"].add_word(out, {"beat": False}, st)
    assert out["commands"] == ["pause"]


def test_beat_carries_previous_duration(B):
    P, v, sent, st = B
    v["live"].poll_end(ok())
    assert sent[0][1]["probe"].get("beat_seconds") is None          # the first beat has nothing to report
    saved = v["statefiles"].read_json(st, "beat.json", {})
    assert isinstance(saved["seconds"], float) and 0 <= saved["seconds"] <= 25
    v["statefiles"].write_json(st, "beat.json", dict(saved, at=saved["at"] - 300, tried=saved["tried"] - 300))
    v["live"].poll_end(ok())
    assert sent[1][1]["probe"]["beat_seconds"] == saved["seconds"]
