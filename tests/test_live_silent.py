import contextlib
import datetime as dt
import json

import pytest

from sentinel import live, servers
from tests.live_fixture import live_db, beat_body

AT = 1_764_238_622
WORDS = ["pause", "decommission", "set-token", "rescan", "meta", "beat"]


def raw(doc): return json.dumps(doc).encode()


def iso(t): return dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(timespec="seconds")


def kinds(c): return [r["kind"] for r in c.execute("SELECT kind FROM events ORDER BY id")]


def status(c, srv, words, state="running"):
    c.execute("UPDATE servers SET probe_info = ? WHERE id = ?",
              (json.dumps({"commands": words, "state": state}), srv["id"]))
    c.commit()


def fresh(c, srv): return servers.get(c, srv["id"])


@pytest.fixture
def freeze(monkeypatch):
    @contextlib.contextmanager
    def at(t):
        with monkeypatch.context() as m:
            m.setattr(live, "_now", lambda: t)
            yield
    return at


def test_silent_once_then_back(tmp_path):
    s, c, srv = live_db(tmp_path)
    status(c, srv, WORDS)
    live.receive(c, s, srv, raw(beat_body()), now=AT)
    c.execute("UPDATE servers SET last_beat_at = ? WHERE id = ?", (iso(AT), srv["id"]))
    assert live.silent(c, s, fresh(c, srv), now=AT + 1000) is True
    assert live.silent(c, s, fresh(c, srv), now=AT + 2000) is False
    live.receive(c, s, fresh(c, srv), raw(beat_body()), now=AT + 2100)
    assert [k for k in kinds(c) if k.startswith("probe_")] == ["probe_silent", "probe_back"]


def test_no_silent_for_19_or_paused(tmp_path):
    s, c, srv = live_db(tmp_path)
    c.execute("UPDATE servers SET last_beat_at = ?, last_poll_at = ? WHERE id = ?", (iso(AT), iso(AT), srv["id"]))
    status(c, srv, ["pause", "decommission", "set-token", "rescan"])          # probe 1.9
    assert live.silent(c, s, fresh(c, srv), now=AT + 5000) is False
    status(c, srv, WORDS, state="paused")
    assert live.silent(c, s, fresh(c, srv), now=AT + 5000) is False
    assert kinds(c) == []


def test_filter_health(tmp_path, freeze):
    s, c, srv = live_db(tmp_path)
    evs = [("container_stopped", "medium", "t", "", "", None, "server"), ("disk_full", "high", "t", "", "", None, "server")]
    live.receive(c, s, srv, raw(beat_body()), now=AT)
    c.execute("UPDATE servers SET last_beat_at = ? WHERE id = ?", (iso(AT), srv["id"]))
    with freeze(AT + 300):
        assert [e[0] for e in live.filter_health(c, fresh(c, srv), evs)] == ["disk_full"]
    with freeze(AT + 1200):
        assert len(live.filter_health(c, fresh(c, srv), evs)) == 2
    live.receive(c, s, srv, raw(beat_body(containers=None)), now=AT + 1300)
    c.execute("UPDATE servers SET last_beat_at = ? WHERE id = ?", (iso(AT + 1300), srv["id"]))
    with freeze(AT + 1400):
        assert len(live.filter_health(c, fresh(c, srv), evs)) == 2
    assert live.filter_health(c, None, evs) == evs
