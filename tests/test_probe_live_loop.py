# tests/test_probe_live_loop.py
import pytest
from tests import probeload


@pytest.fixture
def L(monkeypatch, tmp_path):
    legacy = probeload.load()
    live = legacy.v2["live"]
    t = {"now": 0.0, "slept": [], "ended": []}
    monkeypatch.setattr(live, "_clock", lambda: t["now"])
    def sleep(n):
        t["slept"].append(n); t["now"] += n
    monkeypatch.setattr(live, "_sleep", sleep)
    monkeypatch.setattr(live, "poll_end", lambda r: t["ended"].append(r))   # no real steps (beat, outbox) here
    monkeypatch.setitem(live.CURRENT, "cfg", {"server": "t", "url": "https://s", "token": "x"})
    monkeypatch.setitem(live.CURRENT, "state", tmp_path)
    monkeypatch.setattr(legacy.v2["kit"], "probe_mode", lambda lg: "root")
    return legacy, live, t


def rounds(legacy, monkeypatch, answers):
    seq = iter(answers)
    def fake_poll(*a, **k):
        legacy.LAST_POLL.update(next(seq))
        return 0
    monkeypatch.setattr(legacy, "poll", fake_poll)


def base(**kw):
    d = {"status": 200, "paused": False, "decommission": False, "again": None, "reads": [], "dict": None}
    d.update(kw); return d


def test_parse_again():
    live = probeload.load().v2["live"]
    assert [live.parse_again(v) for v in ("5", "2", "30", "1", "31", "x", None, "5 ", "-3")] == \
        [5, 2, 30, None, None, None, None, None, None]


def test_loop_repeats_while_again_then_stops(L, monkeypatch):
    legacy, live, t = L
    rounds(legacy, monkeypatch, [base(again=5), base(again=2), base()])
    assert live.poll_main(None) == 0 and t["slept"] == [5, 2]
    assert len(t["ended"]) == 3                                  # poll_end after every round


def test_loop_window_and_stops(L, monkeypatch):
    legacy, live, t = L
    rounds(legacy, monkeypatch, [base(again=30)] * 100)
    live.poll_main(None)
    assert t["now"] < 540 and len(t["slept"]) == 17
    for stop in (base(again=5, status=500), base(again=5, paused=True), base(again=5, decommission=True)):
        t["slept"].clear()
        rounds(legacy, monkeypatch, [stop, base(again=5)])
        live.poll_main(None)
        assert t["slept"] == []


def test_plain_user_never_repeats(L, monkeypatch):
    legacy, live, t = L
    monkeypatch.setattr(legacy.v2["kit"], "probe_mode", lambda lg: "user")
    rounds(legacy, monkeypatch, [base(again=5), base()])
    live.poll_main(None)
    assert t["slept"] == []


def test_poll_answer_hostile():
    live = probeload.load().v2["live"]
    last = base()
    live.poll_answer({"items": [], "reads": [{}] * 11}, {"x-probe-again": "99999"}, last)
    assert last["reads"] == [] and last["again"] is None
    live.poll_answer({"items": [], "reads": "x"}, {}, last)
    assert last["reads"] == []
    live.poll_answer({"items": [], "reads": [{"id": "x"}]}, {"x-probe-again": "3"}, last)
    assert last["reads"] == [{"id": "x"}] and last["again"] == 3


def test_19_poll_body_still_accepted():
    legacy = probeload.load(hooks=False)
    assert legacy.HOOKS == {}                                   # a 1.9-like probe: legacy flow untouched
