import json

from tests import probeload


def ctx(P, tmp_path, mode="collect"):
    return P.v2["kit"].make_ctx("beat", {"server": "t"}, tmp_path, tmp_path, mode, P)


def ev(t, action, name="shop-php", exit=None):
    attrs = {"name": name, "image": "shop:1"}
    if exit is not None:
        attrs["exitCode"] = str(exit)
    return json.dumps({"time": t, "Action": action, "Actor": {"Attributes": attrs}}).encode() + b"\n"


def test_parse_hostile_and_truncated():
    de = probeload.load().v2["dockerevents"]
    raw = ev(10, "die", exit=137) + ev(11, "health_status: unhealthy") + b"{not json\n" + ev(12, "exec_start") + \
          ev(13, "start", name="../x") + b"[1]\n" + ev("x", "start")
    rows, cut = de.parse(raw)
    assert rows == [{"t": 10, "action": "die", "container": "shop-php", "image": "shop:1", "exit": 137},
                    {"t": 11, "action": "health_status", "container": "shop-php", "image": "shop:1", "exit": None}]
    assert cut is False
    rows, cut = de.parse(b"".join(ev(k, "start") for k in range(700)))
    assert len(rows) == 500 and rows[0]["t"] == 200 and cut is True


def test_cursor_and_first_lookback(tmp_path, monkeypatch):
    P = probeload.load(); de = P.v2["dockerevents"]; calls = []
    monkeypatch.setattr(P.v2["kit"], "sh", lambda argv, **k: (calls.append(argv), (0, ev(5, "start"), ""))[1])
    c = ctx(P, tmp_path); c.now = 10_000.0; c.share["beat_state"] = {}
    out = de.part_dockerevents(c)
    assert calls[0][calls[0].index("--since") + 1] == "9700" and out["_cursor"] == 10_000
    c.share["beat_state"] = {"cursor": 9_900}
    de.part_dockerevents(c)
    assert calls[1][calls[1].index("--since") + 1] == "9900"
    assert calls[1].count("--filter") == 1 + len(de.ACTIONS)


def test_dry_run_non_root_never_raises(tmp_path, monkeypatch):
    P = probeload.load(); kit = P.v2["kit"]
    monkeypatch.setattr(kit, "sh", lambda argv, **k: (_ for _ in ()).throw(OSError("no docker")))
    c = ctx(P, tmp_path, mode="dry-run"); c.root = False; c.share["beat_state"] = {}
    assert kit.run_part(c, kit.registry()["beat"]["dockerevents"]) is None
