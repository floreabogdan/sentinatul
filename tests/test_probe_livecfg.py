from tests import probeload


def test_readers_and_defaults(tmp_path):
    P = probeload.load(); lc = P.v2["livecfg"]
    assert lc.beat_on({}, True) is True and lc.beat_on({}, False) is False and lc.beat_on({"beat": True}, False)
    assert lc.sites_cfg({}, True) == {"enabled": True, "max": 60, "timeout": 5.0}
    assert lc.sites_cfg({"sites": {"enabled": "yes", "max": 10_000, "timeout": 0}}, True) == \
        {"enabled": True, "max": 200, "timeout": 1.0}
    logs = ["/var/log/a.log", "rel.log", "/x/../etc/shadow", "/a\0b", "/var/log/a.log"] + [f"/l/{k}" for k in range(30)]
    assert lc.error_logs({"error_logs": logs}, True)[:2] == ["/var/log/a.log", "/l/0"]
    assert len(lc.error_logs({"error_logs": logs}, True)) == 16 and lc.error_logs({"error_logs": "x"}, True) == []


def test_poll_now_hook(tmp_path, monkeypatch):
    P = probeload.load()
    monkeypatch.setattr(P.v2["kit"], "probe_mode", lambda lg: "root")
    off = {"actions": [], "updates": "off"}
    (tmp_path / "hourly-poll").write_text("")      # an hourly poll just happened
    assert P.poll_now(off, tmp_path) is True        # beat defaults on for root
    assert P.poll_now(dict(off, beat=False), tmp_path) is False
    (tmp_path / P.PAUSED).write_text("")
    (tmp_path / "paused-poll").write_text("")      # a paused poll just happened
    assert P.poll_now(off, tmp_path) is False       # paused stays hourly, beat or not
