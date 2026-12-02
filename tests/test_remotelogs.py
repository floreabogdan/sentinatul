"""logs-part5 Task 2: parsing and line hygiene of shipped log batches (Sentinel side)."""
import gzip
import json

import pytest

from sentinel import remotelogs as rl


def test_gunzip_capped_bomb_raises_413():
    bomb = gzip.compress(b"\0" * (5 << 20))
    with pytest.raises(rl.Rejected) as e:
        rl.gunzip_capped([bomb], limit=1 << 20)
    assert e.value.status == 413


def test_gunzip_concatenated_members():
    assert rl.gunzip_capped([gzip.compress(b"a\n") + gzip.compress(b"b\n")]) == b"a\nb\n"
    data = gzip.compress(b"x" * 1000) + gzip.compress(b"y")
    assert rl.gunzip_capped([data[:7], data[7:30], data[30:]]) == b"x" * 1000 + b"y"


def test_gunzip_bad_or_truncated():
    for bad in (b"not gzip", gzip.compress(b"hello world" * 50)[:-10]):
        with pytest.raises(rl.Rejected) as e:
            rl.gunzip_capped([bad])
        assert e.value.status == 400


def _nd(*recs):
    return "\n".join(json.dumps(r) for r in recs).encode()


def test_parse_batch_valid():
    out = rl.parse_batch(_nd({"source_id": "nginx", "type": "nginx", "file": "/var/log/a", "lines": ["x"], "z": 1},
                             {"source_id": "ssh", "type": "syslog", "file": "",
                              "gap": {"reason": "truncated", "bytes": 5, "from": "a", "to": None}}))
    assert out[0] == {"source_id": "nginx", "type": "nginx", "file": "/var/log/a", "lines": ["x"]}
    assert out[1]["gap"] == {"from": "a", "to": None, "reason": "truncated", "bytes": 5}


@pytest.mark.parametrize("sid", ["../x", "A", "a" * 33, "", 5, "-a"])
def test_bad_source_id_rejected(sid):
    with pytest.raises(rl.Rejected, match="record 0: bad source_id"):
        rl.parse_batch(_nd({"source_id": sid, "type": "nginx", "lines": []}))


def test_bad_type_rejected():
    for rec in ({"source_id": "a", "type": "docker", "lines": []},
                {"source_id": "a", "type": "nginx", "lines": "x"},
                {"source_id": "a", "type": "nginx", "gap": {"reason": "bored"}}):
        with pytest.raises(rl.Rejected):
            rl.parse_batch(_nd(rec))


def test_file_field_cut_to_255():
    assert len(rl.parse_batch(_nd({"source_id": "a", "type": "nginx", "file": "f" * 999, "lines": []}))[0]["file"]) == 255


def test_clean_line_masks_secret_params():
    assert rl.clean_line("GET /a?token=abc&page=2 HTTP") == "GET /a?token=***&page=2 HTTP"
    assert rl.clean_line("GET /a?KEY=x HTTP") == "GET /a?KEY=*** HTTP"
    assert rl.clean_line("GET /a?monkey=1") == "GET /a?monkey=1"
    assert rl.clean_line("/r;password=hunter2;x") == "/r;password=***;x"


def test_clean_line_control_chars_and_length():
    assert rl.clean_line("a\x1b[31mb\x00c\td\n") == "a?[31mb?c\td"
    assert len(rl.clean_line("x" * 20000)) == rl.MAX_LINE
    assert rl.clean_line("   \n") is None


def test_clean_line_drops_cookie_header():
    assert rl.clean_line("Cookie: PHPSESSID=1") is None
    assert rl.clean_line("authorization: Bearer x") is None


def test_truncated_auth_or_access_log_is_one_high_event(tmp_path):
    import datetime as dt
    from sentinel import mutes
    from sentinel.db import connect
    from tests.test_crowdsec_config import settings_for
    remotelogs = rl
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    server = {"id": 1, "slug": "meridian"}
    now = dt.datetime(2026, 11, 26, 10, 0, tzinfo=dt.timezone.utc)

    def gap(sid, typ, file, reason="truncated"):
        return {"source_id": sid, "type": typ, "file": file, "gap": {"from": None, "to": None, "reason": reason, "bytes": 0}}

    def events():
        return c.execute("SELECT * FROM events WHERE kind = 'log_truncated'").fetchall()

    remotelogs.store(s, c, server, [gap("auth", "syslog", "/var/log/auth.log"),
                                    gap("web", "nginx", "/var/log/nginx/shop-access.log"),
                                    gap("sys", "syslog", "/var/log/syslog"),                      # not watched
                                    gap("web", "nginx", "/var/log/nginx/x.log", "rotated-away")], now)   # rotation
    (e,) = events()
    assert e["severity"] == "high" and "[/var/log/auth.log]" in e["detail"] and "nginx/shop-access" in e["detail"]
    assert "syslog]" not in e["detail"] and "x.log" not in e["detail"]
    remotelogs.store(s, c, server, [gap("web", "nginx", "/var/log/nginx/shop-access.log")], now + dt.timedelta(hours=1))
    assert len(events()) == 1                                    # the same access log within 24 h: no second event
    remotelogs.store(s, c, server, [gap("web", "nginx", "/var/log/nginx/shop-access.log")], now + dt.timedelta(hours=25))
    assert len(events()) == 2
    remotelogs.store(s, c, server, [gap("auth", "syslog", "/var/log/auth.log")], now + dt.timedelta(hours=26))
    assert len(events()) == 3                                    # auth logs: every truncation in the day alerts
    mutes.mute(c, 1, "event:log_truncated", "copytruncate rotation here", "", "alix")
    shown, muted = mutes.split_events(c, events())
    assert not shown and len(muted) == 3                         # an existing mute hides it (mail, Today)


def _trunc_env(tmp_path):
    from sentinel.db import connect
    from tests.test_crowdsec_config import settings_for
    tmp_path.mkdir(parents=True, exist_ok=True)
    s = settings_for(tmp_path)
    c = connect(s.db_path)

    def store(sid, typ, file, at):
        rl.store(s, c, {"id": 1, "slug": "meridian"},
                 [{"source_id": sid, "type": typ, "file": file,
                   "gap": {"from": None, "to": None, "reason": "truncated", "bytes": 0}}], at)
        return [r["detail"] for r in c.execute("SELECT detail FROM events WHERE kind = 'log_truncated' ORDER BY id")]
    return store


@pytest.mark.parametrize("sid,typ,file", [("web", "nginx", "/var/log/nginx/shop-access.log"),
                                          ("auth", "syslog", "/var/log/auth.log"),
                                          ("btmp", "syslog", "/var/log/btmp")])
def test_nightly_copytruncate_is_rotation_not_an_alert(tmp_path, sid, typ, file):
    """Batch 19: once a night inside the logrotate window (UTC 22:00-06:30, the server's zone is unknown) = rotation."""
    import datetime as dt
    store = _trunc_env(tmp_path)
    night = dt.datetime(2026, 11, 26, 3, 10, tzinfo=dt.timezone.utc)
    assert store(sid, typ, file, night) == []
    assert store(sid, typ, file, night + dt.timedelta(days=1, minutes=-50)) == []      # next night, drifted earlier
    assert store(sid, typ, file, night + dt.timedelta(days=2, hours=1)) == []          # and later
    late = dt.datetime(2026, 11, 26, 22, 30, tzinfo=dt.timezone.utc)                   # 00:30 in Bucharest
    assert _trunc_env(tmp_path / "b")(sid, typ, file, late) == []


@pytest.mark.parametrize("sid,typ,file", [("web", "nginx", "/var/log/nginx/shop-access.log"),
                                          ("auth", "syslog", "/var/log/auth.log"),
                                          ("sec", "syslog", "/var/log/secure")])
def test_truncation_outside_window_or_twice_a_night_still_alerts(tmp_path, sid, typ, file):
    import datetime as dt
    utc = dt.timezone.utc
    store = _trunc_env(tmp_path)
    assert store(sid, typ, file, dt.datetime(2026, 11, 26, 14, 0, tzinfo=utc)) == [mock_detail(file)]   # afternoon
    assert len(_trunc_env(tmp_path / "b")(sid, typ, file, dt.datetime(2026, 11, 26, 6, 30, tzinfo=utc))) == 1  # edge
    store = _trunc_env(tmp_path / "c")
    assert store(sid, typ, file, dt.datetime(2026, 11, 26, 3, 0, tzinfo=utc)) == []                    # logrotate
    assert len(store(sid, typ, file, dt.datetime(2026, 11, 26, 4, 15, tzinfo=utc))) == 1               # wiped again
    store = _trunc_env(tmp_path / "d")
    assert len(store(sid, typ, file, dt.datetime(2026, 11, 26, 13, 0, tzinfo=utc))) == 1               # by day
    assert len(store(sid, typ, file, dt.datetime(2026, 11, 26, 23, 0, tzinfo=utc))) == 2 - (typ == "nginx")
    # ^ in the window but 10 h after the first: not "once a day"; the access log was already reported (24 h dedup),
    #   auth logs alert every time


def mock_detail(file):
    return ("The file got smaller without being rotated: someone may have wiped log lines (auth / access logs are"
            f" what an intruder cleans). Files: [{file}]")
