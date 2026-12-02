# tests/test_backscan.py
import datetime as dt
import gzip

from sentinel import backscan, db, remotelogs, trafficdict
from tests.test_traffic_run import NOW, SITE, W, ev, line  # noqa: F401 (fixture W)

def at(days):
    return NOW - dt.timedelta(days=days)

def put(s, days, lines, gz=False, slug="redwood-staging"):
    d = remotelogs.server_dir(s, slug) / "nginx"
    day = at(days).date().isoformat()
    if gz:
        (d / "archive").mkdir(parents=True, exist_ok=True)
        p = d / "archive" / f"nginx-{day}.log.gz"
        with gzip.open(p, "wb") as f:
            f.write(("\n".join(lines) + "\n").encode())
    else:
        d.mkdir(parents=True, exist_ok=True)
        p = d / f"nginx-{day}.log"
        p.write_text("\n".join(lines) + "\n")
    return p

def new_pattern(c, value="/new-shell.php"):
    pid = trafficdict.propose(c, "path", value, "webshell", "t", "ai-label", severity="critical")
    trafficdict.decide(c, [pid], "approved", "own")
    c.commit()
    return pid

def test_scan_counts_past_days_plain_and_gz(W):
    s, c = W
    pid = new_pattern(c)
    put(s, 3, [line("203.0.113.5", "/new-shell.php", 200, t=at(3)), line("203.0.113.5", "/", 200, t=at(3))])
    put(s, 12, [line("203.0.113.6", "/new-shell.php", 404, t=at(12))] * 2, gz=True)
    put(s, 0, [line("203.0.113.7", "/new-shell.php", 200, t=at(0))])            # today: the live engine's
    put(s, 40, [line("203.0.113.8", "/new-shell.php", 200, t=at(40))])          # older than 30 days
    out = backscan.scan(s, c, [pid], NOW)
    rows = {(r["day"], r["status_class"]): (r["hits"], r["ips"]) for r in
            c.execute("SELECT * FROM traffic_hits WHERE pattern_id = ?", (pid,))}
    assert rows == {(at(3).date().isoformat(), "2xx"): (1, 1), (at(12).date().isoformat(), "4xx"): (2, 1)}
    assert out["files"] == 2 and out["hits"] == 3 and out["stopped"] == ""
    e = ev(c, "attack_hit")
    assert len(e) == 1 and at(3).date().isoformat() in e[0]["ref"]
    backscan.scan(s, c, [pid], NOW)
    assert len(ev(c, "attack_hit")) == 1                                        # same ref: not twice

def test_budget_stops_newest_first(W):
    s, c = W
    pid = new_pattern(c)
    put(s, 2, [line("203.0.113.5", "/new-shell.php", 200, t=at(2))] * 50)
    put(s, 9, [line("203.0.113.5", "/new-shell.php", 200, t=at(9))] * 50)
    out = backscan.scan(s, c, [pid], NOW, read_max=3000)
    days = {r[0] for r in c.execute("SELECT day FROM traffic_hits")}
    assert out["stopped"] == "budget" and days == {at(2).date().isoformat()}

def test_hostile_gz_is_bounded_and_linear(W):
    import time
    s, c = W
    pid = new_pattern(c)
    p = put(s, 4, [line("203.0.113.5", "/new-shell.php", 200, t=at(4))], gz=True)
    with gzip.open(p, "ab") as f:                                               # 64 MiB of one line, ~64 KiB packed
        f.write(b"A" * (64 << 20))
    t0 = time.monotonic()
    out = backscan.scan(s, c, [pid], NOW, read_max=16 << 20)
    assert out["stopped"] == "budget" and out["hits"] == 1 and time.monotonic() - t0 < 5
    p.unlink()
    (p.parent / f"nginx-{at(5).date().isoformat()}.log.gz").write_bytes(b"\x1f\x8bnot gzip")   # broken stream
    assert backscan.scan(s, c, [pid], NOW)["errors"] == 1

def test_start_one_at_a_time(W, monkeypatch):
    s, c = W
    calls = []

    class Fake:
        def __init__(self, target, args, daemon, name):
            calls.append((target, args))
        def start(self):
            pass

    assert backscan.start(s, [1], spawn=Fake) is True
    assert backscan.start(s, [2, 2], spawn=Fake) is False                      # lock still held by the fake run
    assert db.kv_get(c, backscan.KV_PENDING) == "[2]"
    target, args = calls[0]
    target(*args)                                                               # runs [1] then the pending [2]
    assert db.kv_get(c, backscan.KV_PENDING) in (None, "[]")
    assert backscan.start(s, [3], spawn=Fake) is True                           # lock released

def test_approve_starts_backscan(tmp_path, monkeypatch):
    from tests.roles_fixture import as_user, roles_app
    from tests.test_sentinel import csrf
    app, s, c = roles_app(tmp_path)
    started = []
    monkeypatch.setattr(backscan, "start", lambda settings, ids, spawn=None: started.append(ids) or True)
    pid = trafficdict.propose(c, "path", "/z.php", "webshell", "t", "ai-label")
    c.commit()
    own = as_user(app, "own")
    r = own.post("/admin/intel/patterns", data={"csrf": csrf(own.get("/me").text), "ids": str(pid),
                                                "action": "approve"}, follow_redirects=True)
    assert started == [[pid]] and "Back-scan" in r.text
