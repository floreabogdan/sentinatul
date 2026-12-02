import json

from sentinel import live
from tests.live_fixture import live_db, beat_body

AT = 1_764_238_622


def raw(doc): return json.dumps(doc).encode()


def site(name="shop.example.ro", status=200, ms=180, tls_ok=True, tls_days=61, error=""):
    return {"site": name, "addr": "127.0.0.1:443", "status": status, "ms": ms, "bytes": 1, "location": "",
            "tls_ok": tls_ok, "tls_days": tls_days, "error": error}


def test_down_after_three_then_up(tmp_path):
    s, c, srv = live_db(tmp_path)
    for k, st in enumerate([502, None, 503, 500]):
        live.receive(c, s, srv, raw(beat_body(sites=[site(status=st, error="" if st else "timeout")])), now=AT + k * 240)
    down = c.execute("SELECT severity, scope FROM events WHERE kind = 'site_down'").fetchall()
    assert [tuple(r) for r in down] == [("high", "shop")]
    live.receive(c, s, srv, raw(beat_body(sites=[site()])), now=AT + 2000)
    assert c.execute("SELECT severity FROM events WHERE kind = 'site_up'").fetchone()[0] == "low"


def test_cert_soon_once_a_week(tmp_path):
    s, c, srv = live_db(tmp_path)
    for k in range(3):
        live.receive(c, s, srv, raw(beat_body(sites=[site(tls_days=10)])), now=AT + k * 86400)
    live.receive(c, s, srv, raw(beat_body(sites=[site(tls_days=3)])), now=AT + 8 * 86400)
    assert c.execute("SELECT COUNT(*) FROM events WHERE kind = 'cert_soon'").fetchone()[0] == 2


def test_hostile_sites(tmp_path):
    s, c, srv = live_db(tmp_path)
    rows = [site(name="evil site"), site(name="../x"), site(name="A.EXAMPLE.RO", status="200"), site(error="e" * 999)]
    live.receive(c, s, srv, raw(beat_body(sites=rows * 50)), now=AT)
    got = c.execute("SELECT site, status, length(error) FROM site_samples").fetchall()
    assert sorted(tuple(r) for r in got) == [("a.example.ro", None, 0), ("shop.example.ro", 200, 300)]
