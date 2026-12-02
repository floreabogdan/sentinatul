# tests/test_traffic_parse.py
import datetime as dt
import time

from sentinel import traffic

T = "26/Nov/2026:10:00:00 +0200"
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
SRC = traffic.Source("beta.example.com", frozenset({"alpha.example.com"}))

def L(head='203.0.113.7 - -', target="/catalog/product/view/id/12?x=1", status=200, size="512", ua=CHROME, method="GET"):
    return f'{head} [{T}] "{method} {target} HTTP/1.1" {status} {size} "-" "{ua}"'

def test_parse_combined():
    r = traffic.parse(L(), SRC)
    assert (r.ip, r.method, r.path, r.query, r.status, r.size, r.ua) == (
        "203.0.113.7", "GET", "/catalog/product/view/id/12", "x=1", 200, 512, CHROME)
    assert r.site == "beta.example.com" and r.ts == dt.datetime(2026, 11, 26, 8, 0, tzinfo=dt.timezone.utc)
    assert r.hour == int(r.ts.timestamp()) // 3600
    r2 = traffic.parse(L(size="-", ua="-", method="propfind"), SRC)
    assert (r2.size, r2.ua, r2.method) == (0, "", "PROPFIND")

def test_parse_vhost_combined_known_site():
    r = traffic.parse(L(head="Alpha.Example.com:443 203.0.113.7 - -"), SRC)
    assert (r.ip, r.site) == ("203.0.113.7", "alpha.example.com")

def test_parse_unknown_vhost_is_not_a_site():
    r = traffic.parse(L(head="evil.attacker.test 203.0.113.7 - -"), SRC)
    assert (r.ip, r.site) == ("203.0.113.7", "beta.example.com")
    r = traffic.parse(L(head="evil.attacker.test:80 203.0.113.7 - -"), traffic.Source("", frozenset({"alpha.example.com"})))
    assert r.site == ""

def test_parse_absolute_target_and_star():
    r = traffic.parse(L(target="http://x.test/admin?a=1"), SRC)
    assert (r.path, r.query) == ("/admin", "a=1")
    assert traffic.parse(L(target="*", method="OPTIONS"), SRC).path == "*"

def test_parse_garbage_is_none():
    for bad in ("garbage", "", L(head="not-an-ip - -"), L().replace("26/Nov/2026", "99/Foo/2026"),
                f'203.0.113.7 - - [{T}] "-" 400 0 "-" "-"', "\x00" * 50, "[" * 5000):
        assert traffic.parse(bad, SRC) is None, bad[:40]

def test_parse_huge_line_is_linear():
    huge = "a" * (1 << 20)                                     # 1 MiB, no newline
    long_path = L(target="/" + "x" * 50_000)
    t0 = time.perf_counter()
    for _ in range(20):
        assert traffic.parse(huge, SRC) is None
        assert len(traffic.parse(long_path, SRC).path) == traffic.MAX_PATH
        assert traffic.parse('203.0.113.7 - - [' + '"' * 60_000, SRC) is None
    assert time.perf_counter() - t0 < 1.0

def test_template():
    assert traffic.template("/Catalog/Product/View/ID/12345") == "/catalog/product/view/id/{n}"
    assert traffic.template("/media/0a1b2c3d4e5f/x.jpg") == "/media/{h}/x.jpg"
    assert traffic.template("/order/123e4567-e89b-12d3-a456-426614174000/") == "/order/{h}/"
    assert traffic.template("/p/" + "q" * 41) == "/p/{s}"
    assert traffic.template("/12345678") == "/{n}"
    assert traffic.template("/") == "/" and traffic.template("/a?b=1") == "/a"
    assert len(traffic.template("/ab" * 300)) == traffic.TPL_MAX

def test_sample_line():
    r = traffic.parse(L(target="/x?token=s3cret&a=1", ua="curl/8\x07"), SRC)
    assert traffic.sample_line(r) == 'GET /x?token=…&a=… 200 "curl/8"'
    assert "s3cret" not in traffic.sample_line(r)
    assert len(traffic.sample_line(traffic.parse(L(target="/" + "y" * 900), SRC))) == traffic.SAMPLE_MAX
