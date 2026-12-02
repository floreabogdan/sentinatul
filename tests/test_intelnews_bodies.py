# tests/test_intelnews_bodies.py
import time

import httpx
from sentinel import db, intelnews
from tests.roles_fixture import make_roles_db

PAGE = ("<html><head><style>x{}</style><script>var k='steal';</script></head><body><nav>Menu</nav>"
        "<h1>Skimmer</h1><p>The skimmer loads from <b>cdn-stat-01.test</b>.</p><p>Second part.</p>"
        "<footer>Sansec</footer></body></html>")

def _article(c, url):
    c.execute("INSERT INTO intel_articles(source, url, title, body, fetched_at) VALUES('sansec', ?, 't', 'teaser...', ?)",
              (url, db.now()))

def test_text_of():
    t = intelnews.text_of(PAGE)
    assert "cdn-stat-01.test" in t and "steal" not in t and "Menu" not in t and "Sansec" not in t
    assert "\n\n" in t

def test_text_of_is_linear():
    start = time.monotonic()
    intelnews.text_of("<div>" * 100_000 + "x" + "<p" * 50_000)
    assert time.monotonic() - start < 2.0

def test_fetch_bodies_rules(tmp_path):
    s, c = make_roles_db(tmp_path)
    _article(c, "https://sansec.io/research/a")
    _article(c, "https://sansec.io/research/redirect")
    _article(c, "https://evil.test/research/b")
    _article(c, "http://sansec.io/research/plain")
    seen, naps = [], []
    def h(req):
        seen.append(str(req.url))
        if req.url.path.endswith("redirect"):
            return httpx.Response(302, headers={"location": "https://evil.test/"})
        return httpx.Response(200, headers={"content-type": "text/html"}, text=PAGE + "x" * (2 << 20))
    n = intelnews.fetch_bodies(c, s, httpx.Client(transport=httpx.MockTransport(h)), sleep=naps.append)
    assert n == 1 and seen == ["https://sansec.io/research/a", "https://sansec.io/research/redirect"]
    assert naps == [intelnews.BODY_GAP]
    body = c.execute("SELECT body FROM intel_articles WHERE url LIKE '%/a'").fetchone()[0]
    assert "cdn-stat-01.test" in body and len(body) <= intelnews.BODY_CHARS

def test_nightly_never_raises(tmp_path):
    s, c = make_roles_db(tmp_path)
    _article(c, "https://sansec.io/research/a")
    def h(req):
        raise httpx.ConnectError("down")
    out = intelnews.nightly(c, s, httpx.Client(transport=httpx.MockTransport(h)), sleep=lambda x: None)
    assert out["bodies"] == 0
