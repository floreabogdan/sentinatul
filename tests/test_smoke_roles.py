"""Smoke crawl of every role from "/" over the new /s/<slug>/ URLs: every reachable page answers 200, fast."""
import re
import time
from html import unescape

from tests.roles_fixture import as_user, roles_app

HREF = re.compile(r'href="([^"]+)"')
SKIP = ("/logout", "/static", "scope=")


def crawl_timed(tc, start, depth=2):
    """{path: (status, seconds)} of every same-origin page reachable from `start`; follows redirects (the 307 of
    one-server users to their Overview)."""
    seen, todo = {}, [(p, 0) for p in start]
    while todo:
        path, d = todo.pop(0)
        if path in seen:
            continue
        t0 = time.process_time()
        r = tc.get(path)
        seen[path] = (r.status_code, time.process_time() - t0)
        if d >= depth or r.status_code != 200:
            continue
        for h in HREF.findall(r.text):
            h = unescape(h).split("#")[0]
            if h.startswith("/") and not h.startswith("//") and not any(s in h for s in SKIP) and h not in seen:
                todo.append((h, d + 1))
    return seen


def test_every_role_crawls_fast(tmp_path):
    app, _, _ = roles_app(tmp_path)
    for name in ("own", "mm", "dd", "vv", "out"):
        tc = as_user(app, name)
        pages = crawl_timed(tc, ["/", "/software", "/fixplan"], depth=2)
        bad = {p: st for p, (st, _) in pages.items() if st != 200}
        assert not bad, (name, bad)
        slow = {p: round(sec, 2) for p, (_, sec) in pages.items() if sec >= 1.0}
        assert not slow, (name, slow)
        assert len(pages) > 10, name
