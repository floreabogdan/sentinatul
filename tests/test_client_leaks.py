"""An external client (users.staff = 0) crawls everything he can reach: no page, bell, palette or search result
names another server or another person's e-mail (DECISIONS: clients never see other clients' names/servers)."""
import json
import re
from html import unescape

from sentinel import accessreq
from tests.roles_fixture import as_user, make_client, roles_app, user

HREF = re.compile(r'href="([^"]+)"')
SKIP = ("/logout", "/static", "/login-ip/")


def crawl(tc, start, depth=3):
    seen, todo = {}, [(p, 0) for p in start]
    while todo:
        path, d = todo.pop(0)
        if path in seen or len(seen) > 400:
            continue
        r = tc.get(path)
        seen[path] = r
        if d >= depth or r.status_code != 200 or "html" not in r.headers.get("content-type", ""):
            continue
        for h in HREF.findall(r.text):
            h = unescape(h).split("#")[0]
            if h.startswith("/") and not h.startswith("//") and not any(s in h for s in SKIP) and h not in seen:
                todo.append((h, d + 1))
    return seen


def leaks(text):
    found = []
    for m in re.finditer(r"redwood-staging|[\w.+-]+@redwood\.(?:ro|com)\b", text, re.I):
        if m.group(0).lower() != "out@redwood.example":
            found.append(m.group(0))
    return found


def test_client_sees_nothing_of_other_servers(tmp_path):
    app, s, c = roles_app(tmp_path)
    make_client(c, "out")
    accessreq.create(c, user(c, "dd"), 2, "viewer", "dd wants meridian")       # a request on HIS server by staff
    tc = as_user(app, "out")
    pages = crawl(tc, ["/", "/fleet", "/software", "/urgent", "/me", "/requests", "/s/meridian/"])
    assert len(pages) > 15 and "MERIDIAN corp" in pages["/"].text
    bad = {p: leaks(r.text) for p, r in pages.items() if r.status_code == 200 and leaks(r.text)}
    assert not bad, bad
    for q in ("ro", "redwood", "staging", "dd", "own", "CVE-", "alpha", "1.2"):
        r = tc.get("/search.json", params={"q": q, "on": "meridian"})
        assert r.status_code == 200
        assert not leaks(json.dumps(r.json())), (q, r.json())
    # the other server's pages are not his
    assert tc.get("/s/redwood-staging/").status_code in (403, 404)
