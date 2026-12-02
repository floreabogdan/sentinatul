"""Roles (part 4): nothing of project beta (or of the host, for a viewer without it) reaches a user who
may not see it, on any page. A crawler follows every same-origin link two levels deep from the
dashboard and from a list of start pages, and looks for beta's names, CVE, package and texts."""
import re
from html import unescape

from sentinel import access, fixplan, fleet, nav, servers
from sentinel.db import audit, now
from tests.roles_fixture import A_CVE, B_CVE, H_CVE, as_user, roles_app, user

B_MARKS = ["beta-php", B_CVE, "pkg-b", "/project/beta", "beta-event-secret", "beta-reason-secret",
           "beta-all-secret", "Restart container beta-php"]
H_MARKS = ["host-os", H_CVE, "pkg-h", "host-event-secret", "Block 9.9.9.9", "audit-secret"]
START = ["/", "/findings?p=4", "/findings?p=4&acc=1", "/accepted?old=1", "/timeline?days=90", "/software?q=pkg",
         "/software?q=php", "/software?q=be&all=1", "/actions", "/fleet", "/fixplan?all=1", "/update?pkg=pkg-a",
         f"/vuln/{A_CVE}", "/eol", "/mine", "/me", "/targets", "/map", "/areas", "/project/alpha"]
HREF = re.compile(r'href="([^"]+)"')


def seed(c):
    """Rows of every other kind on redwood-staging: events, actions, acceptances, audit."""
    tid = {r["name"]: r["id"] for r in c.execute("SELECT id, name FROM targets WHERE server_id = 1")}
    ts = now()
    for title, scope in (("alpha-event-ok", "alpha"), ("beta-event-secret", "beta"), ("host-event-secret", "server"),
                         ("host-event-secret null", None)):
        c.execute("INSERT INTO events(ts, source, kind, severity, title, detail, server_id, scope)"
                  " VALUES(?, 'host', 'test', 'high', ?, '', 1, ?)", (ts, title, scope))
    for aid, kind, params, summary in (
            ("a1", "restart_container", '{"container": "alpha-php"}', "Restart container alpha-php"),
            ("b1", "restart_container", '{"container": "beta-php"}', "Restart container beta-php"),
            ("h1", "ban_ip", '{"hours": 24, "ip": "9.9.9.9"}', "Block 9.9.9.9 on all sites for 24 hours")):
        c.execute("INSERT INTO actions(id, kind, params, summary, reason, proposed_by, proposed_at, server_id)"
                  " VALUES(?, ?, ?, ?, '', 'mm', ?, 1)", (aid, kind, params, summary, ts))
    for vid, target, reason in ((B_CVE, tid["beta-php"], "beta-reason-secret"), (B_CVE, None, "beta-all-secret"),
                                (A_CVE, tid["alpha-php"], "alpha-reason-ok")):
        c.execute("INSERT INTO accepted_risks(server_id, vuln_id, target_id, reason, expires, created_by, created_at)"
                  " VALUES(1, ?, ?, ?, '2099-01-01', 'mm', ?)", (vid, target, reason, ts))
    c.commit()
    audit(c, "mm", "1.2.3.4", "key note", "audit-secret", server_id=1)


def crawl(tc, start, depth=2, skip=("scope=all",)):
    """{path: text} of every page reachable from `start` (GET, same origin, `depth` levels)."""
    seen, todo = {}, [(p, 0) for p in start]
    while todo:
        path, d = todo.pop(0)
        if path in seen:
            continue
        r = tc.get(path)
        seen[path] = r.text if r.status_code == 200 else ""
        if d >= depth or r.status_code != 200:
            continue
        for h in HREF.findall(r.text):
            h = unescape(h).split("#")[0]
            if (h.startswith("/") and not h.startswith("//") and not h.startswith("/static")
                    and not any(s in h for s in skip) and h not in seen):
                todo.append((h, d + 1))
    return seen


def leaks(pages, marks):
    return {p: [m for m in marks if m in t] for p, t in pages.items() if any(m in t for m in marks)}


def test_scope_leaks(tmp_path):     # the viewer's crawl; the developer's is the next test (parallel runs)
    app, _, c = roles_app(tmp_path)
    seed(c)
    vv = as_user(app, "vv")
    pages = crawl(vv, START)
    assert len(pages) > 30
    assert not leaks(pages, B_MARKS + H_MARKS)
    assert "alpha-event-ok" in pages["/timeline?days=90"] and "alpha-reason-ok" in pages["/accepted?old=1"]


def test_scope_leaks_developer(tmp_path):
    app, _, c = roles_app(tmp_path)
    seed(c)
    dd = as_user(app, "dd")
    dd.get("/?scope=mine")
    pages = crawl(dd, START)
    assert not leaks(pages, B_MARKS)
    assert "host-event-secret" in pages["/timeline?days=90"]       # a developer has the host
    vv = as_user(app, "vv")
    # what a viewer may not open is a 404, like something that does not exist
    for path in [f"/vuln/{B_CVE}", f"/vuln/{H_CVE}", "/update?pkg=pkg-b", "/project/beta", "/actions/b1", "/actions/h1"]:
        assert vv.get(path).status_code == 404, path
    assert vv.get("/actions/a1").status_code == 200
    # the developer may open every project's pages; his "only mine" only filters lists
    for path in [f"/vuln/{B_CVE}", "/update?pkg=pkg-b", "/project/beta", "/actions/b1"]:
        assert dd.get(path).status_code == 200, path


def test_host_pages_need_host_view(tmp_path):
    app, _, _ = roles_app(tmp_path)
    host_pages = ["/host", "/access", "/threats", "/ip/8.8.8.8", "/check/ssh-root"]
    for name in ("vv", "vs", "v0"):
        tc = as_user(app, name)
        for path in host_pages:
            assert tc.get(path).status_code == 404, (name, path)
    for name in ("vh", "dd", "dn", "mm", "own"):
        tc = as_user(app, name)
        for path in host_pages[:4]:
            assert tc.get(path).status_code == 200, (name, path)


def test_software_and_fleet_scoped(tmp_path):
    app, s, c = roles_app(tmp_path)
    vv = as_user(app, "vv")
    r = vv.get("/software?q=pkg").text
    assert "pkg-a" in r and "pkg-b" not in r and "pkg-h" not in r
    r = vv.get("/software?q=php").text
    assert "alpha-php" in r and "beta-php" not in r
    assert "pkg-b" in as_user(app, "mm").get("/software?q=pkg").text
    srv = servers.get(c, 1)
    full = fleet.rows(c, s, [srv], {1: access.FULL})[0]
    mine = fleet.rows(c, s, [srv], {1: access.view_scope(c, user(c, "vv"), srv)})[0]
    nothing = fleet.rows(c, s, [srv], {})[0]
    assert full["targets"] == 3 and mine["targets"] == 1 and nothing["targets"] == 0
    assert full["p1"] + full["p2"] == 3 and mine["p1"] + mine["p2"] == 1 and nothing["p1"] + nothing["p2"] == 0


def test_timeline_scoped(tmp_path):
    app, _, c = roles_app(tmp_path)
    seed(c)
    t = {n: as_user(app, n).get("/timeline?days=90").text for n in ("vv", "vh", "dd", "mm")}
    assert "alpha-event-ok" in t["vv"] and "beta-event-secret" not in t["vv"] and "host-event-secret" not in t["vv"]
    assert "audit-secret" not in t["vv"] and "Restart container beta-php" not in t["vv"]
    assert "Restart container alpha-php" in t["vv"]
    assert "host-event-secret" in t["vh"] and "alpha-event-ok" not in t["vh"] and "Block 9.9.9.9" in t["vh"]
    assert "audit-secret" not in t["dd"] and "beta-event-secret" not in t["dd"]
    for m in ("audit-secret", "beta-event-secret", "Restart container beta-php", "beta-reason-secret"):
        assert m in t["mm"], m


def test_actions_list_scoped(tmp_path):
    app, _, c = roles_app(tmp_path)
    seed(c)
    tc = {n: as_user(app, n) for n in ("vv", "vh", "v0", "dd", "mm")}
    a = {n: t.get("/actions").text for n, t in tc.items()}
    assert "alpha-php" in a["vv"] and "beta-php" not in a["vv"] and "9.9.9.9" not in a["vv"]
    assert "9.9.9.9" in a["vh"] and "Restart container" not in a["vh"]
    assert "Restart container" not in a["v0"] and "9.9.9.9" not in a["v0"]
    assert "9.9.9.9" in a["dd"] and "Restart container alpha-php" in a["dd"] and "beta-php" not in a["dd"]
    assert "Restart container beta-php" in tc["dd"].get("/actions?scope=all").text
    for m in ("9.9.9.9", "Restart container alpha-php", "Restart container beta-php"):
        assert m in a["mm"], m


def test_shared_update_note_only_enabled_servers(tmp_path):
    """The server-neutral 'update:<pkg>' note is built from enabled servers only (quick-wins review)."""
    from sentinel import update
    _, _, c = roles_app(tmp_path)
    assert update.gather(c, None, None, "pkg-m") is not None
    c.execute("UPDATE servers SET enabled = 0 WHERE id = 2")
    c.commit()
    assert update.gather(c, None, None, "pkg-m") is None
    assert update.gather(c, None, None, "pkg-a") is not None       # the local server always counts


# ---------- ui-redesign A12: the same crawl over /s/<slug>/ URLs ----------

START_PREFIXED = [nav.server_path("redwood-staging", p) if nav.is_legacy_page(p) else p for p in START] + [
    # ui-redesign B11: the new pages (the alpha remedy page, the catalogue and a drill-down, Fleet's filter)
    "/s/redwood-staging/fixplan/" + fixplan.rid(1, "image", "alpha-php"), "/software", "/software?on=redwood-staging",
    "/software?product=alpha-php&v=latest", "/?attention=1"]


def test_scope_leaks_prefixed(tmp_path):
    app, _, c = roles_app(tmp_path)
    seed(c)
    vv = as_user(app, "vv")
    assert all(p.startswith("/s/") for p in START_PREFIXED if nav.is_legacy_page(p.split("?")[0]) and p[:2] != "/?")
    pages = crawl(vv, START_PREFIXED)
    assert len(pages) > 30 and not leaks(pages, B_MARKS + H_MARKS)
    for path in [f"/s/redwood-staging/vuln/{B_CVE}", "/s/redwood-staging/project/beta", "/s/redwood-staging/actions/b1"]:
        assert vv.get(path).status_code == 404, path
    assert vv.get("/s/meridian/").status_code == 404                     # a server she does not see
    r = vv.get("/software?product=beta-php&v=latest")              # nothing of beta: not found, no echo
    assert r.status_code == 404 and "Not found" in r.text and "beta-php" not in r.text
    assert "/project/beta" not in r.text and "findings?target=" not in r.text
