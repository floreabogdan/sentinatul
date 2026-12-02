"""Click-to-filter (U4) and the group-by-package view (U3): URL building, the SQL of the exclusions, the
urgent list's package / server filters (never past the visible servers) and the per-package rows."""
import pytest

from sentinel import access, crossfind, filters, pkggroup, threats
from tests.roles_fixture import make_roles_db, user


def test_values_dedup_and_cap():
    pairs = [("xpkg", " a "), ("xpkg", "a"), ("xpkg", ""), ("pkg", "b")] + [("xpkg", f"p{i}") for i in range(20)]
    xs = filters.excluded(pairs, "pkg")
    assert xs[0] == "a" and len(xs) == filters.MAX_VALUES and "" not in xs


def test_add_exclude_drop_urls():
    pairs = [("p", "4"), ("page", "3"), ("xpkg", "openssl")]
    # include: replaces the include, removes the same value's exclusion, back to page 1
    assert filters.add("/s/a/findings", pairs, "pkg", "openssl") == "/s/a/findings?p=4&pkg=openssl"
    # exclude: added once, repeated key kept
    url = filters.exclude("/findings", pairs, "pkg", "curl")
    assert url == "/findings?p=4&xpkg=openssl&xpkg=curl"
    assert filters.exclude("/findings", [("pkg", "curl")], "pkg", "curl") == "/findings?xpkg=curl"
    # drop one exclusion, keep the other
    two = [("xpkg", "a"), ("xpkg", "b")]
    assert filters.drop("/f", two, "xpkg", "a") == "/f?xpkg=b"
    assert filters.drop("/f", two, "xpkg") == "/f"


def test_pills_only_page_keys():
    pairs = [("xpkg", "curl"), ("xtarget", "7"), ("xfoo", "x"), ("xip", "1.2.3.4")]
    ps = filters.pills("/findings", pairs, "findings", {"target": {"7": "alpha-php"}})
    assert [(p["key"], p["text"]) for p in ps] == [("pkg", "curl"), ("target", "alpha-php")]
    assert ps[0]["href"] == "/findings?xtarget=7&xfoo=x&xip=1.2.3.4"
    assert filters.xpairs(pairs, "threats") == [("xip", "1.2.3.4")]


def test_findings_where_binds_values():
    where, args = filters.findings_where([("sev", "high"), ("xsev", "low"), ("xsev", "bogus"), ("xpkg", "a'; DROP"),
                                         ("xtarget", "3"), ("xtarget", "x"), ("xkind", "image")])
    assert where == ["severity = ?", "severity NOT IN (?)", "pkg NOT IN (?)", "target_id NOT IN (?)", "kind NOT IN (?)"]
    assert args == ["HIGH", "LOW", "a'; DROP", 3, "image"]
    assert filters.findings_where([("sev", "nope")]) == ([], [])


def test_threats_exclusions_sql():
    w, args = threats._recent_where("", "", "", exclude={"ip": ["1.1.1.1"], "country": ["RU", "CN"], "nope": ["x"]})
    assert "COALESCE(ip, '') NOT IN (?)" in w and "COALESCE(country, '') NOT IN (?,?)" in w and "nope" not in w
    assert args == ["1.1.1.1", "RU", "CN"]


@pytest.fixture
def rc(tmp_path):
    s, c = make_roles_db(tmp_path)
    yield s, c
    c.close()


def _visible(c):
    return [c.execute("SELECT * FROM servers WHERE id = ?", (i,)).fetchone() for i in (1, 2)]


def test_urgent_pkg_filters(rc):
    _, c = rc
    vis = _visible(c)
    own = user(c, "own")
    scopes = {s["id"]: access.view_scope(c, own, s) for s in vis}
    every = {o["vuln_id"] for o in crossfind.rows(c, vis, scopes)}
    assert {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0009", "CVE-2099-0005"} <= every
    only = crossfind.rows(c, vis, scopes, pkg="pkg-a")
    assert [o["vuln_id"] for o in only] == ["CVE-2099-0001"]
    hidden = {o["vuln_id"] for o in crossfind.rows(c, vis, scopes, xpkg=["pkg-a", "pkg-m"])}
    assert "CVE-2099-0001" not in hidden and "CVE-2099-0005" not in hidden and "CVE-2099-0002" in hidden


def test_findings_scope_kept_with_exclusions(rc):
    """A developer of alpha excluding beta's package still sees only alpha (the scope is AND-ed)."""
    _, c = rc
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    sc = access.view_scope(c, user(c, "dd"), srv)
    xw, xa = filters.findings_where([("xpkg", "pkg-b")])
    w = " AND ".join(["server_id = ?", access.tid_sql(sc)] + xw)
    got = {r[0] for r in c.execute(f"SELECT vuln_id FROM v_findings_due WHERE {w}", [1, *xa])}
    assert got == {"CVE-2099-0001", "CVE-2099-0009"}        # alpha + the host (a developer sees the host)


def test_group_by_package(rc):
    _, c = rc
    c.execute("UPDATE findings SET fixed = '2.0' WHERE pkg = 'pkg-a'")
    c.execute("UPDATE findings SET fixed = '' WHERE pkg = 'pkg-b'")
    c.commit()
    rows = pkggroup.rows(c, 1, "server_id = ?", [1])
    by = {r["pkg"]: r for r in rows}
    assert set(by) == {"pkg-a", "pkg-b", "pkg-h"}
    a = by["pkg-a"]
    assert a["cves"] == 1 and a["targets"] == 1 and a["to"] == "2.0" and a["has_fix"]
    assert sum(a["by_prio"].values()) == 1 and a["rid"] and a["worst_target"] == "alpha-php"
    assert by["pkg-b"]["rid"] == "" and not by["pkg-b"]["has_fix"]
    # the WHERE (scope + filters) applies
    assert [r["pkg"] for r in pkggroup.rows(c, 1, "server_id = ? AND pkg <> ?", [1, "pkg-a"])] != []
    assert "pkg-a" not in {r["pkg"] for r in pkggroup.rows(c, 1, "server_id = ? AND pkg <> ?", [1, "pkg-a"])}


def test_pages_render_filters(tmp_path):
    from tests.roles_fixture import as_user, make_client, roles_app
    app, _, c = roles_app(tmp_path)
    own = as_user(app, "own")
    page = own.get("/s/redwood-staging/findings?p=4&xpkg=pkg-b").text
    assert "CVE-2099-0002" not in page and "CVE-2099-0001" in page
    assert "Not package: pkg-b" in page and 'name="xpkg" value="pkg-b"' in page
    assert "xpkg=pkg-a" in page                        # the ⊖ next to a package
    grp = own.get("/s/redwood-staging/findings?p=4&group=pkg").text
    assert "By package" in grp and "pkg-a" in grp and "CVE-2099-0001" not in grp
    sev = own.get("/s/redwood-staging/findings?p=4&xsev=CRITICAL").text
    assert "CVE-2099-0001" not in sev
    urg = own.get("/urgent?xsrv=meridian").text
    assert "CVE-2099-0005" not in urg and "CVE-2099-0001" in urg and "Not server: MERIDIAN corp" in urg
    assert own.get("/s/redwood-staging/threats?xip=1.2.3.4&xcountry=RU").status_code == 200
    # a client who sees only meridian: srv= of a server he does not see is ignored, never named
    make_client(c, "out")
    out = as_user(app, "out")
    page = out.get("/urgent?srv=redwood-staging").text
    assert "CVE-2099-0005" in page and "CVE-2099-0001" not in page and "Server: " not in page   # no pill: unknown slug
    assert "Staging" not in page and "MERIDIAN corp" in page
