"""Exposure check phase 2: more paths and header checks (#10), storefront in a run (#3), re-check one finding.
No network: tests/test_exposure.py's MockTransport and seams."""
import datetime as dt
import json

from sentinel import exposure
from tests.roles_fixture import make_roles_db
from tests.test_exposure import GOOD_TLS, SAFE_HEADERS, SEAMS, _server, check, no_wait, transport

LOG = b"[2026-11-20T10:00:01.123456+00:00] main.CRITICAL: SQLSTATE[HY000] secret=abc\n"


def keys(got):
    return {f["check_key"] for f in got}


def test_new_paths_found_and_soft_404_safe():
    pages = {("shop.example.com", "/static../.git/config"): (200, b"[core]\n\trepositoryformatversion = 0\n", {}),
             ("shop.example.com", "/var/log/exception.log"): (200, LOG, {}),
             ("shop.example.com", "/.git-credentials"): (200, b"https://bob:pw123@github.com\n", {}),
             ("shop.example.com", "/nginx_status"): (200, b"Active connections: 3\nserver accepts handled requests\n", {}),
             ("shop.example.com", "/rest/V1/store/storeConfigs"): (200, b'[{"id": 1, "base_url": "https://x/"}]', {})}
    got, _ = check(pages)
    assert {"git-static-slash", "log-exception", "git-credentials", "nginx-status", "rest-store-config"} <= keys(got)
    assert "pw123" not in json.dumps(got) and "secret=abc" not in json.dumps(got)
    home = b"<!doctype html><html><body>Shop</body></html>"            # a shop answering 200 with its home page
    got, _ = check({("shop.example.com", c.path): (200, home, {}) for c in exposure.CHECKS})
    assert keys(got) == set()


def test_http_not_redirected_debug_and_version_headers():
    pages = {("shop.example.com", "/"): (200, b"<html>home</html>", {**SAFE_HEADERS, "server": "nginx/1.18.0",
                                                                     "x-magento-debug": "1"})}
    got, _ = check(pages)                       # the mock answers http:// the same 200 page: no redirect
    by = {f["check_key"]: f for f in got}
    assert by["http-no-redirect"]["severity"] == "medium"
    assert by["debug-headers"]["severity"] == "medium" and "x-magento-debug" in by["debug-headers"]["detail"]
    assert "nginx/1.18.0" in by["version-headers"]["detail"]
    got, _ = check({}, headers={**SAFE_HEADERS, "server": "nginx", "x-magento-cache-debug": "HIT"})
    assert keys(got) == set()                   # redirected; no version; Varnish's cache-debug is not a debug header


def test_header_snapshot_and_drift():
    snap = exposure.header_snapshot({"server": "nginx", "set-cookie": "PHPSESSID=s3cr3t; Secure; HttpOnly",
                                     "date": "x", "x-varnish": "123", "strict-transport-security": "max-age=1",
                                     "content-security-policy": "default-src 'self'; frame-ancestors 'self'"})
    assert "date" not in snap and snap["x-varnish"] == "" and "s3cr3t" not in json.dumps(snap)
    assert snap["set-cookie"] == "PHPSESSID; secure; httponly" and snap["content-security-policy"].endswith("'self'")
    new = {k: v for k, v in snap.items() if k not in ("strict-transport-security", "x-varnish")}
    drift = exposure.header_drift(snap, {**new, "server": "Apache/2.4", "x-magento-debug": ""})
    assert ("medium", "the HSTS header (Strict-Transport-Security) was removed") in drift
    assert len(drift) == 4 and exposure.header_drift(snap, snap) == []


def test_default_cert_names_a_site():
    f = exposure.cert_finding("185.15.59.224", ["shop.example.com", "www.example.com"], ["shop.example.com"])
    assert f["check_key"] == "default-cert:185.15.59.224" and "shop.example.com" in f["detail"]
    assert exposure.cert_finding("185.15.59.224", [], ["shop.example.com"]) is None


def test_tls_checked_on_every_address():
    tls = {"93.184.216.34": GOOD_TLS, "2606:2800:220:1::1": {**GOOD_TLS, "days_left": 3}}
    with exposure.make_client(transport({})) as c:
        got, _ = exposure.check_site("shop.example.com", list(tls), c, tls=lambda h, a, **k: tls[a], wait=no_wait)
    f = [x for x in got if x["check_key"] == "tls-expiry"][0]
    assert f["severity"] == "high" and f["evidence"]["addresses"] == ["2606:2800:220:1::1"]
    assert "not on every address" in f["detail"]


# ---------------------------------------------------------------- a run: storefront, header drift, re-check

def _run(s, c, srv, pages, headers=None, dns=None):
    return exposure.run_server(c, s, srv, transport=transport(pages, headers=headers),
                               resolver=lambda h: ["93.184.216.34"] if h == "shop.example.com" else [],
                               opener=lambda a, p: False, **{**SEAMS, "dns": dns or SEAMS["dns"]})


def _sf(c):
    return [r["check_key"] for r in exposure.open_findings(c, 2) if r["check_key"].startswith(("script-", "form-"))]


def test_run_storefront_baseline_new_host_accept(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c, domains="shop.example.com")
    home = ("shop.example.com", "/")
    page = b'<html><script src="https://cdn.widget.example/a.js"></script></html>'
    _run(s, c, srv, {home: (200, page, {**SAFE_HEADERS, "content-type": "text/html"})})
    assert _sf(c) == []                                              # first inventory = accepted baseline
    page2 = page + b'<script src="https://cdn.other.example/b.js"></script>'
    _run(s, c, srv, {home: (200, page2, {**SAFE_HEADERS, "content-type": "text/html"})})
    assert _sf(c) == ["script-new:cdn.other.example"]
    assert exposure.accept_host(c, srv, "shop.example.com", "script", "cdn.other.example", "mm")
    assert _sf(c) == []
    _run(s, c, srv, {home: (200, page2, {**SAFE_HEADERS, "content-type": "text/html"})})
    assert _sf(c) == []
    # HSTS removed since the last run: a drift event
    _run(s, c, srv, {home: (200, page2, {"x-frame-options": "DENY", "x-content-type-options": "nosniff",
                                         "content-type": "text/html"})})
    ev = c.execute("SELECT * FROM events WHERE kind = 'exposure_header_drift'").fetchall()
    assert [e["severity"] for e in ev] == ["medium"] and "HSTS" in ev[0]["title"]


def test_recheck_one_finding(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c, domains="shop.example.com")
    env = {("shop.example.com", "/.env"): (200, b"APP_ENV=prod\nDB_PASS=x\n", {})}
    _run(s, c, srv, env)
    fid = exposure.open_findings(c, 2)[0]["id"]
    now = dt.datetime.now(dt.timezone.utc)
    seen = []
    kw = {"transport": transport(env, seen), "resolver": lambda h: ["93.184.216.34"], **SEAMS}
    assert exposure.recheck(c, s, srv, fid, "mm", now=now, **kw)[0] == "open"
    assert seen == ["https://shop.example.com/.env"]                 # one target only
    assert "try again" in exposure.recheck(c, s, srv, fid, "mm", now=now + dt.timedelta(seconds=20), **kw)[1]
    kw["transport"] = transport({})
    assert exposure.recheck(c, s, srv, fid, "mm", now=now + dt.timedelta(seconds=61), **kw)[0] == "fixed"
    f = exposure.get(c, 2, fid)
    assert f["resolved_at"] and f["recheck_result"] == "fixed"
    ev = c.execute("SELECT detail FROM events WHERE kind = 'exposure_resolved'").fetchone()
    assert "re-check requested by mm" in ev["detail"]
    assert "closed" in exposure.recheck(c, s, srv, fid, "mm", now=now + dt.timedelta(minutes=5), **kw)[1]
