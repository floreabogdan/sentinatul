"""Outside-in exposure check (sentinel/exposure.py). No test touches the network: HTTP goes through
httpx.MockTransport, DNS/TLS/ports through the run_server seams."""
import datetime as dt
import json

import httpx

from sentinel import exposure, exposure_ports
from tests.roles_fixture import make_roles_db

ENV_PHP = (b"<?php\nreturn [\n 'backend' => ['frontName' => 'admin_x'],\n 'crypt' => ['key' => 'SECRETKEY123'],\n"
           b" 'db' => ['connection' => ['default' => ['password' => 'TOPSECRETPW']]],\n];\n")
GOOD_TLS = {"connect": True, "error": "", "days_left": 80, "not_after": "2027-02-01T00:00:00+00:00",
            "protocol": "TLSv1.3", "legacy": []}
SAFE_HEADERS = {"strict-transport-security": "max-age=31536000", "x-frame-options": "SAMEORIGIN",
                "x-content-type-options": "nosniff"}


def transport(pages, seen=None, headers=None):
    """pages: {(host, path): (status, body, extra headers)}; anything else is a 404."""
    def handler(req):
        if seen is not None:
            seen.append(str(req.url))
        assert req.headers["user-agent"] == exposure.UA
        st, body, hd = pages.get((req.url.host, req.url.path), (404, b"not found", {}))
        if req.url.path == "/" and (req.url.host, "/") not in pages and req.url.scheme == "http":
            st, body, hd = 301, b"", {"location": f"https://{req.url.host}/"}
        elif req.url.path == "/" and (req.url.host, "/") not in pages:
            st, body, hd = 200, b"<html>home</html>", dict(headers if headers is not None else SAFE_HEADERS)
        return httpx.Response(st, content=body, headers=hd)
    return httpx.MockTransport(handler)


def no_wait():
    pass


def check(pages, tls=GOOD_TLS, headers=None, site="shop.example.com"):
    with exposure.make_client(transport(pages, headers=headers)) as c:
        return exposure.check_site(site, "93.184.216.34", c, tls=lambda *a, **k: tls, wait=no_wait)


# ---------------------------------------------------------------- matchers and redaction

def test_env_php_found_and_secrets_never_kept():
    got, err = check({("shop.example.com", "/app/etc/env.php"): (200, ENV_PHP, {})})
    assert err == ""
    f = [x for x in got if x["check_key"] == "env-php"][0]
    assert f["severity"] == "high"
    blob = json.dumps(f)
    assert "TOPSECRETPW" not in blob and "SECRETKEY123" not in blob and "admin_x" not in blob
    assert "'db'" in f["detail"] and f["evidence"]["status"] == 200
    assert len(f["evidence"]["sha256_first"]) == 64 and f["evidence"]["bytes_hashed"] == len(ENV_PHP)


def test_executed_env_php_and_soft_404_are_not_findings():
    home = b"<!doctype html><html><body>Shop</body></html>"
    pages = {("shop.example.com", p): (200, home, {}) for p in ("/.git/HEAD", "/.env", "/backup.sql", "/.git/config")}
    pages[("shop.example.com", "/app/etc/env.php")] = (200, b"", {})
    got, _ = check(pages)
    assert [f["check_key"] for f in got] == []


def test_dotenv_keeps_names_only():
    got, _ = check({("shop.example.com", "/.env"): (200, b"APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n", {})})
    f = [x for x in got if x["check_key"] == "dotenv"][0]
    assert "hunter2" not in json.dumps(f) and "DB_PASSWORD=[redacted]" in f["detail"]


def test_git_dump_archive_matchers():
    assert exposure._git_head(b"ref: refs/heads/main\n", {}) == "ref: refs/heads/main"
    assert exposure._git_head(b"<html>", {}) is None
    assert exposure._sql(b"-- MySQL dump 10.13\nCREATE TABLE `x`", {})
    assert exposure._zip(b"PK\x03\x04rest", {}) and not exposure._zip(b"<html>", {})
    assert exposure._targz(b"\x1f\x8b\x08", {})
    assert exposure._auth_json(b'{"http-basic": {"repo.magento.com": {"username": "u", "password": "p"}}}', {}) \
        == "http-basic for repo.magento.com (credentials redacted)"
    assert exposure._magento_version(b"Magento/2.4 (Community)", {}) == "Magento/2.4 (Community)"


def test_what_covers_every_check():
    for c in exposure.CHECKS:
        assert exposure.what(c.key), c.key
    assert exposure.what("port:6379") and exposure.what("tls-expiry") and exposure.what("headers")


# ---------------------------------------------------------------- headers, TLS, redirects

def test_missing_headers_low_finding():
    got, _ = check({}, headers={})
    f = [x for x in got if x["check_key"] == "headers"][0]
    assert f["severity"] == "low" and "HSTS" in f["detail"] and "nosniff" in f["detail"]
    got, _ = check({}, headers={**SAFE_HEADERS, "x-frame-options": "",
                                "content-security-policy": "frame-ancestors 'self'"})
    assert not [x for x in got if x["check_key"] == "headers"]


def test_tls_expiry_and_legacy():
    got, _ = check({}, tls={**GOOD_TLS, "days_left": 5, "not_after": "2026-12-01T00:00:00+00:00",
                            "legacy": ["TLS 1.0"]})
    keys = {f["check_key"]: f for f in got}
    assert keys["tls-expiry"]["severity"] == "high" and "5 days" in keys["tls-expiry"]["title"]
    assert keys["tls-legacy"]["severity"] == "medium"
    got, _ = check({}, tls={**GOOD_TLS, "days_left": 10})
    assert [f["severity"] for f in got if f["check_key"] == "tls-expiry"] == ["medium"]


def test_sslbl_certificate_is_critical(tmp_path):
    from sentinel import intel
    from sentinel.db import connect
    conn = connect(tmp_path / "t.db")
    intel.store_hashes(conn, intel.SSLBL.feed, [("ab" * 20, "Vidar C&C")])
    tls = exposure.c2_checked(conn, lambda *a, **k: {**GOOD_TLS, "sha1": "ab" * 20})
    got, _ = check({}, tls=tls("shop.example.com", "93.184.216.34"))
    f = [x for x in got if x["check_key"] == "tls-c2-cert"][0]
    assert f["severity"] == "critical" and "Vidar" in f["detail"] and exposure.what("tls-c2-cert")
    clean = exposure.c2_checked(conn, lambda *a, **k: {**GOOD_TLS, "sha1": "cd" * 20})("shop.example.com", "x")
    assert "c2" not in clean


def test_no_https_falls_back_to_http():
    seen = []
    with exposure.make_client(transport({}, seen)) as c:
        got, err = exposure.check_site("shop.example.com", "93.184.216.34", c,
                                       tls=lambda *a, **k: {**GOOD_TLS, "connect": False}, wait=no_wait)
    assert err == "" and seen[0].startswith("http://")
    assert "https-missing" in {f["check_key"] for f in got}


def test_redirect_off_site_never_followed():
    seen = []
    pages = {("shop.example.com", "/.git/HEAD"): (302, b"", {"location": "https://evil.example.net/.git/HEAD"}),
             ("shop.example.com", "/setup/"): (301, b"", {"location": "/setup/index.php"}),
             ("shop.example.com", "/setup/index.php"): (200, b"<title>Setup Wizard</title>", {})}
    with exposure.make_client(transport(pages, seen)) as c:
        res = exposure.fetch(c, "https://shop.example.com/.git/HEAD", no_wait)
        assert res["redirect_off"].startswith("https://evil.example.net") and res["status"] == 302
        got, _ = exposure.check_site("shop.example.com", "93.184.216.34", c, tls=lambda *a, **k: GOOD_TLS,
                                     wait=no_wait)
    assert not [u for u in seen if "evil" in u]
    assert "setup" in {f["check_key"] for f in got}          # same-host redirect followed


def test_unreachable_site_is_an_error():
    def boom(req):
        raise httpx.ConnectError("refused")
    with exposure.make_client(httpx.MockTransport(boom)) as c:
        got, err = exposure.check_site("shop.example.com", "93.184.216.34", c, tls=lambda *a, **k: GOOD_TLS,
                                       wait=no_wait)
    assert got == [] and err == "ConnectError"


# ---------------------------------------------------------------- rate limit, address guard

def test_limiter_spaces_requests():
    t = {"now": 0.0}
    slept = []

    def sleep(s):
        slept.append(round(s, 2))
        t["now"] += s
    lim = exposure.Limiter(1.0, sleep=sleep, clock=lambda: t["now"])
    lim.wait()
    t["now"] += 0.25
    lim.wait()
    lim.wait()
    assert slept == [0.75, 1.0]


def test_public_ip():
    assert exposure.public_ip("8.8.8.8")
    for ip in ("10.0.0.1", "127.0.0.1", "192.168.1.5", "169.254.169.254", "::1", "fd00::1", "::ffff:10.0.0.1",
               "0.0.0.0", "nonsense", "100.64.0.1"):
        assert not exposure.public_ip(ip), ip


def test_ports_connect_only_to_probe_listeners():
    calls, gets = [], []
    tgts = exposure_ports.targets({"listeners": [{"proto": "tcp", "addr": "0.0.0.0", "port": 6379, "public": True}]},
                                  None, ["93.184.216.34"])
    rows, got = exposure_ports.check(tgts, (), exposure.PORTS, lambda a, p: calls.append(p) or p == 6379,
                                     lambda u: gets.append(u), no_wait, lambda: "now")
    assert sorted(calls) == [2375, 2376, 6379] and gets == []          # Redis: connect only, never a GET
    assert [f["check_key"] for f in got] == ["port:6379"] and got[0]["severity"] == "high"


# ---------------------------------------------------------------- a whole server run

def _server(c, domains="shop.example.com\ninternal.example.com", address="185.15.59.224"):
    c.execute("UPDATE servers SET extra_domains = ?, address = ? WHERE id = 2", (domains, address))
    c.commit()
    return c.execute("SELECT * FROM servers WHERE id = 2").fetchone()


SEAMS = {"tls": lambda *a, **k: GOOD_TLS, "wait": no_wait, "dns": lambda h: "ok", "certs": lambda a, w: []}


def _listen(s, srv, *ports):
    """The probe's host audit: these ports listen publicly on every IPv4 address."""
    d = exposure.hostaudit.audit_dir(s, srv)
    d.mkdir(parents=True, exist_ok=True)
    (d / "audit.json").write_text(json.dumps({"listeners": [{"proto": "tcp", "addr": "0.0.0.0", "port": p,
                                                             "public": True, "process": "mysqld"} for p in ports]}))


def _run(s, c, srv, pages, ports=(), resolver=None):
    res = {"shop.example.com": ["93.184.216.34"], "internal.example.com": ["10.0.0.5"]}
    return exposure.run_server(c, s, srv, transport=transport(pages),
                               resolver=resolver or (lambda h: res.get(h, [])),
                               opener=lambda a, p: p in ports, **SEAMS)


def test_run_server_stores_findings_events_and_resolves(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c)
    _listen(s, srv, 3306)
    out = _run(s, c, srv, {("shop.example.com", "/.git/HEAD"): (200, b"ref: refs/heads/main\n", {})}, ports=(3306,))
    assert out["checked"] == 1 and out["new"] == 2
    assert "internal.example.com" in out["skipped"] and "non-public" in out["skipped"]["internal.example.com"]
    rows = exposure.open_findings(c, 2)
    assert {(r["site"], r["check_key"]) for r in rows} == {("shop.example.com", "git-head"),
                                                          ("185.15.59.224", "port:3306")}
    ev = c.execute("SELECT * FROM events WHERE source = 'exposure' AND server_id = 2").fetchall()
    assert {e["kind"] for e in ev} == {"exposure_found"} and len(ev) == 2
    assert all(e["ref"].startswith("/host/exposure/") for e in ev)
    run = exposure.last_run(c, 2)
    assert run["findings"] == 2 and run["requests"] > 0 and run["finished_at"]
    # same again: no new event
    assert _run(s, c, srv, {("shop.example.com", "/.git/HEAD"): (200, b"ref: refs/heads/main\n", {})},
                ports=(3306,))["new"] == 0
    # fixed: both resolved
    out = _run(s, c, srv, {})
    assert out["resolved"] == 2 and exposure.open_findings(c, 2) == []
    assert c.execute("SELECT count(*) FROM events WHERE kind = 'exposure_resolved'").fetchone()[0] == 2


def test_unreachable_site_keeps_its_findings(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c, address="")
    _run(s, c, srv, {("shop.example.com", "/.env"): (200, b"APP_ENV=prod\nDB_PASS=x\n", {})})
    out = _run(s, c, srv, {}, resolver=lambda h: [])
    assert out["resolved"] == 0 and len(exposure.open_findings(c, 2)) == 1


def test_private_server_address_ports_not_checked(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c, address="10.1.2.3")
    out = _run(s, c, srv, {}, ports=(3306,))
    assert not [r for r in exposure.open_findings(c, 2) if r["check_key"].startswith("port:")]
    assert "10.1.2.3" in out["skipped"]


# ---------------------------------------------------------------- scheduling

def test_nightly_once_a_day(tmp_path):
    s, c = make_roles_db(tmp_path)
    spawned = []
    early = dt.datetime(2026, 11, 26, 1, 0, tzinfo=dt.timezone.utc)
    night = dt.datetime(2026, 11, 26, 2, 30, tzinfo=dt.timezone.utc)
    assert not exposure.start_if_due(s, early, spawn=lambda *a: spawned.append(a))
    assert exposure.start_if_due(s, night, spawn=lambda *a: spawned.append(a))
    assert not exposure.start_if_due(s, night + dt.timedelta(hours=3), spawn=lambda *a: spawned.append(a))
    assert len(spawned) == 1 and spawned[0][1:] == (None, "night", None)


def test_run_all_honours_switch(tmp_path):
    s, c = make_roles_db(tmp_path)
    _server(c)
    c.execute("UPDATE servers SET exposure_enabled = 0 WHERE id = 1")
    c.commit()
    out = exposure.run_all(s, transport=transport({}), resolver=lambda h: ["93.184.216.34"],
                           opener=lambda a, p: False, **SEAMS)
    assert [r["server"] for r in out] == ["meridian"]


def test_run_now_rate_limited(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c)
    spawned = []
    now = dt.datetime.now(dt.timezone.utc)
    assert exposure.run_now(s, c, srv, "mm", spawn=lambda *a: spawned.append(a), now=now) == ""
    assert spawned[0][1:] == ([2], "manual", "mm")
    why = exposure.run_now(s, c, srv, "mm", spawn=lambda *a: spawned.append(a), now=now + dt.timedelta(minutes=5))
    assert "30 minutes" in why and len(spawned) == 1
    assert exposure.run_now(s, c, srv, "mm", spawn=lambda *a: spawned.append(a),
                            now=now + dt.timedelta(minutes=31)) == ""
    c.execute("UPDATE servers SET exposure_enabled = 0 WHERE id = 2")
    srv = c.execute("SELECT * FROM servers WHERE id = 2").fetchone()
    assert "off" in exposure.run_now(s, c, srv, "mm", spawn=lambda *a: None, now=now + dt.timedelta(hours=2))


def test_run_server_never_keeps_the_database_locked(tmp_path):
    """A run takes minutes (1 request a second): other writers (log uploads, the watcher) must get in meanwhile."""
    import sqlite3
    s, c = make_roles_db(tmp_path)
    srv = _server(c, domains="shop.example.com\nshop2.example.com")
    seen = []

    def wait():
        other = sqlite3.connect(str(s.db_path), timeout=0.2)
        try:
            other.execute("UPDATE servers SET note = note WHERE id = 1")
            other.commit()
            seen.append("ok")
        except sqlite3.OperationalError as e:
            seen.append(str(e))
        finally:
            other.close()
    exposure.run_server(c, s, srv, transport=transport({("shop.example.com", "/.git/HEAD"): (200, b"ref: x\n", {})}),
                        resolver=lambda h: ["93.184.216.34"], opener=lambda a, p: False,
                        **{**SEAMS, "wait": wait})
    assert seen and set(seen) == {"ok"}


def _check_addrs(by_addr, cdn=None, site="shop.example.com"):
    with exposure.make_client(transport({})) as c:
        return exposure.check_site(site, list(by_addr), c, tls=lambda host, a, wait=None: by_addr[a],
                                   wait=no_wait, cdn=cdn)


def test_no_https_only_when_no_address_answers():
    got, err = _check_addrs({"93.184.216.34": GOOD_TLS, "2606:2800:220:1::1": {**GOOD_TLS, "connect": False}})
    assert err == "" and "https-missing" not in {f["check_key"] for f in got}
    got, _ = _check_addrs({"93.184.216.34": {**GOOD_TLS, "connect": False},
                           "2606:2800:220:1::1": {**GOOD_TLS, "connect": False}})
    assert "https-missing" in {f["check_key"] for f in got}


def test_old_tls_at_the_cdn_is_low():
    old = {**GOOD_TLS, "legacy": ["TLS 1.0", "TLS 1.1"]}
    edge = {"104.21.15.11", "172.67.160.253"}
    got, _ = _check_addrs({"104.21.15.11": old, "172.67.160.253": old}, cdn=lambda a: a in edge)
    f = [x for x in got if x["check_key"] == "tls-legacy"][0]
    assert f["severity"] == "low" and "at the CDN" in f["title"] and "Minimum TLS Version" in f["detail"]
    assert f["evidence"]["cdn"] is True
    # our own address accepts it too: that one is ours to fix
    got, _ = _check_addrs({"104.21.15.11": old, "93.184.216.34": old}, cdn=lambda a: a in edge)
    assert [x["severity"] for x in got if x["check_key"] == "tls-legacy"] == ["medium"]
    # no cdn callable (old callers): as before
    got, _ = _check_addrs({"104.21.15.11": old})
    assert [x["severity"] for x in got if x["check_key"] == "tls-legacy"] == ["medium"]


def test_the_same_fresh_finding_on_many_sites_is_one_event(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c, domains="a.example.com\nb.example.com\nc.example.com")
    old = {**GOOD_TLS, "legacy": ["TLS 1.0"]}
    exposure.run_server(c, s, srv, transport=transport({}), resolver=lambda h: ["93.184.216.34"],
                        opener=lambda a, p: False, **{**SEAMS, "tls": lambda *a, **k: old})
    ev = c.execute("SELECT * FROM events WHERE kind = 'exposure_found' AND server_id = 2").fetchall()
    assert len(ev) == 1 and ev[0]["title"].startswith("3 sites: Old TLS versions accepted")
    assert ev[0]["ref"] == "/host/exposure" and "a.example.com" in ev[0]["detail"]
    assert len(exposure.open_findings(c, 2)) == 3       # the findings themselves stay one per site
