"""Security hotfix F1/F2: X-Real-IP is believed only from SENTINEL_TRUSTED_PROXIES; X-Forwarded-For never."""
import asyncio
import socket

import pytest
from fastapi.testclient import TestClient

from sentinel import clientip
from sentinel.config import Settings
from tests.roles_fixture import PW, roles_app
from tests.test_sentinel import csrf, login

PROXY = "172.18.0.7"          # nginx-proxy on redwood-staging (docker network "nginx-proxy")
OTHER = "172.18.0.99"         # any other container on that network


def last_ip(c, action):
    row = c.execute("SELECT ip FROM audit WHERE action = ? ORDER BY id DESC LIMIT 1", (action,)).fetchone()
    return row["ip"] if row else None


def fake_dns(table, calls=None):
    """getaddrinfo stand-in: name -> list of addresses; anything else raises like a failed lookup."""
    def resolve(name, port, family=0, type=0, *a):
        if calls is not None:
            calls.append(name)
        if name not in table:
            raise socket.gaierror(-2, "Name or service not known")
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))
                for ip in table[name]]
    return resolve


@pytest.fixture
def dns(monkeypatch):
    """The default proxy name resolves to PROXY (no real DNS in tests). Returns the list of looked-up names."""
    calls = []
    monkeypatch.setattr(socket, "getaddrinfo", fake_dns({"proxy-nginx-proxy": [PROXY]}, calls))
    return calls


# ---------- config ----------

def test_default_is_the_nginx_proxy_container(monkeypatch):
    monkeypatch.delenv("SENTINEL_TRUSTED_PROXIES", raising=False)
    assert Settings().trusted_proxies == ("proxy-nginx-proxy",)
    monkeypatch.setenv("SENTINEL_TRUSTED_PROXIES", "")
    assert Settings().trusted_proxies == ()             # set but empty: trust no proxy
    monkeypatch.setenv("SENTINEL_TRUSTED_PROXIES", " 172.18.0.7 , fd00::/64,proxy-nginx-proxy ")
    assert Settings().trusted_proxies == ("172.18.0.7", "fd00::/64", "proxy-nginx-proxy")


@pytest.mark.parametrize("bad", ["1.2.3.4:80", "http://proxy", "a b", "fe80::1%eth0", "-x", "*",
                                 # too wide: would trust the neighbours (the shared docker /16 is the hole)
                                 "0.0.0.0/0", "::/0", "172.18.0.0/16", "172.18.0.0/23", "fd00::/48",
                                 "::ffff:0.0.0.0/96",
                                 # numeric "names": getaddrinfo reads them as addresses (inet_aton)
                                 "127.1", "0x7f000001", "2130706433", "0177.0.0.1", "0x7f.1", "10.0.0.0x1"])
def test_bad_trusted_proxy_entry_stops_startup(monkeypatch, bad):
    monkeypatch.setenv("SENTINEL_TRUSTED_PROXIES", f"proxy-nginx-proxy,{bad}")
    with pytest.raises(ValueError, match="SENTINEL_TRUSTED_PROXIES"):
        Settings()


def test_narrow_networks_and_hex_looking_names_accepted():
    assert clientip.parse_proxies("172.18.0.0/24,fd00::/64,172.18.0.7/32,proxy-nginx-proxy,cafe,deadbeef.lan") == \
        ("172.18.0.0/24", "fd00::/64", "172.18.0.7/32", "proxy-nginx-proxy", "cafe", "deadbeef.lan")


# ---------- through the app: audit rows and the per-IP limiter ----------

def test_header_ignored_from_untrusted_peer(tmp_path, dns):
    app, s, c = roles_app(tmp_path)          # default: proxy-nginx-proxy -> 172.18.0.7
    tc = TestClient(app, client=(OTHER, 4000),
                    headers={"X-Real-IP": "66.77.77.30", "X-Forwarded-For": "66.77.77.30"})
    login(tc, "dd", PW)
    assert last_ip(c, "login") == OTHER
    assert dns                                 # the name was looked up, and the peer did not match it


def test_real_ip_from_trusted_proxy_by_name(tmp_path, dns):
    app, s, c = roles_app(tmp_path)
    tc = TestClient(app, client=(PROXY, 4000), headers={"X-Real-IP": "203.0.113.7"})
    login(tc, "dd", PW)
    assert last_ip(c, "login") == "203.0.113.7"
    assert set(dns) == {"proxy-nginx-proxy"} and len(dns) == 1      # cached: one lookup for the whole login


def test_real_ip_from_trusted_proxy_by_cidr(tmp_path):
    app, s, c = roles_app(tmp_path, trusted_proxies=("172.18.0.0/30", "172.18.0.7"))
    tc = TestClient(app, client=(PROXY, 4000), headers={"X-Real-IP": "203.0.113.7"})
    login(tc, "dd", PW)
    assert last_ip(c, "login") == "203.0.113.7"


def test_forwarded_for_never_used(tmp_path):
    """Even from the trusted proxy: nginx-proxy only appends to X-Forwarded-For, its first value is the client's."""
    app, s, c = roles_app(tmp_path, trusted_proxies=(PROXY,))
    tc = TestClient(app, client=(PROXY, 4000), headers={"X-Forwarded-For": "66.77.77.30, 1.2.3.4"})
    page = tc.get("/login").text
    r = tc.post("/login", data={"username": "dd", "password": "wrong", "csrf": csrf(page)})
    assert r.status_code == 401
    assert last_ip(c, "login failed") == PROXY


def test_no_trusted_proxies_means_peer_only(tmp_path):
    app, s, c = roles_app(tmp_path, trusted_proxies=())
    tc = TestClient(app, client=(PROXY, 4000), headers={"X-Real-IP": "203.0.113.7"})
    login(tc, "dd", PW)
    assert last_ip(c, "login") == PROXY


def test_probe_401_limiter_keys_on_the_real_client(tmp_path):
    """One 'probe token refused' row per IP per hour: a spoofed X-Real-IP from another container must not
    give it a fresh key (and a fresh audit row) per request; through the proxy each client has its own."""
    app, s, c = roles_app(tmp_path, trusted_proxies=(PROXY,))
    for i in range(3):
        r = TestClient(app, client=(OTHER, 4000), headers={"X-Real-IP": f"198.51.100.{i}"}).get(
            "/api/probe/v1/hello", headers={"Authorization": "Bearer nope"})
        assert r.status_code == 401
    rows = c.execute("SELECT ip FROM audit WHERE action = 'probe token refused'").fetchall()
    assert [r["ip"] for r in rows] == [OTHER]
    keys = {r["k"] for r in c.execute("SELECT k FROM kv WHERE k LIKE 'probe\\_401:%' ESCAPE '\\'")}
    assert keys == {f"probe_401:{OTHER}"}

    for i in range(2):
        TestClient(app, client=(PROXY, 4000), headers={"X-Real-IP": f"203.0.113.{i}"}).get(
            "/api/probe/v1/hello", headers={"Authorization": "Bearer nope"})
    rows = c.execute("SELECT ip FROM audit WHERE action = 'probe token refused' ORDER BY id").fetchall()
    assert [r["ip"] for r in rows] == [OTHER, "203.0.113.0", "203.0.113.1"]


def test_client_ip_middleware_is_outermost(tmp_path):
    """Every other middleware (sessions, CSRF, logging, ...) and every route must see the real client."""
    app, s, c = roles_app(tmp_path)
    assert app.user_middleware[0].cls is clientip.ClientIPMiddleware
    # walk the built stack: only framework layers (ServerErrorMiddleware, FastAPI telemetry) may come first
    layer, outer = app.build_middleware_stack(), []
    while not isinstance(layer, clientip.ClientIPMiddleware):
        outer.append(type(layer).__module__)
        layer = layer.app
    assert outer and all(m.startswith(("starlette.", "fastapi.")) for m in outer), outer


def test_local_dev_testclient_peer_still_works(tmp_path):
    app, s, c = roles_app(tmp_path)
    tc = TestClient(app, headers={"X-Real-IP": "66.77.77.30"})       # peer "testclient": not an IP, never trusted
    login(tc, "dd", PW)
    assert last_ip(c, "login") == "testclient"


# ---------- the middleware alone ----------

def run(proxies, client=(PROXY, 4000), headers=(), type_="http", scheme="http"):
    """Push one request through ClientIPMiddleware; return the scope the app saw."""
    seen = {}

    async def app(scope, receive, send):
        seen.update(scope)
    scope = {"type": type_, "client": client, "scheme": scheme,
             "headers": [(k.lower().encode(), v.encode()) for k, v in headers]}
    mw = clientip.ClientIPMiddleware(app, proxies if isinstance(proxies, clientip.TrustedProxies)
                                     else clientip.TrustedProxies(proxies))
    asyncio.run(mw(scope, None, None))
    return seen


@pytest.mark.parametrize("value", ["evil", "1.2.3.4, 5.6.7.8", "1.2.3.4:80", "fe80::1%eth0", "", " ", "x" * 60])
def test_bad_real_ip_keeps_peer(value):
    assert run((PROXY,), headers=[("X-Real-IP", value)])["client"] == (PROXY, 4000)


def test_repeated_real_ip_header_is_ignored():
    seen = run((PROXY,), headers=[("X-Real-IP", "203.0.113.7"), ("X-Real-IP", "66.77.77.30")])
    assert seen["client"] == (PROXY, 4000)


def test_ipv6_and_ipv4_mapped():
    # a dual-stack listener reports an IPv4 proxy as ::ffff:a.b.c.d: still the proxy
    assert run((PROXY,), client=(f"::ffff:{PROXY}", 1), headers=[("X-Real-IP", "203.0.113.7")])["client"] == \
        ("203.0.113.7", 1)
    # an IPv6 proxy network; the client address is canonical (lower case, mapped -> v4)
    assert run(("fd00:18::/64",), client=("fd00:18::7", 1), headers=[("X-Real-IP", "2001:DB8::0:1")])["client"] == \
        ("2001:db8::1", 1)
    assert run(("fd00:18::/64",), client=("fd00:18::7", 1), headers=[("X-Real-IP", "::ffff:203.0.113.7")])["client"] \
        == ("203.0.113.7", 1)
    # an IPv4-mapped entry in the setting means the IPv4 address
    assert run(("::ffff:172.18.0.7",), headers=[("X-Real-IP", "203.0.113.7")])["client"] == ("203.0.113.7", 4000)
    # an untrusted IPv6 peer: header ignored
    assert run(("fd00:18::/64",), client=("fd00:19::7", 1), headers=[("X-Real-IP", "203.0.113.7")])["client"] == \
        ("fd00:19::7", 1)
    # a mapped untrusted peer is still untrusted (and stored canonical)
    assert run((PROXY,), client=("::ffff:172.18.0.99", 1), headers=[("X-Real-IP", "203.0.113.7")])["client"] == \
        (OTHER, 1)


def test_missing_scope_client():
    seen = run((PROXY,), client=None, headers=[("X-Real-IP", "203.0.113.7")])
    assert seen["client"] is None
    assert all(k != b"x-real-ip" for k, _ in seen["headers"])


def test_forwarded_proto_sets_scheme_only_from_the_proxy():
    h = [("X-Real-IP", "203.0.113.7"), ("X-Forwarded-Proto", "https")]
    assert run((PROXY,), headers=h)["scheme"] == "https"
    assert run((PROXY,), client=(OTHER, 1), headers=h)["scheme"] == "http"
    assert run((PROXY,), headers=[h[0], ("X-Forwarded-Proto", "gopher")])["scheme"] == "http"
    assert run((PROXY,), headers=h, type_="websocket", scheme="ws")["scheme"] == "wss"


def test_forwarded_proto_without_real_ip_is_ignored():
    """nginx-proxy always sends X-Real-IP; a request without it did not come through the proxy."""
    assert run((PROXY,), headers=[("X-Forwarded-Proto", "https")])["scheme"] == "http"


def test_proxy_headers_never_reach_the_app():
    h = [("X-Real-IP", "203.0.113.7"), ("X-Forwarded-For", "1.2.3.4"), ("X-Forwarded-Proto", "https"),
         ("Forwarded", "for=1.2.3.4"), ("X-Forwarded-Host", "evil"), ("X-Forwarded-Port", "443"),
         ("X-Forwarded-Ssl", "on"), ("X-Original-URI", "/admin"), ("User-Agent", "ua")]
    for client in ((PROXY, 1), (OTHER, 1)):
        assert run((PROXY,), client=client, headers=h)["headers"] == [(b"user-agent", b"ua")]


def test_proxy_name_resolved_and_cached():
    calls, now = [], [100.0]
    proxies = clientip.TrustedProxies(("proxy-nginx-proxy",), resolve=fake_dns({"proxy-nginx-proxy": [PROXY]}, calls),
                                      ttl=60, clock=lambda: now[0])
    h = [("X-Real-IP", "203.0.113.7")]
    assert run(proxies, headers=h)["client"][0] == "203.0.113.7"
    assert run(proxies, headers=h)["client"][0] == "203.0.113.7"
    assert len(calls) == 1
    now[0] += 61
    assert run(proxies, headers=h)["client"][0] == "203.0.113.7"
    assert len(calls) == 2


def test_proxy_restarted_with_a_new_address():
    """docker gives nginx-proxy a new IP after a restart: the old one stops being trusted after the TTL,
    the new one is picked up after MISS_RETRY seconds (a miss re-resolves, rate limited)."""
    table, calls, now = {"proxy-nginx-proxy": [PROXY]}, [], [100.0]
    proxies = clientip.TrustedProxies(("proxy-nginx-proxy",), resolve=fake_dns(table, calls), clock=lambda: now[0])
    h = [("X-Real-IP", "203.0.113.7")]
    assert run(proxies, headers=h)["client"][0] == "203.0.113.7"
    table["proxy-nginx-proxy"] = ["172.18.0.20"]
    now[0] += 1
    assert run(proxies, client=("172.18.0.20", 1), headers=h)["client"][0] == "172.18.0.20"   # within MISS_RETRY
    assert len(calls) == 1
    now[0] += clientip.MISS_RETRY
    assert run(proxies, client=("172.18.0.20", 1), headers=h)["client"][0] == "203.0.113.7"
    assert len(calls) == 2
    assert run(proxies, client=(PROXY, 1), headers=h)["client"][0] == PROXY               # the old IP: no longer
    # an untrusted container hammering with X-Real-IP causes at most one lookup per MISS_RETRY seconds
    for _ in range(20):
        run(proxies, client=(OTHER, 1), headers=h)
    assert len(calls) == 2


def test_resolver_error_trusts_nothing(caplog):
    proxies = clientip.TrustedProxies(("proxy-nginx-proxy",), resolve=fake_dns({}))
    with caplog.at_level("WARNING", logger="sentinel.clientip"):
        for _ in range(3):
            assert run(proxies, headers=[("X-Real-IP", "203.0.113.7")])["client"] == (PROXY, 4000)
    assert sum("lookup failed" in r.message for r in caplog.records) == 1       # logged once a minute, not per request


def test_failed_lookup_keeps_last_good_answer_for_one_ttl(caplog):
    """A DNS hiccup must not turn every login into the proxy IP at once; a dead name stops being trusted."""
    table, calls, now = {"proxy-nginx-proxy": [PROXY]}, [], [100.0]
    proxies = clientip.TrustedProxies(("proxy-nginx-proxy",), resolve=fake_dns(table, calls), ttl=60,
                                      clock=lambda: now[0])
    h = [("X-Real-IP", "203.0.113.7")]
    assert run(proxies, headers=h)["client"][0] == "203.0.113.7"
    del table["proxy-nginx-proxy"]                 # docker DNS stops answering
    with caplog.at_level("WARNING", logger="sentinel.clientip"):
        now[0] += 61                               # stale: the lookup fails, the last good answer is kept
        assert run(proxies, headers=h)["client"][0] == "203.0.113.7"
        now[0] += 58                               # 119 s after the good lookup: still kept
        assert run(proxies, headers=h)["client"][0] == "203.0.113.7"
        now[0] += 2                                # 121 s: one ttl past its expiry -> trusts nothing
        assert run(proxies, headers=h)["client"][0] == PROXY
    assert len(calls) == 3
    assert any("lookup failed" in r.message for r in caplog.records)
    table["proxy-nginx-proxy"] = [PROXY]           # DNS back: trusted again after the next lookup
    now[0] += 61
    assert run(proxies, headers=h)["client"][0] == "203.0.113.7"


def test_name_resolving_to_a_public_address_is_not_trusted(caplog):
    """A docker name that leaks to the upstream resolvers (search domain, typo) must never trust the internet."""
    proxies = clientip.TrustedProxies(("proxy-nginx-proxy",),
                                      resolve=fake_dns({"proxy-nginx-proxy": ["93.184.216.34", PROXY]}))
    h = [("X-Real-IP", "203.0.113.7")]
    with caplog.at_level("WARNING", logger="sentinel.clientip"):
        assert run(proxies, client=("93.184.216.34", 1), headers=h)["client"] == ("93.184.216.34", 1)
        assert run(proxies, headers=h)["client"][0] == "203.0.113.7"         # the private answer still counts
    assert sum("resolves to public 93.184.216.34" in r.message for r in caplog.records) == 1


def test_fixed_entries_never_wait_for_dns():
    calls = []
    proxies = clientip.TrustedProxies((PROXY, "proxy-nginx-proxy"), resolve=fake_dns({}, calls))
    assert run(proxies, headers=[("X-Real-IP", "203.0.113.7")])["client"][0] == "203.0.113.7"
    assert calls == []


def test_slow_resolver_uses_one_dns_thread_and_never_the_default_pool():
    """I1: a hanging docker DNS must not take the worker threads the sync endpoints run in. Every lookup runs
    behind one dedicated limiter: one thread at most, and anyio's default pool keeps all its tokens."""
    import threading

    import anyio
    from anyio import to_thread

    entered, release, lock = threading.Event(), threading.Event(), threading.Lock()
    active, peak, calls = [0], [0], []

    def slow(name, *a):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
            calls.append(name)
        entered.set()
        release.wait(10)
        with lock:
            active[0] -= 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PROXY, 0))]

    proxies = clientip.TrustedProxies(("proxy-nginx-proxy",), resolve=slow)
    seen = []

    async def app(scope, receive, send):
        seen.append(scope["client"][0])

    mw = clientip.ClientIPMiddleware(app, proxies)

    async def one(peer):
        await mw({"type": "http", "client": (peer, 1), "scheme": "http",
                  "headers": [(b"x-real-ip", b"203.0.113.7")]}, None, None)

    async def main():
        default = to_thread.current_default_thread_limiter()
        async with anyio.create_task_group() as tg:
            for i in range(30):                              # proxy and other containers, all at once
                tg.start_soon(one, PROXY if i % 2 else f"172.18.0.{100 + i}")
            with anyio.fail_after(5):
                while not entered.is_set():
                    await anyio.sleep(0.01)
            await anyio.sleep(0.1)                           # let every request queue up behind the lookup
            assert active[0] == 1
            assert default.borrowed_tokens == 0              # no default-pool thread held by DNS
            assert await to_thread.run_sync(lambda: "sync endpoint") == "sync endpoint"
            release.set()

    anyio.run(main)
    assert peak[0] == 1
    assert len(calls) == 1                                   # the queued requests reuse the fresh answer
    assert sorted(seen).count("203.0.113.7") == 15 and len(seen) == 30


def test_no_lookup_without_the_header():
    calls = []
    proxies = clientip.TrustedProxies(("proxy-nginx-proxy",), resolve=fake_dns({"proxy-nginx-proxy": [PROXY]}, calls))
    assert run(proxies, client=(OTHER, 1))["client"] == (OTHER, 1)
    assert calls == []          # healthchecks and direct calls without X-Real-IP never touch DNS


# ---------- uvicorn ----------

def test_serve_disables_uvicorn_proxy_headers(tmp_path, monkeypatch):
    import uvicorn

    from sentinel import ai, watch
    from sentinel.__main__ import main
    got = {}
    monkeypatch.setenv("SENTINEL_SECRET_KEY", "k" * 40)
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "s.db"))
    monkeypatch.setattr(watch, "start", lambda settings: None)
    monkeypatch.setattr(ai, "start", lambda settings: None)
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: got.update(kw))
    main(["serve", "--host", "127.0.0.1", "--port", "8090"])
    assert got["proxy_headers"] is False
    assert "forwarded_allow_ips" not in got
