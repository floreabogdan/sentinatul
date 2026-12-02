"""Who the client is: the TCP peer, unless the peer is a trusted reverse proxy (nginx-proxy) that names it.

Sentinel runs in the shared docker network "nginx-proxy" with many other containers. Any of them can call
http://sentinel:8090 directly and send any header, so a header is believed only when the TCP peer
(scope["client"]) is one of SENTINEL_TRUSTED_PROXIES. nginx-proxy OVERWRITES X-Real-IP with $remote_addr,
so from it that header is the real client. X-Forwarded-For is never read: nginx-proxy only appends to it,
so its first value is whatever the client wrote.

ClientIPMiddleware is the only code that reads these headers. It rewrites scope["client"] in place, so
request.client.host (web.client_ip) and uvicorn's access log both show the real client. uvicorn itself runs
with proxy_headers=False, so scope["client"] is the TCP peer when the middleware sees it.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
from typing import Callable, Iterable

import anyio
from anyio import to_thread

log = logging.getLogger("sentinel.clientip")

DEFAULT_PROXIES = "proxy-nginx-proxy"      # the nginx-proxy container on redwood-staging (docker DNS name)
TTL = 60              # seconds a resolved proxy name is believed
MISS_RETRY = 5        # an untrusted peer that sends X-Real-IP re-resolves the names at most this often
LOG_EVERY = 60        # a failing lookup is logged at most once a minute
MIN_PREFIX = {4: 24, 6: 64}     # a wider trusted network would trust neighbours (the shared docker /16 is the hole)
_HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,252}$")
_NUMERIC_LABEL = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$", re.IGNORECASE)
# Every header nginx-proxy sets about the original request is removed after this middleware, so no later code
# can read one and the app sees the same headers with or without the proxy.
_DROP = {b"x-real-ip", b"x-forwarded-for", b"x-forwarded-proto", b"x-forwarded-host", b"x-forwarded-port",
         b"x-forwarded-ssl", b"x-original-uri", b"forwarded"}

Net = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_proxies(raw: str) -> tuple[str, ...]:
    """SENTINEL_TRUSTED_PROXIES: comma list of IPs, CIDRs or docker DNS names. Empty = trust nobody.
    A bad entry raises ValueError (the app does not start with a typo in its security config):
    networks wider than /24 (IPv4) or /64 (IPv6), and numeric "names" like 127.1 or 0x7f000001
    (getaddrinfo turns those into addresses through inet_aton)."""
    out = []
    for item in (p.strip() for p in raw.split(",")):
        if not item:
            continue
        net = _network(item)
        if net is not None:
            if net.prefixlen < MIN_PREFIX[net.version]:
                raise ValueError(f"SENTINEL_TRUSTED_PROXIES: {item!r} is too wide (at most "
                                 f"/{MIN_PREFIX[net.version]}); name the proxy instead")
        elif not _HOSTNAME.match(item) or _numeric(item):
            raise ValueError(f"SENTINEL_TRUSTED_PROXIES: bad entry {item!r} (expected an IP, a CIDR or a host name)")
        out.append(item)
    return tuple(out)


def _numeric(name: str) -> bool:
    """127.1, 0177.0.0.1, 0x7f000001, 2130706433: digits/hex only, read as an address by inet_aton."""
    if all(_NUMERIC_LABEL.match(label) for label in name.rstrip(".").split(".")):
        return True
    try:
        socket.inet_aton(name)
        return True
    except OSError:
        return False


def _network(item: str) -> Net | None:
    if "%" in item:
        return None
    try:
        net = ipaddress.ip_network(item, strict=False)
    except ValueError:
        return None
    mapped = getattr(net.network_address, "ipv4_mapped", None)
    if mapped is not None and net.prefixlen >= 96:        # ::ffff:172.18.0.7 means 172.18.0.7
        return ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}", strict=False)
    return net


class TrustedProxies:
    """The set of peers whose X-Real-IP is believed: fixed IPs/CIDRs plus host names resolved with
    getaddrinfo (docker DNS) and cached for `ttl` seconds.

    A failed lookup keeps the last good answer for at most one more ttl, then trusts nothing for that name.
    A resolved address that is not private (not on a docker network) is never trusted."""

    def __init__(self, entries: Iterable[str], resolve: Callable | None = None, ttl: float = TTL,
                 clock: Callable[[], float] = time.monotonic):
        self.nets: list[Net] = []
        self.names: list[str] = []
        for item in entries:
            net = _network(item)
            if net is not None:
                self.nets.append(net)
            else:
                self.names.append(item)
        self._resolve, self._ttl, self._clock = resolve, ttl, clock
        self._resolved: dict[str, frozenset] = {}
        self._good_at: dict[str, float] = {}      # per name: when its last successful lookup happened
        self._at: float | None = None             # when the names were last resolved (None: never)
        self._logged: dict[str, float] = {}
        self._lock = threading.Lock()
        # One worker thread for DNS, outside anyio's default pool: requests that wait for a lookup wait in the
        # event loop, and a slow resolver never holds the threads the sync endpoints need.
        self._dns_limiter = anyio.CapacityLimiter(1)

    def stale(self, miss: bool = False) -> bool:
        """The names need a lookup: never resolved, older than ttl, or (after a miss) older than MISS_RETRY."""
        if not self.names:
            return False
        if self._at is None:
            return True
        age = self._clock() - self._at
        return age >= self._ttl or (miss and age >= MISS_RETRY)

    def refresh(self, miss: bool = False) -> None:
        """Resolve every name again (blocking: call it from a worker thread in async code)."""
        with self._lock:
            if not self.stale(miss):          # another thread just did it
                return
            for name in self.names:
                addrs = self._lookup(name)
                now = self._clock()
                if addrs is None:             # the lookup failed: keep the last good answer for one more ttl
                    good_at = self._good_at.get(name)
                    if good_at is not None and now - good_at < 2 * self._ttl:
                        continue
                    addrs = frozenset()
                else:
                    self._good_at[name] = now
                if addrs != self._resolved.get(name):
                    log.info("trusted proxy %s -> %s", name, ", ".join(sorted(map(str, addrs))) or "(nothing)")
                self._resolved[name] = addrs
            self._at = self._clock()

    def _lookup(self, name: str) -> frozenset | None:
        """The private addresses of `name`; None when the lookup fails."""
        try:
            infos = (self._resolve or socket.getaddrinfo)(name, None, 0, socket.SOCK_STREAM)
        except Exception as e:        # fail closed: an unknown proxy address trusts nobody
            self._warn(name, f"trusted proxy {name}: lookup failed ({e}); the last good answer is kept for at most "
                             f"{self._ttl:g} s, after that its X-Real-IP is ignored")
            return None
        found = {a for a in (_address(i[4][0]) for i in infos) if a is not None}
        public = sorted(str(a) for a in found if not a.is_private)
        if public:        # not a container: the name leaked to the upstream resolvers or their search domains
            self._warn(name, f"trusted proxy {name} resolves to public {', '.join(public)}; not trusted")
        return frozenset(a for a in found if a.is_private)

    def _warn(self, name: str, msg: str) -> None:
        now = self._clock()
        if now - self._logged.get(name, -LOG_EVERY) >= LOG_EVERY:
            self._logged[name] = now
            log.warning("%s", msg)

    def _static(self, addr) -> bool:
        return any(addr in net for net in self.nets)

    def is_trusted(self, peer: str) -> bool:
        """`peer` (a canonical IP) is a trusted proxy, per the cache. Never resolves (see refresh)."""
        addr = _address(peer)
        if addr is None:
            return False
        return self._static(addr) or any(addr in addrs for addrs in self._resolved.values())

    async def trusts(self, peer: str) -> bool:
        """is_trusted, resolving the names first (in the DNS thread) when the cache is stale."""
        addr = _address(peer)
        if addr is None:
            return False
        if self._static(addr):            # fixed IPs/CIDRs never wait for DNS
            return True
        if self.stale():
            await to_thread.run_sync(self.refresh, limiter=self._dns_limiter)
        if self.is_trusted(peer):
            return True
        if self.stale(miss=True):         # the proxy may have restarted with a new address
            await to_thread.run_sync(self.refresh, True, limiter=self._dns_limiter)
            return self.is_trusted(peer)
        return False


def parse_ip(raw: str) -> str | None:
    """The canonical form of one IP address, or None. Same rules as ipdossier.parse (kept here so this
    module imports nothing from sentinel): no zone ids, no ports, no lists, ::ffff:1.2.3.4 is 1.2.3.4."""
    raw = str(raw or "").strip()
    if "%" in raw or len(raw) > 45:
        return None
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return None
    return str(getattr(addr, "ipv4_mapped", None) or addr)


def _address(raw: str):
    ip = parse_ip(raw)
    return ipaddress.ip_address(ip) if ip else None


def _single(headers: list, name: bytes) -> str | None:
    """The value of a header sent exactly once; None when it is missing or repeated (ambiguous)."""
    values = [v for k, v in headers if k.lower() == name]
    if len(values) != 1:
        return None
    try:
        return values[0].decode("latin-1").strip()
    except Exception:
        return None


class ClientIPMiddleware:
    """Pure ASGI. Sets scope["client"] to the X-Real-IP of a trusted proxy (and scope["scheme"] from its
    X-Forwarded-Proto); every other request keeps the TCP peer. Then strips the proxy headers."""

    def __init__(self, app, proxies: TrustedProxies):
        self.app = app
        self.proxies = proxies

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            await self._rewrite(scope)
        await self.app(scope, receive, send)

    async def _rewrite(self, scope) -> None:
        headers = list(scope.get("headers") or [])
        client = scope.get("client")
        peer = parse_ip(client[0]) if client else None
        if peer is not None and peer != client[0]:
            client = scope["client"] = (peer, client[1])      # ::ffff:1.2.3.4 -> 1.2.3.4
        real = _single(headers, b"x-real-ip")
        if peer is not None and real is not None and await self.proxies.trusts(peer):
            ip = parse_ip(real)
            if ip is not None:
                scope["client"] = (ip, client[1])
            else:
                log.warning("trusted proxy %s sent an unusable X-Real-IP %r; using the peer", peer, real[:64])
            # The scheme is CLIENT-CONTROLLED even from the proxy: nginx-proxy passes the client's own
            # X-Forwarded-Proto through. It only makes redirect URLs look right; never base a security decision
            # on request.url.scheme (cookie Secure comes from SENTINEL_COOKIE_SECURE, links from base_url).
            proto = (_single(headers, b"x-forwarded-proto") or "").lower()
            if proto in ("http", "https"):
                scope["scheme"] = proto if scope["type"] == "http" else {"http": "ws", "https": "wss"}[proto]
        if any(k.lower() in _DROP for k, _ in headers):
            scope["headers"] = [(k, v) for k, v in headers if k.lower() not in _DROP]
