import ipaddress
import os
import socket
import sqlite3

import argon2
import jinja2

# The CI runner (self-hosted, docker) starts with umask 000, so files the tests create are
# group/world writable and the probe/audit code rightly flags them. Production hosts use 022.
os.umask(0o022)
# next6 plan 03: no test may reach an outside service; a test that wants the check passes pwned=True itself
# The code ships with no office/staging addresses (empty defaults); the tests want the values they were written
# for. Set before sentinel.servers is imported: PROTECTED_IPS is read once, at import.
os.environ.setdefault("SENTINEL_TRUSTED_NETS", "66.77.77.30/32=Redwood VPN")
os.environ.setdefault("SENTINEL_PROTECTED_IPS", "66.77.77.30,11.22.33.44")
os.environ.setdefault("SENTINEL_LOCAL_ADDRESS", "11.22.33.44")      # address of server 1 in a fresh test DB
os.environ.setdefault("SENTINEL_PWNED", "off")
os.environ.setdefault("SENTINEL_CT", "off")
os.environ.setdefault("SENTINEL_CLOUDFLARE", "off")     # Cloudflare plan: tests pass cloudflare=True themselves

# No test reaches the internet (2026-12-01: `sync` in tests fetched the real feeds and the GeoIP file, minutes per
# test, and the result hung on the network). Name lookups other than localhost fail at once, and so does a connect
# to an address that is not loopback; code under test sees the same error as on a host without network.
# Subprocesses (the probe CLI) are not covered: they get no outside URL in the tests.
_LOCAL_NAMES = {"localhost", "testserver", "testclient"}
_getaddrinfo = socket.getaddrinfo
_connect = socket.socket.connect
_connect_ex = socket.socket.connect_ex


def _local(host) -> bool:
    if host is None or host in _LOCAL_NAMES:
        return True
    try:
        ip = ipaddress.ip_address(host.decode() if isinstance(host, bytes) else str(host).split("%")[0])
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


def _guarded_getaddrinfo(host, *a, **kw):
    if not _local(host):
        raise socket.gaierror(socket.EAI_NONAME, f"tests: no outside network ({host})")
    return _getaddrinfo(host, *a, **kw)


def _outside(sock, address) -> bool:
    return sock.family in (socket.AF_INET, socket.AF_INET6) and not _local(address[0])


def _guarded_connect(self, address):
    if _outside(self, address):
        raise ConnectionRefusedError(f"tests: no outside network ({address[0]})")
    return _connect(self, address)


def _guarded_connect_ex(self, address):
    if _outside(self, address):
        return 111      # ECONNREFUSED
    return _connect_ex(self, address)


socket.getaddrinfo = _guarded_getaddrinfo
socket.socket.connect = _guarded_connect
socket.socket.connect_ex = _guarded_connect_ex

# Test databases are thrown away: no fsync per commit. The CI runner's disk makes every SQLite commit wait for
# the RAID (pipelines of 1h50m on 2026-11-30); a crash-safe journal buys nothing in a temp dir.
_sqlite_connect = sqlite3.connect


def _fast_connect(*a, **kw):
    conn = _sqlite_connect(*a, **kw)
    conn.execute("PRAGMA synchronous = OFF")
    return conn


sqlite3.connect = _fast_connect

# Every test makes its own app, so every test compiled every template again (a sixth of a test's CPU): keep the
# compiled code for the whole test process. The key holds the template's file and source checksum.
class _MemoryBytecodeCache(jinja2.BytecodeCache):
    def __init__(self):
        self.code = {}

    def load_bytecode(self, bucket):
        if (code := self.code.get(bucket.key)) is not None:
            bucket.bytecode_from_string(code)

    def dump_bytecode(self, bucket):
        self.code[bucket.key] = bucket.bytecode_to_string()


_BYTECODE = _MemoryBytecodeCache()
_env_init = jinja2.Environment.__init__


def _env_with_cache(self, *a, **kw):
    _env_init(self, *a, **kw)
    if self.bytecode_cache is None:
        self.bytecode_cache = _BYTECODE


jinja2.Environment.__init__ = _env_with_cache

# Argon2 with the production cost takes 40 ms a hash and a third of a web test's CPU went into it (users made per
# test, every login). Tests need a real Argon2 hash, not a slow one.
from sentinel import auth  # noqa: E402

auth._ph = argon2.PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
auth._DUMMY_HASH = auth._ph.hash("sentinel-dummy-password")
