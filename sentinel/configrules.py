"""Config rules (design §13): fixed rule table, each rule cites a vendor page in SOURCES; values come from the rule,
never from free text."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from . import configfacts, projecthub
from .configfacts import ALLOWED_KEYS, RUNTIMES

MIB, GIB = 1 << 20, 1 << 30
SEVERITIES = ("high", "medium", "low", "info")
WHY_MAX = 200
RE_SIZE = re.compile(r"^\s*(-?[0-9]{1,15})\s*([kmgt]?)(b?)\s*$", re.I)
UNITS = {"": 0, "k": 1, "m": 2, "g": 3, "t": 4}
RE_NUM = re.compile(r"^\s*-?[0-9]{1,15}\s*$")
FLAG_ON = ("on", "1", "true", "yes", "stdout", "stderr")
FLAG_OFF = ("off", "0", "false", "no", "none", "")


@dataclass(frozen=True)
class Rule:
    id: str                 # "<group>.<name>", unique
    runtime: str            # one of configfacts.RUNTIMES or "container"
    key: str                # in configfacts.ALLOWED_KEYS[runtime]
    kinds: tuple            # project kinds the rule applies to; () = every kind
    envs: tuple             # environments; () = every environment
    ok: Callable            # ok(value: str | None, ctx: dict) -> bool | None (None = unknown)
    recommend: Callable     # recommend(ctx: dict) -> str (the value shown and put in the snippet)
    why: str                # one sentence, ≤ 200 chars, says what the vendor page says
    severity: str           # in SEVERITIES
    source: str             # key of SOURCES
    when: Callable = None   # when(ctx) -> bool; False = rule not listed (D-e)


def size(v: str | None, redis: bool = False) -> int | None:
    """Bytes of a size text ("128M", "2gb", "-1"); redis: "1k" = 1000, "1kb" = 1024."""
    if not isinstance(v, str):
        return None
    m = RE_SIZE.match(v)
    if not m:
        return None
    n, unit, b = int(m.group(1)), m.group(2).lower(), m.group(3)
    base = 1000 if redis and unit and not b else 1024
    return n * base ** UNITS[unit]


def flag(v: str | None) -> bool | None:
    if not isinstance(v, str):
        return None
    v = v.strip().lower()
    if v in FLAG_ON:
        return True
    if v in FLAG_OFF:
        return False
    return None


def human(n: int) -> str:
    return f"{n // GIB}G" if n % GIB == 0 else f"{n // MIB}M"


def num(v: str | None) -> int | None:
    """A plain integer text as int, else None."""
    return int(v) if isinstance(v, str) and RE_NUM.match(v) else None


SOURCES: dict[str, str] = {
    "php_errors": "https://www.php.net/manual/en/errorfunc.configuration.php",
    "php_hiding": "https://www.php.net/manual/en/security.hiding.php",
    "php_core": "https://www.php.net/manual/en/ini.core.php",
    "php_opcache": "https://www.php.net/manual/en/opcache.configuration.php",
    "php_fpm": "https://www.php.net/manual/en/install.fpm.configuration.php",
    "adobe_php": "https://experienceleague.adobe.com/en/docs/commerce-operations/installation-guide/prerequisites/"
                 "php-settings",
    "adobe_sw": "https://experienceleague.adobe.com/en/docs/commerce-operations/performance-best-practices/software",
    "symfony": "https://symfony.com/doc/current/performance.html",
    "docker_res": "https://docs.docker.com/engine/containers/resource_constraints/",
    "mysql_innodb": "https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/innodb-parameters.html",
    "mysql_dedicated": "https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/innodb-dedicated-server.html",
    "mysql_memory": "https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/memory-use.html",
    "mysql_vars": "https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/server-system-variables.html",
    "mysql_slow": "https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/slow-query-log.html",
    "mysql_dns": "https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/host-cache.html",
    "mysql_local": "https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/load-data-local-security.html",
    "mariadb_vars": "https://mariadb.com/docs/server/server-management/variables-and-modes/server-system-variables",
    "redis_admin": "https://redis.io/docs/latest/operate/oss_and_stack/management/admin/",
    "redis_evict": "https://redis.io/docs/latest/develop/reference/eviction/",
    "redis_persist": "https://redis.io/docs/latest/operate/oss_and_stack/management/persistence/",
    "redis_security": "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
    "redis_conf": "https://raw.githubusercontent.com/redis/redis/7.2/redis.conf",
    "cm_redis": "https://github.com/colinmollenhour/Cm_Cache_Backend_Redis/blob/master/README.md",
    "nginx_http": "https://nginx.org/en/docs/http/ngx_http_core_module.html",
    "nginx_core": "https://nginx.org/en/docs/ngx_core_module.html",
    "nginx_gzip": "https://docs.nginx.com/nginx/admin-guide/web-server/compression/",
    "opensearch_heap": "https://docs.opensearch.org/latest/install-and-configure/install-opensearch/index/",
    "node_env": "https://nodejs.org/en/learn/getting-started/nodejs-the-difference-between-development-and-"
                "production",
    "node_cli": "https://nodejs.org/api/cli.html",
}

_MYSQL_DEFAULTS = {"innodb_buffer_pool_size": "134217728", "max_connections": "151",
                   "innodb_flush_log_at_trx_commit": "1", "slow_query_log": "OFF", "long_query_time": "10",
                   "local_infile": "OFF", "skip_name_resolve": "OFF", "tmp_table_size": "16777216",
                   "max_heap_table_size": "16777216"}
DEFAULTS: dict[str, dict[str, str]] = {
    # php_core, php_errors, php_opcache
    "php": {"memory_limit": "128M", "max_execution_time": "30", "max_input_vars": "1000", "upload_max_filesize": "2M",
            "post_max_size": "8M", "display_errors": "1", "expose_php": "1", "allow_url_fopen": "1",
            "realpath_cache_size": "4M", "realpath_cache_ttl": "120", "session.save_handler": "files",
            "session.gc_maxlifetime": "1440", "opcache.enable": "1", "opcache.memory_consumption": "128",
            "opcache.interned_strings_buffer": "8", "opcache.max_accelerated_files": "10000",
            "opcache.validate_timestamps": "1", "opcache.revalidate_freq": "2", "opcache.save_comments": "1",
            "opcache.jit": "disable", "opcache.jit_buffer_size": "64M", "disable_functions": "unset",
            "xdebug": "no"},
    "php-fpm": {"pm.max_requests": "0"},                                              # php_fpm
    "mysql:mysql": dict(_MYSQL_DEFAULTS),                                             # mysql_vars, mysql_innodb
    "mysql:mariadb": dict(_MYSQL_DEFAULTS, local_infile="ON"),                        # mariadb_vars
    "redis": {"maxmemory": "0", "maxmemory-policy": "noeviction", "save": "default", "appendonly": "no"},  # redis_conf
    "nginx": {"server_tokens": "on", "gzip": "off", "client_max_body_size": "1m", "worker_processes": "1",
              "keepalive_timeout": "75s"},                                            # nginx_http, nginx_core
    "opensearch": {"xms": "1g", "xmx": "1g"},                                         # opensearch_heap
}
NO_DEFAULT = frozenset({("redis", "protected-mode"), ("redis", "requirepass")})
PER_THREAD = {"mysql": 1966080, "mariadb": 3051520}                 # D-l
RULES: list[Rule] = []                                             # filled by Tasks 9-11


# ---- PHP (Task 9) ----

FRAMEWORK = ("laravel", "symfony")
PROD = ("production",)


def at_least(n: int, parse=None, unlimited: bool = False):
    """ok() for "value >= n"; parse defaults to num; -1 counts as `unlimited`."""
    parse = parse or num

    def ok(v, ctx):
        x = parse(v)
        if x is None:
            return None
        return unlimited if x == -1 else x >= n
    return ok


def is_on(v, ctx):
    return flag(v)


def is_off(v, ctx):
    f = flag(v)
    return None if f is None else not f


def equals(*want):
    return lambda v, ctx: None if v is None else v.strip().lower() in want


def fixed(text):
    return lambda ctx: text


def _php_mem_ok(v, ctx):
    m = size(v)
    if m is None or not ctx["mem"]:
        return None
    return m != -1 and m <= ctx["mem"]


RULES += [
    Rule("php.display_errors", "php", "display_errors", (), ("production", "staging"), is_off, fixed("Off"),
         "PHP: display_errors shows errors in the page and should never be used on production systems; log them.",
         "high", "php_errors"),
    Rule("php.expose_php", "php", "expose_php", (), (), is_off, fixed("Off"),
         "PHP: expose_php Off stops the X-Powered-By header that tells everyone the PHP version.", "low", "php_hiding"),
    Rule("php.xdebug", "php", "xdebug", (), PROD, equals("no"), fixed("no"),
         "Adobe: an active Xdebug module slows PHP by up to 30 %; do not load it in production.", "high", "adobe_sw"),
    Rule("php.opcache", "php", "opcache.enable", (), (), is_on, fixed("1"),
         "PHP: OPcache keeps compiled scripts in shared memory; without it every request compiles them again.",
         "high", "php_opcache"),
    Rule("php.memory_vs_container", "php", "memory_limit", (), (), _php_mem_ok,
         lambda c: human(c["mem"]) if c["mem"] else "",
         "Docker: a container over its memory limit is killed; one PHP request may not get more memory than the "
         "container has (-1 = unlimited fails).", "medium", "docker_res"),
    Rule("m2.validate_ts", "php", "opcache.validate_timestamps", ("magento2",), PROD, equals("0"), fixed("0"),
         "Adobe: set opcache.validate_timestamps=0 in production and reset OPcache after each deploy.", "medium",
         "adobe_sw"),
    Rule("m2.memory_limit", "php", "memory_limit", ("magento2",), (), at_least(GIB, size, unlimited=True),
         fixed("2G"), "Adobe: Commerce needs memory_limit of at least 1G; 2G when debugging.", "high", "adobe_php"),
    Rule("m2.opcache_memory", "php", "opcache.memory_consumption", ("magento2",), (), at_least(512), fixed("512"),
         "Adobe: opcache.memory_consumption=512 so the whole Commerce code base fits in OPcache.", "medium", "adobe_sw"),
    Rule("m2.opcache_files", "php", "opcache.max_accelerated_files", ("magento2",), (), at_least(60000),
         fixed("60000"), "Adobe: opcache.max_accelerated_files=60000 for the number of Commerce PHP files.", "medium",
         "adobe_sw"),
    Rule("m2.save_comments", "php", "opcache.save_comments", ("magento2",), (), is_on, fixed("1"),
         "Adobe: opcache.save_comments is required by Commerce (annotations live in doc comments).", "high",
         "adobe_php"),
    Rule("m2.realpath_size", "php", "realpath_cache_size", ("magento2",), (), at_least(10 * MIB, size), fixed("10M"),
         "Adobe: realpath_cache_size=10M for Commerce.", "low", "adobe_php"),
    Rule("m2.realpath_ttl", "php", "realpath_cache_ttl", ("magento2",), (), at_least(7200), fixed("7200"),
         "Adobe: realpath_cache_ttl=7200 for Commerce.", "low", "adobe_php"),
    Rule("sf.validate_ts", "php", "opcache.validate_timestamps", FRAMEWORK, PROD, equals("0"), fixed("0"),
         "Symfony: opcache.validate_timestamps=0 in production; after each deployment empty and regenerate OPcache.",
         "medium", "symfony"),
    Rule("sf.opcache_memory", "php", "opcache.memory_consumption", FRAMEWORK, (), at_least(256), fixed("256"),
         "Symfony: opcache.memory_consumption=256 in production.", "medium", "symfony"),
    Rule("sf.opcache_files", "php", "opcache.max_accelerated_files", FRAMEWORK, (), at_least(20000),
         fixed("32531"), "Symfony: opcache.max_accelerated_files=32531 (PHP rounds 20000 up to this prime).",
         "medium", "symfony"),
    Rule("sf.interned", "php", "opcache.interned_strings_buffer", FRAMEWORK, (), at_least(32), fixed("32"),
         "Symfony: raise opcache.interned_strings_buffer (32 MB) for large code bases.", "low", "symfony"),
    Rule("sf.realpath_size", "php", "realpath_cache_size", FRAMEWORK, (), at_least(4096 << 10, size),
         fixed("4096K"), "Symfony: realpath_cache_size=4096K.", "low", "symfony"),
    Rule("sf.realpath_ttl", "php", "realpath_cache_ttl", FRAMEWORK, (), at_least(600), fixed("600"),
         "Symfony: realpath_cache_ttl=600.", "low", "symfony"),
]


# ---- PHP-FPM and MySQL/MariaDB (Task 10) ----

WORKER_CAP = 256 * MIB      # design arithmetic (D-s)
RESERVE = 256 * MIB


def fpm_limit(ctx):
    mem = ctx["mem"]
    if not mem:
        return None
    w = (size(ctx["values"].get("php_admin_value[memory_limit]"))
         or size(ctx["other"].get("php", {}).get("memory_limit")))
    w = WORKER_CAP if w is None or w <= 0 else min(w, WORKER_CAP)
    return max(1, (mem - RESERVE) // w)


def _children_ok(v, ctx):
    n, lim = num(v), fpm_limit(ctx)
    return None if n is None or lim is None else n <= lim


def _pool_ok(v, ctx):
    b, mem = size(v), ctx["mem"]
    return None if b is None or not mem else mem * 0.5 <= b <= mem * 0.8


def _pool_rec(ctx):
    mem = ctx["mem"]
    return human(int(mem * (0.75 if mem > 4 * GIB else 0.5)) // MIB * MIB) if mem else ""


def _conn_parts(ctx):
    pt, mem = PER_THREAD.get(ctx["flavour"]), ctx["mem"]
    pool = size(ctx["values"].get("innodb_buffer_pool_size"))
    return (None, None, None) if pt is None or not mem or pool is None else (pt, mem, pool)


def _conn_ok(v, ctx):
    n, (pt, mem, pool) = num(v), _conn_parts(ctx)
    return None if n is None or pt is None else n * pt + pool <= mem


def _conn_rec(ctx):
    pt, mem, pool = _conn_parts(ctx)
    return "" if pt is None else str(max(1, (mem - pool) // pt))


def _known_flavour(ctx):
    return ctx["flavour"] in PER_THREAD


RULES += [
    Rule("fpm.max_children", "php-fpm", "pm.max_children", (), (), _children_ok,
         lambda c: str(fpm_limit(c)) if fpm_limit(c) else "",
         "Docker: a container over its memory limit is killed; workers × memory per worker (capped 256 MiB) plus "
         "256 MiB must fit.", "medium", "docker_res"),
    Rule("fpm.max_requests", "php-fpm", "pm.max_requests", (), (), lambda v, c: None if num(v) is None else num(v) > 0,
         fixed("500"), "PHP-FPM: pm.max_requests restarts a worker after N requests, useful to work around memory "
         "leaks; 0 never restarts (500 is an example, any value > 0).", "low", "php_fpm"),
    Rule("mysql.buffer_pool", "mysql", "innodb_buffer_pool_size", (), (), _pool_ok, _pool_rec,
         "MySQL: a dedicated database server may give the buffer pool up to 80 % of memory; auto-sizing uses 50 % "
         "(1-4 GB) or 75 % (over 4 GB).", "medium", "mysql_dedicated"),
    Rule("mysql.connections_memory", "mysql", "max_connections", (), (), _conn_ok, _conn_rec,
         "MySQL: each connection needs thread-specific buffers; max_connections × default per-thread buffers plus the "
         "buffer pool must fit in memory.", "medium", "mysql_memory"),
    Rule("mysql.flush_commit", "mysql", "innodb_flush_log_at_trx_commit", (), PROD, equals("1"), fixed("1"),
         "MySQL: the default setting of 1 is required for full ACID compliance.", "high", "mysql_innodb"),
    Rule("mysql.slow_log", "mysql", "slow_query_log", (), (), is_on, fixed("ON"),
         "MySQL: the slow query log is disabled by default; turn it on to find slow queries.", "low", "mysql_slow"),
    Rule("mysql.local_infile", "mysql", "local_infile", (), (), is_off, fixed("OFF"),
         "MySQL: LOAD DATA LOCAL lets a server read client files; local_infile is disabled by default in MySQL.",
         "medium", "mysql_local", when=_known_flavour),
    Rule("mysql.skip_dns", "mysql", "skip_name_resolve", (), (), is_on, fixed("ON"),
         "MySQL: enabling skip_name_resolve can improve performance when DNS is slow.", "low", "mysql_dns"),
]


# ---- Redis/Valkey, nginx, OpenSearch, Node, container (Task 11) ----

def redis_size(n):
    return f"{n // GIB}gb" if n % GIB == 0 else f"{n // MIB}mb"


def _maxmem_ok(v, ctx):
    m, mem = size(v, redis=True), ctx["mem"]
    return None if m is None or not mem else 0 < m <= mem * 0.9


def _protected_ok(v, ctx):
    if ctx["values"].get("requirepass") == "set":
        return True
    return flag(v)          # None (no file, no live value) stays unknown — NO_DEFAULT


def _role(*roles):
    return lambda ctx: ctx["role"] in roles


def _body_ok(v, ctx):
    b, up = size(v), ctx["php_upload"]
    return None if b is None or up is None else b == 0 or b >= up


def _body_rec(ctx):
    up = ctx["php_upload"]
    return "" if up is None else human(-(-max(up, MIB) // MIB) * MIB)


def _workers_ok(v, ctx):
    if v is not None and v.strip().lower() == "auto":
        return True
    n = num(v)
    return None if n is None or not ctx["cpus"] else n >= ctx["cpus"]


def _heap_equal(v, ctx):
    a, b = size(v), size(ctx["values"].get("xms"))
    return None if a is None or b is None else a == b


def _heap_half(v, ctx):
    x, mem = size(v), ctx["mem"]
    return None if x is None or not mem else x <= mem * 0.5


def _old_space_ok(v, ctx):
    n, mem = num(v), ctx["mem"]
    return None if n is None or not mem else n <= mem * 0.75 / MIB


def _positive(v, ctx):
    try:
        return float(v) > 0
    except (TypeError, ValueError):
        return None


RULES += [
    Rule("redis.maxmemory", "redis", "maxmemory", (), (), _maxmem_ok,
         lambda c: redis_size(int(c["mem"] * 0.8) // MIB * MIB) if c["mem"] else "",
         "Redis: set an explicit maxmemory below the free memory (10 GB free: 8 or 9 GB); 0 means no limit.",
         "medium", "redis_admin"),
    Rule("redis.policy_m2", "redis", "maxmemory-policy", ("magento2",), (), equals("volatile-lru"),
         fixed("volatile-lru"), "Cm_Cache_Backend_Redis: the recommended maxmemory-policy is volatile-lru; tag "
         "metadata is non-volatile and must not be evicted.", "medium", "cm_redis", when=_role("cache", "mixed")),
    Rule("redis.policy_cache", "redis", "maxmemory-policy", (), (), equals("allkeys-lru"), fixed("allkeys-lru"),
         "Redis: allkeys-lru is the common policy for a cache; with noeviction writes fail when memory is full.",
         "medium", "redis_evict", when=lambda c: c["role"] == "cache" and c["kind"] != "magento2"),
    Rule("redis.policy_session", "redis", "maxmemory-policy", (), (), equals("volatile-lru", "noeviction"),
         fixed("noeviction"), "Redis: allkeys-* may evict any key, sessions included; noeviction or volatile-* keeps "
         "keys without TTL.", "high", "redis_evict",
         when=lambda c: c["role"] == "session" or (c["role"] == "mixed" and c["kind"] != "magento2")),
    Rule("redis.protected", "redis", "protected-mode", (), (), _protected_ok, fixed("yes"),
         "Redis: without protected mode and without requirepass anyone who reaches the port can run commands.",
         "high", "redis_security"),
    Rule("redis.save_cache", "redis", "save", (), (), equals("off"), fixed("off"),
         "Redis: no persistence is sometimes used when caching; snapshots of a pure cache only cost disk I/O.",
         "low", "redis_persist", when=_role("cache")),
    Rule("nginx.server_tokens", "nginx", "server_tokens", (), (), is_off, fixed("off"),
         "nginx: server_tokens is on by default and prints the nginx version in error pages and headers.", "low",
         "nginx_http"),
    Rule("nginx.gzip", "nginx", "gzip", (), (), is_on, fixed("on"),
         "nginx: compression is enabled with the gzip directive and the on parameter (default off).", "low",
         "nginx_gzip"),
    Rule("nginx.body_size", "nginx", "client_max_body_size", (), (), _body_ok, _body_rec,
         "nginx: a request body over client_max_body_size (default 1m) gets 413; it must allow PHP's "
         "upload_max_filesize.", "medium", "nginx_http", when=lambda c: c["php_upload"] is not None),
    Rule("nginx.workers", "nginx", "worker_processes", (), (), _workers_ok, fixed("auto"),
         "nginx: the number of CPU cores is a good start for worker_processes (value auto).", "low", "nginx_core"),
    Rule("os.heap_equal", "opensearch", "xmx", (), (), _heap_equal, lambda c: c["values"].get("xms") or "",
         "OpenSearch: set Xms and Xmx to the same value.", "medium", "opensearch_heap"),
    Rule("os.heap_half", "opensearch", "xmx", (), (), _heap_half,
         lambda c: human(c["mem"] // 2 // MIB * MIB) if c["mem"] else "",
         "OpenSearch: give the JVM heap at most half of the system RAM.", "medium", "opensearch_heap"),
    Rule("node.env", "node", "node_env", (), PROD, lambda v, c: (v or "").strip() == "production",
         fixed("production"), "Node.js: always run with NODE_ENV=production set in production.", "medium",
         "node_env"),
    Rule("node.old_space", "node", "max_old_space_size", (), (), _old_space_ok,
         lambda c: str(int(c["mem"] * 0.75) // MIB) if c["mem"] else "",
         "Node.js: on a machine with 2 GiB consider --max-old-space-size=1536 (75 % of memory).", "low", "node_cli",
         when=lambda c: "max_old_space_size" in c["values"]),
    Rule("container.mem_limit", "container", "mem_limit", (), (), _positive, fixed("set"),
         "Docker: without a memory limit (-m) the host can run out of memory.", "medium", "docker_res"),
    Rule("container.cpus", "container", "cpus", (), (), _positive, fixed("set"),
         "Docker: --cpus limits how much CPU one container may take from the others.", "info", "docker_res"),
]


def check_rules(rules: list[Rule]) -> list[str]:
    """Problems of a rule table, one string each; [] = valid."""
    probs: list[str] = []
    seen: set[str] = set()
    for r in rules:
        if r.id in seen:
            probs.append(f"{r.id}: duplicate id")
        seen.add(r.id)
        if r.runtime not in RUNTIMES + ("container",):
            probs.append(f"{r.id}: runtime {r.runtime!r} unknown")
        elif r.key not in ALLOWED_KEYS.get(r.runtime, ()):
            probs.append(f"{r.id}: key {r.key!r} not allowed for {r.runtime}")
        if r.severity not in SEVERITIES:
            probs.append(f"{r.id}: severity {r.severity!r} unknown")
        if r.source not in SOURCES:
            probs.append(f"{r.id}: source {r.source!r} unknown")
        if not r.why or len(r.why) > WHY_MAX:
            probs.append(f"{r.id}: why empty or over {WHY_MAX} characters")
    return probs


# ---- evaluation (Task 12) ----

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
ENVS = ("production", "staging", "dev")


def resolve(runtime: str, entry: dict) -> dict[str, tuple[str, str]]:
    """key → (value, origin) of one runtime entry: its file/live values, then the documented defaults."""
    out: dict[str, tuple[str, str]] = {}
    for k, v in (entry.get("values") or {}).items():
        if isinstance(v, dict):
            out[k] = (str(v.get("value", "")), str(v.get("origin", "file")))
    dkey = "mysql:" + (entry.get("flavour") or "") if runtime == "mysql" else runtime
    for k, v in DEFAULTS.get(dkey, {}).items():
        if k not in out and (runtime, k) not in NO_DEFAULT:
            out[k] = (v, "default")
    return out


def role_of(stores: list[dict], container: str) -> str:
    """D-r: role of a redis container from the project's stores: cache | session | mixed | ""."""
    roles = {st.get("role") for st in stores or () if isinstance(st, dict) and st.get("target") == container
             and st.get("role") in ("cache", "session")}
    return "mixed" if len(roles) == 2 else (roles.pop() if roles else "")


def _safe(fn, default, *args):
    try:
        return fn(*args)
    except Exception:
        return default


def evaluate_facts(facts: dict, stores: list[dict], kind: str, env: str) -> list[dict]:
    """One row per (container, applicable rule) of configfacts.load() facts."""
    host = facts.get("host") or {}
    host_mem, host_cpus = host.get("mem_total") or 0, host.get("cpus") or 0.0
    containers = {n: c for n, c in (facts.get("containers") or {}).items() if c.get("runtimes")}
    php_upload = None
    for n in sorted(containers):
        if "php" in containers[n]["runtimes"]:
            php_upload = size(resolve("php", containers[n]["runtimes"]["php"]).get("upload_max_filesize",
                                                                                    (None, ""))[0])
            break
    rows: list[dict] = []
    for name in sorted(containers):
        c = containers[name]
        mem_limit, cpus = c.get("mem_limit") or 0, c.get("cpus") or 0.0
        runtimes = dict(c["runtimes"])
        runtimes["container"] = {"version": "", "flavour": "", "files": [], "values": {
            "mem_limit": {"value": str(mem_limit), "origin": "file"},
            "cpus": {"value": str(cpus), "origin": "file"}}}
        resolved = {rt: resolve(rt, e) for rt, e in runtimes.items()}
        other = {rt: {k: v for k, (v, _) in r.items()} for rt, r in resolved.items()}
        role = role_of(stores, name)
        mem = mem_limit if mem_limit > 0 else host_mem
        for rule in RULES:
            if rule.runtime not in runtimes:
                continue
            if rule.kinds and kind not in rule.kinds:
                continue
            if rule.envs and env and env not in rule.envs:
                continue
            entry = runtimes[rule.runtime]
            ctx = {"kind": kind, "env": env, "role": role, "flavour": entry.get("flavour", ""),
                   "version": entry.get("version", ""), "container_mem": mem_limit, "host_mem": host_mem,
                   "mem": mem, "cpus": cpus or host_cpus, "values": other[rule.runtime], "other": other,
                   "php_upload": php_upload}
            if rule.when and not _safe(rule.when, False, ctx):
                continue
            value, origin = resolved[rule.runtime].get(rule.key, (None, "unset"))
            env_dep = bool(rule.envs) and env == ""
            ok = None if env_dep else _safe(rule.ok, None, value, ctx)
            rows.append({"rule": rule.id, "container": name, "runtime": rule.runtime, "key": rule.key,
                         "current": value or "", "recommended": _safe(rule.recommend, "", ctx), "ok": ok,
                         "why": rule.why, "severity": rule.severity, "source": SOURCES[rule.source],
                         "origin": origin, "env": env_dep, "flavour": entry.get("flavour", ""),
                         "version": entry.get("version", "")})
    return rows


def env_of(hub) -> str:
    """production | staging | dev of the project (project_links.env, else servers.env), "" = not known."""
    conn, srv = hub.conn, hub.srv
    if configfacts._has_table(conn, "project_links"):
        r = conn.execute("SELECT env FROM project_links WHERE server_id = ? AND project_key = ?",
                         (srv["id"], hub.area["key"])).fetchone()
        if r and r["env"] in ENVS:
            return r["env"]
    if "env" in srv.keys() and srv["env"] in ENVS:
        return srv["env"]
    return ""


def kind_of(hub) -> str:
    p = hub.project
    if p is not None and "kind" in p.keys() and p["kind"]:
        return p["kind"]
    return hub.area.get("kind") or "unknown"


def report(hub) -> dict:
    def build():
        conn, sid, key = hub.conn, hub.srv["id"], hub.area["key"]
        names = set(configfacts.project_containers(conn, sid, key))
        # the snapshot's containers of the project too: the containers table may not know them (older import)
        names.update(c["name"] for c in hub.area.get("containers") or [] if c.get("name"))
        facts = configfacts.load(conn, sid, key, sorted(names))
        env, kind = env_of(hub), kind_of(hub)
        rows = evaluate_facts(facts, configfacts.stores_of(conn, sid, key), kind, env)
        return {"facts": facts, "rows": rows, "env": env, "kind": kind}
    return projecthub.memo(hub, "configrules", build)


def evaluate(hub) -> list[dict]:
    return report(hub)["rows"]


def counts(findings: list[dict]) -> dict[str, int]:
    out = {"high": 0, "medium": 0, "low": 0, "unknown": 0, "env": 0}
    for f in findings:
        if f.get("env"):
            out["env"] += 1
        elif f.get("ok") is None:
            out["unknown"] += 1
        elif f.get("ok") is False and f.get("severity") in ("high", "medium", "low"):
            out[f["severity"]] += 1
    return out


# ---- snippets (Task 13) ----

COMMENT = {"php": ";", "php-fpm": ";"}
CONTAINER_HINT = {"mem_limit": "# set a memory limit (compose: mem_limit, docker run: --memory)",
                  "cpus": "# set a CPU limit (compose: cpus, docker run: --cpus)"}


def _snippet_line(runtime: str, key: str, value: str) -> str:
    if runtime in ("php", "php-fpm", "mysql"):
        return f"{key} = {value}"
    if runtime == "redis":
        return 'save ""' if key == "save" and value == "off" else f"{key} {value}"
    if runtime == "nginx":
        return f"{key} {value};"
    if runtime == "opensearch":
        return f"-X{key[1:]}{value}" if key in ("xmx", "xms") else ""
    if runtime == "node":
        return {"node_env": f"NODE_ENV={value}",
                "max_old_space_size": f"NODE_OPTIONS=--max-old-space-size={value}"}.get(key, "")
    if runtime == "container":
        return CONTAINER_HINT.get(key, "")
    return f"{key} {value}"


def snippet(findings: list[dict], runtime: str) -> str:
    """Copyable config text of the failing rows of one runtime; only rule output (key, recommended) enters it."""
    picked: dict[str, dict] = {}
    for f in findings:
        if f.get("runtime") == runtime and f.get("ok") is False and f.get("recommended") and f["key"] not in picked:
            picked[f["key"]] = f
    if not picked:
        return ""
    c = COMMENT.get(runtime, "#")
    lines = [f"{c} Sentinel config advisor: {runtime} (rules {', '.join(f['rule'] for f in picked.values())})"]
    if runtime == "mysql":
        lines.append("[mysqld]")
    for key, f in picked.items():
        line = _snippet_line(runtime, key, f["recommended"])
        if line:
            lines.append(line)
        if runtime in ("php", "php-fpm") and f["rule"].endswith(".validate_ts"):
            lines.append("; reset OPcache after each deploy")
    return "\n".join(lines) + "\n"


# ---- AI note input (Task 14) ----

AI_ROWS_MAX = 40
AI_VALUE_MAX = 80
AI_KEYS = ("rule", "container", "runtime", "key", "current", "recommended", "severity", "why")


def facts_for_ai(hub) -> dict:
    """Input of plan 08's cfgnote: stable (no at, source, paths, origin), failing rows first by severity."""
    rep = report(hub)
    rows = rep["rows"]
    failing = sorted((r for r in rows if r["ok"] is False),
                     key=lambda r: (SEV_ORDER.get(r["severity"], 9), r["rule"], r["container"]))[:AI_ROWS_MAX]
    out = []
    for r in failing:
        x = {k: r[k] for k in AI_KEYS}
        x["current"], x["recommended"] = x["current"][:AI_VALUE_MAX], x["recommended"][:AI_VALUE_MAX]
        out.append(x)
    return {"kind": rep["kind"], "env": rep["env"], "counts": counts(rows), "failing": out,
            "unknown": sorted({r["rule"] for r in rows if r["ok"] is None})}
