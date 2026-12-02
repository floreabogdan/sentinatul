"""Config facts (design §13): allow-listed settings of the runtimes in every container, read from files, nothing executed."""
from __future__ import annotations

import json
import os
import re
import time

from . import kit

LINE_MAX = 4096
VALUE_MAX = 200
NGINX_DEPTH_MAX = 64
NGINX_TOKENS_MAX = 64

RE_CNF_SECTION = re.compile(r"^(mysqld|mariadbd?|server)(-[0-9.]+)?$")
RE_JVM_PREFIX = re.compile(r"^[0-9]+(-[0-9]*)?:")
RE_NGINX_TOKEN = re.compile(r"#[^\n]*|\"[^\"]*\"|'[^']*'|[;{}]|[^\s;{}#\"']+")
PROC = "/proc"
PROCS_MAX = 5000
ARGV_MAX = 64
ARG_MAX = 512
ENV_ALLOW = ("NODE_ENV", "NODE_OPTIONS", "OPENSEARCH_JAVA_OPTS", "ES_JAVA_OPTS", "MARIADB_VERSION",
             "MYSQL_VERSION", "MYSQL_MAJOR", "PHP_VERSION", "REDIS_VERSION", "VALKEY_VERSION")
COMM_RUNTIME = (
    (re.compile(r"^php-fpm[0-9.]*$"), "php-fpm"),
    (re.compile(r"^(apache2|httpd)$"), "apache2"),
    (re.compile(r"^php[0-9.]*$"), "php-cli"),
    (re.compile(r"^(mysqld|mariadbd)$"), "mysql"),
    (re.compile(r"^(redis-server|valkey-server)$"), "redis"),
    (re.compile(r"^nginx$"), "nginx"),
    (re.compile(r"^node$"), "node"),
    (re.compile(r"^varnishd$"), "varnish"),
)
JAVA_MAINS = ("org.opensearch.bootstrap.OpenSearch", "org.elasticsearch.bootstrap.Elasticsearch")
FILES_MAX = 20
DIRS_MAX = 50
DIR_SCAN_MAX = 1000
RE_VERSION = re.compile(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?")
RE_PHP_DIR = re.compile(r"^[0-9]+\.[0-9]+$")
KEYS = {
    "php": ("memory_limit", "max_execution_time", "max_input_vars", "upload_max_filesize", "post_max_size",
            "display_errors", "expose_php", "allow_url_fopen", "date.timezone", "realpath_cache_size",
            "realpath_cache_ttl", "session.save_handler", "session.gc_maxlifetime", "opcache.enable",
            "opcache.memory_consumption", "opcache.max_accelerated_files", "opcache.validate_timestamps",
            "opcache.revalidate_freq", "opcache.interned_strings_buffer", "opcache.save_comments", "opcache.jit",
            "opcache.jit_buffer_size", "xdebug", "disable_functions"),
    "php-fpm": ("pm", "pm.max_children", "pm.start_servers", "pm.min_spare_servers", "pm.max_spare_servers",
                "pm.max_requests", "request_terminate_timeout", "php_admin_value[memory_limit]"),
    "mysql": ("innodb_buffer_pool_size", "innodb_redo_log_capacity", "innodb_log_file_size",
              "innodb_flush_log_at_trx_commit", "max_connections", "tmp_table_size", "max_heap_table_size",
              "slow_query_log", "long_query_time", "bind_address", "local_infile", "skip_name_resolve", "log_bin"),
    "redis": ("maxmemory", "maxmemory-policy", "save", "appendonly", "protected-mode", "bind", "requirepass",
              "timeout", "tcp-keepalive"),
    "nginx": ("worker_processes", "worker_connections", "keepalive_timeout", "client_max_body_size", "gzip",
              "server_tokens", "ssl_protocols"),
    "opensearch": ("xms", "xmx"),
    "node": ("node_env", "max_old_space_size"),
    "varnish": ("storage",),
}
MYSQL_FILES = ("etc/my.cnf", "etc/mysql/my.cnf", "etc/mysql/mariadb.cnf")
MYSQL_DIRS = (("etc/my.cnf.d", "*.cnf"), ("etc/mysql/conf.d", "*.cnf"), ("etc/mysql/mysql.conf.d", "*.cnf"),
              ("etc/mysql/mariadb.conf.d", "*.cnf"))
REDIS_FILES = ("etc/redis/redis.conf", "usr/local/etc/redis/redis.conf", "etc/valkey/valkey.conf",
               "usr/local/etc/valkey/valkey.conf", "etc/redis.conf")
CONTAINERS_MAX = 200
PHP_RUNTIMES = ("php-fpm", "apache2", "php-cli")
REDIS_DROP = frozenset(("include", "rename-command", "user", "masterauth", "masteruser"))
NGINX_CONTEXTS = ((), ("events",), ("http",))


# ---- helpers ----

def _lines(text: str):
    """Lines of `text` without NUL bytes; a line longer than LINE_MAX is skipped."""
    if not isinstance(text, str):
        return
    for line in text.replace("\0", "").split("\n"):
        if len(line) > LINE_MAX:
            continue
        line = line.strip()
        if line:
            yield line


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def _value(raw: str, comment: str) -> str:
    """Quoted value → its inside; unquoted value → text before an inline comment char."""
    raw = raw.strip()
    if raw[:1] in ("\"", "'"):
        end = raw.find(raw[0], 1)
        return raw[1:end] if end > 0 else raw[1:]
    for c in comment:
        cut = raw.find(c)
        if cut >= 0:
            raw = raw[:cut]
    return raw.strip()


def _cnf_key(k: str) -> str:
    k = k.strip().lower()
    if k.startswith("loose-") or k.startswith("loose_"):
        k = k[6:]
    return k.replace("-", "_")


def _redis_put(out: dict, key: str, value: str) -> None:
    key = key.lower()
    if key in REDIS_DROP or not key:
        return
    value = _unquote(value)
    if key == "save":
        out["save"] = "off" if value == "" else "on"
    elif key == "requirepass":
        out["requirepass"] = "set" if value else "unset"
    else:
        out[key] = value


# ---- parsers ----

def parse_ini(text: str) -> tuple[dict[str, str], list[str]]:
    """PHP ini: `key = value`, last value wins; second item = every zend_extension value in file order."""
    vals: dict[str, str] = {}
    zext: list[str] = []
    for line in _lines(text):
        if line[0] in ";#[" or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k = k.strip()
        if not k:
            continue
        v = _value(v, ";")
        if k == "zend_extension":
            zext.append(v)
        else:
            vals[k] = v
    return vals, zext


def parse_fpm(text: str) -> dict[str, dict[str, str]]:
    """PHP-FPM pool files: pool name → its `key = value` pairs; [global] and lines before a section dropped."""
    pools: dict[str, dict[str, str]] = {}
    cur = None
    for line in _lines(text):
        if line[0] in ";#":
            continue
        if line[0] == "[" and line[-1] == "]":
            name = line[1:-1].strip()
            cur = None if name == "global" or not name else pools.setdefault(name, {})
            continue
        if cur is None or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k = k.strip()
        if k:
            cur[k] = _value(v, ";")
    return pools


def parse_cnf(text: str) -> dict[str, str]:
    """my.cnf: server sections only; keys lower-case with underscores, `loose-` dropped, bare key → "ON"."""
    out: dict[str, str] = {}
    on = False
    for line in _lines(text):
        if line[0] in "#;!":
            continue
        if line[0] == "[" and line[-1] == "]":
            on = bool(RE_CNF_SECTION.match(line[1:-1].strip().lower()))
            continue
        if not on:
            continue
        if "=" in line:
            k, _, v = line.partition("=")
            v = _value(v, "#")
        else:
            k, v = line, "ON"
        k = _cnf_key(k)
        if k:
            out[k] = v
    return out


def parse_redis(text: str) -> dict[str, str]:
    """redis.conf / valkey.conf: `key value…`; save → on/off, requirepass → set/unset, secret lines dropped."""
    out: dict[str, str] = {}
    for line in _lines(text):
        if line[0] == "#":
            continue
        parts = line.split(None, 1)
        _redis_put(out, parts[0], parts[1] if len(parts) > 1 else "")
    return out


def parse_nginx(text: str) -> dict[str, str]:
    """nginx.conf: directives of the main, events and http contexts; first occurrence wins."""
    out: dict[str, str] = {}
    if not isinstance(text, str):
        return out
    stack: list[str] = []
    extra = 0  # levels deeper than NGINX_DEPTH_MAX, not on the stack
    tokens: list[str] = []
    for m in RE_NGINX_TOKEN.finditer(text.replace("\0", "")):
        t = m.group(0)
        if t[0] == "#":
            continue
        if t == ";":
            if not extra and tuple(stack) in NGINX_CONTEXTS and tokens and tokens[0] not in out:
                out[tokens[0]] = " ".join(tokens[1:])
            tokens = []
        elif t == "{":
            if extra or len(stack) >= NGINX_DEPTH_MAX:
                extra += 1
            else:
                stack.append(tokens[0] if tokens else "")
            tokens = []
        elif t == "}":
            if extra:
                extra -= 1
            elif stack:
                stack.pop()
            tokens = []
        elif len(t) <= LINE_MAX and len(tokens) < NGINX_TOKENS_MAX:
            tokens.append(_unquote(t))
    return out


def _jvm_put(out: dict, opt: str) -> None:
    if opt.startswith("-Xms") and len(opt) > 4:
        out["xms"] = opt[4:]
    elif opt.startswith("-Xmx") and len(opt) > 4:
        out["xmx"] = opt[4:]


def parse_jvm(text: str) -> dict[str, str]:
    """jvm.options: -Xms/-Xmx, optional `8-:` version prefix dropped, last wins."""
    out: dict[str, str] = {}
    for line in _lines(text):
        if line[0] == "#":
            continue
        _jvm_put(out, RE_JVM_PREFIX.sub("", line, count=1))
    return out


def parse_java_opts(value: str) -> dict[str, str]:
    """-Xms/-Xmx of a space-separated environment value (OPENSEARCH_JAVA_OPTS …)."""
    out: dict[str, str] = {}
    if isinstance(value, str):
        for opt in value.replace("\0", "").split():
            if len(opt) <= LINE_MAX:
                _jvm_put(out, opt)
    return out


def parse_node_opts(value: str) -> str | None:
    """The number of `--max-old-space-size=<n>` in NODE_OPTIONS (last wins)."""
    found = None
    if isinstance(value, str):
        for opt in value.replace("\0", "").split():
            if opt.startswith("--max-old-space-size="):
                n = opt[len("--max-old-space-size="):]
                if n.isdigit() and len(n) <= 12:
                    found = n
    return found


def parse_varnish(argv: list[str]) -> str | None:
    """The storage argument of varnishd: `-s <v>` or `-s<v>` (first one)."""
    for i, a in enumerate(argv or []):
        if a == "-s":
            return argv[i + 1].replace("\0", "")[:VALUE_MAX] if i + 1 < len(argv) else None
        if a.startswith("-s") and len(a) > 2:
            return a[2:].replace("\0", "")[:VALUE_MAX]
    return None


def parse_flags(argv: list[str], runtime: str) -> dict[str, str]:
    """Command-line settings: mysql `--key=value` / bare `--key`; redis `--key value`; requirepass → "set"."""
    out: dict[str, str] = {}
    argv = [a.replace("\0", "") for a in (argv or []) if isinstance(a, str)]
    if runtime == "mysql":
        for a in argv:
            if not a.startswith("--") or len(a) > LINE_MAX:
                continue
            k, eq, v = a[2:].partition("=")
            k = _cnf_key(k)
            if k:
                out[k] = _unquote(v) if eq else "ON"
    elif runtime == "redis":
        i = 0
        while i < len(argv):
            a = argv[i]
            if a.startswith("--") and len(a) > 2 and len(a) <= LINE_MAX:
                v = ""
                if i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                    v = argv[i + 1]
                    i += 1
                _redis_put(out, a[2:], v if len(v) <= LINE_MAX else "")
            i += 1
    return out


# ---- process scan ----

def _readlink(path: str) -> str | None:
    try:
        return os.readlink(path)
    except OSError:
        return None


def _runtime(comm: str, argv: list[str]) -> str:
    for rx, runtime in COMM_RUNTIME:
        if rx.match(comm):
            return runtime
    if comm == "java" and any(a in JAVA_MAINS for a in argv):
        return "opensearch"
    return ""


def _env(text: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in (text or "").split("\0"):
        k, eq, v = item.partition("=")
        if eq and k in ENV_ALLOW:
            out[k] = v[:VALUE_MAX]
    return out


def scan(legacy, proc: str = PROC) -> list[dict]:
    """One entry per (container id, runtime), the lowest pid kept; env = ENV_ALLOW names only."""
    try:
        with os.scandir(proc) as it:
            pids = sorted(int(e.name) for e in it if e.name.isdigit())[:PROCS_MAX]
    except OSError:
        return []
    self_ns = _readlink(os.path.join(proc, "self", "ns", "mnt"))
    seen: dict[tuple[str, str], dict] = {}
    for pid in pids:
        d = os.path.join(proc, str(pid))
        comm = legacy.read_nofollow(os.path.join(d, "comm"), 64)
        if comm is None:
            continue
        comm = comm.replace("\0", "").strip()
        raw = legacy.read_nofollow(os.path.join(d, "cmdline"), 64 << 10) or ""
        argv = [a[:ARG_MAX] for a in raw.split("\0") if a][:ARGV_MAX]
        runtime = _runtime(comm, argv)
        if not runtime:
            continue
        cgroup = legacy.read_nofollow(os.path.join(d, "cgroup"), 64 << 10) or ""
        m = legacy.RE_DOCKER_ID.search(cgroup)
        ns = _readlink(os.path.join(d, "ns", "mnt"))
        cid = m.group(1)[:12] if m and (ns is None or ns != self_ns) else ""
        if (cid, runtime) in seen:
            continue
        env = _env(legacy.read_nofollow(os.path.join(d, "environ"), 128 << 10))
        seen[(cid, runtime)] = {"pid": pid, "comm": comm[:64], "runtime": runtime, "argv": argv,
                                "cid": cid, "env": env}
    return list(seen.values())


# ---- container readers ----

def entry(runtime: str, version: str, flavour: str, files: list[str], values: dict) -> dict:
    return {"runtime": runtime, "version": version, "flavour": flavour, "files": list(files)[:FILES_MAX],
            "values": {k: str(values[k])[:VALUE_MAX] for k in KEYS[runtime] if k in values}}


def _dirs(legacy, root: int, rel: str, pattern=None) -> list[str]:
    """Sorted names (at most DIRS_MAX) of the real sub-directories of `rel` in the container; [] on OSError."""
    try:
        fd, _real = legacy._container_open(root, rel)
    except OSError:
        return []
    names = []
    try:
        with os.scandir(fd) as it:
            for n, e in enumerate(it):
                if n >= DIR_SCAN_MAX:
                    break
                if e.is_dir(follow_symlinks=False) and (pattern is None or pattern.match(e.name)):
                    names.append(e.name)
    except OSError:
        return []
    finally:
        os.close(fd)
    return sorted(names)[:DIRS_MAX]


def _opens(legacy, root: int, rel: str) -> bool:
    try:
        fd, _real = legacy._container_open(root, rel)
    except OSError:
        return False
    os.close(fd)
    return True


def _read_all(legacy, root: int, label: str, files: list[str], dirs: list[tuple[str, str]],
              budget) -> list[tuple[str, str]]:
    """("/" + real path, text) of each file, then of each (dir, pattern) match; missing ones skipped."""
    out = []
    for rel in files:
        got = legacy._container_read(root, rel, f"{label}:/{rel}", budget)
        if got:
            out.append(("/" + got[0], got[1]))
    for d, pattern in dirs:
        for _shown, got in legacy._container_glob(root, d, pattern, label, budget):
            out.append(("/" + got[0], got[1]))
    return out


def _vkey(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"[0-9]+", v)[:3])


def _version(text: str) -> str:
    m = RE_VERSION.search(text or "")
    return m.group(0) if m else ""


def read_php(legacy, root: int, label: str, procs: dict, budget: dict) -> list[dict]:
    """Entries `php` and `php-fpm` of one container: the ini files of the SAPI that serves the website."""
    if _opens(legacy, root, "usr/local/etc/php"):
        flavour = "docker"
        version = ""
        for rt in ("php-fpm", "apache2", "php-cli"):
            if rt in procs:
                version = _version(procs[rt].get("env", {}).get("PHP_VERSION", ""))
                break
        ini = _read_all(legacy, root, label, ["usr/local/etc/php/php.ini"],
                        [("usr/local/etc/php/conf.d", "*.ini")], budget)
        pool_dirs = [("usr/local/etc/php-fpm.d", "*.conf")]
    else:
        versions = sorted(_dirs(legacy, root, "etc/php", RE_PHP_DIR), key=_vkey)
        has = {v: _dirs(legacy, root, f"etc/php/{v}") for v in versions}
        sapi = "fpm" if "php-fpm" in procs else "apache2" if "apache2" in procs else "cli"
        version = ""
        if sapi == "fpm":
            m = RE_PHP_DIR.match(procs["php-fpm"].get("comm", "")[len("php-fpm"):])
            if m and m.group(0) in has and "fpm" in has[m.group(0)]:
                version = m.group(0)
        if not version:
            with_sapi = [v for v in versions if sapi in has[v]]
            if with_sapi:
                version = with_sapi[-1]
            else:
                sapi = "cli"
                with_cli = [v for v in versions if "cli" in has[v]]
                version = with_cli[-1] if with_cli else ""
        flavour = sapi
        if version:
            base = f"etc/php/{version}/{sapi}"
            ini = _read_all(legacy, root, label, [f"{base}/php.ini"], [(f"{base}/conf.d", "*.ini")], budget)
            pool_dirs = [(f"etc/php/{version}/fpm/pool.d", "*.conf")]
        else:
            ini, pool_dirs = [], []
    out = []
    if ini or "php-fpm" in procs or "php-cli" in procs:
        values: dict[str, str] = {}
        zext: list[str] = []
        for _path, text in ini:
            v, z = parse_ini(text)
            values.update(v)
            zext.extend(z)
        values["xdebug"] = "yes" if any("xdebug" in z for z in zext) else "no"
        loaded = any("opcache" in z for z in zext) or (version and _vkey(version)[:2] >= (8, 5))
        if not loaded:
            values["opcache.enable"] = "0"
        if "disable_functions" in values:
            values["disable_functions"] = "set" if values["disable_functions"].strip() else "unset"
        out.append(entry("php", version, flavour, [p for p, _t in ini], values))
    pool_files = _read_all(legacy, root, label, [], pool_dirs, budget)
    if "php-fpm" in procs or pool_files:
        pools: dict[str, dict[str, str]] = {}
        for _path, text in pool_files:
            for name, kv in parse_fpm(text).items():
                pools.setdefault(name, {}).update(kv)
        pool = pools.get("www") or (pools[sorted(pools)[0]] if pools else {})
        out.append(entry("php-fpm", version, "", [p for p, _t in pool_files], pool))
    return out


def _first_version(env: dict, names: tuple[str, ...]) -> str:
    for n in names:
        if n in env:
            return _version(env[n])
    return ""


def read_mysql(legacy, root: int, label: str, p: dict, budget: dict) -> dict:
    """my.cnf files in order, then the command-line flags (flags win); flavour per A12."""
    env = p.get("env", {})
    texts = _read_all(legacy, root, label, list(MYSQL_FILES), list(MYSQL_DIRS), budget)
    values: dict[str, str] = {}
    for _path, text in texts:
        values.update(parse_cnf(text))
    values.update(parse_flags(p.get("argv", []), "mysql"))
    if p.get("comm") == "mariadbd" or "MARIADB_VERSION" in env:
        flavour = "mariadb"
    elif "MYSQL_VERSION" in env or "MYSQL_MAJOR" in env:
        flavour = "mysql"
    else:
        flavour = ""
    version = _first_version(env, ("MARIADB_VERSION", "MYSQL_VERSION", "MYSQL_MAJOR"))
    return entry("mysql", version, flavour, [x for x, _t in texts], values)


def read_redis(legacy, root: int, label: str, p: dict, budget: dict) -> dict:
    """The config file named on the command line, else the first of REDIS_FILES; then the flags."""
    argv = p.get("argv", [])
    named = next((a for a in argv[1:] if not a.startswith("-") and a.endswith(".conf")), None)
    got = _read_all(legacy, root, label, [named.lstrip("/")], [], budget) if named and named.lstrip("/") else []
    for rel in REDIS_FILES:
        if got:
            break
        got = _read_all(legacy, root, label, [rel], [], budget)
    values = parse_redis(got[0][1]) if got else {}
    values.update(parse_flags(argv, "redis"))
    flavour = "valkey" if p.get("comm") == "valkey-server" else "redis"
    version = _first_version(p.get("env", {}), ("VALKEY_VERSION", "REDIS_VERSION"))
    return entry("redis", version, flavour, [x for x, _t in got], values)


def read_nginx(legacy, root: int, label: str, budget: dict) -> dict:
    """nginx.conf then the vhost directories; a key keeps the value of the first file that sets it."""
    dirs = [(d, "*" + suffix) for d, suffix in legacy.CONTAINER_CONF["nginx"]]
    texts = _read_all(legacy, root, label, ["etc/nginx/nginx.conf"], dirs, budget)
    values: dict[str, str] = {}
    for _path, text in texts:
        for k, v in parse_nginx(text).items():
            values.setdefault(k, v)
    return entry("nginx", "", "", [x for x, _t in texts], values)


def read_opensearch(legacy, root: int, label: str, p: dict, budget: dict) -> dict:
    """jvm.options, jvm.options.d, the JAVA_OPTS variable, then the JVM's own argv (later wins)."""
    argv = p.get("argv", [])
    flavour = "elasticsearch" if "org.elasticsearch.bootstrap.Elasticsearch" in argv else "opensearch"
    base = f"usr/share/{flavour}/config"
    texts = _read_all(legacy, root, label, [f"{base}/jvm.options"], [(f"{base}/jvm.options.d", "*.options")],
                      budget)
    values: dict[str, str] = {}
    for _path, text in texts:
        values.update(parse_jvm(text))
    env = p.get("env", {})
    for n in ("OPENSEARCH_JAVA_OPTS", "ES_JAVA_OPTS"):
        if n in env:
            values.update(parse_java_opts(env[n]))
    values.update(parse_java_opts(" ".join(argv)))
    return entry("opensearch", "", flavour, [x for x, _t in texts], values)


def read_node(p: dict) -> dict:
    env = p.get("env", {})
    values: dict[str, str] = {}
    if "NODE_ENV" in env:
        values["node_env"] = env["NODE_ENV"]
    for text in (env.get("NODE_OPTIONS", ""), " ".join(p.get("argv", []))):
        n = parse_node_opts(text)
        if n is not None:
            values["max_old_space_size"] = n
    return entry("node", "", "", [], values)


def read_varnish(p: dict) -> dict:
    storage = parse_varnish(p.get("argv", []))
    return entry("varnish", "", "", [], {"storage": storage} if storage is not None else {})


# ---- the collector ----

def host_facts(proc: str = PROC) -> dict:
    """{"mem_total": bytes of MemTotal (0 when unreadable), "cpus": os.cpu_count() or 0}."""
    mem = 0
    try:
        fd = os.open(os.path.join(proc, "meminfo"), os.O_RDONLY | os.O_NOFOLLOW)
        try:
            text = os.read(fd, 64 << 10).decode("ascii", "replace")
        finally:
            os.close(fd)
        for line in text.split("\n"):
            if line.startswith("MemTotal:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    mem = int(parts[1]) * 1024
                break
    except OSError:
        mem = 0
    return {"mem_total": mem, "cpus": os.cpu_count() or 0}


def _num(v, kind):
    return v if isinstance(v, kind) and not isinstance(v, bool) and v >= 0 else kind(0)


def _runtimes(legacy, root: int, name: str, procs: dict, budget: dict) -> list[dict]:
    out: list[dict] = []
    if any(rt in procs for rt in PHP_RUNTIMES):
        out.extend(read_php(legacy, root, name, procs, budget))
    if "mysql" in procs:
        out.append(read_mysql(legacy, root, name, procs["mysql"], budget))
    if "redis" in procs:
        out.append(read_redis(legacy, root, name, procs["redis"], budget))
    if "nginx" in procs:
        out.append(read_nginx(legacy, root, name, budget))
    if "opensearch" in procs:
        out.append(read_opensearch(legacy, root, name, procs["opensearch"], budget))
    if "node" in procs:
        out.append(read_node(procs["node"]))
    if "varnish" in procs:
        out.append(read_varnish(procs["varnish"]))
    return out


def collect(legacy, proc: str, topology: dict | None, until: float) -> dict:
    """The meta/configs.json document: host facts, every running container with its runtimes."""
    groups: dict[str, dict[str, dict]] = {}
    for p in scan(legacy, proc):
        groups.setdefault(p["cid"], {})[p["runtime"]] = p
    topo = [c for c in ((topology or {}).get("containers") or []) if isinstance(c, dict)]
    out: dict[str, dict] = {}
    for c in topo:
        name = c.get("name")
        if c.get("state") == "running" and isinstance(name, str) and name:
            out[name] = {"name": name, "mem_limit": _num(c.get("mem_limit"), int), "cpus": _num(c.get("cpus"), float),
                         "runtimes": []}
    truncated: list[str] = []
    for cid, procs in groups.items():
        if cid:
            c = next((t for t in topo if isinstance(t.get("id"), str) and t["id"].startswith(cid)), None)
            name = c["name"] if c and isinstance(c.get("name"), str) and c["name"] else cid
            row = out.setdefault(name, {"name": name, "mem_limit": _num((c or {}).get("mem_limit"), int),
                                        "cpus": _num((c or {}).get("cpus"), float), "runtimes": []})
        else:
            name = ""
            row = out.setdefault("", {"name": "", "mem_limit": 0, "cpus": 0, "runtimes": []})
        pid = min(p["pid"] for p in procs.values())
        try:
            root = os.open(os.path.join(proc, str(pid), "root"), os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            truncated.append(f"{name}:unreadable")
            continue
        budget = legacy._budget(until)
        try:
            row["runtimes"] = _runtimes(legacy, root, name, procs, budget)
        finally:
            os.close(root)
        if budget.get("cut"):
            truncated.append(f"{name}:budget")
    containers = sorted(out.values(), key=lambda r: r["name"])
    if len(containers) > CONTAINERS_MAX:
        containers = containers[:CONTAINERS_MAX]
        truncated.append("containers")
    return {"schema": 1, "host": host_facts(proc), "containers": containers, "truncated": truncated}


@kit.collector("configfacts", kinds=("inventory",), budget=120.0, after=("topology",), needs_root=True, commands=())
def run(ctx) -> None:
    """meta/configs.json: allow-listed settings of every runtime in every running container."""
    until = time.monotonic() + kit.left(ctx)
    doc = collect(ctx.legacy, PROC, ctx.share.get("topology"), until)
    ctx.put("meta/configs.json", json.dumps(doc, separators=(",", ":")).encode())
    cut = [t for t in doc["truncated"] if t.endswith(":budget")]
    if not any(c["runtimes"] for c in doc["containers"]):
        ctx.legacy.note("configfacts", "empty", "no known runtime found")
    elif cut:
        ctx.legacy.note("configfacts", "partial", cut[0])
