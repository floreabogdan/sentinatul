"""Data-store reads (probe 2.0, plan 05 Tasks 17-19): fixed catalogue checks (data/datastore_checks.json) run
read-only against a project's MySQL or Redis, only for projects config.json lists under datastore.projects.
After an inventory the probe remembers the enabled projects and their stores (never a credential); at read
time it re-reads the credentials from the project's own file, keeps them in local variables only, and finds
the store either on this host (the 1.x trust rule, db_target) or as a container on the project's network."""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
import time
import urllib.parse
from typing import Optional

from . import config2, kit, legacy, projectfacts, redisproto, statefiles

REMEMBER = "datastore-projects.json"
RE_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
RE_WP_PREFIX = re.compile(r"""^\s*\$table_prefix\s*=\s*['"]([A-Za-z0-9_]{0,32})['"]\s*;""", re.M)
RE_REDIS_DB = re.compile(r"^\d{1,2}$")
ENV_NAMES = (".env", ".env.local", ".env.production")
CRED_READ_MAX = 256 << 10
SECRET_MAX = 256
MAX_INSPECT = 200
DEFAULT_PORT = {"mysql": 3306, "redis": 6379}
STORE_KEYS = ("store", "role", "from", "host", "port", "name", "target")
TARGET_COMMANDS = (("docker", "ps", "--format", "{{.Names}}"), ("docker", "inspect", "--format"))
INSPECT_FMT = "{{.Name}} {{json .NetworkSettings.Networks}}"


def enabled(cfg: dict, root: bool, name: str) -> bool:
    projects = (config2.value(cfg or {}, "datastore", root) or {}).get("projects")
    if projects == "*":
        return True
    return isinstance(projects, list) and (name in projects or "*" in projects)


@kit.collector("datastore.remember", budget=5.0, after=("discovery.save",))
def remember(ctx) -> None:
    """state/datastore-projects.json: the enabled projects with their stores, never a credential."""
    out = {}
    projects = ((ctx.share.get("discovery") or {}).get("projects") or []) if isinstance(ctx.share, dict) else []
    for p in projects if isinstance(projects, list) else []:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not RE_PROJECT.match(p["name"]):
            continue
        if not enabled(ctx.cfg, ctx.root, p["name"]):
            continue
        stores = [{k: s.get(k, "") for k in STORE_KEYS} for s in p.get("stores") or [] if isinstance(s, dict)]
        out[p["name"]] = {"path": str(p.get("path") or ""), "kind": str(p.get("kind") or ""),
                          "containers": [c for c in p.get("containers") or [] if isinstance(c, str)],
                          "stores": stores}
    statefiles.write_json(ctx.state, REMEMBER, out)


def project_of(ctx, name: str) -> dict:
    if not isinstance(name, str) or not RE_PROJECT.match(name):
        raise kit.Refused("bad params")
    if not enabled(ctx.cfg, ctx.root, name):
        raise kit.Refused("project not enabled in config.json")
    known = statefiles.read_json(ctx.state, REMEMBER, {})
    p = known.get(name) if isinstance(known, dict) else None
    if not isinstance(p, dict) or not p.get("path"):
        raise kit.Refused("unknown project: run an inventory first")
    return {"name": name, "path": str(p["path"]), "kind": str(p.get("kind") or ""),
            "containers": [c for c in p.get("containers") or [] if isinstance(c, str)],
            "stores": [s for s in p.get("stores") or [] if isinstance(s, dict)]}


# ---- credentials (read at the moment of the read, never stored) --------------------------------------------

def _bad():
    return kit.Refused("credentials not usable")


def _read(project: dict, rel: str) -> str:
    raw = legacy.safe_read(project["path"], rel, CRED_READ_MAX)
    if raw is None:
        raise _bad()
    return raw.decode("utf-8", "replace")


def _split_host(host: str, port: str) -> tuple:
    """(host, port, socket) of a DB_HOST-like value: host:port, /socket or localhost:/socket."""
    host = str(host or "")
    if host.startswith("/"):
        return "localhost", port, host
    if ":" in host and host.count(":") == 1:
        h, rest = host.split(":", 1)
        if rest.startswith("/"):
            return h, port, rest
        return h, rest or port, ""
    return host, port, ""


def _env_php_tree(text: str):
    toks = legacy._php_tokens(text) if len(text) <= 1 << 20 else None
    if not toks or toks[0] != ("kw", "return"):
        raise _bad()
    try:
        tree, _ = legacy._php_value(toks, 1)
    except (ValueError, RecursionError):
        raise _bad() from None
    return tree


def _tree_get(tree, *keys):
    for k in keys:
        if not isinstance(tree, dict):
            return None
        tree = tree.get(k)
    return tree


def _from_env_php(project: dict, row: dict) -> dict:
    text = _read(project, "app/etc/env.php")
    if row.get("store") == "redis":
        tree = _env_php_tree(text)
        if row.get("role") == "session":
            o = _tree_get(tree, "session", "redis")
            o = o if isinstance(o, dict) else {}
            host = o.get("host")
        else:
            o = _tree_get(tree, "cache", "frontend", "default", "backend_options")
            o = o if isinstance(o, dict) else {}
            host = o.get("server")
        h, port, sock = _split_host(str(host or ""), str(o.get("port") or ""))
        return {"host": h, "port": port, "socket": sock, "user": "", "password": str(o.get("password") or ""),
                "db": str(o.get("database") or "0"), "prefix": ""}
    db = legacy.parse_env_php(text)
    if not db:
        raise _bad()
    return {"host": db["host"], "port": db["port"], "socket": db["socket"], "user": db["username"],
            "password": db["password"], "db": db["dbname"], "prefix": db["table_prefix"]}


def _from_env(project: dict, row: dict, rel: str) -> dict:
    pairs = projectfacts.env_pairs(_read(project, rel))
    if row.get("store") == "redis":
        h, port, sock = _split_host(pairs.get("REDIS_HOST", ""), pairs.get("REDIS_PORT", ""))
        pw = pairs.get("REDIS_PASSWORD", "")
        return {"host": h, "port": port, "socket": sock, "user": "",
                "password": "" if pw in ("null",) else pw, "db": pairs.get("REDIS_DB") or "0", "prefix": ""}
    if pairs.get("DB_HOST"):
        h, port, sock = _split_host(pairs["DB_HOST"], pairs.get("DB_PORT", ""))
        return {"host": h, "port": port, "socket": sock, "user": pairs.get("DB_USERNAME", ""),
                "password": pairs.get("DB_PASSWORD", ""), "db": pairs.get("DB_DATABASE", ""), "prefix": ""}
    url = pairs.get("DATABASE_URL") or ""
    try:
        u = urllib.parse.urlsplit(url[:512])
        port = u.port
    except ValueError:
        raise _bad() from None
    if not u.hostname:
        raise _bad()
    return {"host": u.hostname, "port": str(port or ""), "socket": "",
            "user": urllib.parse.unquote(u.username or ""), "password": urllib.parse.unquote(u.password or ""),
            "db": urllib.parse.unquote(u.path.lstrip("/")), "prefix": ""}


def _from_wp(project: dict) -> dict:
    text = _read(project, "wp-config.php")
    d = {k: v for k, v in projectfacts.RE_WP.findall(text)}
    m = RE_WP_PREFIX.search(text)
    h, port, sock = _split_host(d.get("DB_HOST", "localhost"), "")
    return {"host": h, "port": port, "socket": sock, "user": d.get("DB_USER", ""),
            "password": d.get("DB_PASSWORD", ""), "db": d.get("DB_NAME", ""),
            "prefix": m.group(1) if m else "wp_"}


def credentials(ctx, project: dict, row: dict) -> dict:
    """{"host","port","socket","user","password","db","prefix"} of one store, checked; never logged."""
    frm = str(row.get("from") or "")
    if frm == "env.php":
        c = _from_env_php(project, row)
    elif frm in ENV_NAMES:
        c = _from_env(project, row, frm)
    elif frm == "wp-config.php":
        c = _from_wp(project)
    else:
        raise _bad()
    redis = row.get("store") == "redis"
    host = str(c["host"] or "").lower().rstrip(".")
    sock = str(c["socket"] or "")
    port = str(c["port"] or "") or str(row.get("port") or "") or str(DEFAULT_PORT["redis" if redis else "mysql"])
    if not sock and not legacy.RE_DB_HOST.fullmatch(host):
        raise _bad()
    if sock and (not sock.startswith("/") or any(ch in sock for ch in "\n\r\0") or len(sock) > 256):
        raise _bad()
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise _bad()
    db = str(c["db"] or "")
    if not (RE_REDIS_DB.match(db) if redis else legacy.RE_DB_NAME.match(db)):
        raise _bad()
    prefix = str(c["prefix"] or "")
    if not legacy.RE_DB_PREFIX.match(prefix):
        raise _bad()
    user, password = str(c["user"] or ""), str(c["password"] or "")
    for v in (user, password):
        if len(v) > SECRET_MAX or legacy._opt_value(v) is None:
            raise _bad()
    return {"host": host or "localhost", "port": int(port), "socket": sock, "user": user, "password": password,
            "db": db, "prefix": prefix}


# ---- target --------------------------------------------------------------------------------------------------

def _row_host(row: dict) -> tuple:
    redis = row.get("store") == "redis"
    host, port, sock = _split_host(str(row.get("host") or ""), str(row.get("port") or ""))
    port = port or str(DEFAULT_PORT["redis" if redis else "mysql"])
    return host.lower().rstrip("."), port, sock


def _networks(names: list) -> dict:
    """name -> {network: {"IPAddress", "Aliases", "DNSNames"}} from one docker inspect."""
    rc, out, _ = kit.sh(["docker", "inspect", "--format", INSPECT_FMT] + names, timeout=10)
    got = {}
    for line in (out or b"").decode("utf-8", "replace").splitlines():
        name, _, raw = line.partition(" ")
        name = name.lstrip("/")
        if not legacy.RE_LOG_CONTAINER.match(name):
            continue
        try:
            nets = json.loads(raw)
        except ValueError:
            continue
        if isinstance(nets, dict):
            got[name] = {k: v for k, v in nets.items() if isinstance(k, str) and isinstance(v, dict)}
    return got


def target_of(ctx, project: dict, row: dict) -> dict:
    host, port, sock = _row_host(row)
    if sock or host in legacy.DB_LOCAL_HOSTS:
        t, why = legacy.db_target({"host": host or "localhost", "port": port, "socket": sock})
        if t is None:
            raise kit.Refused("store not reachable: %s" % why)
        if "socket" in t:
            return {"via": "host", "socket": t["socket"]}
        return {"via": "host", "host": t["host"], "port": int(t["port"])}
    if not port.isdigit() or not 0 < int(port) < 65536 or not legacy.RE_DB_HOST.fullmatch(host):
        raise kit.Refused("store not reachable: unexpected host or port")
    rc, out, _ = kit.sh(["docker", "ps", "--format", "{{.Names}}"], timeout=5)
    running = [n for n in (out or b"").decode("utf-8", "replace").split() if legacy.RE_LOG_CONTAINER.match(n)]
    mine = [c for c in project.get("containers") or [] if legacy.RE_LOG_CONTAINER.match(c)]
    names = list(dict.fromkeys(mine + running))[:MAX_INSPECT]
    nets = _networks(names) if rc == 0 and names else {}
    shared = set()
    for c in mine:
        shared.update(nets.get(c, {}))
    best = None
    for name in sorted(n for n in running if n in nets):
        for net in sorted(set(nets[name]) & shared):
            info = nets[name][net]
            aliases = [a for a in (info.get("Aliases") or []) + (info.get("DNSNames") or []) if isinstance(a, str)]
            ip = info.get("IPAddress")
            if not isinstance(ip, str) or not ip:
                continue
            if name.lower() == host:
                return {"via": "network", "container": name, "host": ip, "port": int(port)}
            if best is None and host in [a.lower() for a in aliases]:
                best = {"via": "network", "container": name, "host": ip, "port": int(port)}
    if best is None:
        raise kit.Refused("store not reachable: no container named %s on the project's networks" % host)
    return best


def target_label(t: dict) -> str:
    if t.get("via") == "network":
        return str(t.get("container") or "")
    if t.get("socket"):
        return str(t["socket"])
    return "%s:%s" % (t.get("host", ""), t.get("port", ""))


# ---- MySQL (plan 05 Task 18) ---------------------------------------------------------------------------------

MYSQL_TIMEOUT = 10        # seconds per check process (the real guarantee, ruling A4)
VALUE_MAX = 200
SCAN_MAX = 16384
OUT_MAX = 4 << 20
ERROR_MAX = 300
NO_CLIENT = "no MySQL client: install one on the host or set datastore.exec"
MYSQL_COMMANDS = (("mysql",), ("mariadb",), ("docker", "inspect", "--format", "{{.State.Pid}}"),
                  ("docker", "exec", "-i", "-e", "MYSQL_PWD"))
EXEC_CLIENTS = ("usr/bin/mariadb", "usr/bin/mysql")
RE_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)")
RE_DENIED = re.compile(r"ERROR (1142|1227|1044)\b")
RE_ESCAPE = re.compile(r"\\(.)", re.S)
ESCAPES = {"t": "\t", "n": "\n", "0": "\0", "\\": "\\"}
JS_FLAGS = ("eval", "atob", "fromcharcode")


def load_catalogue() -> dict:
    return {c["id"]: c for c in json.loads(kit.data("datastore_checks.json"))["checks"]}


def flavour(version: str) -> str:
    return "mariadb" if "mariadb" in str(version).lower() else "mysql"


def session_sql(version: str) -> str:
    out = legacy.READ_ONLY
    if flavour(version) == "mariadb":
        return out + "SET SESSION max_statement_time=5;\n"
    m = RE_VERSION.match(str(version))
    if m and tuple(int(x) for x in m.groups()) >= (5, 7, 8):
        out += "SET SESSION max_execution_time=5000;\n"
    return out


def _exec_client(container: str) -> Optional[str]:
    rc, out, _ = kit.sh(["docker", "inspect", "--format", "{{.State.Pid}}", container], timeout=5)
    pid = (out or b"").decode("ascii", "replace").strip()
    if rc != 0 or not pid.isdigit() or pid == "0":
        return None
    for rel in EXEC_CLIENTS:
        try:
            st = os.lstat(os.path.join(legacy.HOST_ROOT, "proc", pid, "root", rel))
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            return rel
    return None


def client_argv(ctx, target: dict, cred: dict, cnf: Optional[str]) -> tuple:
    """(argv, env) of one check process; the password is in the 0600 option file or in MYSQL_PWD, never argv."""
    exe = legacy.ind_tool("mariadb") or legacy.ind_tool("mysql")
    if exe is not None and cnf:
        proto = "--protocol=SOCKET" if target.get("socket") else "--protocol=TCP"
        env = dict(legacy.CMD_ENV, PATH=os.path.dirname(exe), HOME=os.path.join(os.path.dirname(cnf), "home"),
                   MYSQL_TEST_LOGIN_FILE="/dev/null")
        return ([os.path.basename(exe), "--defaults-file=" + cnf, proto, "--local-infile=0", "--batch",
                 "--skip-column-names", "--connect-timeout=3", cred["db"]], env)
    use_exec = bool((config2.value(ctx.cfg or {}, "datastore", ctx.root) or {}).get("exec"))
    if exe is None and use_exec and target.get("via") == "network":
        rel = _exec_client(target["container"])
        if rel is not None:
            return (["docker", "exec", "-i", "-e", "MYSQL_PWD", target["container"], "/" + rel, "--protocol=TCP",
                     "-h", "127.0.0.1", "-P", str(int(target["port"])), "-u", cred["user"], "--batch",
                     "--skip-column-names", "--local-infile=0", cred["db"]],
                    dict(legacy.CMD_ENV, MYSQL_PWD=cred["password"]))
    raise kit.Refused(NO_CLIENT)


def unescape(field: str) -> Optional[str]:
    if field == "NULL":
        return None
    if "\\" not in field:
        return field
    return RE_ESCAPE.sub(lambda m: ESCAPES.get(m.group(1), m.group(0)), field)


def parse_batch(out: bytes, ncols: int, max_rows: int, scan: bool = False) -> list:
    """Rows of `mysql --batch --skip-column-names` output; a line with another field count is refused."""
    pieces = (out or b"").decode("utf-8", "replace").split("\n", max_rows)
    if len(pieces) > max_rows:
        pieces = pieces[:max_rows]
    elif pieces and pieces[-1] == "":
        pieces.pop()
    rows = []
    for line in pieces:
        fields = line.split("\t")
        if len(fields) != ncols:
            raise ValueError("bad output")
        row = []
        for i, f in enumerate(fields):
            v = unescape(f)
            cut = SCAN_MAX if scan and i == ncols - 1 else VALUE_MAX
            row.append(v[:cut] if isinstance(v, str) else v)
        rows.append(row)
    return rows


def derive(row: list, columns: list) -> list:
    """For rows ending in hosts, flags: the scan text (last field) becomes the hosts it loads from and the JS
    patterns it holds; the text itself never leaves."""
    if list(columns[-2:]) != ["hosts", "flags"]:
        return row
    text = row[-1] or ""
    hosts = set()
    for rx in (legacy.RE_SCRIPT_SRC, legacy.RE_IFRAME_SRC):
        for m in rx.finditer(text):
            hosts.add(m.group(1).lower().rstrip("."))
    flags = sorted(rule[3:] for rule, rx in legacy.DB_JS_RULES if rule[3:] in JS_FLAGS and rx.search(text))
    return list(row[:-1]) + [sorted(hosts)[:5], flags]


def _fail(err: str, password: str) -> str:
    return legacy.redact_lines(legacy._scrub(str(err or ""), password))[:ERROR_MAX]


def _status(rc: int, err: str, password: str) -> tuple:
    if rc == -1 and str(err).startswith("timeout"):
        return "error", "timed out after %d s" % MYSQL_TIMEOUT
    return ("denied" if RE_DENIED.search(str(err or "")) else "error"), _fail(err or "exit %d" % rc, password)


def _scrub_rows(rows: list, password: str) -> list:
    return [[legacy._scrub(v, password) if isinstance(v, str) else v for v in r] for r in rows]


def mysql_checks(ctx, project: dict, row: dict, checks: list) -> tuple:
    """(target label, one result per check) for one MySQL store: one VERSION() process, then one process per
    check with a read-only session and the catalogue SQL only."""
    cred = credentials(ctx, project, row)
    target = target_of(ctx, project, row)
    password = cred["password"]
    tmp = tempfile.mkdtemp(prefix=".ds-", dir=ctx.state)              # 0700
    try:
        cnf = os.path.join(tmp, "client.cnf")
        values = {"user": cred["user"], "password": password}
        values.update({"socket": target["socket"]} if target.get("socket")
                      else {"host": target["host"], "port": str(target["port"])})
        lines = ["[client]"]
        for k, v in values.items():
            q = legacy._opt_value(str(v))
            if q is None:
                raise kit.Refused("credentials not usable")
            lines.append("%s=%s" % (k, q))
        fd = os.open(cnf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines) + "\n")
        os.mkdir(os.path.join(tmp, "home"), 0o700)
        argv, env = client_argv(ctx, target, cred, cnf)

        def run(stdin: str) -> tuple:
            return kit.sh(argv, timeout=MYSQL_TIMEOUT, limit=OUT_MAX, stdin=stdin.encode(), env=env)

        rc, out, err = run("SELECT VERSION();\n")
        if rc != 0:
            _, msg = _status(rc, err, password)
            return target_label(target), [{"id": c["id"], "status": "error", "rows": [], "error": msg}
                                          for c in checks]
        version = (out or b"").decode("utf-8", "replace").split("\n", 1)[0].strip()[:VALUE_MAX]
        results = []
        for c in checks:
            if c["id"] == "mysql.version":
                results.append({"id": c["id"], "status": "ok", "rows": [[version]], "error": ""})
                continue
            sql = c["sql"][flavour(version)] if isinstance(c["sql"], dict) else c["sql"]
            rc, out, err = run(session_sql(version) + sql.replace("{p}", cred["prefix"]) + ";\n")
            if rc != 0:
                status, msg = _status(rc, err, password)
                results.append({"id": c["id"], "status": status, "rows": [], "error": msg})
                continue
            cols = list(c["columns"])
            derived = cols[-2:] == ["hosts", "flags"]
            try:
                rows = parse_batch(out, len(cols) - 1 if derived else len(cols), int(c["max_rows"]), derived)
            except ValueError as e:
                results.append({"id": c["id"], "status": "error", "rows": [], "error": str(e)})
                continue
            rows = _scrub_rows([derive(r, cols) for r in rows], password)
            results.append({"id": c["id"], "status": "ok", "rows": rows, "error": ""})
        return target_label(target), results
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---- Redis and the datastore read kind (plan 05 Task 19) -----------------------------------------------------

REDIS_BUDGET = 5.0        # seconds per Redis check
SCAN_KEYS = 20000
CONTENT_KEYS = 2000       # keys whose first 200 bytes are read by redis.suspicious
INFO_KEYS = ("redis_version", "valkey_version", "used_memory", "maxmemory", "maxmemory_policy",
             "connected_clients", "evicted_keys", "role")
SAVE_DEFAULTS = ("3600 1 300 100 60 10000", "900 1 300 10 60 10000")
RE_SUS_NAME = re.compile(r"^(backup[1-4]|crackit)$")
# the plan's first field `(\*|[0-9,/-]+)` missed "*/1"; every field takes the same set (ruling, plan 05 Task 19)
RE_CRON = re.compile(rb"(?m)^\s*([0-9,/*-]+)(\s+([0-9,/*-]+)){4}\s+\S")
SUS_TEXT = (b"curl ", b"wget ", b"/bin/sh", b"ssh-rsa ")
RE_CHECK_ID = re.compile(r"^[a-z0-9]+\.[a-z0-9_]+$")
STORES = ("mysql", "redis")
MAX_CHECKS = 20
INFO_ROWS = 40
SUS_ROWS = 50
TOP_PREFIXES = 30
COMMANDS = TARGET_COMMANDS + MYSQL_COMMANDS


class _Broken(Exception):
    """The Redis connection is gone; every remaining check gets the same error."""


def _text(v) -> str:
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    return "" if v is None else str(v)


def _redis_err(e: Exception, password: str) -> str:
    return _fail("%s: %s" % (type(e).__name__, e), password)


def _noperm(e: Exception) -> bool:
    return isinstance(e, redisproto.RespError) and str(e.text).startswith("NOPERM")


def _info_rows(raw) -> list:
    pairs, dbs = {}, []
    for line in _text(raw).splitlines():
        k, sep, v = line.strip().partition(":")
        if not sep or k.startswith("#"):
            continue
        if re.match(r"^db\d{1,2}$", k):
            m = re.search(r"keys=(\d+)", v)
            if m:
                dbs.append([k, m.group(1)])
        else:
            pairs[k] = v[:VALUE_MAX]
    rows = [[k, pairs[k]] for k in INFO_KEYS if k in pairs]
    rows.append(["flavour", "valkey" if "valkey_version" in pairs else "redis"])
    try:
        hits, misses = int(pairs.get("keyspace_hits", 0)), int(pairs.get("keyspace_misses", 0))
    except ValueError:
        hits = misses = 0
    if hits + misses > 0:
        rows.append(["hit_rate", "%.1f" % (100 * hits / (hits + misses))])
    return (rows + dbs)[:INFO_ROWS]


def _save(value: str) -> str:
    if value == "":
        return "off"
    return "default" if value in SAVE_DEFAULTS else "on"


def _scan(conn, cache: dict) -> list:
    if "keys" in cache:
        return cache["keys"]
    keys, cursor, end = [], "0", time.monotonic() + REDIS_BUDGET
    while True:
        reply = conn.call("SCAN", cursor, "COUNT", "1000")
        if not isinstance(reply, list) or len(reply) != 2 or not isinstance(reply[1], list):
            raise redisproto.ProtocolError("bad SCAN reply")
        cursor = _text(reply[0])
        keys.extend(k for k in reply[1] if isinstance(k, bytes))
        if cursor == "0" or len(keys) >= SCAN_KEYS or time.monotonic() > end or not cursor.isdigit():
            break
    cache["keys"] = keys[:SCAN_KEYS]
    return cache["keys"]


def _prefixes(conn, cache: dict) -> list:
    counts: dict = {}
    for k in _scan(conn, cache):
        p = _text(k.split(b":", 1)[0])[:64]
        counts[p] = counts.get(p, 0) + 1
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_PREFIXES]
    return [[p, str(n)] for p, n in top]


def _suspicious(conn, cache: dict) -> list:
    rows, end = [], time.monotonic() + REDIS_BUDGET
    for i, k in enumerate(_scan(conn, cache)):
        name = _text(k)
        by_name = bool(RE_SUS_NAME.match(name))
        if not by_name and (i >= CONTENT_KEYS or time.monotonic() > end):
            continue
        kind = _text(conn.call("TYPE", k))[:32]
        reasons = ["name"] if by_name else []
        if kind == "string" and i < CONTENT_KEYS:
            value = conn.call("GETRANGE", k, "0", "199")
            value = value if isinstance(value, bytes) else b""
            if RE_CRON.search(value):
                reasons.append("cron line")
            reasons += [t.decode().strip() for t in SUS_TEXT if t in value]
        rows += [[name[:200], kind, r] for r in reasons]
        if len(rows) >= SUS_ROWS:
            break
    return rows[:SUS_ROWS]


def _redis_check(conn, check: dict, auth_required: str, cache: dict) -> dict:
    cid = check["id"]
    if cid == "redis.info":
        return {"id": cid, "status": "ok", "rows": _info_rows(conn.call("INFO")), "error": ""}
    if cid == "redis.config":
        rows = []
        for name in redisproto.CONFIG_NAMES:
            reply = conn.call("CONFIG", "GET", name)
            if not isinstance(reply, list) or len(reply) < 2:
                continue
            value = _text(reply[1])[:VALUE_MAX]
            rows.append([name, _save(value) if name == "save" else value])
        rows.append(["auth_required", auth_required])
        return {"id": cid, "status": "ok", "rows": rows, "error": ""}
    if cid == "redis.prefixes":
        return {"id": cid, "status": "ok", "rows": _prefixes(conn, cache), "error": ""}
    if cid == "redis.suspicious":
        return {"id": cid, "status": "ok", "rows": _suspicious(conn, cache), "error": ""}
    return {"id": cid, "status": "error", "rows": [], "error": "unknown check"}


def redis_checks(ctx, project: dict, row: dict, checks: list) -> tuple:
    """(target label, one result per check) for one Redis store, over one connection."""
    cred = credentials(ctx, project, row)
    target = target_of(ctx, project, row)
    password = cred["password"]
    label = target_label(target)
    conn = None
    try:
        try:
            conn = (redisproto.Conn.unix(target["socket"]) if target.get("socket")
                    else redisproto.Conn.tcp(target["host"], int(target["port"])))
            try:
                conn.call("INFO", "server")
                auth_required = "no"
            except redisproto.RespError as e:
                if not str(e.text).startswith("NOAUTH"):
                    raise
                auth_required = "yes"
            if password:
                try:
                    conn.call("AUTH", password)
                except redisproto.RespError:
                    if auth_required == "yes":
                        raise
            if cred["db"] != "0":
                conn.call("SELECT", cred["db"])
        except (redisproto.RespError, redisproto.ProtocolError, OSError) as e:
            msg = _redis_err(e, password)
            return label, [{"id": c["id"], "status": "error", "rows": [], "error": msg} for c in checks]
        results, cache, broken = [], {}, None
        for c in checks:
            if broken is not None:
                results.append({"id": c["id"], "status": "error", "rows": [], "error": broken})
                continue
            try:
                results.append(_redis_check(conn, c, auth_required, cache))
            except redisproto.RespError as e:
                results.append({"id": c["id"], "status": "denied" if _noperm(e) else "error", "rows": [],
                                "error": _redis_err(e, password)})
            except (redisproto.ProtocolError, OSError) as e:
                broken = _redis_err(e, password)
                results.append({"id": c["id"], "status": "error", "rows": [], "error": broken})
        return label, results
    finally:
        if conn is not None:
            conn.close()


def run_checks(ctx, project: dict, store: str, ids: list) -> dict:
    """{"target", "results"} of the asked catalogue checks on the project's first `store` store."""
    if not isinstance(ids, list) or not 0 < len(ids) <= MAX_CHECKS or len(set(ids)) != len(ids):
        raise kit.Refused("bad params")
    cat = load_catalogue()
    checks = []
    for i in ids:
        c = cat.get(i)
        if c is None:
            raise kit.Refused("unknown check: %s" % i)
        if c["store"] != store or not ("*" in c["kinds"] or project.get("kind") in c["kinds"]):
            raise kit.Refused("check does not fit this project: %s" % i)
        checks.append(c)
    row = next((s for s in project.get("stores") or [] if isinstance(s, dict) and s.get("store") == store), None)
    if row is None:
        raise kit.Refused("project has no %s store" % store)
    label, results = (mysql_checks if store == "mysql" else redis_checks)(ctx, project, row, checks)
    return {"target": label, "results": results}


@kit.read_kind("datastore", word="reads", budget=240.0, commands=COMMANDS)
def datastore(ctx, params) -> dict:
    if not isinstance(params, dict) or set(params) != {"project", "store", "checks"}:
        raise kit.Refused("bad params")
    ids = params["checks"]
    if params["store"] not in STORES or not isinstance(ids, list) or not 0 < len(ids) <= MAX_CHECKS \
            or not all(isinstance(i, str) and RE_CHECK_ID.match(i) for i in ids) or len(set(ids)) != len(ids):
        raise kit.Refused("bad params")
    project = project_of(ctx, params["project"])
    return run_checks(ctx, project, params["store"], ids)
