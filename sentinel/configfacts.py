"""meta/configs.json (design §13): allow-listed config values per container and runtime."""
from __future__ import annotations

import json
import re

from . import meta

MEMBER = "meta/configs.json"
CAP = 2 << 20
RUNTIMES = ("php", "php-fpm", "mysql", "redis", "nginx", "opensearch", "node", "varnish")
ALLOWED_KEYS: dict[str, frozenset[str]] = {
    "php": frozenset(("memory_limit", "max_execution_time", "max_input_vars", "upload_max_filesize",
                      "post_max_size", "display_errors", "expose_php", "allow_url_fopen", "date.timezone",
                      "realpath_cache_size", "realpath_cache_ttl", "session.save_handler",
                      "session.gc_maxlifetime", "opcache.enable", "opcache.memory_consumption",
                      "opcache.max_accelerated_files", "opcache.validate_timestamps", "opcache.revalidate_freq",
                      "opcache.interned_strings_buffer", "opcache.save_comments", "opcache.jit",
                      "opcache.jit_buffer_size", "xdebug", "disable_functions")),
    "php-fpm": frozenset(("pm", "pm.max_children", "pm.start_servers", "pm.min_spare_servers",
                          "pm.max_spare_servers", "pm.max_requests", "request_terminate_timeout",
                          "php_admin_value[memory_limit]")),
    "mysql": frozenset(("innodb_buffer_pool_size", "innodb_redo_log_capacity", "innodb_log_file_size",
                        "innodb_flush_log_at_trx_commit", "max_connections", "tmp_table_size",
                        "max_heap_table_size", "slow_query_log", "long_query_time", "bind_address", "local_infile",
                        "skip_name_resolve", "log_bin")),
    "redis": frozenset(("maxmemory", "maxmemory-policy", "save", "appendonly", "protected-mode", "bind",
                        "requirepass", "timeout", "tcp-keepalive")),
    "nginx": frozenset(("worker_processes", "worker_connections", "keepalive_timeout", "client_max_body_size",
                        "gzip", "server_tokens", "ssl_protocols")),
    "opensearch": frozenset(("xms", "xmx")),
    "node": frozenset(("node_env", "max_old_space_size")),
    "varnish": frozenset(("storage",)),
    "container": frozenset(("mem_limit", "cpus")),
    "host": frozenset(("mem_total", "cpus")),
}
FLAVOURS = {"php": ("fpm", "apache2", "cli", "docker"), "mysql": ("mysql", "mariadb"), "redis": ("redis", "valkey"),
            "opensearch": ("opensearch", "elasticsearch")}
RE_VERSION = re.compile(r"^[0-9][0-9A-Za-z.+~:-]{0,39}$")
CONTAINERS_MAX = 500
RESERVED = ("@version", "@flavour", "@files")
VALUE_MAX = 200
FILES_MAX = 20
PATH_MAX = 512


def _mem(v) -> str:
    return str(meta.i(v, 0, 1 << 50) or 0)


def _cpus(v) -> str:
    if isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= 4096:
        return format(float(v), "g")
    return "0"


def _value(v) -> str | None:
    """An allowed value as stored text (at most VALUE_MAX characters), None when not a str/int/float."""
    if isinstance(v, bool) or not isinstance(v, (str, int, float)):
        return None
    return meta.s(str(v)[:VALUE_MAX], VALUE_MAX)


def handle(conn, settings, server, path, name, collected_at) -> None:
    doc = meta.load_json(path, CAP)
    if not isinstance(doc, dict) or doc.get("schema") != 1:
        raise ValueError("configs.json: schema 1 expected")
    sid = server["id"]
    rows: list[tuple] = []
    host = doc.get("host") if isinstance(doc.get("host"), dict) else {}
    rows.append(("", "host", "mem_total", _mem(host.get("mem_total"))))
    rows.append(("", "host", "cpus", _cpus(host.get("cpus"))))
    seen: set[tuple[str, str]] = set()
    for c in meta.lst(doc.get("containers"), CONTAINERS_MAX):
        if not isinstance(c, dict):
            continue
        raw = c.get("name")
        if raw == "":
            n = ""
        else:
            n = meta.name(raw)
            if not n:
                continue
            rows.append((n, "container", "mem_limit", _mem(c.get("mem_limit"))))
            rows.append((n, "container", "cpus", _cpus(c.get("cpus"))))
        for r in meta.lst(c.get("runtimes"), 16):
            if not isinstance(r, dict) or r.get("runtime") not in RUNTIMES or (n, r["runtime"]) in seen:
                continue
            rt = r["runtime"]
            seen.add((n, rt))
            ver = r.get("version")
            rows.append((n, rt, "@version", ver if isinstance(ver, str) and RE_VERSION.match(ver) else ""))
            fl = r.get("flavour")
            rows.append((n, rt, "@flavour", fl if isinstance(fl, str) and fl in FLAVOURS.get(rt, ()) else ""))
            files = [meta.s(f, PATH_MAX) for f in meta.lst(r.get("files"), FILES_MAX) if isinstance(f, str)]
            rows.append((n, rt, "@files", json.dumps(files)))
            values = r.get("values") if isinstance(r.get("values"), dict) else {}
            for k, v in values.items():
                if k in ALLOWED_KEYS[rt]:
                    text = _value(v)
                    if text is not None:
                        rows.append((n, rt, k, text))
    conn.execute("DELETE FROM config_facts WHERE server_id = ?", (sid,))
    conn.executemany("INSERT OR REPLACE INTO config_facts (server_id, container, runtime, key, value, source, at)"
                     " VALUES (?, ?, ?, ?, ?, 'file', ?)", [(sid, *row, collected_at) for row in rows])


meta.register(meta.Member(MEMBER, CAP, handle))


# ---- read side ----

LIVE_MAX = 500
LIVE_SKIP = frozenset(("id", "status", "error", "rows"))
LIVE_CHECKS = (("mysql.vars", "mysql", "mysql"), ("mysql.version", "mysql", "mysql"),
               ("redis.config", "redis", "redis"))       # (check_id, store, runtime)
RE_VERSION_TEXT = re.compile(r"[0-9]+\.[0-9]+(\.[0-9]+)?")


def _has_table(conn, name: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None


def _scalar(v) -> bool:
    return isinstance(v, (str, int, float)) and not isinstance(v, bool)


def _parse(data: object) -> object:
    if isinstance(data, (str, bytes)):
        try:
            return json.loads(data)
        except (ValueError, RecursionError):
            return None
    return data


def live_rows(data: object) -> dict[str, str]:
    """name → value of a datastore_results.data value (rows of pairs, rows of dicts, or a flat object)."""
    data = _parse(data)
    if not isinstance(data, dict):
        return {}
    out: dict[str, str] = {}

    def put(n, v):
        if len(out) < LIVE_MAX and isinstance(n, str) and n and _scalar(v):
            out[n.lower()] = str(v)[:VALUE_MAX]

    rows = data.get("rows")
    if isinstance(rows, list):
        for r in rows:
            if isinstance(r, list) and len(r) >= 2:
                put(r[0], r[1])
            elif isinstance(r, dict):
                put(r.get("name", r.get("Variable_name")), r.get("value", r.get("Value")))
        return out
    for k, v in data.items():
        if k not in LIVE_SKIP:
            put(k, v)
    return out


def stores_of(conn, server_id: int, project_key: str) -> list[dict]:
    row = conn.execute("SELECT facts FROM projects WHERE server_id = ? AND key = ? AND gone_at IS NULL",
                       (server_id, project_key)).fetchone()
    try:
        facts = json.loads(row["facts"]) if row else {}
    except (ValueError, TypeError):
        return []
    stores = facts.get("stores") if isinstance(facts, dict) else None
    out = []
    for st in stores if isinstance(stores, list) else []:
        if isinstance(st, dict):
            out.append({k: st[k] if isinstance(st.get(k), str) else "" for k in ("store", "role", "target")})
    return out


def project_containers(conn, server_id: int, project_key: str) -> list[str]:
    names = {r["name"] for r in conn.execute(
        "SELECT name FROM containers WHERE server_id = ? AND project_key = ? AND gone_at IS NULL",
        (server_id, project_key))}
    for st in stores_of(conn, server_id, project_key):
        t = st["target"]
        if t and conn.execute("SELECT 1 FROM config_facts WHERE server_id = ? AND container = ? LIMIT 1",
                              (server_id, t)).fetchone():
            names.add(t)
    return sorted(names)


def _float(v: str) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _int(v: str) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _runtime(out: dict, name: str, runtime: str) -> dict:
    return out["containers"][name]["runtimes"].setdefault(
        runtime, {"version": "", "flavour": "", "files": [], "values": {}})


def _live_target(conn, server_id, project_key, out, containers, store, runtime) -> str | None:
    for st in stores_of(conn, server_id, project_key):
        if st["store"] == store:
            if st["target"] in containers:
                return st["target"]
            break
    for n in containers:
        if runtime in out["containers"][n]["runtimes"]:
            return n
    return None


def _merge_live(conn, server_id: int, project_key: str, out: dict, containers: list[str]) -> None:
    for check, store, runtime in LIVE_CHECKS:
        row = conn.execute(
            "SELECT data FROM datastore_results WHERE server_id = ? AND project_key = ? AND check_id = ?"
            " AND status IN ('ok', 'finding') ORDER BY at DESC LIMIT 1", (server_id, project_key, check)).fetchone()
        if row is None:
            continue
        target = _live_target(conn, server_id, project_key, out, containers, store, runtime)
        if target is None:
            continue
        rt = _runtime(out, target, runtime)
        data = _parse(row["data"])
        pairs = live_rows(data)
        if check == "mysql.vars":
            for k, v in pairs.items():
                k = k.replace("-", "_")
                if k in ALLOWED_KEYS["mysql"]:
                    rt["values"][k] = {"value": v, "origin": "live"}
        elif check == "mysql.version":
            text = ""
            rows = data.get("rows") if isinstance(data, dict) else None
            if isinstance(rows, list) and rows and isinstance(rows[0], list) and rows[0]:
                text = str(rows[0][0])
            elif pairs:
                text = next(iter(pairs.values()))
            elif isinstance(data, dict) and _scalar(data.get("version")):
                text = str(data["version"])
            text = text[:VALUE_MAX]
            m = RE_VERSION_TEXT.search(text)
            if m and not rt["version"]:
                rt["version"] = m.group(0)
            if text and not rt["flavour"]:
                rt["flavour"] = "mariadb" if "mariadb" in text.lower() else "mysql"
        else:
            auth = pairs.pop("auth_required", None)
            if auth in ("yes", "no"):
                pairs["requirepass"] = "set" if auth == "yes" else "unset"
            for k, v in pairs.items():
                if k not in ALLOWED_KEYS["redis"]:
                    continue
                if k == "save" and v not in ("on", "off", "default"):
                    v = "off" if v == "" else "on"
                rt["values"][k] = {"value": v, "origin": "live"}


def load(conn, server_id: int, project_key: str, containers: list[str]) -> dict:
    """Config facts of these containers (file facts, live values merged over them) plus the host memory/cpus."""
    out: dict = {"host": {"mem_total": 0, "cpus": 0.0}, "at": "", "containers": {}}
    for r in conn.execute("SELECT key, value FROM config_facts WHERE server_id = ? AND container = '' AND"
                          " runtime = 'host'", (server_id,)):
        if r["key"] == "mem_total":
            out["host"]["mem_total"] = _int(r["value"])
        elif r["key"] == "cpus":
            out["host"]["cpus"] = _float(r["value"])
    names = [n for n in dict.fromkeys(containers) if isinstance(n, str) and n]
    for n in names:
        ct = out["containers"][n] = {"mem_limit": 0, "cpus": 0.0, "runtimes": {}}
        for r in conn.execute("SELECT runtime, key, value, at FROM config_facts WHERE server_id = ? AND container = ?"
                              " ORDER BY runtime, key", (server_id, n)):
            out["at"] = max(out["at"], r["at"])
            rt_name, k, v = r["runtime"], r["key"], r["value"]
            if rt_name == "container":
                if k == "mem_limit":
                    ct["mem_limit"] = _int(v)
                elif k == "cpus":
                    ct["cpus"] = _float(v)
                continue
            rt = _runtime(out, n, rt_name)
            if k == "@version":
                rt["version"] = v
            elif k == "@flavour":
                rt["flavour"] = v
            elif k == "@files":
                try:
                    files = json.loads(v)
                except ValueError:
                    files = []
                rt["files"] = [f for f in files if isinstance(f, str)] if isinstance(files, list) else []
            else:
                rt["values"][k] = {"value": v, "origin": "file"}
    if names and _has_table(conn, "datastore_results"):
        _merge_live(conn, server_id, project_key, out, names)
    return out
