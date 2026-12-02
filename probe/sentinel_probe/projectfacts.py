"""Part `projectfacts` (design §5.3): manifests, Dockerfiles, compose files, .env keys, data stores, docs."""
from __future__ import annotations

import hashlib
import os
import re
from urllib.parse import urlsplit

from . import discovery, kit

DEPS_MAX = 200
ITEMS_MAX = 50
SERVICES_MAX = 100
COMPOSE_MAX = 256 << 10
DOCKERFILE_MAX = 256 << 10
LIST_KEYS = ("depends_on", "ports", "networks", "volumes", "environment")


def _s(v, n: int = 300) -> str:
    return v[:n] if isinstance(v, str) else ""


def _strmap(obj, n: int = DEPS_MAX) -> dict:
    if not isinstance(obj, dict):
        return {}
    out = {}
    for k, v in obj.items():
        if isinstance(k, str) and isinstance(v, str) and len(out) < n:
            out[k[:128]] = v[:128]
    return out


def composer_facts(data: dict) -> dict:
    """name, description, type, require, script names; repositories/config/extra are never read."""
    scripts = data.get("scripts")
    return {"name": _s(data.get("name"), 128), "description": _s(data.get("description")),
            "type": _s(data.get("type"), 128), "require": _strmap(data.get("require")),
            "scripts": [k[:128] for k in scripts if isinstance(k, str)][:ITEMS_MAX] if isinstance(scripts, dict) else []}


def package_facts(legacy, data: dict) -> dict:
    scripts = data.get("scripts")
    deps = _strmap(data.get("dependencies"))
    for k, v in _strmap(data.get("devDependencies")).items():
        if len(deps) < DEPS_MAX:
            deps.setdefault(k, v)
    return {"name": _s(data.get("name"), 128), "description": _s(data.get("description")),
            "scripts": {k[:128]: legacy.redact(v)[:200] for k, v in list(scripts.items())[:ITEMS_MAX]
                        if isinstance(k, str) and isinstance(v, str)} if isinstance(scripts, dict) else {},
            "deps": deps, "engines": _strmap(data.get("engines"), ITEMS_MAX)}


def dockerfile_facts(text: str) -> dict:
    """FROM images (the x of `FROM x AS y`), EXPOSE values, the last USER; `\\` continuations joined."""
    out = {"from": [], "expose": [], "user": ""}
    parts = []
    for raw in text[:DOCKERFILE_MAX].splitlines():
        line = raw.strip()
        if not parts and (not line or line.startswith("#")):
            continue
        if line.endswith("\\"):
            parts.append(line[:-1])
            continue
        parts.append(line)
        words = " ".join(p for p in parts if p).split()
        parts = []
        if not words:
            continue
        op, args = words[0].upper(), words[1:]
        if op == "FROM":
            args = [a for a in args if not a.startswith("--")]
            if args and len(out["from"]) < 20:
                out["from"].append(args[0][:256])
        elif op == "EXPOSE":
            out["expose"] += [a[:256] for a in args][:20 - len(out["expose"])]
        elif op == "USER" and args:
            out["user"] = args[0][:256]
    return out


def _scalar(v: str) -> str:
    v = v.strip()
    if " #" in v:
        v = v.split(" #", 1)[0].rstrip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    return v[:256]


def _new_service(name: str) -> dict:
    return {"name": name[:128], "image": "", "build": "", "depends_on": [], "ports": [], "networks": [], "volumes": [],
            "healthcheck": False, "env_keys": []}


def _feed(svc: dict, key: str, item: str, is_list: bool) -> None:
    """One `- x` list item or `x: y` mapping key below `key` of a service."""
    if key == "build":
        if not is_list and item.split(":", 1)[0].strip() == "context" and ":" in item:
            svc["build"] = _scalar(item.split(":", 1)[1])
        return
    if key not in LIST_KEYS or len(svc["env_keys" if key == "environment" else key]) >= ITEMS_MAX:
        return
    if key == "environment":
        k = item.split("=", 1)[0] if is_list else item.split(":", 1)[0]
        k = _scalar(k)[:128]
        if k:
            svc["env_keys"].append(k)
    elif is_list:
        v = _scalar(item)
        if v:
            svc[key].append(v)
    else:
        name = _scalar(item.split(":", 1)[0])
        if name:
            svc[key].append(name)


def compose_services(text: str):
    """The services of a compose file in the two-space block subset; None outside that subset."""
    if len(text) > COMPOSE_MAX:
        return None
    out, svc, key, inside = [], None, "", False
    for line in text.splitlines():
        body = line.lstrip(" ")
        if not body or body.startswith("#"):
            continue
        if body[0] == "\t" or "\t" in line[:len(line) - len(body)]:
            return None
        indent = len(line) - len(body)
        if indent % 2:
            return None
        if indent == 0:
            k, _, rest = body.partition(":")
            inside, svc, key = k.strip() == "services", None, ""
            if inside and _scalar(rest):
                return None
            continue
        if not inside:
            continue
        is_list = body.startswith("- ") or body == "-"
        item = body[2:] if is_list else body
        if indent == 2:
            if is_list or ":" not in body or _scalar(body.split(":", 1)[1]):
                return None
            if len(out) >= SERVICES_MAX:
                svc = None
                continue
            svc = _new_service(_scalar(body.split(":", 1)[0]))
            out.append(svc)
            key = ""
            continue
        if svc is None:
            continue
        if indent == 4 and not is_list:
            k, _, rest = body.partition(":")
            key, rest = k.strip(), _scalar(rest)
            if rest[:1] in ("{", "[") and key in LIST_KEYS + ("build",):
                return None
            if key == "image":
                svc["image"] = rest
            elif key == "build" and rest:
                svc["build"] = rest
            elif key == "healthcheck":
                svc["healthcheck"] = True
            continue
        if (indent == 6 or (indent == 4 and is_list)) and key:
            _feed(svc, key, item, is_list)
    return out


ENV_FILES = (".env", ".env.local", ".env.production")
ENV_ALLOW = ("APP_ENV", "APP_DEBUG", "APP_URL", "NODE_ENV", "MAGE_MODE", "DB_CONNECTION", "DB_HOST", "DB_PORT",
             "DB_DATABASE", "REDIS_HOST", "REDIS_PORT", "CACHE_DRIVER", "CACHE_STORE", "SESSION_DRIVER",
             "QUEUE_CONNECTION", "MAIL_MAILER", "MAIL_HOST", "LOG_LEVEL", "WP_ENV", "WP_DEBUG")
RE_ENV_VALUE = re.compile(r"^[A-Za-z0-9_.:/@-]{0,200}$")
RE_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
RE_AT_HOST = re.compile(r"@[A-Za-z0-9]")
RE_WP = re.compile(r"define\(\s*['\"](DB_HOST|DB_NAME|DB_USER|DB_PASSWORD)['\"]\s*,\s*['\"]([^'\"\n]{0,256})['\"]\s*\)")
KEYS_MAX = 300
ENV_READ_MAX = 256 << 10
DOC_FIRST = ("README.md", "README", "readme.md", "README.rst")
DOC_MORE = ("INSTALL.md", "DEPLOY.md", "DEPLOYMENT.md", "docs/README.md")
DOC_MAX = 48 << 10
DOCS_MAX = 300
DOC_READ_MAX = 4 << 20
COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")


def env_pairs(text: str) -> dict:
    """KEY -> value of a .env text (internal, never shipped); `export ` and quotes stripped."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if not RE_ENV_KEY.match(k):
            continue
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[k] = v
    return out


def env_facts(name: str, pairs: dict) -> dict:
    keys = sorted(pairs)[:KEYS_MAX]
    values = {k: pairs[k] for k in keys if k in ENV_ALLOW and RE_ENV_VALUE.match(pairs[k])
              and not RE_AT_HOST.search(pairs[k])}
    return {"file": name, "keys": keys, "values": values}


def _store(store: str, role: str, frm: str, host, port="", name="", user=False, password=False) -> dict:
    return {"store": store, "role": role, "from": frm, "host": str(host or "")[:253], "port": str(port or "")[:16],
            "name": str(name or "")[:128], "user_set": bool(user), "password_set": bool(password), "target": ""}


def _hostport(value: str) -> tuple:
    value = str(value or "")
    if value.count(":") == 1:
        h, p = value.split(":", 1)
        return h, p if p.isdigit() else ""
    return value, ""


def stores_from_env(pairs: dict, frm: str = ".env") -> list:
    out = []
    if pairs.get("DB_HOST"):
        conn = (pairs.get("DB_CONNECTION") or "mysql")[:32]
        out.append(_store(conn, "db", frm, pairs["DB_HOST"], pairs.get("DB_PORT", ""), pairs.get("DB_DATABASE", ""),
                          pairs.get("DB_USERNAME"), pairs.get("DB_PASSWORD")))
    if pairs.get("REDIS_HOST"):
        out.append(_store("redis", "cache", frm, pairs["REDIS_HOST"], pairs.get("REDIS_PORT", ""),
                          password=pairs.get("REDIS_PASSWORD") not in (None, "", "null")))
    url = pairs.get("DATABASE_URL") or ""
    if url:
        try:
            u = urlsplit(url[:512])
            port = u.port
        except ValueError:
            u, port = None, None
        if u is not None and u.hostname:
            scheme = {"postgresql": "postgres", "pgsql": "postgres", "mariadb": "mysql"}.get(u.scheme, u.scheme)
            out.append(_store(scheme[:32] or "db", "db", frm, u.hostname, port or "", u.path.lstrip("/"),
                              u.username, u.password))
    return out


def _get(tree, *keys):
    for k in keys:
        if not isinstance(tree, dict):
            return None
        tree = tree.get(k)
    return tree


def stores_from_env_php(legacy, text: str) -> list:
    """db, cache, session, queue and search stores of a Magento app/etc/env.php (read as text, never run)."""
    if len(text) > 1 << 20:
        return []
    out = []
    db = legacy.parse_env_php(text)
    if db:
        out.append(_store("mysql", "db", "env.php", db.get("host"), db.get("port"), db.get("dbname"),
                          db.get("username"), db.get("password")))
    toks = legacy._php_tokens(text)
    if not toks or toks[0] != ("kw", "return"):
        return out
    try:
        tree, _ = legacy._php_value(toks, 1)
    except (ValueError, RecursionError):
        return out
    seen = set()
    for fe in (_get(tree, "cache", "frontend") or {}).values() if isinstance(_get(tree, "cache", "frontend"), dict) else []:
        opts = _get(fe, "backend_options")
        if isinstance(opts, dict) and opts.get("server") and (opts.get("server"), opts.get("port")) not in seen:
            seen.add((opts.get("server"), opts.get("port")))
            out.append(_store("redis", "cache", "env.php", opts.get("server"), opts.get("port"),
                              password=bool(opts.get("password"))))
    r = _get(tree, "session", "redis")
    if isinstance(r, dict) and r.get("host"):
        out.append(_store("redis", "session", "env.php", r.get("host"), r.get("port"), password=bool(r.get("password"))))
    q = _get(tree, "queue", "amqp")
    if isinstance(q, dict) and q.get("host"):
        out.append(_store("rabbitmq", "queue", "env.php", q.get("host"), q.get("port"), q.get("virtualhost", ""),
                          q.get("user"), q.get("password")))
    search = _get(tree, "system", "default", "catalog", "search")
    if isinstance(search, dict):
        for engine in ("opensearch", "elasticsearch8", "elasticsearch7", "elasticsearch"):
            host = search.get(engine + "_server_hostname")
            if host:
                out.append(_store("opensearch" if engine == "opensearch" else "elasticsearch", "search", "env.php",
                                  host, search.get(engine + "_server_port")))
                break
    return out


def stores_from_wp(text: str) -> list:
    found = {}
    for m in RE_WP.finditer(text[:1 << 20]):
        found.setdefault(m.group(1), m.group(2))
    if not found:
        return []
    host, port = _hostport(found.get("DB_HOST", ""))
    return [_store("mysql", "db", "wp-config.php", host, port, found.get("DB_NAME", ""), found.get("DB_USER"),
                   found.get("DB_PASSWORD"))]


def store_target(store: dict, records: list, containers: list) -> str:
    """The record whose name or network alias equals the store's host, the project's own containers first."""
    host = store.get("host") or ""
    if not host:
        return ""
    hits = [r.get("name") or "" for r in records if isinstance(r, dict) and (
        r.get("name") == host or any(host in (n.get("aliases") or []) for n in r.get("networks") or []))]
    own = [h for h in hits if h in containers]
    return (own or hits or [""])[0]


def _exists(legacy, path: str, rel: str) -> bool:
    try:
        fd = legacy.open_dir(path)
    except OSError:
        return False
    try:
        return discovery._mode_at(fd, rel) == discovery.stat.S_IFREG
    finally:
        os.close(fd)


def doc_names(legacy, path: str) -> list:
    first = [n for n in DOC_FIRST if _exists(legacy, path, n)][:1]
    return first + [n for n in DOC_MORE if _exists(legacy, path, n)][:2]


def _doc_bytes(legacy, data: bytes) -> bytes:
    text = legacy.redact_lines(data.decode("utf-8", "replace")[:DOC_MAX])
    return text.encode("utf-8")[:DOC_MAX].decode("utf-8", "ignore").encode("utf-8")


def _text(legacy, path: str, rel: str, limit: int) -> str:
    data = legacy.safe_read(path, rel, limit)
    return data.decode("utf-8", "replace") if data is not None else ""


def _markers(p: dict) -> set:
    fb = p.get("found_by") or []
    return {f[7:] for f in fb if isinstance(f, str) and f.startswith("marker:")} | ({".git"} if "git" in fb else set())


def _project_facts(ctx, p: dict, records: list, truncated: list) -> None:
    legacy, path = ctx.legacy, p.get("path") or ""
    top = _markers(p)
    places = [("", top)] + [(c.get("rel") or "", set(c.get("markers") or [])) for c in p.get("components") or []]
    man = {}
    comp = discovery.read_json(legacy, path, "composer.json")
    if comp:
        man["composer"] = composer_facts(comp)
    pkg = discovery.read_json(legacy, path, "package.json")
    if pkg:
        man["package"] = package_facts(legacy, pkg)
    p["manifests"] = man
    docker = {"dockerfiles": [], "compose": []}
    for rel, marks in places:
        base = os.path.join(path, rel) if rel else path
        if "Dockerfile" in marks or (not rel and _exists(legacy, path, "Dockerfile")):
            f = dockerfile_facts(_text(legacy, base, "Dockerfile", 1 << 20))
            docker["dockerfiles"].append(dict(rel=os.path.join(rel, "Dockerfile") if rel else "Dockerfile", **f))
        for name in COMPOSE_NAMES:
            if name not in marks and not (not rel and _exists(legacy, path, name)):
                continue
            file = os.path.join(rel, name) if rel else name
            data = legacy.safe_read(base, name, COMPOSE_MAX)
            services = compose_services(data.decode("utf-8", "replace")) if data is not None else None
            if services is None:
                services = []
                truncated.append("compose:" + (os.path.join(p.get("name") or "", file))[:300])
            docker["compose"].append({"file": file, "services": services})
    p["docker"] = docker
    pairs, env_file = {}, ""
    for name in ENV_FILES:
        data = legacy.safe_read(path, name, ENV_READ_MAX)
        if data is not None:
            pairs, env_file = env_pairs(data.decode("utf-8", "replace")), name
            break
    p["env"] = env_facts(env_file, pairs)
    stores = stores_from_env(pairs, env_file or ".env") if env_file else []
    for rel, marks in places:
        base = os.path.join(path, rel) if rel else path
        if "app/etc/env.php" in marks or "bin/magento" in marks:
            stores += stores_from_env_php(legacy, _text(legacy, base, "app/etc/env.php", 1 << 20))
        if "wp-config.php" in marks:
            stores += stores_from_wp(_text(legacy, base, "wp-config.php", 1 << 20))
    containers = p.get("containers") or []
    for st in stores:
        st["target"] = store_target(st, records, containers)
    p["stores"] = stores[:ITEMS_MAX]


@kit.collector("projectfacts", budget=120.0, after=("discovery",), config="docs")
def collect(ctx) -> None:
    """manifests, docker, env, stores, docs of every project; doc members on inventory runs."""
    disc = ctx.share.get("discovery") or {}
    truncated = disc.setdefault("truncated", [])
    records = (ctx.share.get("topology") or {}).get("containers") or []
    shipped = 0
    for p in disc.get("projects") or []:
        if kit.left(ctx) < 2:
            if "projects" not in truncated:
                truncated.append("projects")
            break
        _project_facts(ctx, p, records, truncated)
        docs = []
        for name in doc_names(ctx.legacy, p.get("path") or ""):
            data = ctx.legacy.safe_read(p["path"], name, DOC_READ_MAX)
            if data is None:
                continue
            doc = _doc_bytes(ctx.legacy, data)
            docs.append({"name": name, "bytes": len(doc), "sha256": hashlib.sha256(doc).hexdigest()})
            if ctx.kind != "inventory":
                continue
            if shipped >= DOCS_MAX:
                if "docs" not in truncated:
                    truncated.append("docs")
                continue
            try:
                ctx.put(f"meta/docs/{p.get('name')}/{name}", doc)
                shipped += 1
            except ValueError:       # a name the bundle cannot carry (docs/README.md, odd project names)
                pass
        p["docs"] = docs
