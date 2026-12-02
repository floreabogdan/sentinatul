"""Part `topology` (design §5.2): containers, networks, volumes from ONE `docker inspect`, never a secret."""
from __future__ import annotations

import ipaddress
import json
import os
import re
from urllib.parse import urlsplit

from . import kit

COMPOSE_LABELS = ("com.docker.compose.project", "com.docker.compose.service",
                  "com.docker.compose.project.working_dir", "com.docker.compose.project.config_files")
DEPENDS_LABEL = "com.docker.compose.depends_on"
CONTAINERS_MAX = 300
NETWORKS_MAX = 100
VOLUMES_MAX = 300
PER_CONTAINER_MAX = 50
RE_SVC = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
RE_PROTO = re.compile(r"^[a-z]{1,8}$")
NAME_MAX = 128
PATH_MAX = 512
ZERO_TIME = "0001-01-01T00:00:00Z"


def _get(d, *keys):
    """d[k1][k2]... or None unless every step is a dict."""
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def _s(v, n: int = NAME_MAX) -> str:
    return v[:n] if isinstance(v, str) else ""


def _int(v, default=0):
    return v if isinstance(v, int) and not isinstance(v, bool) else default


def _bool(v) -> bool:
    return v is True


def _time(v) -> str:
    v = _s(v, 64)
    return "" if v == ZERO_TIME else v


def parse_depends(label: str) -> list:
    """`db:service_started:false,redis:...` -> ["db", "redis"] (bad names dropped)."""
    out = []
    if not isinstance(label, str):
        return out
    for item in label.split(",")[:PER_CONTAINER_MAX * 2]:
        name = item.split(":", 1)[0].strip()
        if RE_SVC.match(name) and name not in out:
            out.append(name)
        if len(out) >= PER_CONTAINER_MAX:
            break
    return out


def classify(objs) -> tuple:
    """(containers, networks, volumes) of a mixed `docker inspect` answer; anything else dropped."""
    cs, ns, vs = [], [], []
    for o in objs if isinstance(objs, list) else []:
        if not isinstance(o, dict):
            continue
        if "State" in o:
            cs.append(o)
        elif "IPAM" in o:
            ns.append(o)
        elif "Mountpoint" in o:
            vs.append(o)
    return cs, ns, vs


def _networks(insp) -> list:
    nets = _get(insp, "NetworkSettings", "Networks")
    out = []
    if not isinstance(nets, dict):
        return out
    for name, n in list(nets.items())[:PER_CONTAINER_MAX]:
        if not isinstance(name, str) or not isinstance(n, dict):
            continue
        aliases = n.get("Aliases")
        aliases = [_s(a) for a in aliases[:PER_CONTAINER_MAX] if isinstance(a, str)] if isinstance(aliases, list) else []
        out.append({"name": _s(name), "ip": _s(n.get("IPAddress"), 64), "aliases": aliases})
    return out


def _ports(insp) -> list:
    ports = _get(insp, "NetworkSettings", "Ports")
    out = []
    if not isinstance(ports, dict):
        return out
    for key, binds in list(ports.items())[:PER_CONTAINER_MAX]:
        if not isinstance(key, str) or "/" not in key:
            continue
        num, proto = key.split("/", 1)
        if not num.isdigit() or not 1 <= int(num) <= 65535 or not RE_PROTO.match(proto):
            continue
        port = int(num)
        if not isinstance(binds, list) or not binds:
            out.append({"host_ip": "", "host_port": None, "port": port, "proto": proto})
            continue
        for b in binds[:PER_CONTAINER_MAX]:
            if not isinstance(b, dict):
                continue
            hp = b.get("HostPort")
            hp = int(hp) if isinstance(hp, str) and hp.isdigit() and 1 <= int(hp) <= 65535 else None
            out.append({"host_ip": _s(b.get("HostIp"), 64), "host_port": hp, "port": port, "proto": proto})
    return out[:PER_CONTAINER_MAX]


def _mounts(insp) -> list:
    mounts = insp.get("Mounts") if isinstance(insp, dict) else None
    out = []
    if not isinstance(mounts, list):
        return out
    for m in mounts[:PER_CONTAINER_MAX]:
        if not isinstance(m, dict):
            continue
        typ = _s(m.get("Type"), 16)
        src = m.get("Name") if typ == "volume" else m.get("Source")
        out.append({"type": typ, "source": _s(src, PATH_MAX if typ != "volume" else NAME_MAX),
                    "dest": _s(m.get("Destination"), PATH_MAX), "rw": _bool(m.get("RW"))})
    return out


def _healthcheck(insp) -> bool:
    test = _get(insp, "Config", "Healthcheck", "Test")
    return isinstance(test, list) and bool(test) and test[0] != "NONE"


def container_record(insp: dict) -> dict:
    """The §5.2 container shape of one `docker inspect` container object."""
    labels = _get(insp, "Config", "Labels")
    labels = labels if isinstance(labels, dict) else {}
    files = labels.get(COMPOSE_LABELS[3])
    files = [_s(f.strip(), PATH_MAX) for f in files.split(",")[:PER_CONTAINER_MAX] if f.strip()] \
        if isinstance(files, str) else []
    nano = _int(_get(insp, "HostConfig", "NanoCpus"))
    return {
        "name": _s(_get(insp, "Name")).lstrip("/"),
        "id": _s(_get(insp, "Id"), 12),
        "image": _s(_get(insp, "Config", "Image")),
        "image_id": _s(_get(insp, "Image")),
        "state": _s(_get(insp, "State", "Status"), 32),
        "health": _s(_get(insp, "State", "Health", "Status"), 32),
        "exit": _int(_get(insp, "State", "ExitCode")),
        "oom_killed": _bool(_get(insp, "State", "OOMKilled")),
        "restarts": _int(_get(insp, "RestartCount")),
        "started": _time(_get(insp, "State", "StartedAt")),
        "finished": _time(_get(insp, "State", "FinishedAt")),
        "restart_policy": _s(_get(insp, "HostConfig", "RestartPolicy", "Name"), 32),
        "compose": {"project": _s(labels.get(COMPOSE_LABELS[0])), "service": _s(labels.get(COMPOSE_LABELS[1])),
                    "workdir": _s(labels.get(COMPOSE_LABELS[2]), PATH_MAX), "files": files},
        "depends_on": parse_depends(labels.get(DEPENDS_LABEL)),
        "networks": _networks(insp),
        "ports": _ports(insp),
        "mounts": _mounts(insp),
        "healthcheck": _healthcheck(insp),
        "user": _s(_get(insp, "Config", "User")),
        "mem_limit": _int(_get(insp, "HostConfig", "Memory")),
        "cpus": nano / 1e9,
        "rollback": [],
        "isolated": False,
        "protected": False,
    }


def network_record(obj: dict) -> dict:
    cfg = _get(obj, "IPAM", "Config")
    subnet = ""
    if isinstance(cfg, list):
        for c in cfg:
            if isinstance(c, dict) and isinstance(c.get("Subnet"), str):
                subnet = _s(c["Subnet"], 64)
                break
    return {"name": _s(_get(obj, "Name")), "driver": _s(_get(obj, "Driver"), 32), "subnet": subnet,
            "internal": _bool(_get(obj, "Internal"))}


def volume_record(obj: dict) -> dict:
    return {"name": _s(_get(obj, "Name")), "driver": _s(_get(obj, "Driver"), 32)}


def pid_of(insp: dict) -> int:
    """State.Pid (for `seen`, never shipped); 0 when absent."""
    return _int(_get(insp, "State", "Pid"))


UPSTREAMS_MAX = 50
UPSTREAM_SERVERS_MAX = 20
ROOTS_MAX = 20
NGINX_TEXT_MAX = 4 << 20
RE_UPSTREAM = re.compile(r"(?:^|[;{}\s])upstream\s+([A-Za-z0-9_.-]{1,128})\s*\{([^{}]{0,65536})\}")


def _upstreams(text: str) -> dict:
    out = {}
    for m in RE_UPSTREAM.finditer(text):
        if len(out) >= UPSTREAMS_MAX:
            break
        name = m.group(1)
        if not RE_SVC.match(name) or name in out:
            continue
        servers = []
        for stmt in m.group(2).split(";"):
            words = stmt.split()
            if len(words) >= 2 and words[0] == "server":
                servers.append(words[1][:PATH_MAX])
                if len(servers) >= UPSTREAM_SERVERS_MAX:
                    break
        out[name] = servers
    return out


def _server_extra(legacy, body: str) -> tuple:
    """(fastcgi_pass, location roots) of one server body: one split pass, a stack of location flags."""
    fastcgi, roots, stack, in_loc, stmt = "", [], [], 0, ""
    for tok in re.split(r"([;{}])", body):
        if tok == "{":
            is_loc = stmt.split()[:1] == ["location"]
            stack.append(is_loc)
            in_loc += is_loc
            stmt = ""
        elif tok == "}":
            if stack:
                in_loc -= stack.pop()
            stmt = ""
        elif tok == ";":
            words = stmt.split()
            if len(words) >= 2:
                if words[0] == "root" and in_loc and len(roots) < ROOTS_MAX:
                    roots.append(words[1][:PATH_MAX])
                elif words[0] == "fastcgi_pass" and not fastcgi:
                    fastcgi = legacy.mask_userinfo(words[1])[:PATH_MAX]
            stmt = ""
        else:
            stmt = tok
    return fastcgi, roots


def nginx_extra(legacy, path: str, text: str) -> list:
    """Per `server {}` block of the file (same order as legacy.nginx_vhosts): fastcgi_pass, location roots, and
    the file's upstream blocks (the same dict in every entry)."""
    text = re.sub(r"#[^\n]*", "", text if isinstance(text, str) else "")[:NGINX_TEXT_MAX]
    ups = _upstreams(text)
    out = []
    for body in legacy._blocks(text, "server"):
        fastcgi, roots = _server_extra(legacy, body)
        out.append({"fastcgi_pass": fastcgi, "roots": roots, "upstreams": ups})
    return out


SEEN_MAX = 2000
EPHEMERAL = 32768
RE_CONTAINER_FILE = re.compile(r"^container ([0-9a-f]{12})[0-9a-f]*:")
LOOPBACK = ("127.0.0.1", "localhost", "0.0.0.0", "::1", "::")


def gateway_of(obj: dict) -> str:
    """IPAM.Config[0].Gateway of a network inspect object, "" when absent."""
    cfg = _get(obj, "IPAM", "Config")
    return _s(_get(cfg[0], "Gateway"), 64) if isinstance(cfg, list) and cfg else ""


def _ip(x) -> str:
    try:
        return str(ipaddress.ip_address(x))
    except ValueError:
        return ""


def _hostport(target: str) -> tuple:
    """(host, port or None) of a proxy_pass URL or a bare `host:port`; ("", None) for unix: and junk."""
    target = target[:PATH_MAX]
    if not target or target.startswith("unix:"):
        return "", None
    if "://" in target:
        try:
            u = urlsplit(target)
            return (u.hostname or ""), u.port
        except ValueError:
            return "", None
    host, sep, port = target.rpartition(":")
    if not sep or not port.isdigit():
        host, port = target, ""
    host = host.strip("[]")
    return host, (int(port) if port and int(port) <= 65535 else None)


def _resolve(host: str, port, container: str, records: list) -> str:
    """The record a vhost target host names. Rules, in order, each by sorted record name:
    1. a record `name`; 2. an alias on a network the vhost's container is on (any network when the vhost is on
    the host); 3. a network `ip`; 4. loopback/0.0.0.0 with a port: the record publishing that host_port."""
    if not host:
        return ""
    recs = sorted(records, key=lambda r: r["name"])
    for r in recs:
        if r["name"] == host:
            return r["name"]
    mine = None
    if container:
        own = [r for r in recs if r["name"] == container]
        mine = {n["name"] for n in own[0]["networks"]} if own else set()
    for r in recs:
        for n in r["networks"]:
            if (mine is None or n["name"] in mine) and host in n["aliases"]:
                return r["name"]
    ip = _ip(host)
    if ip:
        for r in recs:
            if any(_ip(n["ip"]) == ip for n in r["networks"]):
                return r["name"]
    if (host in LOOPBACK or ip in LOOPBACK) and port:
        for r in recs:
            if any(p["host_port"] == port for p in r["ports"]):
                return r["name"]
    return ""


def _host_root(root, container: str, records: list) -> str:
    """Host path of a vhost root: as is on the host; through the container's bind mount with the longest
    `dest` prefix of root inside a container; no such bind mount -> ""."""
    root = root[:PATH_MAX] if isinstance(root, str) else ""
    if not container:
        return root
    own = [r for r in records if r["name"] == container]
    best = None
    for m in own[0]["mounts"] if own and root else []:
        d = m["dest"].rstrip("/")
        if m["type"] == "bind" and (root == d or root.startswith(d + "/")):
            if best is None or len(d) > len(best["dest"].rstrip("/")):
                best = m
    if best is None:
        return ""
    return (best["source"].rstrip("/") + root[len(best["dest"].rstrip("/")):])[:PATH_MAX]


def enrich_vhosts(vhosts: list, extras: dict, records: list) -> list:
    """NEW vhost dicts: the 1.x keys as they are plus fastcgi_pass, upstreams, container, target, host_root.
    extras[file] is matched by position among the nginx vhosts of that file; apache gets ""/{}.
    `container`: a file `container <id12>:/...` names the record with that id."""
    by_id = {r["id"]: r["name"] for r in records}
    seen_in_file: dict = {}
    out = []
    for v in vhosts:
        e = dict(v)
        ex = {}
        if v.get("server") == "nginx":
            i = seen_in_file.get(v.get("file"), 0)
            seen_in_file[v.get("file")] = i + 1
            lst = extras.get(v.get("file")) or []
            ex = lst[i] if i < len(lst) else {}
        m = RE_CONTAINER_FILE.match(v.get("file") or "")
        container = by_id.get(m.group(1), "") if m else ""
        ups = ex.get("upstreams") or {}
        fastcgi = _s(ex.get("fastcgi_pass"), PATH_MAX)
        hosts = []
        for t in [p for p in v.get("proxy_pass") or [] if isinstance(p, str)] + ([fastcgi] if fastcgi else []):
            host, port = _hostport(t)
            if host in ups:
                hosts.extend(_hostport(s) for s in ups[host])
            else:
                hosts.append((host, port))
        target = ""
        for host, port in hosts:
            target = _resolve(host, port, container, records)
            if target:
                break
        e.update(fastcgi_pass=fastcgi, upstreams=ups, container=container, target=target,
                 host_root=_host_root(v.get("root"), container, records))
        out.append(e)
    return out


def seen_pairs(socks: list, ip_owner: dict, gateways: set) -> tuple:
    """Observed connections: established sockets (state 01) of each container to a listening port (0A) of another
    container's IP, or to a gateway IP below EPHEMERAL (dst "host"). Rows sorted by (-n, src, dst, port)."""
    listen: dict = {}
    for name, ss in socks:
        for s in ss:
            if s.get("state") == "0A":
                listen.setdefault(name, set()).add(s["local"][1])
    count: dict = {}
    for src, ss in socks:
        for s in ss:
            if s.get("state") != "01":
                continue
            rip, rport = str(s["remote"][0]), s["remote"][1]
            dst = ip_owner.get(rip)
            if dst and dst != src and rport in listen.get(dst, ()):
                key = (src, dst, rport)
            elif rip in gateways and rport < EPHEMERAL:
                key = (src, "host", rport)
            else:
                continue
            count[key] = count.get(key, 0) + 1
    rows = sorted(({"src": k[0][:NAME_MAX], "dst": k[1][:NAME_MAX], "port": k[2], "n": n} for k, n in count.items()),
                  key=lambda r: (-r["n"], r["src"], r["dst"], r["port"]))
    return rows[:SEEN_MAX], len(rows) > SEEN_MAX


CMD_PS = ("docker", "ps", "-a", "-q", "--no-trunc")
CMD_NETS = ("docker", "network", "ls", "-q", "--no-trunc")
CMD_VOLS = ("docker", "volume", "ls", "-q")
CMD_INSPECT = ("docker", "inspect")
RE_HEXID = re.compile(r"^[0-9a-f]{12,64}$")
RE_VOLID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$")
IDS_MAX = 2000                  # per object kind, before the inspect
INSPECT_LIMIT = 64 << 20        # a cut answer would not parse
SEEN_CONTAINERS_MAX = 200


def legacy_facts(ctx) -> dict:
    """The 1.x facts of this build_bundle (probe.SHARE); {} when absent (a stubbed run)."""
    share = getattr(ctx.legacy, "SHARE", None)
    return share if isinstance(share, dict) else {}


def build(legacy, objs: list, socks: list, vhosts: list, texts: list) -> dict:
    """The complete meta/topology.json dict."""
    cs, ns, vs = classify(objs)
    truncated = []
    recs = sorted((container_record(c) for c in cs), key=lambda r: r["name"])
    if len(recs) > CONTAINERS_MAX:
        recs, truncated = recs[:CONTAINERS_MAX], truncated + ["containers"]
    nets = sorted((network_record(n) for n in ns), key=lambda r: r["name"])
    if len(nets) > NETWORKS_MAX:
        nets, truncated = nets[:NETWORKS_MAX], truncated + ["networks"]
    vols = sorted((volume_record(v) for v in vs), key=lambda r: r["name"])
    if len(vols) > VOLUMES_MAX:
        vols, truncated = vols[:VOLUMES_MAX], truncated + ["volumes"]
    ip_owner = {_ip(n["ip"]): r["name"] for r in recs for n in r["networks"] if _ip(n["ip"])}
    gateways = {_ip(g) for g in (gateway_of(n) for n in ns) if _ip(g)}
    seen, cut = seen_pairs(socks, ip_owner, gateways)
    if cut:
        truncated.append("seen")
    extras = {f: nginx_extra(legacy, f, t) for f, t in texts if isinstance(f, str)}
    return {"schema": 1, "containers": recs, "networks": nets, "volumes": vols, "seen": seen,
            "vhosts": enrich_vhosts([v for v in vhosts if isinstance(v, dict)], extras, recs),
            "truncated": truncated}


def _ids(out: bytes, rx) -> list:
    return [w for w in out.decode("utf-8", "replace").split() if rx.match(w)][:IDS_MAX]


@kit.collector("topology", budget=60.0, commands=(CMD_PS, CMD_NETS, CMD_VOLS, CMD_INSPECT))
def collect(ctx) -> None:
    """ONE `docker inspect` of every container (stopped too), network and volume -> meta/topology.json."""
    note = ctx.legacy.note

    def run(argv, limit=4 << 20):
        t = min(20.0, kit.left(ctx))
        if ctx.mode != "collect":
            t = min(t, kit.CMD_TRIAL)
        return kit.sh(argv, timeout=t, limit=limit)

    objs, ids = [], []
    rc, out, err = run(CMD_PS)
    if rc == 127:
        note("topology", "empty", "docker not installed")
    elif rc != 0:
        if os.geteuid() != 0:
            note("topology", "needs-root", "docker: permission denied")
        else:
            note("topology", "error", f"docker ps: {err[:200]}")
    else:
        ids = _ids(out, RE_HEXID)
        for argv, rx in ((CMD_NETS, RE_HEXID), (CMD_VOLS, RE_VOLID)):
            rc2, out2, _ = run(argv)
            if rc2 == 0:
                ids += _ids(out2, rx)
    if ids:
        _, out, _ = run(CMD_INSPECT + tuple(ids), limit=INSPECT_LIMIT)   # parsed even on rc != 0 (object removed)
        try:
            objs = json.loads(out.decode("utf-8", "replace"))
        except ValueError:
            objs = []
        objs = objs if isinstance(objs, list) else []
    socks = []
    if os.geteuid() == 0:
        for insp in classify(objs)[0]:
            pid = pid_of(insp)
            if pid > 0 and _get(insp, "State", "Status") == "running" and len(socks) < SEEN_CONTAINERS_MAX:
                socks.append((container_record(insp)["name"], ctx.legacy._sockets(f"/proc/{pid}")))
    data = build(ctx.legacy, objs, socks, legacy_facts(ctx).get("vhosts") or [],
                 list(getattr(ctx.legacy, "NGINX_TEXTS", [])))
    from . import actions2                     # lazy: keeps the import order of all.py free
    for row in data["containers"]:
        row.update(actions2.container_flags(ctx.cfg, row["name"]))
    ctx.share["topology"] = data
    ctx.put("meta/topology.json", json.dumps(data, separators=(",", ":")).encode())
