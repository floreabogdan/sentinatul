"""Inside vs outside ports and service fingerprints (exposure check phase 2, research idea #9, decision Batch 16 Q2).

The probe tells what listens on the server (host audit and inventory listeners, Docker published ports). The
exposure check tries exactly those ports from the outside — a TCP connect, no byte sent — on every public address
of the server (IPv6 too), plus 2375/2376 (the Docker API) always. Nothing else is ever touched: no sweep.

A reachable port that is not a known binary protocol gets ONE GET of a fixed path, matched against a small
data-driven CATALOGUE (Docker /_ping, Elasticsearch, Kibana, RabbitMQ, Mailpit/MailHog, Portainer, phpMyAdmin,
Adminer, Varnish, a backend behind Varnish, node_exporter, cAdvisor). The check stops at the proof: never a second
request, never /containers/json, no login.

The listener and address lists come from the probe, which a compromised server controls: an address is used only
when it is public and near what Sentinel knows independently (the server's address in Sentinel, or an address one
of its sites resolves to: same /24 for IPv4, same /48 for IPv6), and at most MAX_ADDRS addresses and MAX_PORTS
ports are tried per server. So the probe cannot point Sentinel at somebody else's network.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Callable

ALWAYS = {2375: "Docker API (plain HTTP)", 2376: "Docker API (TLS)"}
WEB = frozenset({80, 443})
# binary protocols: connect only, never a GET (it would only produce a protocol error in their logs)
NON_HTTP = frozenset({21, 22, 23, 25, 53, 110, 111, 143, 465, 587, 993, 995, 1433, 1521, 2049, 2222, 3306, 3389,
                      5432, 5672, 6379, 11211, 27017, 27018})
PATHS = {2375: "/_ping", 2376: "/_ping", 5601: "/api/status", 9000: "/api/status", 9443: "/api/status"}
HTTPS = frozenset({2376, 8443, 9443})
MAX_ADDRS = 4
MAX_PORTS = 40


# ---------------------------------------------------------------- the catalogue: (status, headers, body) -> auth

def _docker(st, hd, body):
    if st == 200 and body.strip() == b"OK" and ("api-version" in hd or "docker-experimental" in hd or "ostype" in hd
                                                 or "server" in hd and "docker" in hd["server"].lower()):
        return "open"
    return "protected" if st in (401, 403) and "docker" in hd.get("server", "").lower() else None


def _elastic(st, hd, body):
    if b'"cluster_name"' in body or b"You Know, for Search" in body:
        return "open"
    return "protected" if b"security_exception" in body or "x-elastic-product" in hd else None


def _kibana(st, hd, body):
    if "kbn-name" in hd or "kbn-version" in hd or b"kbn-injected-metadata" in body:
        return "open" if st == 200 else "protected"
    return None


def _body(*needles: bytes, status_open=(200,)) -> Callable:
    def m(st, hd, body):
        if any(n in body for n in needles):
            return "open" if st in status_open else "protected"
        return None
    return m


def _login(*needles: bytes) -> Callable:          # a login page: reachable, but protected
    def m(st, hd, body):
        return "protected" if any(n in body for n in needles) else None
    return m


def _varnish(st, hd, body):
    return "open" if "x-varnish" in hd or "varnish" in hd.get("via", "").lower() else None


def _backend(st, hd, body):
    php = "php" in hd.get("x-powered-by", "").lower() or any(k.startswith("x-magento") for k in hd)
    return "open" if php and "x-varnish" not in hd else None


@dataclass(frozen=True)
class Service:
    key: str
    name: str
    match: Callable
    open_sev: str
    protected_sev: str
    what: str


CATALOGUE = (
    Service("docker-api", "Docker API", _docker, "critical", "high",
            "Whoever reaches the Docker API owns the server (start a container with the host's disk mounted). "
            "Remove -H tcp:// from dockerd (or bind it to 127.0.0.1) and firewall 2375/2376 now."),
    Service("elasticsearch", "Elasticsearch / OpenSearch", _elastic, "critical", "medium",
            "The search index (customers, orders, products) is readable and writable from the internet. Bind it "
            "to 127.0.0.1 or the Docker network; firewall the port."),
    Service("kibana", "Kibana / OpenSearch Dashboards", _kibana, "high", "medium",
            "The dashboard of the search index. Keep it on a private network or behind the VPN."),
    Service("rabbitmq", "RabbitMQ management", _login(b"RabbitMQ Management", b"rabbitmq"), "high", "medium",
            "The message queue's admin UI; default guest/guest logins are tried all day. Firewall the port."),
    Service("mailcatcher", "Mailpit / MailHog", _body(b"Mailpit", b"MailHog", b"mailhog"), "high", "high",
            "A test mail catcher shows every mail the shop sent: password reset links, order details. It must not "
            "run on a public server."),
    Service("portainer", "Portainer", _body(b'"InstanceID"', b"Portainer", b"portainer"), "high", "high",
            "Portainer controls every container of the server. Keep it on a private network or behind the VPN."),
    Service("phpmyadmin", "phpMyAdmin", _body(b"phpMyAdmin", b"phpmyadmin", status_open=()), "high", "high",
            "A database admin UI on the internet: password guessing all day, and every phpMyAdmin bug. "
            "Remove it or allow it from the office IPs only."),
    Service("adminer", "Adminer", _body(b"Adminer", status_open=()), "high", "high",
            "A database admin UI on the internet. Remove it or allow it from the office IPs only."),
    Service("cadvisor", "cAdvisor", _body(b"cAdvisor"), "medium", "medium",
            "Container metrics (names, images, resource use) for anyone. Keep it on a private network."),
    Service("node-exporter", "Prometheus node_exporter", _body(b"# HELP node_", b"Node Exporter"), "medium",
            "medium", "Host metrics (disks, network, versions) for anyone. Keep it on a private network."),
    Service("varnish", "Varnish (direct)", _varnish, "medium", "medium",
            "The cache port answers from the internet: requests can skip the web server's rules and TLS. Bind it "
            "to the private network the web server uses."),
    Service("backend", "Web backend (direct)", _backend, "medium", "medium",
            "The PHP backend answers directly, past Varnish and the web server's rules (a slow-request attack "
            "skips the cache). Bind it to 127.0.0.1 or the Docker network."),
)


def fingerprint(port: int, res: dict) -> tuple[Service | None, str]:
    """(service, 'open' | 'protected') of one GET result {status, headers, body}."""
    st, hd, body = res.get("status"), res.get("headers") or {}, res.get("body") or b""
    if st is None:
        return None, ""
    for s in CATALOGUE:
        if s.key == "docker-api" and port not in ALWAYS and not body.strip() == b"OK":
            continue
        auth = s.match(st, hd, body)
        if auth:
            return s, auth
    return None, ""


# ---------------------------------------------------------------- which addresses and ports

def public_ip(ip: str) -> bool:
    from .exposure import public_ip as pub       # one definition
    return pub(ip)


def _net(ip: str):
    a = ipaddress.ip_address(ip)
    return ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 48}", strict=False)


def addresses(srv_address: str, probe_addrs, site_ips) -> list[str]:
    """Public addresses of the server to try: Sentinel's own address of it, then the probe's that are near an
    address Sentinel knows independently (its address, the sites' resolved addresses)."""
    anchors = [a for a in [srv_address, *site_ips] if a and public_ip(a)]
    nets = [_net(a) for a in anchors]
    out = [srv_address] if srv_address and public_ip(srv_address) else []
    for a in probe_addrs:
        a = str(a).strip("[]").split("%")[0]
        if a in out or not public_ip(a):
            continue
        if any(ipaddress.ip_address(a) in n for n in nets):
            out.append(a)
    return out[:MAX_ADDRS]


def _host_port(part: str) -> tuple[str, int] | None:
    """'0.0.0.0:8080->80/tcp' -> ('0.0.0.0', 8080); udp and malformed parts -> None."""
    part = part.strip()
    if "->" not in part or part.endswith("/udp"):
        return None
    a, _, p = part.split("->")[0].replace("[::]", "::").rpartition(":")
    return (a.strip("[]") or "0.0.0.0", int(p)) if p.isdigit() else None


def targets(meta: dict, audit: dict | None, addrs: list[str]) -> list[dict]:
    """[{"port", "addrs", "inside"}]: the probe's public TCP listeners and Docker published ports, each on the
    addresses it is bound to (0.0.0.0 = every IPv4, :: or * = every address), plus 2375/2376 on every address."""
    v4 = [a for a in addrs if ":" not in a]
    by_port: dict[int, dict] = {}

    def add(bind: str, port, inside: str):
        try:
            port = int(port)
        except (TypeError, ValueError):
            return
        if not 0 < port < 65536:
            return
        if bind in ("0.0.0.0", ""):
            to = v4
        elif bind in ("::", "*"):
            to = addrs
        elif bind in addrs:
            to = [bind]
        else:
            return                      # loopback, a private address or one Sentinel does not trust
        if not to:
            return
        t = by_port.setdefault(port, {"port": port, "addrs": [], "inside": []})
        t["addrs"] += [a for a in to if a not in t["addrs"]]
        if inside and inside not in t["inside"]:
            t["inside"].append(inside)

    for l in list((audit or {}).get("listeners") or []) + list(meta.get("listeners") or []):
        if not isinstance(l, dict) or not l.get("public") or str(l.get("proto") or "tcp")[:3] != "tcp":
            continue
        add(str(l.get("addr") or ""), l.get("port"), (l.get("process") or "listener")[:40])
    for c in meta.get("containers") or []:
        if not isinstance(c, dict):
            continue
        for part in str(c.get("ports") or "").split(","):
            hp = _host_port(part)
            if hp and not (hp[0].startswith("127.") or hp[0] == "::1"):
                add(hp[0], hp[1], f"docker: {str(c.get('name') or '?')[:40]}")
    out = sorted(by_port.values(), key=lambda t: t["port"])
    out = [t for t in out if t["port"] not in ALWAYS][:MAX_PORTS - len(ALWAYS)]
    for port, name in ALWAYS.items():
        t = by_port.get(port) or {"port": port, "addrs": [], "inside": []}
        t["addrs"] = list(addrs)
        t["inside"] = t["inside"] or ["checked on every server (" + name + ")"]
        out.append(t)
    return out


def url(addr: str, port: int) -> str:
    host = f"[{addr}]" if ":" in addr else addr
    return f"{'https' if port in HTTPS else 'http'}://{host}:{port}{PATHS.get(port, '/')}"


# ---------------------------------------------------------------- the check

def check(tgts: list[dict], expected, labels: dict, opener, getter, wait, now) -> tuple[list[dict], list[dict]]:
    """(rows, findings). rows: one per (port, address) with reachable True/False for the page; findings: one per
    reachable port that should not be (key port:<port>)."""
    rows, out = [], []
    for t in tgts:
        port, ok = t["port"], []
        for a in t["addrs"]:
            wait()
            reach = bool(opener(a, port))
            rows.append({"port": port, "addr": a, "inside": ", ".join(t["inside"]), "reachable": reach})
            if reach:
                ok.append(a)
        if not ok or port in WEB:
            continue
        svc, auth, res = None, "", {}
        if port not in NON_HTTP:
            res = getter(url(ok[0], port)) or {}
            svc, auth = fingerprint(port, res)
        name, sev = labels.get(port, (ALWAYS.get(port) or f"Port {port}", "high" if port in ALWAYS else "medium"))
        if svc:
            name, sev = svc.name, svc.open_sev if auth == "open" else svc.protected_sev
        if port in expected and sev != "critical":
            continue
        state = {"open": " (no login needed)", "protected": " (asks for a login)"}.get(auth, "")
        out.append({"check_key": f"port:{port}", "severity": sev,
                    "title": f"{name} reachable from the internet on port {port}{state}",
                    "detail": f"a TCP connection to {', '.join(ok)} port {port} succeeded; inside it is "
                              f"{', '.join(t['inside']) or 'not listed by the probe'}",
                    "evidence": {"port": port, "addresses": ok, "connect": True, "inside": t["inside"],
                                 "service": svc.key if svc else "", "auth": auth, "status": res.get("status"),
                                 "url": url(ok[0], port) if res else "", "checked_at": now()}})
    return rows, out


def what(service_key: str) -> str:
    return next((s.what for s in CATALOGUE if s.key == service_key), "")
