"""Beat part `sites` (design §6.3): one plain HTTP(S) GET / per known site, against the local listener, with a
hard deadline, at most READ_MAX bytes read and no redirect followed. Collector `site-targets` turns the topology
(plan 03) into state sites.json, so the beat never walks nginx itself."""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
import urllib.parse
from pathlib import Path

from . import kit, legacy, livecfg, statefiles

UA = "sentinel-probe/2.0 (site check)"
READ_MAX = 64 << 10
PART_BUDGET = 20.0
MAX_TARGETS = 500
RE_SITE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")
RE_STATUS = re.compile(rb"^HTTP/1\.[01] ([1-5][0-9]{2})")
RE_PORT = re.compile(r"^[0-9]{1,5}$")


def _site(v) -> str:
    v = v.strip().lower().rstrip(".") if isinstance(v, str) else ""
    if not v or len(v) > 253 or v in ("localhost", "_") or not RE_SITE.fullmatch(v):
        return ""
    try:
        ipaddress.ip_address(v)
        return ""
    except ValueError:
        return v


def _listen_addr(vhost: dict, ips: dict) -> str:
    listen = vhost.get("listen")
    first = next((x for x in listen if isinstance(x, str) and x.strip()), "") if isinstance(listen, list) else ""
    tok = first.split()[0] if first.strip() else ""
    host, _, port = tok.rpartition(":")
    if not RE_PORT.match(port or "") or not 0 < int(port) < 65536:
        return ""
    host = host.strip("[]")
    if not host or host in ("*", "0.0.0.0", "::"):
        host = ips.get(vhost.get("container")) or "127.0.0.1"
    return f"{host}:{port}"


def targets(topology: dict, listening: set) -> list:
    """[{"site", "addr"}] sorted by site, at most MAX_TARGETS."""
    topology = topology if isinstance(topology, dict) else {}
    ips = {}
    for c in topology.get("containers") or []:
        if isinstance(c, dict) and isinstance(c.get("name"), str):
            nets = [n for n in c.get("networks") or [] if isinstance(n, dict) and isinstance(n.get("ip"), str) and n["ip"]]
            if nets:
                ips[c["name"]] = nets[0]["ip"]
    found: dict = {}
    for v in topology.get("vhosts") or []:
        if not isinstance(v, dict):
            continue
        if 443 in listening:
            addr = "127.0.0.1:443"
        elif 80 in listening:
            addr = "127.0.0.1:80"
        else:
            addr = _listen_addr(v, ips)
        for name in v.get("names") or []:
            s = _site(name)
            if s and s not in found:
                found[s] = addr
    return [{"site": s, "addr": found[s]} for s in sorted(found)][:MAX_TARGETS]


def listening_ports(root="/proc/net") -> set:
    """TCP ports in state LISTEN (0A) from tcp and tcp6."""
    out = set()
    for name in ("tcp", "tcp6"):
        try:
            text = (Path(root) / name).read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines()[1:]:
            f = line.split()
            if len(f) > 3 and f[3] == "0A" and ":" in f[1]:
                try:
                    out.add(int(f[1].rsplit(":", 1)[1], 16))
                except ValueError:
                    pass
    return out


def _row(site, addr) -> dict:
    return {"site": site, "addr": addr, "status": None, "ms": None, "bytes": 0, "location": "", "tls_ok": None,
            "tls_days": None, "error": ""}


def _left(deadline) -> float:
    return deadline - time.monotonic()


def _connect(host, port, site, deadline, verify: bool):
    sock = socket.create_connection((host, port), timeout=max(0.05, _left(deadline)))
    if port != 443:
        return sock
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    sock.settimeout(max(0.05, _left(deadline)))
    try:
        return ctx.wrap_socket(sock, server_hostname=site)
    except BaseException:
        sock.close()
        raise


def check_site(cfg, site, addr="") -> dict:
    """One §6.3 row; never raises."""
    row = _row(site, addr)
    try:
        timeout = livecfg.sites_cfg(cfg if isinstance(cfg, dict) else {}, True)["timeout"]
        start = time.monotonic()
        deadline = start + timeout
        host, _, port = (addr or "127.0.0.1:443").rpartition(":")
        host, port = host.strip("[]") or "127.0.0.1", int(port)
        try:
            sock = _connect(host, port, site, deadline, True)
            if port == 443:
                row["tls_ok"] = True
                cert = sock.getpeercert() or {}
                if cert.get("notAfter"):
                    row["tls_days"] = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        except ssl.SSLCertVerificationError:
            sock = _connect(host, port, site, deadline, False)
            row["tls_ok"], row["tls_days"] = False, None
        with sock:
            sock.settimeout(max(0.05, _left(deadline)))
            sock.sendall(("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                          % (site, UA)).encode("ascii"))
            data = b""
            while len(data) < READ_MAX and _left(deadline) > 0:
                sock.settimeout(max(0.05, _left(deadline)))
                try:
                    chunk = sock.recv(min(16384, READ_MAX - len(data)))
                except socket.timeout:
                    if not data:
                        raise
                    break
                if not chunk:
                    break
                if not data:
                    row["ms"] = int((time.monotonic() - start) * 1000)
                data += chunk
        row["bytes"] = len(data)
        m = RE_STATUS.match(data)
        if not m:
            row["error"] = "bad-response" if data else "timeout" if _left(deadline) <= 0 else "bad-response"
            return row
        row["status"] = int(m.group(1))
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        for line in head.split("\r\n")[1:]:
            k, _, v = line.partition(":")
            if k.strip().lower() == "location":
                try:
                    row["location"] = (urllib.parse.urlsplit(v.strip()).hostname or "")[:253]
                except ValueError:
                    row["location"] = ""
                break
    except socket.timeout:
        row["error"] = "timeout"
    except ConnectionRefusedError:
        row["error"] = "refused"
    except ConnectionResetError:
        row["error"] = "reset"
    except ssl.SSLError:
        row["error"] = "tls"
    except Exception as e:  # noqa: BLE001 - a check never raises
        row["error"] = type(e).__name__[:40]
    return row


@kit.collector("site-targets", budget=10.0, after=("topology",))
def collect_targets(ctx) -> None:
    if ctx.mode != "collect":
        return
    topo = ctx.share.get("topology")
    if not isinstance(topo, dict):
        return
    statefiles.write_json(ctx.state, "sites.json", {"targets": targets(topo, listening_ports())})


@kit.beat_part("sites", budget=PART_BUDGET, config="sites")
def part_sites(ctx):
    sc = livecfg.sites_cfg(ctx.cfg, ctx.root)
    if not sc["enabled"]:
        return None
    got = statefiles.read_json(ctx.state, "sites.json", {}) if ctx.state else {}
    rows = [t for t in (got.get("targets") if isinstance(got, dict) else None) or []
            if isinstance(t, dict) and _site(t.get("site")) and isinstance(t.get("addr", ""), str)][:MAX_TARGETS]
    if not rows:
        return {"sites": [], "_site_pos": 0}
    st = ctx.share.get("beat_state") if isinstance(ctx.share.get("beat_state"), dict) else {}
    pos = st.get("site_pos")
    pos = pos % len(rows) if isinstance(pos, int) and not isinstance(pos, bool) and pos >= 0 else 0
    out = []
    for _ in range(min(sc["max"], len(rows))):
        if kit.left(ctx) < sc["timeout"]:
            legacy.note("beat.sites", "partial", "budget used up")
            break
        t = rows[pos]
        out.append(check_site(ctx.cfg, t["site"], t.get("addr") or ""))
        pos = (pos + 1) % len(rows)
    return {"sites": out, "_site_pos": pos}
