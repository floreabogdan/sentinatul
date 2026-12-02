"""IOC matching (plan 09, design §6.4): outbound peers against the ip:port indicators (ioc_outbound), page script
hosts against the skimmer domains (ioc_script, before the allow-list), the data-store script checks, and the
data-store dictionary hook. Values are compared as literals; one event per (server, container, kind, value) per
KEEP_DAYS. Nothing here commits."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import sqlite3

from . import datastore, hostaudit, indicators, trafficdict
from .db import kv_get, kv_set, now

KEEP_DAYS = 7                                    # one event per (server, container, kind, value) per 7 days
OUTBOUND_DAYS = 14
SCRIPT_CHECKS = ("magento.config_scripts", "wordpress.options_scripts")


def _ago(days: int) -> str:
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")


def _split(value: str) -> tuple[str, int] | None:
    """'1.2.3.4:443' / '[::1]:443' → (canonical address, port); None for anything else."""
    if not isinstance(value, str) or len(value) > 60 or ":" not in value:
        return None
    addr, _, port = value.rpartition(":")
    if addr.startswith("[") and addr.endswith("]"):
        addr = addr[1:-1]
    if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        return None
    try:
        return str(ipaddress.ip_address(addr)), int(port)
    except ValueError:
        return None


def _norm_ip(ip) -> str | None:
    try:
        return str(ipaddress.ip_address(str(ip)))
    except ValueError:
        return None


def _fresh(conn, key: str) -> bool:
    """True when no event for `key` within KEEP_DAYS (and records now)."""
    last = kv_get(conn, key)
    if last and last >= _ago(KEEP_DAYS):
        return False
    kv_set(conn, key, now())
    return True


def _container_scope(conn, server_id: int, container: str) -> str:
    if not container:
        return "server"
    row = conn.execute("SELECT project_key FROM containers WHERE server_id = ? AND name = ? AND gone_at IS NULL",
                       (server_id, container)).fetchone()
    return (row["project_key"] if row and row["project_key"] else "") or "server"


def outbound(conn: sqlite3.Connection, server_id: int, since: str | None = None) -> int:
    exact, by_addr = {}, {}
    for r in conn.execute("SELECT value, threat, source FROM intel_iocs WHERE kind = 'ipport'"):
        sp = _split(r["value"])
        if sp is None:
            continue
        exact.setdefault(sp, r)
        by_addr.setdefault(sp[0], r)
    if not exact:
        return 0
    raised = 0
    for p in indicators.outbound_peers(conn, server_id, since or _ago(OUTBOUND_DAYS)):
        ip, port = _norm_ip(p["ip"]), p["port"]
        if ip is None or not isinstance(port, int):
            continue
        container = p["container"] or ""
        who = f"container {container}" if container else "the server"
        if (ip, port) in exact:
            ioc, sev = exact[(ip, port)], "critical"
            title = f"{who} talked to a known malicious address {ip}:{port}"
        elif ip in by_addr:
            ioc, sev = by_addr[ip], "high"
            title = f"{who} talked to an address of known malware infrastructure {ip} (port {port})"
        else:
            continue
        if not _fresh(conn, f"ioc_ev:{server_id}:{container}:ipport:{ip}:{port}"):
            continue
        hostaudit.add_event(conn, "intel", "ioc_outbound", sev, title,
                            detail=f"{ioc['threat'] or 'malware'} (source {ioc['source']})", ref="/indicators",
                            scope=_container_scope(conn, server_id, container), server_id=server_id)
        raised += 1
    return raised


def _project_keys(conn, server_id: int) -> set:
    """Project keys of the server: plan 03 `projects` rows, and the 1.x areas (indicators scopes)."""
    keys = {r["key"] for r in conn.execute("SELECT key FROM projects WHERE server_id = ? AND gone_at IS NULL",
                                           (server_id,))}
    try:
        from . import insights
        keys.update(a["key"] for a in insights.snapshot(conn, server_id).areas if a.get("key"))
    except Exception:  # noqa: BLE001 - no snapshot yet: the projects rows only
        pass
    return keys


def scripts(conn: sqlite3.Connection, server_id: int, hosts: list) -> int:
    raised = 0
    keys = None
    for slot, host in hosts or []:
        host = str(host or "").lower()
        if not trafficdict.RE_HOST.fullmatch(host) or not trafficdict.in_dict(conn, "domain", host):
            continue
        slot = str(slot or "")
        if not _fresh(conn, f"ioc_ev:{server_id}:{slot}:domain:{host}"):
            continue
        if keys is None:
            keys = _project_keys(conn, server_id)
        hostaudit.add_event(conn, "intel", "ioc_script", "critical",
                            f"A page script loads from a known skimmer host {host}", ref="/indicators",
                            scope=slot if slot and slot in keys else "server", server_id=server_id)
        raised += 1
    return raised


def datastore_scripts(conn: sqlite3.Connection, server_id: int) -> int:
    q = ",".join("?" * len(SCRIPT_CHECKS))
    rows = conn.execute(
        f"SELECT d.project_key, d.data FROM datastore_results d WHERE d.server_id = ? AND d.check_id IN ({q}) "
        f"AND d.status IN ('ok', 'finding') AND d.at = (SELECT max(x.at) FROM datastore_results x "
        f"WHERE x.server_id = d.server_id AND x.project_key = d.project_key AND x.check_id = d.check_id)",
        (server_id, *SCRIPT_CHECKS)).fetchall()
    pairs = []
    for r in rows:
        try:
            data = json.loads(r["data"] or "{}")
        except ValueError:
            continue
        cols = data.get("columns") if isinstance(data, dict) else None
        if not isinstance(cols, list) or "hosts" not in cols:
            continue
        h = cols.index("hosts")
        for row in data.get("rows") or [] if isinstance(data.get("rows"), list) else []:
            if not isinstance(row, list) or len(row) <= h or not isinstance(row[h], list):
                continue
            for host in row[h]:
                if isinstance(host, str) and trafficdict.RE_HOST.fullmatch(host):
                    pairs.append((r["project_key"], host))
    return scripts(conn, server_id, pairs)


def rematch(conn: sqlite3.Connection) -> int:
    n = 0
    for (sid,) in conn.execute("SELECT id FROM servers WHERE archived_at IS NULL").fetchall():
        n += outbound(conn, sid) + datastore_scripts(conn, sid)
    return n


def dict_hook(conn, kind: str, value: str) -> bool:
    if kind == "host":
        return trafficdict.in_dict(conn, "domain", value)
    if kind in ("gtm", "email"):
        return trafficdict.in_dict(conn, kind, value)
    return False


if dict_hook not in datastore.DICT_HOOKS:
    datastore.DICT_HOOKS.append(dict_hook)
