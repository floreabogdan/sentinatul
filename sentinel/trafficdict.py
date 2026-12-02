"""The traffic dictionary (probe 2.0, plan 09, design §12.3 / §6.5): reviewed literal attack patterns
(traffic_patterns) and the IOC values of the intel feeds (intel_iocs).

Every value is a literal checked by RE_VALUE / RE_HOST; nothing here is ever compiled as a regex. Proposals
(AI, nuclei, templates) land as `proposed`; only `approved` and `auto` rows are matched. A change that alters what
the probes match bumps kv `dict_version`, which the probe download (`payload`) carries.
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from . import intelfeeds
from .db import kv_get, kv_set, now

RE_VALUE = re.compile(r"^[a-z0-9._~/%+=&?:@,;!*$()\[\]_-]{3,200}$")
RE_HOST = intelfeeds.RE_HOST
RE_GTM = intelfeeds.RE_GTM
KINDS = ("path", "prefix", "suffix", "contains", "ua")
FAMILIES = ("magento-exploit", "php-exploit", "wordpress-exploit", "webshell", "sensitive-file", "scanner",
            "admin-probe", "injection", "crawler", "other")
ATTACK_FAMILIES = ("magento-exploit", "php-exploit", "wordpress-exploit", "webshell", "sensitive-file")
SEVERITIES = ("critical", "high", "medium", "low")
POINTS = {"critical": 60, "high": 45, "medium": 30, "low": 15}
SEED = Path(__file__).parent / "data" / "traffic_seed.json"
MAX_DOMAINS, MAX_PATHS, MAX_BYTES = 20_000, 5_000, 1 << 20
RE_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def valid(kind: str, value: str) -> bool:
    return kind in KINDS and isinstance(value, str) and RE_VALUE.fullmatch(value) is not None


def propose(conn: sqlite3.Connection, kind: str, value: str, family: str, label: str, source: str, ref: str = "",
            severity: str = "medium", state: str = "proposed") -> int | None:
    """Add one pattern; None when it is not valid or (kind, value) exists already (the old row keeps its decision)."""
    value = str(value or "").strip().lower()
    if (not valid(kind, value) or family not in FAMILIES or severity not in SEVERITIES
            or state not in ("proposed", "approved", "auto")):
        return None
    label = RE_CTRL.sub("", str(label or ""))[:120]
    cur = conn.execute("INSERT OR IGNORE INTO traffic_patterns(kind, value, family, label, severity, source, ref, "
                       "state, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (kind, value, family, label, severity, source, str(ref or "")[:200], state, now()))
    return cur.lastrowid if cur.rowcount else None


def version(conn: sqlite3.Connection) -> int:
    try:
        return int(kv_get(conn, "dict_version", "0") or 0)
    except ValueError:
        return 0


def bump(conn: sqlite3.Connection) -> int:
    v = version(conn) + 1
    kv_set(conn, "dict_version", str(v))
    return v


def ensure_seed(conn: sqlite3.Connection) -> int:
    """Load the hand-written seed once per seed version (kv traffic_seed); returns the rows inserted."""
    seed = json.loads(SEED.read_text())
    if kv_get(conn, "traffic_seed") == str(seed["version"]):
        return 0
    n = 0
    for r in seed["rows"]:
        if not valid(r["kind"], r["value"]):
            raise ValueError(f"traffic seed: bad value {r['value']!r}")
        if propose(conn, r["kind"], r["value"], r["family"], r["label"], "seed", severity=r["severity"],
                   state="approved"):
            n += 1
    kv_set(conn, "traffic_seed", str(seed["version"]))
    if n:
        bump(conn)
    conn.commit()
    return n


def decide(conn: sqlite3.Connection, ids: list[int], state: str, user: str) -> int:
    """Approve or reject patterns; returns the rows changed (the caller commits and writes the audit row)."""
    if state not in ("approved", "rejected"):
        raise ValueError(f"bad decision {state!r}")
    changed, flips = 0, False
    ts = now()
    for pid in ids:
        row = conn.execute("SELECT state FROM traffic_patterns WHERE id = ?", (int(pid),)).fetchone()
        if not row or row["state"] == state:
            continue
        conn.execute("UPDATE traffic_patterns SET state = ?, decided_by = ?, decided_at = ? WHERE id = ?",
                     (state, user, ts, int(pid)))
        changed += 1
        flips = flips or state == "approved" or row["state"] == "approved"
    if changed:
        kv_set(conn, "dict_rounds", str(int(kv_get(conn, "dict_rounds", "0") or 0) + 1))
    if flips:
        bump(conn)
    return changed


def patterns(conn: sqlite3.Connection) -> list[dict]:
    """The patterns that match: approved and auto rows."""
    return [dict(r) for r in conn.execute(
        "SELECT id, kind, value, family, severity, state, label FROM traffic_patterns "
        "WHERE state IN ('approved', 'auto') ORDER BY id")]


def etag(conn: sqlite3.Connection) -> str:
    return f'"{version(conn)}"'


def probe_dict(conn: sqlite3.Connection, server, if_none_match: str) -> tuple[int, bytes, str]:
    """GET /api/probe/v1/dict: (200 | 304, body, etag); records the version the server has (servers.dict_version)."""
    ensure_seed(conn)
    tag = etag(conn)
    if (if_none_match or "").strip() == tag:
        code, body = 304, b""
    else:
        code, body = 200, json.dumps(payload(conn), separators=(",", ":")).encode()
    conn.execute("UPDATE servers SET dict_version = ? WHERE id = ?", (version(conn), server["id"]))
    conn.commit()
    return code, body, tag


def _parents(host: str) -> list[str]:
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]   # every suffix with >= 2 labels


def in_dict(conn: sqlite3.Connection, kind: str, value: str) -> bool:
    """Is value an IOC of the feeds? kind "host" | "domain" (parents too) | "gtm" | "email" | "ip" | "ipport"."""
    value = str(value or "").strip()
    if kind in ("host", "domain"):
        names = _parents(value.lower().rstrip("."))
        if not names:
            return False
        q = ",".join("?" * len(names))
        return conn.execute(f"SELECT 1 FROM intel_iocs WHERE kind = 'domain' AND value IN ({q}) LIMIT 1",
                            names).fetchone() is not None
    v = {"gtm": value.upper(), "email": value.lower(), "ip": value, "ipport": value}.get(kind)
    if v is None:
        return False
    return conn.execute("SELECT 1 FROM intel_iocs WHERE kind = ? AND value = ? LIMIT 1", (kind, v)).fetchone() is not None


def _email_ok(v: str) -> bool:
    k = intelfeeds.kind_of(v)
    return k is not None and k == ("email", v)


def payload(conn: sqlite3.Connection) -> dict:
    """The probe download (§6.5): IOC values and approved path literals, each re-checked, at most MAX_BYTES."""
    def iocs(kind: str, ok, limit: int | None = None) -> list[str]:
        out, seen = [], set()
        for r in conn.execute("SELECT value FROM intel_iocs WHERE kind = ? GROUP BY value ORDER BY MAX(last_seen) DESC",
                              (kind,)):
            v = r["value"]
            if v not in seen and ok(v):
                seen.add(v)
                out.append(v)
                if limit and len(out) >= limit:
                    break
        return out
    domains = iocs("domain", lambda v: RE_HOST.match(v) is not None, MAX_DOMAINS)
    gtm = sorted(iocs("gtm", lambda v: RE_GTM.match(v) is not None))
    emails = sorted(iocs("email", _email_ok))
    paths = sorted(r["value"] for r in conn.execute(
        "SELECT value FROM traffic_patterns WHERE state = 'approved' AND kind = 'path' ORDER BY id LIMIT ?",
        (MAX_PATHS,)) if RE_VALUE.fullmatch(r["value"]))
    out = {"version": version(conn), "domains": sorted(domains), "gtm": gtm, "emails": emails, "paths": paths}
    while domains and len(json.dumps(out)) > MAX_BYTES:
        domains = domains[:-max(1, len(domains) // 20)]     # drop the oldest first, in steps of 5 %
        out["domains"] = sorted(domains)
    return out
