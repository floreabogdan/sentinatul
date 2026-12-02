"""Automation rules (plans/automations-ideas.md 2.1): small deterministic checks the watcher runs each round.

A rule only PROPOSES (an `actions` row with proposed_by "rule:<name>", the rule and the facts it saw); a person
approves it with 2FA exactly like any proposal. Nothing here bans, kills or changes a server by itself.

- Switch and thresholds per server in `rule_settings`; server_id 0 is the fleet default the owner sets. A server
  row can only make the rule stricter (Q3): the effective rule is on only when both are on, and each threshold is
  the higher of the two.
- A rejected rule proposal mutes that rule for that subject (the IP) on that server for 30 days (`rule_mutes`).
- At most FLOOD proposals per rule, server and hour.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import sqlite3
from dataclasses import dataclass, field

from . import actions, servers
from .config import Settings
from .db import audit, now

log = logging.getLogger(__name__)

FLEET = 0
MUTE_DAYS = 30
FLOOD = 10                  # proposals per rule, server and hour
LADDER = (168, 720)         # Q6: a rule ban is 7 days, a renewal 30 days; never permanent


@dataclass(frozen=True)
class Rule:
    label: str
    what: str
    params: dict = field(default_factory=dict)      # name -> (default, label)


RULES = {
    # B4 (Q5): the same IP, own alerts of one server in 24 h: >=3 medium or >=1 high -> ban there 7 days
    "ban_alerts": Rule("Block an attacking IP",
                       "the same address raised several alerts on this server within 24 hours",
                       {"medium": (3, "medium alerts in 24 h"), "high": (1, "high alerts in 24 h")}),
}


def _row(conn: sqlite3.Connection, server_id: int, rule: str) -> dict | None:
    r = conn.execute("SELECT * FROM rule_settings WHERE server_id = ? AND rule = ?", (server_id, rule)).fetchone()
    if r is None:
        return None
    try:
        params = json.loads(r["params"] or "{}")
    except ValueError:
        params = {}
    return {"enabled": bool(r["enabled"]), "params": params, "set_by": r["set_by"], "set_at": r["set_at"]}


def _int(v, default: int) -> int:
    try:
        return max(1, min(50, int(v)))
    except (TypeError, ValueError):
        return default


def fleet(conn: sqlite3.Connection, rule: str) -> dict:
    """The fleet default: on, with the document's thresholds, unless the owner changed it."""
    spec, row = RULES[rule], _row(conn, FLEET, rule)
    params = {k: _int((row or {}).get("params", {}).get(k), d) for k, (d, _) in spec.params.items()}
    return {"enabled": row["enabled"] if row else True, "params": params}


def effective(conn: sqlite3.Connection, server_id: int, rule: str) -> dict:
    """{enabled, params, fleet, own}: a server row only turns the rule off or raises a threshold."""
    base, own = fleet(conn, rule), _row(conn, server_id, rule)
    params = dict(base["params"])
    if own:
        for k in params:
            params[k] = max(params[k], _int(own["params"].get(k), params[k]))
    return {"enabled": base["enabled"] and (own["enabled"] if own else True), "params": params, "fleet": base,
            "own": own}


def put(conn: sqlite3.Connection, server_id: int, rule: str, enabled: bool, params: dict, by: str) -> None:
    if rule not in RULES:
        raise ValueError(rule)
    clean = {k: _int(params.get(k), d) for k, (d, _) in RULES[rule].params.items()}
    conn.execute("INSERT INTO rule_settings(server_id, rule, enabled, params, set_by, set_at) VALUES(?, ?, ?, ?, ?, ?)"
                 " ON CONFLICT(server_id, rule) DO UPDATE SET enabled = excluded.enabled, params = excluded.params,"
                 " set_by = excluded.set_by, set_at = excluded.set_at",
                 (server_id, rule, int(bool(enabled)), json.dumps(clean, sort_keys=True), by, now()))
    conn.commit()


def muted(conn: sqlite3.Connection, server_id: int, rule: str, subject: str) -> bool:
    return conn.execute("SELECT 1 FROM rule_mutes WHERE server_id = ? AND rule = ? AND subject = ? AND until > ?",
                        (server_id, rule, subject, now())).fetchone() is not None


def mute(conn: sqlite3.Connection, server_id: int, rule: str, subject: str, by: str, reason: str = "",
         days: int = MUTE_DAYS) -> None:
    until = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).isoformat(timespec="seconds")
    conn.execute("INSERT INTO rule_mutes(server_id, rule, subject, until, by, reason) VALUES(?, ?, ?, ?, ?, ?)"
                 " ON CONFLICT(server_id, rule, subject) DO UPDATE SET until = excluded.until, by = excluded.by,"
                 " reason = excluded.reason", (server_id, rule, subject, until, by, reason[:300]))


def on_rejected(conn: sqlite3.Connection, a: dict, by: str) -> None:
    """actions.reject: a rejected rule proposal is a "no" for that subject on that server for 30 days."""
    if a.get("rule") in RULES and a["params"].get("ip"):
        mute(conn, a["server_id"], a["rule"], a["params"]["ip"], by, f"proposal {a['id']} rejected")


def _since(at: dt.datetime, **delta) -> str:
    return (at - dt.timedelta(**delta)).isoformat(timespec="seconds")


def ban_alerts_hits(conn: sqlite3.Connection, server_id: int, params: dict, at: dt.datetime) -> list[dict]:
    """IPs over the thresholds: own alerts only (a row of this server that is not a minor share of a mixed alert,
    which threats.split already lowered), never an alert only named in another server's `mixed`."""
    from .threats import MINOR_SHARE
    rows = conn.execute(
        "SELECT ip, SUM(severity = 'high') hi, SUM(severity = 'medium') med, MIN(created_at) first,"
        " MAX(created_at) last, GROUP_CONCAT(DISTINCT label) labels FROM cs_alerts"
        " WHERE server_id = ? AND created_at >= ? AND COALESCE(ip, '') <> ''"
        " AND (mixed = '' OR (events_count > 0 AND n_events * 1.0 / events_count >= ?)) GROUP BY ip",
        (server_id, _since(at, hours=24), MINOR_SHARE)).fetchall()
    return [{"ip": r["ip"], "high": r["hi"] or 0, "medium": r["med"] or 0, "first": r["first"], "last": r["last"],
             "labels": (r["labels"] or "")[:200]}
            for r in rows if (r["hi"] or 0) >= params["high"] or (r["med"] or 0) >= params["medium"]]


def _hours(conn: sqlite3.Connection, server_id: int, ip: str) -> int:
    """Q6: the first rule ban of an address is 7 days; a later one 30 days."""
    before = sum(1 for r in conn.execute("SELECT params FROM actions WHERE kind = 'ban_ip' AND rule IS NOT NULL"
                                         " AND server_id = ? AND status IN ('queued', 'done')", (server_id,))
                 if json.loads(r[0]).get("ip") == ip)
    return LADDER[min(before, len(LADDER) - 1)]


def _flooded(conn: sqlite3.Connection, server_id: int, rule: str, at: dt.datetime) -> bool:
    return conn.execute("SELECT COUNT(*) FROM actions WHERE rule = ? AND server_id = ? AND proposed_at >= ?",
                        (rule, server_id, _since(at, hours=1))).fetchone()[0] >= FLOOD


def run(conn: sqlite3.Connection, settings: Settings, at: dt.datetime | None = None) -> list[str]:
    """One watcher round: the ids of the new proposals."""
    at = at or dt.datetime.now(dt.timezone.utc)
    out = []
    for srv in servers.enabled(conn):
        if servers.is_archived(srv) or "ban_ip" not in actions.allowed(srv):
            continue
        cfg = effective(conn, srv["id"], "ban_alerts")
        if not cfg["enabled"]:
            continue
        for hit in ban_alerts_hits(conn, srv["id"], cfg["params"], at):
            if _flooded(conn, srv["id"], "ban_alerts", at):
                log.warning("rule ban_alerts: %s reached %d proposals this hour", srv["slug"], FLOOD)
                break
            if muted(conn, srv["id"], "ban_alerts", hit["ip"]) or actions.is_blocked(conn, settings, srv, hit["ip"], at):
                continue
            hours = _hours(conn, srv["id"], hit["ip"])
            why = (f"Rule: {hit['high']} high and {hit['medium']} medium alert(s) from this address on this server"
                   f" in 24 h ({hit['labels'] or 'CrowdSec'}). Proposed for {actions.BAN_HOURS[hours]}; nothing runs"
                   " until someone approves it.")
            try:
                aid = actions.propose(conn, settings, "ban_ip", {"ip": hit["ip"], "hours": hours}, "rule:ban_alerts",
                                      why, srv)
            except actions.ActionError as e:      # protected address, kind switched off ...
                log.info("rule ban_alerts: %s on %s refused: %s", hit["ip"], srv["slug"], e)
                continue
            evidence = {**hit, "thresholds": cfg["params"], "window_hours": 24}
            conn.execute("UPDATE actions SET rule = 'ban_alerts', evidence = ? WHERE id = ? AND rule IS NULL",
                         (json.dumps(evidence, sort_keys=True), aid))
            conn.commit()
            audit(conn, "rule:ban_alerts", "", "action proposed", f"{aid} Block {hit['ip']} ({hours} h)",
                  server_id=srv["id"])
            out.append(aid)
    return out
