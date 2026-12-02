"""Spamhaus DNSBL check of OUR server addresses (Spamhaus Data Query Service, ZEN zone).

Once a day: for every public address of every enabled server (its Sentinel address, plus the probe-reported ones
near it, as the exposure port check picks them) one DNS A lookup `<reversed ip>.<key>.zen.dq.spamhaus.net`. Only
our own addresses leave, and only as that DNS name. Without a DQS key (SENTINEL_SPAMHAUS_DQS_KEY, free for
commercial use from the Spamhaus portal) nothing is queried and Status says "not configured". A key that is not
the 26-character DQS key (e.g. a submission-portal or API token) is refused the same way. The key never appears in logs, events,
the audit or error text: errors are written from fixed strings only.

Return codes (ZEN): 127.0.0.2 SBL, .3 SBL CSS, .4-.7 XBL, .9 SBL DROP, .10/.11 PBL. PBL (an end-user range that
should not send mail directly) is informational: shown, no event. 127.255.255.x is Spamhaus refusing the query.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import re
import socket
import sqlite3

from . import exposure_ports, hostaudit
from .db import kv_get, kv_set, now

KEY_RE = re.compile(r"^[a-z0-9]{26}$")
ZONE = "zen.dq.spamhaus.net"
EVERY = dt.timedelta(hours=20)
CODES = {2: "SBL", 3: "CSS", 4: "XBL", 5: "XBL", 6: "XBL", 7: "XBL", 9: "DROP", 10: "PBL", 11: "PBL"}
ABOUT = {"SBL": "Spamhaus Block List: a known spam source or spam operation",
         "CSS": "Spamhaus CSS: this address sent low-reputation mail (snowshoe / compromised sender)",
         "XBL": "Exploits Block List: malware or an open proxy seen sending from this address",
         "DROP": "Spamhaus DROP: a hijacked or criminal network",
         "PBL": "Policy Block List: an end-user range that should not send mail directly (informational)"}
INFO_ONLY = {"PBL"}
NOT_CONFIGURED = "Spamhaus: not configured (SENTINEL_SPAMHAUS_DQS_KEY)"
BAD_KEY = "Spamhaus: not configured — the key is not a DQS key (26 characters, from the Spamhaus portal → DQS)"


def key_state(key: str | None) -> str:
    """'missing' | 'bad' (not the 26-char DQS key) | 'ok'."""
    if not key:
        return "missing"
    return "ok" if KEY_RE.match(key) else "bad"


def query_name(ip: str, key: str) -> str:
    """1.2.3.4 -> 4.3.2.1.<key>.zen.dq.spamhaus.net (IPv6: the nibble form)."""
    rev = ipaddress.ip_address(ip).reverse_pointer.rsplit(".", 2)[0]     # strip in-addr.arpa / ip6.arpa
    return f"{rev}.{key}.{ZONE}"


def resolve(name: str) -> list[str] | None:
    """A records of name; [] for NXDOMAIN (not listed); None for a lookup error (keep the previous state)."""
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)})
    except socket.gaierror as e:
        return [] if e.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", -5)) else None
    except OSError:
        return None


def zones_of(answers: list[str]) -> tuple[list[str], bool]:
    """(zone names, refused) of the A answers."""
    zones, refused = [], False
    for a in answers:
        if a.startswith("127.255.255."):
            refused = True
            continue
        if a.startswith("127.0.0."):
            z = CODES.get(int(a.rsplit(".", 1)[1]))
            if z and z not in zones:
                zones.append(z)
    return sorted(zones, key=list(ABOUT).index), refused


def bad(zones: list[str]) -> list[str]:
    return [z for z in zones if z not in INFO_ONLY]


def addresses(conn: sqlite3.Connection, srv) -> list[str]:
    """Public addresses of a server: its Sentinel address, then the probe's near it (exposure_ports.addresses)."""
    from .insights import snapshot
    meta = snapshot(conn, srv["id"]).meta or {}
    try:
        return exposure_ports.addresses((srv["address"] or "").strip(), meta.get("addresses") or [], [])
    except ValueError:
        return []


def run(conn: sqlite3.Connection, settings, force: bool = False, resolver=None, now_: dt.datetime | None = None) -> dict:
    """The daily check. Never raises for a lookup; returns a summary without the key."""
    state = key_state(settings.spamhaus_dqs_key)
    if state != "ok":
        return {"skipped": "not configured" if state == "missing" else "not a DQS key"}
    t = now_ or dt.datetime.now(dt.timezone.utc)
    last = kv_get(conn, "dnsbl_checked")
    if not force and last and t - dt.datetime.fromisoformat(last) < EVERY:
        return {"skipped": "checked less than 20 h ago"}
    resolver = resolver or resolve
    ts, checked, listed, errors = now(), 0, 0, 0
    for srv in conn.execute("SELECT * FROM servers WHERE enabled = 1 ORDER BY id").fetchall():
        for ip in addresses(conn, srv):
            ans = resolver(query_name(ip, settings.spamhaus_dqs_key))
            if ans is None:
                errors += 1
                continue
            zones, refused = zones_of(ans)
            if refused:
                errors += 1
                continue
            checked += 1
            listed += bool(bad(zones))
            _store(conn, srv, ip, zones, ts)
    kv_set(conn, "dnsbl_checked", t.isoformat(timespec="seconds"))
    kv_set(conn, "dnsbl_error", f"{errors} lookups failed or were refused by Spamhaus" if errors else "")
    conn.commit()
    return {"checked": checked, "listed": listed, "errors": errors}


def _store(conn, srv, ip: str, zones: list[str], ts: str) -> None:
    old = conn.execute("SELECT zones, listed_since FROM dnsbl WHERE server_id = ? AND ip = ?", (srv["id"], ip)).fetchone()
    was = bad(old["zones"].split(",") if old and old["zones"] else [])
    now_bad = bad(zones)
    since = (old["listed_since"] if old and was else ts) if now_bad else None
    conn.execute("INSERT INTO dnsbl(server_id, ip, zones, checked_at, listed_since) VALUES(?, ?, ?, ?, ?)"
                 " ON CONFLICT(server_id, ip) DO UPDATE SET zones = excluded.zones, checked_at = excluded.checked_at,"
                 " listed_since = excluded.listed_since", (srv["id"], ip, ",".join(zones), ts, since))
    name = srv["name"] or srv["slug"]
    if set(now_bad) - set(was):
        new = [z for z in now_bad if z not in was]
        hostaudit.add_event(conn, "dnsbl", "dnsbl_listed", "high", f"{ip} of {name} is on Spamhaus {', '.join(new)}",
                            "; ".join(ABOUT[z] for z in new) + ". Mail from this address is likely rejected;"
                            f" check https://check.spamhaus.org/results/?query={ip}", "/settings/general",
                            ts, "server", srv["id"])
    elif was and not now_bad:
        hostaudit.add_event(conn, "dnsbl", "dnsbl_delisted", "low", f"{ip} of {name} is off the Spamhaus lists",
                            f"was on {', '.join(was)}", "/settings/general", ts, "server", srv["id"])


def chips(conn: sqlite3.Connection, server_id: int) -> list[dict]:
    """[{ip, zone, css, title}] of a server's listed addresses (PBL shown plain)."""
    rows = conn.execute("SELECT ip, zones, checked_at FROM dnsbl WHERE server_id = ? AND zones <> '' ORDER BY ip",
                        (server_id,)).fetchall()
    return [{"ip": r["ip"], "zone": z, "css": "" if z in INFO_ONLY else "kev",
             "title": f"{ABOUT[z]} (checked {r['checked_at'][:16].replace('T', ' ')} UTC)"}
            for r in rows for z in r["zones"].split(",")]


def status_note(conn: sqlite3.Connection, key: str | None) -> tuple[bool, str]:
    """(applies, note) of the Status row."""
    state = key_state(key)
    if state == "missing":
        return False, NOT_CONFIGURED
    if state == "bad":
        return False, BAD_KEY
    n = conn.execute("SELECT COUNT(*) FROM dnsbl WHERE listed_since IS NOT NULL").fetchone()[0]
    err = kv_get(conn, "dnsbl_error") or ""
    return True, f"{n} of our addresses listed" + (f"; {err}" if err else "")
