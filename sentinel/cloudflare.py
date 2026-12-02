"""Cloudflare accounts (Cloudflare plan, spec R1–R5): connections with sealed tokens, the zone→site map across every
server, and (Tasks 6–9) the daily round. Account-level: no server_id on a connection."""
from __future__ import annotations

import contextlib
import datetime as dt
import errno
import hashlib
import json
import logging
import re
import secrets
import ssl
import threading

from . import access, auth, cfapi, ctwatch, exposure, hostaudit, secretbox
from .db import LOCAL_SERVER, connect, kv_get, kv_set
from .db import now as db_now

log = logging.getLogger(__name__)
TRANSPORT = None   # tests put a fake here; the routes pass it on
NAME_MAX = 60
EXPIRY_WARN_DAYS = 30
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,200}$")
PUBLIC = ("id", "name", "account_id", "token_hint", "token_expires", "write_hint", "write_expires", "hook_id",
          "list_id", "created_by", "created_at", "enabled", "last_ok", "last_error")
KV_KEYS = ("cf_audit", "cf_audit_ids", "cf_origin_cursor")       # kv <key>:<cid>, dropped with the connection


class CfUserError(Exception):
    """A refusal the admin page shows as it is."""


def public_row(r) -> dict:
    return {k: r[k] for k in PUBLIC}


def expiring(row, now: dt.datetime | None = None, within: dt.timedelta = dt.timedelta(days=EXPIRY_WARN_DAYS)
             ) -> list[str]:
    """Which tokens of a connection expire within EXPIRY_WARN_DAYS ("read", "write"), for the pages; within=0:
    the ones already expired."""
    now = now or dt.datetime.now(dt.timezone.utc)
    out = []
    for kind, col in (("read", "token_expires"), ("write", "write_expires")):
        v = row[col]
        if v:
            try:
                when = dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
            except ValueError:
                continue
            if when.tzinfo is None:
                when = when.replace(tzinfo=dt.timezone.utc)
            if when - now <= within:
                out.append(kind)
    return out


def expired(row, now: dt.datetime | None = None) -> list[str]:
    """Which tokens of a connection are past their end date (the pages say "expired", not "expires soon")."""
    return expiring(row, now, within=dt.timedelta(0))


def _client(token: str, transport=None) -> cfapi.Client:
    return cfapi.Client(token, transport=transport)


def _checked_token(settings, token: str, account_id: str, transport, see_account: bool) -> tuple[str, dict]:
    """(token, verify answer) of an active token; expires_on None = the token never expires (stored as NULL).
    see_account: the read token must see the account (F20); a write token only verifies (F23: a minimal one may
    lack Account Settings Read)."""
    token = (token or "").strip()
    if not TOKEN_RE.match(token):
        raise CfUserError("That does not look like a Cloudflare API token.")
    if not secretbox.ready(settings.secrets_key):
        raise CfUserError("Set SENTINEL_SECRETS_KEY on the Sentinel host first: tokens are stored encrypted.")
    client = _client(token, transport)
    try:
        info = cfapi.verify(client, account_id)
    except cfapi.CfError as e:
        raise CfUserError(f"Cloudflare refused the token ({e}).") from None
    if info.get("status") != "active":
        raise CfUserError(f"The token is not active (status: {str(info.get('status'))[:20]}).")
    if see_account and client.kind != "account":          # ruling F20: a user or legacy token must see this account
        try:
            client.get(f"/accounts/{cfapi.check_id(account_id)}")
        except cfapi.CfError:
            raise CfUserError("This token cannot see that Cloudflare account.") from None
    return token, info


def _only_account(token: str, transport) -> str:
    """The account a token sees, for a form left without an Account ID: the only one, else the only one with
    zones; several candidates = the user picks (the error lists them)."""
    client = _client((token or "").strip(), transport)
    try:
        accs = [a for a in client.pages("/accounts") if isinstance(a, dict) and cfapi.ID.match(str(a.get("id", "")))]
        if len(accs) > 1:
            with_zones = {z.get("account", {}).get("id") for z in client.pages("/zones") if isinstance(z, dict)}
            accs = [a for a in accs if a["id"] in with_zones] or accs
    except cfapi.CfError as e:
        raise CfUserError(f"Cloudflare refused the token ({e}).") from None
    if not accs:
        raise CfUserError("This token sees no Cloudflare account. Give it Account Settings Read, or fill in the Account ID.")
    if len(accs) > 1:
        names = "; ".join(f"{str(a.get('name', ''))[:60]} ({a['id']})" for a in accs[:10])
        raise CfUserError(f"This token sees several accounts. Fill in the Account ID of one: {names}.")
    return accs[0]["id"].lower()


def add(conn, settings, *, name: str, account_id: str, token: str, by: str, transport=None) -> int:
    name, account_id = (name or "").strip()[:NAME_MAX], (account_id or "").strip().lower()
    if not name:
        raise CfUserError("Give the connection a name.")
    if not (token or "").strip():
        raise CfUserError("Paste the Cloudflare API token.")
    if not account_id and TOKEN_RE.match((token or "").strip()) and secretbox.ready(settings.secrets_key):
        account_id = _only_account(token, transport)
    if not cfapi.ID.match(account_id):
        raise CfUserError("The account ID is 32 hexadecimal characters (Cloudflare dashboard, account home, right column).")
    if conn.execute("SELECT 1 FROM cf_conns WHERE account_id = ?", (account_id,)).fetchone():
        raise CfUserError("This Cloudflare account is already connected.")
    token, info = _checked_token(settings, token, account_id, transport, see_account=True)
    try:            # every call before the first write: no write lock held across the network (final review I1)
        zones = fetch_zones(_client(token, transport), account_id)
    except cfapi.CfError as e:
        raise CfUserError(f"The token works but cannot list zones ({e}). Check Zone Read.") from None
    cid = conn.execute(
        "INSERT INTO cf_conns(name, account_id, token_enc, token_hint, token_expires, hook_id, created_by,"
        " created_at, last_ok) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (name, account_id, secretbox.seal(settings.secrets_key, token), secretbox.hint(token),
         info.get("expires_on"), secrets.token_hex(16), by, db_now(), db_now())).lastrowid
    store_zones(conn, cid, zones)
    map_sites(conn)
    return cid


def set_write(conn, settings, cid: int, token: str, transport=None) -> None:
    acc = conn.execute("SELECT account_id FROM cf_conns WHERE id = ?", (cid,)).fetchone()
    if acc is None:
        raise CfUserError("No such connection.")
    token, info = _checked_token(settings, token, acc[0], transport, see_account=False)
    conn.execute("UPDATE cf_conns SET write_enc = ?, write_hint = ?, write_expires = ? WHERE id = ?",
                 (secretbox.seal(settings.secrets_key, token), secretbox.hint(token), info.get("expires_on"), cid))


def set_read(conn, settings, cid: int, token: str, transport=None) -> None:
    """Replace the read token: the same checks as add() (verify, ruling F20 account check); zones, findings, events,
    blocks and the webhook stay. The end-date warning starts over for the new token."""
    acc = conn.execute("SELECT account_id FROM cf_conns WHERE id = ?", (cid,)).fetchone()
    if acc is None:
        raise CfUserError("No such connection.")
    token, info = _checked_token(settings, token, acc[0], transport, see_account=True)
    conn.execute("UPDATE cf_conns SET token_enc = ?, token_hint = ?, token_expires = ?, expiry_warned = NULL"
                 " WHERE id = ?", (secretbox.seal(settings.secrets_key, token), secretbox.hint(token),
                                   info.get("expires_on"), cid))


def clear_write(conn, cid: int) -> None:
    conn.execute("UPDATE cf_conns SET write_enc = NULL, write_hint = NULL, write_expires = NULL WHERE id = ?", (cid,))


def new_hook_secret(conn, cid: int) -> str:
    """A new webhook secret, returned once; only its SHA-256 is kept (spec R10)."""
    secret = secrets.token_urlsafe(32)
    conn.execute("UPDATE cf_conns SET hook_hash = ? WHERE id = ?", (hashlib.sha256(secret.encode()).hexdigest(), cid))
    return secret


def token(conn, settings, cid: int, write: bool = False) -> str:
    r = conn.execute(f"SELECT {'write_enc' if write else 'token_enc'} FROM cf_conns WHERE id = ?", (cid,)).fetchone()
    if r is None or not r[0]:
        raise secretbox.SecretError("no token")
    return secretbox.unseal(settings.secrets_key, r[0])


def check_deletable(conn, cid: int) -> None:
    """The admin page's delete: refused while an edge block of the account is open (proposed, approved/queued) or
    live at Cloudflare (done), since without the connection Sentinel could never lift it."""
    if conn.execute("SELECT 1 FROM cf_blocks WHERE conn_id = ? AND (status IN ('proposed', 'queued')"
                    " OR (kind = 'block' AND status = 'done'))", (cid,)).fetchone():
        raise CfUserError("Lift its edge blocks first.")


def delete(conn, cid: int) -> str:
    """Drop the connection and every cf_* row of it (zones, map, certs, events, counts, insights, hooks, blocks)
    and its kv cursors (audit log, origin probe)."""
    r = conn.execute("SELECT name FROM cf_conns WHERE id = ?", (cid,)).fetchone()
    if r is None:
        raise CfUserError("No such connection.")
    zones = [z[0] for z in conn.execute("SELECT zone_id FROM cf_zones WHERE conn_id = ?", (cid,))]
    for table in ("cf_sites", "cf_certs", "cf_events", "cf_counts"):
        conn.executemany(f"DELETE FROM {table} WHERE zone_id = ?", [(z,) for z in zones])
    for table in ("cf_zones", "cf_insights", "cf_hooks", "cf_blocks"):
        conn.execute(f"DELETE FROM {table} WHERE conn_id = ?", (cid,))
    conn.executemany("DELETE FROM kv WHERE k = ?", [(f"{k}:{cid}",) for k in KV_KEYS + ("cf_ev_perm", "cf_refresh")] +
                     [(f"{k}:{z}",) for z in zones for k in ("cf_ev", "cf_ev_cut")])   # final review N2
    conn.execute("DELETE FROM cf_conns WHERE id = ?", (cid,))
    return r[0]


def fetch_zones(client: cfapi.Client, account_id: str) -> list:
    """The account's zones from Cloudflare (a user token may see several accounts: only this one's). No DB access."""
    return client.pages("/zones", {"account.id": account_id})


def refresh_zones(conn, cid: int, client: cfapi.Client) -> int:
    """Read the account's zones, then store them (the call comes before any write)."""
    acc = conn.execute("SELECT account_id FROM cf_conns WHERE id = ?", (cid,)).fetchone()[0]
    return store_zones(conn, cid, fetch_zones(client, acc))


def store_zones(conn, cid: int, zones: list) -> int:
    """Store the zones fetch_zones read; forget gone zones (with their sites and certificates)."""
    now, keep = db_now(), []
    for z in zones:
        if not isinstance(z, dict) or not cfapi.ID.match(str(z.get("id", ""))):
            continue
        plan = str(((z.get("plan") or {}).get("legacy_id")) or "")[:20]
        conn.execute("INSERT INTO cf_zones(zone_id, conn_id, name, status, plan, seen_at) VALUES(?, ?, ?, ?, ?, ?)"
                     " ON CONFLICT(zone_id) DO UPDATE SET conn_id = excluded.conn_id, name = excluded.name,"
                     " status = excluded.status, plan = excluded.plan, seen_at = excluded.seen_at",
                     (z["id"], cid, str(z.get("name", ""))[:253].lower(), str(z.get("status", ""))[:20], plan, now))
        keep.append(z["id"])
    gone = [r[0] for r in conn.execute("SELECT zone_id FROM cf_zones WHERE conn_id = ?", (cid,)) if r[0] not in keep]
    for z in gone:
        conn.execute("DELETE FROM cf_zones WHERE zone_id = ?", (z,))
        conn.execute("DELETE FROM cf_sites WHERE zone_id = ?", (z,))
        conn.execute("DELETE FROM cf_certs WHERE zone_id = ?", (z,))
    return len(keep)


def _zone_of(site: str, zones: dict[str, str]) -> str | None:
    labels = site.lower().split(".")
    for i in range(len(labels) - 1):                  # longest suffix first
        z = zones.get(".".join(labels[i:]))
        if z:
            return z
    return None


def map_sites(conn) -> int:
    """Rebuild cf_sites (keeps proxied/origin of rows that stay) from every enabled server's sites."""
    zones = {r["name"]: r["zone_id"] for r in conn.execute(
        "SELECT z.name, z.zone_id FROM cf_zones z JOIN cf_conns c ON c.id = z.conn_id WHERE c.enabled = 1")}
    want = {(z, sid, site) for sid, site in ctwatch.targets(conn) if (z := _zone_of(site, zones))}
    have = {(r[0], r[1], r[2]) for r in conn.execute("SELECT zone_id, server_id, site FROM cf_sites")}
    conn.executemany("DELETE FROM cf_sites WHERE zone_id = ? AND server_id = ? AND site = ?", list(have - want))
    conn.executemany("INSERT INTO cf_sites(zone_id, server_id, site) VALUES(?, ?, ?)", list(want - have))
    return len(want)


def zone_for(conn, server_id: int, site: str):
    return conn.execute(
        "SELECT z.*, s.proxied, s.origin, c.name AS conn_name FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
        " JOIN cf_conns c ON c.id = z.conn_id WHERE c.enabled = 1 AND s.server_id = ? AND s.site = ?",
        (server_id, site)).fetchone()


def servers_of(conn, cid: int) -> set[int]:
    return {r[0] for r in conn.execute("SELECT DISTINCT s.server_id FROM cf_sites s JOIN cf_zones z"
                                       " ON z.zone_id = s.zone_id WHERE z.conn_id = ?", (cid,))}


def conns_for(conn, user) -> list:
    """Connections the user may manage: the owner all, a manager (of any server) those he created."""
    if auth.is_superadmin(user):
        return conn.execute("SELECT * FROM cf_conns ORDER BY name").fetchall()
    if not access.is_manager_anywhere(conn, user):
        return []
    return conn.execute("SELECT * FROM cf_conns WHERE created_by = ? ORDER BY name", (user["username"],)).fetchall()


# ---------------------------------------------------------------- the daily round (spec R4, R5, §5)

SETTINGS = ("ssl", "min_tls_version", "always_use_https", "security_header", "security_level")
SETTING_KEYS = {"ssl": ("cf-ssl-flexible", "cf-ssl-full"), "min_tls_version": ("cf-min-tls",),   # finding keys
                "always_use_https": ("cf-always-https",), "security_header": ("cf-hsts",),     # judged by each
                "security_level": ("cf-security-level",)}                                       # setting
CERT_DAYS = 14
TLS_ORDER = {"1.0": 0, "1.1": 1, "1.2": 2, "1.3": 3}
SSL_PLAIN = {"off": "Off", "flexible": "Flexible"}          # SSL modes in which Cloudflare reaches the origin over HTTP


def read_zone(client: cfapi.Client, zone_id: str) -> dict:
    z = cfapi.check_id(zone_id)
    settings = {}
    for key in SETTINGS:
        try:
            settings[key] = (client.get(f"/zones/{z}/settings/{key}").get("result") or {}).get("value")
        except cfapi.CfError as e:
            if e.status not in (403, 404):        # a setting the plan or token does not show: skip it
                raise
    return {"dns": client.pages(f"/zones/{z}/dns_records", per_page=500),
            "settings": settings,
            "certs": client.pages(f"/zones/{z}/ssl/certificate_packs", {"status": "all"})}


def _when(value) -> dt.datetime | None:
    try:
        when = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=dt.timezone.utc)


def _records(dns: list) -> dict[str, list[dict]]:
    """name → its A, AAAA and CNAME records."""
    by: dict[str, list[dict]] = {}
    for r in dns:
        if isinstance(r, dict) and r.get("type") in ("A", "AAAA", "CNAME"):
            by.setdefault(str(r.get("name", "")).lower(), []).append(r)
    return by


def _origin(by: dict[str, list[dict]], site: str) -> tuple[bool | None, set[str]]:
    """(proxied, origin addresses) of a site from its own records, else from the zone's wildcard for it; a CNAME
    inside the zone is followed once. proxied None: the zone has no record for the site."""
    recs = by.get(site)
    if recs is None and "." in site:
        recs = by.get("*." + site.split(".", 1)[1])
    if not recs:
        return None, set()
    addrs: set[str] = set()
    for r in recs:
        if r["type"] == "CNAME":
            addrs |= {str(t.get("content")) for t in by.get(str(r.get("content", "")).lower(), [])
                      if t["type"] != "CNAME"}
        else:
            addrs.add(str(r.get("content")))
    return any(bool(r.get("proxied")) for r in recs), addrs


def _exposed(by: dict[str, list[dict]]) -> dict[str, set[str]]:
    """name → addresses of its DNS-only A/AAAA records (a DNS-only CNAME to a proxied name shows Cloudflare's)."""
    out: dict[str, set[str]] = {}
    for name, recs in by.items():
        for r in recs:
            if r["type"] != "CNAME" and not r.get("proxied"):
                out.setdefault(name, set()).add(str(r.get("content")))
    return out


def _covers(hosts: list[str], site: str) -> bool:
    parent = site.split(".", 1)[1] if "." in site else ""
    return site in hosts or f"*.{parent}" in hosts


def _pack_expiry(p: dict) -> dt.datetime | None:
    """The earliest expiry among the certificates of a pack (an RSA and an ECDSA one, say)."""
    whens = [w for c in p.get("certificates") or [] if isinstance(c, dict) and (w := _when(c.get("expires_on")))]
    return min(whens, default=None)


def _f(site, key, sev, title, detail, **evidence) -> dict:
    return {"site": site, "check_key": key, "severity": sev, "title": title, "detail": detail, "evidence": evidence}


def _cert(site: str, packs: list[dict], now: dt.datetime, zname: str) -> dict | None:
    """A covering pack not active (none active) is high; the active one expiring within CERT_DAYS is medium. Backup
    packs (Universal SSL keeps one ready, often near expiry) do not count; an active pack beats a stale one."""
    mine = [p for p in packs if not p.get("backup") and not str(p.get("status", "")).startswith("backup")
            and _covers(p.get("hosts") or [], site)]
    if not mine:
        return None
    active = [p for p in mine if p.get("status") == "active"]
    if not active:
        p = mine[0]
        return _f(site, "cf-cert", "high", f"Cloudflare edge certificate is {str(p.get('status'))[:40]}",
                  "Cloudflare: SSL/TLS > Edge Certificates.", zone=zname, pack=str(p.get("id"))[:64])
    far = dt.datetime.max.replace(tzinfo=dt.timezone.utc)
    p = max(active, key=lambda x: _pack_expiry(x) or far)
    exp = _pack_expiry(p)
    if exp is None or (days := (exp - now).days) > CERT_DAYS:
        return None
    return _f(site, "cf-cert", "medium", f"Cloudflare edge certificate expires in {max(days, 0)} days",
              "Cloudflare: SSL/TLS > Edge Certificates.", zone=zname, pack=str(p.get("id"))[:64],
              expires=exp.isoformat(timespec="seconds"))


def zone_findings(conn, zone, data: dict, now: dt.datetime) -> tuple[dict, dict, set]:
    """(findings per server, checked sites per server, keep) of one zone. Setting and certificate findings land
    only on the proxied sites (the others' traffic does not pass Cloudflare); DNS findings on every mapped site.
    keep: (server, site, key) of the findings of a setting that could not be read (403/404): neither found nor
    fixed, so store() leaves them as they are (ruling F26)."""
    st, zname, zid = data["settings"], zone["name"], zone["zone_id"]
    unread = [k for name in SETTINGS if name not in st for k in SETTING_KEYS[name]]
    keep: set[tuple[int, str, str]] = set()
    packs = [p for p in data["certs"] if isinstance(p, dict)]
    conn.execute("UPDATE cf_zones SET settings = ? WHERE zone_id = ?", (json.dumps(st, sort_keys=True), zid))
    conn.execute("DELETE FROM cf_certs WHERE zone_id = ?", (zid,))
    stamp = db_now()
    for p in packs:
        exp = _pack_expiry(p)
        conn.execute("INSERT OR REPLACE INTO cf_certs(zone_id, pack_id, status, hosts, expires, seen_at)"
                     " VALUES(?, ?, ?, ?, ?, ?)",
                     (zid, str(p.get("id"))[:64], str(p.get("status"))[:40], json.dumps(p.get("hosts") or []),
                      exp.isoformat(timespec="seconds") if exp else None, stamp))
    by = _records(data["dns"])
    exposed = _exposed(by)
    ssl, tls = st.get("ssl"), str(st.get("min_tls_version") or "")
    header = st.get("security_header") if isinstance(st.get("security_header"), dict) else {}
    hsts_on = bool((header.get("strict_transport_security") or {}).get("enabled"))
    found: dict[int, list[dict]] = {}
    checked: dict[int, set[str]] = {}
    for r in conn.execute("SELECT server_id, site FROM cf_sites WHERE zone_id = ?", (zid,)).fetchall():
        sid, site = r["server_id"], r["site"]
        checked.setdefault(sid, set()).add(site)
        out = found.setdefault(sid, [])
        prox, addrs = _origin(by, site)
        conn.execute("UPDATE cf_sites SET proxied = ?, origin = ? WHERE zone_id = ? AND server_id = ? AND site = ?",
                     (None if prox is None else int(prox), ",".join(sorted(addrs))[:200] or None, zid, sid, site))
        if prox is False:
            out.append(_f(site, "cf-dns-only", "low", "The site is not proxied by Cloudflare (DNS only)",
                          f"Cloudflare: DNS > Records > {site}: Proxy status Proxied — unless this is on purpose.",
                          zone=zname))
        if not prox:
            continue
        keep |= {(sid, site, k) for k in unread}
        leaks = sorted(n for n, a in exposed.items() if n != site and a & addrs)
        if leaks:
            names = ", ".join(leaks[:5])
            out.append(_f(site, "cf-origin-leak", "high", f"The origin address is public in DNS ({names})",
                          f"Anyone who reads {names} reaches the server without Cloudflare. Proxy those records or"
                          " move them to another address; block non-Cloudflare traffic at the origin firewall.",
                          zone=zname, records=leaks[:20]))
        if ssl in SSL_PLAIN:
            out.append(_f(site, "cf-ssl-flexible", "high",
                          f"Cloudflare reaches the origin over plain HTTP (SSL mode {SSL_PLAIN[ssl]})",
                          "Cloudflare: SSL/TLS > Overview > Full (strict). Install a certificate on the origin first.",
                          zone=zname, setting="ssl", value=ssl))
        elif ssl == "full":
            out.append(_f(site, "cf-ssl-full", "medium", "Cloudflare does not check the origin certificate (SSL mode Full)",
                          "Cloudflare: SSL/TLS > Overview > Full (strict).", zone=zname, setting="ssl", value=ssl))
        legacy_open = conn.execute("SELECT 1 FROM exposure_findings WHERE server_id = ? AND site = ? AND check_key"
                                   " LIKE 'tls-legacy%' AND resolved_at IS NULL", (sid, site)).fetchone()
        if TLS_ORDER.get(tls, 2) < 2 and not legacy_open:
            out.append(_f(site, "cf-min-tls", "medium", f"Cloudflare accepts TLS {tls}",
                          "Cloudflare: SSL/TLS > Edge Certificates > Minimum TLS Version: 1.2.",
                          zone=zname, setting="min_tls_version", value=tls))
        if st.get("always_use_https") == "off":
            out.append(_f(site, "cf-always-https", "medium", "Cloudflare does not redirect HTTP to HTTPS",
                          "Cloudflare: SSL/TLS > Edge Certificates > Always Use HTTPS: on.",
                          zone=zname, setting="always_use_https", value="off"))
        seen = (exposure.site_row(conn, sid, site) or {}).get("headers") or {}     # the exposure check's last look
        if "security_header" in st and not hsts_on and seen and "strict-transport-security" not in seen:
            out.append(_f(site, "cf-hsts", "low", "No HSTS, neither at Cloudflare nor at the origin",
                          "Cloudflare: SSL/TLS > Edge Certificates > HTTP Strict Transport Security (HSTS): enable,"
                          " max-age 6 months or more.", zone=zname, setting="security_header", value=False))
        if st.get("security_level") in ("off", "essentially_off"):
            out.append(_f(site, "cf-security-level", "low", "Cloudflare security level is off",
                          "Cloudflare: Security > Settings > Security level: Medium or higher.",
                          zone=zname, setting="security_level", value=st.get("security_level")))
        cert = _cert(site, packs, now, zname)
        if cert:
            out.append(cert)
    return found, checked, keep


ORIGIN_OPEN = "cf-origin-open"


def store(conn, found: dict, checked: dict, insight: bool = False, only: str | None = None,
          keep: set = frozenset()) -> dict:
    """New and reopened findings through exposure.sync (its events); open cf- findings of the checked sites that
    were not found again are resolved here (the nightly exposure run leaves them alone, spec R5). Each caller owns
    its keys: only = that one key (the origin probe), insight = the cf-insight- findings, else (the zone calls)
    every other cf- finding. keep: (server, site, key) that stay as they are (not judged this time)."""
    out = {"new": 0, "resolved": 0}
    now = db_now()
    if only:
        mine, args = "check_key = ?", (only,)
    elif insight:
        mine, args = "check_key LIKE 'cf-insight-%'", ()
    else:
        mine, args = "check_key LIKE 'cf-%' AND check_key NOT LIKE 'cf-insight-%' AND check_key != ?", (ORIGIN_OPEN,)
    for sid in sorted(set(found) | set(checked)):
        areas = hostaudit.vhost_scope(conn, sid)
        out["new"] += exposure.sync(conn, {"id": sid}, found.get(sid, []), set(), areas)["new"]
        seen = {(f["site"], f["check_key"]) for f in found.get(sid, [])}
        for r in conn.execute("SELECT * FROM exposure_findings WHERE server_id = ? AND resolved_at IS NULL"
                              f" AND {mine}", (sid, *args)).fetchall():
            if (r["site"] not in checked.get(sid, set()) or (r["site"], r["check_key"]) in seen
                    or (sid, r["site"], r["check_key"]) in keep):
                continue
            _resolve(conn, r, areas, now)
            out["resolved"] += 1
    return out


def _resolve(conn, r, areas: dict, now: str) -> None:
    conn.execute("UPDATE exposure_findings SET resolved_at = ? WHERE id = ?", (now, r["id"]))
    hostaudit.add_event(conn, "exposure", "exposure_resolved", "low", f"{r['site']}: fixed — {r['title']}", "",
                        f"{exposure.PAGE}/{r['id']}", now, areas.get(r["site"], "server"), r["server_id"])


def resolve_orphans(conn) -> int:
    """Close the open cf- findings of sites no longer in the zone→site map (connection gone or disabled, zone or
    site gone)."""
    mapped = {(r[0], r[1]) for r in conn.execute("SELECT server_id, site FROM cf_sites")}
    n, now, scopes = 0, db_now(), {}
    for r in conn.execute("SELECT * FROM exposure_findings WHERE resolved_at IS NULL AND check_key LIKE 'cf-%'"
                          ).fetchall():
        if (r["server_id"], r["site"]) not in mapped:
            if r["server_id"] not in scopes:
                scopes[r["server_id"]] = hostaudit.vhost_scope(conn, r["server_id"])
            _resolve(conn, r, scopes[r["server_id"]], now)
            n += 1
    return n


ORIGIN_PROBES = 30            # proxied sites probed per account and round; a cursor walks the rest
public_ip = exposure.public_ip


def origin_tls(host: str, ip: str, wait=None, timeout: float = exposure.TIMEOUT) -> dict:
    """{"connect", "trusted", "error"}: ONE TLS handshake at ip:443 with host as SNI (ruling F28), through the
    exposure check's connect helper, timeout and rate limit; a public address only. The context verifies, but a
    certificate the client rejects was still presented by the origin for that name: connect True, trusted False
    (Cloudflare Origin CA, self-signed). Refused, reset, timeout, host unreachable (a REJECT firewall) or a failed
    handshake: connect False. Any other error (no route, network down, a name the socket refuses) says nothing
    about the origin: inconclusive True."""
    out = {"connect": False, "trusted": False, "error": ""}
    if not exposure.public_ip(ip):
        out["error"] = "not a public address"
        return out
    (wait or exposure.LIMITER.wait)()
    try:
        with exposure._handshake(ip, host, ssl.create_default_context(), timeout):
            out["connect"] = out["trusted"] = True
    except ssl.SSLCertVerificationError as e:
        out["connect"], out["error"] = True, str(getattr(e, "verify_message", "") or e)[:200]
    except CLOSED as e:                                   # ssl.SSLError included: the handshake did not complete
        out["error"] = (str(e) or type(e).__name__)[:200]
    except (OSError, ValueError) as e:                    # ENETUNREACH, UnicodeError of a long label: inconclusive
        out["error"] = (str(e) or type(e).__name__)[:200]
        # EHOSTUNREACH is how a REJECT firewall answers (icmp-host-prohibited, admin-prohibited): the path to the
        # host answered, so the origin is closed (final review I2); no route / network down stays inconclusive
        if getattr(e, "errno", None) != errno.EHOSTUNREACH:
            out["inconclusive"] = True
    return out


CLOSED = (ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError, TimeoutError, ssl.SSLError)


def origin_probe(conn, cid: int, tls) -> dict:
    """Can the origin be reached without Cloudflare? One TLS handshake (origin_tls) with the site's name straight
    at the origin address of each proxied site: any TLS answer, trusted certificate or not, is a cf-origin-open
    finding; no answer closes it. Only public addresses are probed, at most ORIGIN_PROBES sites a round (kv
    cf_origin_cursor:<cid>); a site no longer proxied, or with no public origin, is not probed and its finding
    closes. An inconclusive probe (origin_tls) or one that raised leaves the site's finding as it is."""
    rows = conn.execute(
        "SELECT s.server_id, s.site, s.proxied, s.origin, z.name AS zone FROM cf_sites s JOIN cf_zones z"
        " ON z.zone_id = s.zone_id WHERE z.conn_id = ? ORDER BY s.server_id, s.site", (cid,)).fetchall()
    checked: dict[int, set] = {}
    targets = []
    for r in rows:
        addr = next((a for a in (r["origin"] or "").split(",") if public_ip(a)), None) if r["proxied"] == 1 else None
        if addr is None:
            checked.setdefault(r["server_id"], set()).add(r["site"])
        else:
            targets.append((r, addr))
    key, n = f"cf_origin_cursor:{cid}", max(len(targets), 1)
    start = int(kv_get(conn, key) or 0) % n
    todo = (targets[start:] + targets[:start])[:ORIGIN_PROBES]
    answers: dict[tuple[str, str], dict] = {}          # one site on two servers: one probe
    found: dict[int, list] = {}
    for r, addr in todo:
        if (r["site"], addr) not in answers:
            try:
                answers[(r["site"], addr)] = tls(r["site"], addr, wait=exposure.LIMITER.wait)
            except Exception:  # noqa: BLE001  one site must not end the probe
                log.warning("cloudflare: origin probe of %s failed", r["site"], exc_info=True)
                answers[(r["site"], addr)] = {"connect": False, "inconclusive": True}
        info = answers[(r["site"], addr)]
        if info.get("inconclusive"):
            continue                                   # not judged: the finding stays as it is
        checked.setdefault(r["server_id"], set()).add(r["site"])
        if info.get("connect"):
            cert = "a trusted certificate" if info.get("trusted") else \
                "an untrusted certificate (e.g. Cloudflare Origin CA)"
            found.setdefault(r["server_id"], []).append(_f(
                r["site"], ORIGIN_OPEN, "medium", f"The origin answers HTTPS directly at {addr}",
                f"It answered with {cert}. Visitors and attackers can skip Cloudflare (and its WAF and blocks)."
                " Fix: at the origin firewall, allow ports 80 and 443 only from Cloudflare's IP ranges"
                " (cloudflare.com/ips). If you use Authenticated Origin Pulls, this check still sees a TLS answer"
                " — dismiss the finding.", zone=r["zone"], addr=addr,
                certificate="trusted" if info.get("trusted") else "untrusted"))
    kv_set(conn, key, str((start + len(todo)) % n))    # the first write comes after the handshakes (final review I1)
    return store(conn, found, checked, only=ORIGIN_OPEN)


INSIGHT_SEV = {"critical": "high", "moderate": "medium", "low": "low"}
INSIGHT_PAGES, AUDIT_PAGES, AUDIT_LIMIT, AUDIT_LINES = 10, 3, 200, 10
AUDIT_OVERLAP = dt.timedelta(minutes=5)     # the audit cursor stays this far behind now (late entries)
AUDIT_READS = {"view"}            # the audit log also lists reads (Sentinel's own among them): not changes
SEV_RANK = {"high": 0, "medium": 1, "low": 2}


def _sites_of_subject(conn, cid: int, subject: str) -> list:
    """Mapped sites an insight is about: the site itself, or every mapped site of the zone it names."""
    return conn.execute(
        "SELECT s.server_id, s.site, z.name AS zone FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
        " WHERE z.conn_id = ? AND (s.site = ? OR z.name = ?)", (cid, subject, subject)).fetchall()


def _insight_issues(client: cfapi.Client, acc: str, zone_ids: list | None = None, notes: list | None = None
                    ) -> tuple[list[dict], bool]:
    """(undismissed issues, complete). The account list; a token with only the zone permission (Zone > Security
    Center Insights Read; seen live 2026-12-01: the account path 403, the zone path 200) reads each zone instead."""
    try:
        return _insight_pages(client, f"/accounts/{acc}/security-center/insights")
    except cfapi.CfError as e:
        if e.status not in (401, 403) or not zone_ids:
            raise
        refused = e
    out: list[dict] = []
    complete = True
    try:
        for zid in zone_ids:
            issues, done = _insight_pages(client, f"/zones/{cfapi.check_id(zid)}/security-center/insights")
            out += issues
            complete = complete and done
    except cfapi.CfError:
        raise refused from None              # no zone permission either: "no permission", as before
    if notes is not None:
        notes.append("Security Insights: zones only (no account permission)")
    return out, complete


def _insight_pages(client: cfapi.Client, path: str) -> tuple[list[dict], bool]:
    """Every page up to INSIGHT_PAGES (the answer is {"issues", "count", "page", "per_page"}, no result_info);
    complete False when the page cap cut the list."""
    out: dict[str, dict] = {}
    for page in range(1, INSIGHT_PAGES + 1):
        res = client.get(path, {"dismissed": "false", "per_page": 100, "page": page}).get("result")
        res = res if isinstance(res, dict) else {}
        issues = [i for i in res.get("issues") or [] if isinstance(i, dict) and i.get("id")]
        out.update({str(i["id"])[:64]: i for i in issues})
        count = res.get("count")
        if not issues or not isinstance(count, int) or len(out) >= count:
            return list(out.values()), True
    return list(out.values()), False


def insights(conn, cid: int, client: cfapi.Client, acc: str, now: str, notes: list | None = None
             ) -> tuple[dict, dict]:
    """(found per server, checked per server): upsert cf_insights, close the ones no longer listed; an issue about
    a mapped site or a zone with mapped sites becomes a cf-insight-<class> finding on them. The key uses
    issue_class (the specific check, e.g. always_use_https_not_enabled), else issue_type (a category such as
    insecure_configuration, which several insights of one site share). A list cut by the page cap closes nothing
    (no insight, no finding: checked is empty) and says so in notes."""
    zones = {r["name"]: r["zone_id"] for r in conn.execute("SELECT name, zone_id FROM cf_zones WHERE conn_id = ?",
                                                           (cid,))}
    ids: set[str] = set()
    best: dict[tuple[int, str, str], dict] = {}
    issues, complete = _insight_issues(client, acc, list(zones.values()), notes)
    for i in issues:
        iid, subject = str(i["id"])[:64], str(i.get("subject") or "").strip().lower()[:253]
        sev = INSIGHT_SEV.get(str(i.get("severity", "")).lower(), "low")
        kind = re.sub(r"[^a-z0-9_]", "", str(i.get("issue_class") or i.get("issue_type") or "").lower())[:60] or "other"
        text = str(i.get("resolve_text") or "")[:500]
        ids.add(iid)
        conn.execute(
            "INSERT INTO cf_insights(conn_id, issue_id, zone_id, subject, issue_type, severity, text, first_seen,"
            " last_seen) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(conn_id, issue_id) DO UPDATE SET"
            " zone_id = excluded.zone_id, subject = excluded.subject, issue_type = excluded.issue_type,"
            " severity = excluded.severity, text = excluded.text, last_seen = excluded.last_seen, resolved_at = NULL",
            (cid, iid, _zone_of(subject, zones) if "@" not in subject else None, subject, kind, sev, text, now, now))
        for r in _sites_of_subject(conn, cid, subject):
            f = _f(r["site"], f"cf-insight-{kind}", sev, f"Cloudflare Security Insights: {kind.replace('_', ' ')}",
                   f"{text[:400]} (Cloudflare: Security Center > Security Insights)", zone=r["zone"], issue=iid)
            k = (r["server_id"], r["site"], f["check_key"])      # the site's own insight and its zone's: one finding
            if k not in best or SEV_RANK[sev] < SEV_RANK[best[k]["severity"]]:
                best[k] = f
    found: dict[int, list] = {}
    for (sid, _, _), f in best.items():
        found.setdefault(sid, []).append(f)
    checked: dict[int, set] = {}
    if not complete:
        if notes is not None:
            notes.append(f"Security Insights: more than {INSIGHT_PAGES} pages, the rest not read (none closed)")
        return found, checked
    for (iid,) in conn.execute("SELECT issue_id FROM cf_insights WHERE conn_id = ? AND resolved_at IS NULL",
                               (cid,)).fetchall():
        if iid not in ids:
            conn.execute("UPDATE cf_insights SET resolved_at = ? WHERE conn_id = ? AND issue_id = ?", (now, cid, iid))
    for r in conn.execute("SELECT s.server_id, s.site FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
                          " WHERE z.conn_id = ?", (cid,)):
        checked.setdefault(r[0], set()).add(r[1])
    return found, checked


def audit_log(conn, cid: int, client: cfapi.Client, acc: str, now: dt.datetime, notes: list | None = None) -> int:
    """Changes since the cursor (kv cf_audit:<cid>; first time: the last day) on zones with mapped sites: one
    grouped cf_change event per zone, server and project scope. The actor's e-mail is never copied (spec R14).
    The cursor is set AUDIT_OVERLAP before now (entries the log lists late are read next time); the ids read in
    that window (kv cf_audit_ids:<cid>) are skipped next time. More than AUDIT_PAGES pages: the rest is not read,
    notes says so."""
    key, ids_key = f"cf_audit:{cid}", f"cf_audit_ids:{cid}"
    since = kv_get(conn, key) or (now - dt.timedelta(days=1)).isoformat(timespec="seconds")
    before = now.isoformat(timespec="seconds")
    try:
        done = set(json.loads(kv_get(conn, ids_key) or "[]"))
    except (ValueError, TypeError):
        done = set()
    rows: list = []
    cursor = None
    for _ in range(AUDIT_PAGES):
        d = client.get(f"/accounts/{acc}/logs/audit", {"since": since, "before": before, "limit": AUDIT_LIMIT,
                                                       **({"cursor": cursor} if cursor else {})})
        rows += [r for r in d.get("result") or [] if isinstance(r, dict)]
        cursor = (d.get("result_info") or {}).get("cursor")
        if not cursor:
            break
    if cursor and notes is not None:
        notes.append(f"audit log truncated (more than {AUDIT_PAGES * AUDIT_LIMIT} entries)")
    nxt = now - AUDIT_OVERLAP
    window = sorted({str(r["id"])[:64] for r in rows if r.get("id") and
                     (_when((r.get("action") or {}).get("time")) or now) >= nxt})
    rows = [r for r in rows if not (r.get("id") and str(r["id"])[:64] in done)]
    by_zone: dict[str, list] = {}
    for r in rows:
        z = (r.get("zone") or {}).get("id") if isinstance(r.get("zone"), dict) else None
        if z and str((r.get("action") or {}).get("type", "")) not in AUDIT_READS:
            by_zone.setdefault(str(z), []).append(r)
    n = 0
    for zid, items in by_zone.items():
        sites = conn.execute("SELECT s.server_id, s.site, z.name FROM cf_sites s JOIN cf_zones z"
                             " ON z.zone_id = s.zone_id WHERE s.zone_id = ? AND z.conn_id = ?", (zid, cid)).fetchall()
        if not sites:
            continue
        lines = []
        for r in sorted(items, key=lambda r: str((r.get("action") or {}).get("time", "")))[:AUDIT_LINES]:
            a, res = r.get("action") or {}, r.get("resource") or {}
            lines.append(f"{str(a.get('time', ''))[11:16]} {str(a.get('type', ''))[:30]}"
                         f" {str(res.get('product') or res.get('type') or '')[:40]}"
                         f" ({str((r.get('actor') or {}).get('type', ''))[:12]})")
        title = f"Cloudflare: {len(items)} change{'s' if len(items) != 1 else ''} on {sites[0]['name']}"
        targets: dict[tuple[int, str], None] = {}
        scopes: dict[int, dict] = {}
        for s in sites:
            if s["server_id"] not in scopes:
                scopes[s["server_id"]] = hostaudit.vhost_scope(conn, s["server_id"])
            targets[(s["server_id"], scopes[s["server_id"]].get(s["site"]) or "server")] = None
        for sid, scope in targets:
            hostaudit.add_event(conn, "cloudflare", "cf_change", "low", title, "\n".join(lines),
                                f"/admin/cloudflare/{cid}", db_now(), scope, sid)
            n += 1
    kv_set(conn, key, nxt.isoformat(timespec="seconds"))
    kv_set(conn, ids_key, json.dumps(window[:AUDIT_PAGES * AUDIT_LIMIT]))
    return n


def expiry_warning(conn, row, now: dt.datetime) -> int:
    """One cf_token_expiring event a week per server with a site in the account (spec R3); a token without an
    expiry date never warns (F19). A token past its date warns once more ("expired on"), then no more."""
    kinds = expiring(row, now)
    if not kinds:
        return 0
    last = _when(row["expiry_warned"]) if row["expiry_warned"] else None
    gone = expired(row, now)
    col = "token_expires" if "read" in (gone or kinds) else "write_expires"
    if gone:
        if last and last >= _when(row[col]):
            return 0                                   # warned since it expired
    elif last and now - last < dt.timedelta(days=7):
        return 0
    when = row[col][:10]
    sids = servers_of(conn, row["id"]) or {LOCAL_SERVER}
    stamp = now.isoformat(timespec="seconds")
    for sid in sorted(sids):
        hostaudit.add_event(conn, "cloudflare", "cf_token_expiring", "medium",
                            f"Cloudflare token of {row['name']} {'expired' if gone else 'expires'} on {when}",
                            "Make a new token (docs/runbooks/cloudflare.md) and replace it on /admin/cloudflare.",
                            f"/admin/cloudflare/{row['id']}", stamp, "server", sid)
    conn.execute("UPDATE cf_conns SET expiry_warned = ? WHERE id = ?", (stamp, row["id"]))
    return len(sids)


def round_conn(conn, settings, cid: int, transport=None, now: dt.datetime | None = None, tls=None,
               probe: bool = True) -> dict:
    """Everything daily for one account: the token first (ruling F9: expiry refreshed), zones and the map, then
    each zone, which commits on its own; one failing zone does not end the round. Then the origin probe (tls:
    origin_tls unless a test passes a fake; probe=False: the admin page's refresh, ruling F28, does not probe)
    and the account: Security Insights, the audit log (a token without their permission is noted, not a
    failure), the expiry warning."""
    now = now or dt.datetime.now(dt.timezone.utc)
    out = {"zones": 0, "failed": 0, "new": 0, "resolved": 0}
    row = conn.execute("SELECT account_id FROM cf_conns WHERE id = ?", (cid,)).fetchone()
    if row is None:
        return out
    stage = "token"
    try:
        client = cfapi.Client(token(conn, settings, cid), transport=transport)
        info = cfapi.verify(client, row[0])
        if info.get("status") != "active":
            raise cfapi.CfError(0, f"not active (status: {str(info.get('status'))[:20]})")
        stage = "zones"
        zones = fetch_zones(client, row[0])           # both calls before the first write (final review I1)
        conn.execute("UPDATE cf_conns SET token_expires = ? WHERE id = ?", (info.get("expires_on"), cid))
        store_zones(conn, cid, zones)
        map_sites(conn)
        conn.commit()
    except (cfapi.CfError, secretbox.SecretError) as e:
        conn.rollback()
        conn.execute("UPDATE cf_conns SET last_error = ? WHERE id = ?", (f"{stage}: {e}"[:300], cid))
        # a read token past its end date fails verify: it still gets its one "expired on" event (final review M4)
        expiry_warning(conn, conn.execute("SELECT * FROM cf_conns WHERE id = ?", (cid,)).fetchone(), now)
        conn.commit()
        out["failed"] += 1
        return out
    errors = []
    for zone in conn.execute("SELECT * FROM cf_zones WHERE conn_id = ? ORDER BY name", (cid,)).fetchall():
        out["zones"] += 1
        if not conn.execute("SELECT 1 FROM cf_sites WHERE zone_id = ?", (zone["zone_id"],)).fetchone():
            continue                                  # no Sentinel site in this zone: nothing to judge
        try:
            found, checked, keep = zone_findings(conn, zone, read_zone(client, zone["zone_id"]), now)
            got = store(conn, found, checked, keep=keep)
            out["new"] += got["new"]
            out["resolved"] += got["resolved"]
            conn.commit()
        except cfapi.CfError as e:
            conn.rollback()
            out["failed"] += 1
            errors.append(f"{zone['name']}: {e}")
    if probe:
        got = origin_probe(conn, cid, tls or origin_tls)
        out["new"] += got["new"]
        out["resolved"] += got["resolved"]
        conn.commit()
    stamp = now.isoformat(timespec="seconds")
    for name, step in (("Security Insights", lambda notes: store(
                            conn, *insights(conn, cid, client, row[0], stamp, notes), insight=True)),
                       ("audit log", lambda notes: audit_log(conn, cid, client, row[0], now, notes))):
        notes: list[str] = []
        try:
            step(notes)
            conn.commit()
            errors += notes                   # a cut list: shown, not a failure
        except cfapi.CfError as e:            # counted in last_error only: out["failed"] counts zones
            conn.rollback()
            errors.append(f"{name}: no permission" if e.status in (401, 403) else f"{name}: {e}")
    expiry_warning(conn, conn.execute("SELECT * FROM cf_conns WHERE id = ?", (cid,)).fetchone(), now)
    resolve_orphans(conn)
    conn.execute("UPDATE cf_conns SET last_ok = ?, last_error = ? WHERE id = ?",
                 (db_now(), "; ".join(errors)[:300] or None, cid))
    conn.commit()
    return out


# --- the daily round in the watcher (Task 9): one thread, once a UTC day from HOUR on, like ctwatch ---------------

HOUR = 4                    # UTC; the round starts at the watcher's first turn after this hour
EVENTS_DAYS, COUNTS_DAYS, HOOKS_DAYS, INSIGHTS_DAYS = 30, 400, 90, 90     # retention (spec R14)
_lock = threading.Lock()


def running() -> bool:
    return _lock.locked()


BUSY = "A Cloudflare round is running; try again in a minute."
REFRESH_GAP = dt.timedelta(minutes=1)


def manual_round(conn, settings, cid: int, transport=None, now: dt.datetime | None = None) -> dict:
    """"Read zones again" (final review M2): round_conn without the origin probe (ruling F28), under the daily
    round's lock (never two rounds of one account at once) and at most once a minute per connection (kv
    cf_refresh:<cid>). Busy or too soon: CfUserError."""
    now = now or dt.datetime.now(dt.timezone.utc)
    key = f"cf_refresh:{cid}"
    last = kv_get(conn, key)
    if last and now - dt.datetime.fromisoformat(last) < REFRESH_GAP:
        raise CfUserError("Zones were read again less than a minute ago; try again in a minute.")
    if not _lock.acquire(blocking=False):
        raise CfUserError(BUSY)
    try:
        kv_set(conn, key, now.isoformat(timespec="seconds"))
        conn.commit()
        return round_conn(conn, settings, cid, transport=transport, now=now, probe=False)
    finally:
        _lock.release()


def purge(conn, now: dt.datetime) -> dict:
    """Retention (spec R14, GDPR): raw edge events 30 days, hourly counts 400, webhooks 90, resolved insights 90.
    Returns the deleted rows per table; the caller commits."""
    def before(days):
        return (now - dt.timedelta(days=days)).isoformat(timespec="seconds")
    return {"events": conn.execute("DELETE FROM cf_events WHERE ts < ?", (before(EVENTS_DAYS),)).rowcount,
            "counts": conn.execute("DELETE FROM cf_counts WHERE hour < ?", (before(COUNTS_DAYS)[:13],)).rowcount,
            "hooks": conn.execute("DELETE FROM cf_hooks WHERE received_at < ?", (before(HOOKS_DAYS),)).rowcount,
            "insights": conn.execute("DELETE FROM cf_insights WHERE resolved_at IS NOT NULL AND resolved_at < ?",
                                     (before(INSIGHTS_DAYS),)).rowcount}


def _purge(conn, now: dt.datetime) -> dict:
    """purge(), committed, logged, and today noted (kv cf_purge_last) so start_if_due does not purge again."""
    gone = purge(conn, now)
    kv_set(conn, "cf_purge_last", now.date().isoformat())
    conn.commit()
    if any(gone.values()):
        log.info("cloudflare: retention purge: %s", gone)
    return gone


def run_round(settings, transport=None, tls=None, now: dt.datetime | None = None) -> dict:
    """The daily round: round_conn (with the origin probe) for every enabled connection, then the purge. An account
    counts as failed when a call of its round failed (cf_conns.last_error says which) or the round raised; one
    account never ends the round. Returns the counts, {} when a round is already running."""
    if not _lock.acquire(blocking=False):
        return {}
    conn = None
    try:
        now = now or dt.datetime.now(dt.timezone.utc)
        out = {"conns": 0, "failed": 0}
        conn = connect(settings.db_path)
        for row in conn.execute("SELECT id FROM cf_conns WHERE enabled = 1 ORDER BY id").fetchall():
            out["conns"] += 1
            try:
                got = round_conn(conn, settings, row["id"], transport=transport, now=now, tls=tls)
                out["failed"] += 1 if got.get("failed") else 0
            except Exception as e:  # noqa: BLE001  one account must not end the round
                conn.rollback()
                out["failed"] += 1
                log.warning("cloudflare: the round of connection %s failed", row["id"], exc_info=True)
                try:                                   # a locked or broken database must not end the round either
                    conn.execute("UPDATE cf_conns SET last_error = ? WHERE id = ?",   # the type only: no text shown
                                 (f"daily round failed ({type(e).__name__}); see the Sentinel log", row["id"]))
                    conn.commit()
                except Exception:  # noqa: BLE001
                    log.warning("cloudflare: could not note the failure of connection %s", row["id"], exc_info=True)
                    with contextlib.suppress(Exception):
                        conn.rollback()
        _purge(conn, now)
        log.info("cloudflare: daily round done: %(conns)d accounts, %(failed)d failed", out)
        return out
    finally:
        if conn is not None:
            conn.close()
        _lock.release()


def due(conn, now: dt.datetime | None = None) -> bool:
    """True from HOUR (UTC) on, once per UTC day (kv cf_daily_last holds the day of the last started round)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    return now.hour >= HOUR and kv_get(conn, "cf_daily_last") != now.date().isoformat()


def start_if_due(settings, now: dt.datetime | None = None, spawn=None) -> bool:
    """Called by the watcher on every turn: start today's round in its own thread when it is due and an enabled
    connection exists. Off with SENTINEL_CLOUDFLARE=off. With no round to run (switched off, no enabled
    connection) the retention purge still runs once a UTC day from HOUR on, here (it is quick): the data
    already stored is deleted on time (ruling F30). Returns True when a round was started."""
    now = now or dt.datetime.now(dt.timezone.utc)
    conn = connect(settings.db_path)
    try:
        if not settings.cloudflare or not conn.execute("SELECT 1 FROM cf_conns WHERE enabled = 1").fetchone():
            if now.hour >= HOUR and kv_get(conn, "cf_purge_last") != now.date().isoformat() and not running():
                _purge(conn, now)
            return False
        if not due(conn, now) or running():
            return False
        kv_set(conn, "cf_daily_last", now.date().isoformat())
        conn.commit()
    finally:
        conn.close()
    (spawn or _spawn)(settings)
    return True


def _spawn(settings) -> None:
    threading.Thread(target=run_round, args=(settings,), name="sentinel-cloudflare", daemon=True).start()
