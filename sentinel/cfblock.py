"""Cloudflare plan: edge blocks at Cloudflare — proposal, fresh-code approval, execution with the write token
(spec R12). Rows live in cf_blocks, never in `actions` (those are server-bound and delivered to probes).

Sentinel owns one IP list per account (named LIST) and one WAF custom rule per mapped zone (ref LIST), created only
when missing and appended after the zone's own rules (no `position`): a client's skip/allow rules still win, and
nothing Sentinel did not create is ever changed or deleted."""
import datetime as dt
import ipaddress
import logging
import re
import threading
import time

from . import access, actions, auth, cfapi, cloudflare, secretbox
from .db import audit, connect
from .db import now as db_now
from .hostaudit import new_request_id

log = logging.getLogger(__name__)
LIST = "sentinel_block"
PHASE = "http_request_firewall_custom"
EXPR = f"ip.src in ${LIST}"
RULE = {"action": "block", "expression": EXPR, "description": "Sentinel: approved blocks (managed by Sentinel)",
        "ref": LIST, "enabled": True}
REFUSED = "cloudflare action refused"
OPEN = ("proposed", "queued")
BULK_POLLS = 10
RETRY = dt.timedelta(days=1)          # a failed automatic lift is queued again after this
_lock = threading.Lock()              # one run_queued at a time (the watcher thread; a second would double-send)
WHO = "Only the owner or a manager of every server of this Cloudflare account may do this."
NOT_YOURS = "No such Cloudflare connection for you to block on."      # missing and not-yours answer alike
TRIES = 10                            # turns a transient error (429, 5xx, network, list gone) is retried


class BlockError(Exception):
    pass


def may(conn, user, cid: int) -> bool:
    """The owner, or a manager of every server with a site mapped to the account (none mapped: the owner only)."""
    if auth.is_superadmin(user):
        return True
    sids = cloudflare.servers_of(conn, cid)
    return bool(sids) and all(access.member_role(conn, user, sid) == "manager" for sid in sids)


def _mine(conn, user) -> list:
    """The enabled connections this user may block on (with or without a write token)."""
    return [r for r in conn.execute("SELECT id, name, write_enc FROM cf_conns WHERE enabled = 1 ORDER BY name")
            if may(conn, user, r["id"])]


def _covers(net: str, addr) -> bool:
    try:
        return addr is not None and addr in ipaddress.ip_network(net, strict=False)
    except (ValueError, TypeError):
        return False


def for_ip(conn, user, ip: str) -> dict | None:
    """The IP page card: connections to propose on (with a write token) and the open or done blocks on the user's
    connections that hold this address, ranges included (`range` set then); None when there is neither."""
    mine = _mine(conn, user)
    choices = [(r["id"], r["name"]) for r in mine if r["write_enc"]]
    ids = [r["id"] for r in mine]
    try:
        addr = ipaddress.ip_address(str(ip).strip())
        addr = (addr.ipv4_mapped if addr.version == 6 else None) or addr      # ::ffff:a.b.c.d is a.b.c.d
    except ValueError:
        addr = None
    rows = conn.execute("SELECT b.*, c.name AS conn_name FROM cf_blocks b JOIN cf_conns c ON c.id = b.conn_id"
                        f" WHERE b.conn_id IN ({','.join('?' * len(ids))}) AND b.kind = 'block' AND b.status IN"
                        " ('proposed', 'queued', 'done') ORDER BY c.name, b.net", ids).fetchall() if ids else []
    act = [{**dict(b), "range": b["net"] if "/" in b["net"] else ""} for b in rows if _covers(b["net"], addr)]
    return {"choices": choices, "active": act} if choices or act else None


def listing(conn, user) -> dict:
    """The /admin/cloudflare-blocks page: open proposals and done blocks (all of them, however old), the last 50
    finished rows, and the connections to propose on — only connections the user may block on."""
    mine = _mine(conn, user)
    ids = [r["id"] for r in mine]
    if not ids:
        return {"open": [], "active": [], "history": [], "choices": []}
    q = ("SELECT b.*, c.name AS conn_name FROM cf_blocks b JOIN cf_conns c ON c.id = b.conn_id"
         f" WHERE b.conn_id IN ({','.join('?' * len(ids))}) AND ")
    live = conn.execute(q + "(b.status IN ('proposed', 'queued') OR (b.kind = 'block' AND b.status = 'done'))"
                        " ORDER BY b.proposed_at DESC", ids).fetchall()
    return {"open": [r for r in live if r["status"] in OPEN],
            "active": [r for r in live if r["status"] == "done"],
            "history": conn.execute(q + "b.status NOT IN ('proposed', 'queued') ORDER BY b.proposed_at DESC LIMIT 50",
                                    ids).fetchall(),
            "choices": [(r["id"], r["name"]) for r in mine if r["write_enc"]]}


def _v4(net):
    """::ffff:a.b.c.d (IPv4-mapped IPv6) as the IPv4 network it means: the never-block check compares it with
    IPv4 entries, and a mapped item at Cloudflare would never match IPv4 traffic."""
    if net.version == 6 and net.prefixlen >= 96 and (v4 := net.network_address.ipv4_mapped):
        return ipaddress.ip_network(f"{v4}/{net.prefixlen - 96}", strict=False)
    return net


def _cf_ip(net) -> str:
    """How Cloudflare lists show an item: a bare address for /32 and /128, CIDR otherwise."""
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def active(conn, cid: int, net: str):
    """The done block of that network on that connection, or None."""
    try:
        net = _cf_ip(_v4(ipaddress.ip_network(str(net).strip(), strict=False)))
    except ValueError:
        return None
    return conn.execute("SELECT * FROM cf_blocks WHERE conn_id = ? AND net = ? AND kind = 'block'"
                        " AND status = 'done' ORDER BY done_at DESC", (cid, net)).fetchone()


def _held(conn, cid: int, net: str, but: str = "", states=("proposed", "queued", "done")) -> list:
    """Block rows of that network on every connection of cid's Cloudflare account (they share one list)."""
    return conn.execute(f"SELECT b.* FROM cf_blocks b JOIN cf_conns c ON c.id = b.conn_id WHERE c.account_id ="
                        f" (SELECT account_id FROM cf_conns WHERE id = ?) AND b.net = ? AND b.kind = 'block'"
                        f" AND b.id != ? AND b.status IN ({','.join('?' * len(states))})",
                        (cid, net, but, *states)).fetchall()


def propose(conn, settings, cid: int, kind: str, raw: str, hours, user, reason: str = "", ip: str = "") -> str:
    if kind not in ("block", "unblock"):
        raise BlockError("Unknown kind.")
    row = conn.execute("SELECT * FROM cf_conns WHERE id = ? AND enabled = 1", (cid,)).fetchone()
    if row is None or not may(conn, user, cid):     # one answer: who may not block learns nothing of the account
        raise BlockError(NOT_YOURS)
    if not row["write_enc"]:
        raise BlockError("This connection has no write token: add one on its Cloudflare page first.")
    try:
        net = actions._network(raw)                 # ::ffff:a.b.c.d comes back as a.b.c.d (v4 limits apply)
    except actions.ActionError as e:
        raise BlockError(str(e)) from None
    text = _cf_ip(net)
    if kind == "block":
        try:
            hours = int(hours)
        except (TypeError, ValueError):
            hours = -1
        if hours not in actions.BAN_HOURS:
            raise BlockError("Pick a duration from the list.")
        if why := actions.protected(settings, net, conn=conn):          # the never-block list of the server block
            raise BlockError(f"{text} cannot be blocked: {why}")
        if _held(conn, cid, text):          # one row per IP and account: a lift then never ends another block
            raise BlockError("This IP already has a Cloudflare block in this account.")
    else:
        hours = 0
        if active(conn, cid, text) is None:
            raise BlockError(f"{text} is not blocked at Cloudflare by Sentinel.")
    dup = conn.execute("SELECT id FROM cf_blocks WHERE conn_id = ? AND net = ? AND kind = ? AND status IN (?, ?)",
                       (cid, text, kind, *OPEN)).fetchone()
    if dup:
        return dup[0]
    bid = new_request_id()
    conn.execute("INSERT INTO cf_blocks(id, conn_id, kind, net, hours, reason, status, proposed_by, proposed_at)"
                 " VALUES(?, ?, ?, ?, ?, ?, 'proposed', ?, ?)",
                 (bid, cid, kind, text, hours, (reason or "").strip()[:300], user["username"], db_now()))
    audit(conn, user["username"], ip, "cloudflare block proposed", f"{bid} {kind} {text} #{cid}")
    return bid


def _open(conn, bid: str, user):
    b = conn.execute("SELECT * FROM cf_blocks WHERE id = ?", (bid,)).fetchone()
    if b is None or b["status"] != "proposed":
        raise BlockError("This proposal is no longer open.")
    if not may(conn, user, b["conn_id"]):
        raise BlockError(WHO)
    return b


def approve(conn, settings, bid: str, user, code: str, ip: str = "", session=None) -> None:
    """With a fresh authenticator code. Like actions.approve, the proposer may approve his own proposal."""
    expire(conn, settings)
    b = _open(conn, bid, user)
    checked = auth.step_up(conn, user, ip, code, REFUSED, f"{bid} {b['kind']} {b['net']}", session=session)
    if checked != "ok":
        raise BlockError(auth.STEP_UP_TEXT.get(checked, auth.STEP_UP_TEXT["wrong"]))
    if b["kind"] == "block" and (why := actions.protected(settings, ipaddress.ip_network(b["net"]), conn=conn)):
        raise BlockError(f"{b['net']} cannot be blocked: {why}")
    _decide(conn, bid, "queued", user)
    audit(conn, user["username"], ip, "cloudflare block approved", f"{bid} {b['kind']} {b['net']} #{b['conn_id']}")


def _decide(conn, bid: str, status: str, user) -> None:
    """Compare-and-set: of two decisions racing, only the first one counts."""
    if not conn.execute("UPDATE cf_blocks SET status = ?, decided_by = ?, decided_at = ? WHERE id = ?"
                        " AND status = 'proposed'", (status, user["username"], db_now(), bid)).rowcount:
        raise BlockError("This proposal is no longer open.")


def reject(conn, bid: str, user, ip: str = "") -> None:
    b = _open(conn, bid, user)
    _decide(conn, bid, "rejected", user)
    audit(conn, user["username"], ip, "cloudflare block rejected", f"{bid} {b['kind']} {b['net']} #{b['conn_id']}")


def expire(conn, settings, now: dt.datetime | None = None) -> int:
    now = now or dt.datetime.now(dt.timezone.utc)
    cut = (now - dt.timedelta(hours=settings.action_hours)).isoformat(timespec="seconds")
    return conn.execute("UPDATE cf_blocks SET status = 'expired' WHERE status = 'proposed' AND proposed_at < ?",
                        (cut,)).rowcount


# ---- execution (watcher) -------------------------------------------------------------------------------------
# No write transaction stays open while Sentinel waits for Cloudflare: _execute only reads before and between the
# calls and writes (list id, rule states, the row) after the last one; run_queued commits after every row.

def _transient(e: cfapi.CfError) -> bool:
    """429 (one bulk operation per account at a time), 5xx and network failures: worth another turn."""
    return e.status == 429 or e.status >= 500 or (e.status == 0 and str(e).startswith("network"))


def _no_room(e: cfapi.CfError) -> bool:
    """The zone's custom-rule limit (Free: 5 rules), as opposed to a missing permission or a bad request."""
    return e.status == 400 and bool(re.search(r"limit|exceed|maximum|quota", str(e), re.I))


def _wait_bulk(client, acc: str, result: dict, pause) -> None:
    op = str((result.get("result") or {}).get("operation_id") or "")
    if not op:
        return
    for _ in range(BULK_POLLS):
        st = (client.get(f"/accounts/{acc}/rules/lists/bulk_operations/{op}").get("result") or {}).get("status")
        if st == "completed":
            return
        if st == "failed":
            raise cfapi.CfError(200, "Cloudflare refused the list change")
        pause(1)
    # still pending: the item lands later; Cloudflare refuses the next change with 429 until then


def _ensure_list(client, row, create: bool = True) -> tuple[str | None, bool]:
    """The id of the account's LIST — stored, else found by name, else created (create=False: None) — and whether
    Sentinel has to store it."""
    if row["list_id"]:
        return cfapi.check_id(row["list_id"]), False
    acc = row["account_id"]
    lid = next((x["id"] for x in client.get(f"/accounts/{acc}/rules/lists").get("result") or []
                if x.get("name") == LIST and x.get("kind") == "ip"), None)
    if lid is None:
        if not create:
            return None, False
        try:
            lid = client.call("POST", f"/accounts/{acc}/rules/lists", body={
                "name": LIST, "kind": "ip", "description": "Sentinel: approved edge blocks. Managed by Sentinel."}
            )["result"]["id"]
        except cfapi.CfError as e:
            if _transient(e):
                raise
            raise cfapi.CfError(e.status, f"Cloudflare would not create the IP list {LIST} ({e}). The Free plan"
                                " allows one custom list per account: free one, or create a list named"
                                f" {LIST} (kind IP) for Sentinel.") from None
    return cfapi.check_id(lid), True


USES = re.compile(rf"\${LIST}\b")


def _rule(client, zone_id: str) -> str:
    base = f"/zones/{cfapi.check_id(zone_id)}/rulesets/phases/{PHASE}/entrypoint"
    try:
        rs = client.get(base).get("result") or {}
    except cfapi.CfError as e:
        if e.status != 404:
            raise
        client.call("PUT", base, body={"rules": [RULE]})        # the zone has no custom rules at all yet
        return "created"
    if any(r.get("ref") == LIST or USES.search(str(r.get("expression") or ""))
           for r in rs.get("rules") or [] if isinstance(r, dict)):
        return "ok"                 # ours, or a client rule that uses the list in an expression of its own
    client.call("POST", f"/zones/{zone_id}/rulesets/{cfapi.check_id(rs.get('id', ''))}/rules", body=RULE)
    return "added"


def _ensure_rule(client, zone_id: str) -> str:
    """The zone's rule state; a refused rule is a note on the block (the list item still goes in), labelled by
    its cause: "no room" only for the rule limit."""
    try:
        return _rule(client, zone_id)
    except cfapi.CfError as e:
        if _transient(e):
            raise
        return (f"no room for the Sentinel rule: {e}" if _no_room(e) else f"rule not added: {e}")[:200]


def _zones(conn, cid: int) -> list[str]:
    return [r[0] for r in conn.execute("SELECT DISTINCT s.zone_id FROM cf_sites s JOIN cf_zones z"
                                       " ON z.zone_id = s.zone_id WHERE z.conn_id = ?", (cid,))]


def _finish(conn, b, status: str, text: str, **cols) -> None:
    sets = "".join(f", {k} = ?" for k in cols)
    conn.execute(f"UPDATE cf_blocks SET status = ?, result = ?{sets} WHERE id = ?",
                 (status, text[:300], *cols.values(), b["id"]))
    name = "lifted" if b["kind"] == "unblock" and status == "done" else status      # ruling F3
    audit(conn, None, "", f"cloudflare block {name}", f"{b['id']} {b['kind']} {b['net']} #{b['conn_id']}")


def _execute(conn, settings, client, row, b, now: dt.datetime, pause) -> None:
    acc = cfapi.check_id(row["account_id"])
    when = now.isoformat(timespec="seconds")
    if b["kind"] == "block":
        if why := actions.protected(settings, ipaddress.ip_network(b["net"]), conn=conn):
            _finish(conn, b, "failed", f"{b['net']} cannot be blocked: {why}")
            return
        lid, new = _ensure_list(client, row)
        zones = _zones(conn, row["id"])
        states = {z: _ensure_rule(client, z) for z in zones}
        r = client.call("POST", f"/accounts/{acc}/rules/lists/{lid}/items",
                        body=[{"ip": b["net"], "comment": f"Sentinel {b['id']}"}])
        _wait_bulk(client, acc, r, pause)
        if new:
            conn.execute("UPDATE cf_conns SET list_id = ? WHERE id = ?", (lid, row["id"]))
        for z, state in states.items():
            conn.execute("UPDATE cf_zones SET rule_state = ? WHERE zone_id = ?", (state, z))
        notes = [f"{z[:6]}…: {state}" for z, state in states.items() if state not in ("ok", "added", "created")]
        if not zones:
            notes.append("no mapped zone: the list item blocks nothing until a zone has the Sentinel rule")
        until = (now + dt.timedelta(hours=b["hours"])).isoformat(timespec="seconds") if b["hours"] else None
        _finish(conn, b, "done", "; ".join(notes) or "blocked", done_at=when, expires_at=until)
        return
    # the block this unblock ends: for the timed lift the one whose time is up, by hand the done one
    mine = conn.execute("SELECT * FROM cf_blocks WHERE conn_id = ? AND net = ? AND kind = 'block' AND status = 'done'"
                        " AND expires_at <= ? ORDER BY expires_at", (b["conn_id"], b["net"], when)).fetchone() \
        if b["proposed_by"] == "sentinel" else active(conn, b["conn_id"], b["net"])
    if _held(conn, b["conn_id"], b["net"], but=mine["id"] if mine else "", states=("queued", "done")):
        text = "lifted; the list item stays for another block of this IP"
    else:
        try:
            lid, new = _ensure_list(client, row, create=False)
            found = [] if lid is None else [
                i for i in client.get(f"/accounts/{acc}/rules/lists/{lid}/items", {"search": b["net"]}).get("result")
                or [] if isinstance(i, dict) and i.get("ip") == b["net"]]
            if found:
                r = client.call("DELETE", f"/accounts/{acc}/rules/lists/{lid}/items",
                                body={"items": [{"id": i["id"]} for i in found]})
                _wait_bulk(client, acc, r, pause)
            text = "lifted" if found else "was not in the list"
        except cfapi.CfError as e:
            if e.status != 404:
                raise
            new, text = False, "already gone at Cloudflare"           # the list or the item: nothing to lift
            conn.execute("UPDATE cf_conns SET list_id = NULL WHERE id = ?", (row["id"],))    # found again by name
        if new:
            conn.execute("UPDATE cf_conns SET list_id = ? WHERE id = ?", (lid, row["id"]))
    if mine:
        conn.execute("UPDATE cf_blocks SET status = 'lifted' WHERE id = ?", (mine["id"],))
    _finish(conn, b, "done", text, done_at=when)


def _lift_expired(conn, now: dt.datetime) -> int:
    """Queue a system unblock (no approval) for every timed block whose time is up; a failed one is tried again
    after RETRY, so a missing write token does not add a row every turn."""
    when = now.isoformat(timespec="seconds")
    retry = (now - RETRY).isoformat(timespec="seconds")
    n = 0
    for b in conn.execute("SELECT * FROM cf_blocks WHERE kind = 'block' AND status = 'done' AND expires_at IS NOT NULL"
                          " AND expires_at <= ?", (when,)).fetchall():
        if conn.execute("SELECT 1 FROM cf_blocks WHERE conn_id = ? AND net = ? AND kind = 'unblock' AND (status"
                        " IN ('proposed', 'queued') OR (status = 'failed' AND proposed_at > ?))",
                        (b["conn_id"], b["net"], retry)).fetchone():
            continue
        conn.execute("INSERT INTO cf_blocks(id, conn_id, kind, net, hours, reason, status, proposed_by, proposed_at,"
                     " decided_by, decided_at) VALUES(?, ?, 'unblock', ?, 0, 'time is up', 'queued', 'sentinel', ?,"
                     " 'sentinel', ?)", (new_request_id(), b["conn_id"], b["net"], when, when))
        n += 1
    return n


def run_queued(settings, transport=None, now: dt.datetime | None = None, pause=time.sleep) -> int:
    """Watcher turn: queue unblocks of expired timed blocks, then run every queued row with its account's write
    token. One account at a time. A transient error (429: one pending bulk operation per account; 5xx; network)
    keeps the row queued and the rest of that account for the next turn, a 404 (the list is gone: looked up again)
    the row; after TRIES turns the row fails. Any other error fails the row with the (token-free) error text."""
    if not _lock.acquire(blocking=False):       # another turn is running: it would send the same rows again
        return 0
    try:
        return _run(settings, transport, now or dt.datetime.now(dt.timezone.utc), pause)
    finally:
        _lock.release()


def _run(settings, transport, now: dt.datetime, pause) -> int:
    conn = connect(settings.db_path)
    changed = 0
    try:
        expire(conn, settings, now)
        _lift_expired(conn, now)
        conn.commit()
        queued = conn.execute("SELECT * FROM cf_blocks WHERE status = 'queued' ORDER BY decided_at").fetchall()
        for cid in dict.fromkeys(b["conn_id"] for b in queued):
            row = conn.execute("SELECT * FROM cf_conns WHERE id = ?", (cid,)).fetchone()
            if row is None:                 # deleted meanwhile: its cf_blocks rows went with it (ruling F22)
                continue
            mine = [b for b in queued if b["conn_id"] == cid]
            try:
                client = cfapi.Client(cloudflare.token(conn, settings, cid, write=True),
                                      transport=transport or cloudflare.TRANSPORT)
            except Exception as e:  # noqa: BLE001 - SecretError (no or unreadable token) or worse: fail, go on
                conn.rollback()
                for b in mine:
                    _finish(conn, b, "failed", "write token unavailable" if isinstance(e, secretbox.SecretError)
                            else f"write token unavailable: {type(e).__name__}")
                    changed += 1
                conn.commit()
                continue
            for b in mine:
                busy = False
                try:
                    _execute(conn, settings, client, row, b, now, pause)
                    changed += 1
                except cfapi.CfError as e:
                    conn.rollback()
                    if e.status == 404:                       # e.g. the list was deleted at Cloudflare: find it again
                        conn.execute("UPDATE cf_conns SET list_id = NULL WHERE id = ?", (cid,))
                    if (_transient(e) or e.status == 404) and (b["tries"] or 0) + 1 < TRIES:
                        conn.execute("UPDATE cf_blocks SET tries = tries + 1, result = ? WHERE id = ?",
                                     (f"try {(b['tries'] or 0) + 1} of {TRIES}: {e}"[:300], b["id"]))
                        busy = _transient(e)                  # Cloudflare busy or away for this account
                    else:
                        _finish(conn, b, "failed", str(e) if not (_transient(e) or e.status == 404)
                                else f"gave up after {TRIES} tries: {e}")
                        changed += 1
                except Exception as e:  # noqa: BLE001 - an odd answer fails this row only, never the queue
                    conn.rollback()
                    log.warning("cloudflare block %s failed: %s", b["id"], type(e).__name__)
                    _finish(conn, b, "failed", f"unexpected answer: {type(e).__name__}")
                    changed += 1
                conn.commit()
                if busy:
                    break                                     # the rest of this account: next turn
                row = conn.execute("SELECT * FROM cf_conns WHERE id = ?", (cid,)).fetchone()   # list_id
    finally:
        conn.close()
    return changed
