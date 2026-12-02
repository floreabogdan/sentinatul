"""Phase 5: server actions with approval.

Flow: someone proposes an action (an admin from a page, or the AI from a threat review) ->
an admin approves it with a fresh TOTP code -> the app writes a request file -> the root agent
on the host (collector/sentinel-audit.py) checks it again and runs it -> the result comes back
through data/host/results. The app itself never touches the server.

On a remote server (multi-server) the approved action only waits in the database: that server's probe
fetches it when it polls GET /api/probe/v1/actions (its token names the server, so it only ever sees its
own), checks it again, runs it and reports to POST /api/probe/v1/actions/<id>/result.

Only the kinds below exist. Their parameters are re-validated here AND by the root agent / probe, so
neither a bug in the UI nor text the AI was fed can widen what gets run."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import secrets
import sqlite3

from . import access, auth, hostaudit, servers
from . import jobs
from .config import Settings
from .db import LOCAL_SERVER, audit, now

KINDS = {
    "ban_ip": "Block an IP on every site (nginx-proxy deny list)",
    "unban_ip": "Lift an IP block",
    "restart_container": "Restart a container",
    "update_container": "Update a container: pull or rebuild its image, then recreate it",
    "stop_container": "Stop a container (it stays stopped until started)",
    "start_container": "Start a stopped container",
    "stop_project": "Stop every container of a project",
    "start_project": "Start every container of a project",
    "rollback_container": "Roll a container back to the image it had before its last update",
    "isolate_container": "Isolate a container: disconnect it from every network",
    "reconnect_container": "Reconnect an isolated container to its networks",
    "run_recipe": "Run a recipe written in the probe's config.json",
    "deploy_commit": "Deploy a commit: fast-forward the project's checkout",
}
LEGACY = ("ban_ip", "unban_ip", "restart_container", "update_container")    # what the root agent runs
NEW = tuple(k for k in KINDS if k not in LEGACY)
REVERSE = {"stop_container": "start_container", "start_container": "stop_container", "stop_project": "start_project",
           "start_project": "stop_project", "isolate_container": "reconnect_container",
           "reconnect_container": "isolate_container", "update_container": "rollback_container"}
BAN_HOURS = {24: "24 hours", 168: "7 days", 720: "30 days", 0: "permanently"}
RE_CONTAINER = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
OPEN = ("proposed", "queued")
RESULT_CHARS = 1500             # what is kept of a probe's output (untrusted text, always shown escaped)
DELIVERED_MINUTES = 30          # a delivered remote item without a result after this is failed


class ActionError(ValueError):
    pass


def _sid(server) -> int:
    return LOCAL_SERVER if servers.is_local(server) else server["id"]


def reverse(a) -> tuple[str, dict] | None:
    """The proposal that undoes a done action (stop <-> start, isolate <-> reconnect, update -> rollback), or None."""
    if a is None or a["status"] != "done" or a["kind"] not in REVERSE:
        return None
    return REVERSE[a["kind"]], access.action_target(a["kind"], a["params"])


def allowed(server=None) -> tuple[str, ...]:
    """Kinds that may run on a server: every kind (and key removal) on this host while the root agent runs
    them (collector); on a server with a probe (remote, or this host after `server use-probe`) only those
    its probe reports as enabled (its own config.json) AND the admin enabled in Sentinel."""
    if not servers.uses_probe(server):
        return (*LEGACY, "remove_key")
    reported = servers.probe_info(server).get("actions")
    reported = {k for k in reported if isinstance(k, str)} if isinstance(reported, list) else set()
    enabled = {k for k in servers.json_list(server["actions"]) if isinstance(k, str)}
    return tuple(k for k in servers.ACTION_KINDS if k in reported and k in enabled)


def _network(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        net = ipaddress.ip_network(str(raw).strip(), strict=False)
    except ValueError:
        raise ActionError(f"{raw!r} is not an IP address") from None
    if net.version == 6 and net.prefixlen >= 96 and (v4 := net.network_address.ipv4_mapped) is not None:
        net = ipaddress.ip_network(f"{v4}/{net.prefixlen - 96}", strict=False)   # ::ffff:a.b.c.d is a.b.c.d
    if net.prefixlen < (24 if net.version == 4 else 48):
        raise ActionError("range too wide: at most a /24 (IPv4) or /48 (IPv6)")
    return net


def protected(settings: Settings, net, server=None, conn: sqlite3.Connection | None = None) -> str | None:
    """Why this network must never be blocked, or None. Besides private/special ranges (CGNAT 100.64/10
    included: anything not globally routable) and the labelled IPs: the office and redwood-staging (always),
    the address of the server the block would run on and, with conn, the address of every server we watch and
    the published ranges of good bots and payment gateways (intel.good: Googlebot, Bingbot, Stripe)."""
    a = net.network_address
    if (not a.is_global or a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
            or a.is_unspecified):
        return "private or special address"
    for tn in settings.trusted_nets:
        if tn.net.version == net.version and tn.net.overlaps(net):
            return f"{net} is inside {tn.name} ({tn.net})"
    named = {**{ip: "protected (office / redwood-staging)" for ip in servers.PROTECTED_IPS}, **settings.ip_labels}
    if server is not None and server["address"]:
        named.setdefault(server["address"], f"the address of {server['name']}")
    if conn is not None:
        for r in conn.execute("SELECT name, address FROM servers WHERE address IS NOT NULL AND address != ''"):
            named.setdefault(r["address"], f"the address of {r['name']}")
    for ip, name in named.items():
        try:
            if ipaddress.ip_address(ip) in net:
                return f"{ip} is {name}"
        except ValueError:
            continue
    if conn is not None:
        from . import intel
        hit = intel.good(conn, net)
        if hit is not None:
            return f"known good bot / payment gateway ({hit.label}, {hit.net})"
    return None


def containers(conn: sqlite3.Connection, server_id: int = LOCAL_SERVER) -> set[str]:
    """The containers an action may name: those of the last inventory run, plus those the 2.0 topology collector
    reports now (table containers, not gone): a 2.0 server can act before its first inventory scan (plan 11 Task 9)."""
    from .insights import snapshot
    names = {c["name"] for c in snapshot(conn, server_id).meta.get("containers") or [] if c.get("name")}
    names |= {r[0] for r in conn.execute("SELECT name FROM containers WHERE server_id = ? AND gone_at IS NULL",
                                         (server_id,))}
    return names


RE_COMMIT = re.compile(r"^[0-9a-f]{40}$")
RE_RECIPE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
SUMMARY = {"stop_container": "Stop container {}", "start_container": "Start container {}",
           "rollback_container": "Roll back container {} to its previous image",
           "isolate_container": "Isolate container {} (disconnect every network)",
           "reconnect_container": "Reconnect container {} to its networks",
           "stop_project": "Stop project {}", "start_project": "Start project {}"}


def project_area(conn: sqlite3.Connection, sid: int, key: str) -> dict | None:
    from . import insights
    a = insights.snapshot(conn, sid).areas_by_key.get(key) if isinstance(key, str) else None
    return a if a and a.get("path") else None


def project_name(conn: sqlite3.Connection, sid: int, key: str) -> str | None:
    return (project_area(conn, sid, key) or {}).get("name")


def project_key(conn: sqlite3.Connection, sid: int, name: str) -> str | None:
    from . import insights
    keys = [a["key"] for a in insights.snapshot(conn, sid).areas if a.get("path") and a["name"] == name]
    return keys[0] if len(keys) == 1 else None


def _probe_meta(conn: sqlite3.Connection, settings: Settings, server) -> dict:
    from . import metaprobe
    return (metaprobe.view(conn, settings, server) if server is not None else None) or {}


def probe_recipes(conn: sqlite3.Connection, settings: Settings, server) -> list[dict]:
    """The recipes the probe reports (meta/probe.json), their project as an area key ("" = the host)."""
    out = []
    for r in _probe_meta(conn, settings, server).get("recipes") or []:
        name, pname = str(r.get("name") or ""), str(r.get("project") or "")
        key = project_key(conn, server["id"], pname) if pname else ""
        if RE_RECIPE.match(name) and key is not None:
            out.append({"name": name, "label": str(r.get("label") or name)[:80], "project": key})
    return out


def protected_container(conn: sqlite3.Connection, settings: Settings, server, name: str) -> bool:
    """Is the container named by the probe's protected_containers (the probe refuses it again)? Named
    protected_container: protected() is the IP rule of ban_ip."""
    import fnmatch
    globs = _probe_meta(conn, settings, server).get("protected_containers") or []
    return any(fnmatch.fnmatchcase(name, str(g)) for g in globs)


def _validate2(conn: sqlite3.Connection, settings: Settings, kind: str, params: dict, server) -> tuple[dict, str]:
    sid = _sid(server)
    if kind in SUMMARY and kind.endswith("_container"):
        name = str(params.get("container", "")).strip()
        if not RE_CONTAINER.match(name) or name not in containers(conn, sid):
            raise ActionError(f"unknown container {name!r}")
        if protected_container(conn, settings, server, name):
            raise ActionError(f"{name} is protected on this server (protected_containers): Sentinel never acts on it")
        return {"container": name}, SUMMARY[kind].format(name)
    recipes = {r["name"]: r for r in probe_recipes(conn, settings, server)}
    if kind == "run_recipe":
        name = str(params.get("name", "")).strip()
        if name not in recipes:
            raise ActionError(f"unknown recipe {name!r} (the probe lists the recipes of its config.json)")
        return {"name": name, "project": recipes[name]["project"]}, f"Run recipe {name} ({recipes[name]['label']})"
    key = str(params.get("project", "")).strip()
    area = project_area(conn, sid, key)
    if area is None:
        raise ActionError(f"unknown project {key!r}")
    held = sorted(c["name"] for c in area["containers"]
                  if c.get("name") and protected_container(conn, settings, server, c["name"]))
    if held:
        raise ActionError(f"project {area['name']} holds protected container {held[0]} (protected_containers)")
    if kind in SUMMARY:
        if not any(c.get("name") for c in area["containers"] or []):     # the probe refuses it anyway (meridian demo)
            raise ActionError(f"project {area['name']} has no containers: stop / start acts on Docker containers,"
                              " a site served by the host web server is not stopped from here")
        return {"project": key}, SUMMARY[kind].format(area["name"])
    commit, recipe = str(params.get("commit", "")).strip().lower(), str(params.get("recipe", "")).strip()
    if not RE_COMMIT.match(commit):
        raise ActionError("a commit is given by its full 40-character id")
    if recipe and recipes.get(recipe, {}).get("project") != key:
        raise ActionError(f"recipe {recipe!r} is not a recipe of project {area['name']}")
    return ({"project": key, "commit": commit, "recipe": recipe},
            f"Deploy {commit[:12]} to {area['name']}" + (f", then recipe {recipe}" if recipe else ""))


def form_params(conn: sqlite3.Connection, settings: Settings, srv, kind: str, *, ip="", hours=24, container="",
                project="", commit="", recipe="") -> dict:
    """The params of a propose form for this kind (1.x kinds: exactly the old ip/hours/container)."""
    if kind in NEW and kind.endswith("_container"):
        return {"container": container}
    if kind in ("stop_project", "start_project"):
        return {"project": project}
    if kind == "run_recipe":          # S2: the recipe's project comes from the probe's list, never from the form
        row = next((r for r in probe_recipes(conn, settings, srv) if r["name"] == recipe), None)
        return {"name": recipe, "project": row["project"] if row else ""}
    if kind == "deploy_commit":
        return {"project": project, "commit": commit, "recipe": recipe}
    return {"ip": ip, "hours": hours, "container": container}


def act_projects(conn: sqlite3.Connection, user, srv) -> list[dict]:
    """[{"key", "name"}]: the projects (areas with a path) this user may act on."""
    from . import insights
    return [{"key": a["key"], "name": a["name"]} for a in insights.snapshot(conn, srv["id"]).areas
            if a.get("path") and access.can(conn, user, srv, "container_act", project=a["key"])]


def may_recipes(conn: sqlite3.Connection, settings: Settings, user, srv) -> list[dict]:
    out = []
    for r in probe_recipes(conn, settings, srv):
        perm, kw = access.action_perm("run_recipe", r)       # a project recipe: container_act; a host one: host_act
        if access.can(conn, user, srv, perm, **kw):
            out.append(r)
    return out


def may_kinds(conn: sqlite3.Connection, settings: Settings, user, srv) -> list[str]:
    """What this user may propose here: host kinds need host_act, container kinds a container of his,
    project kinds a project of his, run_recipe a recipe he may run (the 1.x rule, extended)."""
    mine = any(access.can(conn, user, srv, "container_act", container=c) for c in containers(conn, _sid(srv)))
    host, projects = access.can(conn, user, srv, "host_act"), bool(act_projects(conn, user, srv))

    def ok(k):
        if k == "run_recipe":
            return bool(may_recipes(conn, settings, user, srv))
        if k in access.CONTAINER_KINDS:
            return mine
        return projects if k in access.PROJECT_KINDS else host
    return [k for k in allowed(srv) if ok(k)]


def wire_params(conn: sqlite3.Connection, server, kind: str, params: dict) -> dict | None:
    """What the probe gets: the project key stored here becomes the probe's project name; None = gone."""
    if kind not in NEW or not params.get("project"):
        return params
    name = project_name(conn, server["id"], params["project"])
    return None if name is None else {**params, "project": name}


def validate(conn: sqlite3.Connection, settings: Settings, kind: str, params: dict,
             server=None) -> tuple[dict, str]:
    """Clean parameters and a one-line summary, or ActionError."""
    if kind not in KINDS:
        raise ActionError(f"unknown action {kind!r}")
    if kind not in allowed(server):
        raise ActionError(f"{kind} is not enabled on {server['name']}")
    if kind in ("ban_ip", "unban_ip"):
        net = _network(params.get("ip", ""))
        ip = str(net.network_address) if net.num_addresses == 1 else str(net)
        if kind == "ban_ip":
            if why := protected(settings, net, server, conn):
                raise ActionError(f"{ip} cannot be blocked: {why}")
            try:
                hours = int(params.get("hours", 24))
            except (TypeError, ValueError):
                hours = -1
            if hours not in BAN_HOURS:
                raise ActionError("block duration must be 24 h, 7 days, 30 days or permanent")
            return {"ip": ip, "hours": hours}, f"Block {ip} on all sites {'for ' if hours else ''}{BAN_HOURS[hours]}"
        return {"ip": ip}, f"Unblock {ip}"
    if kind in NEW:
        return _validate2(conn, settings, kind, params, server)
    name = str(params.get("container", "")).strip()
    if not RE_CONTAINER.match(name) or name not in containers(conn, _sid(server)):
        raise ActionError(f"unknown container {name!r}")
    if kind == "restart_container":
        return {"container": name}, f"Restart container {name}"
    return {"container": name}, f"Update container {name} (new image, recreate)"


def propose(conn: sqlite3.Connection, settings: Settings, kind: str, params: dict, by: str,
            reason: str = "", server=None) -> str:
    """Record a proposal (nothing runs yet). The same open proposal on the same server is returned,
    not duplicated."""
    clean, summary = validate(conn, settings, kind, params, server)
    pj, sid = json.dumps(clean, sort_keys=True), _sid(server)
    row = conn.execute("SELECT id FROM actions WHERE kind = ? AND params = ? AND server_id = ?"
                       " AND status IN ('proposed', 'queued')", (kind, pj, sid)).fetchone()
    if row:
        return row["id"]
    aid = hostaudit.new_request_id()
    conn.execute("INSERT INTO actions(id, kind, params, summary, reason, proposed_by, proposed_at, server_id)"
                 " VALUES(?, ?, ?, ?, ?, ?, ?, ?)", (aid, kind, pj, summary, reason[:1000], by, now(), sid))
    conn.commit()
    _check_later(conn, settings, [aid])
    return aid


def _check_later(conn: sqlite3.Connection, settings: Settings, aids: list[str]) -> None:
    """The AI safety check of new proposals (aiuses G1) is queued now; approval never waits for it."""
    from . import aiuses
    for aid in aids:
        aiuses.on_proposed(conn, settings, aid)


def propose_group(conn: sqlite3.Connection, settings: Settings, params: dict, by, reason: str,
                  server_list: list) -> str:
    """One ban for several servers (logs-part5): a `ban_ip` row per server sharing a group id, all or nothing.
    Every server is checked first (kind enabled, IP not protected THERE, the proposer may act there); the first
    refusal names its server and nothing is written. One server = a plain `propose`, returning its action id."""
    if not server_list:
        raise ActionError("choose at least one server")
    if len(server_list) == 1:
        srv = server_list[0]
        if not access.may_act(conn, by, srv, "ban_ip", params):
            raise ActionError(f"you may not block IPs on {srv['name']}")
        return propose(conn, settings, "ban_ip", params, by["username"], reason, srv)
    rows = []
    for srv in server_list:
        if not access.may_act(conn, by, srv, "ban_ip", params):
            raise ActionError(f"you may not block IPs on {srv['name']}")
        try:
            clean, summary = validate(conn, settings, "ban_ip", params, srv)
        except ActionError as e:
            raise ActionError(f"{srv['name']}: {e}") from None
        rows.append((srv, clean, summary))
    gid = secrets.token_hex(8)
    aids = []
    try:
        for srv, clean, summary in rows:
            aids.append(hostaudit.new_request_id())
            conn.execute("INSERT INTO actions(id, kind, params, summary, reason, proposed_by, proposed_at, server_id,"
                         " group_id) VALUES(?, 'ban_ip', ?, ?, ?, ?, ?, ?, ?)",
                         (aids[-1], json.dumps(clean, sort_keys=True), summary, reason[:1000],
                          by["username"], now(), _sid(srv), gid))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    _check_later(conn, settings, aids)
    return gid


def group_rows(conn: sqlite3.Connection, gid: str) -> list[dict]:
    return [{**dict(r), "params": json.loads(r["params"])} for r in conn.execute(
        "SELECT a.*, s.slug, s.name AS server_name FROM actions a JOIN servers s ON s.id = a.server_id"
        " WHERE a.group_id = ? ORDER BY s.name", (gid,))] if gid else []


def ban_candidates(conn: sqlite3.Connection, user, ip: str, days: int = 7) -> list[tuple]:
    """Servers this user may block on where the IP has alerts in the period: (server, alerts, preselected).
    Preselected only with own events (a row of that server), not when it is only named in another's `mixed`."""
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")
    out = []
    for r in conn.execute("SELECT server_id, COUNT(*) n, SUM(COALESCE(n_events, events_count, 0)) ev FROM cs_alerts"
                          " WHERE ip = ? AND created_at >= ? GROUP BY server_id", (ip, since)):
        srv = servers.get(conn, r["server_id"])
        if srv is None or not (servers.is_local(srv) or srv["enabled"]):
            continue
        if not access.may_act(conn, user, srv, "ban_ip", {"ip": ip}) or "ban_ip" not in allowed(srv):
            continue
        out.append((srv, r["n"], bool(r["ev"])))
    return sorted(out, key=lambda t: (-t[1], t[0]["name"] or ""))


def get(conn: sqlite3.Connection, aid: str) -> dict | None:
    r = conn.execute("SELECT * FROM actions WHERE id = ?", (aid,)).fetchone()
    return {**dict(r), "params": json.loads(r["params"])} if r else None


def evidence(a: dict | None) -> dict:
    """The facts a rule saw when it proposed `a` (actions.evidence, JSON); {} for a person's or the AI's."""
    try:
        return json.loads((a or {}).get("evidence") or "{}")
    except ValueError:
        return {}


def _ago(**delta) -> str:
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(**delta)).isoformat(timespec="seconds")


def _later(ts: str, hours: int) -> str:
    return (dt.datetime.fromisoformat(ts) + dt.timedelta(hours=hours)).isoformat(timespec="seconds")


def expire(conn: sqlite3.Connection, settings: Settings) -> int:
    n = conn.execute("UPDATE actions SET status = 'expired', decided_at = ? WHERE status = 'proposed'"
                     " AND proposed_at < ?", (now(), _ago(hours=settings.action_hours))).rowcount
    conn.commit()
    return n


def _job_approved(conn: sqlite3.Connection, server, aid: str, username: str) -> None:
    """next6-06: the job row of an approved action. On this host the root agent already has the request file;
    a probe fetches the action at its next poll (pending_for moves the job then)."""
    job = jobs.start(conn, "action", server["id"], total=2, by_user=username, ref=aid, step="approved",
                     state="queued")
    if not servers.uses_probe(server):
        jobs.advance(conn, job, done=1, step="sent to the server")


def approve(conn: sqlite3.Connection, settings: Settings, aid: str, user, code: str, ip: str = "",
            session=None) -> str:
    """Approve with a fresh TOTP code: on this host hand the action to the root agent (request file);
    on a remote server it stays queued in the database until that server's probe fetches it."""
    expire(conn, settings)
    a = get(conn, aid)
    if a is None or a["status"] != "proposed":
        raise ActionError("this action is not waiting for approval")
    if a.get("group_id"):
        return _approve_group(conn, settings, a, user, code, ip, session)
    server = servers.get(conn, a["server_id"])
    if server is None or not access.may_act(conn, user, server, a["kind"], a["params"]):
        raise ActionError("you may not approve this action")      # the same permission as proposing it
    checked = auth.step_up(conn, user, ip, code, "action approval refused", f"{aid} {a['summary']}", server["id"],
                          session=session)
    if checked == "locked":
        raise ActionError(auth.STEP_UP_TEXT["locked"])
    if checked != "ok":
        raise ActionError("wrong or already used authenticator code")
    local = servers.is_local(server)
    if not (local or server["enabled"]):
        raise ActionError("the server of this action is gone or disabled")
    clean, _ = validate(conn, settings, a["kind"], a["params"], server)   # the world may have changed since
    if not servers.uses_probe(server):       # the root agent on this host; a probe fetches it when it polls
        hostaudit.write_request(settings, aid, {"action": a["kind"], "params": clean,
                                                "requested_by": a["proposed_by"], "approved_by": user["username"]},
                                server=server)
    conn.execute("UPDATE actions SET status = 'queued', decided_by = ?, decided_at = ? WHERE id = ?",
                 (user["username"], now(), aid))
    conn.commit()
    jobs.safe(_job_approved, conn, server, aid, user["username"])
    audit(conn, user["username"], ip, "action approved",
          f"{aid} {a['summary']}" + ("" if local else f" on {server['slug']}"), server_id=server["id"])
    return a["summary"]


def _approve_group(conn: sqlite3.Connection, settings: Settings, a: dict, user, code: str, ip: str,
                   session=None) -> str:
    """One authenticator code approves every still-proposed row of the group; the user must be allowed on
    every one of their servers, else nothing changes (PermissionError). One audit row per server."""
    rows = [r for r in group_rows(conn, a["group_id"]) if r["status"] == "proposed"]
    checked_rows = []
    for r in rows:
        server = servers.get(conn, r["server_id"])
        if server is None or not (servers.is_local(server) or server["enabled"]):
            raise ActionError(f"the server {r['server_name']} of this block is gone or disabled")
        if not access.may_act(conn, user, server, "ban_ip", r["params"]):
            raise PermissionError(f"you may not approve the block on {server['name']}")
        checked_rows.append((r, server))
    checked = auth.step_up(conn, user, ip, code, "action approval refused",
                           f"group {a['group_id']} {a['summary']}", a["server_id"], session=session)
    if checked == "locked":
        raise ActionError(auth.STEP_UP_TEXT["locked"])
    if checked != "ok":
        raise ActionError("wrong or already used authenticator code")
    cleaned = []
    for r, server in checked_rows:
        try:
            cleaned.append((r, server, validate(conn, settings, "ban_ip", r["params"], server)[0]))
        except ActionError as e:
            raise ActionError(f"{server['name']}: {e}") from None
    for r, server, clean in cleaned:
        if not servers.uses_probe(server):
            hostaudit.write_request(settings, r["id"], {"action": "ban_ip", "params": clean,
                                                        "requested_by": r["proposed_by"],
                                                        "approved_by": user["username"]}, server=server)
        conn.execute("UPDATE actions SET status = 'queued', decided_by = ?, decided_at = ? WHERE id = ?"
                     " AND status = 'proposed'", (user["username"], now(), r["id"]))
    conn.commit()
    for r, server, _ in cleaned:
        jobs.safe(_job_approved, conn, server, r["id"], user["username"])
        audit(conn, user["username"], ip, "action approved",
              f"{r['id']} {r['summary']} (group {a['group_id']})"
              + ("" if servers.is_local(server) else f" on {server['slug']}"), server_id=server["id"])
    return f"{a['summary']} on {len(cleaned)} server(s)"


# ---------- B1: "Block on my other servers too" (automations-ideas.md) ----------
def is_blocked(conn: sqlite3.Connection, settings: Settings, srv, ip: str, at: dt.datetime | None = None) -> bool:
    """The IP is already blocked on `srv` (its block list or fail2ban in the last host audit), or a ban of it
    there waits for approval, is queued, or ran and has not run out."""
    data = hostaudit.load(settings, srv) or {}
    if any(b.get("net") == ip for b in ((data.get("blocklist") or {}).get("entries") or [])):
        return True
    if any(ip in (j.get("banned_ips") or []) for j in ((data.get("fail2ban") or {}).get("jails") or [])):
        return True
    at = at or dt.datetime.now(dt.timezone.utc)
    for r in conn.execute("SELECT status, params, done_at, decided_at FROM actions WHERE kind = 'ban_ip'"
                          " AND server_id = ? AND status IN ('proposed', 'queued', 'done')", (_sid(srv),)):
        p = json.loads(r["params"])
        if p.get("ip") != ip:
            continue
        if r["status"] != "done" or not p.get("hours"):
            return True
        since = dt.datetime.fromisoformat(r["done_at"] or r["decided_at"])
        if since + dt.timedelta(hours=p["hours"]) > at:
            return True
    return False


def propagate_candidates(conn: sqlite3.Connection, settings: Settings, user, a: dict) -> list[tuple]:
    """Other servers the user may block this IP on, where it is not blocked yet: (server, own alerts in 7 days,
    preselected). Only servers he may act on, so a client never learns of another server (batch 14)."""
    ip = a["params"].get("ip", "")
    since = _ago(days=7)
    out = []
    for srv in servers.visible(conn, user):
        if srv["id"] == a["server_id"] or not (servers.is_local(srv) or srv["enabled"]):
            continue
        if servers.is_archived(srv) or "ban_ip" not in allowed(srv):
            continue
        if not access.may_act(conn, user, srv, "ban_ip", {"ip": ip}) or is_blocked(conn, settings, srv, ip):
            continue
        n = conn.execute("SELECT COUNT(*) FROM cs_alerts WHERE ip = ? AND server_id = ? AND created_at >= ?"
                         " AND (n_events > 0 OR mixed = '')", (ip, srv["id"], since)).fetchone()[0]
        out.append((srv, n, n > 0))         # preselected only with its own alerts (Q4)
    return sorted(out, key=lambda t: (not t[2], t[0]["name"] or ""))


def propagate_hours(a: dict) -> int:
    """The default length: the source's; a permanent source becomes 30 days unless chosen again."""
    h = int(a["params"].get("hours", 24))
    return h if h else 720


def propagate(conn: sqlite3.Connection, settings: Settings, aid: str, user, server_ids: list[int], hours: int,
              code: str, ip: str = "", session=None) -> str:
    """One 2FA code: the same block on the chosen other servers, proposed as one group and approved at once by
    this person (the human approval of B1; nothing is automatic). Returns the group id (or the action id when
    one server). Every server must be a candidate, else nothing is written."""
    a = get(conn, aid)
    if a is None or a["kind"] != "ban_ip" or a["status"] not in ("queued", "done"):
        raise ActionError("only an approved block can be copied to other servers")
    cands = {s["id"]: s for s, _, _ in propagate_candidates(conn, settings, user, a)}
    ids = list(dict.fromkeys(int(i) for i in server_ids))
    if not ids:
        raise ActionError("choose at least one server")
    if any(i not in cands for i in ids):
        raise ActionError("one of the chosen servers is not available any more (blocked already or no access)")
    session = session if session is not None else {}
    checked = auth.step_up(conn, user, ip, code, "action approval refused", f"copy of {aid} {a['summary']}",
                           a["server_id"], session=session)
    if checked == "locked":
        raise ActionError(auth.STEP_UP_TEXT["locked"])
    if checked != "ok":
        raise ActionError("wrong or already used authenticator code")
    reason = f"Same block as {aid} on another server, copied by {user['username']}"
    gid = propose_group(conn, settings, {"ip": a["params"]["ip"], "hours": hours}, user, reason,
                        [cands[i] for i in ids])
    first = group_rows(conn, gid)[0]["id"] if len(ids) > 1 else gid
    approve(conn, settings, first, user, "", ip, session=session)     # the code above is still fresh (5 min)
    return gid


def pending_for(conn: sqlite3.Connection, settings: Settings, server) -> list[dict]:
    """What the probe of `server` must run now: its approved actions and key removals not handed out yet
    and younger than action_hours, of kinds still allowed there. Each goes out once: delivered_at is set
    with a guarded UPDATE, so two concurrent polls cannot both get it. The probe re-checks everything."""
    if not servers.uses_probe(server) or servers.is_archived(server):
        return []
    if "probe_command" in server.keys() and server["probe_command"]:
        return []       # paused / decommissioning: they wait (not failed); expired ones age out as usual
    ok, cutoff, out = allowed(server), _ago(hours=settings.action_hours), []
    for r in conn.execute("SELECT * FROM actions WHERE server_id = ? AND status = 'queued' AND delivered_at IS NULL"
                          " AND decided_at >= ? ORDER BY decided_at", (server["id"], cutoff)).fetchall():
        wire = wire_params(conn, server, r["kind"], json.loads(r["params"]))
        if r["kind"] not in ok:      # disabled since approval: never sent, and said so
            _fail_undelivered(conn, server, r, _not_enabled(r["kind"], server))
        elif wire is None:           # the project left the inventory since approval: never sent, and said so
            _fail_undelivered(conn, server, r, f"the project of this action is gone from {server['name']}; nothing was run")
        elif conn.execute("UPDATE actions SET delivered_at = ? WHERE id = ? AND delivered_at IS NULL",
                          (now(), r["id"])).rowcount:
            out.append({"id": r["id"], "kind": r["kind"], "params": wire,
                        "approved_by": r["decided_by"], "approved_at": r["decided_at"],
                        "expires_at": _later(r["decided_at"], settings.action_hours)})
            jobs.safe(jobs.advance_ref, conn, "action", r["id"], done=1, step="sent to the server")
    if "remove_key" not in ok:
        for r in conn.execute("SELECT * FROM key_requests WHERE server_id = ? AND status = 'pending'"
                              " AND delivered_at IS NULL", (server["id"],)).fetchall():
            _fail_key(conn, r, _not_enabled("remove_key", server), server["slug"])
    else:
        for r in conn.execute("SELECT * FROM key_requests WHERE server_id = ? AND status = 'pending'"
                              " AND delivered_at IS NULL AND requested_at >= ? ORDER BY requested_at",
                              (server["id"], cutoff)).fetchall():
            if conn.execute("UPDATE key_requests SET delivered_at = ? WHERE id = ? AND delivered_at IS NULL",
                            (now(), r["id"])).rowcount:
                out.append({"id": r["id"], "kind": "remove_key",
                            "params": {"user": r["user"], "fingerprint": r["fingerprint"]},
                            "approved_by": r["requested_by"], "approved_at": r["requested_at"],
                            "expires_at": _later(r["requested_at"], settings.action_hours)})
    conn.commit()
    return out


def _not_enabled(kind: str, server) -> str:
    return f"{kind} is no longer enabled on {server['name']}; nothing was run"


def _fail_undelivered(conn: sqlite3.Connection, server, a, why: str) -> None:
    _finish(conn, a, False, why)
    audit(conn, None, "", "action result", f"{a['id']} FAILED on {server['slug']}: {a['summary']} ({why})",
          server_id=server["id"])


def _key_what(k) -> str:
    return f"remove key of {k['user']} {k['fingerprint']}"


def _fail_key(conn: sqlite3.Connection, k, why: str, slug: str) -> None:
    _finish_key(conn, k, False, why)
    audit(conn, None, "", "action result", f"{k['id']} FAILED on {slug}: {_key_what(k)} ({why})",
          server_id=k["server_id"])


def _finish_key(conn: sqlite3.Connection, k, ok: bool, text: str) -> None:
    conn.execute("UPDATE key_requests SET status = ?, detail = ?, done_at = ? WHERE id = ?",
                 ("done" if ok else "failed", text[:500], now(), k["id"]))
    hostaudit.add_event(conn, "action", "action_done" if ok else "action_failed", "medium" if ok else "high",
                        f"Action {'done' if ok else 'FAILED'}: {_key_what(k)}", text[:500], "/access",
                        server_id=k["server_id"])


def _finish(conn: sqlite3.Connection, a, ok: bool, text: str) -> None:
    conn.execute("UPDATE actions SET status = ?, result = ?, done_at = ? WHERE id = ?",
                 ("done" if ok else "failed", text, now(), a["id"]))
    hostaudit.add_event(conn, "action", "action_done" if ok else "action_failed", "medium" if ok else "high",
                        f"Action {'done' if ok else 'FAILED'}: {a['summary']}", text[:500], f"/actions/{a['id']}",
                        server_id=a["server_id"])
    jobs.safe(jobs.finish_ref, conn, "action", a["id"], ok,
              "The server ran it." if ok else "The server did not run it.", step="done" if ok else "failed")


def record_result(conn: sqlite3.Connection, server, item_id: str, ok: bool, output: str, ip: str = "") -> bool:
    """Store a probe's answer. Only for an item of THIS server that was handed out and has no result yet;
    anything else (unknown id, another server's, a replay, a late answer) is False. `output` is untrusted."""
    if not servers.uses_probe(server):
        return False
    text, ok = str(output)[:RESULT_CHARS], bool(ok)
    a = conn.execute("SELECT * FROM actions WHERE id = ? AND server_id = ? AND status = 'queued'"
                     " AND delivered_at IS NOT NULL", (item_id, server["id"])).fetchone()
    if a is not None:
        _finish(conn, a, ok, text)
        what = a["summary"]
    else:
        k = conn.execute("SELECT * FROM key_requests WHERE id = ? AND server_id = ? AND status = 'pending'"
                         " AND delivered_at IS NOT NULL", (item_id, server["id"])).fetchone()
        if k is None:
            return False
        # ssh_keys.removed_at is left to the next audit, which sees whether the key is really gone
        _finish_key(conn, k, ok, text)
        what = _key_what(k)
    conn.commit()
    audit(conn, None, ip, "action result", f"{item_id} {'done' if ok else 'FAILED'} on {server['slug']}: {what}",
          server_id=server["id"])
    return True


# servers whose actions go through request files (the local one on the old collector): never a probe's to answer
ON_COLLECTOR = "(SELECT id FROM servers WHERE collector = 'collector')"


def expire_delivered(conn: sqlite3.Connection, minutes: int = DELIVERED_MINUTES,
                     settings: Settings | None = None) -> int:
    """Fail remote items handed to a probe that never answered within `minutes`; with settings also the
    approved ones never fetched within action_hours (the probe did not poll). Returns how many failed."""
    rules = [("delivered_at IS NOT NULL AND delivered_at < ?", _ago(minutes=minutes),
              f"no result from the probe within {minutes} min")]
    if settings is not None:
        rules.append(("delivered_at IS NULL AND {ts} < ?", _ago(hours=settings.action_hours),
                      f"the probe did not poll within {settings.action_hours} h; nothing was run"))
    n = 0
    for where, cutoff, why in rules:
        for a in conn.execute("SELECT * FROM actions WHERE server_id NOT IN " + ON_COLLECTOR
                              + " AND status = 'queued' AND " + where.format(ts="decided_at"), (cutoff,)).fetchall():
            _finish(conn, a, False, why)
            audit(conn, None, "", "action result", f"{a['id']} FAILED on server {a['server_id']}: {a['summary']} ({why})",
                  server_id=a["server_id"])
            n += 1
        for k in conn.execute("SELECT * FROM key_requests WHERE server_id NOT IN " + ON_COLLECTOR
                              + " AND status = 'pending' AND " + where.format(ts="requested_at"), (cutoff,)).fetchall():
            _fail_key(conn, k, why, f"server {k['server_id']}")
            n += 1
    conn.commit()
    return n


def reject(conn: sqlite3.Connection, aid: str, user, ip: str = "") -> None:
    a = get(conn, aid)
    if a is None or a["status"] != "proposed":
        raise ActionError("this action is not waiting for approval")
    server = servers.get(conn, a["server_id"])
    if server is None or not access.may_act(conn, user, server, a["kind"], a["params"]):
        raise ActionError("you may not reject this action")
    conn.execute("UPDATE actions SET status = 'rejected', decided_by = ?, decided_at = ? WHERE id = ?",
                 (user["username"], now(), aid))
    from . import rules
    rules.on_rejected(conn, a, user["username"])        # a "no" to a rule mutes it for that IP, 30 days
    conn.commit()
    audit(conn, user["username"], ip, "action rejected", f"{aid} {a['summary']}", server_id=a["server_id"])


def listing(conn: sqlite3.Connection, limit: int = 100, server_id: int = LOCAL_SERVER) -> list[dict]:
    rows = conn.execute("SELECT * FROM actions WHERE server_id = ? ORDER BY CASE status WHEN 'proposed' THEN 0"
                        " WHEN 'queued' THEN 1 ELSE 2 END, proposed_at DESC LIMIT ?", (server_id, limit)).fetchall()
    return [{**dict(r), "params": json.loads(r["params"])} for r in rows]


def open_count(conn: sqlite3.Connection, server_id: int = LOCAL_SERVER) -> int:
    return conn.execute("SELECT COUNT(*) FROM actions WHERE status = 'proposed' AND server_id = ?",
                        (server_id,)).fetchone()[0]


def open_items(conn: sqlite3.Connection, sid: int) -> int:
    """Approved actions and key removals of a server that have no result yet (staging-on-probe A6)."""
    return (conn.execute("SELECT COUNT(*) FROM actions WHERE server_id = ? AND status = 'queued'", (sid,)).fetchone()[0]
            + conn.execute("SELECT COUNT(*) FROM key_requests WHERE server_id = ? AND status = 'pending'",
                           (sid,)).fetchone()[0])


def cancel_open(conn: sqlite3.Connection, server, why: str) -> int:
    """Fail every open item of a server whose transport changes (`server use-probe --back`): an item queued for
    the probe would never reach the root agent, and a late probe answer is refused once the server is back on the
    collector. Failed, never re-sent: nothing runs twice. Returns how many."""
    n = 0
    for a in conn.execute("SELECT * FROM actions WHERE server_id = ? AND status = 'queued'", (server["id"],)).fetchall():
        _finish(conn, a, False, why)
        audit(conn, None, "", "action result", f"{a['id']} FAILED on {server['slug']}: {a['summary']} ({why})",
              server_id=server["id"])
        n += 1
    for k in conn.execute("SELECT * FROM key_requests WHERE server_id = ? AND status = 'pending'",
                          (server["id"],)).fetchall():
        _fail_key(conn, k, why, server["slug"])
        n += 1
    conn.commit()
    return n
