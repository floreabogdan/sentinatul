"""The uses of the local model built on the ai-foundation rails (ai.Gen registry, ai.SCHEDULES, ai.enqueue).

ai-uses.md (session 3) ranks them; this module holds the first ones:
  G1 safety:<aid>          action safety check before approval (every action kind)
  C1 ports:<slug>          open ports: what each one is and how to close it
  H4 today:<uid>:<date>    the Today page morning brief of one user, from his own scope
  A2 mitig:<vuln>@<slug>   nginx rule proposal for a CVE: a template picked by the model, rendered by Python

The model never acts. Its answers are suggestions shown next to the facts they were written from; anything
that changes a server keeps going through the existing proposal + 2FA approval. Code computes the facts and
the ranking; the model only words them (and, for G1, gives a verdict that can only make a warning stronger).
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import sqlite3

from . import actions, ai, servers
from .ai import Gen, Prompt, Schedule, _data, register
from .config import Settings

# ---------------------------------------------------------------- G1: action safety check

VERDICTS = ("ok", "check", "stop")
VERDICT_WORD = {"ok": "looks safe", "check": "check first", "stop": "warning"}
VERDICT_SCHEMA = {
    "type": "object", "required": ["verdict", "reasons"],
    "properties": {
        "verdict": {"enum": list(VERDICTS)},
        "reasons": {"type": "array", "maxItems": 5, "items": {"type": "string", "maxLength": 300}},
        "checks_after": {"type": "array", "maxItems": 4, "items": {"type": "string", "maxLength": 200}},
    },
}
LOGIN_DAYS = 90            # a Sentinel login from inside a ban range in this window is a "stop" fact
ALERT_DAYS = 7


def safety_key(aid: str) -> str:
    return f"safety:{aid}"


def _worse(a: str, b: str) -> str:
    return a if VERDICTS.index(a) >= VERDICTS.index(b) else b


def _since(days: float) -> str:
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")


def _in(net, ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def safety_facts(conn: sqlite3.Connection, settings: Settings, a: dict) -> tuple[list[str], str]:
    """What code knows about an action, as plain lines for the approver (shown even when the model is down),
    plus the verdict floor those facts force: 'stop' when a ban would hit a protected address or someone who
    logs in to Sentinel, 'check' for a major update. No user names: the lines go to the model and the page."""
    lines, floor = [], "ok"
    server = servers.get(conn, a["server_id"])
    p = a["params"]
    if a["kind"] in actions.NEW:
        from . import actplan2
        return actplan2.safety_facts(conn, settings, a)
    if a["kind"] in ("ban_ip", "unban_ip"):
        try:
            net = ipaddress.ip_network(p.get("ip", ""), strict=False)
        except ValueError:
            return ["The address of this action is not valid."], "stop"
        lines.append("A single address." if net.num_addresses == 1 else f"A range of {net.num_addresses} addresses.")
        if a["kind"] == "ban_ip":
            if why := actions.protected(settings, net, server, conn):
                lines.append(f"Protected: {why}.")
                floor = "stop"
            hits = [r for r in conn.execute(
                "SELECT ip, last_seen FROM login_ips WHERE last_seen >= ?", (_since(LOGIN_DAYS),)) if _in(net, r["ip"])]
            if hits:
                lines.append(f"Someone logged in to Sentinel from inside it in the last {LOGIN_DAYS} days "
                             f"({len(hits)} time(s), last {max(h['last_seen'] for h in hits)[:10]}): "
                             "it may be a colleague, the office or a client.")
                floor = "stop"
            hours = p.get("hours", 24)
            lines.append("Duration: " + actions.BAN_HOURS.get(hours, f"{hours} h") + ".")
        alerts = [r for r in conn.execute(
            "SELECT ip, severity, created_at FROM cs_alerts WHERE server_id = ? AND created_at >= ?",
            (a["server_id"], _since(ALERT_DAYS))) if _in(net, r["ip"] or "")]
        if alerts:
            sev = sorted({r["severity"] or "?" for r in alerts})
            lines.append(f"{len(alerts)} CrowdSec alert(s) on this server in {ALERT_DAYS} days "
                         f"(severity {', '.join(sev)}; last {max(r['created_at'] for r in alerts)[:16]}).")
        else:
            lines.append(f"No CrowdSec alert from it on this server in {ALERT_DAYS} days.")
        before = conn.execute(
            "SELECT kind, status, proposed_at, reason FROM actions WHERE server_id = ? AND id != ?"
            " AND kind IN ('ban_ip', 'unban_ip') AND json_extract(params, '$.ip') = ? ORDER BY proposed_at DESC LIMIT 3",
            (a["server_id"], a["id"], p.get("ip"))).fetchall()
        for r in before:
            lines.append(f"Earlier: {r['kind'].replace('_', ' ')} {r['status']} {r['proposed_at'][:10]}"
                         + (f", reason: {r['reason'][:120]}" if r["reason"] else "") + ".")
        if a["kind"] == "unban_ip" and not before:
            lines.append("No earlier block of this address is recorded here.")
    else:
        from . import actplan
        plan = actplan.build(conn, a)
        if plan is None or plan["container"] is None:
            lines.append(f"The container {p.get('container')} is not in the last inventory of this server.")
            floor = "check"
        else:
            area = plan["area"] or {}
            mates = [c.get("name") for c in area.get("containers") or [] if c.get("name") != plan["name"]]
            if area:
                lines.append(f"Project {area.get('name')}: {len(mates)} other container(s) keep running"
                             + (f" ({', '.join(mates[:6])})." if mates else "."))
            lines += plan["risks"]
            rem = plan["remedy"] or {}
            if rem.get("effort") == "major":
                floor = "check"
    if not servers.is_local(server):
        lines.append(f"Runs on {server['name']} through its probe, at its next poll.")
    return lines, floor


def _safety_prompt(conn, settings, key):
    a = actions.get(conn, key.split(":", 1)[1])
    if a is None:
        return None
    lines, floor = safety_facts(conn, settings, a)
    facts = {"action": actions.KINDS.get(a["kind"], a["kind"]), "summary": a["summary"],
             "reason_given": a.get("reason") or "", "proposed_by": "an AI review" if a["proposed_by"] == "ai" else "a person",
             "facts_checked_by_code": lines, "code_verdict_floor": floor}
    return Prompt(
        f"Someone must approve this operation on a production server. Check whether it is safe.\n{_data(facts)}\n\n"
        "Return JSON: verdict = ok (safe as proposed), check (plausible, but verify something first) or stop "
        "(likely harmful: it would lock out a person or service, or hit the wrong target). The verdict is never "
        "milder than code_verdict_floor. reasons = 1 to 4 short sentences from the facts; checks_after = what to "
        "check once it ran. Do not invent IP owners or versions.",
        [{"label": "proposed action", "id": a["id"], "kind": a["kind"]},
         {"label": "code checks", "lines": len(lines), "floor": floor}])


def _render_verdict(obj: dict) -> str:
    out = [f"**{VERDICT_WORD[obj['verdict']].capitalize()}** ({obj['verdict']})"]
    out += [f"- {r}" for r in obj.get("reasons") or []]
    if obj.get("checks_after"):
        out += ["", "**Check after**"] + [f"- {r}" for r in obj["checks_after"]]
    return "\n".join(out)


def _action_server(conn, key):
    a = actions.get(conn, key.split(":", 1)[1])
    return a["server_id"] if a else None


register(Gen("safety", "Action safety check", _safety_prompt, refresh_after=1, max_tokens=400,
             schema=VERDICT_SCHEMA, render=_render_verdict, server=_action_server))


def safety(conn: sqlite3.Connection, settings: Settings, a: dict, visit: bool = True) -> dict:
    """The page part of G1: {facts, floor, verdict, word, v (the AI box), needs_tick}. The verdict is the
    worse of the code floor and the model's; it never blocks: 'stop' asks for an "I read the warning" tick."""
    lines, floor = safety_facts(conn, settings, a)
    key = safety_key(a["id"])
    v = (ai.on_visit(conn, settings, key) if visit and a["status"] == "proposed" else None) \
        or ai.view(conn, settings, key)
    model = (v.get("structured") or {}).get("verdict") if v.get("html") else None
    verdict = _worse(floor, model) if model in VERDICTS else floor
    return {"facts": lines, "floor": floor, "model": model, "verdict": verdict, "word": VERDICT_WORD[verdict],
            "v": v, "needs_tick": verdict == "stop"}


def needs_tick(conn: sqlite3.Connection, settings: Settings, aid: str) -> bool:
    """Approving needs the "I read the warning" tick (checked server-side by the approve route)."""
    a = actions.get(conn, aid)
    return a is not None and safety(conn, settings, a, visit=False)["needs_tick"]


def on_proposed(conn: sqlite3.Connection, settings: Settings, aid: str) -> None:
    """Event: a new proposal. Its check is written at once (PRIO_VISIT) so it is ready before anyone opens
    the mail or the bell. Never raises: a proposal does not depend on the model."""
    try:
        ai.enqueue(conn, settings, safety_key(aid), "proposed", prio=ai.PRIO_VISIT)
    except Exception:  # noqa: BLE001
        ai.log.exception("safety check not queued for %s", aid)


def verdict_word(conn: sqlite3.Connection, aid: str) -> str:
    """The verdict word for a mail or the bell ('' when not written): never the text."""
    n = ai.note(conn, safety_key(aid))
    try:
        v = json.loads(n["structured"])["verdict"] if n and n.get("structured") else ""
    except (ValueError, KeyError, TypeError):
        v = ""
    return VERDICT_WORD.get(v, "")


# ---------------------------------------------------------------- C1: open ports explained

# what usually listens on a port (a hint for the model, which still says when it is not sure)
KNOWN_PORTS = {22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 443: "HTTPS", 111: "rpcbind", 2049: "NFS",
               3000: "Grafana / Node dev server", 3306: "MySQL / MariaDB", 4949: "Munin node", 5432: "PostgreSQL",
               5601: "Kibana / OpenSearch Dashboards", 5666: "Nagios NRPE", 6379: "Redis", 8080: "HTTP alt / proxy",
               9000: "PHP-FPM or Portainer", 9090: "Prometheus / Cockpit", 9100: "node_exporter",
               9200: "Elasticsearch / OpenSearch", 9300: "Elasticsearch transport", 10050: "Zabbix agent",
               11211: "Memcached", 15672: "RabbitMQ management", 27017: "MongoDB"}
PORTS_MAX = 20


def ports_key(server) -> str:
    return f"ports:{server['slug']}"


def _ports_server(conn, key):
    from .ai import _server_of_slug
    return _server_of_slug(conn, key.split(":", 1)[1])


def ports_facts(settings: Settings, server, data: dict | None) -> dict | None:
    """The public listeners of the last host audit split into must-stay (expected list, SSH) and unexpected.
    None when the audit has none unexpected (nothing to explain)."""
    if not data:
        return None
    expected = servers.expected_ports(settings, server)
    ssh = {int(p) for p in str((data.get("sshd") or {}).get("port") or "22").split() if p.isdigit()} or {22}
    stay, bad = set(), []
    for l in data.get("listeners") or []:
        if not l.get("public"):
            continue
        port = f"{l.get('proto', 'tcp')}/{l['port']}"
        if l["port"] in expected or l["port"] in ssh:
            stay.add(port)
        elif len(bad) < PORTS_MAX:
            bad.append({"port": port, "address": l.get("addr", ""), "process": l.get("process") or "unknown",
                        "usually": KNOWN_PORTS.get(l["port"], "")})
    stay = sorted(stay)
    if not bad:
        return None
    fw = data.get("firewall") or {}
    deny = ("Status: active" in (fw.get("ufw") or "") or fw.get("iptables_input_policy") == "DROP"
            or fw.get("nft_input_policy") == "drop")
    return {"unexpected": bad, "must_stay_open": stay, "expected_list": list(expected),
            "default_deny_firewall": deny if data.get("as_root") else "unknown",
            "docker": bool(data.get("docker") or data.get("containers")), "collected_at": data.get("collected_at")}


def _ports_prompt(conn, settings, key):
    from . import hostaudit
    server = servers.by_slug(conn, key.split(":", 1)[1])
    if server is None:
        return None
    f = ports_facts(settings, server, hostaudit.load(settings, server))
    if f is None:
        return None
    return Prompt(
        "Unexpected public ports on a Linux server (the last host audit). For each one: what most likely listens "
        "there, the risk if it stays reachable from the internet, and how to close it (publish on 127.0.0.1 in "
        "docker compose, bind the service to localhost, a firewall rule; or add it to the expected list when it "
        "must be public). Commands are text for a person to run; say what to check first. Never suggest closing "
        "a port listed in must_stay_open. If there is no default-deny firewall, say so once. Short, with a "
        "heading per port.\n" + _data(f),
        [{"label": "host audit", "collected_at": f["collected_at"]},
         {"label": "unexpected ports", "ports": ", ".join(r["port"] for r in f["unexpected"])}])


register(Gen("ports", "Open ports explained", _ports_prompt, refresh_after=24, max_tokens=700,
             server=_ports_server))


def ports_box(conn: sqlite3.Connection, settings: Settings, server, data: dict | None) -> dict | None:
    """The AI box of the ports check page: only when there is something unexpected to explain."""
    if ports_facts(settings, server, data) is None:
        return None
    return ai.on_visit(conn, settings, ports_key(server))


def on_ports_changed(conn: sqlite3.Connection, settings: Settings, server) -> None:
    """Event: a new unexpected public port in an imported audit (hostaudit.ingest). Never raises."""
    try:
        ai.enqueue(conn, settings, ports_key(server), "port_opened")
    except Exception:  # noqa: BLE001
        ai.log.exception("ports text not queued for %s", server["slug"])


def _ports_due(conn, settings, at):
    from . import hostaudit
    return [ports_key(s) for s in servers.enabled(conn)
            if ports_facts(settings, s, hostaudit.load(settings, s)) is not None]


ai.SCHEDULES.append(Schedule("ports", "05:30", _ports_due))


# ---------------------------------------------------------------- H4: the Today page morning brief

BRIEF_LOGIN_DAYS = 14      # the 06:30 batch writes briefs only for people who used Sentinel lately
BRIEF_SERVERS = 8


def today_key(user_id: int, day: dt.date | None = None) -> str:
    return f"today:{user_id}:{(day or dt.datetime.now(ai.TZ).date()).isoformat()}"


def _user(conn, key):
    try:
        uid = int(key.split(":")[1])
    except (IndexError, ValueError):
        return None
    return conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


def brief_allowed(user) -> bool:
    """Redwood staff only: a client's Today is not a place for model text (ai-uses.md Q7: clients get server texts
    of their own servers, never a fleet text)."""
    from . import auth
    return auth.is_staff(user)


def brief_facts(conn: sqlite3.Connection, settings: Settings, user) -> dict:
    """What waits for this user, computed by code from his own view of each server he sees (the same scopes
    as his Today page): the model only words it. No other user's data, no server he does not see."""
    from . import access, today
    visible = servers.visible(conn, user)
    scopes = {s["id"]: access.view_scope(conn, user, s) for s in visible}
    rows = today.server_rows(conn, settings, visible, scopes)
    out = {"servers": [{"server": r["s"]["name"] or r["s"]["slug"], "state": r["tone"], "open": r["bits"]}
                       for r in rows[:BRIEF_SERVERS]]}
    w = today.week(conn, visible, scopes)
    out["last_7_days"] = {"urgent_cves_fixed": w["fixed"], "new_urgent_cves": w["new"]}
    waiting = []
    for s in visible:
        if access.can(conn, user, s, "host_act"):
            n = conn.execute("SELECT COUNT(*) FROM actions WHERE server_id = ? AND status = 'proposed'",
                             (s["id"],)).fetchone()[0]
            if n:
                waiting.append(f"{n} action(s) to approve on {s['name'] or s['slug']}")
    out["waiting_for_you"] = waiting
    return out


def _today_prompt(conn, settings, key):
    user = _user(conn, key)
    if user is None or not brief_allowed(user):
        return None
    f = brief_facts(conn, settings, user)
    if not f["servers"]:
        return None
    return Prompt(
        "Write the morning brief of one Sentinel user: 3 to 5 short lines, most urgent first, each saying what to "
        "do and on which server. Only what is in the facts (they are his own view); no greeting, no filler; if "
        "nothing is urgent, say so in one line.\n" + _data(f),
        [{"label": "servers", "n": len(f["servers"]), "worst": f["servers"][0]["state"]},
         {"label": "last 7 days", **f["last_7_days"]},
         {"label": "waiting", "n": len(f["waiting_for_you"])}])


def _today_expires(key):
    day = dt.date.fromisoformat(key.rsplit(":", 1)[1])
    return (dt.datetime.combine(day + dt.timedelta(days=2), dt.time(), dt.timezone.utc)).isoformat(timespec="seconds")


register(Gen("today", "Today brief", _today_prompt, refresh_after=6, max_tokens=400, expires=_today_expires))


def today_box(conn: sqlite3.Connection, settings: Settings, user) -> dict | None:
    """Today's brief box of this user (written at 06:30, or on his first visit of the day)."""
    if not brief_allowed(user):
        return None
    return ai.on_visit(conn, settings, today_key(user["id"]))


def _today_due(conn, settings, at):
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=BRIEF_LOGIN_DAYS)).isoformat(timespec="seconds")
    return [today_key(u["id"], at.date()) for u in conn.execute(
        "SELECT * FROM users WHERE last_login >= ?", (since,)) if brief_allowed(u)]


ai.SCHEDULES.append(Schedule("today", "06:30", _today_due))


# ---------------------------------------------------------------- A2: nginx rule proposals (text only)

TEMPLATES = ("deny_path", "deny_method_on_path", "limit_req", "deny_query_arg", "deny_user_agent",
             "allow_only_ips", "none")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
RE_PATH = r"^/[A-Za-z0-9._~/%+-]{0,200}$"
RE_ARG = r"^[A-Za-z0-9_]{1,64}$"            # becomes $arg_<name>: nginx variable characters only
RE_UA = r"^[A-Za-z0-9 ._/()-]{2,80}$"
MITIG_SCHEMA = {
    "type": "object", "required": ["template", "rationale", "fp_risk"],
    "properties": {
        "template": {"enum": list(TEMPLATES)},
        "path": {"type": "string", "pattern": RE_PATH},
        "method": {"enum": list(METHODS)},
        "arg": {"type": "string", "pattern": RE_ARG},
        "user_agent": {"type": "string", "pattern": RE_UA},
        "per_minute": {"type": "integer", "minimum": 1, "maximum": 600},
        "ips": {"type": "array", "maxItems": 10, "items": {"type": "string", "maxLength": 43}},
        "vhosts": {"type": "array", "maxItems": 10, "items": {"type": "string", "maxLength": 253}},
        "rationale": {"type": "string", "maxLength": 600},
        "fp_risk": {"enum": ["low", "medium", "high"]},
        "remove_when": {"type": "string", "maxLength": 200},
    },
}
NEEDS = {"deny_path": ("path",), "deny_method_on_path": ("path", "method"), "limit_req": ("path", "per_minute"),
         "deny_query_arg": ("arg",), "deny_user_agent": ("user_agent",), "allow_only_ips": ("path", "ips"),
         "none": ()}


def mitig_key(vuln_id: str, server) -> str:
    return f"mitig:{vuln_id}@{server['slug']}"


def _mitig_split(key: str) -> tuple[str, str]:
    vuln_id, slug = key.split(":", 1)[1].rsplit("@", 1)
    return vuln_id, slug


def _mitig_server(conn, key):
    from .ai import _server_of_slug
    return _server_of_slug(conn, _mitig_split(key)[1])


def web_hosts(conn: sqlite3.Connection, server_id: int, vuln_id: str) -> list[str]:
    """The public host names (VIRTUAL_HOST) of the projects with an open finding of this vulnerability on the
    server: the only vhosts a proposal may name."""
    from . import insights
    tids = {r[0] for r in conn.execute("SELECT target_id FROM v_findings WHERE vuln_id = ? AND server_id = ?",
                                       (vuln_id, server_id))}
    return sorted({h for a in insights.snapshot(conn, server_id).areas if tids & set(a["tids"])
                   for h in a.get("vhosts") or []})


def _mitig_facts(conn, server_id, vuln_id):
    rows = conn.execute("SELECT DISTINCT pkg, installed, fixed, kind, title FROM v_findings WHERE vuln_id = ?"
                        " AND server_id = ? LIMIT 12", (vuln_id, server_id)).fetchall()
    hosts = web_hosts(conn, server_id, vuln_id)
    if not rows or not hosts:
        return None
    meta = conn.execute("SELECT kev, epss FROM vuln_meta WHERE vuln_id = ?", (vuln_id,)).fetchone()
    desc = conn.execute("SELECT description FROM vuln_text WHERE vuln_id = ?", (vuln_id,)).fetchone()
    return {"id": vuln_id, "title": rows[0]["title"], "description": (desc[0] if desc else "")[:1500],
            "known_exploited": bool(meta and meta["kev"]), "epss": meta["epss"] if meta else None,
            "packages": [{"pkg": r["pkg"], "installed": r["installed"], "fixed": r["fixed"] or "no fix yet"}
                         for r in rows],
            "web_hosts": hosts}


def _mitig_prompt(conn, settings, key):
    vuln_id, slug = _mitig_split(key)
    sid = _mitig_server(conn, key)
    f = _mitig_facts(conn, sid, vuln_id) if sid else None
    if f is None:
        return None
    return Prompt(
        "A web application behind nginx-proxy has this vulnerability and may not be patched today. Propose ONE "
        "temporary nginx rule that blocks the known attack path, as JSON: template (one of the listed ones, or "
        "none when no rule can help, e.g. a library bug with no HTTP path), its fields (path, method, arg, "
        "user_agent, per_minute, ips), vhosts (only from web_hosts), rationale (which request it stops, from "
        "the description), fp_risk (what legitimate traffic it could break) and remove_when. Do not invent "
        "paths the description does not support; prefer none.\n" + _data(f),
        [{"label": "vulnerability", "id": vuln_id, "kev": f["known_exploited"]},
         {"label": "affected packages", "n": len(f["packages"])},
         {"label": "web hosts", "hosts": ", ".join(f["web_hosts"][:6])}])


def _q(s: str) -> str:
    """A value inside an nginx double-quoted regex: escaped (re.escape), no quotes left."""
    return re.escape(s).replace('"', "")


def snippet(obj: dict, slug: str) -> tuple[str, str]:
    """(http-context part, server-context part) for nginx-proxy: the server part goes in vhost.d/<host>.
    Every value was checked against a strict pattern first (check_mitig); only Python writes nginx syntax."""
    t, zone = obj["template"], f"sentinel_{slug.replace('-', '_')}"
    path = obj.get("path", "")
    if t == "deny_path":
        return "", f"location ^~ {path} {{\n    return 403;\n}}"
    if t == "deny_method_on_path":
        return "", (f'set $sentinel_m "";\nif ($request_method = {obj["method"]}) {{ set $sentinel_m M; }}\n'
                    f'if ($uri ~ "^{_q(path)}") {{ set $sentinel_m "${{sentinel_m}}P"; }}\n'
                    'if ($sentinel_m = MP) { return 403; }')
    if t == "deny_query_arg":
        return "", f'if ($arg_{obj["arg"]} != "") {{\n    return 403;\n}}'
    if t == "deny_user_agent":
        return "", f'if ($http_user_agent ~* "{_q(obj["user_agent"])}") {{\n    return 403;\n}}'
    if t == "limit_req":
        return (f'map $uri ${zone}_lr {{\n    default "";\n    "~^{_q(path)}" $binary_remote_addr;\n}}\n'
                f'limit_req_zone ${zone}_lr zone={zone}:10m rate={obj["per_minute"]}r/m;',
                f"limit_req zone={zone} burst=5 nodelay;\nlimit_req_status 429;")
    if t == "allow_only_ips":
        nets = "\n".join(f"    {ip} 1;" for ip in obj["ips"])
        return (f"geo ${zone}_ok {{\n    default 0;\n{nets}\n}}",
                f'set $sentinel_a "";\nif (${zone}_ok = 0) {{ set $sentinel_a A; }}\n'
                f'if ($uri ~ "^{_q(path)}") {{ set $sentinel_a "${{sentinel_a}}P"; }}\n'
                'if ($sentinel_a = AP) { return 403; }')
    return "", ""


def check_mitig(obj: dict, hosts: list[str]) -> dict:
    """What the schema cannot say: the fields a template needs, valid networks, vhosts only from the
    affected projects (others dropped; none left = a bad answer). Raises ai.BadAnswer."""
    t = obj["template"]
    for k in NEEDS[t]:
        if obj.get(k) in (None, "", []):
            raise ai.BadAnswer(f"template {t} needs {k}")
    if t == "allow_only_ips":
        try:
            obj["ips"] = [str(ipaddress.ip_network(x, strict=False)) for x in obj["ips"]]
        except ValueError as e:
            raise ai.BadAnswer(f"ips: {e}") from None
    if t != "none":
        obj["vhosts"] = [h for h in obj.get("vhosts") or hosts if h in hosts]
        if not obj["vhosts"]:
            raise ai.BadAnswer("vhosts: none of the affected web hosts")
    return obj


def _render_mitig(obj: dict) -> str:
    if obj["template"] == "none":
        return "**No nginx rule fits this one.** " + obj["rationale"]
    out = [f"**Proposal: {obj['template'].replace('_', ' ')}** (text only: nothing is applied)", "", obj["rationale"],
           "", f"False-positive risk: **{obj['fp_risk']}**."]
    if obj.get("remove_when"):
        out.append(f"Remove when: {obj['remove_when']}")
    if obj.get("http_part"):
        out += ["", "**http context** (a file in /etc/nginx/conf.d/ of nginx-proxy):", "```nginx", obj["http_part"], "```"]
    if obj.get("server_part"):
        out += ["", "**server context**, in /etc/nginx/vhost.d/<host> for: " + ", ".join(obj.get("vhosts") or []),
                "```nginx", obj["server_part"], "```",
                "Test with `nginx -t` before the reload; written by Sentinel from the template the AI picked."]
    return "\n".join(out)


def _mitig_json(conn, settings, key, obj):
    """Validated against the facts of the key (the vhosts of this server), then rendered by Python."""
    vuln_id, slug = _mitig_split(key)
    obj = check_mitig(obj, web_hosts(conn, _mitig_server(conn, key), vuln_id))
    http, server = snippet(obj, slug)
    obj["http_part"], obj["server_part"] = http, server
    return obj


register(Gen("mitig", "nginx rule proposal", _mitig_prompt, refresh_after=24 * 7, max_tokens=500,
             schema=MITIG_SCHEMA, render=_render_mitig, server=_mitig_server, post=_mitig_json))


def mitig_box(conn: sqlite3.Connection, settings: Settings, vuln_id: str, server) -> dict | None:
    """The click-only proposal box of a Vulnerability page: only when the vulnerability sits in a project with
    public web hosts. Never written on a visit (view, not on_visit): someone presses the button."""
    key = mitig_key(vuln_id, server)
    if not ai.RE_KEY.match(key) or not web_hosts(conn, server["id"], vuln_id):
        return None
    return ai.view(conn, settings, key)


# ---------------------------------------------------------------- H3: the monthly report paragraph (mail, Batch 17 #3)

def _report_due(conn, settings, at):
    """On the 1st at 03:00: the previous month's summary of every server whose monthly mail is on, so the
    mail of day 1 carries it (report.send_monthly waits for it on day 1 only)."""
    from . import report
    month = report.previous_month(at.date())
    return [report.ai_key(s, month) for s in servers.enabled(conn) if report.mail_on(conn, s["id"])
            and conn.execute("SELECT 1 FROM runs WHERE server_id = ? LIMIT 1", (s["id"],)).fetchone()]


ai.SCHEDULES.append(Schedule("report", "03:00", _report_due, monthly=True))
