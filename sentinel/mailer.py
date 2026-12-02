"""E-mail via SMTP (SMTP2GO): the digest of new P1/P2 findings and user invitations.

Every mail is multipart: a plain-text part plus an HTML part (templates/mail/*.html, table
layout with inline styles because that is all mail clients reliably render); nothing is loaded
from the network (IMAGES lists inline cid: images to attach, none by default).
"""
from __future__ import annotations

import datetime as dt
import logging
import smtplib
import sqlite3
from email.message import EmailMessage
from email.utils import make_msgid
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import enrich, exploits, links, mailkinds, mutes, nav
from . import servers as servers_mod
from .config import SUPERADMIN_EMAIL, Settings
from .db import LOCAL_SERVER, audit, kv_get, kv_set, now

HERE = Path(__file__).parent
IMAGES: dict[str, str] = {}
log = logging.getLogger(__name__)
_env = Environment(loader=FileSystemLoader(HERE / "templates" / "mail"), autoescape=select_autoescape(["html"]))
_env.globals["exploit_label"] = exploits.label
_env.globals["kev_deadline"] = enrich.kev_deadline
PRIO = {1: ("#ff4d5e", "#ffffff"), 2: ("#ff9a3c", "#2a1300"), 3: ("#f2c94c", "#2a2000"), 4: ("#26334f", "#9fb0cf")}


def render(name: str, **ctx) -> str:
    ctx.setdefault("link", lambda path: f"{ctx.get('base_url', '')}{path}")
    return _env.get_template(name).render(prio_colors=PRIO, **ctx)


def subject_prefix(server) -> str:
    """Every mail about a server starts with its display name: "[redwood-staging] ...", "[elmwood.example] ..."."""
    return f"[{server['name'] or server['slug']}]"


def server_heading(server, hostname: str = "") -> str:
    """The server as mail headers name it: "elmwood.example · meridian (11.22.33.55)". The reported hostname
    stands in for a server without an address."""
    label = servers_mod.label(server)
    extra = ((server["address"] if "address" in server.keys() else "") or hostname or "").strip()
    return f"{label} ({extra})" if extra and extra.lower() != label.lower() else label


def server_link(base_url: str, server):
    """path -> absolute URL that opens the page on that server: /s/<slug>/<page> for every server, the local
    one too (ui-redesign). Fleet and admin pages (/admin/..., /requests) keep their plain path."""
    def link(path: str) -> str:
        path = path or "/"
        if nav.is_legacy_page(path):
            return f"{base_url}{nav.server_path(server['slug'], path)}"
        return f"{base_url}{path}"
    return link


_kv = servers_mod.kv_key


def send(settings: Settings, subject: str, text: str, html: str | None = None,
         to: tuple[str, ...] | list[str] | None = None) -> None:
    to = tuple(to or settings.mail_to)
    if not (settings.smtp_host and settings.smtp_from and to):
        raise RuntimeError("SMTP_HOST, SMTP_FROM and a recipient (SENTINEL_MAIL_TO) must be set")
    msg = EmailMessage()
    msg["From"] = f"Sentinel <{settings.smtp_from}>"
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg["Message-ID"] = make_msgid(domain=settings.smtp_from.split("@")[-1] or None)
    msg.set_content(text)
    if html:
        cids = {k: make_msgid(k)[1:-1] for k in IMAGES}
        for k, cid in cids.items():
            html = html.replace(f"cid:{k}", f"cid:{cid}")
        msg.add_alternative(html, subtype="html")
        part = msg.get_payload()[1]
        for k, fname in IMAGES.items():
            part.add_related((HERE / "static" / "img" / fname).read_bytes(), "image", "png",
                             cid=f"<{cids[k]}>", filename=fname, disposition="inline")
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=30) as smtp:
        smtp.starttls()
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(msg)


def record(conn: sqlite3.Connection, kind: str, addr: str, server_id: int | None, subject: str,
           ok: bool = True) -> None:
    """One row of the mail ledger: a message that left, or failed to (mail_log.msg = 1)."""
    conn.execute("INSERT INTO mail_log(ts, kind, addr, server_id, ref, subject, ok, msg)"
                 " VALUES(?, ?, ?, ?, '', ?, ?, 1)", (now(), kind, addr, server_id, (subject or "")[:200], int(ok)))


def post(conn: sqlite3.Connection, settings: Settings, kind: str, addr: str, subject: str, text: str,
         html: str | None = None, server_id: int | None = None) -> None:
    """send() to one address, written to the ledger whether it left or not. Raises what send() raises.
    Account mails (invite, sign-in from a new address, access request) are not sent through here: they are
    a handful a month and answer something a person just did.
    The row is committed at once: a mail that left counts towards the caps even if the caller later rolls back
    (a batch whose next recipient fails)."""
    try:
        send(settings, subject, text, html, to=[addr])
    except Exception:
        record(conn, kind, addr, server_id, subject, ok=False)
        conn.commit()
        raise
    record(conn, kind, addr, server_id, subject)
    conn.commit()


DAY_KINDS = ("event", "reminder")       # the immediate mails: only these count towards the daily limit
DIGEST_SHARE = 0.85     # digests and monthly reports stop at this share of the monthly limit; events keep the rest


def used(conn: sqlite3.Connection, at: dt.datetime | None = None) -> dict:
    """Immediate mails (DAY_KINDS) that left today, every mail that left this month (UTC), and this month's
    count per kind."""
    at = at or dt.datetime.now(dt.timezone.utc)
    day, month = at.date().isoformat(), at.strftime("%Y-%m")
    kinds = {r[0]: r[1] for r in conn.execute(
        "SELECT kind, COUNT(*) FROM mail_log WHERE msg = 1 AND ok = 1 AND substr(ts, 1, 7) = ? GROUP BY kind"
        " ORDER BY kind", (month,))}
    n_day = conn.execute("SELECT COUNT(*) FROM mail_log WHERE msg = 1 AND ok = 1 AND substr(ts, 1, 10) = ?"
                         f" AND kind IN ({', '.join('?' * len(DAY_KINDS))})", (day, *DAY_KINDS)).fetchone()[0]
    return {"day": n_day, "month": sum(kinds.values()), "kinds": kinds}


# ---------- digest ----------
# ---------- who gets what ----------
def recipients(conn: sqlite3.Connection, settings: Settings, server=None) -> list[tuple[str, set[str]]]:
    """(address, scopes) for one server (default: the local one): SENTINEL_MAIL_TO gets everything;
    each user with an e-mail who is the owner or a member of that server gets his mail list there
    ('*' all, 'server', area keys). A viewer's list is cut to his assigned projects
    (access.effective_mail), so a stale subscription never mails what he may not see."""
    from . import access   # local import: keeps the mail CLI light
    from .config import SUPERADMIN_EMAIL
    out: dict[str, tuple[str, set[str]]] = {}
    for a in settings.mail_to:
        out.setdefault(a.lower(), (a, set()))[1].add("*")
    sid = servers_mod.LOCAL_SERVER if server is None else server["id"]
    users: dict[int, dict] = {}
    for r in conn.execute("SELECT u.id, u.email, m.role, n.scope FROM users u"
                          " JOIN user_scopes n ON n.user_id = u.id"
                          " LEFT JOIN server_members m ON m.user_id = u.id AND m.server_id = n.server_id"
                          " WHERE n.server_id = ? AND u.email IS NOT NULL AND u.email <> ''"
                          " AND (m.role IS NOT NULL OR lower(trim(u.email)) = ?)", (sid, SUPERADMIN_EMAIL)):
        users.setdefault(r["id"], {"email": r["email"], "role": r["role"], "mail": set()})["mail"].add(r["scope"])
    keys = None
    for uid, x in users.items():
        mail = x["mail"]
        if x["role"] == "viewer":
            if keys is None:
                from .insights import snapshot
                keys = set(snapshot(conn, sid).areas_by_key)
            mail = access.effective_mail(mail, access.projects(conn, uid, sid), keys)
        if mail:
            out.setdefault(x["email"].lower(), (x["email"], set()))[1].update(mail)
    return sorted(out.values())


def in_scope(scopes: set[str], event_scope: str | None) -> bool:
    return "*" in scopes or bool(set((event_scope or "server").split(",")) & scopes)


def build_digest(conn: sqlite3.Connection, since: str, base_url: str,
                 scopes: set[str] | None = None, summary: str | None = None,
                 server=None, plan: dict | None = None) -> tuple[str, str, str] | None:
    """Return (subject, text, html) for one server (default: the local one), or None when nothing
    urgent is new since `since`. `scopes` limits it to some projects (see recipients); None = everything.
    `plan`: the server's fix plan (fixplan.build) when the caller already has it."""
    from .insights import snapshot  # local import: the CLI does not need it otherwise
    server = server or servers_mod.local(conn)
    snap = snapshot(conn, server["id"])
    link = server_link(base_url, server)
    tids = snap.scope_tids(scopes) if scopes else None
    where, args = " AND server_id = ?", [since, server["id"]]
    if tids is not None:
        if not tids:
            return None
        where += f" AND target_id IN ({','.join('?' * len(tids))})"
        args += sorted(tids)
    new = conn.execute(
        "SELECT vuln_id, MIN(priority) AS p, MAX(kev) AS kev, MIN(kev_due) AS kev_due, MAX(exploit) AS exploit, MAX(epss) AS epss,"
        " MAX(cvss) AS cvss, GROUP_CONCAT(DISTINCT pkg) AS pkgs, GROUP_CONCAT(DISTINCT COALESCE(project, target)) AS where_,"
        " MAX(fixed <> '') AS has_fix, MAX(title) AS title, MAX(COALESCE(kev_ransomware, '') = 'Known') AS ransomware"
        f" FROM v_findings_due WHERE priority <= 2 AND first_seen > ?{where}"   # accepted risks stay out
        " GROUP BY vuln_id ORDER BY p, ransomware DESC, kev DESC, epss DESC", args).fetchall()
    # became more dangerous since the last report (sentinel/escalate.py), still open in the reader's scope
    esc = conn.execute(
        "SELECT e.vuln_id, e.title, e.reasons, e.urgent FROM escalations e WHERE e.at > ? AND e.server_id = ?"
        " AND e.id = (SELECT MAX(id) FROM escalations x WHERE x.server_id = e.server_id AND x.vuln_id = e.vuln_id)"
        f" AND EXISTS (SELECT 1 FROM v_findings_due f WHERE f.vuln_id = e.vuln_id{where.replace('server_id', 'f.server_id').replace('target_id', 'f.target_id')})"
        " ORDER BY e.urgent DESC, e.priority, e.at DESC", [since, server["id"], *args[1:]]).fetchall()
    from . import accepted
    lapsed = accepted.expired_since(conn, server["id"], since, tids)
    if not new and not lapsed and not esc:
        return None
    if tids is not None:        # totals, score and hot projects of what this reader gets, not the whole server
        from .access import Scope
        snap = snap.restrict(Scope(frozenset(tids), "server" in scopes,
                                   frozenset(k for k in scopes if k in snap.areas_by_key)))
    totals = snap.total.counts
    p1 = sum(1 for r in new if r["p"] == 1)
    if new:
        subject = f"{subject_prefix(server)} {len(new)} new urgent vulnerabilities" + (f" ({p1} P1)" if p1 else "")
    elif esc:
        subject = f"{subject_prefix(server)} {len(esc)} vulnerabilit{'y' if len(esc) == 1 else 'ies'} became more dangerous"
    else:
        subject = f"{subject_prefix(server)} {len(lapsed)} accepted risk{'' if len(lapsed) == 1 else 's'} expired"
    lines = ([f"In short (local AI): {summary}", ""] if summary else []) + [
        f"New since the last report: {len(new)} vulnerabilities with priority P1/P2.",
        f"Open now: P1 {totals[1]}, P2 {totals[2]}, P3 {totals[3]}, P4 {totals[4]}.  Risk score {snap.total.score}.",
        "",
    ]
    if lapsed:
        lines.append("Accepted risks that expired since the last report (they count again):")
        for a in lapsed:
            lines.append(f"  {a['vuln_id']}  on {a['target'] or 'all targets'}  - accepted by {a['created_by']}"
                         f" until {a['expires']}: {a['reason'][:120]}   {link('/vuln/' + a['vuln_id'])}")
        lines.append("")
    if esc:
        lines.append("Became more dangerous since the last report:")
        for e in esc[:20]:
            lines.append(f"  {e['title']}   {link('/vuln/' + e['vuln_id'])}")
        lines.append("")
    for r in new[:40]:
        flags = []
        if r["ransomware"]:
            flags.append("USED BY RANSOMWARE (CISA KEV): fix first")
        if r["kev"]:
            kd = enrich.kev_deadline(r["kev_due"])
            flags.append("EXPLOITED (CISA KEV" + (", CISA deadline overdue)" if kd and kd["overdue"] else ")"))
        if r["exploit"]:
            flags.append(exploits.label(r["exploit"]))
        if r["epss"] is not None:
            flags.append(f"EPSS {r['epss'] * 100:.1f}%")
        flags.append("fix available" if r["has_fix"] else "no fix yet")
        lines.append(f"P{r['p']} {r['vuln_id']}  {(r['pkgs'] or '')[:60]}  -> {(r['where_'] or '')[:80]}")
        lines.append(f"    {', '.join(flags)}   {link('/vuln/' + r['vuln_id'])}")
    if len(new) > 40:
        lines.append(f"... and {len(new) - 40} more.")
    top_fixes = _top_fixes(conn, server, tids, plan)
    if top_fixes:
        lines += ["", f"{top_fixes} (see Fix plan: {link('/fixplan')})"]
    from . import remotelogs
    log_notes = remotelogs.digest_notes(conn, server, since) if scopes is None or "server" in scopes else []
    if log_notes:
        lines += ["", *log_notes]
    lines += ["", f"Details: {link('/findings?p=2')}"]
    hot = [a for a in snap.areas if a["score"]][:5]
    html = render("digest.html", subject=subject, new=new[:25], n_new=len(new), more=max(0, len(new) - 25), p1=p1, totals=totals,
                  score=snap.total.score, areas=hot, base_url=base_url, link=link,
                  hostname=server_heading(server, snap.meta.get("hostname") or ""),
                  scanned=(snap.run or {}).get("collected_at", "")[:16].replace("T", " "), summary=summary,
                  top_fixes=top_fixes, lapsed=lapsed, log_notes=log_notes, esc=esc[:20],
                  mail_prefs=f"{base_url}/me?on={server['id']}#mail")
    return subject, "\n".join(lines), html


def server_plan(conn: sqlite3.Connection, server) -> dict | None:
    """The server's fix plan for the digest, or None when it fails (the mail goes out without it)."""
    from . import fixplan
    try:
        return fixplan.build(conn, server["id"])
    except Exception:
        log.exception("fix plan for the digest of %s", server["slug"])
        return None


def _top_fixes(conn: sqlite3.Connection, server, tids: set | None, plan: dict | None) -> str:
    """The "Top fixes: ..." line of the recipient's scope; '' when there is none or it fails."""
    from . import fixplan
    try:
        plan = plan if plan is not None else server_plan(conn, server)
        if not plan:
            return ""
        if tids is not None:
            plan = {**plan, "remedies": [r for r in plan["remedies"] if r["tid"] in tids]}
        return fixplan.top_line(plan)
    except Exception:
        log.exception("top fixes for the digest of %s", server["slug"])
        return ""


def send_digest(conn: sqlite3.Connection, settings: Settings, force: bool = False) -> str:
    """One digest per enabled server, each with its own 'last sent' mark."""
    sent = []
    for server in servers_mod.enabled(conn):
        if _quiet(server):      # paused: no digest until it runs again (archived ones are disabled)
            continue
        if not force and (why := capped(conn, settings, month_only=True)):
            sent.append(f"held: {why}")     # no mark is moved: the digest covers this time once there is room
            log.info("digests held: %s", why)
            break
        key = _kv("digest_last", server)
        since = kv_get(conn, key, "1970-01-01T00:00:00+00:00")
        plan = None         # built once per server, on the first digest that needs it
        for addr, scopes in recipients(conn, settings, server):
            how = mailkinds.for_address(conn, addr, server["id"])["digest"]
            mine, wkey = since, f"{key}:week:{addr.lower()}"
            if how == "off":
                continue
            if how == "weekly":         # one digest a week, covering the whole week
                mine = kv_get(conn, wkey, "")
                if mine and dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(mine) \
                        < dt.timedelta(days=mailkinds.WEEK_DAYS) and not force:
                    continue
                mine = mine or (dt.datetime.now(dt.timezone.utc)
                                - dt.timedelta(days=mailkinds.WEEK_DAYS)).isoformat(timespec="seconds")
                kv_set(conn, wkey, now())
            if plan is None:
                plan = server_plan(conn, server) or {}
            digest = build_digest(conn, mine, settings.base_url, scopes, server=server, plan=plan)
            if digest and settings.ai_url:
                from . import ai
                if summary := ai.summarize_digest(settings, digest[1], server=server):
                    digest = build_digest(conn, mine, settings.base_url, scopes, summary, server, plan) or digest
            if digest:
                post(conn, settings, "digest", addr, digest[0], digest[1], digest[2], server["id"])
                sent.append(f"{addr}: {digest[0]}")
        kv_set(conn, key, now())
        conn.commit()       # this server is done: a failure on the next one must not mail it again
    if not sent and force:
        subject = f"{subject_prefix(servers_mod.local(conn))} test"
        text = "Sentinel mail works. Nothing new and urgent."
        html = render("message.html", title="Sentinel mail works", body="Nothing new and urgent since the last report.",
                      base_url=settings.base_url, button="Open Sentinel", link=settings.base_url)
        send(settings, subject, text, html)
        sent.append(subject)
    conn.commit()
    return "; ".join(sent) or "nothing new"


# ---------- invitation ----------
def send_invite(settings: Settings, email: str, username: str, role: str, link: str, inviter: str,
                expires: str, reset: bool = False) -> None:
    what = "reset your access to" if reset else "join"
    subject = f"[sentinel] {inviter} invited you to {what} Sentinel" if not reset else "[sentinel] Reset your Sentinel access"
    text = (f"Hi {username},\n\n{inviter} invited you to {what} Sentinel, Redwood's vulnerability monitor "
            f"(role: {role}).\n\nSet your password here (the link works once, until {expires} UTC):\n{link}\n\n"
            "After that you will pair an authenticator app (TOTP) for two-factor login.\n")
    html = render("invite.html", username=username, role=role, link=link, inviter=inviter, expires=expires,
                  reset=reset, base_url=settings.base_url)
    send(settings, subject, text, html, to=[email])


# ---------- login from a new IP (login-ips) ----------
def _login_facts(username: str, ip: str, cc: str | None, ts: str, user_agent: str) -> list[tuple[str, str]]:
    from zoneinfo import ZoneInfo
    from . import geo
    try:
        t = dt.datetime.fromisoformat(ts)
        when = f"{t:%d %b %Y %H:%M} UTC ({t.astimezone(ZoneInfo('Europe/Bucharest')):%H:%M} Bucharest)"
    except (ValueError, TypeError):
        when = ts
    return [("Account", username), ("IP", ip), ("Country", geo.country_name(cc)), ("When", when),
            ("Browser", (user_agent or "unknown")[:120])]


def send_login_ip(settings: Settings, to: str, username: str, ip: str, cc: str | None, ts: str,
                  user_agent: str, deny_link: str) -> str:
    """To the person: a login from a network he never used. One button: This wasn't me."""
    from .countries import NAMES
    subject = f"[sentinel] New login from {ip} ({NAMES.get((cc or '').upper(), 'unknown country')})"
    facts = _login_facts(username, ip, cc, ts, user_agent)
    outro = "If this was you, there is nothing to do. If it was not, press the button: it closes every session " \
            "and blocks your account until Alix resets it."
    text = (f"Someone logged in to Sentinel as {username} from a new IP.\n\n"
            + "".join(f"{k}: {v}\n" for k, v in facts)
            + f"\nIf this was you, there is nothing to do.\nIf it was not: {deny_link}\n\nIP Geolocation by DB-IP\n")
    html = render("login_ip.html", title="New login to your Sentinel account",
                  intro=f"Someone logged in as {username} from an IP this account never used before.",
                  facts=facts, outro=outro, link=deny_link, button="This wasn't me", base_url=settings.base_url)
    send(settings, subject, text, html, to=[to])
    return subject


def send_login_ip_owner(settings: Settings, to: str, username: str, ip: str, cc: str | None, ts: str,
                        user_agent: str, link: str) -> str:
    """To Alix: someone logged in from a new network (Alix batch 14: the person AND Alix get it)."""
    from .countries import NAMES
    subject = f"[sentinel] {username} logged in from a new IP {ip} ({NAMES.get((cc or '').upper(), 'unknown country')})"
    facts = _login_facts(username, ip, cc, ts, user_agent)
    text = (f"{username} logged in to Sentinel from a new IP.\n\n" + "".join(f"{k}: {v}\n" for k, v in facts)
            + f"\nTheir sign-ins: {link}\n\nIP Geolocation by DB-IP\n")
    html = render("login_ip.html", title=f"{username} logged in from a new IP",
                  intro=f"{username} got a mail with a \"This wasn't me\" button. You get this copy to keep an eye on it.",
                  facts=facts, outro="Nothing to do unless it looks wrong.", link=link, button="Open their sign-ins",
                  base_url=settings.base_url)
    send(settings, subject, text, html, to=[to])
    return subject


def send_owner_alert(settings: Settings, subject: str, body: str, link: str) -> None:
    html = render("message.html", title=subject, body=body, link=link, button="Open in Sentinel",
                  base_url=settings.base_url)
    send(settings, subject, f"{body}\n\n{link}\n", html, to=[SUPERADMIN_EMAIL])


# ---------- access requests (members-ui) ----------
def send_access_request(settings: Settings, to: list[str], requester: str, server, role: str, note: str,
                        link: str) -> str:
    """To the managers of `server` (or the owner): someone asks for a role there."""
    subject = f"{subject_prefix(server)} {requester} asks for {role} access"
    note = (note or "").strip()[:500]
    body = f"{requester} asks for {role} access to {servers_mod.label(server)}." + (f" Their note: {note}" if note else "")
    text = f"{body}\n\nApprove or reject it here:\n{link}\n"
    html = render("message.html", title=subject, body=body, link=link, button="Open the request",
                  base_url=settings.base_url)
    send(settings, subject, text, html, to=list(to))
    return subject


def send_request_decision(settings: Settings, to: str, server, approved: bool, role: str | None) -> str:
    """To the requester: his request was approved (with the role given) or not."""
    subject = f"{subject_prefix(server)} Your access request was {'approved' if approved else 'not approved'}"
    name = servers_mod.label(server)
    body = (f"You now have {role} access to {name}." if approved
            else f"Your request for access to {name} was not approved.")
    link = f"{settings.base_url}/requests"
    text = f"{body}\n\n{link}\n"
    html = render("message.html", title=subject, body=body, link=link, button="Open Sentinel",
                  base_url=settings.base_url)
    send(settings, subject, text, html, to=[to])
    return subject


# ---------- server lifecycle (probe-fleet: pause, resume, decommission, archive) ----------
LIFECYCLE_EVENTS = {
    "paused": "Monitoring paused",
    "resumed": "Monitoring resumed",
    "decommission_requested": "Decommission requested",
    "archived": "Server archived",
}


def _quiet(server) -> str | None:
    """'archived', 'paused' or 'shadow' when no alert mail goes out for this server, else None. The shadow
    probe (rs-shadow) sees the same host as redwood-staging: its events would be every local mail twice."""
    if servers_mod.is_shadow(server):
        return "shadow"
    state = servers_mod.lifecycle(server)
    return state if state in ("archived", "paused") else None


def lifecycle_mail(conn: sqlite3.Connection, settings: Settings, server, event: str, by: str | None,
                   report: dict | None = None) -> str:
    """Tell the owner (always him, also when the server's manager pressed the button) that a server was paused,
    resumed, asked to decommission itself, or archived (report = what the probe said; None = archived without
    the probe). Returns the subject, "" when the mail could not be sent (logged, never raised: the change
    itself is already made and audited)."""
    if event not in LIFECYCLE_EVENTS:
        raise ValueError(f"unknown lifecycle event {event!r}")
    from .config import SUPERADMIN_EMAIL
    name = servers_mod.label(server)
    title = f"{LIFECYCLE_EVENTS[event]}: {name}"
    who = by or "Sentinel"
    lines, warning = [], ""
    if event == "paused":
        lines = [f"{who} paused the probe on {name}. While it is paused the probe sends no data, runs no actions "
                 "and Sentinel sends no alerts for this server.",
                 "Resume it from the server page (Resume), with 2FA."]
    elif event == "resumed":
        lines = [f"{who} asked to resume monitoring on {name}. The probe starts again at its next poll "
                 "(within an hour)."]
    elif event == "decommission_requested":
        lines = [f"{who} asked to decommission {name}. At its next poll the probe removes its ban rules, "
                 "writes /opt/sentinel-probe/DECOMMISSIONED.txt, sends its report and switches itself off.",
                 "If the probe does not answer within 2 hours, the server can be archived without it."]
    else:
        if report is None:
            lines = [f"{who} archived {name} without a report from the probe. If the probe still runs there, "
                     "stop and remove it by hand (see /opt/sentinel-probe/install.sh --uninstall)."]
        else:
            detail = str(report.get("detail") or "")[:500]
            if report.get("ban_removed") is not True:
                warning = f"Warning: the ban rules were NOT removed: {detail or 'no details'}"
            lines = [f"The probe on {name} decommissioned itself and the server was archived (read-only).",
                     f"Probe report: ban rules {'removed' if report.get('ban_removed') is True else 'NOT removed'}"
                     + (f" ({detail})" if detail else "") + f"; timers: {str(report.get('timers') or '')[:40]}.",
                     "The removal instructions are on the server, in /opt/sentinel-probe/DECOMMISSIONED.txt."]
    subject = f"{subject_prefix(server)} {LIFECYCLE_EVENTS[event]}"
    link = f"{settings.base_url}/admin/servers/{server['id']}"
    text = "\n\n".join(([warning] if warning else []) + lines) + f"\n\n{link}\n"
    html = render("lifecycle.html", title=title, warning=warning, lines=lines, link=link, button="Open the server",
                  base_url=settings.base_url)
    try:
        send(settings, subject, text, html, to=[SUPERADMIN_EMAIL])
    except Exception as e:      # noqa: BLE001 - SMTP down must not undo or hide the change
        log.warning("lifecycle mail %s for %s failed: %s", event, server["slug"], e)
        return ""
    return subject


# ---------- events (host changes, CrowdSec alerts) ----------
SEV = {"critical": ("#b3001b", "#ffffff"), "high": ("#ff4d5e", "#ffffff"), "medium": ("#ff9a3c", "#2a1300"), "low": ("#26334f", "#9fb0cf")}
# minutes since the server's last event mail before the next one may leave, by the worst event waiting.
# Medium events are not urgent: they join the next high or critical mail, or leave alone once a day.
THROTTLE_MIN = {"critical": 0, "high": 5, "medium": 24 * 60}


def send_events(conn: sqlite3.Connection, settings: Settings, hostname: str = "") -> str:
    """Mail un-notified medium/high events, one mail per server and recipient, at most one per
    5 minutes when something high is waiting; a mail with only medium events at most once a day
    (per server), so a burst of events becomes one mail. `hostname` (the collector's) names the local
    server in the header when it has no address."""
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM events WHERE notified_at IS NULL AND severity IN ('critical', 'high', 'medium')"
        " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, ts DESC")]
    rows, muted = mutes.split_events(conn, rows)       # a muted event kind is never mailed (sentinel/mutes.py)
    if muted:
        conn.executemany("UPDATE events SET notified_at = ? WHERE id = ?", [(now(), r["id"]) for r in muted])
        conn.commit()
    if not rows:
        return "nothing new"
    by_server: dict[int, list[dict]] = {}
    for r in rows:
        by_server.setdefault(r.get("server_id") or LOCAL_SERVER, []).append(r)
    out, failed, errors = [], None, 0
    for sid, srows in sorted(by_server.items()):
        server = servers_mod.get(conn, sid)
        if server is None:      # server deleted: nobody to tell, do not keep them pending forever
            server = {"id": sid, "slug": f"server-{sid}", "name": f"server {sid}"}
        elif quiet := _quiet(server):     # paused or archived: no alert mails; do not keep them pending
            conn.executemany("UPDATE events SET notified_at = ? WHERE id = ?", [(now(), r["id"]) for r in srows])
            conn.commit()
            out.append(f"{server['slug']}: {quiet}, not mailed")
            continue
        from . import maintenance
        srows, held = maintenance.hold(conn, sid, srows)   # maintenance window: below critical is not mailed
        if held:
            conn.executemany("UPDATE events SET notified_at = ? WHERE id = ?", [(now(), r["id"]) for r in held])
            conn.commit()
            out.append(f"{server['slug']}: maintenance, {len(held)} held")
        if not srows:
            continue
        from . import deploys     # "during deploy" label (±30 min of a deploy marker); a label only, never held
        for r in srows:
            r["deploy"] = deploys.label(deploys.near(conn, sid, r["ts"]))
        try:                    # one server's failing mail (bad name, SMTP refusal) must not hold back the others
            out.append(_send_events_of(conn, settings, server, srows,
                                       server_heading(server, hostname if sid == LOCAL_SERVER else "")))
        except Exception as e:  # its events stay un-notified and are retried next time
            failed, errors = e, errors + 1
            out.append(f"{server['slug']}: mail failed: {e}"[:300])
    if failed is not None and errors == len(out):
        raise failed            # nothing went out at all (e.g. SMTP down): let the caller see the error
    return "; ".join(out)


STAFF_ONLY_KINDS = {"agent_scan",       # automated scans: Redwood staff only (Alix, 2026-11-26)
                    "real_ip_missing"}  # server configuration a client cannot act on


def _staff_address(conn: sqlite3.Connection, addr: str) -> bool:
    from . import auth
    u = conn.execute("SELECT * FROM users WHERE lower(email) = lower(?)", (addr,)).fetchone()
    return auth.is_staff(u) if u is not None else addr.lower() == SUPERADMIN_EMAIL.lower()


CAP_NOTICE = "mail_cap_notice"          # kv: the day the owner was last told that event mails are held


def capped(conn: sqlite3.Connection, settings: Settings, month_only: bool = False) -> str:
    """'' or why mails wait now. The daily limit counts only immediate mails (DAY_KINDS: event mails and
    reminders), so the daily digest run does not hold the events of the rest of the day; the monthly limit
    counts every mail. Digests and monthly reports (month_only) wait at DIGEST_SHARE of the monthly limit, so
    event mails keep the last part of the month; event mails without a critical event wait at the daily limit
    or at the whole monthly one. Critical events, approvals, reminders and the owner notice are never held.
    The check is made once per batch, before its first mail: a batch that starts just under a limit may pass
    it by its recipients minus one. That is accepted; the provider's hard limit sits above mail_month_max."""
    u = used(conn)
    if month_only:
        if settings.mail_month_max and u["month"] >= settings.mail_month_max * DIGEST_SHARE:
            return (f"digests and reports wait at {DIGEST_SHARE:.0%} of the monthly mail limit"
                    f" ({u['month']} of {settings.mail_month_max})")
        return ""
    if settings.mail_month_max and u["month"] >= settings.mail_month_max:
        return f"monthly mail limit reached ({u['month']} of {settings.mail_month_max})"
    if settings.mail_day_max and u["day"] >= settings.mail_day_max:
        return f"daily mail limit reached ({u['day']} of {settings.mail_day_max})"
    return ""


def _cap_notice(conn: sqlite3.Connection, settings: Settings, why: str) -> None:
    """Tell the owner, once a day, that event mails are waiting. The day is marked only once the notice left:
    a failed one is tried again on the next round."""
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    if kv_get(conn, CAP_NOTICE) == today:
        return
    subject = f"[Sentinel] Event mails are held: {why}"
    try:
        send_owner_alert(settings, subject, "Events without a critical one are not mailed until there is room again; "
                         "they go out then in one mail. Critical events are still mailed at once. The Status page "
                         "shows what used the mails.", f"{settings.base_url}/admin/status#mail")
    except Exception as e:  # noqa: BLE001 - the notice is a courtesy; the events are safe in the database
        log.warning("mail limit notice failed: %s", e)
        return
    record(conn, "owner", SUPERADMIN_EMAIL, None, subject)
    kv_set(conn, CAP_NOTICE, today)
    conn.commit()


def _send_events_of(conn: sqlite3.Connection, settings: Settings, server, rows: list[dict], hostname: str) -> str:
    if not any(r["severity"] == "critical" for r in rows) and (why := capped(conn, settings)):
        _cap_notice(conn, settings, why)
        return f"held: {why}"            # not marked as mailed: they leave together when there is room
    key = _kv("events_mailed", server)
    last = kv_get(conn, key)
    if last:
        worst = {r["severity"] for r in rows}
        wait = THROTTLE_MIN["critical" if "critical" in worst else "high" if "high" in worst else "medium"]
        if dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(last) < dt.timedelta(minutes=wait):
            return "throttled"
    subjects, refused = [], []
    for addr, scopes in recipients(conn, settings, server):
        kinds = mailkinds.for_address(conn, addr, server["id"])
        mine = [r for r in rows if in_scope(scopes, r.get("scope")) and mailkinds.wants(kinds, r["severity"])
                and (r.get("kind") not in STAFF_ONLY_KINDS or _staff_address(conn, addr))]
        if mine:
            try:
                from . import iplabels         # names next to IPs, as this recipient may see them (login-ips)
                names = iplabels.for_address(conn, settings, addr)
                mine = [{**r, "title": names.label_text(r["title"] or ""), "detail": names.label_text(r["detail"] or "")}
                        for r in mine]
                subjects.append(_send_event_mail(conn, settings, addr, mine, hostname, server))
            except smtplib.SMTPRecipientsRefused as e:  # try everyone first: who sorts first must not matter
                refused.append((addr, *next(iter(e.recipients.values())), e))
            except smtplib.SMTPDataError as e:          # refused at DATA: too big, content rejected ...
                refused.append((addr, e.smtp_code, e.smtp_error, e))
    if refused and not subjects:    # nobody got it (SMTP set-up, greylisting ...): keep them pending, retry later
        for addr, code, msg, _ in refused:
            if _gone(code, msg):    # but a mailbox that no longer exists shows in the audit (once a day)
                _mail_refused(conn, server, addr, code, msg)
        raise refused[0][3]
    # somebody got it: the batch is done, so the others never get it twice; each refusal is logged
    subjects += [_mail_refused(conn, server, addr, code, msg) for addr, code, msg, _ in refused]
    stamp = now()
    conn.executemany("UPDATE events SET notified_at = ? WHERE id = ?", [(stamp, r["id"]) for r in rows])
    kv_set(conn, key, stamp)
    conn.commit()
    return "; ".join(subjects) or "no recipient for these events"


REFUSED_AUDIT = "event mail refused"


def _text(msg) -> str:
    return msg.decode(errors="replace") if isinstance(msg, bytes) else str(msg)


def _gone(code: int, msg) -> bool:
    """The mailbox or domain does not exist (5xx with enhanced code 5.1.x, e.g. 5.1.1 unknown user)."""
    return 500 <= code < 600 and _text(msg).lstrip().startswith("5.1.")


def _mail_refused(conn: sqlite3.Connection, server, addr: str, code: int, msg) -> str:
    """A recipient or mail the SMTP server refused. Logged (5.7.x, a policy or relay refusal that may be our own
    set-up, as an error); a permanent (5xx) refusal is also audited, at most once a day per address."""
    why = f"{addr}: {code} {_text(msg)}"
    level = logging.ERROR if _text(msg).lstrip().startswith("5.7.") else logging.WARNING
    log.log(level, "event mail for %s refused: %s", server["slug"], why)
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).isoformat(timespec="seconds")
    if 500 <= code < 600 and not conn.execute(
            "SELECT 1 FROM audit WHERE action = ? AND substr(detail, 1, ?) = ? AND ts >= ?",
            (REFUSED_AUDIT, len(addr) + 1, f"{addr}:", since)).fetchone():
        audit(conn, None, None, REFUSED_AUDIT, why, server_id=server["id"])
    return f"{addr}: refused"


def _send_event_mail(conn: sqlite3.Connection, settings: Settings, addr: str, rows: list[dict], hostname: str,
                     server) -> str:
    counts = [f"{n} {sev}" for sev in ("critical", "high") if (n := sum(r["severity"] == sev for r in rows))]
    title = rows[0]["title"] if len(rows) == 1 else ", ".join([f"{len(rows)} security events", *counts])
    subject = f"{subject_prefix(server)} {title}"[:150]
    link = server_link(settings.base_url, server)

    def page(path: str) -> str:
        return f"{settings.base_url}{nav.server_path(server['slug'], path)}"

    shown = [{**r, "triage": settings.base_url + links.event(server["slug"], r)} for r in rows[:25]]
    text = "\n".join(f"[{r['severity'].upper()}] {r['ts'][:16]} {r['title']}{' (' + r['deploy'] + ')' if r.get('deploy') else ''}\n    {r['detail'][:400].replace(chr(10), chr(10) + '    ')}\n"
                     f"    {link(r['ref'] or '/')}\n    set a status: {r['triage']}" for r in shown)
    text = f"{title}\n\n{text}\n" + (f"\n... and {len(rows) - 25} more\n" if len(rows) > 25 else "")
    html = render("events.html", title=title, events=shown, more=max(0, len(rows) - 25), sev_colors=SEV,
                  base_url=settings.base_url, link=link, hostname=hostname, queue=page("/triage"),
                  timeline=page("/timeline"), mail_prefs=f"{settings.base_url}/me?on={server['id']}#mail")
    post(conn, settings, "event", addr, subject, text, html, server["id"])
    return subject
