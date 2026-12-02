"""One slice of the attacks on a server, on a page of its own: an attack type, or a country.

The Threats page filters its list; this answers the questions a filter cannot: what is this, should I worry,
who does it, what do they ask for, is it getting worse. Read side only (cs_alerts)."""
import datetime as dt
import json
import sqlite3
from collections import Counter

from sentinel import threats

PERIODS = (7, 30, 90)

# label -> (what it is, how much it matters, what to do). Plain words: the reader may be a project manager.
ABOUT = {
    "Card testing on checkout": (
        "Someone runs stolen card numbers through the checkout to find the ones that still work.",
        "Serious: every test costs payment-provider fees and can get the shop's merchant account suspended.",
        "Block the addresses, add a CAPTCHA or a rate limit on the payment step, and tell the payment provider."),
    "Magento admin brute force": (
        "Password guessing against the Magento admin login.",
        "Serious if the admin address is the default one or a password is weak: one hit is a full takeover.",
        "Move the admin to a private address or behind the VPN, enforce 2FA, block the addresses."),
    "Magento API token brute force": (
        "Password guessing against the Magento API token endpoint, to get an admin or customer token.",
        "Serious: a token gives the same rights as the account, without the login page's protections.",
        "Rate-limit /rest/*/integration/*/token, enforce 2FA for admins, block the addresses."),
    "Probing for Magento secrets": (
        "Requests for Magento files that should never be public: env.php, backups, var/, the setup wizard.",
        "Harmless while the web server refuses them; a single 200 answer leaks database and payment keys.",
        "Check that the answers are 403/404 (see the evidence below) and that the web root is pub/."),
    "Exploit attempt for a known CVE": (
        "A request built to exploit one specific, published vulnerability.",
        "Serious only when the software it aims at runs here in a vulnerable version — the alert says which CVE.",
        "Open the CVE: when it is open on this server it is a P1, patch it now; otherwise it is noise."),
    "SSH brute force": (
        "Password guessing against the SSH port. It never stops on any public server.",
        "Harmless when SSH accepts keys only; dangerous when password login is still allowed.",
        "Check Hardening → SSH: keys only, no root password login. A non-standard port cuts most of the noise."),
    "Slow SSH brute force": (
        "The same password guessing against SSH, spread over hours to stay under the ban limits.",
        "Harmless when SSH accepts keys only.",
        "Check Hardening → SSH: keys only, no root password login."),
    "SSH exploit attempt": (
        "A connection built to exploit a vulnerability in the SSH server itself.",
        "Serious when the OpenSSH version here is the vulnerable one.",
        "Check the OpenSSH package under Vulnerabilities and update it."),
    "SSH attack": (
        "Connections to the SSH port that the server refused: scanners, wrong protocol, banned addresses coming back.",
        "Background noise of the internet.",
        "Nothing, as long as SSH accepts keys only."),
    "WordPress brute force": (
        "Password guessing against wp-login.php or xmlrpc.php.",
        "Matters only when a WordPress site runs here and a password is weak.",
        "Limit wp-login to known addresses or add 2FA; turn xmlrpc.php off when nothing needs it."),
    "WordPress scan": (
        "A scanner listing WordPress plugins, themes and users, looking for an old vulnerable one.",
        "Noise when no WordPress runs here; otherwise it is the step before an exploit.",
        "Keep plugins updated; the Vulnerabilities page lists the ones with a known hole."),
    "Looking for sensitive files": (
        "Requests for files that are sometimes left in a web root by mistake: .env, .git/config, backups, dumps.",
        "Harmless while every answer is 404/403. One 200 answer can leak passwords and keys.",
        "Read the paths below: any that answered 200 must be removed now. Exposure checks the common ones daily."),
    "Path traversal attempt": (
        "Requests with ../ sequences trying to read files outside the web root, such as /etc/passwd.",
        "Serious only against software with that flaw; modern web servers refuse it.",
        "Check the answers in the evidence: 400/404 is fine, 200 needs a look at the application."),
    "SQL injection attempt": (
        "Requests carrying SQL fragments in parameters, trying to read or change the database.",
        "Serious when the application builds queries from user input; a framework with bound parameters is safe.",
        "Look at which page and parameter they aim at, and test that page. Block the addresses."),
    "XSS attempt": (
        "Requests carrying script fragments, trying to make the site show them to other visitors.",
        "Moderate: it targets the site's visitors, not the server.",
        "Check that the page they aim at escapes its output; a Content-Security-Policy limits the damage."),
    "Looking for web shells": (
        "Requests for well-known backdoor file names, hoping somebody else already broke in.",
        "Noise while every answer is 404. A 200 answer means the server is already compromised.",
        "Any 200 in the evidence: open Compromise and treat it as an incident."),
    "Probing admin panels": (
        "Requests for admin pages of popular software: phpMyAdmin, /admin, /manager, /wp-admin.",
        "Noise while those panels are not public here.",
        "Keep admin panels off the internet (VPN or an address list). Exposure lists the ones that answer."),
    "Login brute force": (
        "Many failed logins on a web login form from one address.",
        "Matters when accounts have weak or reused passwords.",
        "Rate-limit the login, add 2FA for staff accounts, block the addresses."),
    "Scanner (many 404s)": (
        "One address asking for many pages that do not exist: an automatic scanner mapping what runs here.",
        "Noise. It tells an attacker nothing as long as the answers stay 404.",
        "Nothing. CrowdSec bans the address for a few hours on its own."),
    "Aggressive crawler": (
        "One address downloading pages far faster than a person or a polite search engine would.",
        "Usually a scraper, not an attack; it costs CPU and can slow a shop down.",
        "If it hurts performance, rate-limit it or block its network; otherwise ignore it."),
    "Known attack tool": (
        "The request named itself as a scanning or attack tool (its User-Agent is on a public list).",
        "Noise: the lazy end of the scanners.",
        "Nothing. They are banned automatically."),
    "Open proxy probe": (
        "A request asking this server to fetch another site, to find out whether it can be used as a free proxy.",
        "Noise while the answer is 400/404.",
        "Nothing, unless an answer is 200: then the web server forwards requests for anyone and must be fixed."),
}
GENERIC = ("A pattern CrowdSec recognises in the web or SSH logs of this server.",
           "Its severity comes from the scenario that raised it.",
           "Read the evidence below; block the address when it keeps coming back.")


def about(label: str) -> dict:
    what, worry, do = ABOUT.get(label, GENERIC)
    return {"what": what, "worry": worry, "do": do}


def period_of(days) -> int:
    try:
        days = int(days)
    except (TypeError, ValueError):
        return PERIODS[0]
    return days if days in PERIODS else PERIODS[0]


def _day(ts: str | None, today: dt.date) -> str:
    """"today", "yesterday" or "23 Nov" (with the year when it is not this one)."""
    try:
        day = dt.date.fromisoformat((ts or "")[:10])
    except ValueError:
        return "–"
    if day == today:
        return "today"
    if day == today - dt.timedelta(days=1):
        return "yesterday"
    return f"{day.day} {day.strftime('%b')}" + ("" if day.year == today.year else f" {day.year}")


def _top(counter: Counter, n: int) -> list[dict]:
    return [{"name": k, "n": v} for k, v in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]


def view(conn: sqlite3.Connection, server_id: int, days: int, label: str = "", country: str = "",
         today: dt.date | None = None) -> dict | None:
    """The slice `label` or `country` of this server's alerts in the last `days` days; None when this server
    never saw it (the page is then a 404, not an empty promise)."""
    col, val = ("label", label) if label else ("country", country)
    if not val:
        return None
    ever = conn.execute(f"SELECT COUNT(*), MIN(created_at), MAX(created_at) FROM cs_alerts WHERE server_id = ?"
                        f" AND {col} = ?", (server_id, val)).fetchone()
    if not ever[0]:
        return None
    today = today or dt.datetime.now(dt.timezone.utc).date()
    start = today - dt.timedelta(days=days - 1)
    prev_start = start - dt.timedelta(days=days)
    rows = [dict(r) for r in conn.execute(
        f"SELECT id, created_at, scenario, label, severity, ip, country, as_name, events_count, n_events, targets,"
        f" paths, user_agent, decision FROM cs_alerts WHERE server_id = ? AND {col} = ? AND created_at >= ?"
        f" ORDER BY created_at DESC", (server_id, val, prev_start.isoformat()))]
    cur = [r for r in rows if r["created_at"][:10] >= start.isoformat()]
    prev = len(rows) - len(cur)
    per_day = Counter(r["created_at"][:10] for r in cur)
    ips: dict[str, dict] = {}
    sites, paths, agents, others, scenarios = Counter(), Counter(), Counter(), Counter(), Counter()
    sev = Counter()
    banned = 0
    for r in cur:
        r["targets"] = json.loads(r["targets"] or "[]")
        r["paths"] = json.loads(r["paths"] or "[]")
        e = ips.setdefault(r["ip"], {"ip": r["ip"], "country": r["country"], "as_name": r["as_name"], "n": 0,
                                     "last": r["created_at"]})
        e["n"] += 1
        sites.update(r["targets"])
        paths.update(r["paths"])
        if r["user_agent"]:
            agents[r["user_agent"]] += 1
        others[r["country"] if label else r["label"]] += 1
        scenarios[r["scenario"]] += 1
        sev[r["severity"]] += 1
        banned += (r["decision"] or "").startswith("ban")
    total = len(cur)
    worst = next((s for s in threats.SEVERITIES if sev[s]), None) or \
        (conn.execute(f"SELECT severity FROM cs_alerts WHERE server_id = ? AND {col} = ? ORDER BY CASE severity"
                      f" WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END LIMIT 1", (server_id, val)).fetchone()[0])
    day_list = [(start + dt.timedelta(days=i)).isoformat() for i in range(days)]
    if days > 31:        # 90 days: one bar per week (Monday), or the chart is a comb
        weeks: dict[str, int] = {}
        for d in day_list:
            day = dt.date.fromisoformat(d)
            weeks.setdefault((day - dt.timedelta(days=day.weekday())).isoformat(), 0)
            weeks[(day - dt.timedelta(days=day.weekday())).isoformat()] += per_day.get(d, 0)
        daily = [{"d": w, "n": n, "week": True} for w, n in weeks.items()]
    else:
        daily = [{"d": d, "n": per_day.get(d, 0), "week": False} for d in day_list]
    return {
        "kind": "attack" if label else "country", "value": val, "days": days, "severity": worst,
        "total": total, "prev": prev, "delta": total - prev, "ips": len(ips), "banned": banned,
        "first": ever[1], "last": ever[2], "last_day": _day(ever[2], today), "ever": ever[0], "by_sev": {s: sev[s] for s in threats.SEVERITIES},
        "daily": daily,
        "top_ips": sorted(ips.values(), key=lambda e: (-e["n"], e["ip"]))[:10],
        "others": _top(Counter({k: v for k, v in others.items() if k}), 8),      # countries, or attack types
        "sites": _top(sites, 8), "paths": _top(paths, 12), "agents": _top(agents, 6),
        "scenarios": _top(scenarios, 6),
        "rows": cur[:15],
    }
