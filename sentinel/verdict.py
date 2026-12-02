"""One sentence that says what matters about a thing (next6 design §6.2). Pure functions: no database, no request.
Each returns {"tone": "bad" | "warn" | "ok" | "info", "text": str}. Wording: at most three facts, worst first,
numbers as digits, a full stop at the end, and no fact the user's role may not see (the caller passes None for it).
Plan 04 ships `site`; plan 05 appends `ip`, `project` and `check` to this file."""
from __future__ import annotations

import datetime as dt

TONES = ("bad", "warn", "ok", "info")
_RANK = {"bad": 0, "warn": 1, "info": 2, "ok": 3}
MAX_FACTS = 3
NOTHING = "Nothing urgent."


def _n(n: int, word: str) -> str:
    """"1 finding", "3 findings", "0 days"."""
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _join(parts: list[str]) -> str:
    """The first three parts as one sentence: first letter upper case, a full stop at the end."""
    parts = [p for p in parts if p][:MAX_FACTS]
    if not parts:
        return NOTHING
    text = ", ".join(parts)
    return text[0].upper() + text[1:] + "."


def _verdict(facts: list[tuple[str, str]]) -> dict:
    """facts: (tone, text) pairs, worst first. The tone is the worst tone among the facts that are kept."""
    kept = facts[:MAX_FACTS]
    if not kept:
        return {"tone": "ok", "text": NOTHING}
    return {"tone": min((t for t, _ in kept), key=_RANK.__getitem__), "text": _join([x for _, x in kept])}


def site(*, findings: dict | None = None, down: bool = False, cert_days: int | None = None, soft404: bool = False,
         attacks_2xx: int | None = None, waves: int | None = None) -> dict:
    """The verdict of one site page. attacks_2xx and waves are None when the user may not see traffic."""
    f = findings or {}
    top = int(f.get("critical") or 0) + int(f.get("high") or 0)
    low = int(f.get("medium") or 0) + int(f.get("low") or 0)
    facts: list[tuple[str, str]] = []
    if down:
        facts.append(("bad", "site is down"))
    if top:
        facts.append(("bad", _n(top, "critical or high finding") + " open"))
    if not soft404 and attacks_2xx:
        facts.append(("bad", _n(attacks_2xx, "attack pattern") + " answered with 2xx in 7 days"))
    if cert_days is not None and cert_days < 0:
        facts.append(("bad", "certificate expired"))
    if cert_days is not None and 0 <= cert_days <= 14:
        facts.append(("warn", "certificate expires in " + _n(cert_days, "day")))
    if low:
        facts.append(("warn", _n(low, "lower finding") + " open"))
    if waves:
        facts.append(("warn", _n(waves, "traffic wave") + " in 7 days"))
    if soft404:
        facts.append(("info", "answers 200 for any address"))
    return _verdict(facts)


# ---------------------------------------------------------------- next6 plan 05: ip, project, check, vuln

def ip(*, kinds=(), alerts: int = 0, failed: int = 0, scans: int = 0, blocked: bool | None = None,
       protected: bool = False, cf_hits: int = 0, cf_sites: int = 0, cf_block: str | None = None) -> dict:
    """The verdict of one IP page. kinds: the kind ("bad", "anon", "scan", "good", "cdn") of every public list
    the address is on. blocked: None when the server has no host audit (not known). The block state closes the
    sentence and is not one of the three facts. Cloudflare plan: cf_hits/cf_sites are the "At Cloudflare" card
    (sampled, so "about"); cf_block is "done" or "proposed" for an edge block of the address, else None. With
    Cloudflare data the page never says "nothing recorded", and the server's block state says "on this server"."""
    kinds = [k for k in (kinds or ()) if k in ("bad", "anon", "scan", "good", "cdn")]
    listed = sum(1 for k in kinds if k in ("bad", "anon", "scan"))
    cf_hits = cf_hits if cf_hits > 0 else 0
    edge = {"done": "blocked at Cloudflare", "proposed": "an edge block waits for approval"}.get(cf_block or "")
    facts: list[tuple[str, str]] = []
    if "bad" in kinds:
        facts.append(("bad", "listed attacker"))
    if alerts > 0:
        facts.append(("bad", _n(alerts, "CrowdSec alert")))
    if failed > 0:
        facts.append(("warn", _n(failed, "failed SSH sign-in") + " in 7 days"))
    if "anon" in kinds and "bad" not in kinds:
        facts.append(("warn", "Tor exit node"))
    if "scan" in kinds and "bad" not in kinds:
        facts.append(("warn", "scanner"))
    if scans > 0:
        facts.append(("warn", _n(scans, "automated scan") + " in 30 days"))
    if listed:
        facts.append(("info", "on " + _n(listed, "public list")))
    if "good" in kinds:
        facts.append(("ok", "known good service"))
    if "cdn" in kinds:
        facts.append(("info", "CDN address"))
    cf = bool(cf_hits or edge)
    if cf and not facts:                     # only Cloudflare knows it: one sentence that says so
        what = (f"blocked or challenged about {cf_hits:,} time{'s' if cf_hits != 1 else ''} on "
                f"{_n(max(cf_sites, 1), 'site')} you can see") if cf_hits else ""
        if cf_block:
            what += (", " if what else "") + ("blocked at the edge" if cf_block == "done" else
                                              "an edge block waits for approval")
        parts = ["seen only at Cloudflare: " + what]
        tone = "ok" if cf_block == "done" else "warn" if cf_hits else "info"
    else:
        if cf_hits:
            facts.append(("warn", f"about {cf_hits:,} request{'s' if cf_hits != 1 else ''} blocked or challenged at Cloudflare"))
        kept = facts[:MAX_FACTS]
        parts = [x for _, x in kept] or ["nothing recorded about this address"]
        tone = min((t for t, _ in kept), key=_RANK.__getitem__) if kept else "info"
        if edge:
            parts.append(edge)
    here = " on this server" if cf else ""
    tail = ""
    if protected:
        tail = f"never blocked{here} (protected)"
        tone = "info"
    elif blocked is True:
        tail = f"blocked{here} now" if cf else "blocked now"
        tone = "ok"
    elif blocked is False:
        tail = f"not blocked{here}"
    text = ", ".join(parts)
    if tail:
        text += ("; " if cf else ", ") + tail
    return {"tone": tone, "text": text[0].upper() + text[1:] + "."}


def project(*, p1: int = 0, p2: int = 0, sites_down: int = 0, containers_down: int = 0, new_errors: int = 0,
            updates: int = 0) -> dict:
    """The verdict of a project Overview. Only numbers every user of the project sees on that page (S14: no
    owner, pair or updated-by)."""
    facts: list[tuple[str, str]] = []
    if sites_down > 0:
        facts.append(("bad", _n(sites_down, "site") + " down"))
    if p1 > 0:
        facts.append(("bad", _n(p1, "P1 finding") + " to fix now"))
    if containers_down > 0:
        facts.append(("warn", _n(containers_down, "container") + " not running"))
    if p2 > 0:
        facts.append(("warn", _n(p2, "P2 finding") + " to fix this week"))
    if new_errors > 0:
        facts.append(("warn", _n(new_errors, "new error")))
    if updates > 0:
        facts.append(("info", _n(updates, "package") + " to update"))
    return _verdict(facts)


def _day(value) -> dt.date | None:
    """The date of an ISO date or timestamp; None when it cannot be read."""
    try:
        return dt.date.fromisoformat(str(value or "")[:10])
    except ValueError:
        return None


def check(*, level: str, muted_until: str = "", hint: bool = False) -> dict:
    """The verdict of one host check page. level: "bad", "warn" or "good" (anything else reads as a warning);
    muted_until: the `expires` of the active mute, "" when not muted; hint: the page points to the AI suggestions
    on Hardening (checks listed on Host). Nothing stores when a check turned bad, so no age is said."""
    if level == "good":
        return {"tone": "ok", "text": "This check passes."}
    lead = "A problem" if level == "bad" else "A warning"
    until = _day(muted_until)
    if until is not None:
        return {"tone": "info", "text": f"{lead}, muted until {until.isoformat()}."}
    fix = "see the AI suggestions on Hardening" if hint else "no written fix yet"
    return {"tone": "bad" if level == "bad" else "warn", "text": f"{lead}, {fix}."}


def days_since(value, today: dt.date | None = None) -> int | None:
    """Whole days from an ISO date or timestamp (UTC) to today; None when it cannot be read; never negative."""
    day = _day(value)
    if day is None:
        return None
    return max(0, ((today or dt.datetime.now(dt.timezone.utc).date()) - day).days)


def vuln(*, targets: int = 0, days_open: int | None = None, fixes=(), priority: int | None = None,
         resolved: bool = False) -> dict:
    """The verdict of one vulnerability page. targets: open targets in the user's scope; days_open: days since the
    oldest first_seen of those; fixes: the version to update to on each (any order, repeats and "" allowed);
    priority: the worst (lowest) priority of the open findings; resolved: resolved findings exist in his scope."""
    if targets <= 0:
        if resolved:
            return {"tone": "ok", "text": "Resolved on every target you can see."}
        return {"tone": "info", "text": "Not open on this server."}
    on = "on " + _n(targets, "target")
    if days_open is None:
        opened = "open " + on
    elif days_open == 0:
        opened = "open since today " + on
    else:
        opened = "open for " + _n(days_open, "day") + " " + on
    versions = sorted({str(f)[:40] for f in (fixes or ()) if f})
    if len(versions) == 1:
        fix = "a fix exists: update to " + versions[0]
    elif versions:
        fix = "a fix exists (the version differs by target)"
    else:
        fix = "no fix yet"
    return {"tone": {1: "bad", 2: "warn"}.get(priority, "info"), "text": _join([opened, fix])}
