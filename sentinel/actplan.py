"""What an action will do, in plain steps, for its page and for the AI explanation (key 'action:<id>').

Only container actions get a plan built from the inventory: the container, its compose project and
directory, its image, and the fix-plan remedy of that image (what the update closes). IP actions keep
their own page parts (alerts, the threat review)."""
from __future__ import annotations

import re
import sqlite3

from . import actions, fixplan, insights, servers

RE_ID = re.compile(r"[0-9]{14}-[0-9a-f]{8}")
CONTAINER_KINDS = ("update_container", "restart_container")


def ai_key(aid: str) -> str:
    return f"action:{aid}"


def container_of(conn: sqlite3.Connection, server_id: int, name: str, scope=None):
    """(area, container) of a running container by name, or (None, None); `scope` limits the projects."""
    snap = insights.snapshot(conn, server_id)
    if scope is not None:
        snap = snap.restrict(scope)
    for a in snap.areas:
        for c in a["containers"]:
            if c.get("name") == name:
                return a, c
    return None, None


def build(conn: sqlite3.Connection, a: dict, scope=None) -> dict | None:
    """The plan of a container action: {kind, server, container, area, remedy, steps, risks, after}.
    `scope` (access.Scope) limits the remedy to what the reader may see. None for other kinds."""
    if a is not None and a["kind"] in actions.NEW:     # the 2.0 kinds (plan 06); actplan2 imports this module
        from . import actplan2
        return actplan2.build(conn, a, scope)
    if a is None or a["kind"] not in CONTAINER_KINDS:
        return None
    srv = servers.get(conn, a["server_id"])
    name = a["params"].get("container") or ""
    area, c = container_of(conn, a["server_id"], name, scope)
    local = servers.is_local(srv)
    runner = "the root agent on the host" if local else f"the probe on {srv['name']}"
    when = "within a minute" if local else "at its next poll (once a minute)"
    rem = None
    if c and c.get("tid") and a["kind"] == "update_container":
        rem = fixplan.get(conn, a["server_id"], fixplan.rid(a["server_id"], "image", c["image"]),
                          scope.tids if scope is not None else None)
    project = (c or {}).get("project") or ""
    workdir = (area or {}).get("path") or ""
    steps = [("Waits for approval", "Nothing runs until someone allowed to approve it types a code from "
              "their authenticator app. Unapproved, it expires.")]
    if a["kind"] == "update_container":
        steps += [
            ("Gets the newer image", f"{runner.capitalize()} goes to the compose project"
             + (f" {project}" if project else "") + (f" in {workdir}" if workdir else "")
             + ": if the service is built here it runs `docker compose build --pull`, otherwise "
             "`docker compose pull` for that one service."),
            ("Recreates only this container", f"`docker compose up -d --no-deps` for {name}: the other "
             "containers of the project keep running."),
            ("Reports back", f"{runner.capitalize()} picks it up {when} and writes the result here; the next scan "
             "shows which vulnerabilities closed."),
        ]
        risks = ["A short outage of this service while the container is recreated (usually seconds)."]
        if rem and rem["effort"] == "major":
            risks.append("Some packages jump a major version: behaviour can change. Check the site or the API "
                         "of the project after the update.")
        elif rem:
            risks.append("Only minor and patch versions change, so a break is unlikely.")
        if c and not c.get("image"):
            risks.append("The image of this container is unknown to Sentinel.")
    else:
        steps += [("Restarts the container", f"`docker restart --time 30 {name}`: it gets 30 s to stop "
                   f"cleanly, then starts again with the same image.")]
        risks = ["A short outage of this service; no code or image changes."]
    after = [f"Open {(area or {}).get('name') or 'the project'} and check it answers."
             if area else "Check the service answers.",
             "The next scan (or Rescan) confirms the vulnerabilities are gone."]
    return {"kind": a["kind"], "server": srv, "container": c, "name": name, "area": area, "remedy": rem,
            "steps": steps, "risks": risks, "after": after}


def ai_data(conn: sqlite3.Connection, a: dict) -> dict | None:
    """The facts the AI explanation is written from (full scope: the text is shared by every reader
    who may see the action)."""
    p = build(conn, a)
    if p is None:
        return None
    rem = p["remedy"] or {}
    pkgs = [{"package": k["pkg"], "installed": k["installed"], "to": k.get("to") or "", "cves": k["cves"]}
            for k in (rem.get("pkgs") or [])[:25]]
    return {"action": actions.KINDS.get(a["kind"], a["kind"]), "summary": a["summary"],
            "server": p["server"]["name"], "container": p["name"],
            "image": (p["container"] or {}).get("image"), "status": (p["container"] or {}).get("status"),
            "project": (p["area"] or {}).get("name"), "directory": (p["area"] or {}).get("path"),
            "update_size": rem.get("effort"), "packages_to_update": len(rem.get("pkgs") or []),
            "vulnerabilities_closed": {"P1": (rem.get("by_prio") or {}).get(1, 0),
                                       "P2": (rem.get("by_prio") or {}).get(2, 0),
                                       "in CISA KEV": rem.get("kev", 0), "all": rem.get("n_cves", 0)},
            "biggest_package_changes": pkgs, "reason_given": a.get("reason") or ""}


def ai_prompt(conn: sqlite3.Connection, aid: str) -> str | None:
    from .ai import _data            # ai imports this module lazily; keep the import local
    if not RE_ID.fullmatch(aid):
        return None
    a = actions.get(conn, aid)
    facts = ai_data(conn, a) if a else None
    if facts is None:
        return None
    return (f"An admin must approve this operation on a production server. Explain it to them.\n{_data(facts)}\n\n"
            "Answer with three short parts, headings translated:\n"
            "**What will happen** - 2 to 4 plain sentences: what runs, on which container and project, "
            "and what it fixes (say P1 and KEV numbers first).\n"
            "**What could break** - the real risks for this project, judged from the package changes "
            "(major version jumps, runtimes, libraries the application uses); say plainly when the risk is low.\n"
            "**Check after** - 2 or 3 concrete checks once it ran.")
