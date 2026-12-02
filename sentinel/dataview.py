"""The project's Data tab (plan 05 Task 21): the MySQL and Redis stores the probe found in the project's config
files, the approved plan of read-only catalogue checks per store, a Run button and the newest results.
Sentinel never sends SQL: the plan and the read hold catalogue ids only (sentinel/datastore.py)."""
from __future__ import annotations

from . import access, datastore, reads, servers
from . import aiproj

NO_READS = ('This probe does not run checks yet. Add "datastore" to "reads" in /opt/sentinel-probe/config.json'
            ' and the project name to "datastore": {"projects": [...]}.')
NO_STORES = "No database or Redis connection was found in this project's config files."
WRITE_NOTE = ("The probe connects with the app's own database account, which can usually write. Only the fixed"
              " checks listed here run, inside a read-only session, and no password leaves the server.")
USER_MODE = "This probe runs as a plain user and cannot open databases."


def missing(server) -> str:
    """"" when the probe can run data-store checks, else the text that says what is missing."""
    info = servers.probe_info(server)
    if not servers.supports(info, "reads") or "datastore" not in servers.probe_reads(server):
        return NO_READS
    if info.get("mode", "root") == "user":
        return USER_MODE
    return ""


def build(request, hub) -> dict:
    key = (hub.area or {}).get("key")
    sid = hub.srv["id"]
    project = datastore.project_of(hub.conn, sid, key) or {"name": "", "kind": "", "facts": {}}
    why = missing(hub.srv)
    rows = {s.get("store"): s for s in project["facts"].get("stores") or [] if isinstance(s, dict)}
    cards = []
    for store in datastore.stores_of(project):
        plan = datastore.plan_of(hub.conn, sid, key, store)
        last = None
        if plan and plan["checks"]:
            last = reads.last(hub.conn, sid, "datastore",
                              {"project": project["name"], "store": store, "checks": plan["checks"]})
        cards.append({"store": store, "row": rows.get(store) or {},
                      "checks": datastore.checks_for(project.get("kind") or "", store), "plan": plan,
                      "results": datastore.results(hub.conn, sid, key, store), "last": last})
    can = access.can(hub.conn, hub.user, hub.srv, "datastore", project=key)
    return {"cards": cards, "missing": why, "can_run": bool(can and not why), "project_name": project["name"],
            "no_stores": NO_STORES, "write_note": WRITE_NOTE,
            "dsplans": {c["store"]: aiproj.dsplan_box(hub, c["store"]) for c in cards}
            if access.can(hub.conn, hub.user, hub.srv, "datastore") else {}}
