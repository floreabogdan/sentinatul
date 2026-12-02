"""What a 2.0 action does, step by step, and the facts its safety check starts from (plan 06)."""
from __future__ import annotations

from . import actions, actplan, servers

KINDS = actions.NEW
UNSAFE = ("stop_container", "isolate_container", "stop_project", "rollback_container", "run_recipe", "deploy_commit")


def _steps(kind: str, name: str, area: dict | None, p: dict) -> tuple[list, list, list]:
    path = (area or {}).get("path") or "its directory"
    if kind == "stop_container":
        return ([("Stops the container", f"`docker stop --time 30 {name}`: 30 s to stop cleanly; it stays stopped.")],
                ["The service is down until someone starts it again."], ["Start it again: once it ran, this page offers the reverse proposal."])
    if kind == "start_container":
        return [("Starts the container", f"`docker start {name}` with its current image and settings.")], \
            ["None expected: nothing changes in the image or the code."], ["Check the service answers."]
    if kind == "rollback_container":
        return ([("Puts the previous image back", f"The image saved before the last update of {name} is tagged "
                  "again and only this container is recreated (`docker compose up -d --no-deps`).")],
                ["Data written by the newer version (database migrations) may not suit the older one."],
                ["Check the site, then decide whether to update again."])
    if kind == "isolate_container":
        return ([("Disconnects every network", f"`docker network disconnect -f` for each network of {name}; the "
                  "probe remembers them and their aliases to reconnect later.")],
                ["It keeps running but nothing reaches it and it reaches nothing (database, cache, internet)."],
                ["Reconnect it once you are done looking: this page then offers the reverse proposal."])
    if kind == "reconnect_container":
        return [("Reconnects its networks", f"`docker network connect` with the saved aliases for each network {name} "
                 "had when it was isolated.")], ["None expected."], ["Check the service answers."]
    if kind in ("stop_project", "start_project"):
        verb = "Stops" if kind == "stop_project" else "Starts"
        return ([(f"{verb} every container of the project", f"`docker compose {kind.split('_')[0]}` in {path}.")],
                ["The whole site is down until it is started again."] if kind == "stop_project" else ["None expected."],
                ["Check the sites of the project."])
    if kind == "run_recipe":
        return ([("Runs the recipe", f"The command line of recipe {p.get('name')}, written by the server's admin in "
                  "config.json; Sentinel only names it.")],
                ["It runs code on the server; read what the recipe does first."], ["Check the project answers."])
    steps = [("Fetches and checks the commit", f"`git fetch` in {path} as the owner of the checkout, hooks off; "
              "refused on a dirty tree or a commit that is not on origin of the current branch."),
             ("Fast-forwards the checkout", f"`git merge --ff-only {p.get('commit', '')[:12]}`: never a merge commit.")]
    if p.get("recipe"):
        steps.append(("Runs the recipe", f"Recipe {p['recipe']} of the project, after the checkout moved."))
    return steps, ["New code goes live; a broken commit breaks the site (roll back by deploying the old head)."], \
        ["Check the sites of the project and its logs."]


def build(conn, a: dict, scope=None) -> dict:
    """actplan.build's keys (kind, server, container, name, area, remedy, steps, risks, after) plus project (the
    area of a project action, else None) and host (a recipe of the server itself)."""
    srv = servers.get(conn, a["server_id"])
    p = a["params"]
    area = c = None
    if "container" in p:
        area, c = actplan.container_of(conn, a["server_id"], p["container"], scope)
        name = p["container"]
    else:
        area = actions.project_area(conn, a["server_id"], p.get("project") or "")
        name = (area or {}).get("name") or p.get("name") or ""
    runner = f"the probe on {srv['name']}"
    steps, risks, after = _steps(a["kind"], name, area, p)
    steps = [("Waits for approval", "Nothing runs until someone allowed to approve it types a code from their "
              "authenticator app. Unapproved, it expires."), *steps,
             ("Checks the sites and reports back", f"{runner.capitalize()} checks up to 5 sites of the project "
              "before and after, then writes the result here at its next poll (once a minute).")]
    return {"kind": a["kind"], "server": srv, "container": c, "name": name, "area": area, "remedy": None,
            "steps": steps, "risks": risks, "after": after,
            "project": area if "container" not in p else None,
            "host": a["kind"] == "run_recipe" and not p.get("project")}


def safety_facts(conn, settings, a: dict) -> tuple[list[str], str]:
    plan = build(conn, a)
    lines = list(plan["risks"])
    seen = plan["container"] or plan["project"] or plan["host"]
    if not seen:
        lines.append(f"Sentinel does not see {plan['name'] or 'the target'} in the last inventory of this server.")
    if a["kind"] in ("run_recipe", "deploy_commit"):
        lines.append("This runs code on the server, as the owner of the project (or root for a host recipe).")
    return lines, "check" if a["kind"] in UNSAFE or not seen else "ok"
