"""The Actions tab of a project page (plan 06): its containers' and its own actions, recipes, deploy, history."""
from __future__ import annotations

import json

from . import access, actions, projecthub, servers

SUGGEST = {
    "magento2": [("cache-flush", "Magento cache flush", ["cache:flush"]),
                 ("maintenance-on", "Magento maintenance on", ["maintenance:enable"]),
                 ("maintenance-off", "Magento maintenance off", ["maintenance:disable"])],
    "laravel": [("cache-clear", "Laravel cache clear", ["cache:clear"]),
                ("down", "Laravel maintenance on", ["down"]), ("up", "Laravel maintenance off", ["up"])],
}
TOOL = {"magento2": ["php", "bin/magento"], "laravel": ["php", "artisan"]}


def suggestions(area: dict) -> list[dict]:
    """Ready-made recipe rows for config.json (the same as `sentinel-probe recipes` prints)."""
    kind = area.get("kind") or ("magento2" if area.get("magento") else "")
    php = next((c["name"] for c in area.get("containers") or [] if "php" in (c.get("name") or "")), "<php container>")
    return [{"name": n, "label": label, "project": area["name"], "user": "root", "timeout": 120,
             "argv": ["docker", "exec", "-u", "<container user>", php, *TOOL[kind], *args]}
            for n, label, args in SUGGEST.get(kind, [])]


def build(request, hub) -> dict:
    conn, srv, area, user = hub.conn, hub.srv, hub.area, hub.user
    key = area["key"]
    names = sorted({c["name"] for c in area.get("containers") or [] if c.get("name")})
    kinds = set(actions.may_kinds(conn, hub.settings, user, srv))
    may = bool(area.get("path")) and access.can(conn, user, srv, "container_act", project=key)
    recipes = [r for r in actions.may_recipes(conn, hub.settings, user, srv) if r["project"] == key] if may else []
    history = [r for r in actions.listing(conn, server_id=srv["id"])
               if r["params"].get("project") == key or r["params"].get("container") in names][:50]
    show_suggest = may and not recipes and access.can(conn, user, srv, "host_act")
    return {"history": history, "may": may, "containers": names, "recipes": recipes, "kinds": actions.KINDS,
            "container_kinds": [k for k in access.CONTAINER_KINDS if may and k in kinds],
            # stop / start acts on the project's containers: none (a host nginx + php-fpm site), no buttons
            "project_kinds": [k for k in ("stop_project", "start_project") if may and names and k in kinds],
            "no_containers": may and not names and "stop_project" in kinds,
            "deploy": may and "deploy_commit" in kinds,
            "suggest": [json.dumps(r) for r in suggestions(area)] if show_suggest else [],
            "actions2": servers.supports(servers.probe_info(srv), "actions2")}


TAB = projecthub.Tab(id="actions", label="Actions", icon="bolt", order=100, build=build, template="project/actions.html", parent="more")
