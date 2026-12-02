"""Where the application is inside a project folder (audit 2026-12-02).

Redwood's Magento projects on the staging servers use the m2docker boilerplate: the project folder
(/var/www/docker/<name>) holds the infrastructure (compose.yaml, .env, images/<php|nginx>/<version>/Dockerfile,
bin/ wrappers, Makefile, lib/) and the Magento application itself is in src/ (its own git repository; with
release deploys src -> current -> releases/release-<ts>, persistent data in shared/). One shared nginx-proxy stack
(/var/www/utils/nginxProxy: the TLS proxy plus OpenSearch, RabbitMQ, Mailpit, phpMyAdmin) serves every docker
project of the server. Production servers usually have a plain Magento root, but it is not a rule: a project may
carry its own docker/ infrastructure folder beside the application.

detect() reads the probe's project facts (components with their relative folder and markers) and says which
layout a project has; part_of() says whether a path is in the application or in its infrastructure. Both feed
the AI project sheet (sentinel/aiproj.py) and the indicators page, so neither a person nor the AI mistakes the
boilerplate for the shop's code, or the reverse.
"""
from __future__ import annotations

import json
import re
import sqlite3

M2DOCKER_APP = ("src", "current", "releases", "shared")
# a folder kept beside the live project: a backup or an old copy (staging-backup, www-bk, shop.old-20261120 ...)
RE_COPY = re.compile(r"(?:^|[-_.])(?:backups?|bak|bk|old|copy|orig)(?:[-_.]|$)|[-_.]20\d{6}(?:[-_]\d{4,6})?$", re.I)
# an incident-response folder: evidence collected after a compromise (ir-prod-20260909-153314)
RE_EVIDENCE = re.compile(r"^(?:ir|incident|forensics?|evidence)[-_]", re.I)


def _components(facts: dict) -> list[dict]:
    return [c for c in facts.get("components") or [] if isinstance(c, dict) and isinstance(c.get("rel"), str)]


def detect(path: str, kind: str, facts: dict) -> dict | None:
    """The layout of one project: {"kind", "label", "app", "infra", "explain"} with app/infra as relative folders
    ('' = the project folder itself), or None when the project is one plain application."""
    comps = _components(facts if isinstance(facts, dict) else {})
    rels = {c["rel"]: c for c in comps}
    name = (path or "").rstrip("/").rsplit("/", 1)[-1].lower()
    images = sorted({r.split("/")[1] for r in rels if r.startswith("images/") and r.split("/")[1]})
    if name == "nginxproxy" or "images/nginx-proxy" in rels:
        return {"kind": "nginx-proxy", "label": "shared nginx-proxy stack", "app": None, "infra": [""],
                "explain": "Shared infrastructure of this server's docker projects: the TLS reverse proxy and the "
                           "shared services (OpenSearch, RabbitMQ, Mailpit, phpMyAdmin). No shop code here."}
    served = any(facts.get(k) for k in ("web_roots", "sites", "containers")) if isinstance(facts, dict) else False
    if not served and RE_EVIDENCE.search(name):
        return {"kind": "evidence", "label": "incident evidence (not served)", "app": None, "infra": [],
                "explain": "Evidence collected after an incident (copies of the attacker's files are expected here). "
                           "No web root, site or container uses it: nothing in it runs, but it should be archived "
                           "off the server."}
    if not served and RE_COPY.search(name):
        return {"kind": "copy", "label": "backup copy (not served)", "app": None, "infra": [],
                "explain": "A backup or old copy kept beside the live project. No web root, site or container uses "
                           "it, so its code does not run; it still holds the code (and maybe secrets) of the time."}
    src = rels.get("src")
    if src is not None and src.get("kind") == "magento2" and images:
        return {"kind": "m2docker", "label": "m2docker (Magento in src/)", "app": "src",
                "infra": ["", *[f"images/{i}" for i in images]],
                "explain": "m2docker boilerplate: the Magento application (its own git repository) is in src/; the "
                           "project folder around it is the docker infrastructure (compose.yaml, .env, "
                           "images/*/Dockerfile, bin/ wrappers). A finding in src/ is about the shop's code; "
                           "one outside src/ is about the infrastructure."}
    if kind == "magento2" and any(r.startswith("docker/") for r in rels):
        return {"kind": "magento+docker", "label": "Magento with a docker/ folder", "app": "",
                "infra": ["docker"],
                "explain": "A Magento root that also keeps its own container definitions in docker/: that folder "
                           "is infrastructure, the rest is the application."}
    return None


def part_of(path: str, project) -> str | None:
    """'app', 'infrastructure', 'copy' or 'evidence' for a file of a project with a known layout; None when there is nothing to tell.
    project: (project_path, layout) or None."""
    if not project or not path:
        return None
    root, lay = project
    if not lay or not root:
        return None
    root = root.rstrip("/")
    if not (path == root or path.startswith(root + "/")):
        return None
    rel = path[len(root) + 1:]
    first = rel.split("/", 1)[0]
    if lay["kind"] in ("copy", "evidence"):
        return lay["kind"]
    if lay["kind"] == "nginx-proxy":
        return "infrastructure"
    if lay["kind"] == "m2docker":
        return "app" if first in M2DOCKER_APP else "infrastructure"
    if lay["kind"] == "magento+docker":
        return "infrastructure" if first in lay["infra"] else "app"
    return None


def for_server(conn: sqlite3.Connection, server_id: int) -> dict:
    """project key -> (path, layout) for this server's projects with a known layout."""
    out = {}
    for r in conn.execute("SELECT key, path, kind, facts FROM projects WHERE server_id = ?", (server_id,)):
        try:
            facts = json.loads(r["facts"] or "{}")
        except (TypeError, ValueError):
            facts = {}
        lay = detect(r["path"] or "", r["kind"] or "", facts if isinstance(facts, dict) else {})
        if lay is not None:
            out[r["key"]] = (r["path"], lay)
    return out
