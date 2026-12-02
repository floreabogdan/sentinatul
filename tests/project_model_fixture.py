"""A small project model for server 1 of make_roles_db (alpha, beta): meta/topology.json and meta/projects.json."""
from __future__ import annotations


def _c(name, image, state, project, service, *, ports=(), depends=(), networks=()):
    return {"name": name, "id": "0123456789ab", "image": image, "image_id": f"sha256:{name}", "state": state,
            "health": "", "exit": 0, "oom_killed": False, "restarts": 0, "started": "2026-11-20T08:00:00Z",
            "finished": "", "restart_policy": "unless-stopped",
            "compose": {"project": project, "service": service, "workdir": f"/var/www/docker/{project}", "files": []},
            "depends_on": list(depends), "networks": [{"name": n, "ip": "", "aliases": [service]} for n in networks],
            "ports": list(ports), "mounts": [], "healthcheck": False, "user": "", "mem_limit": 0, "cpus": 0.0,
            "rollback": [], "isolated": False, "protected": False}


TOPO = {
    "schema": 1,
    "containers": [
        _c("alpha-php", "alpha-php:1", "running", "alpha", "php", depends=["db"], networks=["alpha_default"]),
        _c("alpha-nginx", "nginx:1.25", "running", "alpha", "nginx", networks=["alpha_default"],
           ports=[{"host_ip": "0.0.0.0", "host_port": 443, "port": 443, "proto": "tcp"}]),
        _c("alpha-db", "mariadb:10.6", "exited", "alpha", "db", networks=["alpha_default"]),
        _c("beta-php", "beta-php:1", "running", "beta", "php"),
    ],
    "networks": [{"name": "alpha_default", "driver": "bridge", "subnet": "172.20.0.0/16", "internal": False}],
    "volumes": [],
    "seen": [{"src": "alpha-php", "dst": "alpha-db", "port": 3306, "n": 4},
             {"src": "alpha-php", "dst": "beta-php", "port": 9000, "n": 1}],
    "vhosts": [{"server": "nginx", "file": "/etc/nginx/sites-enabled/alpha", "names": ["alpha.example.com"],
                "listen": ["443"], "container": "alpha-nginx", "target": "alpha-php"},
               {"server": "nginx", "file": "/etc/nginx/sites-enabled/beta", "names": ["beta.example.com"],
                "listen": ["443"], "container": "", "target": "beta-php"}],
    "truncated": [],
}


def _git(head, author):
    return {"state": "ok", "rel": "", "branch": "main", "head": head, "head_at": "2026-11-26T10:00:00Z",
            "remote": "git@example.com:alpha.git", "fetched_at": "", "dirty": 0, "dirty_files": [], "behind": 0,
            "ahead": 0, "log": [{"h": head, "an": author, "at": "2026-11-26T10:00:00Z", "s": "Release 1"}],
            "authors": [{"name": author, "commits": 3, "last": "2026-11-26"}]}


PROJECTS = {
    "schema": 1,
    "projects": [
        {"name": "alpha", "path": "/var/www/docker/alpha", "kind": "magento2", "kinds": ["magento2"],
         "found_by": ["root", "compose"], "containers": ["alpha-php", "alpha-nginx", "alpha-db", "alpha-worker"],
         "git": _git("a" * 40, "Ana Secret-Author"), "docs": [{"name": "README.md"}]},
        {"name": "beta", "path": "/var/www/docker/beta", "kind": "laravel", "kinds": ["laravel"],
         "found_by": ["root", "compose"], "containers": ["beta-php"], "git": _git("b" * 40, "Bob Beta-Author"),
         "docs": [{"name": "README.md"}],
         "env": {"file": ".env", "keys": ["APP_URL"], "values": {"APP_URL": "https://beta-secret.example"}}},
        {"name": "media", "path": "/srv/media", "kind": "unknown", "found_by": ["mount"]},
    ],
    "unassigned": {"containers": ["lonely"], "sites": ["old.example.ro"], "marker_dirs": []},
    "truncated": [],
}

DOCS = {"alpha/README.md": "# Alpha\n<script>alert(1)</script>\nAlpha-doc-text\n", "beta/README.md": "Beta-doc-secret"}


def seed_model(c, s, server_id: int = 1) -> None:
    """meta/topology.json and meta/projects.json (with their docs) of TOPO / PROJECTS ingested for `server_id`."""
    import json
    import tempfile
    from pathlib import Path

    from sentinel import db, projectmeta, servers
    srv = servers.get(c, server_id)
    at = db.now()
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        for rel, text in DOCS.items():
            (d / "docs" / rel).parent.mkdir(parents=True, exist_ok=True)
            (d / "docs" / rel).write_text(text)
        (d / "topology.json").write_text(json.dumps(TOPO))
        (d / "projects.json").write_text(json.dumps(PROJECTS))
        projectmeta.on_topology(c, s, srv, d / "topology.json", "meta/topology.json", at)
        projectmeta.on_projects(c, s, srv, d / "projects.json", "meta/projects.json", at)
    c.commit()
