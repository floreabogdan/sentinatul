"""Plan 10 fixture: the roles database plus three projects with git remotes (alpha, beta on server 1, gamma on meridian)."""
import json

from sentinel import db, hostaudit, insights
from tests.roles_fixture import make_roles_db


def put_project(c, sid: int, key: str, name: str = "", path: str = "", remote: str = "", authors=(),
                sites=()) -> None:
    c.execute("INSERT OR REPLACE INTO projects(server_id, key, name, path, kind, facts, first_seen, last_seen)"
              " VALUES(?, ?, ?, ?, 'magento2', ?, ?, ?)",
              (sid, key, name or key, path or f"/var/www/docker/{key}",
               json.dumps({"git": {"remote": remote, "authors": list(authors)}, "sites": list(sites)}),
               db.now(), db.now()))
    c.commit()


def links_db(tmp_path):
    s, c = make_roles_db(tmp_path)
    put_project(c, 1, "alpha", remote="git@github.com:redwood/alpha-shop.git", authors=["Ana Secret-Author"],
                sites=["alpha.example.com"])
    put_project(c, 1, "beta", remote="https://github.com/redwood/beta.git", authors=["Bob Beta-Author"])
    put_project(c, 2, "gamma", remote="ssh://git@github.com/redwood/alpha-shop.git")
    return s, c


def links_app(tmp_path):
    from sentinel.web import create_app
    s, c = links_db(tmp_path)
    insights._cache.clear()
    hostaudit._cache.clear()
    return create_app(s), s, c


def put_link(c, sid: int = 1, key: str = "alpha", **cols) -> None:
    """One project_links row: repo_url and updated_by default, the other given columns; commits."""
    cols.setdefault("repo_url", "https://github.com/redwood/alpha-shop")
    cols.setdefault("updated_by", "own")
    names = ["server_id", "project_key", *cols, "updated_at"]
    c.execute(f"INSERT OR REPLACE INTO project_links({', '.join(names)}) VALUES({', '.join('?' * len(names))})",
              (sid, key, *cols.values(), db.now()))
    c.commit()


def add_lockfile(c, sid=1, project="alpha", name="/var/www/docker/alpha/composer.lock", pkg="monolog/monolog",
                 installed="2.9.1", fixed="2.9.3", vuln="CVE-2099-0101", sev="HIGH") -> int:
    """One active lockfile target (created once) with one open finding; returns the target id."""
    c.execute("INSERT OR IGNORE INTO targets(server_id, kind, name, project, active) VALUES(?, 'lockfile', ?, ?, 1)",
              (sid, name, project))
    tid = c.execute("SELECT id FROM targets WHERE server_id = ? AND kind = 'lockfile' AND name = ?",
                    (sid, name)).fetchone()[0]
    c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, severity, first_seen, last_seen)"
              " VALUES(?, ?, ?, ?, ?, ?, ?, ?)", (tid, vuln, pkg, installed, fixed, sev, db.now(), db.now()))
    c.commit()
    insights._cache.clear()
    return tid
