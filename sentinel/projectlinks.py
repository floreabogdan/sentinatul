"""Project links (plan 10, design §15): who owns a project, its repository, Jira project, environment and its twin
on another server. Values come from the laptop agent as suggestions and are stored only after the owner approves
them; every value is type-, length- and pattern-checked first, never cut."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import urllib.parse

from . import db

FIELDS = ("owner", "repo_url", "jira_key", "pair", "env", "notes")
ENVS = ("production", "staging", "dev")
AUTO = 0                                   # link_suggestions.token_id of a suggestion made by Sentinel itself
OWNER_MAX, NOTES_MAX, EVIDENCE_MAX, MAX_SUGGESTIONS = 80, 500, 300, 500
RE_REPO = re.compile(r"^https://[a-z0-9.-]+/[A-Za-z0-9._/-]{1,200}$")
RE_JIRA = re.compile(r"^[A-Z][A-Z0-9]{1,9}$")
RE_PAIR = re.compile(r"^([a-z0-9][a-z0-9-]{1,39})/([a-z0-9._-]{1,80})$")
JIRA_DEFAULT = "https://example.atlassian.net"
MISSING = ("owner", "repo_url", "jira_key", "pair", "env")

ERRORS = {"owner": "Owner is 1 to 80 characters, no < or >.",
          "repo_url": "Repository must be an https URL like https://github.com/team/repo.",
          "jira_key": "Jira key is 2 to 10 capitals or digits, like SLV2.",
          "pair": "Pair must be <server>/<project> of a known project.",
          "env": "Environment is production, staging or dev.",
          "notes": "Notes are at most 500 characters."}
RE_CTRL = re.compile(r"[\x00-\x1f\x7f]")
RE_SPACES = re.compile(r"\s+")
RE_SCP = re.compile(r"^(?:[^@/\s:]+@)?([A-Za-z0-9.-]+):(?!//)(.+)$")


def jira_base() -> str:
    return os.environ.get("SENTINEL_JIRA_URL", JIRA_DEFAULT).rstrip("/")


def clean_text(v) -> str:
    if not isinstance(v, str):
        return ""
    return RE_SPACES.sub(" ", RE_CTRL.sub("", v)).strip()


def _host_path(host: str, path: str) -> str:
    host = (host or "").strip().lower()
    path = (path or "").strip().strip("/")
    if path.endswith(".git"):
        path = path[:-4].rstrip("/")
    if not host or not path or not re.fullmatch(r"[a-z0-9.-]+", host):
        return ""
    return f"{host}/{path.lower()}"


def normalise_remote(url) -> str:
    """'host/path' lower case, no user, port, '.git' or trailing '/'; '' when not a remote."""
    if not isinstance(url, str):
        return ""
    url = url.strip()
    if not url or any(ch.isspace() for ch in url):
        return ""
    if "://" in url:
        try:
            u = urllib.parse.urlsplit(url)
            host = u.hostname or ""
            u.port                                      # a bad port raises ValueError
        except ValueError:
            return ""
        if u.scheme.lower() not in ("ssh", "https", "http", "git"):
            return ""
        return _host_path(host, u.path)
    m = RE_SCP.match(url)
    if not m:
        return ""
    return _host_path(m.group(1), m.group(2))


def projects_all(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Live projects of non-archived servers, with the server slug; by slug, key."""
    return conn.execute("SELECT p.*, s.slug AS slug FROM projects p JOIN servers s ON s.id = p.server_id"
                        " WHERE p.gone_at IS NULL AND (s.archived_at IS NULL OR s.archived_at = '')"
                        " ORDER BY s.slug, p.key").fetchall()


def pair_target(conn: sqlite3.Connection, value: str) -> tuple[int, str] | None:
    m = RE_PAIR.match(value) if isinstance(value, str) else None
    if not m:
        return None
    row = conn.execute("SELECT p.server_id, p.key FROM projects p JOIN servers s ON s.id = p.server_id"
                       " WHERE s.slug = ? AND p.key = ? AND p.gone_at IS NULL"
                       " AND (s.archived_at IS NULL OR s.archived_at = '')", (m.group(1), m.group(2))).fetchone()
    return (row["server_id"], row["key"]) if row else None


def check(conn: sqlite3.Connection, field: str, value) -> tuple[str, str]:
    """(clean value, error); error '' when fine. Values are checked, never cut."""
    if field not in FIELDS:
        return "", "Unknown field."
    if not isinstance(value, str):
        return "", "Value must be text."
    if field == "owner":
        v = clean_text(value)
        ok = 0 < len(v) <= OWNER_MAX and "<" not in v and ">" not in v
    elif field == "notes":
        v = clean_text(value)
        ok = len(v) <= NOTES_MAX
    elif field == "repo_url":
        v = value.strip()
        ok = bool(RE_REPO.match(v))
    elif field == "jira_key":
        v = value.strip()
        ok = bool(RE_JIRA.match(v))
    elif field == "pair":
        v = value.strip()
        ok = pair_target(conn, v) is not None
    else:                                               # env
        v = value.strip()
        ok = v in ENVS
    return (v, "") if ok else ("", ERRORS[field])


def facts_of(row) -> dict:
    try:
        d = json.loads(row["facts"])
    except (TypeError, ValueError, KeyError, IndexError):
        return {}
    return d if isinstance(d, dict) else {}


def remote_of(conn: sqlite3.Connection, row) -> str:
    git = facts_of(row).get("git")
    got = normalise_remote(git.get("remote")) if isinstance(git, dict) else ""
    if got:
        return got
    g = conn.execute("SELECT remote FROM project_git WHERE server_id = ? AND key = ? ORDER BY at DESC LIMIT 1",
                     (row["server_id"], row["key"])).fetchone()
    return normalise_remote(g["remote"]) if g else ""


def _slug(conn: sqlite3.Connection, server_id) -> str:
    if server_id is None:
        return ""
    r = conn.execute("SELECT slug FROM servers WHERE id = ?", (server_id,)).fetchone()
    return r["slug"] if r else ""


def _pair_of(conn: sqlite3.Connection, row) -> tuple[str, str]:
    if row["pair_server_id"] is None or not row["pair_key"]:
        return "", ""
    slug = _slug(conn, row["pair_server_id"])
    return (f"{slug}/{row['pair_key']}", slug) if slug else ("", "")


def get(conn: sqlite3.Connection, server_id: int, key: str) -> dict | None:
    row = conn.execute("SELECT * FROM project_links WHERE server_id = ? AND project_key = ?",
                       (server_id, key)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["pair"], d["pair_slug"] = _pair_of(conn, row)
    d["jira_url"] = f"{jira_base()}/browse/{row['jira_key']}" if row["jira_key"] else ""
    return d


def view(conn: sqlite3.Connection, user, srv, key: str) -> dict | None:
    """get() plus pair_open: the pair link opens for this user (a member of the pair's server whose scope holds it)."""
    d = get(conn, srv["id"], key)
    if d is None:
        return None
    d["pair_open"] = False
    if d["pair"]:
        from . import access, servers
        psrv = servers.get(conn, d["pair_server_id"])
        if psrv is not None and access.member_role(conn, user, psrv["id"]) is not None:
            scope = access.perm_scope(conn, user, psrv).projects
            d["pair_open"] = scope is None or d["pair_key"] in scope
    return d


def current(conn: sqlite3.Connection, server_id: int, key: str) -> dict[str, str]:
    g = get(conn, server_id, key)
    return {f: (g.get(f) or "") if g else "" for f in FIELDS}


def pending_values(conn: sqlite3.Connection, server_id: int, key: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for r in conn.execute("SELECT field, value FROM link_suggestions WHERE state = 'pending' AND server_id = ?"
                          " AND project_key = ?", (server_id, key)):
        out.setdefault(r["field"], set()).add(r["value"])
    return out


def _authors(facts: dict) -> list[str]:
    git = facts.get("git")
    raw = git.get("authors") if isinstance(git, dict) else None
    out = []
    for a in raw if isinstance(raw, list) else []:
        name = a if isinstance(a, str) else a.get("name") if isinstance(a, dict) else None
        if isinstance(name, str) and name:
            out.append(name)
        if len(out) == 20:
            break
    return out


def _item_error(conn, item, known_projects) -> tuple[tuple | None, str]:
    """((server_id, key, field, value, evidence), "") or (None, error) for one suggestion item."""
    if not isinstance(item, dict):
        return None, "Not an object."
    srv, key = item.get("server"), item.get("project")
    if not isinstance(srv, str) or not isinstance(key, str) or (srv, key) not in known_projects:
        return None, "Unknown server or project."
    sid = known_projects[(srv, key)]
    field = item.get("field")
    if not isinstance(field, str):
        return None, "Unknown field."
    value, err = check(conn, field, item.get("value"))
    if err:
        return None, err
    ev = item.get("evidence", "")
    if ev is None:
        ev = ""
    if not isinstance(ev, str):
        return None, "Evidence must be text."
    ev = clean_text(ev)
    if len(ev) > EVIDENCE_MAX:
        return None, "Evidence is at most 300 characters."
    if field == "pair" and pair_target(conn, value) == (sid, key):
        return None, "A project cannot pair with itself."
    return (sid, key, field, value, ev), ""


def suggest(conn: sqlite3.Connection, token_id: int, by: str, ip: str, body) -> dict:
    """Store the agent's suggestions as 'pending' rows; a bad item is reported back by index and never stored."""
    if not isinstance(body, dict) or not isinstance(body.get("suggestions"), list):
        raise ValueError('Send {"suggestions": [...]}.')
    items = body["suggestions"]
    if len(items) > MAX_SUGGESTIONS:
        raise ValueError("At most 500 suggestions per call.")
    known_projects = {(r["slug"], r["key"]): r["server_id"] for r in projects_all(conn)}
    accepted, ignored, errors = 0, 0, []
    for i, item in enumerate(items):
        got, err = _item_error(conn, item, known_projects)
        if err:
            errors.append({"index": i, "error": err})
            continue
        sid, key, field, value, ev = got
        if current(conn, sid, key)[field] == value or value in pending_values(conn, sid, key).get(field, ()):
            ignored += 1
            continue
        conn.execute("INSERT INTO link_suggestions(server_id, project_key, field, value, evidence, token_id, state,"
                     " created_at) VALUES(?, ?, ?, ?, ?, ?, 'pending', ?)",
                     (sid, key, field, value, ev, token_id, db.now()))
        accepted += 1
    conn.commit()
    db.audit(conn, by, ip, "link suggested", f"{accepted} new, {ignored} ignored, {len(errors)} refused")
    return {"accepted": accepted, "ignored": ignored, "errors": errors}


def auto_pairs(conn: sqlite3.Connection) -> int:
    """Pending 'pair' suggestions (token_id AUTO) for projects on different servers with one git remote; a rejected
    candidate never comes back."""
    groups: dict[str, list] = {}
    for r in projects_all(conn):
        remote = remote_of(conn, r)
        if remote:
            groups.setdefault(remote, []).append(r)
    n = 0
    for remote, rows in groups.items():
        for r in rows:
            if current(conn, r["server_id"], r["key"])["pair"]:
                continue
            pend = pending_values(conn, r["server_id"], r["key"]).get("pair", set())
            for o in rows:
                if o["server_id"] == r["server_id"]:
                    continue
                value = f"{o['slug']}/{o['key']}"
                if value in pend or conn.execute(
                        "SELECT 1 FROM link_suggestions WHERE token_id = ? AND server_id = ? AND project_key = ?"
                        " AND field = 'pair' AND value = ? AND state = 'rejected'",
                        (AUTO, r["server_id"], r["key"], value)).fetchone():
                    continue
                conn.execute("INSERT INTO link_suggestions(server_id, project_key, field, value, evidence, token_id,"
                             " state, created_at) VALUES(?, ?, 'pair', ?, ?, ?, 'pending', ?)",
                             (r["server_id"], r["key"], value, f"same git remote {remote}", AUTO, db.now()))
                pend.add(value)
                n += 1
    if n:
        conn.commit()
        db.audit(conn, "sentinel", "-", "link suggested", f"{n} pair candidates from git remotes")
    return n


def pending(conn: sqlite3.Connection) -> list[dict]:
    """Pending suggestions grouped by project (by server slug, then key) for /admin/links."""
    names = {r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM api_tokens")}
    rows = conn.execute("SELECT ls.*, s.slug AS slug, s.name AS server_name, p.name AS pname"
                        " FROM link_suggestions ls JOIN servers s ON s.id = ls.server_id"
                        " LEFT JOIN projects p ON p.server_id = ls.server_id AND p.key = ls.project_key"
                        " WHERE ls.state = 'pending' ORDER BY s.slug, ls.project_key, ls.id").fetchall()
    groups: dict[tuple, dict] = {}
    for r in rows:
        g = groups.get((r["server_id"], r["project_key"]))
        if g is None:
            g = groups[(r["server_id"], r["project_key"])] = {
                "server_id": r["server_id"], "slug": r["slug"], "server_name": r["server_name"] or r["slug"],
                "key": r["project_key"], "name": r["pname"] or r["project_key"], "items": [],
                "now": current(conn, r["server_id"], r["project_key"])}
        source = "auto" if r["token_id"] == AUTO else names.get(r["token_id"], "deleted token")
        g["items"].append({"id": r["id"], "field": r["field"], "value": r["value"], "evidence": r["evidence"],
                           "source": source, "now": g["now"].get(r["field"], ""), "created_at": r["created_at"]})
    return list(groups.values())


def decide(conn: sqlite3.Connection, ids: list[int], approve: bool, by: str, ip: str) -> tuple[int, list[str]]:
    """Approve (re-checked, then written to project_links) or reject pending suggestions; (decided, problems)."""
    want = sorted({int(i) for i in ids})
    if not want:
        return 0, []
    marks = ",".join("?" * len(want))
    rows = conn.execute("SELECT ls.*, s.slug AS slug FROM link_suggestions ls JOIN servers s ON s.id = ls.server_id"
                        f" WHERE ls.state = 'pending' AND ls.id IN ({marks}) ORDER BY ls.id", want).fetchall()
    n, problems, ts = 0, [], db.now()
    for r in rows:
        where = f"{r['slug']}/{r['project_key']} {r['field']}"
        if approve:
            value, err = check(conn, r["field"], r["value"])
            if err:
                problems.append(f"{where}: {err}")
                continue
            if r["field"] == "pair":
                psid, pkey = pair_target(conn, value)
                cols, vals = ("pair_server_id", "pair_key"), (psid, pkey)
            else:
                cols, vals = (r["field"],), (value,)
            names = ", ".join(cols)
            sets = ", ".join(f"{c} = excluded.{c}" for c in cols)
            conn.execute(f"INSERT INTO project_links(server_id, project_key, {names}, updated_by, updated_at)"
                         f" VALUES(?, ?, {', '.join('?' * len(cols))}, ?, ?) ON CONFLICT(server_id, project_key)"
                         f" DO UPDATE SET {sets}, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
                         (r["server_id"], r["project_key"], *vals, by, ts))
        conn.execute("UPDATE link_suggestions SET state = ?, decided_by = ?, decided_at = ? WHERE id = ?",
                     ("approved" if approve else "rejected", by, ts, r["id"]))
        db.audit(conn, by, ip, "link approved" if approve else "link rejected", where, server_id=r["server_id"])
        n += 1
    conn.commit()
    return n, problems


def set_server_env(conn: sqlite3.Connection, server_id: int, env: str, by: str, ip: str) -> None:
    if env not in ENVS and env != "":
        raise ValueError(ERRORS["env"])
    row = conn.execute("SELECT slug FROM servers WHERE id = ?", (server_id,)).fetchone()
    if not row:
        raise ValueError("Unknown server.")
    conn.execute("UPDATE servers SET env = ? WHERE id = ?", (env, server_id))
    conn.commit()
    db.audit(conn, by, ip, "server env set", f"{row['slug']}: {env or 'none'}", server_id=server_id)


def todo(conn: sqlite3.Connection, include_all: bool = False) -> dict:
    """The work list of the laptop agent (design §15): every live project with what is known, what is missing and
    hints (git authors, projects on other servers with the same git remote)."""
    rows = projects_all(conn)
    remotes = {(r["server_id"], r["key"]): remote_of(conn, r) for r in rows}
    out = []
    for r in rows:
        facts = facts_of(r)
        known = current(conn, r["server_id"], r["key"])
        pend = pending_values(conn, r["server_id"], r["key"])
        missing = [f for f in MISSING if not known[f] and not pend.get(f)]
        if not missing and not include_all:
            continue
        remote = remotes[(r["server_id"], r["key"])]
        sites = facts.get("sites")
        cands = [{"server": o["slug"], "project": o["key"], "why": f"same git remote {remote}"}
                 for o in rows if remote and o["server_id"] != r["server_id"]
                 and remotes[(o["server_id"], o["key"])] == remote]
        out.append({"server": r["slug"], "project": r["key"], "name": r["name"], "path": r["path"],
                    "kind": r["kind"], "git_remote": remote,
                    "sites": [x for x in sites if isinstance(x, str)][:50] if isinstance(sites, list) else [],
                    "known": known, "missing": missing,
                    "hints": {"authors": _authors(facts), "pair_candidates": cands}})
    return {"generated_at": db.now(), "projects": out}
