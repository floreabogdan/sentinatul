"""Fix orders (plan 10, design §16): a person asks the fix-orders agent for a pull request that updates the
vulnerable packages of one project. States: open → claimed → pr_open → merged / closed."""
from __future__ import annotations

import json
import posixpath
import sqlite3
import urllib.parse

from . import access, db, fixplan, projectlinks

STATES = ("open", "claimed", "pr_open", "merged", "closed")
LIVE = ("open", "claimed", "pr_open")
ECO = {"composer.lock": "composer", "package-lock.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
       "gemfile.lock": "rubygems", "poetry.lock": "pypi", "pipfile.lock": "pypi", "requirements.txt": "pypi",
       "cargo.lock": "cargo", "go.sum": "go", "go.mod": "go"}
ITEM_KEYS = ("pkg", "eco", "installed", "fixed", "lockfile", "vulns")   # what the API shows; "tid" stays inside
MAX_ITEMS = 50
REPORT_STATES = ("claimed", "pr_open", "closed")
NEXT = {"open": ("claimed", "closed"), "claimed": ("claimed", "pr_open", "closed"),
        "pr_open": ("pr_open", "closed"), "merged": (), "closed": ()}
PR_URL_MAX = 300
NOTE_MAX = 500
ERR_STATE = "Unknown state."
ERR_ORDER = "Unknown fix order."
ERR_PR = "pr_url must be https on the host of repo_url."
NOTE_EARLY = "Findings closed before a PR was reported."


class OrderError(ValueError):
    """A refused order: str(e) is the text for the person, e.status the HTTP status."""
    def __init__(self, status: int, text: str):
        super().__init__(text)
        self.status = status


def branch_of(oid: int) -> str:
    return f"sentinel/fix-{oid}"


def lockfile_path(name: str, root: str) -> str:
    r = (root or "").rstrip("/")
    return name[len(r) + 1:] if r and name.startswith(r + "/") else name


def items_for(conn: sqlite3.Connection, server_id: int, area: dict) -> list[dict]:
    """Lockfile remedies of the project's fix plan (most urgent first), packages with a fix version, at most 50."""
    tids = sorted(area.get("tids") or [])
    if not tids:
        return []
    out: list[dict] = []
    for rem in fixplan.build(conn, server_id, tids)["remedies"]:
        if rem["kind"] != "lockfile":
            continue
        pkgs = [p for p in rem["pkgs"] if p.get("to")]
        if not pkgs:
            continue
        full = fixplan.get(conn, server_id, rem["rid"], tids) or {}
        cves = full.get("cves") or []
        eco = ECO.get(posixpath.basename(rem["target"]).lower(), "")
        for p in pkgs:
            vulns = sorted({x["vuln_id"] for x in cves if (x["pkg"], x["installed"]) == (p["pkg"], p["installed"])})
            out.append({"pkg": p["pkg"], "eco": eco, "installed": p["installed"], "fixed": p["to"],
                        "lockfile": lockfile_path(rem["target"], area.get("path") or ""), "vulns": vulns,
                        "tid": rem["tid"]})
            if len(out) == MAX_ITEMS:
                return out
    return out


def create(conn: sqlite3.Connection, srv, key: str, area: dict, links: dict | None, by: str, ip: str) -> int:
    last = latest(conn, srv["id"], key)
    if last is not None and last["state"] in LIVE:
        raise OrderError(409, f"Fix order #{last['id']} is still {last['state'].replace('_', ' ')}.")
    if not (links and links.get("repo_url")):
        raise OrderError(400, "Link a repository to this project first.")
    items = items_for(conn, srv["id"], area)
    if not items:
        raise OrderError(400, "Nothing to put in a pull request: the fix plan of this project has no lockfile update.")
    ts = db.now()
    cur = conn.execute("INSERT INTO fix_orders(server_id, project_key, state, items, created_by, created_at,"
                       " updated_at) VALUES(?, ?, 'open', ?, ?, ?, ?)",
                       (srv["id"], key, json.dumps(items), by, ts, ts))
    oid = cur.lastrowid
    conn.execute("UPDATE fix_orders SET branch = ? WHERE id = ?", (branch_of(oid), oid))
    conn.commit()
    n = len(items)
    db.audit(conn, by, ip, "fix order created", f"{srv['slug']}/{key}: {n} package{'s' if n != 1 else ''}",
             server_id=srv["id"])
    return oid


def latest(conn: sqlite3.Connection, server_id: int, key: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM fix_orders WHERE server_id = ? AND project_key = ? ORDER BY id DESC LIMIT 1",
                        (server_id, key)).fetchone()


def may_order(conn: sqlite3.Connection, user, srv, key: str) -> bool:
    """Owner, manager, a developer for his assigned projects; never on an archived server."""
    if srv is None or ("archived_at" in srv.keys() and srv["archived_at"]):
        return False
    return access.can(conn, user, srv, "fix_order", project=key)


def view(conn: sqlite3.Connection, user, srv, key: str, links: dict | None) -> dict:
    return {"order": latest(conn, srv["id"], key), "may": may_order(conn, user, srv, key),
            "repo": bool(links and links.get("repo_url"))}


# ---- the laptop PR agent's API (Task 15) ----
def _archived(conn: sqlite3.Connection, server_id: int) -> bool:
    row = conn.execute("SELECT archived_at FROM servers WHERE id = ?", (server_id,)).fetchone()
    return row is None or bool(row["archived_at"])


def public(conn: sqlite3.Connection, row) -> dict:
    """What the API sends for one order; created_by (a person's name) is never sent."""
    p = conn.execute("SELECT p.name, s.slug FROM servers s LEFT JOIN projects p ON p.server_id = s.id AND p.key = ?"
                     " WHERE s.id = ?", (row["project_key"], row["server_id"])).fetchone()
    links = projectlinks.get(conn, row["server_id"], row["project_key"]) or {}
    try:
        items = json.loads(row["items"] or "[]")
    except ValueError:
        items = []
    items = [{k: i.get(k, "") for k in ITEM_KEYS} for i in items if isinstance(i, dict)]
    return {"id": row["id"], "server": p["slug"] if p else "", "project": row["project_key"],
            "name": (p["name"] if p else "") or row["project_key"], "state": row["state"],
            "repo_url": links.get("repo_url") or "", "branch": row["branch"],
            "lockfiles": sorted({i["lockfile"] for i in items if i["lockfile"]}), "items": items,
            "created_at": row["created_at"], "updated_at": row["updated_at"], "pr_url": row["pr_url"],
            "note": row["note"]}


def listing(conn: sqlite3.Connection, state: str = "open") -> list[dict]:
    if state == "live":
        want = LIVE
    elif state in STATES:
        want = (state,)
    else:
        raise OrderError(400, ERR_STATE)
    marks = ",".join("?" * len(want))
    rows = conn.execute("SELECT f.* FROM fix_orders f JOIN servers s ON s.id = f.server_id"
                        " WHERE (s.archived_at IS NULL OR s.archived_at = '')"
                        f" AND f.state IN ({marks}) ORDER BY f.id", want).fetchall()
    return [public(conn, r) for r in rows]


def pr_url_ok(pr_url: str, repo_url: str) -> bool:
    if not isinstance(pr_url, str) or not pr_url or len(pr_url) > PR_URL_MAX:
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in pr_url):
        return False
    try:
        u, r = urllib.parse.urlsplit(pr_url), urllib.parse.urlsplit(repo_url or "")
        if u.port is not None:
            return False
    except ValueError:
        return False
    if u.scheme != "https" or r.scheme != "https" or u.username or u.password:
        return False
    return bool(u.hostname) and u.hostname.lower() == (r.hostname or "").lower()


def report(conn: sqlite3.Connection, oid: int, body: dict, by: str, ip: str) -> dict:
    """The PR agent's report on one order: claimed, pr_open (with pr_url) or closed; returns public() of the row."""
    if not isinstance(body, dict):
        raise OrderError(400, "Body must be a JSON object.")
    row = conn.execute("SELECT * FROM fix_orders WHERE id = ?", (oid,)).fetchone()
    if row is None or _archived(conn, row["server_id"]):
        raise OrderError(404, ERR_ORDER)
    old, new = row["state"], body.get("state")
    if new not in REPORT_STATES:
        raise OrderError(400, ERR_STATE)
    repo = (projectlinks.get(conn, row["server_id"], row["project_key"]) or {}).get("repo_url") or ""
    pr_url = body.get("pr_url")
    if (new == "pr_open" or pr_url is not None) and not pr_url_ok(pr_url, repo):
        raise OrderError(400, ERR_PR)        # before the state check: a hostile pr_url is always refused as such
    if new not in NEXT.get(old, ()):
        raise OrderError(409, f"Fix order #{oid} is {old.replace('_', ' ')}; it cannot become {new.replace('_', ' ')}.")
    if "branch" in body and body["branch"] != branch_of(oid):
        raise OrderError(400, f"branch must be {branch_of(oid)}.")
    note = body.get("note")
    if note is not None:
        if not isinstance(note, str):
            raise OrderError(400, "note must be text.")
        note = projectlinks.clean_text(note)[:NOTE_MAX]
    conn.execute("UPDATE fix_orders SET state = ?, pr_url = ?, note = ?, updated_at = ? WHERE id = ?",
                 (new, pr_url if pr_url is not None else row["pr_url"], note if note is not None else row["note"],
                  db.now(), oid))
    conn.commit()
    db.audit(conn, by, ip, "fix order updated", f"#{oid} {old} -> {new}" + (f" {pr_url}" if pr_url else ""),
             server_id=row["server_id"])
    return public(conn, conn.execute("SELECT * FROM fix_orders WHERE id = ?", (oid,)).fetchone())


# ---- watcher step (Task 16): an order is done when its findings are gone ----
def item_open(conn: sqlite3.Connection, item: dict) -> bool:
    """True while the item's finding is still open; an item Sentinel cannot check (no tid) never closes by itself."""
    if not item.get("tid"):
        return True
    vulns = [v for v in (item.get("vulns") or []) if isinstance(v, str)]
    if not vulns:
        return True
    marks = ",".join("?" * len(vulns))
    return conn.execute(f"SELECT 1 FROM v_findings WHERE target_id = ? AND pkg = ? AND installed = ?"
                        f" AND vuln_id IN ({marks}) LIMIT 1",
                        (item["tid"], item.get("pkg"), item.get("installed"), *vulns)).fetchone() is not None


def sync(conn: sqlite3.Connection) -> int:
    """LIVE orders of non-archived servers whose items are all closed: pr_open -> merged, open/claimed -> closed."""
    marks = ",".join("?" * len(LIVE))
    rows = conn.execute("SELECT f.* FROM fix_orders f JOIN servers s ON s.id = f.server_id"
                        " WHERE (s.archived_at IS NULL OR s.archived_at = '')"
                        f" AND f.state IN ({marks}) ORDER BY f.id", LIVE).fetchall()
    n = 0
    for r in rows:
        try:
            items = json.loads(r["items"] or "[]")
        except ValueError:
            continue
        items = [i for i in items if isinstance(i, dict)] if isinstance(items, list) else []
        if not items or any(item_open(conn, i) for i in items):
            continue
        new = "merged" if r["state"] == "pr_open" else "closed"
        note = r["note"] or (NOTE_EARLY if new == "closed" else "")
        conn.execute("UPDATE fix_orders SET state = ?, note = ?, updated_at = ? WHERE id = ?",
                     (new, note, db.now(), r["id"]))
        conn.execute("INSERT INTO audit(ts, username, ip, action, detail, server_id) VALUES(?, ?, ?, ?, ?, ?)",
                     (db.now(), "sentinel", "-", "fix order updated",
                      f"#{r['id']} {r['state']} -> {new} (findings closed)", r["server_id"]))
        n += 1
    if n:
        conn.commit()
    return n
