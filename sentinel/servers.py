"""The servers Sentinel watches: row 1 is the local one (redwood-staging), the others send their data
through the probe. Registry: probe tokens (only the sha256 is stored), the probe's config.json, health."""
from __future__ import annotations

import datetime as dt
import functools
import hashlib
import ipaddress
import json
import re
import secrets
import sqlite3
from pathlib import Path

from .config import SUPERADMIN_EMAIL, Settings, _env
from .db import LOCAL_SERVER, audit, now as _now

RE_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")
# names a remote server's inbox/<slug>/ must never take: inbox/latest is the local run's symlink
RESERVED_SLUGS = ("latest",)
VARIANTS = ("local", "full", "lite")
BAN_METHODS = ("nginx-proxy", "nginx", "firewall", "none")
LEGACY_ACTION_KINDS = ("remove_key", "ban_ip", "unban_ip", "restart_container", "update_container")
ACTION_KINDS = LEGACY_ACTION_KINDS + ("stop_container", "start_container", "stop_project", "start_project",
                                      "rollback_container", "isolate_container", "reconnect_container",
                                      "run_recipe", "deploy_commit")       # probe 2.0 kinds (plan 06)
CODE_KINDS = ("run_recipe", "deploy_commit")    # code execution: only the admin's own config.json enables them (§19)
PROTECTED_IPS = tuple(a.strip() for a in _env("SENTINEL_PROTECTED_IPS").split(",") if a.strip())   # never banned by a probe
BLIND_SPOTS = {
    "local": [],
    "full": ["language packages inside images not scanned", "no attack detection (part 5)"],
    "lite": ["lite probe not built yet (part 3)"],
}
CONFIG_PATH = "/opt/sentinel-probe/config.json"   # where the installer and the probe read it
RELEASE = Path(__file__).resolve().parent.parent / "probe" / "sentinel-probe.py"
AUDIT_STALE = dt.timedelta(hours=3)
INVENTORY_STALE = dt.timedelta(hours=30)
POLL_STALE = dt.timedelta(minutes=5)
POLL_HOURLY_STALE = dt.timedelta(hours=2)     # probe >= 1.3 polls hourly even without actions
EDITABLE = ("name", "alias", "address", "ssh_user", "ssh_port", "note", "expected_ports", "project_roots", "ban",
            "actions", "extra_domains")
DOMAINS_MAX = 50
RE_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
NAME_MAX, ALIAS_MAX = 80, 40
RE_ALIAS = re.compile(r"^[A-Za-z0-9._ -]*$")
RE_SSH_USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")     # printed inside the install shell commands
NAME_FORBIDDEN = '<>"[]'                                  # the name goes into mail subjects "[name] ..."


class ServerError(ValueError):
    """A refused registry change; the message is shown to the admin as is."""


def local(conn: sqlite3.Connection) -> sqlite3.Row:
    return conn.execute("SELECT * FROM servers WHERE id = ?", (LOCAL_SERVER,)).fetchone()


def get(conn: sqlite3.Connection, sid: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM servers WHERE id = ?", (sid,)).fetchone()


def by_slug(conn: sqlite3.Connection, slug: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM servers WHERE slug = ?", (slug,)).fetchone()


def enabled(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Local first, then the remote ones by id. Never the shadow probe (rs-shadow): it is not a server of
    the fleet, only a second view of redwood-staging for the shadow week (owner reaches it via Servers/parity)."""
    return conn.execute("SELECT * FROM servers WHERE (enabled = 1 AND shadow_of IS NULL) OR id = ? ORDER BY id",
                        (LOCAL_SERVER,)).fetchall()


def visible(conn: sqlite3.Connection, user) -> list[sqlite3.Row]:
    """Servers a user may look at (access.visible_servers is the rule; kept here for old callers)."""
    from .access import visible_servers
    return visible_servers(conn, user)


def is_local(server) -> bool:
    """Sentinel runs on this server (redwood-staging): CrowdSec, the AI keys, no lifecycle. Not the transport
    question: see uses_probe."""
    return server is None or server["id"] == LOCAL_SERVER


def uses_probe(server) -> bool:
    """The server's data and actions travel through the probe API: every remote server, and the local one
    once `server use-probe` switched it (servers.collector = 'probe'). False for None (the local server as
    old callers pass it) and for the local server on the old collector (request files for the root agent)."""
    if server is None:
        return False
    if not is_local(server):
        return True
    return "collector" in server.keys() and server["collector"] == "probe"


def is_shadow(server) -> bool:
    """The shadow probe of the local server (rs-shadow, staging-on-probe A3): reads only, never acts."""
    return bool(server is not None and "shadow_of" in server.keys() and server["shadow_of"] is not None)


def kv_key(name: str, server) -> str:
    """kv key of per-server state: the old name for the local server, '<name>:<slug>' otherwise."""
    return name if is_local(server) else f"{name}:{server['slug']}"


def expected_ports(settings: Settings, server) -> tuple[int, ...]:
    """Public ports that are fine: SENTINEL_EXPECTED_PORTS for the local server, the server row otherwise."""
    if is_local(server):
        return tuple(settings.expected_ports)
    out = []
    for p in (server["expected_ports"] or "").replace(";", ",").replace(" ", ",").split(","):
        p = p.strip()                              # a hand-edited row may hold tabs or newlines
        if p.isascii() and p.isdigit():            # "²".isdigit() is True; int("²") raises
            out.append(int(p))
    return tuple(out)


def new_token() -> str:
    return "sp_" + secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def by_token(conn: sqlite3.Connection, token: str) -> sqlite3.Row | None:
    """The enabled server owning this probe token, or None: a remote one, or the local one only while it
    uses the probe (servers.collector = 'probe'; on the collector a stray hash opens nothing)."""
    if not token:
        return None
    return conn.execute("SELECT * FROM servers WHERE token_hash = ? AND enabled = 1"
                        " AND (id != ? OR collector = 'probe')", (token_hash(token), LOCAL_SERVER)).fetchone()


def listing(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Every server, disabled ones too, local first."""
    return conn.execute("SELECT * FROM servers ORDER BY id").fetchall()


def json_list(value) -> list:
    try:
        out = json.loads(value or "[]")
    except ValueError:
        return []
    return out if isinstance(out, list) else []


RE_IP_CHARS = re.compile(r"[0-9A-Fa-f:.]+")


def parse_domains(value: str | None) -> str:
    """Extra domains typed by hand (the probe finds the others): one per line, commas or spaces also work.
    Returns them lowercased, unique, one per line; raises ServerError on a bad one."""
    out: list[str] = []
    for d in re.split(r"[\s,;]+", (value or "").strip().lower()):
        d = d.removeprefix("https://").removeprefix("http://").rstrip("/.")
        if not d:
            continue
        if not RE_DOMAIN.match(d):
            raise ServerError(f"Domain {d[:60]!r} does not look right: e.g. shop.example.com.")
        if d not in out:
            out.append(d)
    if len(out) > DOMAINS_MAX:
        raise ServerError(f"At most {DOMAINS_MAX} extra domains.")
    return "\n".join(out)


def extra_domains(server) -> list[str]:
    v = server["extra_domains"] if server is not None and "extra_domains" in server.keys() else None
    return [d for d in (v or "").split("\n") if d]


def _address(value: str) -> str:
    """A plain IPv4/IPv6 address, normalised. No IPv6 scope id ("%eth0"): Python accepts any text there, and the
    address is printed in the install commands and sent to the probe."""
    text = (value or "").strip()
    try:
        if not RE_IP_CHARS.fullmatch(text):
            raise ValueError
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise ServerError(f"Address must be a plain IP address, not {value!r}.") from None


def split_roots(text: str) -> list[str]:
    """Project roots typed in a form: separated by newlines, commas or spaces."""
    return re.split(r"[\s,]+", (text or "").strip()) if (text or "").strip() else []


MAX_ROOTS = 16
ROOT_DENY = ("/proc", "/sys", "/dev", "/run", "/boot", "/tmp", "/var/tmp")


def root_problem(root) -> str | None:
    """Why a project root is refused (English, for the form), or None. Same rules as the probe's
    root_pattern_problem() (probe/probe.py): absolute and normalised, `*` and `?` only inside one
    component, never the first one, at most two such components, not / nor a system tree."""
    if not isinstance(root, str) or not root.startswith("/"):
        return "it must start with /"
    if len(root) > 256:
        return "at most 256 characters"
    if any(ord(c) < 32 or ord(c) == 127 for c in root):
        return "no control characters"
    if root == "/" or any(root == d or root.startswith(d + "/") for d in ROOT_DENY):
        return "not / or a system directory (/proc, /sys, /dev, /run, /boot, /tmp, /var/tmp)"
    parts = root[1:].split("/")
    if any(p in ("", ".", "..") for p in parts):
        return "no //, . or .. and no trailing /"
    if any(c in root for c in "[]{}\\") or "**" in root:
        return "only * and ? are allowed, within one level"
    wild = [i for i, p in enumerate(parts) if "*" in p or "?" in p]
    if wild and wild[0] == 0:
        return "the first level cannot be * or ?"
    if len(wild) > 2:
        return "at most two levels may have * or ?"
    return None


def _roots(values) -> list[str]:
    out = []
    for r in values or ():
        r = str(r).strip()
        if not r:
            continue
        if len(r) > 1:
            r = r.rstrip("/") or "/"          # /var/www/ is /var/www
        why = root_problem(r)
        if why:
            raise ServerError(f"Project root {r!r}: {why}.")
        if r not in out:
            out.append(r)
    if len(out) > MAX_ROOTS:
        raise ServerError(f"Project roots: at most {MAX_ROOTS} paths.")
    return out


def _name(value) -> str:
    """The display name (real hostname or main domain); empty means "use the slug"."""
    name = (value or "").strip()
    # isprintable: no control characters and no line/paragraph separators (U+0085, U+2028, U+2029), which would
    # break the mail subject "[name] ..."
    if len(name) > NAME_MAX or any(ch in name for ch in NAME_FORBIDDEN) or not name.isprintable():
        raise ServerError(f"Display name must be at most {NAME_MAX} printable characters, without < > \" [ ].")
    return name


def _alias(value) -> str:
    alias = (value or "").strip()
    if len(alias) > ALIAS_MAX or not RE_ALIAS.fullmatch(alias):
        raise ServerError(f"Alias must be at most {ALIAS_MAX} letters, digits, spaces, dots, dashes or underscores.")
    return alias


def _ssh_user(value) -> str:
    user = (value or "").strip()
    if user and not RE_SSH_USER.fullmatch(user):
        raise ServerError("SSH user must be a Linux user name: lower-case letters, digits, _ . -, "
                          "starting with a letter or _ (at most 32).")
    return user


def _ssh_port(value, required: bool = False) -> int | None:
    text = str(value).strip() if value is not None else ""
    if not text and not required:
        return None
    if isinstance(value, bool) or not (text.isascii() and text.isdigit()) or not 1 <= int(text) <= 65535:
        raise ServerError("SSH port must be a number between 1 and 65535.")
    return int(text)


def label(server) -> str:
    """How a server is named on pages and in mails: "display name · alias", or just the display name
    when there is no alias or it is the same (case-insensitive); the slug when there is no name."""
    name = (server["name"] or "").strip() or server["slug"]
    alias = (server["alias"] or "").strip() if "alias" in server.keys() else ""
    return name if not alias or alias.lower() == name.lower() else f"{name} · {alias}"


def address_labels(conn: sqlite3.Connection, server_ids: set[int] | None = None) -> dict[str, str]:
    """{address: label} of every server with an address (disabled ones included), or only of server_ids."""
    return {r["address"]: label(r) for r in conn.execute(
        "SELECT * FROM servers WHERE coalesce(address, '') != '' ORDER BY id")
        if server_ids is None or r["id"] in server_ids}


def reported_hostname(conn: sqlite3.Connection, sid: int) -> str | None:
    """The hostname the probe/collector last reported for this server, unless it is already the name."""
    server = get(conn, sid)
    if server is None:
        return None
    row = conn.execute("SELECT hostname FROM runs WHERE server_id = ? AND coalesce(trim(hostname), '') != ''"
                       " ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
    if row is None:
        return None
    hostname = row["hostname"].strip()
    return None if hostname.lower() == (server["name"] or "").strip().lower() else hostname


def _ban(value: str) -> str:
    if value not in BAN_METHODS:
        raise ServerError(f"Ban method must be one of {', '.join(BAN_METHODS)}.")
    return value


def _actions(values) -> list[str]:
    out = []
    for a in values or ():
        if a not in ACTION_KINDS:
            raise ServerError(f"Unknown action {a!r}; allowed: {', '.join(ACTION_KINDS)}.")
        if a not in out:
            out.append(a)
    return out


def _ports(value: str) -> str:
    parts = [p for p in re.split(r"[,\s;]+", (value or "").strip()) if p]
    if not all(p.isascii() and p.isdigit() and 1 <= int(p) <= 65535 for p in parts):
        raise ServerError("Expected ports must be port numbers separated by commas.")
    return ",".join(parts)


def _remote(conn: sqlite3.Connection, sid: int, what: str) -> sqlite3.Row:
    server = get(conn, sid)
    if server is None:
        raise ServerError("No such server.")
    if is_local(server):
        raise ServerError(f"The local server ({server['slug']}) cannot be {what}.")
    _not_archived(server)
    return server


ARCHIVED_TEXT = "The server is archived (read-only)."


def is_archived(server) -> bool:
    return bool(server is not None and "archived_at" in server.keys() and server["archived_at"])


def _not_archived(server) -> None:
    if is_archived(server):
        raise ServerError(ARCHIVED_TEXT)


def suggest_slug(conn: sqlite3.Connection, alias: str = "", name: str = "") -> str:
    """A free slug made from the alias (else the name): "meridian", "elmwood-ro", then "meridian-2", ... ("" if neither
    gives two usable characters)."""
    for src in (alias, name):
        base = re.sub(r"[^a-z0-9]+", "-", (src or "").strip().lower()).strip("-")[:36].strip("-")
        if len(base) < 2 or not base[0].isalnum():
            continue
        cand, n = base, 2
        while by_slug(conn, cand) is not None or cand in RESERVED_SLUGS:
            cand, n = f"{base}-{n}", n + 1
        return cand
    return ""


def add(conn: sqlite3.Connection, slug: str, name: str, address: str, ssh_port: int, variant: str = "full",
        roots=(), ban: str = "none", actions=(), note: str = "", by: str | None = "cli",
        ip: str | None = None, alias: str = "", ssh_user: str = "", update_policy: str = "manual") -> tuple[int, str]:
    """Register a remote server; returns (id, token). The token is shown once, only its hash is kept."""
    slug = (slug or "").strip()
    if not RE_SLUG.match(slug):
        raise ServerError("Slug must be 2-40 lowercase letters, digits or dashes, starting with a letter or digit.")
    if slug in RESERVED_SLUGS:
        raise ServerError(f"Slug {slug!r} is reserved.")
    if by_slug(conn, slug) is not None:
        raise ServerError(f"Slug {slug!r} is already used.")
    name = _name(name) or slug
    alias = _alias(alias) or slug
    if variant not in VARIANTS or variant == "local":
        raise ServerError("Variant must be full or lite.")
    port = _ssh_port(ssh_port, required=True)
    user = _ssh_user(ssh_user)
    if update_policy not in UPDATE_POLICIES:
        raise ServerError(f"Update policy must be one of {', '.join(UPDATE_POLICIES)}.")
    address, roots, ban, actions = _address(address), _roots(roots), _ban(ban), _actions(actions)
    token = new_token()
    cur = conn.execute(
        "INSERT INTO servers(slug, name, alias, address, ssh_user, ssh_port, variant, token_hash, note, enabled,"
        " created_at, expected_ports, project_roots, ban, actions, update_policy)"
        " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)",
        (slug, name, alias, address, user, port, variant, token_hash(token), (note or "").strip(), _now(),
         f"80,443,{port}", json.dumps(roots), ban, json.dumps(actions), update_policy))
    # the owner sees every server: if he gets every mail on the local server he gets it on the new one too
    conn.execute("INSERT OR IGNORE INTO user_scopes(user_id, server_id, scope) SELECT n.user_id, ?, '*'"
                 " FROM user_scopes n JOIN users u ON u.id = n.user_id WHERE n.server_id = ? AND n.scope = '*'"
                 " AND lower(trim(coalesce(u.email, ''))) = ?", (cur.lastrowid, LOCAL_SERVER, SUPERADMIN_EMAIL))
    conn.commit()
    audit(conn, by, ip, "server added", f"{slug} {address} ({variant})", server_id=cur.lastrowid)
    return cur.lastrowid, token


SHADOW_SLUG, SHADOW_NAME = "rs-shadow", "redwood-staging (shadow)"


def add_shadow(conn: sqlite3.Connection, settings: Settings, by: str | None = "cli",
               ip: str | None = None) -> tuple[int, str]:
    """The shadow probe of redwood-staging for the shadow week (spec §3.4): a probe installed next to the old
    collector, uploading as rs-shadow so `parity` can compare the two. It gets the local probe config
    without actions or ban, no address (the label of 11.22.33.44 stays redwood-staging), no mail scopes,
    and stays out of the fleet. Once only; returns (id, token), the token shown once."""
    if by_slug(conn, SHADOW_SLUG) is not None:
        raise ServerError(f"{SHADOW_SLUG} already exists (a new key: `server rotate {SHADOW_SLUG}`).")
    token = new_token()
    cur = conn.execute(
        "INSERT INTO servers(slug, name, alias, address, variant, token_hash, note, enabled, created_at,"
        " expected_ports, project_roots, ban, actions, update_policy, collector, shadow_of)"
        " VALUES(?, ?, ?, '', 'full', ?, ?, 1, ?, '', ?, 'none', '[]', 'manual', 'probe', ?)",
        (SHADOW_SLUG, SHADOW_NAME, SHADOW_SLUG, token_hash(token),
         "Probe next to the old collector on redwood-staging (shadow week). Reads only; never acts.", _now(),
         json.dumps(LOCAL_PROBE["project_roots"]), LOCAL_SERVER))
    conn.commit()
    audit(conn, by, ip, "server added", f"{SHADOW_SLUG} (shadow of redwood-staging)", server_id=cur.lastrowid)
    return cur.lastrowid, token


CONFIG_DIR = "probe-configs"     # under the data dir (/data in the container = <app>/data on the host)
KEY_FILE_MAX_AGE = dt.timedelta(hours=24)


def key_dir(settings: Settings) -> Path:
    """Where `server add/add-shadow/use-probe/rotate` leave the probe config.json with its new key (600 files)."""
    return Path(settings.db_path).parent / CONFIG_DIR


def prune_key_files(conn: sqlite3.Connection, settings: Settings, now: dt.datetime | None = None) -> int:
    """Delete key files older than 24 h (review R3-2): a file nobody installed, or that a hand-run command left,
    must not keep a live probe key on disk for ever. Runs in every watch round and in `sync`; audits how many and
    which files (names only: slug and time; the content is never read)."""
    folder = key_dir(settings)
    if not folder.is_dir():
        return 0
    limit = (now or dt.datetime.now(dt.timezone.utc)).timestamp() - KEY_FILE_MAX_AGE.total_seconds()
    gone = []
    for p in sorted(folder.iterdir()):
        try:
            st = p.lstat()
            if p.suffix == ".json" and not p.is_symlink() and p.is_file() and st.st_mtime < limit:
                p.unlink()
                gone.append(p.name)
        except OSError:
            continue      # removed meanwhile (the runbook's trap) or not ours: the next round tries again
    if gone:
        audit(conn, None, "", "probe key files deleted",
              f"{len(gone)} older than 24 h in data/{CONFIG_DIR}/: {', '.join(gone)}")
    return len(gone)


def request_files(settings: Settings) -> list[Path]:
    """Requests written for the root agent (sentinel-audit) that it has not processed yet."""
    d = Path(settings.host_dir) / "requests"
    return sorted(d.glob("*.json")) if d.is_dir() else []


def use_probe(conn: sqlite3.Connection, settings: Settings, sid: int, by: str | None = "cli", ip: str | None = None,
              back: bool = False) -> str | None:
    """Switch the local server (redwood-staging) from the old collector to the probe, or back (spec §3.5,
    `python -m sentinel server use-probe redwood-staging [--back]`).

    Forward: refused while the root agent still has request files to process or an approved action / key removal
    has no result yet (it would reach the probe too: run twice). The local server gets a new probe key (returned,
    shown once), all actions with the nginx-proxy ban; rs-shadow is disabled (kept, not archived: its runs stay
    for the parity report). Back (rollback): collector again, the probe key cleared (the probe's uploads are
    refused at once), every open item failed (never re-sent). Both audited."""
    server = get(conn, sid)
    if server is None:
        raise ServerError("No such server.")
    if not is_local(server):
        raise ServerError("Only the local server switches between the old collector and the probe.")
    from . import actions          # actions imports this module
    if back:
        if not uses_probe(server):      # review I1: a second --back would fail items the root agent still runs
            raise ServerError(f"{server['slug']} already uses the old collector: nothing changed.")
        conn.execute("UPDATE servers SET collector = 'collector', token_hash = NULL WHERE id = ?", (sid,))
        conn.commit()
        n = actions.cancel_open(conn, get(conn, sid), "cancelled: redwood-staging went back to the old collector;"
                                                       " check on the host whether it ran")
        audit(conn, by, ip, "server collector", f"{server['slug']}: back to the old collector"
              + (f", {n} open action(s) failed" if n else ""), server_id=sid)
        return None
    if uses_probe(server):              # review I2: a second run would kill the installed probe's key
        raise ServerError(f"{server['slug']} already uses the probe. A new probe key: python -m sentinel server"
                          f" rotate {server['slug']} > \"$SP/config.json\", then install.sh --replace-config.")
    waiting = request_files(settings)
    if waiting:
        raise ServerError(f"{len(waiting)} request file(s) in {waiting[0].parent} still wait for the root agent"
                          " (sentinel-audit): let it run first (systemctl start sentinel-audit.service).")
    if actions.open_items(conn, sid):
        raise ServerError("Approved actions or key removals of this server have no result yet: wait for them"
                          " (python -m sentinel sync picks up the root agent's results) or let them expire.")
    token = new_token()
    conn.execute("UPDATE servers SET collector = 'probe', token_hash = ?, actions = ?, ban = 'nginx-proxy'"
                 " WHERE id = ?", (token_hash(token), json.dumps(list(LEGACY_ACTION_KINDS)), sid))
    conn.commit()
    audit(conn, by, ip, "server collector", f"{server['slug']}: switched to the probe (new probe key)", server_id=sid)
    shadow = by_slug(conn, SHADOW_SLUG)
    if shadow is not None and (shadow["enabled"] or shadow["token_hash"]):
        # review I3: its key dies too (a copy left anywhere must not upload a second view of the host)
        conn.execute("UPDATE servers SET enabled = 0, token_hash = NULL WHERE id = ?", (shadow["id"],))
        conn.commit()
        audit(conn, by, ip, "server disabled", f"{SHADOW_SLUG} (redwood-staging uses the probe now; key cleared)",
              server_id=shadow["id"])
    return token


def regenerate_key(conn: sqlite3.Connection, sid: int, by: str | None, ip: str | None,
                   action: str = "probe key generated") -> str:
    """A new probe key (token) for the server; the old one stops working at once. Only its sha256 is kept.
    The local server too once it uses the probe (review I2); on the old collector it has no key."""
    server = get(conn, sid)
    if server is None or not (is_local(server) and uses_probe(server)):
        server = _remote(conn, sid, "given a probe token")
    _not_archived(server)
    token = new_token()
    conn.execute("UPDATE servers SET token_hash = ? WHERE id = ?", (token_hash(token), sid))
    conn.commit()
    audit(conn, by, ip, action, server["slug"], server_id=server["id"])
    return token


def rotate(conn: sqlite3.Connection, sid: int, by: str | None = "cli", ip: str | None = None) -> str:
    """The CLI's name for regenerate_key (`python -m sentinel server rotate`)."""
    return regenerate_key(conn, sid, by, ip, action="server token rotated")


def set_enabled(conn: sqlite3.Connection, sid: int, enabled: bool, by: str | None = "cli",
                ip: str | None = None) -> None:
    server = get(conn, sid)
    if server is None:
        raise ServerError("No such server.")
    if is_local(server):
        if enabled:
            return
        raise ServerError(f"The local server ({server['slug']}) cannot be disabled.")
    _not_archived(server)
    if enabled and is_shadow(server) and uses_probe(get(conn, server["shadow_of"])):
        # review I3: two probes on one host, and a second canary vote next to the real one
        raise ServerError(f"{server['slug']} stays disabled while {label(get(conn, server['shadow_of']))} uses the"
                          " probe (back to the shadow week: server use-probe redwood-staging --back first).")
    conn.execute("UPDATE servers SET enabled = ? WHERE id = ?", (1 if enabled else 0, sid))
    conn.commit()
    audit(conn, by, ip, "server enabled" if enabled else "server disabled", server["slug"], server_id=server["id"])


def update(conn: sqlite3.Connection, sid: int, by: str | None = "cli", ip: str | None = None, **fields) -> None:
    """Change the editable fields (EDITABLE); fields not passed stay as they are."""
    bad = set(fields) - set(EDITABLE)
    if bad:
        raise ServerError(f"Cannot change {', '.join(sorted(bad))}.")
    server = get(conn, sid)
    if server is None:
        raise ServerError("No such server.")
    _not_archived(server)
    values = {}
    for key, value in fields.items():
        if key == "name":
            values[key] = _name(value) or server["slug"]
        elif key == "alias":
            values[key] = _alias(value)
        elif key == "ssh_user":
            values[key] = _ssh_user(value)
        elif key == "ssh_port":
            values[key] = _ssh_port(value)
        elif key == "note":
            values[key] = (value or "").strip()
        elif key == "address":
            values[key] = _address(value)
        elif key == "expected_ports":
            values[key] = _ports(value)
        elif key == "extra_domains":
            values[key] = parse_domains(value) or None
        elif key == "project_roots":
            values[key] = json.dumps(_roots(value))
        elif key == "ban":
            values[key] = _ban(value)
        else:
            values[key] = json.dumps(_actions(value))
    if not values:
        return
    conn.execute(f"UPDATE servers SET {', '.join(f'{k} = ?' for k in values)} WHERE id = ?",
                 (*values.values(), sid))
    conn.commit()
    audit(conn, by, ip, "server edited", f"{server['slug']}: {', '.join(values)}", server_id=server["id"])


def set_update_policy(conn: sqlite3.Connection, sid: int, policy: str, by: str | None, ip: str | None) -> None:
    """What Sentinel offers this probe from now on (and writes into new config.json files): off or manual.
    "auto" is not settable while auto-update is disabled."""
    if policy not in UI_UPDATE_POLICIES:
        raise ServerError(f"Update policy must be one of {', '.join(UI_UPDATE_POLICIES)}.")
    server = _remote(conn, sid, "given an update policy")
    old = server["update_policy"] or "manual"
    if old == policy:
        return
    conn.execute("UPDATE servers SET update_policy = ? WHERE id = ?", (policy, sid))
    conn.commit()
    audit(conn, by, ip, "probe update policy", f"{server['slug']}: {old} → {policy}", server_id=server["id"])


def _policy(settings: Settings, server) -> str:
    """The `updates` key for a new config.json: "auto" only while auto-update is switched on in Sentinel
    (SENTINEL_PROBE_AUTO_UPDATE); until then the Redwood servers' "auto" is written as "manual"."""
    policy = server["update_policy"] or "manual"
    return "manual" if policy == "auto" and not settings.probe_auto_update else policy


# staging-on-probe A2 (spec §3.3): what the probe on redwood-staging needs to see what the old collector saw. The
# probe already reads these keys (NginxProxyBan, certs(), lynis_audit()); the paths are redwood-staging's.
LOCAL_PROBE = {
    "project_roots": ["/var/www/docker", "/var/www/utils"],
    "proxy_conf": "/var/www/utils/nginxProxy/conf", "proxy_container": "proxy-nginx-proxy",
    "cert_dirs": ["/var/www/utils/nginxProxy/certs", "/etc/letsencrypt/live", "/etc/nginx/ssl", "/etc/apache2/ssl"],
    "lynis": "/opt/lynis",
}


def probe_config(settings: Settings, server, token: str) -> dict:
    """The probe's /opt/sentinel-probe/config.json for this server. The local server (redwood-staging) gets
    LOCAL_PROBE, every action, the nginx-proxy ban and `updates: manual`: as the canary it takes a new
    release only when Alix presses Update now."""
    protected = list(PROTECTED_IPS)
    if server["address"] and server["address"] not in protected:
        protected.append(server["address"])
    cfg = {"server": server["slug"], "url": settings.base_url, "token": token,
           "project_roots": json_list(server["project_roots"]), "docker": True, "max_upload_mb": 50,
           "actions": [k for k in json_list(server["actions"]) if k not in CODE_KINDS], "protected_ips": protected, "protected_keys": [],
           "ban": server["ban"] or "none", "updates": _policy(settings, server),
           "indicators": indicator_config(settings, server),
           "logs": []}     # probe 1.5: log sources are filled in on the server only (sentinel-probe.py logs --propose)
    if is_shadow(server):           # the same host, the same view, hands off
        cfg.update({**LOCAL_PROBE, "project_roots": list(LOCAL_PROBE["project_roots"]),
                    "cert_dirs": list(LOCAL_PROBE["cert_dirs"]), "actions": [], "ban": "none",
                    "updates": "manual"})
    elif "id" in server.keys() and is_local(server):
        cfg.update({**LOCAL_PROBE, "project_roots": list(LOCAL_PROBE["project_roots"]),
                    "cert_dirs": list(LOCAL_PROBE["cert_dirs"]), "actions": list(LEGACY_ACTION_KINDS),
                    "ban": "nginx-proxy", "updates": "manual"})
    cfg.update(image_libs=bool(cfg["docker"]), image_libs_max_new=5)     # probe 1.6: app libraries in images
    cfg["backups"] = parse_backups(server["backups"] if "backups" in server.keys() else "")[0]    # probe 1.7
    return cfg


BACKUPS_MAX = 20


def parse_backups(text: str) -> tuple[list[dict], list[str]]:
    """Server settings › What we collect › Backups: one "name: /absolute/glob" (or just the glob) per line ->
    config.json "backups" [{name, glob}] and the lines refused (relative path, too long, too many)."""
    out, bad = [], []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, pattern = line.partition(":")
        if not sep or name.strip().startswith("/"):
            name, pattern = "", line
        name, pattern = name.strip()[:80], pattern.strip()
        if not pattern.startswith("/") or len(pattern) > 500 or "\0" in pattern or len(out) >= BACKUPS_MAX:
            bad.append(line[:200])
            continue
        out.append({"name": name or pattern.rstrip("/").rsplit("/", 1)[-1] or pattern, "glob": pattern})
    return out, bad


def backups_text(server) -> str:
    """The textarea of Server settings › What we collect › Backups."""
    return (server["backups"] or "") if "backups" in server.keys() else ""


def indicator_config(settings: Settings, server) -> dict:
    """config.json "indicators" (probe 1.4): the switches of the server page and the ports the network check
    expects to listen. Samples and the Magento database check only with indicators on."""
    keys = server.keys()
    on = bool(server["ind_enabled"]) if "ind_enabled" in keys else False
    return {"enabled": on, "send_samples": on and bool(server["ind_samples"]),
            "magento_db": on and bool(server["ind_magento_db"]),
            "expected_ports": sorted(set(expected_ports(settings, server)) | {_ssh_listen(server)})}


def _ssh_listen(server) -> int:
    try:
        return int(server["ssh_port"] or 22)
    except (KeyError, IndexError, TypeError, ValueError):
        return 22


@functools.lru_cache(maxsize=1)
def release_sha256() -> str | None:
    """sha256 of the probe shipped with this Sentinel, None when the file is missing."""
    try:
        return hashlib.sha256(RELEASE.read_bytes()).hexdigest()
    except OSError:
        return None


def parse_time(value) -> dt.datetime | None:
    if not value:
        return None
    try:
        t = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _stale(value, limit: dt.timedelta, now_: dt.datetime) -> bool:
    t = parse_time(value)
    return t is None or now_ - t > limit


def health(server, now: dt.datetime | None = None, latest_seq: int | None = None) -> dict:
    """What is late or out of date on a probe; all False for the local server on the old collector and for an
    archived one.

    latest_seq: the newest signed release that is not yanked (probeupdates.latest_seq); when there is one,
    a probe reporting an older release_seq (or none, i.e. probe 1.x) is outdated. Without signed releases
    the old rule applies: its sha256 differs from the probe shipped with this Sentinel.
    paused: the probe confirmed the pause; every other light is off then (nothing is expected from it).
    poll_stale: a probe that lists `commands` (>= 1.3) polls at least hourly, so 2 h without a poll is late
    (5 min when it runs actions); a 1.2 probe polls only when it runs actions (5 min)."""
    out = {"audit_stale": False, "inventory_stale": False, "outdated": False, "poll_stale": False, "paused": False}
    if not uses_probe(server) or is_archived(server):      # the local server on the old collector: no probe
        return out
    info = probe_info(server)
    if lifecycle(server, info) == "paused":
        out["paused"] = True
        return out
    now_ = now or dt.datetime.now(dt.timezone.utc)
    out["audit_stale"] = _stale(server["last_upload_at"], AUDIT_STALE, now_)
    out["inventory_stale"] = _stale(server["last_inventory_at"], INVENTORY_STALE, now_)
    if latest_seq:
        seq = info.get("release_seq")
        out["outdated"] = bool(server["probe_sha256"] or seq) and (not seq or seq < latest_seq)
    else:
        release = release_sha256()
        out["outdated"] = bool(release and server["probe_sha256"] and server["probe_sha256"] != release)
    runs_actions = bool(json_list(server["actions"]))
    if runs_actions:
        out["poll_stale"] = _stale(server["last_poll_at"], POLL_STALE, now_)
    elif "commands" in info:
        out["poll_stale"] = _stale(server["last_poll_at"], POLL_HOURLY_STALE, now_)
    return out


def probe_info(server) -> dict:
    """The probe's self-report (version, actions, ban, ...) or {}."""
    try:
        info = json.loads(server["probe_info"] or "{}")
    except ValueError:
        return {}
    return info if isinstance(info, dict) else {}


STATUS_KEYS = ("version", "actions", "ban", "update_container", "release_seq", "updates", "update", "state",
               "commands", "logs", "mode")
PROBE_STATES = ("running", "paused")
COMMANDS = ("pause", "decommission")                       # what Sentinel may ask a probe in a poll
PROBE_FEATURES = ("pause", "decommission", "set-token", "rescan",
                  "meta")   # a probe >= 1.3 lists them in `commands`
PROBE_FEATURES += ("beat",)                                # probe 2.0 live beat (plan 04)
PROBE_FEATURES += ("actions2",)                            # probe 2.0 action kinds (plan 06)
COMMANDS_MAX = 16
STATUS_MAX = 4096              # the X-Probe-Status header of a poll
READ_KINDS = ("tail", "datastore", "collect")     # probe 2.0 reads (config key `reads`), plan 05
PROBE_FEATURES += ("reads", "again")
PROBE_FEATURES += ("dict",)   # probe 2.0 plan 09: approved dictionary
STATUS_KEYS += ("reads",)
UPDATE_POLICIES = ("off", "manual", "auto")      # stored / probe config.json domain
UI_UPDATE_POLICIES = ("off", "manual")            # what the pages may set: auto-update stays off for now
UPDATE_STATES = ("downloaded", "refused", "swapped", "confirmed", "rolled_back")
MAX_RELEASE_SEQ = 10 ** 9


def _seq(value) -> int | None:
    ok = isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_RELEASE_SEQ
    return value if ok else None


def clean_update(update) -> dict | None:
    """The probe's last update step {"seq", "state", "reason", "at"}, or None when unusable."""
    if not isinstance(update, dict) or _seq(update.get("seq")) is None or update.get("state") not in UPDATE_STATES:
        return None
    reason, at = update.get("reason"), update.get("at")
    return {"seq": update["seq"], "state": update["state"],
            "reason": reason[:200] if isinstance(reason, str) else "", "at": at[:25] if isinstance(at, str) else ""}


def clean_status(status) -> dict:
    """The probe's self-report reduced to known keys and shapes (it comes from the remote server)."""
    if not isinstance(status, dict):
        return {}
    out: dict = {}
    if isinstance(status.get("version"), str):
        out["version"] = status["version"][:40]
    if isinstance(status.get("actions"), list):
        out["actions"] = [k for k in ACTION_KINDS if k in status["actions"]]
    if isinstance(ban := status.get("ban"), dict):
        method = ban.get("method")
        out["ban"] = {"method": method if method in BAN_METHODS else "none", "active": ban.get("active") is True}
    if isinstance(status.get("update_container"), str):
        out["update_container"] = status["update_container"][:200]
    if _seq(status.get("release_seq")) is not None:
        out["release_seq"] = status["release_seq"]
    if status.get("updates") in UPDATE_POLICIES:
        out["updates"] = status["updates"]
    if (update := clean_update(status.get("update"))) is not None:
        out["update"] = update
    if status.get("state") in PROBE_STATES:
        out["state"] = status["state"]
    if isinstance(cmds := status.get("commands"), list):
        known = []
        for c in cmds[:64]:
            if isinstance(c, str) and c in PROBE_FEATURES and c not in known:
                known.append(c)
        out["commands"] = known[:COMMANDS_MAX]
    if (logs := clean_logs_status(status.get("logs"))) is not None:
        out["logs"] = logs
    if status.get("mode") in ("root", "user"):      # probe 2.0: plain-user or root (absent = root, a 1.9 probe)
        out["mode"] = status["mode"]
    if isinstance(status.get("reads"), list):       # probe 2.0 reads its config allows (plan 05)
        out["reads"] = [k for k in READ_KINDS if k in status["reads"][:16]]
    return out


def clean_logs_status(logs) -> dict | None:
    """Probe >= 1.5 log shipping: {"sources", "spool_kb", "sent_kb_today": int >= 0, "error": str[:200]}."""
    if not isinstance(logs, dict):
        return None
    out: dict = {}
    for k in ("sources", "spool_kb", "sent_kb_today"):
        v = logs.get(k)
        if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 10 ** 9:
            out[k] = v
    if isinstance(logs.get("error"), str):
        out["error"] = logs["error"][:200]
    return out


def parse_status(raw: str) -> dict | None:
    """The X-Probe-Status header (compact JSON, at most 4 KB), cleaned; None when absent or unusable."""
    if not raw or len(raw) > STATUS_MAX:
        return None
    try:
        status = json.loads(raw)
    except ValueError:
        return None
    return clean_status(status) if isinstance(status, dict) else None


def record_status(conn: sqlite3.Connection, server, identity: dict | None = None, status: dict | None = None,
                  settings: Settings | None = None) -> None:
    """Store what the probe reports about itself. With its identity (an upload) also the probe version
    and sha256, the upload time, and clear the last error; the action poll passes only the status.
    Its last update step goes to the update history (probeupdates.record; settings = for the rollback mail)."""
    sets, args = [], []
    info = None
    stamp = _now()
    restarted = False
    if status is not None:
        info = clean_status(status)
        sets.append("probe_info = ?")
        args.append(json.dumps(info))
        seq = info.get("release_seq")
        if seq != probe_info(server).get("release_seq") or not _col(server, "release_since"):
            restarted = True                              # since when it runs this release (probeupdates.B16)
            sets += ["release_since = ?", "release_gap = ?"]
            args += [stamp if seq else None, "0"]
    if identity is not None:
        sets += ["probe_version = ?", "probe_sha256 = ?", "last_upload_at = ?", "last_error = NULL"]
        args += [str(identity.get("version") or "")[:40] or None, str(identity.get("sha256") or "")[:64] or None,
                 stamp]
        if not restarted and _col(server, "release_since"):
            sets.append("release_gap = ?")                # the longest wait between uploads on this release
            args.append(str(upload_gap(server, parse_time(stamp))))
        if "upload_streak_since" in server.keys():        # the shadow week: uploads on time, any release
            sets += ["upload_streak_since = ?", "upload_streak_gap = ?"]
            args += list(upload_streak(server, parse_time(stamp)))
    if sets:
        conn.execute(f"UPDATE servers SET {', '.join(sets)} WHERE id = ?", (*args, server["id"]))
        conn.commit()
    if info and "update" in info:
        from . import probeupdates      # imports this module
        probeupdates.record(conn, settings, get(conn, server["id"]), info["update"])
    if identity is not None:
        from . import indicators        # probe 1.4: a probe file that is no signed release raises an event
        indicators.check_probe_file(conn, server, identity.get("sha256"))


def upload_gap(server, now: dt.datetime) -> int:
    """release_gap after an upload at `now`: the wait since the previous upload (or since the release started,
    whichever is later) if longer than the gap stored so far (review M-2: the canary uploads on time the whole
    24 h, not just at the end)."""
    marks = [t for t in (parse_time(_col(server, "release_since")), parse_time(server["last_upload_at"])) if t]
    try:
        gap = int(_col(server, "release_gap") or 0)
    except ValueError:
        gap = 0
    if marks:
        gap = max(gap, int((now - max(marks)).total_seconds()))
    return gap


def upload_streak(server, now: dt.datetime) -> tuple[str, int | None]:
    """(upload_streak_since, upload_streak_gap) after an upload at `now`. The count restarts only when the wait
    since the previous upload is over AUDIT_STALE (3 h); a new probe release does not restart it (unlike
    release_since/release_gap, which the canary gate judges per release). Alix, batch 10."""
    since, last = parse_time(_col(server, "upload_streak_since")), parse_time(server["last_upload_at"])
    stamp = now.isoformat(timespec="seconds")
    if since is None or last is None:
        return stamp, None
    gap = int((now - last).total_seconds())
    if gap > AUDIT_STALE.total_seconds():
        return stamp, gap
    return _col(server, "upload_streak_since"), _col(server, "upload_streak_gap")


def set_error(conn: sqlite3.Connection, server, reason: str) -> None:
    conn.execute("UPDATE servers SET last_error = ? WHERE id = ?", (reason[:500], server["id"]))
    conn.commit()


# --- probe-fleet: the server lifecycle (pause, decommission, archive) ------------------------------------------

LIFECYCLE_LABELS = {
    "archived": "Archived (read-only)",
    "decommission_requested": "Decommission requested – waiting for the probe",
    "pause_requested": "Pause requested – waiting for the probe",
    "paused": "Paused",
    "resume_requested": "Resume requested – within an hour",
    "active": "Active",
}


def _col(server, name: str):
    return server[name] if name in server.keys() else None


def lifecycle(server, status: dict | None = None) -> str:
    """Where the server is in its life: what Sentinel asked (probe_command, archived_at) against what the probe
    last reported (status `state`; the stored probe_info when status is None). The local server is always active."""
    if is_local(server):
        return "active"
    if _col(server, "archived_at"):
        return "archived"
    if status is None:
        status = probe_info(server)
    command, paused = _col(server, "probe_command"), (status or {}).get("state") == "paused"
    if command == "decommission":
        return "decommission_requested"
    if command == "pause":
        return "paused" if paused else "pause_requested"
    return "resume_requested" if paused else "active"


def supports(status: dict | None, feature: str) -> bool:
    """Does the probe know this feature (pause, decommission, set-token)? From the `commands` list it reports;
    a 1.2 probe reports none, so Sentinel never sends it a command it would ignore."""
    return isinstance(status, dict) and feature in (status.get("commands") or ())


def probe_reads(server) -> tuple[str, ...]:
    """The read kinds this probe answers: its config list `reads`, only when it lists the feature word."""
    info = probe_info(server)
    if not supports(info, "reads"):
        return ()
    got = info.get("reads") if isinstance(info.get("reads"), list) else []
    return tuple(k for k in READ_KINDS if k in got)


ARCHIVE_POLL_GONE = dt.timedelta(days=7)          # no contact for this long: the probe is gone, archive without it
ARCHIVE_DECOMMISSION_WAIT = dt.timedelta(hours=2)  # decommission asked this long ago and no report: archive anyway


def request_command(conn: sqlite3.Connection, sid: int, command: str, by: str | None, ip: str | None) -> None:
    """Ask the server's probe to pause or to decommission itself (sent in its next poll, X-Probe-Command)."""
    if command not in COMMANDS:
        raise ServerError(f"Unknown probe command {command!r}.")
    server = _remote(conn, sid, f"sent the {command} command")
    current = server["probe_command"]
    if current == "decommission":
        raise ServerError("Decommission was already requested: the server is waiting for the probe's report.")
    if current == command:
        return
    conn.execute("UPDATE servers SET probe_command = ?, command_by = ?, command_at = ? WHERE id = ?",
                 (command, by, _now(), sid))
    conn.commit()
    audit(conn, by, ip, f"probe {command} requested", server["slug"], server_id=server["id"])


def clear_command(conn: sqlite3.Connection, sid: int, by: str | None, ip: str | None) -> None:
    """Resume: no command any more; the probe sees no header at its next (hourly) poll and runs again."""
    server = _remote(conn, sid, "resumed")
    if server["probe_command"] == "decommission":
        raise ServerError("A requested decommission cannot be undone.")
    conn.execute("UPDATE servers SET probe_command = NULL, command_by = ?, command_at = ? WHERE id = ?",
                 (by, _now(), sid))
    conn.commit()
    audit(conn, by, ip, "probe resume requested", server["slug"], server_id=server["id"])


def archive(conn: sqlite3.Connection, sid: int, by: str | None, report: dict | None, ip: str | None = None,
            command: str | None = None) -> None:
    """The server leaves the fleet: read-only, disabled, its probe key revoked (no token matches any more),
    no command pending; report = what the probe said when it decommissioned itself (None without a probe).
    command: archive only while that command is pending (the probe's report: "decommission"). Exactly one
    caller wins a race (the probe's report against "Archive without the probe"): the other gets ServerError
    and nothing is audited or mailed twice (review M-6)."""
    server = _remote(conn, sid, "archived")
    sql = ("UPDATE servers SET archived_at = ?, archived_by = ?, enabled = 0, token_hash = NULL,"
           " probe_command = NULL, decommission_report = ? WHERE id = ? AND archived_at IS NULL")
    args = [_now(), by, json.dumps(report) if report is not None else None, sid]
    if command is not None:
        sql += " AND probe_command = ?"
        args.append(command)
    cur = conn.execute(sql, args)
    if cur.rowcount != 1:
        conn.rollback()
        raise ServerError(ARCHIVED_TEXT if command is None else f"{label(server)}: no {command} pending.")
    from . import accessreq            # imports access, which imports this module
    closed = accessreq.cancel_for_archive(conn, sid, by)      # nobody gets a role on it any more (review M-10)
    conn.commit()
    audit(conn, by, ip, "server archived",
          server["slug"] + (f": {closed} access request(s) cancelled" if closed else ""), server_id=server["id"])


def _last_contact(server) -> dt.datetime | None:
    times = [t for t in (parse_time(server["last_poll_at"]), parse_time(server["last_upload_at"])) if t]
    return max(times) if times else None


def archive_reason(server, now: dt.datetime | None = None) -> str | None:
    """Why the owner may archive without the probe's report, or None: "waited" (decommission asked more than
    2 h ago, never answered), "gone" (no contact, poll or upload, for more than 7 days, or never) or "no_commands"
    (the probe is alive but cannot take a decommission: 1.2, or it lists no such command; review M-3: archiving
    then leaves it installed with its ban rules, so the page warns and asks for a tick)."""
    if is_local(server) or is_archived(server):
        return None
    now_ = now or dt.datetime.now(dt.timezone.utc)
    if server["probe_command"] == "decommission":
        asked = parse_time(server["command_at"])
        if asked is None or now_ - asked > ARCHIVE_DECOMMISSION_WAIT:
            return "waited"
    contact = _last_contact(server)
    if contact is None or now_ - contact > ARCHIVE_POLL_GONE:
        return "gone"
    if not supports(probe_info(server), "decommission"):
        return "no_commands"
    return None


def can_archive_without_probe(server, now: dt.datetime | None = None) -> bool:
    """The owner may archive without the probe's report (archive_reason)."""
    return archive_reason(server, now) is not None


def decommission_report(server) -> dict | None:
    """The probe's decommission report kept on an archived server ({ban_removed, detail, timers}) or None."""
    try:
        rep = json.loads(_col(server, "decommission_report") or "null")
    except ValueError:
        return None
    return rep if isinstance(rep, dict) else None
