"""Host audit (phase 2): read the JSON written by collector/sentinel-audit.py, judge it, and turn
changes since the previous audit into events (new SSH key, new sudo rule, new public port, ...).

The audit file is produced by root on the host; the app only reads it."""
from __future__ import annotations

import datetime as dt
import json
import re
import secrets
import sqlite3
from pathlib import Path
from urllib.parse import quote

from . import intel, mutes, posture, servers
from . import jobs
from .config import Settings, ip_label, label_ips, trusted_name
from .db import LOCAL_SERVER, kv_get, kv_set, now

FILE = "audit.json"
UNUSED_DAYS = 90
_cache: dict = {}         # audit path -> (stat key, data)
EPHEMERAL = (32768, 60999)      # Linux default of net.ipv4.ip_local_port_range; the probe sends the real one


def _ephemeral(data: dict) -> tuple[int, int]:
    e = data.get("ephemeral")
    if isinstance(e, (list, tuple)) and len(e) == 2 and all(isinstance(x, int) for x in e) and e[0] <= e[1]:
        return e[0], e[1]
    return EPHEMERAL


def _ts(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def age_days(s: str | None) -> float | None:
    t = _ts(s)
    return None if t is None else (dt.datetime.now(dt.timezone.utc) - t).total_seconds() / 86400


def audit_dir(settings: Settings, server=None) -> Path:
    """Where a server's audit.json lives: host_dir for the local server, host_dir/servers/<slug> otherwise."""
    if servers.is_local(server):
        return Path(settings.host_dir)
    return Path(settings.host_dir) / "servers" / server["slug"]


_kv = servers.kv_key


def _sid(server) -> int:
    return LOCAL_SERVER if server is None else server["id"]


def load(settings: Settings, server=None) -> dict | None:
    """The latest audit of a server, cached until the file changes."""
    path = audit_dir(settings, server) / FILE
    try:
        st = path.stat()
    except OSError:
        return None
    key = (st.st_mtime_ns, st.st_size)
    hit = _cache.get(str(path))
    if not hit or hit[0] != key:
        try:
            hit = _cache[str(path)] = (key, json.loads(path.read_text()))
        except (OSError, ValueError):
            return None
    return hit[1]


# ---------------------------------------------------------------- key notes and removals

def set_note(conn: sqlite3.Connection, fingerprint: str, note: str, by: str,
             server_id: int = LOCAL_SERVER) -> None:
    """The note on a key of one server (the same key elsewhere keeps its own note); empty = delete."""
    note = " ".join(note.split())[:300]
    if note:
        conn.execute("INSERT INTO server_key_notes(server_id, fingerprint, note, updated_by, updated_at)"
                     " VALUES(?, ?, ?, ?, ?) ON CONFLICT(server_id, fingerprint) DO UPDATE SET note = excluded.note,"
                     " updated_by = excluded.updated_by, updated_at = excluded.updated_at",
                     (server_id, fingerprint, note, by, now()))
    else:
        conn.execute("DELETE FROM server_key_notes WHERE server_id = ? AND fingerprint = ?", (server_id, fingerprint))
    conn.commit()


def new_request_id() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M%S-") + secrets.token_hex(4)


class TransportError(RuntimeError):
    """A request file for a server whose actions go through its probe: refused (staging-on-probe A1)."""


def write_request(settings: Settings, rid: str, payload: dict, *, server) -> None:
    """Hand a request to the root agent on the host (sentinel-audit.path starts it at once). Only for the
    local server while it is on the old collector: once a probe runs there (or on any remote server) a
    request file would be run by nobody, or by the old agent next to the probe, so it is refused."""
    if not servers.is_local(server) or servers.uses_probe(server):
        raise TransportError(f"{rid}: this server's actions go through its probe, not a request file")
    reqdir = Path(settings.host_dir) / "requests"
    reqdir.mkdir(parents=True, exist_ok=True)
    tmp = reqdir / f".{rid}.tmp"
    tmp.write_text(json.dumps(payload))
    tmp.replace(reqdir / f"{rid}.json")


def request_removal(conn: sqlite3.Connection, settings: Settings, key: dict, by: str, server=None) -> str:
    """Queue a key removal: for the root audit on this host (request file), or, on a server with a probe
    (remote, or this host after `server use-probe`), only as a pending row the probe picks up when it polls."""
    rid = new_request_id()
    if not servers.uses_probe(server):
        write_request(settings, rid, {"action": "remove_key", "user": key["user"], "fingerprint": key["fingerprint"],
                                      "requested_by": by}, server=server)
    conn.execute("INSERT INTO key_requests(id, user, fingerprint, comment, requested_by, requested_at, server_id)"
                 " VALUES(?, ?, ?, ?, ?, ?, ?)", (rid, key["user"], key["fingerprint"],
                                                  key.get("comment") or "", by, now(), _sid(server)))
    conn.commit()
    return rid


def sync_requests(conn: sqlite3.Connection, settings: Settings) -> int:
    """Pick up the results the root audit wrote; returns how many requests finished. Only this host's
    requests: a remote server's result arrives through the probe API, never through a file here."""
    resdir = Path(settings.host_dir) / "results"
    n = 0
    for path in sorted(resdir.glob("*.json")) if resdir.is_dir() else []:
        try:
            res = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        cur = conn.execute("UPDATE key_requests SET status = ?, detail = ?, done_at = ? WHERE id = ?"
                           " AND status = 'pending' AND server_id = 1", ("done" if res.get("ok") else "failed",
                                                       str(res.get("detail") or "")[:500], res.get("done_at") or now(),
                                                       path.stem))
        n += cur.rowcount
        cur = conn.execute("UPDATE actions SET status = ?, result = ?, done_at = ? WHERE id = ? AND status = 'queued'"
                           " AND server_id = 1",
                           ("done" if res.get("ok") else "failed", str(res.get("detail") or "")[:2000],
                            res.get("done_at") or now(), path.stem))
        if cur.rowcount:
            n += 1
            jobs.safe(jobs.finish_ref, conn, "action", path.stem, bool(res.get("ok")),
                      "The server ran it." if res.get("ok") else "The server did not run it.",
                      step="done" if res.get("ok") else "failed")
            add_event(conn, "action", "action_done" if res.get("ok") else "action_failed",
                      "medium" if res.get("ok") else "high",
                      f"Action {'done' if res.get('ok') else 'FAILED'}: " + (conn.execute(
                          "SELECT summary FROM actions WHERE id = ?", (path.stem,)).fetchone()[0]),
                      str(res.get("detail") or "")[:500], f"/actions/{path.stem}")
        try:
            path.unlink()
        except OSError:
            pass
    conn.commit()
    return n


def key_requests(conn: sqlite3.Connection, limit: int = 20, server_id: int = LOCAL_SERVER) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM key_requests WHERE server_id = ? ORDER BY requested_at DESC LIMIT ?",
                        (server_id, limit)).fetchall()


# ---------------------------------------------------------------- judgement

def _check(level: str, area: str, title: str, detail: str = "", href: str = "", key: str = "") -> dict:
    """key: the stable id of the check for /check/<key>; the good and the bad variant share it."""
    return {"level": level, "area": area, "title": title, "detail": detail, "href": href, "key": key}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9.]+", "-", str(text).lower()).strip("-.")[:100] or "x"


def keys(data: dict, conn: sqlite3.Connection | None = None, server_id: int = LOCAL_SERVER) -> list[dict]:
    """authorized_keys entries joined with their last use from the sshd journal."""
    used = (data.get("logins") or {}).get("by_key") or {}
    window = (data.get("logins") or {}).get("days") or UNUSED_DAYS
    known, notes, pending, bad = {}, {}, set(), {}
    if conn is not None:
        from . import badkeys
        bad = badkeys.flagged(conn)
        known = {(r["fingerprint"], r["user"]): r
                 for r in conn.execute("SELECT * FROM ssh_keys WHERE server_id = ?", (server_id,))}
        notes = {r["fingerprint"]: dict(r) for r in conn.execute("SELECT * FROM server_key_notes WHERE server_id = ?",
                                                                  (server_id,))}
        pending = {(r["fingerprint"], r["user"]) for r in
                   conn.execute("SELECT fingerprint, user FROM key_requests WHERE status = 'pending' AND server_id = ?",
                                (server_id,))}
    out = []
    for k in data.get("ssh_keys") or []:
        k = dict(k)
        u = used.get(k.get("fingerprint") or "")
        row = known.get((k.get("fingerprint"), k.get("user")))
        k["last_used"] = (u or {}).get("last") or (row["last_used"] if row else None)
        k["last_ip"] = (u or {}).get("last_ip") or (row["last_ip"] if row else None)
        k["uses"] = (u or {}).get("count", 0)
        k["ips"] = (u or {}).get("ips", [])
        k["first_seen"] = row["first_seen"] if row else None
        k["note"] = notes.get(k.get("fingerprint") or "")
        k["pending"] = (k.get("fingerprint"), k.get("user")) in pending
        flags = []
        if k.get("problem"):
            flags.append(("bad", k["problem"]))
        if k.get("fingerprint") in bad:
            flags.append(("bad", "compromised key (published: badkeys)"))
        if (k.get("type") or "").upper() in ("DSA", "SSH-DSS"):
            flags.append(("bad", "DSA key (broken)"))
        elif (k.get("type") or "").upper() == "RSA" and (k.get("bits") or 0) < 3072:
            flags.append(("warn", f"RSA {k.get('bits')} bits"))
        added = age_days(k["first_seen"] or k.get("mtime"))
        if k.get("fingerprint") and data.get("as_root") and not k["last_used"] and (added is None or added > 7):
            flags.append(("warn", f"not used in {window} days"))
        if not (k.get("comment") or "").strip() and not k["note"] and k.get("fingerprint"):
            flags.append(("warn", "no comment: whose key is it?"))
        if k.get("user") == "root" and not k.get("restricted"):
            flags.append(("warn", "root key without from=/command="))
        k["flags"] = flags
        k["level"] = "bad" if any(f[0] == "bad" for f in flags) else "warn" if flags else "good"
        out.append(k)
    return sorted(out, key=lambda k: (k.get("user") != "root", k.get("user") or "", k.get("last_used") or ""))


def writable_by_others(entry: dict, docker_members=()) -> str:
    """Why a file (compose file, Dockerfile) can be changed by someone who is not already root-equivalent,
    or "" when it cannot. The one rule shared by the dashboard check and the root agent:
    world-writable, or group-writable by a group with members outside root and the docker group
    (whose members are root anyway). A group-writable file with unknown members counts as writable."""
    try:
        mode = int(str(entry.get("mode") or "0"), 8)
    except ValueError:
        return ""
    if mode & 0o002 or entry.get("world_writable"):
        return "world-writable"
    group = entry.get("group") or ""
    if not mode & 0o020 or group in ("root", "docker"):
        return ""
    members = entry.get("group_members")
    if members is None:
        return f"writable by group {group or '?'}"
    others = sorted(set(members) - {"root"} - set(docker_members))
    return f"writable by group {group} ({', '.join(others)})" if others else ""


def checks(data: dict | None, settings: Settings, server=None) -> list[dict]:
    probe = servers.uses_probe(server)          # who writes the audit: the probe, or sentinel-audit (old collector)
    if not data:
        return [_check("warn", "audit", "No host audit yet",
                       "The probe uploads it every hour: check sentinel-probe.timer on the server." if probe else
                       "Install sentinel-audit.timer on the host (see README, phase 2).", key="audit-missing")]
    out: list[dict] = []
    age = age_days(data.get("collected_at")) or 0
    if age > 3 / 24:
        out.append(_check("warn", "audit", f"Host audit is {age * 24:.0f} h old",
                          "sentinel-probe.timer should upload every hour." if probe else
                          "sentinel-audit.timer should run every hour.", key="audit-age"))
    if not data.get("as_root"):
        out.append(_check("warn", "audit", "Audit ran without root",
                          "Other users' keys, sshd logins, fail2ban and sudoers are missing.", key="audit-root"))

    sshd = data.get("sshd") or {}
    if sshd:
        if sshd.get("passwordauthentication") == "yes":
            out.append(_check("bad", "ssh", "SSH accepts passwords", "PasswordAuthentication yes", "/access", key="ssh-passwords"))
        else:
            out.append(_check("good", "ssh", "SSH: keys only", "PasswordAuthentication no", "/access", key="ssh-passwords"))
        root = sshd.get("permitrootlogin", "")
        if root == "yes":
            out.append(_check("bad", "ssh", "Root can log in over SSH with a password", "PermitRootLogin yes", "/access", key="ssh-root-login"))
        elif root not in ("no", ""):
            out.append(_check("warn", "ssh", "Root can log in over SSH with a key", f"PermitRootLogin {root}", "/access", key="ssh-root-login"))
        if sshd.get("permitemptypasswords") == "yes":
            out.append(_check("bad", "ssh", "Empty passwords allowed", "PermitEmptyPasswords yes", "/access", key="ssh-empty-passwords"))
        if sshd.get("allowusers") or sshd.get("allowgroups"):
            out.append(_check("good", "ssh", "SSH restricted to " + (sshd.get("allowusers") or sshd.get("allowgroups")),
                              "", "/access", key="ssh-allow"))
        if sshd.get("x11forwarding") == "yes":
            out.append(_check("warn", "ssh", "X11 forwarding on", "X11Forwarding yes", "/access", key="ssh-x11"))
        for m in sshd.get("match") or []:
            st = m.get("settings") or {}
            what = [x for x, k in (("passwords", "passwordauthentication"), ("root login", "permitrootlogin"))
                    if st.get(k, "no") not in ("no", "prohibit-password", "without-password", "forced-commands-only")]
            if what:
                out.append(_check("warn", "ssh", f"SSH {' + '.join(what)} allowed for Match {label_ips(settings, m.get('match', ''))}",
                                  ", ".join(f"{k} {v}" for k, v in st.items()) + f" ({m.get('file', '')})",
                                  "/access", key="ssh-match-" + _slug(m.get("match", ""))))
        try:
            if int(sshd.get("maxauthtries", "6")) > 4:
                out.append(_check("warn", "ssh", f"MaxAuthTries {sshd.get('maxauthtries', '6')}", "3–4 is enough", "/access", key="ssh-maxauthtries"))
        except ValueError:
            pass

    ks = keys(data, server_id=_sid(server))
    bad = [k for k in ks if k["level"] == "bad"]
    unused = [k for k in ks if any("not used" in f[1] for f in k["flags"])]
    if bad:
        out.append(_check("bad", "keys", f"{len(bad)} SSH key problem(s)",
                          "; ".join(f"{k['user']}: {k['flags'][0][1]}" for k in bad[:3]), "/access", key="keys-problems"))
    if unused:
        out.append(_check("warn", "keys", f"{len(unused)} SSH key(s) unused for {UNUSED_DAYS} days",
                          ", ".join((k.get("comment") or k.get("fingerprint") or "?")[:40] for k in unused[:4]),
                          "/access", key="keys-unused"))
    for u in data.get("users") or []:
        if u.get("uid") == 0 and u.get("name") != "root":
            out.append(_check("bad", "users", f"Second root account: {u['name']}", "uid 0", "/access", key="users-uid0-" + _slug(u["name"])))

    sudo = data.get("sudo") or {}
    nopw = [r for r in sudo.get("rules") or [] if r.get("nopasswd")]
    if nopw:
        out.append(_check("warn", "sudo", f"{len(nopw)} sudo rule(s) without password",
                          "; ".join(r["rule"] for r in nopw[:3]), "/access", key="sudo-nopasswd"))
    docker = (sudo.get("groups") or {}).get("docker") or []
    if docker:
        out.append(_check("warn", "sudo", "docker group = root", "members: " + ", ".join(docker), "/access", key="sudo-docker"))

    f2b = data.get("fail2ban")
    if data.get("as_root"):
        if not f2b or not f2b.get("jails"):
            out.append(_check("warn", "ssh", "fail2ban not running", "", "/access", key="ssh-fail2ban"))
        else:
            banned = sum(j["banned_now"] for j in f2b["jails"])
            out.append(_check("good", "ssh", f"fail2ban active ({len(f2b['jails'])} jails, {banned} banned now)",
                              "", "/access", key="ssh-fail2ban"))

    expected = servers.expected_ports(settings, server)
    unexpected = [l for l in data.get("listeners") or []
                  if l["public"] and l["port"] not in expected]
    if unexpected:
        out.append(_check("bad", "ports", f"{len(unexpected)} unexpected public port(s)",
                          ", ".join(f"{l['proto']}/{l['port']} {l.get('process') or ''}".strip()
                                    for l in unexpected[:6]), "/host", key="ports-public"))
    else:
        out.append(_check("good", "ports", "Only expected ports are public",
                          ", ".join(map(str, expected)), "/host", key="ports-public"))
    fw = data.get("firewall") or {}
    if data.get("as_root") and not ("Status: active" in (fw.get("ufw") or "")
                                    or fw.get("iptables_input_policy") == "DROP"
                                    or fw.get("nft_input_policy") == "drop"):
        out.append(_check("warn", "ports", "No default-deny host firewall",
                          "Docker-published ports bypass ufw anyway; the hosting firewall may cover this.", "/host", key="ports-firewall"))

    up = data.get("updates") or {}
    if up.get("security"):
        out.append(_check("warn", "updates", f"{up['security']} security update(s) pending",
                          ", ".join(p["name"] for p in up["packages"] if p["security"])[:200], "/host", key="updates-security"))
    elif up and up.get("security") is not None:
        out.append(_check("good", "updates", "No pending security updates",
                          f"{len(up.get('packages') or [])} other update(s)", "/host", key="updates-security"))
    elif up and "security" in up:                   # None: the probe could not check (no apt, apt failed)
        out.append(_check("warn", "updates", "Security updates not checked",
                          "the probe could not run the update check on this host", "/host", key="updates-security"))
    lists_age = age_days(up.get("lists_updated"))
    if lists_age is not None and lists_age > 2:
        out.append(_check("warn", "updates", f"Package lists {lists_age:.0f} days old", "apt update not running?", "/host", key="updates-lists"))
    if up.get("reboot_required"):
        out.append(_check("warn", "updates", "Reboot required", " ".join(up.get("reboot_pkgs") or [])[:200], "/host", key="updates-reboot"))

    soon = [c for c in data.get("certs") or [] if c["days_left"] < 21]
    for c in soon:
        out.append(_check("bad" if c["days_left"] < 10 else "warn", "certs",
                          f"Certificate {c['cn']} expires in {c['days_left']} days", c["expires"][:10], "/host", key="certs-" + _slug(c["cn"])))
    if data.get("certs") and not soon:
        out.append(_check("good", "certs", f"{len(data['certs'])} certificates valid ≥ 21 days", "", "/host", key="certs-all"))

    loose = [(f, why) for f in data.get("compose_files") or []
             if (why := writable_by_others(f, docker))]
    if loose:
        out.append(_check("warn", "docker", f"{len(loose)} compose file(s)/Dockerfile(s) writable by others",
                          "; ".join(f"{f.get('path')} {why} (owner {f.get('owner') or '?'})" for f, why in loose[:4]),
                          "/host", key="docker-writable"))

    ly = data.get("lynis")
    if ly and ly.get("hardening_index"):
        lvl = "good" if ly["hardening_index"] >= 75 else "warn"
        out.append(_check(lvl, "lynis", f"Lynis hardening index {ly['hardening_index']}",
                          f"{len(ly.get('warnings') or [])} warnings, {len(ly.get('suggestions') or [])} suggestions",
                          "/host", key="lynis-index"))
    for level, area, title, detail, key in posture.checks(posture.controls(data, settings, server)):
        out.append(_check(level, area, title, detail, "/host", key=key))
    order = {"bad": 0, "warn": 1, "good": 2}
    # a key that two checks share is ambiguous: no link (a 404 beats showing the wrong check)
    count: dict[str, int] = {}
    for c in out:
        count[c["key"]] = count.get(c["key"], 0) + 1
    for c in out:
        if not c["key"] or count[c["key"]] > 1:
            c["key"] = ""
    return mutes.mark_checks(settings, _sid(server), sorted(out, key=lambda c: order[c["level"]]))


# ---------------------------------------------------------------- check detail (/check/<key>)
# what each area of checks looks at, in plain words; the evidence comes from the same audit
CHECK_AREAS = {
    "audit": ("Host audit", "Whether sentinel-audit ran recently (every hour) and as root, so every other check has data."),
    "ssh": ("SSH server", "The effective sshd settings (sshd -T, incl. Match blocks): passwords, root login, "
                          "MaxAuthTries, X11 forwarding, AllowUsers/AllowGroups; and whether fail2ban is running."),
    "keys": ("SSH keys", "Every authorized_keys entry: broken or weak key types, keys without a comment or note, "
                         f"root keys without from=/command=, keys not used for {UNUSED_DAYS} days (sshd journal)."),
    "users": ("Accounts", "Local accounts from /etc/passwd: a second account with uid 0 is a second root."),
    "sudo": ("Privileges", "sudoers rules without a password (NOPASSWD) and members of the docker group, "
                           "which is root-equivalent."),
    "ports": ("Listening ports", "Sockets listening on a public address compared with the server's expected ports, "
                                 "and whether a default-deny host firewall is active."),
    "updates": ("Package updates", "Pending apt updates (security ones first), how old the package lists are "
                                   "and whether a reboot is required."),
    "certs": ("Certificates", "TLS certificates of the sites on this server and how many days they have left."),
    "docker": ("Docker files", "docker-compose files and Dockerfiles that someone other than root or the docker "
                               "group could change (and so run code as root)."),
    "lynis": ("Lynis", "The Lynis hardening index and its warnings and suggestions."),
    "containers": ("Container settings", "Running containers (docker inspect): privileged, host network, docker "
                                         "socket mounted, database ports published on every address, running as "
                                         "root, no restart policy, images on :latest, no memory limit."),
    "magento": ("Magento hardening", "Each shop's app/etc: deploy mode, admin on the default /admin path, env.php "
                                     "readable by everyone, admin 2FA module disabled, directories writable by "
                                     "everyone. The admin path itself never leaves the server."),
    "composer": ("Composer settings", "Each project's composer.json, auth.json and composer.lock: repositories over "
                                      "plain http, secure-http turned off, every plugin allowed, auth.json readable "
                                      "by everyone, abandoned packages and package vendors new this week. Only "
                                      "repository hosts and package names leave the server."),
    "secrets": ("Secrets in project files", "Keys, tokens and passwords in the project folders (vendor, "
                                            "node_modules and app/etc/env.php skipped), passwords written in "
                                            "docker-compose files, .env files readable by everyone. Only rule, file "
                                            "and line leave the server, never the value."),
}
# event kinds that record a change in an area (the "when did it change" list)
CHECK_EVENTS = {"ssh": ("root_login", "login_new_ip"), "keys": ("ssh_key_added", "ssh_key_removed"),
                "users": ("user_added",), "sudo": ("sudo_added",), "ports": ("port_opened",),
                "certs": ("cert_expiring",), "updates": ("security_updates",)}


def check_evidence(data: dict | None, area: str, settings: Settings, server=None) -> list[tuple[str, str]]:
    """(label, value) rows: what the latest audit collected for one area of checks."""
    d = data or {}
    rows: list[tuple[str, str]] = []
    if area == "audit":
        rows = [("Collected at", str(d.get("collected_at") or "–")), ("Ran as root", "yes" if d.get("as_root") else "no"),
                ("Host", str(d.get("hostname") or "–"))]
    elif area == "ssh":
        for k, v in sorted((d.get("sshd") or {}).items()):
            if k != "match":
                rows.append((k, str(v)))
        for m in (d.get("sshd") or {}).get("match") or []:
            rows.append((f"Match {label_ips(settings, m.get('match', ''))}",
                         ", ".join(f"{k} {v}" for k, v in (m.get("settings") or {}).items())))
        for j in ((d.get("fail2ban") or {}).get("jails")) or []:
            rows.append((f"fail2ban jail {j.get('jail', '?')}", f"{j.get('banned_now', 0)} banned now"))
    elif area == "keys":
        for k in keys(d, server_id=_sid(server)):
            rows.append((f"{k.get('user', '?')}: {(k.get('comment') or k.get('fingerprint') or '?')[:60]}",
                         "; ".join(f[1] for f in k["flags"]) or "ok"))
    elif area == "users":
        rows = [(u.get("name", "?"), f"uid {u.get('uid')}") for u in d.get("users") or [] if u.get("uid") == 0]
    elif area == "sudo":
        s = d.get("sudo") or {}
        rows = [("rule", r.get("rule", "") + (" (NOPASSWD)" if r.get("nopasswd") else "")) for r in s.get("rules") or []]
        rows += [(f"group {g}", ", ".join(m) or "–") for g, m in sorted((s.get("groups") or {}).items())]
    elif area == "ports":
        expected = servers.expected_ports(settings, server)
        rows = [(f"{l.get('proto', 'tcp')}/{l.get('port')}", f"{l.get('addr', '')} {l.get('process') or ''}".strip()
                 + ("" if l.get("port") in expected else " · not expected"))
                for l in d.get("listeners") or [] if l.get("public")]
        fw = d.get("firewall") or {}
        rows += [(f"firewall {k}", str(v)[:120]) for k, v in sorted(fw.items()) if v]
    elif area == "updates":
        up = d.get("updates") or {}
        rows = [("Package lists updated", str(up.get("lists_updated") or "–")),
                ("Reboot required", {True: "yes", None: "unknown"}.get(up.get("reboot_required", False), "no"))]
        rows += [(p.get("name", "?"), f"{p.get('installed') or '?'} → {p.get('candidate') or '?'}"
                  + (" · security" if p.get("security") else ""))
                 for p in sorted(up.get("packages") or [], key=lambda p: not p.get("security"))]
    elif area == "certs":
        rows = [(c["cn"], f"expires {str(c.get('expires', ''))[:10]}, {c['days_left']} days left")
                for c in sorted(d.get("certs") or [], key=lambda c: c["days_left"])]
    elif area == "docker":
        rows = [(f.get("path", "?"), f"mode {f.get('mode', '?')}, owner {f.get('owner') or '?'}, group {f.get('group') or '?'}")
                for f in d.get("compose_files") or []]
    elif area == "lynis":
        ly = d.get("lynis") or {}
        rows = [("Hardening index", str(ly.get("hardening_index", "–"))), ("Ran", str(ly.get("ran") or "–"))]
        rows += [(f"warning {w.get('id', '')}" if isinstance(w, dict) else "warning",
                  str(w.get("text") if isinstance(w, dict) else w)) for w in ly.get("warnings") or []]
    elif area in posture.CHECK_AREA.values():
        rows = posture.evidence(d, area)
    return rows[:200]


def summary(data: dict | None, settings: Settings, server=None) -> dict:
    cs = checks(data, settings, server)
    controls = posture.controls(data, settings, server)
    lg = (data or {}).get("logins") or {}
    live = [c for c in cs if not c.get("muted")]          # a muted check (sentinel/mutes.py) leaves the counts
    return {"data": data, "checks": cs, "bad": sum(c["level"] == "bad" for c in live),
            "warn": sum(c["level"] == "warn" for c in live), "good": sum(c["level"] == "good" for c in cs),
            "muted": sum(1 for c in cs if c.get("muted") and c["level"] != "good"),
            "failed_24h": (lg.get("failed") or {}).get("total_24h", 0),
            "security_updates": ((data or {}).get("updates") or {}).get("security", 0),
            "keys": len([k for k in (data or {}).get("ssh_keys") or [] if k.get("fingerprint")]),
            "hardening": posture.score(controls), "controls": posture.grouped(controls)}


# ---------------------------------------------------------------- changes -> events

def vhost_scope(conn: sqlite3.Connection, server_id: int = LOCAL_SERVER) -> dict[str, str]:
    """public host name -> area key, from the containers' VIRTUAL_HOST (of one server)."""
    from .insights import snapshot   # local import: insights is heavy and not needed otherwise
    return {h: a["key"] for a in snapshot(conn, server_id).areas for h in a.get("vhosts") or []}


def add_event(conn: sqlite3.Connection, source: str, kind: str, severity: str, title: str,
              detail: str = "", ref: str = "", ts: str | None = None, scope: str = "server",
              server_id: int = LOCAL_SERVER) -> None:
    """scope: who gets mailed — 'server' (host, SSH, attacks outside a project) or area keys, comma separated."""
    conn.execute("INSERT INTO events(ts, source, kind, severity, title, detail, ref, scope, server_id)"
                 " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (ts or now(), source, kind, severity, title[:300], detail[:2000], ref[:300], scope or "server",
                  server_id))


def root_login(conn: sqlite3.Connection, settings: Settings, a: dict, owners: dict[str, str]) -> tuple[str, str]:
    """(severity, title) of an accepted root login (the SSH hardening check says that root login should be off).
    From a trusted network a known person's key is recorded, not mailed; a password or a key nobody owns is
    worth a look. From anywhere else a known person's key is worth a look, a password or an unknown key is
    urgent."""
    where = f"Root logged in over SSH from {ip_label(settings, a['ip'])}"
    trusted = bool(trusted_name(settings, a["ip"]))
    if a.get("method") != "publickey":
        return ("medium" if trusted else "high"), where + " with a password"
    who = owners.get(a.get("fingerprint") or "")
    if who:
        return ("low" if trusted else "medium"), f"{where} with {who}'s key"
    return ("medium" if trusted else "high"), where + " with an unknown key"


def ingest(conn: sqlite3.Connection, data: dict, settings: Settings, server=None) -> int:
    """Compare this audit with the previous one of the same server; record events. Returns the number
    of new events. The first audit only sets the baseline."""
    sid = _sid(server)
    stamp = data.get("collected_at") or ""
    if data.get("deploys"):              # deploy markers may come with the audit too (sentinel/deploys.py)
        from . import deploys
        deploys.record(conn, sid, data["deploys"])
    if kv_get(conn, _kv("host_audit_at", server)) == stamp:
        return 0
    prev = json.loads(kv_get(conn, _kv("host_state", server)) or "null")
    # the first audit, or the first one with root after partial ones, only records a baseline
    first = prev is None or (bool(data.get("as_root")) and not prev.get("as_root"))
    prev = prev or {}
    events: list[tuple] = []

    def ev(kind, severity, title, detail="", ref="", scope="server"):
        if not first:
            events.append((kind, severity, title, detail, ref, None, scope))

    ts = now()
    # SSH keys
    seen = set()
    for k in data.get("ssh_keys") or []:
        fp = k.get("fingerprint")
        if not fp:
            continue
        seen.add((fp, k["user"]))
        row = conn.execute("SELECT * FROM ssh_keys WHERE server_id = ? AND fingerprint = ? AND user = ?",
                           (sid, fp, k["user"])).fetchone()
        if row is None or row["removed_at"]:
            sev = "high" if k["user"] == "root" else "medium"
            ev("ssh_key_added", sev, f"New SSH key for {k['user']}: {k.get('comment') or fp}",
               f"{k.get('type')} {k.get('bits') or ''} {fp} in {k.get('file')}", f"/access/key?fp={quote(fp, safe='')}")
            conn.execute("INSERT INTO ssh_keys(server_id, fingerprint, user, first_seen) VALUES(?, ?, ?, ?)"
                         " ON CONFLICT(server_id, fingerprint, user) DO UPDATE SET removed_at = NULL, first_seen = excluded.first_seen",
                         (sid, fp, k["user"], k.get("mtime") if first else ts))
        conn.execute("UPDATE ssh_keys SET file = ?, type = ?, bits = ?, comment = ?, options = ?, last_present = ?"
                     " WHERE server_id = ? AND fingerprint = ? AND user = ?",
                     (k.get("file"), k.get("type"), k.get("bits"), k.get("comment"), k.get("options"), ts,
                      sid, fp, k["user"]))
    if data.get("as_root") or not first:
        for r in conn.execute("SELECT * FROM ssh_keys WHERE server_id = ? AND removed_at IS NULL", (sid,)).fetchall():
            if (r["fingerprint"], r["user"]) not in seen and (data.get("as_root") or r["user"] == "dev"):
                conn.execute("UPDATE ssh_keys SET removed_at = ? WHERE server_id = ? AND fingerprint = ? AND user = ?",
                             (ts, sid, r["fingerprint"], r["user"]))
                ev("ssh_key_removed", "low", f"SSH key removed for {r['user']}: {r['comment'] or r['fingerprint']}",
                   r["fingerprint"], f"/access/key?fp={quote(r['fingerprint'], safe='')}")
    for fp, u in ((data.get("logins") or {}).get("by_key") or {}).items():
        conn.execute("UPDATE ssh_keys SET last_used = ?, last_ip = ? WHERE server_id = ? AND fingerprint = ?"
                     " AND (last_used IS NULL OR last_used < ?)", (u["last"], u.get("last_ip"), sid, fp, u["last"]))

    # logins from an IP never seen before for that user, and any root login
    intel_events: list[tuple] = []
    known_ips: dict = prev.get("login_ips") or {}
    last_seen_login = prev.get("last_login_ts") or ""
    newest = last_seen_login
    from . import keyowners            # local: keyowners reads tables hostaudit fills
    owners = keyowners.owners(conn)
    for a in (data.get("logins") or {}).get("accepted") or []:
        ips = known_ips.setdefault(a["user"], [])
        if a["ts"] > last_seen_login:
            if a["user"] == "root":
                sev, title = root_login(conn, settings, a, owners)
                ev("root_login", sev, title, f"{a['method']} {a.get('fingerprint') or ''} at {a['ts']}".strip(),
                   f"/ip/{quote(a['ip'], safe='')}")
            elif a["ip"] not in ips:
                ev("login_new_ip", "medium", f"{a['user']} logged in from a new IP {ip_label(settings, a['ip'])}",
                   f"{a['method']} {a.get('fingerprint') or ''} at {a['ts']}", f"/ip/{quote(a['ip'], safe='')}")
        if a["ip"] not in ips:
            ips.append(a["ip"])
            del ips[:-50]
        newest = max(newest, a["ts"])
        # a login from a listed IP (Tor, IPsum, DROP, ...): the baseline is left to the next retro match
        hits = intel.observe(conn, sid, a["ip"], "ssh-login", a["ts"], report=not first and a["ts"] > last_seen_login)
        if hits:
            intel_events.append(("intel_ssh_login", "high",
                                 f"{a['user']} logged in over SSH from {a['ip']}, listed as {intel.labels_of(hits)}",
                                 f"{a['method']} at {a['ts']}: {a['ip']} " + "; ".join(h.says() for h in hits),
                                 f"/ip/{quote(a['ip'], safe='')}"))
    day = ts[:10] + "T00:00:00+00:00"           # failed logins: a 7-day top list, counted once a day
    for row in ((data.get("logins") or {}).get("failed") or {}).get("top_ips_7d") or []:
        if row and row[0]:
            intel.observe(conn, sid, row[0], "failed", day)

    # users, sudo, public ports
    users = sorted(u["name"] for u in data.get("users") or [] if u.get("login_shell"))
    for u in sorted(set(users) - set(prev.get("users") or users)):
        ev("user_added", "high", f"New login user {u}", "", "/access")
    rules = sorted(r["rule"] for r in (data.get("sudo") or {}).get("rules") or [] if r.get("rule"))
    if data.get("as_root"):
        for r in sorted(set(rules) - set(prev.get("sudo") or rules)):
            ev("sudo_added", "high", "New sudo rule", r, "/access")
    lst = [l for l in data.get("listeners") or [] if l["public"]]
    public = sorted({f"{l['proto']}/{l['port']}" for l in lst})
    procs = {f"{l['proto']}/{l['port']}": str(l.get("process") or "") for l in lst}
    expected = servers.expected_ports(settings, server)
    lo, hi = _ephemeral(data)

    def random_udp(p: str) -> bool:     # a program that sends UDP gets such a port from the kernel, and it moves
        proto, port = p.split("/")[0], int(p.split("/")[1])
        return proto == "udp" and lo <= port <= hi and port not in expected

    # a random UDP port is known by its process, not by its port number
    udp_ports: dict[str, list[str]] = {}
    for p in public:
        if random_udp(p):
            udp_ports.setdefault(f"udp/ephemeral ({procs[p]})", []).append(p)
    udp_keys = sorted(udp_ports)
    seen = prev.get("ephemeral_udp")
    seen = udp_keys if seen is None else seen       # an older state (or the first audit) has seen them all
    pending = sorted(set(udp_keys) - set(seen))     # new: told only if it is still there one audit later
    for k in sorted(set(prev.get("pending_ports") or []) & set(udp_keys)):
        proc = k[len("udp/ephemeral ("):-1]
        ev("port_opened", "medium", f"New UDP socket on a random high port ({proc or 'unknown process'})",
           f"{', '.join(udp_ports[k])} (ephemeral range {lo}-{hi}), still open one audit later", "/host")

    new_bad = False
    for p in sorted(set(public) - set(prev.get("public") or public)):
        if random_udp(p):
            continue
        port = int(p.split("/")[1])
        new_bad = new_bad or port not in expected
        ev("port_opened", "medium" if port in expected else "high",
           f"New public listener {p}" + (f" ({procs[p]})" if procs[p] else ""), "", "/host")

    # certificates close to expiry: once per certificate per week
    warned: dict = prev.get("cert_warned") or {}
    for c in data.get("certs") or []:
        last = warned.get(c["cn"])
        if c["days_left"] < 14 and (not last or (age_days(last) or 99) >= 7):
            ev("cert_expiring", "high" if c["days_left"] < 7 else "medium",
               f"Certificate {c['cn']} expires in {c['days_left']} days", c["expires"], "/host",
               vhost_scope(conn, sid).get(c["cn"], "server"))
            warned[c["cn"]] = ts

    sec = ((data.get("updates") or {}).get("security")) or 0
    if sec and not prev.get("security_updates"):
        ev("security_updates", "low", f"{sec} security update(s) available",
           ", ".join(p["name"] for p in data["updates"]["packages"] if p["security"])[:500], "/host")

    # protections and health (probe 1.7): its own state, its own baseline
    from . import health          # local: health -> indicators -> hostaudit
    from . import live
    events += live.filter_health(conn, server, health.ingest(conn, data, server, sid, stamp or ts))

    for e in events:
        add_event(conn, "host", *e, server_id=sid)
    for e in intel_events:
        add_event(conn, "intel", *e, server_id=sid)
    from . import badkeys        # known-compromised keys: alerts on the first audit too (no baseline)
    n_bad = badkeys.check(conn)
    kv_set(conn, _kv("host_state", server), json.dumps({
        "users": users, "sudo": rules if data.get("as_root") else prev.get("sudo") or [], "public": public,
        "login_ips": known_ips, "last_login_ts": newest, "cert_warned": warned, "security_updates": sec,
        "as_root": bool(data.get("as_root")), "ephemeral_udp": udp_keys,
        "pending_ports": pending}))
    kv_set(conn, _kv("host_audit_at", server), stamp)
    conn.commit()
    if new_bad:                                 # C1: the AI text about the new port is written now
        from . import aiuses
        aiuses.on_ports_changed(conn, settings, server if server is not None else servers.local(conn))
    return len(events) + len(intel_events) + n_bad
