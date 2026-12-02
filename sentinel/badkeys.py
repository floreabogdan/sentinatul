"""Known-compromised SSH keys: our authorized_keys fingerprints against the badkeys blocklist.

The list (sentinel/vendor/badkeys-ssh.txt.gz) holds the first 16 characters of the OpenSSH SHA256 fingerprint
of every key in the repositories the badkeys blocklist is built from (badkeys MIT, (c) Hanno Böck; keypairvuln
CC0; the other key collections of github.com/badkeys and SecurityFail/kompromat) — private keys published in
firmware, packages, git repositories, documentation, test vectors. Built by tools/badkeys_ssh.py, refreshed by
hand about once a quarter. Nothing leaves Sentinel: the match is local.

A key on the list opens the server to anyone who has read that repository: a critical event per server and
account, and a red "compromised key" flag on the Access key list and the key page. Never removes the key.
"""
from __future__ import annotations

import gzip
import sqlite3
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from .db import now

FILE = Path(__file__).parent / "vendor" / "badkeys-ssh.txt.gz"
PREFIX = 16           # base64 characters of the fingerprint after "SHA256:"
LISTS = {"keypair": "a published key pair", "web": "a key published on a web server", "git": "a key committed to a "
         "public git repository", "pkg": "a key shipped in a software package", "firmwares": "a key in firmware",
         "osimage": "a key in an OS image", "documentation": "an example key from documentation", "rfc": "an example "
         "key from an RFC", "testvectors": "a test key", "softwaretests": "a key from software tests",
         "misc": "a published key", "localroot": "a published key"}


def _key(fp: str) -> str:
    return fp[7:7 + PREFIX] if fp.startswith("SHA256:") and len(fp) >= 7 + PREFIX else ""


def version(path: Path | None = None) -> str:
    """The 'Sources:' header line (the pinned commits): a new list rechecks every key."""
    return _version(path or FILE)


@lru_cache(maxsize=4)
def _version(path: Path) -> str:
    with gzip.open(path, "rt") as f:
        for line in f:
            if not line.startswith("#"):
                break
            if line.startswith("# Sources:"):
                return line[10:].strip()
    return "unknown"


def lookup(fps, path: Path | None = None) -> dict[str, str]:
    """fingerprint -> badkeys list name, for the given fingerprints that are on the list (one pass, ~0.3 s)."""
    want = {_key(fp): fp for fp in fps if _key(fp)}
    out: dict[str, str] = {}
    if not want:
        return out
    with gzip.open(path or FILE, "rt") as f:
        for line in f:
            pre, _, name = line.partition(" ")
            if pre in want:
                out[want[pre]] = name.strip()
    return out


def check(conn: sqlite3.Connection, path: Path | None = None) -> int:
    """Check the fingerprints not yet checked against this list, then raise one critical event per server and
    account where a listed key is present (again after it was removed and came back). Returns new events.
    Does not commit."""
    from .hostaudit import add_event
    ver = version(path)
    todo = [r[0] for r in conn.execute(
        "SELECT DISTINCT k.fingerprint FROM ssh_keys k LEFT JOIN badkey_checks c ON c.fingerprint = k.fingerprint"
        " AND c.version = ? WHERE k.removed_at IS NULL AND c.fingerprint IS NULL", (ver,))]
    ts = now()
    if todo:
        found = lookup(todo, path)
        conn.executemany("INSERT OR REPLACE INTO badkey_checks(fingerprint, list, version, checked_at) VALUES(?, ?, ?, ?)",
                         [(fp, found.get(fp), ver, ts) for fp in todo])
    conn.execute("DELETE FROM badkey_alerts WHERE NOT EXISTS (SELECT 1 FROM ssh_keys k WHERE k.server_id ="
                 " badkey_alerts.server_id AND k.fingerprint = badkey_alerts.fingerprint AND k.user = badkey_alerts.user"
                 " AND k.removed_at IS NULL)")
    rows = conn.execute(
        "SELECT k.server_id, k.fingerprint, k.user, k.comment, k.file, c.list, s.name, s.slug FROM ssh_keys k"
        " JOIN badkey_checks c ON c.fingerprint = k.fingerprint AND c.version = ? AND c.list IS NOT NULL"
        " JOIN servers s ON s.id = k.server_id"
        " LEFT JOIN badkey_alerts a ON a.server_id = k.server_id AND a.fingerprint = k.fingerprint AND a.user = k.user"
        " WHERE k.removed_at IS NULL AND a.fingerprint IS NULL", (ver,)).fetchall()
    for r in rows:
        conn.execute("INSERT INTO badkey_alerts(server_id, fingerprint, user, alerted_at) VALUES(?, ?, ?, ?)",
                     (r["server_id"], r["fingerprint"], r["user"], ts))
        what = LISTS.get(r["list"], "a published key")
        add_event(conn, "host", "ssh_key_compromised", "critical",
                  f"Compromised SSH key for {r['user']} on {r['name'] or r['slug']}: {r['comment'] or r['fingerprint']}",
                  f"{r['fingerprint']} in {r['file'] or 'authorized_keys'} is {what} (badkeys list '{r['list']}'): its"
                  " private key is public, so anyone can log in with it. Remove the key and check the logins made"
                  " with it.", "/access/key?fp=" + quote(r["fingerprint"], safe=""), ts, "server", r["server_id"])
    return len(rows)


def flagged(conn: sqlite3.Connection, path: Path | None = None) -> dict[str, str]:
    """fingerprint -> badkeys list, for the checked keys found on the current list."""
    return {r[0]: r[1] for r in conn.execute("SELECT fingerprint, list FROM badkey_checks WHERE list IS NOT NULL"
                                             " AND version = ?", (version(path),))}
