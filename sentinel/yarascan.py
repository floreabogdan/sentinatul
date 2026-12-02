"""Server-side YARA on the captured samples (data/samples/<slug>/<sha256>), nothing else.

Optional: runs only when the host has the `yara` Python module (yara-python) or the YARA-X command line tool
(`yr`); neither is a Sentinel dependency. Without one, Status says "YARA not installed" and nothing happens.
Rules: the vendored subset in sentinel/vendor/yara/ (Neo23x0 signature-base, DRL 1.1; bartblaze, MIT; pinned
commits in its README). A sample is scanned once per rule set (yara_results); a match is a critical event that
names each rule with its author (the DRL asks for that) on the indicators page. Never acts on its own.
"""
from __future__ import annotations

import importlib.util
import json
import logging
import re
import shutil
import sqlite3
import subprocess
from functools import lru_cache
from pathlib import Path

from .db import now

log = logging.getLogger(__name__)

RULES = Path(__file__).parent / "vendor" / "yara"
RULESET = "signature-base@fffcaa4d+bartblaze@5cc871d8"
CREDIT = "rules: Neo23x0 signature-base (Detection Rule License 1.1) and bartblaze/Yara-rules (MIT)"
TIMEOUT = 20                       # seconds per sample
RE_RULE = re.compile(r"^\s*(?:private\s+|global\s+)*rule\s+(\w+)")
RE_AUTHOR = re.compile(r'^\s*author\s*=\s*"([^"]*)"')


def engine() -> str | None:
    """'yara-python' | 'yara-x' | None (not installed)."""
    if importlib.util.find_spec("yara") is not None:
        return "yara-python"
    if shutil.which("yr"):
        return "yara-x"
    return None


def rule_files() -> list[Path]:
    return sorted(RULES.rglob("*.yar"))


@lru_cache(maxsize=1)
def authors() -> dict[str, str]:
    """rule name -> its meta author, read from the vendored files."""
    out, cur = {}, None
    for f in rule_files():
        for line in f.read_text(errors="replace").splitlines():
            if m := RE_RULE.match(line):
                cur = m.group(1)
            elif cur and cur not in out and (m := RE_AUTHOR.match(line)):
                out[cur] = m.group(1)
    return out


@lru_cache(maxsize=1)
def _compiled():
    import yara      # noqa: PLC0415 - optional
    return yara.compile(filepaths={f"{f.parent.name}/{f.stem}": str(f) for f in rule_files()})


def match(path: Path, how: str) -> list[str]:
    """Names of the rules that match one file."""
    if how == "yara-python":
        return sorted({m.rule for m in _compiled().match(str(path), timeout=TIMEOUT)})
    res = subprocess.run(["yr", "scan", "--relaxed-re-syntax", "--timeout", str(TIMEOUT), str(RULES), str(path)],
                         capture_output=True, text=True, timeout=TIMEOUT * 3)
    if res.returncode != 0:
        raise RuntimeError(f"yr exited {res.returncode}")
    return parse_yr(res.stdout, path)


def parse_yr(out: str, path: Path) -> list[str]:
    """`yr scan` prints '<rule> <file>' per matching rule."""
    names = set()
    for line in out.splitlines():
        rule, _, file = line.strip().partition(" ")
        if rule and file.strip() == str(path):
            names.add(rule.rsplit(".", 1)[-1])
    return sorted(names)


def scan(conn: sqlite3.Connection, settings, how: str | None = "auto", matcher=None) -> dict:
    """Scan the kept samples not yet scanned with this rule set. Does commit."""
    from . import hostaudit, indicators
    how = engine() if how == "auto" else how
    if how is None:
        return {"skipped": "YARA not installed"}
    matcher = matcher or (lambda p: match(p, how))
    rows = conn.execute(
        "SELECT i.server_id, s.slug, s.name, i.sample, MIN(i.path) AS path, MAX(i.scope) AS scope"
        " FROM indicators i JOIN servers s ON s.id = i.server_id"
        " LEFT JOIN yara_results y ON y.server_id = i.server_id AND y.sha256 = i.sample AND y.ruleset = ?"
        " WHERE i.sample IS NOT NULL AND y.sha256 IS NULL GROUP BY i.server_id, i.sample", (RULESET,)).fetchall()
    done, hits, errors = 0, 0, 0
    for r in rows:
        p = indicators.sample_path(settings, r["slug"], r["sample"])
        if p is None:
            continue                     # aged out or never kept
        try:
            names = matcher(p)
        except Exception as e:           # noqa: BLE001 - one bad sample must not stop the others
            errors += 1
            log.warning("yara: %s/%s: %s", r["slug"], r["sample"][:12], type(e).__name__)
            continue
        ts = now()
        conn.execute("INSERT OR REPLACE INTO yara_results(server_id, sha256, ruleset, rules, scanned_at)"
                     " VALUES(?, ?, ?, ?, ?)", (r["server_id"], r["sample"], RULESET, json.dumps(names), ts))
        done += 1
        if names:
            hits += 1
            who = authors()
            credit = "; ".join(f"{n} (by {who[n]})" if who.get(n) else n for n in names)
            scope = r["scope"] or "server"
            hostaudit.add_event(
                conn, "indicators", "yara_match", "critical",
                f"YARA: {r['path'] or r['sample'][:12]} on {r['name'] or r['slug']} matches {', '.join(names)}"[:300],
                f"Sample {r['sample']} matches {credit}. {CREDIT}.",
                indicators.PAGE + ("?project=" + scope if scope != "server" else ""), ts, scope, r["server_id"])
        conn.commit()
    return {"engine": how, "scanned": done, "matched": hits, "errors": errors}


def results(conn: sqlite3.Connection, server_id: int) -> dict[str, list[str]]:
    """sha256 -> matching rule names (current rule set) of one server's samples."""
    return {r["sha256"]: json.loads(r["rules"]) for r in conn.execute(
        "SELECT sha256, rules FROM yara_results WHERE server_id = ? AND ruleset = ? AND rules <> '[]'",
        (server_id, RULESET))}


def status_note() -> tuple[bool, str]:
    how = engine()
    if how is None:
        return False, "YARA not installed (pip install yara-python, or the YARA-X `yr` tool); samples are not scanned"
    return True, f"{how}, {len(rule_files())} rule files ({RULESET})"
