"""The probe 2.0 state files (design §4.6): small JSON files in the state directory, 0600, never via a symlink."""
from __future__ import annotations

import json
import os
from pathlib import Path

from . import legacy

NAMES = ("beat.json", "outbox", "reads-done.json", "rollback.json", "isolated.json", "errors.json", "dict.json",
         "dict.etag", "runs.json", "reuse.json")
NAMES += ("sites.json",)                    # plan 04: beat part sites
NAMES += ("datastore-projects.json",)       # plan 05: datastore.remember
RUN_KEYS = ("kind", "at", "seconds", "rss_kib", "bytes", "error")
RUNS_KEEP = 20
MAX_JSON = 4 << 20


def _name(name: str) -> str:
    if name not in NAMES:
        raise ValueError(f"not a probe state file: {name!r}")
    return name


def read_json(state: Path, name: str, default):
    """The parsed file, or `default` when it is missing, a symlink, not a regular file, too big or not JSON."""
    raw = legacy._small(Path(state) / _name(name), MAX_JSON)
    if raw is None:
        return default
    try:
        return json.loads(raw)
    except ValueError:
        return default


def write_json(state: Path, name: str, data) -> None:
    legacy._put(Path(state) / _name(name), json.dumps(data, separators=(",", ":")).encode(), 0o600)


def record_run(state: Path, entry: dict) -> None:
    rows = read_json(state, "runs.json", [])
    rows = rows if isinstance(rows, list) else []
    rows.append({k: entry.get(k) for k in RUN_KEYS})
    write_json(state, "runs.json", rows[-RUNS_KEEP:])


def update_last_run(state: Path, **fields) -> None:
    rows = read_json(state, "runs.json", [])
    if not isinstance(rows, list) or not rows or not isinstance(rows[-1], dict):
        return
    rows[-1].update({k: v for k, v in fields.items() if k in RUN_KEYS})
    write_json(state, "runs.json", rows)


def outbox_size(state: Path) -> dict:
    """Files and bytes of the regular files directly in state/outbox."""
    files = size = 0
    try:
        with os.scandir(Path(state) / "outbox") as it:
            for e in it:
                if e.is_file(follow_symlinks=False):
                    files += 1
                    size += e.stat(follow_symlinks=False).st_size
    except OSError:
        pass
    return {"files": files, "bytes": size}
