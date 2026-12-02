"""Beat part `stats` (design §6.3): one row per container from `docker ps`, `docker stats --no-stream` and
`docker inspect` (restart counts). Over ROTATE_OVER running containers half of them are sampled per beat, in turn."""
from __future__ import annotations

import json
import math
import re

from . import kit, legacy

ROTATE_OVER = 150
MAX_ROWS = 500
PS = ("docker", "ps", "-a", "--no-trunc", "--format", "{{json .}}")
STATS = ("docker", "stats", "--no-stream", "--format", "{{json .}}")
INSPECT = ("docker", "inspect", "--format", "{{.Name}} {{.RestartCount}}")
_UNITS = {"B": 1, "kB": 1000, "KB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3, "TB": 1000 ** 4,
          "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3, "TiB": 1024 ** 4}
_RE_SIZE = re.compile(r"^\s*([0-9]{1,15}(?:\.[0-9]{1,6})?)\s*([A-Za-z]{1,3})\s*$")
_RE_PCT = re.compile(r"^\s*([0-9]{1,7}(?:\.[0-9]{1,6})?)\s*%?\s*$")
_HEALTH = (("(healthy)", "healthy"), ("(unhealthy)", "unhealthy"), ("(health: starting)", "starting"))


def parse_size(text):
    m = _RE_SIZE.match(text) if isinstance(text, str) else None
    if not m or m.group(2) not in _UNITS:
        return None
    v = float(m.group(1)) * _UNITS[m.group(2)]
    return int(round(v)) if math.isfinite(v) and v < 1 << 62 else None


def parse_pct(text):
    m = _RE_PCT.match(text) if isinstance(text, str) else None
    return float(m.group(1)) if m else None


def parse_pair(text) -> tuple:
    if not isinstance(text, str) or text.count("/") != 1:
        return None, None
    a, b = text.split("/")
    return parse_size(a), parse_size(b)


def _int(text):
    t = text.strip() if isinstance(text, str) else ""
    return int(t) if t.isdigit() and len(t) <= 9 else None


def _lines(out: bytes):
    for line in out.decode("utf-8", "replace").splitlines():
        try:
            v = json.loads(line)
        except ValueError:
            continue
        if isinstance(v, dict):
            yield v


def _health(status) -> str:
    s = status if isinstance(status, str) else ""
    return next((word for mark, word in _HEALTH if mark in s), "")


@kit.beat_part("stats", budget=15.0, commands=(PS, STATS, INSPECT))
def part_stats(ctx):
    rc, out, err = kit.sh(PS, timeout=min(5, kit.left(ctx)))
    if rc != 0:
        legacy.note("beat.stats", "denied" if "permission denied" in err.lower() else "missing-tool", err[:200])
        return None
    rows: dict = {}
    for v in _lines(out):
        name = v.get("Names")
        if not isinstance(name, str) or not kit.RE_NAME.match(name) or name in rows:
            continue
        state = v.get("State") if isinstance(v.get("State"), str) else ""
        rows[name] = {"name": name, "state": state[:16], "health": _health(v.get("Status")), "restarts": None,
                      "cpu": None, "mem": None, "mem_limit": None, "rx": None, "tx": None, "pids": None}
        if len(rows) == MAX_ROWS:
            break
    running = [n for n, r in rows.items() if r["state"] == "running"]
    pos = 0
    running_all = running
    if len(running) > ROTATE_OVER:
        state = ctx.share.get("beat_state") if isinstance(ctx.share.get("beat_state"), dict) else {}
        start = state.get("stats_pos")
        start = start % len(running) if isinstance(start, int) and not isinstance(start, bool) and start >= 0 else 0
        take = len(running) // 2
        running = [running_all[(start + k) % len(running_all)] for k in range(take)]
        pos = (start + take) % len(running_all)
    partial = False
    if running and kit.left(ctx) > 0:
        rc, out, _err = kit.sh(STATS + tuple(running), timeout=min(12, kit.left(ctx)))
        for v in _lines(out):
            r = rows.get(v.get("Name"))
            if r is None:
                continue
            r["cpu"] = parse_pct(v.get("CPUPerc"))
            r["mem"], r["mem_limit"] = parse_pair(v.get("MemUsage"))
            r["rx"], r["tx"] = parse_pair(v.get("NetIO"))
            r["pids"] = _int(v.get("PIDs"))
    elif running:
        partial = True
    if rows and kit.left(ctx) > 0:
        rc, out, _err = kit.sh(INSPECT + tuple(rows), timeout=min(3, kit.left(ctx)))
        if rc == 0:
            for line in out.decode("utf-8", "replace").splitlines():
                parts = line.strip().split(" ")
                if len(parts) == 2 and parts[0].lstrip("/") in rows:
                    rows[parts[0].lstrip("/")]["restarts"] = _int(parts[1])
    elif rows:
        partial = True
    if partial or kit.left(ctx) <= 0:
        legacy.note("beat.stats", "partial", "budget used up")
    return {"containers": list(rows.values()), "_stats_pos": pos}
