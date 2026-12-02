"""The probe about itself: collector `probe-self` (meta/probe.json, design §5.1) and the collect/status hooks."""
from __future__ import annotations

import json
import resource
import time
from pathlib import Path

from . import actions2, config2, kit, legacy, recipes, statefiles

MAX_ROWS = 200
MAX_RUNS = 20


def features(cfg: dict, state) -> list:
    """The status commands of this probe (`version --json`, meta/probe.json)."""
    try:
        return list(legacy.status(cfg, state=Path(state))["commands"])
    except Exception:  # noqa: BLE001 - make_agent or docker may fail here; the list is still known
        return list(legacy.FEATURES) + ["meta"]


def _parts(ctx: kit.Ctx) -> list:
    seconds = {r["name"]: r["seconds"] for r in kit.LAST_RUN}
    rows = []
    for group in kit.registry().values():
        for part in group.values():
            rows.append({"name": part.name, "group": part.group,
                         "on": kit.is_on(ctx, part.config) if part.config else True,
                         # probe-self writes this document while it runs: its own row is "ok" (it got this far)
                         "status": "ok" if part.name == "probe-self" else legacy.CAPS.get(part.name, {}).get("status", ""),
                         "seconds": seconds.get(part.name, 0) if part.group == "collector" else 0})
    return sorted(rows, key=lambda r: (r["group"], r["name"]))


def _log_sources(cfg: dict) -> list:
    return [{"id": s.get("id", ""), "type": s.get("type", ""), "site": s.get("site", "")}
            for s in legacy.log_sources(cfg)]


def document(ctx: kit.Ctx) -> dict:
    state = Path(ctx.state)
    runs = statefiles.read_json(state, "runs.json", [])
    doc = {"schema": 1, "version": legacy.PROBE_VERSION, "seq": legacy.running_seq(), "mode": kit.probe_mode(legacy),
           "features": features(ctx.cfg, state), "reads": config2.value(ctx.cfg, "reads", ctx.root),
           "parts": _parts(ctx), "log_sources": _log_sources(ctx.cfg), "runs": runs if isinstance(runs, list) else [],
           "outbox": statefiles.outbox_size(state), "config_problems": config2.problems(ctx.cfg),
           "recipes": recipes.public(ctx.cfg),
           "protected_containers": recipes.check_protected(ctx.cfg.get("protected_containers", []))[0]}
    cut = []
    for key, n in (("parts", MAX_ROWS), ("log_sources", MAX_ROWS), ("runs", MAX_RUNS)):
        if len(doc[key]) > n:
            doc[key] = doc[key][-n:] if key == "runs" else doc[key][:n]
            cut.append(key)
    if cut:
        doc["truncated"] = cut
    return doc


@kit.collector("probe-self", kinds=("audit", "inventory"), after=("*",), budget=5.0)
def part(ctx: kit.Ctx) -> None:
    ctx.put("meta/probe.json", json.dumps(document(ctx), indent=1).encode())


def collect(kind: str, cfg: dict, staging: Path, state: Path, mode: str) -> None:
    """HOOKS["collect"]: the 2.0 collectors of this bundle, then one row in runs.json (real runs only)."""
    t = time.monotonic()
    ctx = kit.make_ctx(kind, cfg, staging, state, mode, legacy)
    problems = config2.problems(cfg)
    if problems:
        legacy.note("config", "error", "; ".join(problems)[:200])
    else:
        legacy.note("config", "ok")
    kit.run_collectors(ctx)
    if mode == "collect":
        statefiles.record_run(Path(state), {
            "kind": kind, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "seconds": round(time.monotonic() - t, 2),
            "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, "bytes": 0, "error": ""})


def status(out: dict, cfg: dict, state: Path) -> None:
    """HOOKS["status"]: what a 2.0 probe adds to X-Probe-Status (plans 05 and 06 add one line each)."""
    if "meta" not in out["commands"]:
        out["commands"].append("meta")
    out["mode"] = kit.probe_mode(legacy)
    actions2.status_extra(out, cfg, state)
