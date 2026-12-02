"""The 2.0 commands: `version [--json]`, `check-config [--user]`, `explain [--json]` (explain.py) and `doctor`."""
from __future__ import annotations

import json
import shutil
import sys
from typing import Optional

from . import config2, explain, kit, legacy, probe_self, recipes, statefiles


def cli_args(subparsers) -> None:
    v = subparsers.add_parser("version", help="print the probe version (--json: version, seq, features, python)")
    v.add_argument("--json", action="store_true")
    c = subparsers.add_parser("check-config", help="check config.json (exit 2 on an error)")
    c.add_argument("--user", action="store_true", help="a plain-user config: no owner or mode check")
    e = subparsers.add_parser("explain", help="what each part reads, runs and sends")
    e.add_argument("--json", action="store_true")
    subparsers.add_parser("doctor", help="config problems, missing tools, the last runs and the outbox")
    recipes.add_cli(subparsers)


def _version(args) -> int:
    if not getattr(args, "json", False):
        print(legacy.PROBE_VERSION, flush=True)
        return 0
    print(json.dumps({"version": legacy.PROBE_VERSION, "seq": legacy.running_seq(),
                      "features": probe_self.features({}, legacy.STATE),
                      "python": f"3.{sys.version_info.minor}"}), flush=True)
    return 0


def _check_config(args) -> int:
    path = args.config or legacy.DEFAULT_CONFIG
    try:
        cfg = legacy.load_config(path, dry_run=bool(getattr(args, "user", False)))
    except legacy.ProbeError as e:
        print(f"config error: {e}", file=sys.stderr, flush=True)
        return 2
    for p in config2.problems(cfg):
        print(f"warning: {p}")
    print("config ok", flush=True)
    return 0


def cli(args) -> Optional[int]:
    if args.cmd == "version":
        return _version(args)
    if args.cmd == "check-config":
        return _check_config(args)
    if args.cmd == "explain":
        return explain.main(args)
    return None


def _missing_tools() -> list:
    seen, out = set(), []
    for group in kit.registry().values():
        for part in group.values():
            for cmd in part.commands:
                tool = cmd[0]
                if tool in seen:
                    continue
                seen.add(tool)
                if shutil.which(tool, path=legacy.CMD_ENV["PATH"]) is None:
                    out.append(tool)
    return out


def _doctor(cfg: dict) -> int:
    problems = config2.problems(cfg)
    for p in problems:
        print(f"config problem: {p}")
    if not problems:
        print("config: ok")
    missing = _missing_tools()
    for tool in missing:
        print(f"missing tool: {tool}")
    if not missing:
        print("tools: all found")
    runs = statefiles.read_json(legacy.STATE, "runs.json", [])
    rows = [r for r in runs if isinstance(r, dict)] if isinstance(runs, list) else []
    for r in rows:
        print(f"run: {r.get('at')} {r.get('kind')} {r.get('seconds')} s {r.get('rss_kib')} KiB "
              f"{r.get('bytes')} bytes {r.get('error') or 'ok'}")
    if not rows:
        print("runs: none yet")
    box = statefiles.outbox_size(legacy.STATE)
    print(f"outbox: {box['files']} files, {box['bytes']} bytes", flush=True)
    return 0


def cli_late(args, cfg: dict) -> Optional[int]:
    if getattr(args, "recipes_cmd", False):
        return recipes.cmd_recipes(args, cfg)
    if args.cmd == "doctor":
        return _doctor(cfg)
    return None
