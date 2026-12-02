"""Config keys `recipes` (admin-written argv lists Sentinel may name) and `protected_containers` (globs)."""
from __future__ import annotations

import fnmatch
import pwd
import re

RE_RECIPE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
RE_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
RE_PATTERN = re.compile(r"^[A-Za-z0-9_.*?\[\]-]{1,128}$")
MAX_RECIPES = 32
MAX_PROTECTED = 64
MAX_ARGV = 32
MAX_ARG = 300
ROW_KEYS = ("name", "label", "project", "argv", "user", "timeout")
ARGV0 = ("docker", "systemctl")


def _user_ok(user: str) -> bool:
    try:
        pwd.getpwnam(user)
    except (KeyError, TypeError, ValueError):
        return False
    return True


def _row(row) -> tuple[dict | None, str]:
    """(the row with defaults, "") or (None, why)."""
    if not isinstance(row, dict):
        return None, "not an object"
    name = row.get("name")
    if not isinstance(name, str) or not RE_RECIPE.match(name):
        return None, "bad name"
    argv = row.get("argv")
    if (not isinstance(argv, list) or not 1 <= len(argv) <= MAX_ARGV
            or not all(isinstance(a, str) for a in argv)):
        return None, f"argv must hold 1 to {MAX_ARGV} strings"
    if not (argv[0].startswith("/") or argv[0] in ARGV0):
        return None, "argv[0] must be an absolute path, docker or systemctl"
    if any(len(a) > MAX_ARG or "\x00" in a for a in argv):
        return None, f"argv strings are at most {MAX_ARG} characters"
    timeout = row.get("timeout", 300)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 10 <= timeout <= 1800:
        return None, "timeout must be 10 to 1800 seconds"
    user = row.get("user", "root")
    if not isinstance(user, str) or not _user_ok(user):
        return None, f"no account {user}"
    label = row.get("label", name)
    if not isinstance(label, str) or len(label) > 80:
        return None, "label is at most 80 characters"
    project = row.get("project", "")
    if not isinstance(project, str) or (project and not RE_PROJECT.match(project)):
        return None, "bad project"
    for k in row:
        if k not in ROW_KEYS:
            return None, f"unknown key {k!r}"
    return {"name": name, "label": label or name, "project": project, "argv": list(argv),
            "user": user, "timeout": timeout}, ""


def check_recipes(v) -> tuple[list[dict], list[str]]:
    """Valid rows (defaults filled) and one problem per refused row; never raises."""
    if not isinstance(v, list):
        return [], ["recipes: must be a list"]
    rows, problems, seen = [], [], set()
    for i, raw in enumerate(v):
        if len(rows) >= MAX_RECIPES:
            problems.append(f"recipes: more than {MAX_RECIPES}, the rest ignored")
            break
        row, why = _row(raw)
        if row is None:
            problems.append(f"recipes[{i}]: {why}")
            continue
        if row["name"] in seen:
            problems.append(f"recipes[{i}]: duplicate name {row['name']}")
            continue
        seen.add(row["name"])
        rows.append(row)
    return rows, problems


def check_protected(v) -> tuple[list[str], list[str]]:
    if not isinstance(v, list):
        return [], ["protected_containers: must be a list"]
    pats, problems = [], []
    for i, p in enumerate(v):
        if len(pats) >= MAX_PROTECTED:
            problems.append(f"protected_containers: more than {MAX_PROTECTED}, the rest ignored")
            break
        if not isinstance(p, str) or not RE_PATTERN.match(p):
            problems.append(f"protected_containers[{i}]: bad pattern")
            continue
        pats.append(p)
    return pats, problems


def recipes_of(cfg: dict) -> list[dict]:
    """Every reader goes through this: a refused row never runs."""
    return check_recipes(cfg.get("recipes", []))[0]


def protected(cfg: dict, name: str) -> bool:
    pats = check_protected(cfg.get("protected_containers", []))[0]
    return any(fnmatch.fnmatchcase(name, p) for p in pats)


def public(cfg: dict) -> list[dict]:
    """What Sentinel may see: never the argv."""
    return [{"name": r["name"], "label": r["label"], "project": r["project"]} for r in recipes_of(cfg)]


def recipe(cfg: dict, name: str) -> dict | None:
    for r in recipes_of(cfg):
        if r["name"] == name:
            return r
    return None


def problems(cfg: dict) -> list[str]:
    return (check_recipes(cfg.get("recipes", []))[1]
            + check_protected(cfg.get("protected_containers", []))[1])


# ---- `recipes` command: list what is configured, suggest rows per project kind ----

INDEX = "projects-index.json"
PHP_HOLE = "<php container>"
SUGGEST = {
    "magento2": [("cache-flush", "Magento cache flush", ["cache:flush"]),
                 ("maintenance-on", "Magento maintenance on", ["maintenance:enable"]),
                 ("maintenance-off", "Magento maintenance off", ["maintenance:disable"])],
    "laravel": [("cache-clear", "Laravel cache clear", ["cache:clear"]),
                ("down", "Laravel maintenance on", ["down"]),
                ("up", "Laravel maintenance off", ["up"])],
}
TOOL = {"magento2": ["php", "bin/magento"], "laravel": ["php", "artisan"]}


def _state(cfg: dict) -> str:
    from . import legacy
    return str(cfg.get("state") or legacy.STATE)


def load_index(state: str) -> dict:
    """<state>/projects-index.json (Task 4 writes it); {} when missing or bad."""
    import json
    from pathlib import Path
    from . import legacy
    raw = legacy._small(Path(state) / INDEX, 1 << 20)
    if raw is None:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def suggest(index: dict) -> list[dict]:
    out = []
    for project in sorted(index):
        row = index[project] if isinstance(index[project], dict) else {}
        kind = row.get("kind")
        if kind not in SUGGEST:
            continue
        conts = [c for c in row.get("containers") or [] if isinstance(c, str)]
        php = next((c for c in conts if "php" in c), PHP_HOLE)
        for name, label, args in SUGGEST[kind]:
            out.append({"name": name, "label": label, "project": project,
                        "argv": ["docker", "exec", "-u", "<container user>", php, *TOOL[kind], *args],
                        "user": "root", "timeout": 120})
    return out


def cmd_recipes(args, cfg: dict) -> int:
    import json
    for r in recipes_of(cfg):
        print(f"{r['name']}  {r['project'] or '(host)'}  {r['label']}")
    rows = suggest(load_index(_state(cfg)))
    if rows:
        print('Suggested (edit the <…> parts, then add to "recipes" in config.json):')
        for row in rows:
            print(json.dumps(row))
    return 0


def add_cli(subparsers) -> None:
    sub = subparsers.add_parser("recipes", help="list recipes and suggest new ones")
    sub.set_defaults(recipes_cmd=True)
