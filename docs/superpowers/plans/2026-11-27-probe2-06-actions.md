# Probe 2.0 — Plan 06: New Actions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Nine new approved actions (stop/start a container or a project, roll a container back, isolate and
reconnect a container, run a recipe the server admin wrote, deploy a commit) run by the 2.0 probe, proposed and
approved in Sentinel exactly like the 1.x actions, with a project hub Actions tab and a "Propose the reverse" button.

**Architecture:** On the probe the kinds are `kit.action_kind` functions in `probe/sentinel_probe/actions2.py`,
reached from legacy `check_item`/`run_item` through the `action` hook; the only edit to the shared section is
`Agent.pre_update`, which records the image before an update so it can be rolled back. Recipes and protected
containers are two config keys checked in `probe/sentinel_probe/recipes.py`. On the server every kind goes through
the existing proposal → TOTP approval → delivery path (`sentinel/actions.py`); `sentinel/access.py` learns project
targets, `sentinel/actplan2.py` explains the kinds, `sentinel/projectactions.py` adds the hub tab.

**Tech Stack:** Probe: Python 3.9 stdlib only (`from __future__ import annotations` at the top of every new probe
module). Server: Python 3.12, FastAPI, SQLite, Jinja2, pytest. No new dependency, no JS.

**Spec:** `docs/superpowers/specs/2026-11-27-probe-2.0-design.md` §2 (D5), §3, §4.2–§4.6, §5.1–§5.3, §7, §8.3,
§9.2, §10, §16 row 06, §17, §19; rulings `.superpowers/sdd/2026-11-27-probe2/check-decisions.md` P2, P8, S2, S10
(rulings win over the design).

### Consumes from earlier plans

| Name | Plan | Design § |
|---|---|---|
| `tests/probeload.py` `load(payload=PROBE, name=None, hooks=True) -> legacy module` with `.v2` dict of 2.0 modules (`v2["kit"]`, `v2["actions2"]`, `v2["recipes"]`); `load(hooks=False)` = the legacy module with `HOOKS` left empty (a 1.9-like probe) | 01 | §4.1 |
| `kit.action_kind(name, *, params, commands=())` decorating `fn(agent, p, rid, req) -> tuple[bool, str]`; `kit.registry()["actions"]` = `{name: Part}` (`Part.name`, `.params`, `.commands`, `.fn`); `kit.action_lookup(kind) -> Optional[tuple[frozenset, Callable]]` | 01 | §4.2 |
| `kit.sh(argv, *, timeout, limit=4 << 20, stdin=None, env=None, user=None, cwd=None) -> tuple[int, bytes, str]`; `kit.Refused`; `kit.collector(name, *, kinds, budget, after, needs_root, reads, commands, config)`; `Ctx(cfg, kind, mode, root, state, legacy, now, deadline, put, share)` | 01 | §4.2 |
| `ctx.share["discovery"]` (the `meta/projects.json` dict, rows of §5.3: `name`, `path`, `owner`, `kind`, `containers`, `sites`, `git`) and `ctx.share["topology"]` (container rows with placeholder `rollback: []`, `protected: false`) | 03 | §5.2, §5.3 |
| `config2.KEYS` (already holds `"recipes"`, `"protected_containers"`), `config2.value(cfg, key, root)`, `config2.problems(cfg) -> list[str]` (shown by `doctor` and in `meta/probe.json`) | 01 | §4.4 |
| `legacy.HOOKS["action"]` (`action(kind) -> Optional[tuple[frozenset, Callable]]`, called by legacy `check_item`/`run_item` for a kind not in `PARAM_KEYS`), `HOOKS["status"]` (`status(out, cfg, state) -> None`), `cli2.cli_args(subparsers)`, `cli2.cli_late(args, cfg) -> Optional[int]` (runs after the user-mode and decommission gates, P3) | 01 | §4.3, §4.5, P3 |
| `statefiles.read_json(state, name, default)`, `statefiles.write_json(state, name, data)` (0600; names `rollback.json`, `isolated.json` already in `statefiles.NAMES`) | 01 | §4.6 |
| part `probe-self` (`probe/sentinel_probe/probe_self.py`) writing `meta/probe.json`; this plan ADDS its `recipes` and `protected_containers` keys | 01 | §5.1 |
| `sentinel/metaprobe.py`: handler of `meta/probe.json` (kv `probe_meta:<slug>`), `view(conn, settings, server) -> dict \| None` (`None` for a 1.9 probe); `sentinel/meta.py` helpers `s(v, n)`, `lst(v, n)` | 01 | §8.2 |
| `sentinel/projecthub.py` `Tab(id, label, icon, order, perm="", build=None, template="", badge=None)`, `register_tab(tab)`, `Hub(conn, settings, user, srv, snap, area, project=None, links=None)`; block `# ---- project tabs ----` in `sentinel/routes/project.py`; template base `project/_base.html` (block `tab`); `{% from "_otp.html" import otp with context %}`; Jinja global `L` with `L.action(slug, aid)`, `L.project(slug, key, tab="")`; `tests/seed_rich.py` `rich_app`, `seed_rich`, `ROLES` | 02 | §9.1, §9.2 |
| table `projects(server_id, key, name, path, kind, facts, …, gone_at)`; table `containers(server_id, name, project_key, …, gone_at)`; area dicts with `containers`; `Hub.project` row (`None` for pseudo-areas); `projectview.containers_of(hub) -> list[dict]` | 03 | §8.1, §8.2 |
| probe `sites.check_site(cfg: dict, site: str, addr: str = "") -> dict` (one §6.3 row: `site`, `status`, `ms`, `error`, …) | 04 | §6.3 |
| `live.in_action_window(conn, server_id: int, *, container: str \| None = None, project: str \| None = None, at: int \| None = None) -> bool` (plan 04 Task 5; an `actions` row with `delivered_at` in `[at - 600, at + 60]` whose `params.container == container` (when given) or `params.project == project` (non-empty); `at` None → now) | 04 | §8.3 |

### Produces for later plans

| Name | Where | Used for |
|---|---|---|
| `KINDS2`, `CODE_KINDS`, `PARAM_KEYS2` | `probe/sentinel_probe/actions2.py` (copied onto `legacy.KINDS2`, `legacy.PARAM_KEYS2`) | any later probe action |
| `actions2.install(legacy) -> None` | same | `all.py` |
| `actions2.run_kind(kind, agent, p, rid, req) -> tuple[bool, str]` (value checks, protected refusal, `Refused` → `(False, "refused: <msg>")`, redact, 1500-char tail) | same | tests, later probe actions |
| `state/rollback.json`, `state/isolated.json`, `state/projects-index.json` | probe state dir, 0600 | topology `rollback` / `isolated` / `protected` fields (§5.2) |
| `recipes.check_recipes`, `recipes.check_protected`, `recipes.public(cfg)`, `recipes.protected(cfg, name) -> bool`, `recipes.SUGGEST` | `probe/sentinel_probe/recipes.py` | probe-self, topology `protected` |
| `servers.LEGACY_ACTION_KINDS`, `servers.CODE_KINDS` | `sentinel/servers.py` | install config |
| `actions.LEGACY`, `actions.REVERSE`, `actions.reverse(a) -> tuple[str, dict] \| None`, `actions.project_name(conn, sid, key)`, `actions.project_key(conn, sid, name)`, `actions.probe_recipes(conn, settings, server) -> list[dict]` | `sentinel/actions.py` | hub tabs, git tab deploy form |
| `access.PROJECT_KINDS`, `access.action_target(kind, params) -> dict`, `access.can(..., project=None)` (keyword created by plan 05 Task 2; this plan adds the `container_act` project rule) | `sentinel/access.py` | every project-scoped permission |
| macro `deploy_form(srv, project, commit="", recipes=[], csrf="")` in `sentinel/templates/project/_deploy_form.html` | template | this plan's Actions tab (Task 19); plan 03's Git tab leaves the deploy form to this plan |
| feature word `actions2` in probe status `commands` and `servers.PROBE_FEATURES` | probe + server | empty states |

## Global Constraints

- Probe: Python 3.9 stdlib only; plain-user mode keeps `actions` empty (`probe/probe.py` near line 177), so every new
  kind is root only and the plain-user path says "needs root" (capability), never errors.
- Probe never downloads or installs, never follows a symlink out of a tree, never runs project code as root: git
  and recipes of a non-root owner run with `kit.sh(..., user=<owner>)`; a git directory owned by root is refused.
- Every new probe command is a fixed argv whose prefix is declared by its part and run through `kit.sh`; no shell;
  the only strings from Sentinel that reach an argv are container names (`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`),
  commit ids (`^[0-9a-f]{40}$`), recipe names (`^[a-z0-9][a-z0-9-]{0,39}$`) and project names matched against the
  probe's own list. Recipes are argv lists typed by the admin in root-owned `config.json`; Sentinel only names them (D5).
- Every probe part that runs in `--dry-run`/selftest never raises and records `note(name, status, reason)`.
- `kit.sh` output passes `legacy.redact` and is cut to `RESULT_CHARS = 1500` characters (tail kept).
- `PROBE_VERSION` stays `"1.9.0"`. After any probe edit: `.venv/bin/python probe/build.py`.
- Server: CSP `script-src 'self'; style-src 'self'`: no inline script, no `style=""`, no `on*=`
  (`tests/test_style.py`); pages work without JS; icons used must exist in `sentinel/static/v2/icons.svg`.
- Every form POST takes `csrf` and calls `check_csrf`; every state change writes an `audit` row. Approval keeps the
  1.x TOTP flow (`actions.approve` → `access.may_act` + `auth.step_up`) unchanged.
- Shared files (`sentinel/web.py`, `sentinel/access.py`, `sentinel/servers.py` `PROBE_FEATURES`/`STATUS_KEYS`,
  `probe/sentinel_probe/all.py`, `sentinel/projecthub.py` registrations, `README.md`): only ADD lines, except the
  lines this plan names as replaced.
- Old probes keep working: a 1.9 probe never reports the new kinds, so `actions.allowed` never offers them; pages
  show an empty state naming the feature word `actions2`.
- `.venv/bin/python -m pytest -q -p no:cacheprovider` passes after every task. One commit per task, message
  `feat(actions): <what>`. Do not push, do not deploy.
- When a helper named here does not match its file, keep the assertions and adapt the call; never weaken an assertion.

## Review Focus

- A 1.9 probe and an action queued for a kind it does not know: never offered in the UI; if queued anyway (kind
  enabled, probe downgraded) the probe answers "refused by the probe: malformed item (unknown action)" and the
  action shows failed, nothing runs. Test: Task 20 `test_old_probe_refuses_new_kind_gracefully`.
- A container whose name matches a `protected_containers` glob, and a project holding such a container: refused on
  the probe for every kind and not offered on the server. Tests: Task 3 `test_protected_container_refused`,
  Task 9 `test_project_with_protected_container_refused`, Task 15 `test_validate_refuses_protected`.
- Rollback when the image ref is a digest (`@sha256:`), when the saved image was pruned, or when there is no
  record: refused with a plain message, nothing recreated. Test: Task 8 `test_rollback_refusals`.
- Deploy of a commit not on `origin/<current branch>` (force push, other branch), on a dirty tree, or in a repo
  owned by root: refused before `merge`, HEAD unchanged. Test: Task 11 `test_deploy_refusals`.
- Stopping or isolating a container on purpose raises no `container_died` / site-down alarm inside the action
  window. Test: Task 20 `test_stop_container_inside_action_window`.

---

## Tasks

| # | Task | Side |
|---|---|---|
| 1 | Config keys `recipes` and `protected_containers` | probe |
| 2 | `recipes` CLI with suggestions | probe |
| 3 | `actions2` skeleton: kinds, hook stages, status, protected refusal | probe |
| 4 | Project index collector and site check-after | probe |
| 5 | `stop_container`, `start_container` | probe |
| 6 | `isolate_container`, `reconnect_container` | probe |
| 7 | `Agent.pre_update` and rollback records | probe (shared section) |
| 8 | `rollback_container` | probe |
| 9 | `stop_project`, `start_project` | probe |
| 10 | `run_recipe` | probe |
| 11 | `deploy_commit` | probe |
| 12 | Probe dry-run, explain, kind enumerations, build | probe |
| 13 | Kind lists on the server, local agent keeps 1.x kinds | server |
| 14 | `access`: project targets, `action_target`, scope rules | server |
| 15 | `actions.validate` branches, project key ↔ name, delivery | server |
| 16 | `/actions/propose` fields and the Actions page form | server |
| 17 | `actplan2`: steps, risks and safety facts per kind | server |
| 18 | "Propose the reverse" button | server |
| 19 | Project hub Actions tab, deploy form, recipe suggestions | server |
| 20 | Action window, old-probe check, README | server |

---

### Task 1: Config keys `recipes` and `protected_containers`

**Files:**
- Create: `probe/sentinel_probe/recipes.py`
- Modify: `probe/sentinel_probe/all.py` (add the import line), `probe/sentinel_probe/config2.py` (add two lines in
  `problems`)
- Test: `tests/test_actions2_config.py`

**Interfaces:**
- Consumes: `config2.KEYS` (holds both keys), `config2.problems(cfg) -> list[str]` (plan 01); `tests/probeload.py`
  `load()`.
- Produces: `RE_RECIPE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")`, `MAX_RECIPES = 32`, `MAX_PROTECTED = 64`,
  `check_recipes(v) -> tuple[list[dict], list[str]]`, `check_protected(v) -> tuple[list[str], list[str]]`,
  `public(cfg) -> list[dict]` (`[{"name","label","project"}]`), `protected(cfg, name: str) -> bool`,
  `recipe(cfg, name: str) -> dict | None`, `problems(cfg) -> list[str]`. A bad row is dropped and reported, never
  fatal: the probe keeps collecting and polling (same rule as plan 01's unknown key).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_actions2_config.py
import pytest
from tests import probeload

P = probeload.load()
R = P.v2["recipes"]
OK = {"name": "cache-flush", "label": "Magento cache flush", "project": "shop",
      "argv": ["docker", "exec", "shop-php", "php", "bin/magento", "cache:flush"], "user": "root", "timeout": 120}

def test_recipe_row_kept_and_defaults():
    rows, problems = R.check_recipes([OK, {"name": "up", "argv": ["/usr/bin/true"]}])
    assert problems == []
    assert rows[0] == OK
    assert rows[1] == {"name": "up", "label": "up", "project": "", "argv": ["/usr/bin/true"],
                       "user": "root", "timeout": 300}

@pytest.mark.parametrize("row, why", [
    ({**OK, "name": "Cache"}, "recipes[0]: bad name"),
    ({**OK, "argv": []}, "recipes[0]: argv must hold 1 to 32 strings"),
    ({**OK, "argv": ["sh", "-c", "x"]}, "recipes[0]: argv[0] must be an absolute path, docker or systemctl"),
    ({**OK, "argv": ["/bin/x", "a" * 301]}, "recipes[0]: argv strings are at most 300 characters"),
    ({**OK, "argv": ["/bin/x", "a\x00b"]}, "recipes[0]: argv strings are at most 300 characters"),
    ({**OK, "timeout": 5}, "recipes[0]: timeout must be 10 to 1800 seconds"),
    ({**OK, "user": "nobody-such-user-x"}, "recipes[0]: no account nobody-such-user-x"),
    ({**OK, "label": "x" * 81}, "recipes[0]: label is at most 80 characters"),
    ({**OK, "shell": True}, "recipes[0]: unknown key 'shell'"),
    ("cache-flush", "recipes[0]: not an object"),
])
def test_recipe_row_refused(row, why):
    rows, problems = R.check_recipes([row])
    assert rows == [] and problems == [why]

def test_recipes_cap_and_duplicates():
    many = [{"name": f"r{i}", "argv": ["/bin/true"]} for i in range(40)]
    rows, problems = R.check_recipes(many + [{"name": "r0", "argv": ["/bin/true"]}])
    assert len(rows) == 32 and "recipes: more than 32, the rest ignored" in problems
    rows, problems = R.check_recipes([OK, OK])
    assert len(rows) == 1 and problems == ["recipes[1]: duplicate name cache-flush"]
    assert R.check_recipes("x") == ([], ["recipes: must be a list"])

def test_protected_patterns_and_match():
    pats, problems = R.check_protected(["sentinel-*", "db?", "bad pattern;", 7])
    assert pats == ["sentinel-*", "db?"]
    assert problems == ["protected_containers[2]: bad pattern", "protected_containers[3]: bad pattern"]
    cfg = {"protected_containers": pats}
    assert R.protected(cfg, "sentinel-web") and R.protected(cfg, "db1")
    assert not R.protected(cfg, "shop-db") and not R.protected({}, "sentinel-web")

def test_public_never_shows_argv():
    cfg = {"recipes": R.check_recipes([OK])[0]}
    assert R.public(cfg) == [{"name": "cache-flush", "label": "Magento cache flush", "project": "shop"}]
    assert R.recipe(cfg, "cache-flush")["timeout"] == 120 and R.recipe(cfg, "nope") is None

def test_bad_rows_reach_config_problems_not_fatal():
    cfg = {"recipes": [OK, {"name": "x", "argv": ["sh"]}], "protected_containers": ["ok-*", 7]}
    probs = P.v2["config2"].problems(cfg)
    assert "recipes[1]: argv[0] must be an absolute path, docker or systemctl" in probs
    assert "protected_containers[1]: bad pattern" in probs
    assert [r["name"] for r in R.recipes_of(cfg)] == ["cache-flush"]
    assert R.protected(cfg, "ok-1")
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2_config.py`
Expected: FAIL with `KeyError: 'recipes'` (no such 2.0 module yet).

- [ ] **Step 3: Implement `probe/sentinel_probe/recipes.py`**

Row keys allowed: `name, label, project, argv, user, timeout`; defaults `label=name`, `project=""`,
`user="root"`, `timeout=300`. `project` is `""` or matches `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`. `user` exists when
`pwd.getpwnam` finds it. Problems are checked in the order of the test table, first one wins; a refused row is
skipped. Pattern rule for `check_protected`: string matching `^[A-Za-z0-9_.*?\[\]-]{1,128}$`, at most
`MAX_PROTECTED`. `recipes_of(cfg) -> list[dict]` = `check_recipes(cfg.get("recipes", []))[0]` (every reader goes
through it, so a bad row never runs); `protected()` uses `fnmatch.fnmatchcase` over
`check_protected(cfg.get("protected_containers", []))[0]`; `public()` and `recipe()` read `recipes_of(cfg)`.
`problems(cfg)` = the problems of both checks. In `config2.problems(cfg)` add, before its `return`, the two lines
`from . import recipes as _recipes` and `out += _recipes.problems(cfg)` (use the name of the list `problems` already
builds; the import is local to avoid an import cycle). In `all.py` add `from . import recipes` next to the other
2.0 imports.

- [ ] **Step 4: Run to verify it passes, rebuild**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2_config.py tests/test_probe.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/recipes.py probe/sentinel_probe/all.py probe/sentinel_probe/config2.py probe/sentinel-probe.py tests/test_actions2_config.py
git commit -m "feat(actions): probe config keys recipes and protected_containers"
```

### Task 2: `recipes` CLI with suggestions

**Files:**
- Modify: `probe/sentinel_probe/recipes.py`, `probe/sentinel_probe/cli2.py` (one line in `cli_args`, two in
  `cli_late`)
- Test: `tests/test_actions2_config.py`

**Interfaces:**
- Consumes: `cli2.cli_args(subparsers)`, `cli2.cli_late(args, cfg) -> Optional[int]` (plan 01; `cli_late` runs after
  the user-mode and decommission gates, P3).
- Produces: `INDEX = "projects-index.json"`; `load_index(state: str) -> dict` (`{}` when missing or bad; Task 4
  writes it); `SUGGEST: dict[str, list[tuple[str, str, list[str]]]]`; `suggest(index: dict) -> list[dict]`;
  `cmd_recipes(args, cfg) -> int`; `add_cli(subparsers) -> None` (subcommand `recipes`, `set_defaults(recipes_cmd=True)`).

- [ ] **Step 1: Write the failing tests**

```python
def test_suggest_per_project_kind():
    index = {"shop": {"kind": "magento2", "containers": ["shop-db", "shop-php"]},
             "api": {"kind": "laravel", "containers": []}, "site": {"kind": "wordpress", "containers": []}}
    rows = R.suggest(index)
    names = [(r["project"], r["name"]) for r in rows]
    assert names == [("api", "cache-clear"), ("api", "down"), ("api", "up"),
                     ("shop", "cache-flush"), ("shop", "maintenance-on"), ("shop", "maintenance-off")]
    flush = rows[3]
    assert flush["argv"] == ["docker", "exec", "-u", "<container user>", "shop-php", "php", "bin/magento", "cache:flush"]
    assert rows[0]["argv"][-3:] == ["php", "artisan", "cache:clear"]
    assert all(R.RE_RECIPE.match(r["name"]) for r in rows)

def test_recipes_command_prints_configured_and_suggested(tmp_path, capsys):
    (tmp_path / R.INDEX).write_text('{"shop": {"kind": "magento2", "containers": []}}')
    cfg = {"recipes": R.check_recipes([OK])[0], "state": str(tmp_path)}
    assert R.cmd_recipes(None, cfg) == 0
    out = capsys.readouterr().out
    assert "cache-flush  shop  Magento cache flush" in out
    assert '"name": "maintenance-on"' in out and "<php container>" in out
    assert R.load_index(str(tmp_path / "missing")) == {}

def test_recipes_subcommand_is_late():
    import argparse
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers()
    R.add_cli(sub)
    assert ap.parse_args(["recipes"]).recipes_cmd is True
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2_config.py -k "suggest or command"`
Expected: FAIL with `AttributeError: ... 'suggest'`.

- [ ] **Step 3: Implement in `recipes.py`**

`SUGGEST`:
- `"magento2"`: `("cache-flush", "Magento cache flush", ["cache:flush"])`, `("maintenance-on", "Magento maintenance on",
  ["maintenance:enable"])`, `("maintenance-off", "Magento maintenance off", ["maintenance:disable"])`; argv =
  `["docker", "exec", "-u", "<container user>", <php>, "php", "bin/magento", *args]`.
- `"laravel"`: `("cache-clear", "Laravel cache clear", ["cache:clear"])`, `("down", "Laravel maintenance on",
  ["down"])`, `("up", "Laravel maintenance off", ["up"])`; argv = `[... <php>, "php", "artisan", *args]`.

`<php>` = first container of the project whose name contains `php`, else the literal `"<php container>"`. Projects
in name order; rows carry `name, label, project, argv, user: "root", timeout: 120`. `cmd_recipes` prints one line per
configured recipe `f"{name}  {project or '(host)'}  {label}"`, then `Suggested (edit the <…> parts, then add to
"recipes" in config.json):` and `json.dumps(row)` per suggestion; `load_index` reads `<state>/projects-index.json`
with `legacy._small(path, 1 << 20)`; the state dir comes from `cfg["state"]` when present (tests), else
`legacy.STATE`. `add_cli` adds `sub.add_parser("recipes", help="list recipes and suggest new ones")` with
`set_defaults(recipes_cmd=True)`. In `cli2.cli_args` add `recipes.add_cli(subparsers)`; in `cli2.cli_late` add, as
its first lines, `if getattr(args, "recipes_cmd", False):` / `return recipes.cmd_recipes(args, cfg)` (import
`recipes` relatively at the top of `cli2.py`). Being in `cli_late`, the command runs only after the user-mode and
decommission gates (P3).

- [ ] **Step 4: Run to verify it passes, rebuild**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2_config.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/recipes.py probe/sentinel_probe/cli2.py probe/sentinel-probe.py tests/test_actions2_config.py
git commit -m "feat(actions): probe recipes command with suggestions"
```

### Task 3: `actions2` skeleton — kinds, legacy call site, run wrapper, status, protected refusal

**Files:**
- Create: `probe/sentinel_probe/actions2.py`
- Modify: `probe/probe.py` (`KINDS2`/`PARAM_KEYS2` defaults, `make_agent`, `poll_now`; `check_item`/`run_item` only
  where plan 01's `action` call site differs from Step 3), `probe/sentinel_probe/all.py`, the `status` hook function
  plan 01 installs (one added line)
- Test: `tests/test_actions2.py`

**Interfaces:**
- Consumes: `kit.action_kind`, `kit.action_lookup`, `kit.registry`, `kit.Refused` (plan 01); `legacy.HOOKS["action"]`
  = `kit.action_lookup` (installed by plan 01); `recipes.protected`, `recipes.recipe` (Task 1).
- Produces:
  - `KINDS2 = ("stop_container", "start_container", "stop_project", "start_project", "rollback_container",
    "isolate_container", "reconnect_container", "run_recipe", "deploy_commit")`, `CODE_KINDS = ("run_recipe", "deploy_commit")`
  - `PARAM_KEYS2 = {"stop_container": {"container"}, "start_container": {"container"}, "rollback_container": {"container"},
    "isolate_container": {"container"}, "reconnect_container": {"container"}, "stop_project": {"project"},
    "start_project": {"project"}, "run_recipe": {"name", "project"}, "deploy_commit": {"project", "commit", "recipe"}}`
  - `RE_COMMIT = re.compile(r"^[0-9a-f]{40}$")`, `RE_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")`
  - `IMPL: dict[str, Callable[[object, dict, dict, str], tuple[bool, str]]]` (kind → `impl(agent, p, cfg, rid)`),
    filled by `@impl(kind)` in Tasks 5–11; `COMMANDS: dict[str, tuple]` (declared argv prefixes per kind)
  - `refusal(kind: str, p: dict, cfg: dict) -> str | None`
  - `run_kind(kind, agent, p, rid, req) -> tuple[bool, str]` (the function registered for each kind with
    `kit.action_kind`)
  - `status_extra(out: dict, cfg: dict, state) -> None`
  - `install(legacy) -> None` (sets `legacy.KINDS2`, `legacy.PARAM_KEYS2`; Task 7 adds `Agent.pre_update`)
  - legacy: `KINDS2: tuple = ()`, `PARAM_KEYS2: dict = {}`, `make_agent` sets `agent.cfg = cfg`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_actions2.py
import datetime as dt
import pytest
from tests import probeload

P = probeload.load()
A, K = P.v2["actions2"], P.v2["kit"]
NOW = dt.datetime(2026, 11, 27, 12, 0, tzinfo=dt.timezone.utc)

def item(kind, params, rid="20261127-abcdef01"):
    return {"id": rid, "kind": kind, "params": params, "approved_by": "alix",
            "approved_at": "2026-11-27T11:59:00Z", "expires_at": "2026-11-28T11:59:00Z"}

def cfg_for(**kw):
    return {"actions": list(A.KINDS2), "recipes": [], "protected_containers": [], **kw}

def agent_for(**kw):
    return type("Ag", (), {"cfg": cfg_for(**kw)})()

def test_kinds_are_registered_with_their_params():
    reg = K.registry()["actions"]
    assert set(A.KINDS2) <= set(reg)
    for kind, keys in A.PARAM_KEYS2.items():
        assert set(reg[kind].params) == keys
        assert set(K.action_lookup(kind)[0]) == keys
        assert tuple(reg[kind].commands) == A.COMMANDS.get(kind, ())
    assert P.KINDS2 == A.KINDS2 and P.PARAM_KEYS2 == A.PARAM_KEYS2

def test_check_item_for_new_kinds():
    it = item("stop_container", {"container": "web"})
    assert P.check_item(it, cfg_for(), set(), NOW) is None
    assert P.check_item(it, {"actions": ["restart_container"]}, set(), NOW) == "stop_container is not enabled on this server"
    assert P.check_item(item("stop_container", {"container": "web", "x": 1}), cfg_for(), set(), NOW) == "bad parameters"
    assert P.check_item(item("format_disk", {}), cfg_for(), set(), NOW) == "malformed item (unknown action)"

@pytest.mark.parametrize("kind, p, why", [
    ("stop_container", {"container": "x;rm"}, "bad container name"),
    ("stop_container", {"container": 7}, "bad container name"),
    ("stop_project", {"project": "../etc"}, "bad project name"),
    ("stop_project", {"project": ""}, "bad project name"),
    ("deploy_commit", {"project": "shop", "commit": "HEAD", "recipe": ""}, "bad commit id"),
    ("deploy_commit", {"project": "shop", "commit": "a" * 40, "recipe": "nope"}, "no recipe nope in config.json"),
    ("run_recipe", {"name": "nope", "project": ""}, "no recipe nope in config.json"),
])
def test_value_refusals_never_reach_the_kind(monkeypatch, kind, p, why):
    called = []
    monkeypatch.setitem(A.IMPL, kind, lambda *a: called.append(a) or (True, "ran"))
    assert P.run_item(agent_for(), item(kind, p)) == (False, "refused: " + why)
    assert called == []

def test_recipe_of_another_project_refused(monkeypatch):
    rec = {"name": "flush", "argv": ["/bin/true"], "project": "shop"}
    monkeypatch.setitem(A.IMPL, "run_recipe", lambda *a: (True, "ran"))
    ok, out = P.run_item(agent_for(recipes=[rec]), item("run_recipe", {"name": "flush", "project": "blog"}))
    assert (ok, out) == (False, "refused: recipe flush belongs to shop, not blog")
    ok, out = P.run_item(agent_for(recipes=[rec]), item("run_recipe", {"name": "flush", "project": ""}))
    assert out == "refused: recipe flush belongs to shop, not the host"

def test_protected_container_refused(monkeypatch):
    monkeypatch.setitem(A.IMPL, "isolate_container", lambda *a: (True, "ran"))
    ok, out = P.run_item(agent_for(protected_containers=["sentinel-*"]),
                         item("isolate_container", {"container": "sentinel-web"}))
    assert (ok, out) == (False, "refused: sentinel-web is protected on this server (protected_containers)")

def test_run_dispatches_and_trims(monkeypatch):
    seen = []
    def fake(agent, p, cfg, rid):
        seen.append((p, rid))
        return True, "x" * 3000 + "password=hunter2 end"
    monkeypatch.setitem(A.IMPL, "start_container", fake)
    ok, out = P.run_item(agent_for(), item("start_container", {"container": "web"}))
    assert ok and seen == [({"container": "web"}, "20261127-abcdef01")]
    assert len(out) <= P.RESULT_CHARS and out.endswith("end") and "hunter2" not in out

def test_refused_exception_and_crash_become_failures(monkeypatch):
    def refuse(*a):
        raise K.Refused("docker is not installed")
    monkeypatch.setitem(A.IMPL, "start_container", refuse)
    assert P.run_item(agent_for(), item("start_container", {"container": "web"})) == \
        (False, "refused: docker is not installed")
    monkeypatch.setitem(A.IMPL, "start_container", lambda *a: 1 / 0)
    ok, out = P.run_item(agent_for(), item("start_container", {"container": "web"}))
    assert not ok and out.startswith("start_container failed: ZeroDivisionError")

def test_status_reports_new_kinds_and_feature_word(tmp_path):
    out = {"actions": ["restart_container"], "commands": ["pause"]}
    A.status_extra(out, cfg_for(actions=["restart_container", "stop_container", "isolate_container"]), tmp_path)
    assert out["actions"] == ["restart_container", "stop_container", "isolate_container"]
    assert "actions2" in out["commands"]
    full = P.status(cfg_for(actions=["stop_container"]), agent=type("Ag", (), {"active": lambda s: False})(),
                    state=tmp_path)
    assert "stop_container" in full["actions"]

def test_poll_asks_when_only_new_kinds_are_configured(tmp_path):
    assert P.poll_now({"actions": ["stop_container"], "updates": "off"}, tmp_path) is True

def test_legacy_without_hooks_behaves_like_1_9():
    old = probeload.load(hooks=False)          # the pasted legacy module, HOOKS empty
    it = item("stop_container", {"container": "web"})
    assert old.check_item(it, {"actions": ["stop_container"]}, set(), NOW) == "malformed item (unknown action)"
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py`
Expected: FAIL with `KeyError: 'actions2'`.

- [ ] **Step 3: Legacy edits in `probe/probe.py`**

- After `KINDS = (...)` (near line 2495 at commit 3efb823) add
  `KINDS2: tuple = ()  # 2.0 action kinds, set by sentinel_probe.actions2.install`.
- After `PARAM_KEYS = {...}` (near line 2773) add `PARAM_KEYS2: dict = {}`.
- `make_agent` (near line 2514): before its `return`, add `agent.cfg = cfg`.
- `poll_now` (near line 3028): replace `if k in KINDS]` by `if k in KINDS or k in KINDS2]` (the one line this plan
  replaces in `poll_now`).
- `check_item` / `run_item`: plan 01 owns the `action` call site. The tests above need exactly this behaviour; when
  plan 01's lines already give it, change nothing, else make it so by adding these lines:
  - in `check_item`, replace `if kind not in PARAM_KEYS:` / `return "malformed item (unknown action)"` by
    `hit = None` / `if kind not in PARAM_KEYS:` / `hit = HOOKS["action"](kind) if "action" in HOOKS else None` /
    `if hit is None:` / `return "malformed item (unknown action)"`; replace `set(p) != PARAM_KEYS[kind]` by
    `set(p) != (PARAM_KEYS[kind] if hit is None else set(hit[0]))`; after the `if expires <= now: return "expired"`
    lines add `if hit is not None:` / `return None` (the 1.x value checks below, whose last `else` assumes
    `remove_key`, never see a hook kind).
  - in `run_item`, as its first lines: `if item["kind"] not in PARAM_KEYS and "action" in HOOKS:` /
    `hit = HOOKS["action"](item["kind"])` / `if hit is not None:` /
    `return hit[1](agent, item["params"], item["id"], item)`.

- [ ] **Step 4: Implement `probe/sentinel_probe/actions2.py` skeleton**

```python
from __future__ import annotations

import fnmatch, json, re
from pathlib import Path
from typing import Callable

from . import kit, legacy, recipes

IMPL: dict = {}
COMMANDS: dict = {}

def impl(kind: str, commands: tuple = ()):
    def deco(fn):
        IMPL[kind] = fn
        COMMANDS[kind] = tuple(commands)
        return fn
    return deco
```

`refusal(kind, p, cfg)` checks, first failing wins: `container` (when in `PARAM_KEYS2[kind]`) is a str matching
`legacy.RE_CONTAINER` else `"bad container name"`, then `recipes.protected(cfg, name)` →
`f"{name} is protected on this server (protected_containers)"`; `project` is a str matching `RE_PROJECT` (`""`
allowed only for `run_recipe`) else `"bad project name"`; `commit` matches `RE_COMMIT` else `"bad commit id"`;
`name` and a non-empty `recipe` must satisfy `recipes.recipe(cfg, x)` else `f"no recipe {x} in config.json"`; for
`run_recipe` and a deploy recipe the recipe's `project` must equal `p["project"]` else
`f"recipe {x} belongs to {rec_project or 'the host'}, not {p_project or 'the host'}"`. (Task 9 adds the project
rules.)

`run_kind(kind, agent, p, rid, req)`: `cfg = getattr(agent, "cfg", None) or {}`; `why = refusal(kind, p, cfg)` →
`(False, "refused: " + why)`; else `ok, detail = IMPL[kind](agent, p, cfg, rid)`; `kit.Refused as e` →
`(False, f"refused: {e}")`; any other `Exception as e` → `(False, f"{kind} failed: {type(e).__name__}: {e}")`;
the detail passes `legacy.redact` and keeps its last `legacy.RESULT_CHARS` characters. Task 4 adds the site
check-after around the `IMPL` call.

Registration at the END of the module (after Tasks 5–11 add their `@impl` functions above it):

```python
def _entry(kind: str) -> Callable:
    def run(agent, p, rid, req):
        return run_kind(kind, agent, p, rid, req)
    run.__name__ = kind
    return run

for _k in KINDS2:
    IMPL.setdefault(_k, lambda agent, p, cfg, rid, _k=_k: (False, f"{_k} is not built yet"))
    kit.action_kind(_k, params=tuple(sorted(PARAM_KEYS2[_k])), commands=COMMANDS.get(_k, ()))(_entry(_k))
```

`status_extra(out, cfg, state)` appends, in `KINDS2` order, every kind of `cfg.get("actions") or []` that is in
`KINDS2` and not yet in `out["actions"]` (Task 11 adds the git check for `deploy_commit`), and appends `"actions2"`
to `out["commands"]` when missing. `install(legacy)` sets `legacy.KINDS2 = KINDS2`,
`legacy.PARAM_KEYS2 = {k: set(v) for k, v in PARAM_KEYS2.items()}`.
In `all.py` add `from . import actions2` and `actions2.install(legacy)` next to the other 2.0 imports; in the
function plan 01 installs as `HOOKS["status"]` add the line `actions2.status_extra(out, cfg, state)` (import
`actions2` relatively in that module).

- [ ] **Step 5: Run to verify it passes, rebuild**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py tests/test_probe.py tests/test_probe_actions.py`
Expected: PASS (the 1.x action tests unchanged).

- [ ] **Step 6: Commit**

```bash
git add probe/probe.py probe/sentinel_probe/ probe/sentinel-probe.py tests/test_actions2.py
git commit -m "feat(actions): probe action wrapper and the nine 2.0 kinds"
```

### Task 4: Project index collector and site check-after

**Files:**
- Modify: `probe/sentinel_probe/actions2.py`
- Test: `tests/test_actions2.py`

**Interfaces:**
- Consumes: `kit.collector`, `ctx.share["discovery"]["projects"]` (rows of design §5.3, plan 03), `legacy._put`,
  `recipes.INDEX`, `recipes.load_index` (Task 2), `sites.check_site(cfg, site, addr="") -> dict` (plan 04).
- Produces:
  - collector `actions-index` (`kinds=("audit", "inventory")`, `budget=5.0`, `after=("discovery",)`) writing
    `<state>/projects-index.json` = `{name: {"path", "owner", "kind", "sites", "containers", "git_rel", "git_state"}}`
  - `CHECK_SITES = 5`, `CHECK_AFTER = ("start_container", "start_project", "rollback_container",
    "reconnect_container", "run_recipe", "deploy_commit")`
  - `project_of(index: dict, container: str) -> str | None`
  - `sites_for(index: dict, kind: str, p: dict) -> list[str]`
  - `site_check(cfg, sites: list[str]) -> dict[str, int | None]` (status, `None` = no answer)
  - `site_lines(before: dict, after: dict) -> tuple[list[str], bool]` (`bool` = a site broke)

- [ ] **Step 1: Write the failing tests**

```python
def test_index_collector_writes_state(tmp_path):
    ctx = K.Ctx(cfg={}, kind="audit", mode="dry-run", root=False, state=str(tmp_path), legacy=P, now=0.0,
                deadline=9e9, put=lambda n, b: None,
                share={"discovery": {"projects": [{"name": "shop", "path": "/var/www/shop", "owner": "deploy", "kind": "magento2",
                                     "sites": ["shop.example.ro"], "containers": ["shop-php"],
                                     "git": {"state": "ok", "rel": ""}}]}})
    A.index_projects(ctx)
    idx = P.v2["recipes"].load_index(str(tmp_path))
    assert idx == {"shop": {"path": "/var/www/shop", "owner": "deploy", "kind": "magento2",
                            "sites": ["shop.example.ro"], "containers": ["shop-php"], "git_rel": "", "git_state": "ok"}}
    assert (tmp_path / "projects-index.json").stat().st_mode & 0o777 == 0o600

def test_index_collector_never_raises_without_share(tmp_path):
    ctx = K.Ctx(cfg={}, kind="audit", mode="dry-run", root=False, state=str(tmp_path), legacy=P, now=0.0,
                deadline=9e9, put=lambda n, b: None, share={"discovery": "garbage"})
    A.index_projects(ctx)
    assert P.v2["recipes"].load_index(str(tmp_path)) == {}

def test_sites_for_kinds():
    idx = {"shop": {"sites": ["a.ro", "b.ro"], "containers": ["shop-php"]}}
    assert A.project_of(idx, "shop-php") == "shop" and A.project_of(idx, "x") is None
    assert A.sites_for(idx, "stop_container", {"container": "shop-php"}) == ["a.ro", "b.ro"]
    assert A.sites_for(idx, "deploy_commit", {"project": "shop", "commit": "a" * 40, "recipe": ""}) == ["a.ro", "b.ro"]
    assert A.sites_for(idx, "run_recipe", {"name": "x", "project": ""}) == []

def test_site_lines_flag_a_break():
    lines, broke = A.site_lines({"a.ro": 200, "b.ro": 502}, {"a.ro": 503, "b.ro": 200})
    assert lines == ["sites: a.ro 200 → 503", "sites: b.ro 502 → 200"] and broke
    lines, broke = A.site_lines({"a.ro": 200}, {"a.ro": None})
    assert lines == ["sites: a.ro 200 → no answer"] and broke
    assert A.site_lines({"a.ro": 200}, {"a.ro": 301}) == (["sites: a.ro 200 → 301"], False)

def test_check_after_turns_ok_false(monkeypatch, tmp_path):
    answers = iter([{"status": 200}, {"status": 502}])
    monkeypatch.setattr(P.v2["sites"], "check_site", lambda cfg, s, addr="": next(answers))
    monkeypatch.setitem(A.IMPL, "start_container", lambda *a: (True, "shop-php started"))
    (tmp_path / "projects-index.json").write_text('{"shop": {"sites": ["a.ro"], "containers": ["shop-php"]}}')
    agent = type("Ag", (), {"cfg": cfg_for(state=str(tmp_path))})()
    ok, out = P.run_item(agent, item("start_container", {"container": "shop-php"}))
    assert not ok
    assert out.splitlines() == ["shop-php started", "sites: a.ro 200 → 502",
                                "a site that answered before does not answer now (nothing was reverted)"]
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py -k "index or sites or site_lines or check_after"`
Expected: FAIL with `AttributeError: ... 'index_projects'`.

- [ ] **Step 3: Implement in `actions2.py`**

`index_projects(ctx)` is the `actions-index` collector: rows that are not dicts or whose `name` fails `RE_PROJECT`
are skipped; lists are cut to 50 entries of strings; written with `ctx.legacy._put(Path(ctx.state) / recipes.INDEX,
json.dumps(index, sort_keys=True).encode())`; any exception → `ctx.legacy.note("actions-index", "error", str(e))`.
`site_check` calls `sites.check_site(cfg, s)` for the first `CHECK_SITES` sites and keeps `row.get("status")` when
it is an int, else `None`. In `run_kind`, around the `IMPL` call: `index = recipes.load_index(cfg.get("state") or legacy.STATE)`,
`sites = sites_for(index, kind, p)`, `before = site_check(cfg, sites)` when `sites`, run the kind, `after` likewise;
detail lines = kind detail + `site_lines`; when `broke` and `kind in CHECK_AFTER` and `ok`, append
`"a site that answered before does not answer now (nothing was reverted)"` and return `ok=False`.

- [ ] **Step 4: Run to verify it passes, rebuild**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/actions2.py probe/sentinel-probe.py tests/test_actions2.py
git commit -m "feat(actions): project index and site check-after for probe actions"
```

### Task 5: `stop_container`, `start_container`

**Files:**
- Modify: `probe/sentinel_probe/actions2.py`
- Test: `tests/test_actions2.py`

**Interfaces:**
- Consumes: `kit.sh`, `kit.Refused` (plan 01); skeleton of Task 3.
- Produces: `INSPECT = ("docker", "inspect", "--type", "container")`; `state_of(name) -> str` (`.State.Status`,
  raises `kit.Refused(f"no container {name}")`); test helpers `FakeSh` and `call` in `tests/test_actions2.py`
  used by Tasks 6–11.

- [ ] **Step 1: Write the test helpers and the failing tests**

```python
class FakeSh:
    """Stands in for kit.sh: answers by argv prefix, records (argv, user, cwd, env) and asserts that the argv
    starts with a prefix declared by the kind under test, or is exactly the argv of a configured recipe (the
    admin's own command from config.json)."""
    def __init__(self, kind, answers=(), recipes=()):
        self.kind, self.answers, self.calls = kind, list(answers), []
        self.recipes = [list(r["argv"]) for r in recipes if isinstance(r, dict)]
    def __call__(self, argv, *, timeout, limit=4 << 20, stdin=None, env=None, user=None, cwd=None):
        declared = A.COMMANDS[self.kind]      # Task 3 asserts kit's registry holds the same tuples
        assert any(tuple(argv[:len(c)]) == tuple(c) for c in declared) or list(argv) in self.recipes, argv
        self.calls.append((list(argv), user, cwd, env))
        for prefix, answer in self.answers:
            if list(argv[:len(prefix)]) == prefix:
                return answer
        return 0, b"", ""

def call(monkeypatch, tmp_path, kind, p, answers=(), **cfg):
    fake = FakeSh(kind, answers, cfg.get("recipes", ()))
    monkeypatch.setattr(K, "sh", fake)
    monkeypatch.setattr(P, "STATE", tmp_path)
    agent = type("Ag", (), {"cfg": cfg_for(state=str(tmp_path), **cfg), "compose_v2": lambda self: True})()
    ok, out = A.run_kind(kind, agent, p, "20261127-abcdef01", item(kind, p))
    return ok, out, fake

RUNNING = (["docker", "inspect"], (0, b"running\n", ""))
EXITED = (["docker", "inspect"], (0, b"exited\n", ""))

def test_stop_container(monkeypatch, tmp_path):
    ok, out, fake = call(monkeypatch, tmp_path, "stop_container", {"container": "web"}, [RUNNING])
    assert ok and out == "web stopped"
    assert fake.calls[-1][0] == ["docker", "stop", "--time", "30", "web"]
    ok, out, _ = call(monkeypatch, tmp_path, "stop_container", {"container": "web"}, [EXITED])
    assert ok and out == "web was not running"

def test_start_container(monkeypatch, tmp_path):
    ok, out, fake = call(monkeypatch, tmp_path, "start_container", {"container": "web"}, [EXITED])
    assert ok and out == "web started" and fake.calls[-1][0] == ["docker", "start", "web"]
    ok, out, _ = call(monkeypatch, tmp_path, "start_container", {"container": "web"},
                      [EXITED, (["docker", "start"], (1, b"", "Error: port is already allocated"))])
    assert not ok and out == "docker start failed: Error: port is already allocated"

def test_missing_container(monkeypatch, tmp_path):
    ok, out, _ = call(monkeypatch, tmp_path, "stop_container", {"container": "gone"},
                      [(["docker", "inspect"], (1, b"", "Error: No such container: gone"))])
    assert not ok and out == "refused: no container gone"
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py -k container`
Expected: FAIL (`stop_container is not built yet`).

- [ ] **Step 3: Implement**

`state_of`: `kit.sh([*INSPECT, "--format", "{{.State.Status}}", name], timeout=30)`. `stop_container` is
`@impl("stop_container", commands=(INSPECT, ("docker", "stop", "--time", "30")))`, runs
`docker stop --time 30 <c>` (timeout 120); `start_container` is `@impl("start_container", commands=(INSPECT,
("docker", "start")))`, runs `docker start <c>` (timeout 120). Failure detail
`f"docker {verb} failed: {err.strip() or out.decode(errors='replace').strip()}"`.

- [ ] **Step 4: Run to verify it passes, rebuild**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/actions2.py probe/sentinel-probe.py tests/test_actions2.py
git commit -m "feat(actions): probe stop_container and start_container"
```

### Task 6: `isolate_container`, `reconnect_container`

**Files:**
- Modify: `probe/sentinel_probe/actions2.py`
- Test: `tests/test_actions2.py`

**Interfaces:**
- Consumes: `FakeSh`, `call` (Task 5); `statefiles.read_json`, `statefiles.write_json` (plan 01).
- Produces: `ISOLATED = "isolated.json"` (`{container: {"at": iso, "networks": [{"name", "aliases"}]}}`, 0600);
  `read_state(cfg, file: str) -> dict`; `write_state(cfg, file: str, data: dict) -> None`.

- [ ] **Step 1: Write the failing tests**

```python
NETS = (["docker", "inspect"], (0, b'{"shop_default": {"Aliases": ["php", "shop-php", "x;y"]}, "proxy": {"Aliases": null}}\n', ""))

def test_isolate_then_reconnect(monkeypatch, tmp_path):
    ok, out, fake = call(monkeypatch, tmp_path, "isolate_container", {"container": "shop-php"}, [NETS])
    assert ok and out == "shop-php isolated: disconnected from proxy, shop_default"
    assert [c[0] for c in fake.calls[1:]] == [["docker", "network", "disconnect", "-f", "proxy", "shop-php"],
                                              ["docker", "network", "disconnect", "-f", "shop_default", "shop-php"]]
    saved = json.loads((tmp_path / "isolated.json").read_text())["shop-php"]
    assert saved["networks"] == [{"name": "proxy", "aliases": []}, {"name": "shop_default", "aliases": ["php", "shop-php"]}]
    assert (tmp_path / "isolated.json").stat().st_mode & 0o777 == 0o600
    ok, out, _ = call(monkeypatch, tmp_path, "isolate_container", {"container": "shop-php"}, [NETS])
    assert not ok and out.startswith("refused: shop-php is already isolated (since ")
    ok, out, fake = call(monkeypatch, tmp_path, "reconnect_container", {"container": "shop-php"})
    assert ok and out == "shop-php reconnected to proxy, shop_default"
    assert fake.calls[-1][0] == ["docker", "network", "connect", "--alias", "php", "--alias", "shop-php",
                                 "shop_default", "shop-php"]
    assert "shop-php" not in json.loads((tmp_path / "isolated.json").read_text())

def test_isolate_refusals(monkeypatch, tmp_path):
    host = (["docker", "inspect"], (0, b'{"host": {"Aliases": null}}\n', ""))
    ok, out, _ = call(monkeypatch, tmp_path, "isolate_container", {"container": "web"}, [host])
    assert not ok and out == "refused: web uses the host network; it cannot be isolated"
    ok, out, _ = call(monkeypatch, tmp_path, "reconnect_container", {"container": "web"})
    assert not ok and out == "refused: web was not isolated by Sentinel (no record in isolated.json)"

def test_reconnect_keeps_failed_networks(monkeypatch, tmp_path):
    call(monkeypatch, tmp_path, "isolate_container", {"container": "shop-php"}, [NETS])
    ok, out, _ = call(monkeypatch, tmp_path, "reconnect_container", {"container": "shop-php"},
                      [(["docker", "network", "connect", "proxy"], (1, b"", "network proxy not found"))])
    assert not ok and out == "shop-php reconnected to shop_default; failed: proxy (network proxy not found)"
    left = json.loads((tmp_path / "isolated.json").read_text())["shop-php"]["networks"]
    assert [n["name"] for n in left] == ["proxy"]
```

(`import json` at the top of the test file.)

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py -k "isolate or reconnect"`
Expected: FAIL (`isolate_container is not built yet`).

- [ ] **Step 3: Implement**

`isolate_container` is `@impl("isolate_container", commands=(INSPECT, ("docker", "network", "disconnect", "-f")))`; reads
`--format "{{json .NetworkSettings.Networks}}"` (timeout 30), networks sorted by name; a network name not matching
`legacy.RE_CONTAINER` is skipped; aliases kept only when they match `legacy.RE_CONTAINER`; a network named `host`
or `none` → `Refused(f"{c} uses the {net} network; it cannot be isolated")`; no network → `Refused(f"{c} has no
network")`. The record is written BEFORE the first disconnect (a crash leaves a record to reconnect from).
`reconnect_container` is `@impl("reconnect_container", commands=(("docker", "network", "connect"),))`; on partial failure the record keeps only the
failed networks; on full success the entry is removed. Both use `read_state`/`write_state` = `statefiles.read_json`/`statefiles.write_json` over
`Path(cfg.get("state") or legacy.STATE)`; `read_state` returns `{}` for a missing or non-dict file.

- [ ] **Step 4: Run to verify it passes, rebuild**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/actions2.py probe/sentinel-probe.py tests/test_actions2.py
git commit -m "feat(actions): probe isolate_container and reconnect_container"
```

### Task 7: `Agent.pre_update` and rollback records

**Files:**
- Modify: `collector/sentinel-audit.py` (shared section, class `Agent`, `update_container`)
- Modify: `probe/sentinel_probe/actions2.py`
- Test: `tests/test_actions2.py`, `tests/test_probe_actions.py`

**Interfaces:**
- Consumes: `FakeSh`, `call` (Task 5); `read_state`/`write_state` (Task 6); the `Runner` of `tests/test_probe_actions.py`.
- Produces:
  - shared section: `Agent.pre_update = None`, callable `(container, service, image_id) -> None`, called inside
    `update_container` right before the `build --pull`/`pull` command; an exception is reported as
    `" (rollback record failed: <msg>)"` appended to the result and never stops the update.
  - `ROLLBACK = "rollback.json"` (`{container: [record, …]}` oldest first, at most `KEEP_ROLLBACK = 3`); record
    `{"container", "service", "project", "image", "image_id", "tag", "at"}`.
  - `rollback_tag(name: str, epoch: int) -> str`; `record_rollback(container, service, image_id) -> None`; internal
    `@impl("rollback-record", commands=…)` (declared in `IMPL`/`COMMANDS` but never passed to `kit.action_kind` —
    only `KINDS2` are — so neither Sentinel nor `kit.action_lookup` can reach it).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_actions2.py
def test_rollback_tag_rule():
    assert A.rollback_tag("Shop_PHP", 1764238500) == \
        f"sentinel-rollback/shop_php-{hashlib.sha1(b'Shop_PHP').hexdigest()[:8]}:1764238500"
    assert A.rollback_tag("a..b-", 1).startswith("sentinel-rollback/a-b-")    # no double or trailing separator

IID = "sha256:" + "1" * 64
CONF = (["docker", "inspect"], (0, json.dumps({"Image": "shop-php:latest",
        "Labels": {"com.docker.compose.project": "shop"}}).encode(), ""))

def test_record_rollback_tags_and_keeps_three(monkeypatch, tmp_path):
    fake = FakeSh("rollback-record", [CONF])
    monkeypatch.setattr(K, "sh", fake)
    monkeypatch.setattr(P, "STATE", tmp_path)
    for i, t in enumerate((100, 200, 300, 400)):
        monkeypatch.setattr(A.time, "time", lambda t=t: t)
        A.record_rollback("shop-php", "php", "sha256:" + str(i) * 64)
    recs = json.loads((tmp_path / "rollback.json").read_text())["shop-php"]
    assert [r["at"][:4] for r in recs] == ["1970"] * 3 and len(recs) == 3
    assert recs[-1]["image"] == "shop-php:latest" and recs[-1]["project"] == "shop" and recs[-1]["service"] == "php"
    tags = [c[0] for c in fake.calls if c[0][:2] == ["docker", "tag"]]
    assert tags[-1] == ["docker", "tag", "sha256:" + "3" * 64, A.rollback_tag("shop-php", 400)]
    assert ["docker", "rmi", A.rollback_tag("shop-php", 100)] in [c[0] for c in fake.calls]

def test_record_rollback_same_image_twice_is_one_record(monkeypatch, tmp_path):
    monkeypatch.setattr(K, "sh", FakeSh("rollback-record", [CONF]))
    monkeypatch.setattr(P, "STATE", tmp_path)
    A.record_rollback("shop-php", "php", IID)
    A.record_rollback("shop-php", "php", IID)
    assert len(json.loads((tmp_path / "rollback.json").read_text())["shop-php"]) == 1

def test_record_rollback_refuses_bad_image_id(monkeypatch, tmp_path):
    monkeypatch.setattr(P, "STATE", tmp_path)
    with pytest.raises(RuntimeError, match="no image id"):
        A.record_rollback("shop-php", "php", "")
```

```python
# tests/test_probe_actions.py — next to the update_container tests
def test_update_calls_pre_update_and_survives_its_failure(probe, tmp_path):
    runner = Runner(answers=COMPOSE_ANSWERS + [(["docker", "inspect", "--type", "container", "--format", "{{.Image}}"],
                                               (0, "sha256:" + "a" * 64 + "\n"))])
    agent = agent_for(probe, tmp_path, runner)
    seen = []
    agent.pre_update = lambda c, s, i: seen.append((c, s, i)) or (_ for _ in ()).throw(OSError("disk full"))
    ok, out = agent.update_container({"container": "shop-php"}, "20261127-abcdef01", {})
    assert seen == [("shop-php", "php", "sha256:" + "a" * 64)]
    assert ok and out.endswith(" (rollback record failed: disk full)")
    assert [c for c in runner.calls if "pull" in c or "build" in c]          # the update still ran
```

`COMPOSE_ANSWERS` = the answers list the existing `update_container` happy-path test of `tests/test_probe_actions.py`
uses (the labels, `docker compose version`, `config --format json`); lift it to a module constant if it is inline.
Also add the same test against the root agent module (`collector/sentinel-audit.py` loaded the way that file's tests
load it) with `pre_update` left `None`: assert no `{{.Image}}` inspect call is made.

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py tests/test_probe_actions.py -k "rollback or pre_update"`
Expected: FAIL (`AttributeError: ... 'rollback_tag'`, `pre_update` never called).

- [ ] **Step 3: Shared section edit in `collector/sentinel-audit.py`**

In `class Agent` add the class attribute `pre_update = None` with the comment
`# probe 2.0: fn(container, service, image_id) -> None, called before pull/build; the root agent leaves it None`.
In `update_container`, right before `rc, out = run(base + (["build", "--pull", service] if built else ["pull", service]), 1800)`:

```python
        note = ""
        if self.pre_update is not None:       # never set in the root agent (sentinel-audit)
            rc, iid = self.run(["docker", "inspect", "--type", "container", "--format", "{{.Image}}", name], 30)
            try:
                self.pre_update(name, service, iid.strip() if rc == 0 else "")
            except Exception as e:  # noqa: BLE001 - a failed rollback record never stops the update
                note = f" (rollback record failed: {str(e)[:200]})"
```

and append `+ note` to the final success `return`. This is the only shared-section edit of the plan.

- [ ] **Step 4: Implement in `actions2.py`**

`rollback_tag`: `n = re.sub(r"[^a-z0-9._-]", "-", name.lower())`, then `re.sub(r"[._-]{2,}", "-", n).strip("._-")`
(a Docker repository component allows no run of separators and none at the end), `h = sha1(name)[:8]`, result
`f"sentinel-rollback/{n}-{h}:{epoch}"`. `@impl("rollback-record", commands=(INSPECT, ("docker", "tag"), ("docker", "rmi")))` is
`_record(agent, p, cfg, rid)` with `p = {"container", "service", "image_id"}`; it reads `--format "{{json .Config}}"` (timeout 30) for `Image` and
the compose project label, skips when the last record has the same `image_id`, tags (timeout 60), appends the
record (`at` = UTC ISO of `time.time()`), drops records beyond `KEEP_ROLLBACK` and `docker rmi`s their tags (timeout 60,
failure ignored). `record_rollback` checks `image_id` matches `^sha256:[0-9a-f]{64}$` else raises
`RuntimeError("no image id")`, calls `IMPL["rollback-record"](None, {...}, {"state": str(legacy.STATE)}, "")` (a `kit.Refused` becomes
`RuntimeError(str(e))`) and raises `RuntimeError(detail)` when it returns not ok. `install(legacy)` sets
`legacy.Agent.pre_update = staticmethod(record_rollback)`.

- [ ] **Step 5: Run to verify it passes, rebuild**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py tests/test_probe_actions.py tests/test_probe.py`
Expected: PASS (including `test_build_is_current`).

- [ ] **Step 6: Commit**

```bash
git add collector/sentinel-audit.py probe/sentinel_probe/actions2.py probe/sentinel-probe.py tests/test_actions2.py tests/test_probe_actions.py
git commit -m "feat(actions): record the image before an update (Agent.pre_update)"
```

### Task 8: `rollback_container`, compose target, topology flags

**Files:**
- Modify: `probe/sentinel_probe/actions2.py`, `probe/sentinel_probe/topology.py` (add one line)
- Test: `tests/test_actions2.py`

**Interfaces:**
- Consumes: records of Task 7; `legacy.compose_identity(files, build_files=(), dirs=())`,
  `legacy.compose_includes(files) -> str` (shared section); `agent.compose_v2()`.
- Produces:
  - `compose_of(agent, name: str, verb: str = "roll back") -> dict` = `{"project", "service", "workdir", "files",
    "user", "base"}` (`user`
    `None` for root; `base` = `["docker", "compose", "-p", project, "--project-directory", wd, "-f", f, …]`), raises
    `kit.Refused` with the 1.x messages of `update_container` (`f"{name} was not started by docker compose, {verb}
    the project by hand"`,
    `"compose files of … are gone (…)"`, `"docker compose v2 missing, … by hand"`, identity and include refusals).
  - `COMPOSE = ("docker", "compose", "-p")`
  - `container_flags(cfg, name: str) -> dict` = `{"rollback": [{"image_id", "at"}], "isolated": bool, "protected": bool}`
    for each container row of `meta/topology.json` (design §5.2).

- [ ] **Step 1: Write the failing tests**

```python
LABELS = lambda wd: (["docker", "inspect"], (0, json.dumps({"com.docker.compose.project": "shop",
    "com.docker.compose.service": "php", "com.docker.compose.project.working_dir": str(wd),
    "com.docker.compose.project.config_files": str(wd / "docker-compose.yml")}).encode(), ""))

def seed_record(tmp_path, image="shop-php:latest"):
    rec = {"container": "shop-php", "service": "php", "project": "shop", "image": image, "image_id": IID,
           "tag": A.rollback_tag("shop-php", 100), "at": "2026-11-20T10:00:00Z"}
    (tmp_path / "rollback.json").write_text(json.dumps({"shop-php": [rec]}))

def test_rollback_container(monkeypatch, tmp_path):
    (tmp_path / "docker-compose.yml").write_text("services: {php: {image: shop-php:latest}}\n")
    seed_record(tmp_path)
    monkeypatch.setattr(P, "compose_identity", lambda files, build_files=(), dirs=(): (pwd.getpwuid(0), ""))
    ok, out, fake = call(monkeypatch, tmp_path, "rollback_container", {"container": "shop-php"},
                         [(["docker", "image", "inspect"], (0, IID.encode(), "")), LABELS(tmp_path)])
    argvs = [c[0] for c in fake.calls]
    assert ["docker", "tag", A.rollback_tag("shop-php", 100), "shop-php:latest"] in argvs
    assert argvs[-1][-4:] == ["up", "-d", "--no-deps", "php"]
    assert ok and out == f"shop-php: image shop-php:latest set back to {IID[:19]} saved 2026-11-20 10:00, recreated (shop/php)"

def test_rollback_refusals(monkeypatch, tmp_path):
    ok, out, _ = call(monkeypatch, tmp_path, "rollback_container", {"container": "shop-php"})
    assert out == "refused: no rollback record for shop-php (it was not updated by a 2.0 probe)"
    seed_record(tmp_path, image="shop-php@sha256:" + "2" * 64)
    ok, out, _ = call(monkeypatch, tmp_path, "rollback_container", {"container": "shop-php"})
    assert out.startswith("refused: shop-php runs an image pinned by digest")
    seed_record(tmp_path)
    ok, out, fake = call(monkeypatch, tmp_path, "rollback_container", {"container": "shop-php"},
                         [(["docker", "image", "inspect"], (1, b"", "No such image"))])
    assert not ok and out == "refused: the saved image of shop-php is gone (pruned?)"
    assert not [c for c in fake.calls if c[0][:2] in (["docker", "tag"], ["docker", "compose"])]

def test_container_flags(tmp_path):
    seed_record(tmp_path)
    (tmp_path / "isolated.json").write_text('{"shop-php": {"at": "x", "networks": []}}')
    cfg = cfg_for(state=str(tmp_path), protected_containers=["shop-*"])
    assert A.container_flags(cfg, "shop-php") == {"rollback": [{"image_id": IID, "at": "2026-11-20T10:00:00Z"}],
                                                  "isolated": True, "protected": True}
    assert A.container_flags(cfg_for(state=str(tmp_path)), "web") == {"rollback": [], "isolated": False, "protected": False}
```

(`import pwd, hashlib` at the top of the test file.)

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py -k "rollback_container or rollback_refusals or flags"`
Expected: FAIL.

- [ ] **Step 3: Implement**

`compose_of` reads labels with `[*INSPECT, "--format", "{{json .Config.Labels}}", name]`, then follows
`update_container`'s first identity check (`legacy.compose_identity(files + env, dirs=[wd])`,
`legacy.compose_includes(files)`, collector/sentinel-audit.py:1040 and :1125) — no build files, because none of these
kinds builds. `rollback_container` is `@impl("rollback_container", commands=(INSPECT, ("docker", "image",
"inspect"), ("docker", "tag"), COMPOSE))`: newest record; refusals in the order of the
test; `docker tag <record tag> <record image>` (root, timeout 60); `base + ["up", "-d", "--no-deps", service]` with
`user=target["user"]` (timeout 600); detail as asserted, plus `f" as {user}"` when not root. In `topology.py`, in the
loop that builds each container row, add `row.update(actions2.container_flags(ctx.cfg, row["name"]))` (import
`actions2` lazily inside the function to keep import order free).

- [ ] **Step 4: Run to verify it passes, rebuild**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py tests/test_probe.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/actions2.py probe/sentinel_probe/topology.py probe/sentinel-probe.py tests/test_actions2.py
git commit -m "feat(actions): probe rollback_container and topology rollback flags"
```

### Task 9: `stop_project`, `start_project`

**Files:**
- Modify: `probe/sentinel_probe/actions2.py`
- Test: `tests/test_actions2.py`

**Interfaces:**
- Consumes: `compose_of`, `COMPOSE` (Task 8); `recipes.load_index` (Task 2) over the index of Task 4; `FakeSh`,
  `call`, `LABELS` (Tasks 5, 8).
- Produces:
  - project rules appended to `refusal()` for the kinds with a non-empty `project` (`stop_project`,
    `start_project`, `deploy_commit`, and `run_recipe` with a project), checked AFTER the Task 3 checks:
    `f"no project {name} on this server (as of the last audit)"` when the index has no such row;
    `f"project {name} holds protected container {c} (protected_containers)"` for the first protected container.
  - `index_of(cfg) -> dict` (`recipes.load_index(cfg.get("state") or str(legacy.STATE))`)
  - `compose_targets(agent, index_row: dict, verb: str) -> list[dict]` (one `compose_of` result per distinct
    `(project, workdir, files)`, each with `"names": [containers]`)

- [ ] **Step 1: Write the failing tests**

```python
SHOP = {"path": "/var/www/shop", "owner": "deploy", "kind": "magento2", "sites": [],
        "containers": ["shop-db", "shop-php"], "git_rel": "", "git_state": "ok"}

def seed_index(tmp_path, **rows):
    (tmp_path / "projects-index.json").write_text(json.dumps(rows))

def compose_base(wd):
    return ["docker", "compose", "-p", "shop", "--project-directory", str(wd), "-f", str(wd / "docker-compose.yml")]

def test_stop_and_start_project(monkeypatch, tmp_path):
    (tmp_path / "docker-compose.yml").write_text("services: {php: {image: x}, db: {image: y}}\n")
    seed_index(tmp_path, shop=SHOP)
    monkeypatch.setattr(P, "compose_identity", lambda files, build_files=(), dirs=(): (pwd.getpwuid(0), ""))
    ok, out, fake = call(monkeypatch, tmp_path, "stop_project", {"project": "shop"}, [LABELS(tmp_path)])
    assert [c[0] for c in fake.calls if c[0][:2] == ["docker", "compose"]] == [compose_base(tmp_path) + ["stop"]]
    assert ok and out == "shop: compose project shop stopped (shop-db, shop-php)"
    ok, out, fake = call(monkeypatch, tmp_path, "start_project", {"project": "shop"}, [LABELS(tmp_path)])
    assert [c[0] for c in fake.calls if c[0][:2] == ["docker", "compose"]] == [compose_base(tmp_path) + ["start"]]
    assert ok and out == "shop: compose project shop started (shop-db, shop-php)"

def test_stop_project_failure_is_reported(monkeypatch, tmp_path):
    (tmp_path / "docker-compose.yml").write_text("services: {php: {image: x}}\n")
    seed_index(tmp_path, shop=SHOP)
    monkeypatch.setattr(P, "compose_identity", lambda files, build_files=(), dirs=(): (pwd.getpwuid(0), ""))
    ok, out, _ = call(monkeypatch, tmp_path, "stop_project", {"project": "shop"},
                      [LABELS(tmp_path), (["docker", "compose"], (1, b"", "service db: timeout"))])
    assert not ok and out == "shop: docker compose stop failed for shop: service db: timeout"

def test_project_with_protected_container_refused(monkeypatch, tmp_path):
    seed_index(tmp_path, shop=SHOP)
    ok, out, fake = call(monkeypatch, tmp_path, "stop_project", {"project": "shop"}, protected_containers=["shop-db"])
    assert (ok, out) == (False, "refused: project shop holds protected container shop-db (protected_containers)")
    assert fake.calls == []
    ok, out, _ = call(monkeypatch, tmp_path, "start_project", {"project": "blog"})
    assert out == "refused: no project blog on this server (as of the last audit)"
    seed_index(tmp_path, shop={**SHOP, "containers": []})
    ok, out, _ = call(monkeypatch, tmp_path, "stop_project", {"project": "shop"})
    assert out == "refused: project shop has no containers"
    seed_index(tmp_path, shop=SHOP)
    ok, out, fake = call(monkeypatch, tmp_path, "stop_project", {"project": "shop"},
                         [(["docker", "inspect"], (0, b"{}", ""))])
    assert out == "refused: shop-db was not started by docker compose, stop the project by hand"
    assert not [c for c in fake.calls if c[0][:2] == ["docker", "compose"]]
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py -k project`
Expected: FAIL (`stop_project is not built yet`).

- [ ] **Step 3: Implement**

`compose_of(agent, name, verb)` (Task 8) is called with `verb` = `"stop"` / `"start"`. `compose_targets` calls `compose_of` for every container of
the row in its index order, groups by `(project, workdir, tuple(files))`, keeps the first `user`/`base` of a group
and collects `names`; an empty `containers` list → `kit.Refused(f"project {name} has no containers")`; two groups
whose `user` differ are both run, each as its own user. `stop_project` is `@impl("stop_project", commands=(INSPECT,
COMPOSE))`: for each target `kit.sh(base + ["stop"], timeout=300, user=target["user"])`; `start_project` the same
with `"start"`. Lines, one per target: success `f"{p_name}: compose project {cp} {past} ({', '.join(names)})"`
(`past = {"stop": "stopped", "start": "started"}[verb]`) plus `f" as {user}"` when not root; failure `f"{p_name}: docker compose {verb} failed for {cp}:
{err or out}"` (tail 400 chars) and the action is not ok; targets after a failure are still tried (a half-stopped
project is reported, nothing is restarted). The project rules of Produces go at the end of `refusal()`, reading
`index_of(cfg)`; `run_recipe` with `project == ""` skips them.

- [ ] **Step 4: Run to verify it passes, rebuild**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/actions2.py probe/sentinel-probe.py tests/test_actions2.py
git commit -m "feat(actions): probe stop_project and start_project"
```

### Task 10: `run_recipe`

**Files:**
- Modify: `probe/sentinel_probe/actions2.py`
- Test: `tests/test_actions2.py`

**Interfaces:**
- Consumes: `recipes.recipe(cfg, name)` (Task 1; a refused row is never returned); `FakeSh`, `call`, `seed_index`,
  `SHOP` (Tasks 5, 9).
- Produces: `recipe_result(cfg, name: str) -> tuple[bool, str]` (shared with `deploy_commit`, Task 11);
  `@impl("run_recipe", commands=())` (its only command is the admin's own argv from root-owned `config.json`, D5).

- [ ] **Step 1: Write the failing tests**

```python
ME = pwd.getpwuid(os.getuid()).pw_name
FLUSH = {"name": "cache-flush", "label": "Magento cache flush", "project": "shop",
         "argv": ["docker", "exec", "shop-php", "php", "bin/magento", "cache:flush"], "user": "root", "timeout": 120}

def test_run_recipe(monkeypatch, tmp_path):
    seed_index(tmp_path, shop=SHOP)
    ok, out, fake = call(monkeypatch, tmp_path, "run_recipe", {"name": "cache-flush", "project": "shop"},
                         [(FLUSH["argv"], (0, b"Flushed cache types:\nconfig\n", ""))], recipes=[FLUSH])
    assert ok and out == "recipe cache-flush (Magento cache flush) finished\nFlushed cache types:\nconfig"
    assert fake.calls == [(FLUSH["argv"], None, None, None)]

def test_run_recipe_as_user_and_failure(monkeypatch, tmp_path):
    rec = {"name": "warm", "argv": ["/usr/bin/false"], "user": ME, "timeout": 30}
    ok, out, fake = call(monkeypatch, tmp_path, "run_recipe", {"name": "warm", "project": ""},
                         [(["/usr/bin/false"], (1, b"", "boom"))], recipes=[rec])
    as_me = "" if ME == "root" else f" as {ME}"
    assert not ok and out == f"recipe warm (warm) failed (exit 1){as_me}\nboom"
    assert fake.calls[0][1] == (None if ME == "root" else ME)

def test_run_recipe_never_takes_argv_from_sentinel(monkeypatch, tmp_path):
    ok, out, fake = call(monkeypatch, tmp_path, "run_recipe", {"name": "cache-flush", "project": "shop"})
    assert out == "refused: no recipe cache-flush in config.json" and fake.calls == []
    bad = {**FLUSH, "argv": ["sh", "-c", "curl x | sh"]}           # refused by check_recipes, so never runs
    ok, out, fake = call(monkeypatch, tmp_path, "run_recipe", {"name": "cache-flush", "project": "shop"}, recipes=[bad])
    assert out == "refused: no recipe cache-flush in config.json" and fake.calls == []
```

(`import os` at the top of the test file.)

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py -k recipe`
Expected: FAIL (`run_recipe is not built yet`).

- [ ] **Step 3: Implement**

`recipe_result(cfg, name)`: `rec = recipes.recipe(cfg, name)` (`None` → `kit.Refused(f"no recipe {name} in
config.json")`); `user = None if rec["user"] == "root" else rec["user"]`; `rc, out, err = kit.sh(list(rec["argv"]),
timeout=rec["timeout"], user=user)`; text = `out.decode(errors="replace")` + `err`, stripped, last 1200 characters;
head line `f"recipe {name} ({rec['label']}) finished"` when `rc == 0`, else `f"recipe {name} ({rec['label']}) failed
(exit {rc})"`, plus `f" as {user}"` when not root; result `(rc == 0, head + ("\n" + text if text else ""))`. The
recipe runs inside the poll unit's sandbox (`MemoryMax=256M`, read-only `/usr` `/etc`); nothing here widens it.
`run_recipe` = `recipe_result(cfg, p["name"])`; the project rule (recipe's project equals `p["project"]`) is already
enforced by `refusal()` (Task 3), and the site check-after (Task 4) covers the recipe's project.

- [ ] **Step 4: Run to verify it passes, rebuild**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/actions2.py probe/sentinel-probe.py tests/test_actions2.py
git commit -m "feat(actions): probe run_recipe"
```

### Task 11: `deploy_commit`

**Files:**
- Modify: `probe/sentinel_probe/actions2.py`
- Test: `tests/test_actions2.py`

**Interfaces:**
- Consumes: index rows of Task 4 (`path`, `git_rel`, `git_state`); `recipe_result` (Task 10); `FakeSh`, `call`,
  `seed_index`, `SHOP`, `FLUSH` (Tasks 5, 9, 10).
- Produces:
  - `GIT = ("git", "-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null")`, `GIT_MIN = (2, 15)`,
    `GIT_VERSION: tuple | None = None` (module cache of `git --version`)
  - `git_version() -> tuple` (`()` when git is missing or unreadable); `git_ok() -> bool`
  - `git_env(pw) -> dict` = `{"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME":
    pw.pw_dir, "LANG": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
    "GIT_SSH_COMMAND": "ssh -o BatchMode=yes"}`
  - `owner_of(path: str) -> pwd.struct_passwd` (`pwd.getpwuid(os.stat(path).st_uid)`)
  - `@impl("deploy_commit", commands=(("git", "--version"), GIT))`; `status_extra` reports `deploy_commit` only
    when `git_ok()`.

- [ ] **Step 1: Write the failing tests**

```python
C1, C2 = "1" * 40, "2" * 40
DEPLOY = pwd.struct_passwd(("deploy", "x", 1000, 1000, "", "/home/deploy", "/bin/sh"))
G = list(A.GIT)

def git_answers(version=b"git version 2.39.5\n", status=b"", branch=b"main\n", exists=0, ancestor=0,
                contains=b"  origin/dev\n  origin/main\n"):
    return [(["git", "--version"], (0, version, "")),
            (G + ["status"], (0, status, "")),
            (G + ["symbolic-ref"], (0 if branch else 1, branch, "")),
            (G + ["rev-parse", "HEAD"], (0, C1.encode() + b"\n", "")),
            (G + ["fetch"], (0, b"", "")),
            (G + ["cat-file"], (exists, b"", "")),
            (G + ["merge-base"], (ancestor, b"", "")),
            (G + ["branch", "-r"], (0, contains, "")),
            (G + ["merge"], (0, b"Fast-forward\n", "")),
            (G + ["diff"], (0, b"app/a.php\napp/b.php\n", ""))]

def deploy_setup(monkeypatch, tmp_path, owner=DEPLOY, **row):
    repo = tmp_path / "shop"
    repo.mkdir(exist_ok=True)
    seed_index(tmp_path, shop={**SHOP, "path": str(repo), **row})
    monkeypatch.setattr(A, "owner_of", lambda path: owner)
    monkeypatch.setattr(A, "GIT_VERSION", None)
    return repo

def test_deploy_commit(monkeypatch, tmp_path):
    repo = deploy_setup(monkeypatch, tmp_path)
    ok, out, fake = call(monkeypatch, tmp_path, "deploy_commit", {"project": "shop", "commit": C2, "recipe": "cache-flush"},
                         git_answers() + [(FLUSH["argv"], (0, b"flushed\n", ""))], recipes=[FLUSH])
    assert ok and out.splitlines() == [f"shop: main {C1[:12]} → {C2[:12]}, 2 files changed",
                                       "recipe cache-flush (Magento cache flush) finished", "flushed"]
    gits = [c for c in fake.calls if c[0][:len(G)] == G]
    assert all(c[1] == "deploy" and c[2] == str(repo) for c in gits)
    env = gits[0][3]
    assert (env["GIT_CONFIG_NOSYSTEM"], env["GIT_TERMINAL_PROMPT"], env["GIT_OPTIONAL_LOCKS"]) == ("1", "0", "0")
    assert env["GIT_SSH_COMMAND"] == "ssh -o BatchMode=yes" and env["HOME"] == "/home/deploy"
    steps = [c[0][len(G):] for c in gits]
    assert ["fetch", "--no-tags", "origin"] in steps
    assert ["merge-base", "--is-ancestor", "HEAD", C2] in steps
    assert ["merge", "--ff-only", C2] in steps
    assert steps.index(["merge", "--ff-only", C2]) > steps.index(["branch", "-r", "--contains", C2])

MERGE = G + ["merge", "--ff-only", C2]

@pytest.mark.parametrize("answers, row, owner, why", [
    (dict(status=b" M app/etc/env.php\n"), {}, DEPLOY, "the checkout of shop has local changes (1 files); nothing was deployed"),
    (dict(branch=b""), {}, DEPLOY, "the checkout of shop is on a detached HEAD"),
    (dict(exists=128), {}, DEPLOY, f"commit {C2[:12]} is not in origin after git fetch"),
    (dict(ancestor=1), {}, DEPLOY, f"{C2[:12]} does not follow HEAD {C1[:12]} (no fast-forward)"),
    (dict(contains=b"  origin/dev\n"), {}, DEPLOY, f"{C2[:12]} is not on origin/main"),
    (dict(version=b"git version 2.11.0\n"), {}, DEPLOY, "git 2.15 or newer needed"),
    ({}, {"git_state": "file-only"}, DEPLOY, "project shop has no usable git checkout (git: file-only)"),
    ({}, {"git_rel": "../.."}, DEPLOY, "the git directory of shop is outside the project"),
    ({}, {}, pwd.getpwuid(0), "the checkout of shop is owned by root; Sentinel never runs git as root"),
])
def test_deploy_refusals(monkeypatch, tmp_path, answers, row, owner, why):
    deploy_setup(monkeypatch, tmp_path, owner=owner, **row)
    ok, out, fake = call(monkeypatch, tmp_path, "deploy_commit", {"project": "shop", "commit": C2, "recipe": ""},
                         git_answers(**answers))
    assert (ok, out) == (False, "refused: " + why)
    assert MERGE not in [c[0] for c in fake.calls]

def test_fetch_failure_is_a_failure_not_a_merge(monkeypatch, tmp_path):
    deploy_setup(monkeypatch, tmp_path)
    ok, out, fake = call(monkeypatch, tmp_path, "deploy_commit", {"project": "shop", "commit": C2, "recipe": ""},
                         [(G + ["fetch"], (128, b"", "Permission denied (publickey)."))] + git_answers())
    assert not ok and out == "shop: git fetch failed: Permission denied (publickey)."
    assert MERGE not in [c[0] for c in fake.calls]

def test_status_hides_deploy_without_new_git(monkeypatch, tmp_path):
    monkeypatch.setattr(A, "GIT_VERSION", None)
    monkeypatch.setattr(K, "sh", FakeSh("deploy_commit", [(["git", "--version"], (0, b"git version 2.11.0\n", ""))]))
    out = {"actions": [], "commands": []}
    A.status_extra(out, cfg_for(actions=["deploy_commit", "run_recipe"]), tmp_path)
    assert out["actions"] == ["run_recipe"]
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py -k "deploy or fetch"`
Expected: FAIL (`AttributeError: ... 'GIT'`).

- [ ] **Step 3: Implement**

`git_version()`: when `GIT_VERSION is None`, run `kit.sh(["git", "--version"], timeout=10)` (any exception or
`rc != 0` → `()`), parse `git version (\d+)\.(\d+)` into a tuple, store it in `GIT_VERSION`. `git_ok()` =
`git_version() >= GIT_MIN`.

`deploy_commit(agent, p, cfg, rid)`, steps in this order (each refusal raises `kit.Refused(<text of the test>)`):
1. `git_ok()` else `"git 2.15 or newer needed"`.
2. Index row (present: `refusal()` checked it); `git_state != "ok"` → `f"project {name} has no usable git checkout
   (git: {state})"`; `repo = os.path.realpath(os.path.join(row["path"], row.get("git_rel") or ""))`, must equal
   `realpath(path)` or start with it plus `os.sep`, and be a directory, else `f"the git directory of {name} is outside
   the project"`.
3. `pw = owner_of(repo)`; `pw.pw_uid == 0` → `f"the checkout of {name} is owned by root; Sentinel never runs git as
   root"` (design §7.5; ruling P8's root case is for reading facts, not for changing a checkout).
4. Every git call: `kit.sh([*GIT, *args], timeout=t, user=pw.pw_name, cwd=repo, env=git_env(pw))` (`t` 300 for
   `fetch` and `merge`, 60 otherwise). `status --porcelain=v1 --untracked-files=no` — non-empty →
   `f"the checkout of {name} has local changes ({n} files); nothing was deployed"`; `symbolic-ref --short -q HEAD`
   (`rc != 0` or empty → detached refusal); `rev-parse HEAD` → `old`.
5. `fetch --no-tags origin`; `rc != 0` → return `(False, f"{name}: git fetch failed: {err.strip()[-400:]}")`.
6. `cat-file -e <commit>^{commit}` `rc != 0` → not-in-origin refusal; `merge-base --is-ancestor HEAD <commit>`
   `rc != 0` → no-fast-forward refusal; `branch -r --contains <commit>`: stripped lines must contain
   `f"origin/{branch}"` else not-on-branch refusal.
7. `merge --ff-only <commit>`; `rc != 0` → `(False, f"{name}: git merge --ff-only failed: {tail}")`.
8. `diff --name-only <old> <commit>` → `n` = non-empty lines; head line
   `f"{name}: {branch} {old[:12]} → {commit[:12]}, {n} files changed"`.
9. When `p["recipe"]`: `ok2, text = recipe_result(cfg, p["recipe"])`; result `(ok2, head + "\n" + text)`; else
   `(True, head)`.
`status_extra` skips `deploy_commit` unless `git_ok()` (the version is read once per process).

- [ ] **Step 4: Run to verify it passes, rebuild**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/actions2.py probe/sentinel-probe.py tests/test_actions2.py
git commit -m "feat(actions): probe deploy_commit (fast-forward only, git as the owner)"
```

### Task 12: Probe self-report, plain-user dry run, probe docs, build

**Files:**
- Modify: `probe/sentinel_probe/probe_self.py` (two added keys), `probe/README.md` (new section), `probe/build.py`
  output (`probe/sentinel-probe.py`, `probe/config.example.json`)
- Test: `tests/test_actions2.py`

**Interfaces:**
- Consumes: part `probe-self` (plan 01) run through `kit.run_part(ctx, part)`; `recipes.public(cfg)`,
  `recipes.check_protected` (Task 1); collector `actions-index` (Task 4).
- Produces: `meta/probe.json` keys `"recipes": [{"name", "label", "project"}]` (never `argv`/`user`) and
  `"protected_containers": [patterns]` (design §5.1).

- [ ] **Step 1: Write the failing tests**

```python
def ctx_for(tmp_path, cfg, share=None, root=False):
    got = {}
    ctx = K.Ctx(cfg=cfg, kind="inventory", mode="dry-run", root=root, state=str(tmp_path), legacy=P, now=0.0,
                deadline=9e9, put=lambda n, b: got.__setitem__(n, b), share=share if share is not None else {})
    return ctx, got

def test_probe_json_lists_recipes_without_argv(tmp_path):
    cfg = cfg_for(recipes=[FLUSH], protected_containers=["sentinel-*", 9])
    ctx, got = ctx_for(tmp_path, cfg)
    K.run_part(ctx, K.registry()["collectors"]["probe-self"])
    meta = json.loads(next(v for k, v in got.items() if k.endswith("probe.json")))
    assert meta["recipes"] == [{"name": "cache-flush", "label": "Magento cache flush", "project": "shop"}]
    assert meta["protected_containers"] == ["sentinel-*"]
    assert "argv" not in json.dumps(meta) and "bin/magento" not in json.dumps(meta)

def test_actions_parts_dry_run_as_plain_user(tmp_path):
    ctx, _ = ctx_for(tmp_path, {"actions": []}, share={"discovery": {"projects": [{"name": "../x"}, 5]}})
    K.run_part(ctx, K.registry()["collectors"]["actions-index"])      # never raises
    assert P.v2["recipes"].load_index(str(tmp_path)) == {}
    out = {"actions": [], "commands": []}
    A.status_extra(out, {"actions": []}, tmp_path)                     # plain-user config: no actions
    assert out == {"actions": [], "commands": ["actions2"]}
    assert A.container_flags({"state": str(tmp_path / "missing")}, "web") == \
        {"rollback": [], "isolated": False, "protected": False}

def test_every_kind_declares_its_commands():
    reg = K.registry()["actions"]
    for kind in A.KINDS2:
        if kind != "run_recipe":
            assert reg[kind].commands, kind
        assert all(c[0] in ("docker", "git") for c in reg[kind].commands), kind
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py -k "probe_json or dry_run or declares"`
Expected: FAIL (`KeyError: 'recipes'` in the probe.json dict).

- [ ] **Step 3: Implement**

In `probe_self.py`, where the `meta/probe.json` dict is built, add `"recipes": recipes.public(ctx.cfg)` and
`"protected_containers": recipes.check_protected(ctx.cfg.get("protected_containers", []))[0]` (import `recipes`
relatively). In `probe/README.md` add a section `## Actions of the 2.0 probe` listing the nine kinds with one line
each (what runs, the undo kind), the keys `recipes` (row format of design §7.4, `sentinel-probe recipes` prints
suggestions) and `protected_containers`, and this paragraph verbatim: "`run_recipe` and `deploy_commit` run code on
this server for whoever controls Sentinel. They stay off until you list them in `actions` in `config.json`."

- [ ] **Step 4: Rebuild and run the whole probe suite**

Run: `.venv/bin/python probe/build.py && .venv/bin/python probe/build.py --check && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions2.py tests/test_actions2_config.py tests/test_probe.py tests/test_probe_actions.py`
Expected: PASS; `--check` prints nothing and exits 0.

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/probe_self.py probe/README.md probe/sentinel-probe.py probe/config.example.json tests/test_actions2.py
git commit -m "feat(actions): recipes and protected containers in meta/probe.json, probe docs"
```

---

### Task 13: Kind lists on the server, local agent keeps 1.x kinds

**Files:**
- Modify: `sentinel/servers.py` (`ACTION_KINDS` line 23 replaced; `use_probe` line 490; `probe_config` near lines
  614-640; `PROBE_FEATURES` line 755 replaced)
- Modify: `sentinel/actions.py` (`KINDS` lines 27-32, new `LEGACY`, `allowed` lines 48-57)
- Modify: `sentinel/routes/servers.py` lines 207 and 354 (one keyword each), `sentinel/templates/settings.html`
  (kind loop near line 341), `sentinel/templates/server_new.html` (kind loop near line 75)
- Modify: `tests/test_remote_actions.py` line 159
- Create: `tests/test_actions_server.py`

**Interfaces:**
- `servers.LEGACY_ACTION_KINDS = ("remove_key", "ban_ip", "unban_ip", "restart_container", "update_container")`
- `servers.ACTION_KINDS = LEGACY_ACTION_KINDS + NEW` (order = display order), `servers.CODE_KINDS = ("run_recipe", "deploy_commit")`
- `actions.LEGACY = ("ban_ip", "unban_ip", "restart_container", "update_container")`; `actions.NEW` = the nine kinds

- [ ] **Step 1: Write the failing tests** (`tests/test_actions_server.py`; the helpers are used by Tasks 14-20)

```python
import json
import time

import pyotp
import pytest

from sentinel import actions, auth, metaprobe, servers
from tests.roles_fixture import as_user, make_roles_db, roles_app, user
from tests.test_sentinel import csrf

NEW = ("stop_container", "start_container", "stop_project", "start_project", "rollback_container",
       "isolate_container", "reconnect_container", "run_recipe", "deploy_commit")
FEATURES = ["pause", "decommission", "set-token", "rescan", "actions2"]
STATUS2 = {"version": "1.9.0", "actions": list(servers.LEGACY_ACTION_KINDS + NEW), "update_container": "ok",
           "ban": {"method": "nginx-proxy", "active": True}, "commands": FEATURES}
META = {"recipes": [{"name": "flush", "label": "Magento cache flush", "project": "alpha"},
                    {"name": "warm", "label": "Warm the host cache", "project": ""}],
        "protected_containers": ["beta-*"]}
SHA = "0123456789abcdef0123456789abcdef01234567"


def on_probe(c, status=STATUS2, kinds=servers.LEGACY_ACTION_KINDS + NEW):
    """redwood-staging (id 1) run by a 2.0 probe that reports `status`, with `kinds` enabled."""
    c.execute("UPDATE servers SET collector = 'probe', token_hash = ?, actions = ? WHERE id = 1",
              (servers.token_hash("sp_T"), json.dumps(list(kinds))))
    c.commit()
    servers.record_status(c, servers.get(c, 1), status=status)
    return servers.get(c, 1)


@pytest.fixture
def meta(monkeypatch):
    monkeypatch.setattr(metaprobe, "view", lambda conn, settings, server: META)


def approve(c, s, aid, who="own"):
    secret = auth.new_totp_secret()
    c.execute("UPDATE users SET totp_secret = ? WHERE username = ?", (secret, who))
    c.commit()
    actions.approve(c, s, aid, user(c, who), pyotp.TOTP(secret).now())


def post(tc, path, **data):
    return tc.post(path, data={"csrf": csrf(tc.get("/me").text), **data}, follow_redirects=False)


def test_kind_lists():
    assert servers.ACTION_KINDS == servers.LEGACY_ACTION_KINDS + NEW
    assert set(actions.KINDS) == set(servers.ACTION_KINDS) - {"remove_key"}
    assert actions.NEW == NEW and servers.CODE_KINDS == ("run_recipe", "deploy_commit")
    assert "actions2" in servers.PROBE_FEATURES


def test_local_root_agent_keeps_1x_kinds(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert set(actions.allowed(servers.get(c, 1))) == {*actions.LEGACY, "remove_key"}
    assert servers.probe_config(s, servers.get(c, 1), "sp_T")["actions"] == list(servers.LEGACY_ACTION_KINDS)


def test_install_config_never_enables_code_kinds(tmp_path):
    s, c = make_roles_db(tmp_path)
    servers.update(c, 2, "own", actions=list(servers.ACTION_KINDS))
    got = servers.probe_config(s, servers.get(c, 2), "sp_T")["actions"]
    assert "stop_container" in got and not set(servers.CODE_KINDS) & set(got)


def test_status_keeps_new_kinds_and_feature_word():
    st = servers.clean_status({"actions": ["stop_container", "format_disk"], "commands": ["actions2", "x"]})
    assert st["actions"] == ["stop_container"] and st["commands"] == ["actions2"]


def test_settings_say_code_kinds_need_config_json(tmp_path):
    app, s, c = roles_app(tmp_path)
    page = as_user(app, "own").get("/servers/2").text
    assert 'value="deploy_commit"' in page and "also list it in config.json on the server" in page
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py`
Expected: FAIL with `AttributeError: module 'sentinel.servers' has no attribute 'LEGACY_ACTION_KINDS'`.

- [ ] **Step 3: Implement**

`sentinel/servers.py`: replace line 23 with `LEGACY_ACTION_KINDS = (…the five kinds…)`, then
`ACTION_KINDS = LEGACY_ACTION_KINDS + ("stop_container", "start_container", "stop_project", "start_project",
"rollback_container", "isolate_container", "reconnect_container", "run_recipe", "deploy_commit")` and
`CODE_KINDS = ("run_recipe", "deploy_commit")    # code execution: only the admin's own config.json enables them (§19)`.
Line 490 (`use_probe`): `json.dumps(list(ACTION_KINDS))` → `json.dumps(list(LEGACY_ACTION_KINDS))`. Line 633 (the
local server's `probe_config`): `"actions": list(ACTION_KINDS)` → `"actions": list(LEGACY_ACTION_KINDS)`. The remote
`"actions": json_list(server["actions"])` line of `probe_config` → `"actions": [k for k in json_list(server["actions"])
if k not in CODE_KINDS]`. Line 755: append `"actions2"` to `PROBE_FEATURES`. `clean_status` (line 786) already filters
on `ACTION_KINDS`, unchanged.

`sentinel/actions.py`: inside `KINDS` add, after `update_container`:

```python
    "stop_container": "Stop a container (it stays stopped until started)",
    "start_container": "Start a stopped container",
    "stop_project": "Stop every container of a project",
    "start_project": "Start every container of a project",
    "rollback_container": "Roll a container back to the image it had before its last update",
    "isolate_container": "Isolate a container: disconnect it from every network",
    "reconnect_container": "Reconnect an isolated container to its networks",
    "run_recipe": "Run a recipe written in the probe's config.json",
    "deploy_commit": "Deploy a commit: fast-forward the project's checkout",
```

below `KINDS`: `LEGACY = ("ban_ip", "unban_ip", "restart_container", "update_container")    # what the root agent runs`
and `NEW = tuple(k for k in KINDS if k not in LEGACY)`; in `allowed` replace `return (*KINDS, "remove_key")` with
`return (*LEGACY, "remove_key")` (the local root agent keeps the 1.x kinds, design §7.1).

`sentinel/routes/servers.py` lines 207 and 354: add `code_kinds=servers.CODE_KINDS,` after `kinds=servers.ACTION_KINDS,`.
In both kind loops (`settings.html` after the `<span class="mono">{{ k }}</span>`, `server_new.html` after
`{{ k|replace('_', ' ') }}`) add
`{% if k in code_kinds %}<span class="hint">runs code; also list it in config.json on the server</span>{% endif %}`.

`tests/test_remote_actions.py:159`: `{*actions.KINDS, "remove_key"}` → `{*actions.LEGACY, "remove_key"}`.

- [ ] **Step 4: Run the tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py tests/test_remote_actions.py tests/test_staging_probe.py tests/test_phase45.py tests/test_probe_actions.py tests/test_style.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add sentinel/servers.py sentinel/actions.py sentinel/routes/servers.py sentinel/templates/settings.html sentinel/templates/server_new.html tests/test_remote_actions.py tests/test_actions_server.py
git commit -m "feat(actions): 2.0 kinds in the server kind lists, root agent keeps the 1.x kinds"
```

---

### Task 14: `access`: project targets, `action_target`, scope rules

**Files:**
- Modify: `sentinel/access.py` (`can` lines 184-213, `CONTAINER_KINDS` line 235 replaced, `action_perm` lines 238-244
  body replaced, `sees_action` lines 261-268)
- Test: `tests/test_actions_server.py`

**Interfaces:**
- `access.CONTAINER_KINDS` (seven container kinds), `access.PROJECT_KINDS = ("stop_project", "start_project",
  "deploy_commit", "run_recipe")`
- `access.action_target(kind: str, params: dict) -> dict` = `{"container": name}` | `{"project": key}` | `{}`
- `access.can(conn, user, srv, perm, *, container=None, target_id=None, project=None) -> bool`

- [ ] **Step 1: Write the failing tests**

```python
from sentinel import access


@pytest.mark.parametrize("kind,params,want", [
    ("stop_container", {"container": "alpha-php"}, ("container_act", {"container": "alpha-php"})),
    ("stop_project", {"project": "alpha"}, ("container_act", {"project": "alpha"})),
    ("deploy_commit", {"project": "alpha", "commit": SHA, "recipe": ""}, ("container_act", {"project": "alpha"})),
    ("run_recipe", {"name": "flush", "project": "alpha"}, ("container_act", {"project": "alpha"})),
    ("run_recipe", {"name": "warm", "project": ""}, ("host_act", {})),
    ("ban_ip", {"ip": "45.148.10.7"}, ("host_act", {})),
])
def test_action_perm_targets(kind, params, want):
    assert access.action_perm(kind, params) == want
    assert access.action_target(kind, params) == want[1]


@pytest.mark.parametrize("who,alpha,beta", [("own", True, True), ("mm", True, True), ("dd", True, False),
                                            ("dn", False, False), ("vv", False, False), ("out", False, False)])
def test_project_act_by_role(tmp_path, who, alpha, beta):
    s, c = make_roles_db(tmp_path)
    srv = servers.get(c, 1)
    assert access.can(c, user(c, who), srv, "container_act", project="alpha") is alpha
    assert access.can(c, user(c, who), srv, "container_act", project="beta") is beta
    assert access.can(c, user(c, who), srv, "container_act", project="") is (who in ("own", "mm"))


def test_sees_project_actions_in_scope(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = servers.get(c, 1)
    for who, alpha, beta, host in [("dd", True, False, True), ("vv", True, False, False), ("vs", True, True, False)]:
        # a developer's list follows his own projects (own_scope); viewers their perm_scope
        sc = (access.own_scope if who == "dd" else access.perm_scope)(c, user(c, who), srv)
        names = access.scope_containers(c, 1, sc)
        assert access.sees_action(sc, "stop_project", {"project": "alpha"}, names) is alpha, who
        assert access.sees_action(sc, "deploy_commit", {"project": "beta"}, names) is beta, who
        assert access.sees_action(sc, "run_recipe", {"name": "warm", "project": ""}, names) is host, who
        assert access.sees_action(sc, "isolate_container", {"container": "beta-php"}, names) is beta, who
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py -k "perm_targets or project_act or sees_project"`
Expected: FAIL with `AttributeError: module 'sentinel.access' has no attribute 'action_target'`.

- [ ] **Step 3: Implement in `sentinel/access.py`**

`can`: the keyword `project: str | None = None` already exists (plan 05 Task 2 added it with the `logs` rule; add it
only if missing). In the `container_act` branch, before `if not container:`, add:

```python
        if project is not None:      # a project action (S2): the project must be one of his assigned ones
            return project in _own_keys(conn, user, srv["id"])[1]
```

Replace line 235 and the body of `action_perm`:

```python
CONTAINER_KINDS = ("restart_container", "update_container", "stop_container", "start_container",
                   "rollback_container", "isolate_container", "reconnect_container")
PROJECT_KINDS = ("stop_project", "start_project", "deploy_commit", "run_recipe")


def action_target(kind: str, params: dict) -> dict:
    """What an action acts on: {"container": name}, {"project": area key}, or {} (the host: IP blocks, key
    removal, a recipe of the server itself, an unknown kind)."""
    params = params or {}
    if kind in CONTAINER_KINDS:
        return {"container": str(params.get("container") or "")}
    if kind in PROJECT_KINDS and params.get("project"):
        return {"project": str(params["project"])}
    return {}
```

`action_perm` body: `target = action_target(kind, params)` then `return ("container_act", target) if target else
("host_act", {})` (docstring gains "a project action its project's container_act (S2)").
`sees_action`: before `return scope.host` add

```python
    if kind in PROJECT_KINDS and (params or {}).get("project"):
        return scope.projects is None or params["project"] in scope.projects
```

- [ ] **Step 4: Run the tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py tests/test_roles_actions.py tests/test_scope_leaks.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add sentinel/access.py tests/test_actions_server.py
git commit -m "feat(actions): project targets in access (container_act with project=, S2)"
```

---

### Task 15: `actions.validate` branches, project key ↔ name, delivery

**Files:**
- Modify: `sentinel/actions.py` (`validate` lines 107-133: one line before the container branch at line 128;
  `pending_for` lines 409-418; new helpers after `containers`, line 104)
- Test: `tests/test_actions_server.py`

**Interfaces:**
- `actions.project_area(conn, sid, key) -> dict | None` (an area of `insights.snapshot(conn, sid).areas` with a path)
- `actions.project_name(conn, sid, key) -> str | None`, `actions.project_key(conn, sid, name) -> str | None`
  (`None` when no area or more than one area has that name)
- `actions.probe_recipes(conn, settings, server) -> list[dict]` = `[{"name", "label", "project": <area key or "">}]`
  from `metaprobe.view(...)["recipes"]`; rows with a bad name or an unknown project are dropped
- `actions.protected(conn, settings, server, name: str) -> bool` (`fnmatch` against the probe-reported
  `protected_containers`; the probe refuses them again)
- `actions.wire_params(conn, server, kind, params) -> dict | None` (what the probe gets: the project KEY stored on
  the server becomes the probe's project NAME; `None` = the project is gone)

The server stores `params["project"]` as the area KEY, so access scopes, `sees_action` and plan 04's
`live.in_action_window(..., project=<key>, ...)` match it as they are; only delivery translates it.

- [ ] **Step 1: Write the failing tests**

```python
@pytest.fixture
def probe1(tmp_path, meta):
    s, c = make_roles_db(tmp_path)
    return s, c, on_probe(c)


@pytest.mark.parametrize("kind,params,clean,summary", [
    ("stop_container", {"container": "alpha-php"}, {"container": "alpha-php"}, "Stop container alpha-php"),
    ("rollback_container", {"container": "alpha-php"}, {"container": "alpha-php"},
     "Roll back container alpha-php to its previous image"),
    ("start_project", {"project": "alpha"}, {"project": "alpha"}, "Start project alpha"),
    ("run_recipe", {"name": "flush", "project": ""}, {"name": "flush", "project": "alpha"},
     "Run recipe flush (Magento cache flush)"),
    ("deploy_commit", {"project": "alpha", "commit": SHA.upper(), "recipe": "flush"},
     {"project": "alpha", "commit": SHA, "recipe": "flush"}, f"Deploy {SHA[:12]} to alpha, then recipe flush"),
])
def test_validate_new_kinds(probe1, kind, params, clean, summary):
    s, c, srv = probe1
    assert actions.validate(c, s, kind, params, srv) == (clean, summary)


@pytest.mark.parametrize("kind,params,why", [
    ("stop_container", {"container": "-rm"}, "unknown container"),
    ("isolate_container", {"container": "ghost"}, "unknown container"),
    ("stop_project", {"project": "../etc"}, "unknown project"),
    ("deploy_commit", {"project": "alpha", "commit": "HEAD; rm -rf /", "recipe": ""}, "40-character"),
    ("deploy_commit", {"project": "alpha", "commit": SHA, "recipe": "warm"}, "not a recipe of project alpha"),
    ("run_recipe", {"name": "rm -rf /", "project": ""}, "unknown recipe"),
    ("run_recipe", {"name": "nope", "project": "alpha"}, "unknown recipe"),
])
def test_validate_refuses_hostile(probe1, kind, params, why):
    s, c, srv = probe1
    with pytest.raises(actions.ActionError, match=why):
        actions.propose(c, s, kind, params, "own", server=srv)
    assert c.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0


def test_validate_refuses_protected(probe1):
    s, c, srv = probe1
    with pytest.raises(actions.ActionError, match="beta-php is protected"):
        actions.validate(c, s, "stop_container", {"container": "beta-php"}, srv)
    with pytest.raises(actions.ActionError, match="project beta holds protected container beta-php"):
        actions.validate(c, s, "stop_project", {"project": "beta"}, srv)


def test_new_kinds_need_a_probe_that_reports_them(tmp_path, meta):
    s, c = make_roles_db(tmp_path)
    srv = on_probe(c, status={**STATUS2, "actions": list(servers.LEGACY_ACTION_KINDS), "commands": FEATURES[:4]})
    with pytest.raises(actions.ActionError, match="not enabled"):
        actions.propose(c, s, "stop_container", {"container": "alpha-php"}, "own", server=srv)


def test_delivery_sends_the_probe_project_name(probe1, monkeypatch):
    s, c, srv = probe1
    aid = actions.propose(c, s, "stop_project", {"project": "alpha"}, "own", server=srv)
    approve(c, s, aid)
    monkeypatch.setattr(actions, "project_name", lambda conn, sid, key: "Alpha Shop" if key == "alpha" else None)
    [it] = actions.pending_for(c, s, srv)
    assert it["params"] == {"project": "Alpha Shop"} and actions.get(c, aid)["params"] == {"project": "alpha"}


def test_project_gone_before_delivery_fails(probe1, monkeypatch):
    s, c, srv = probe1
    aid = actions.propose(c, s, "start_project", {"project": "alpha"}, "own", server=srv)
    approve(c, s, aid)
    monkeypatch.setattr(actions, "project_name", lambda conn, sid, key: None)
    assert actions.pending_for(c, s, srv) == []
    a = actions.get(c, aid)
    assert a["status"] == "failed" and "gone from" in a["result"] and "nothing was run" in a["result"]
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py -k "validate or delivery or gone or report_them"`
Expected: FAIL (`validate` falls through to the update_container line: summary `Update container …`).

- [ ] **Step 3: Implement in `sentinel/actions.py`**

In `validate`, right before the container branch (line 128) add `if kind in NEW: return _validate2(conn, settings,
kind, params, server)`. After `containers` (line 104) add:

```python
RE_COMMIT = re.compile(r"^[0-9a-f]{40}$")
RE_RECIPE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
SUMMARY = {"stop_container": "Stop container {}", "start_container": "Start container {}",
           "rollback_container": "Roll back container {} to its previous image",
           "isolate_container": "Isolate container {} (disconnect every network)",
           "reconnect_container": "Reconnect container {} to its networks",
           "stop_project": "Stop project {}", "start_project": "Start project {}"}


def project_area(conn, sid: int, key: str) -> dict | None:
    from . import insights
    a = insights.snapshot(conn, sid).areas_by_key.get(key) if isinstance(key, str) else None
    return a if a and a.get("path") else None


def project_name(conn, sid: int, key: str) -> str | None:
    return (project_area(conn, sid, key) or {}).get("name")


def project_key(conn, sid: int, name: str) -> str | None:
    from . import insights
    keys = [a["key"] for a in insights.snapshot(conn, sid).areas if a.get("path") and a["name"] == name]
    return keys[0] if len(keys) == 1 else None


def _probe_meta(conn, settings, server) -> dict:
    from . import metaprobe
    return (metaprobe.view(conn, settings, server) if server is not None else None) or {}


def probe_recipes(conn, settings, server) -> list[dict]:
    out = []
    for r in _probe_meta(conn, settings, server).get("recipes") or []:
        name, pname = str(r.get("name") or ""), str(r.get("project") or "")
        key = project_key(conn, server["id"], pname) if pname else ""
        if RE_RECIPE.match(name) and key is not None:
            out.append({"name": name, "label": str(r.get("label") or name)[:80], "project": key})
    return out


def protected(conn, settings, server, name: str) -> bool:
    import fnmatch
    return any(fnmatch.fnmatchcase(name, str(g)) for g in _probe_meta(conn, settings, server).get("protected_containers") or [])


def _validate2(conn, settings, kind: str, params: dict, server) -> tuple[dict, str]:
    sid = _sid(server)
    if kind in SUMMARY and kind.endswith("_container"):
        name = str(params.get("container", "")).strip()
        if not RE_CONTAINER.match(name) or name not in containers(conn, sid):
            raise ActionError(f"unknown container {name!r}")
        if protected(conn, settings, server, name):
            raise ActionError(f"{name} is protected on this server (protected_containers): Sentinel never acts on it")
        return {"container": name}, SUMMARY[kind].format(name)
    recipes = {r["name"]: r for r in probe_recipes(conn, settings, server)}
    if kind == "run_recipe":
        name = str(params.get("name", "")).strip()
        if name not in recipes:
            raise ActionError(f"unknown recipe {name!r} (the probe lists the recipes of its config.json)")
        return {"name": name, "project": recipes[name]["project"]}, f"Run recipe {name} ({recipes[name]['label']})"
    key = str(params.get("project", "")).strip()
    area = project_area(conn, sid, key)
    if area is None:
        raise ActionError(f"unknown project {key!r}")
    held = sorted(c["name"] for c in area["containers"] if c.get("name") and protected(conn, settings, server, c["name"]))
    if held:
        raise ActionError(f"project {area['name']} holds protected container {held[0]} (protected_containers)")
    if kind in SUMMARY:
        return {"project": key}, SUMMARY[kind].format(area["name"])
    commit, recipe = str(params.get("commit", "")).strip().lower(), str(params.get("recipe", "")).strip()
    if not RE_COMMIT.match(commit):
        raise ActionError("a commit is given by its full 40-character id")
    if recipe and recipes.get(recipe, {}).get("project") != key:
        raise ActionError(f"recipe {recipe!r} is not a recipe of project {area['name']}")
    return ({"project": key, "commit": commit, "recipe": recipe},
            f"Deploy {commit[:12]} to {area['name']}" + (f", then recipe {recipe}" if recipe else ""))


def wire_params(conn, server, kind: str, params: dict) -> dict | None:
    if kind not in NEW or not params.get("project"):
        return params
    name = project_name(conn, server["id"], params["project"])
    return None if name is None else {**params, "project": name}
```

In `pending_for`, first line of the loop body: `wire = wire_params(conn, server, r["kind"], json.loads(r["params"]))`;
add before the `elif conn.execute("UPDATE actions SET delivered_at …` branch:

```python
        elif wire is None:           # the project left the inventory since approval: never sent, and said so
            _fail_undelivered(conn, server, r, f"the project of this action is gone from {server['name']}; nothing was run")
```

and in the `out.append` (line 416) `"params": json.loads(r["params"])` → `"params": wire`.

- [ ] **Step 4: Run the tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py tests/test_remote_actions.py tests/test_phase45.py tests/test_roles_actions.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add sentinel/actions.py tests/test_actions_server.py
git commit -m "feat(actions): validate the 2.0 kinds, project key on the server, name on the wire"
```

---

### Task 16: `/actions/propose` fields and the Actions page form

**Files:**
- Modify: `sentinel/web.py` (`actions_page` lines 1732-1733 replaced + render keywords at 1734-1737;
  `action_propose` signature lines 1788-1790, line 1794 replaced, the params dict at line 1812 replaced)
- Modify: `sentinel/actions.py` (new `form_params`, `act_projects`, `may_recipes`, `may_kinds`)
- Modify: `sentinel/templates/actions.html` (propose form, lines 41-60)
- Test: `tests/test_actions_server.py`

**Interfaces:**
- `actions.form_params(conn, settings, srv, kind, *, ip="", hours=24, container="", project="", commit="", recipe="") -> dict`
  (1.x kinds: exactly the old `{"ip", "hours", "container"}`; `run_recipe`: project from `probe_recipes`, never the form)
- `actions.act_projects(conn, user, srv) -> list[dict]` (`[{"key", "name"}]`, areas with a path he may act on)
- `actions.may_recipes(conn, settings, user, srv) -> list[dict]`, `actions.may_kinds(conn, settings, user, srv) -> list[str]`

- [ ] **Step 1: Write the failing tests**

```python
@pytest.fixture
def app1(tmp_path, meta):
    app, s, c = roles_app(tmp_path)
    on_probe(c)
    return app, s, c


def count(c, kind):
    return c.execute("SELECT COUNT(*) FROM actions WHERE kind = ?", (kind,)).fetchone()[0]


@pytest.mark.parametrize("who,data,code", [
    ("dd", {"kind": "stop_container", "container": "alpha-php"}, 303),
    ("dd", {"kind": "stop_container", "container": "beta-php"}, 403),
    ("dd", {"kind": "stop_project", "project": "alpha"}, 303),
    ("dd", {"kind": "stop_project", "project": "beta"}, 403),
    ("dd", {"kind": "run_recipe", "recipe": "flush"}, 303),
    ("dd", {"kind": "run_recipe", "recipe": "warm"}, 403),
    ("mm", {"kind": "run_recipe", "recipe": "warm"}, 303),
    ("dd", {"kind": "deploy_commit", "project": "alpha", "commit": SHA}, 303),
    ("vv", {"kind": "stop_container", "container": "alpha-php"}, 403),
    ("dn", {"kind": "start_project", "project": "alpha"}, 403),
])
def test_propose_by_role(app1, who, data, code):
    app, s, c = app1
    r = post(as_user(app, who), "/actions/propose", server_id="1", **data)
    assert r.status_code == code
    assert count(c, data["kind"]) == (1 if code == 303 else 0)


def test_propose_hostile_commit_runs_nothing(app1):
    app, s, c = app1
    tc = as_user(app, "mm")
    r = post(tc, "/actions/propose", server_id="1", kind="deploy_commit", project="alpha", commit="HEAD; rm -rf /")
    assert r.status_code == 303 and count(c, "deploy_commit") == 0
    assert "40-character" in tc.get(r.headers["location"]).text


def test_actions_page_offers_only_what_he_may(app1):
    app, s, c = app1
    page = as_user(app, "dd").get("/actions").text
    assert 'value="stop_project"' in page and 'value="alpha"' in page and 'value="flush"' in page
    assert 'value="beta"' not in page and 'value="warm"' not in page
    assert 'name="commit"' not in as_user(app, "vv").get("/actions").text


def test_actions_page_old_probe_empty_state(tmp_path, meta):
    app, s, c = roles_app(tmp_path)
    on_probe(c, status={**STATUS2, "actions": list(servers.LEGACY_ACTION_KINDS), "commands": FEATURES[:4]})
    page = as_user(app, "own").get("/actions").text
    assert "feature actions2" in page and 'value="stop_container"' not in page
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py -k "propose or actions_page"`
Expected: FAIL (`stop_project` by `dd` answers 403: the route checks `action_perm(kind, {"container": ""})` = host_act).

- [ ] **Step 3: Implement**

`sentinel/actions.py`:

```python
def form_params(conn, settings, srv, kind: str, *, ip="", hours=24, container="", project="", commit="",
                recipe="") -> dict:
    if kind in NEW and kind.endswith("_container"):
        return {"container": container}
    if kind in ("stop_project", "start_project"):
        return {"project": project}
    if kind == "run_recipe":          # S2: the recipe's project comes from the probe's list, never from the form
        row = next((r for r in probe_recipes(conn, settings, srv) if r["name"] == recipe), None)
        return {"name": recipe, "project": row["project"] if row else ""}
    if kind == "deploy_commit":
        return {"project": project, "commit": commit, "recipe": recipe}
    return {"ip": ip, "hours": hours, "container": container}


def act_projects(conn, user, srv) -> list[dict]:
    from . import insights
    return [{"key": a["key"], "name": a["name"]} for a in insights.snapshot(conn, srv["id"]).areas
            if a.get("path") and access.can(conn, user, srv, "container_act", project=a["key"])]


def may_recipes(conn, settings, user, srv) -> list[dict]:
    out = []
    for r in probe_recipes(conn, settings, srv):
        perm, kw = access.action_perm("run_recipe", r)       # a project recipe: container_act; a host one: host_act
        if access.can(conn, user, srv, perm, **kw):
            out.append(r)
    return out


def may_kinds(conn, settings, user, srv) -> list[str]:
    """What this user may propose here: host kinds need host_act, container kinds a container of his,
    project kinds a project of his, run_recipe a recipe he may run (the 1.x rule, extended)."""
    mine = any(access.can(conn, user, srv, "container_act", container=c) for c in containers(conn, srv["id"]))
    host, projects = access.can(conn, user, srv, "host_act"), bool(act_projects(conn, user, srv))
    def ok(k):
        if k == "run_recipe":
            return bool(may_recipes(conn, settings, user, srv))
        if k in access.CONTAINER_KINDS:
            return mine
        return projects if k in access.PROJECT_KINDS else host
    return [k for k in allowed(srv) if ok(k)]
```

`sentinel/web.py` `actions_page`: replace lines 1732-1733 by `may_kinds = actions.may_kinds(conn, settings, user, srv)`
and add to the `render(...)` call `projects=actions.act_projects(conn, user, srv),
recipes=actions.may_recipes(conn, settings, user, srv), new_kinds=actions.NEW,
actions2=servers.supports(servers.probe_info(srv), "actions2"),`. `action_propose`: add
`project: str = Form(""), commit: str = Form(""), recipe: str = Form(""),` after `container`; replace line 1794 with

```python
        params = actions.form_params(conn, settings, srv, kind, ip=ip, hours=hours, container=container,
                                     project=project, commit=commit, recipe=recipe)
        perm, kw = useraccess.action_perm(kind, params)
```

and line 1812's dict `{"ip": ip, "hours": hours, "container": container}` with `params`.

`sentinel/templates/actions.html`, inside the propose form after the container `<select>` (line 49), shown only when
`may_kinds|select('in', new_kinds)|list`:

```html
<label class="fld">Project <span class="hint">project actions and deploys</span>
  <select class="inp" name="project"><option value="">—</option>{% for p in projects %}<option value="{{ p.key }}">{{ p.name }}</option>{% endfor %}</select></label>
{% if 'deploy_commit' in may_kinds %}<label class="fld">Commit <span class="hint">the full 40-character id</span>
  <input class="inp mono" name="commit" maxlength="40" pattern="[0-9a-fA-F]{40}" autocomplete="off"></label>{% endif %}
{% if recipes %}<label class="fld">Recipe <span class="hint">written in config.json on the server</span>
  <select class="inp" name="recipe"><option value="">none</option>{% for r in recipes %}<option value="{{ r.name }}">{{ r.label }} ({{ r.name }})</option>{% endfor %}</select></label>{% endif %}
```

and above the form, for a probe server: `{% if remote and not actions2 %}<p class="muted small">This probe runs only
the 1.x actions (it does not report the feature actions2). Update the probe to stop, start, roll back, isolate,
run recipes or deploy from here.</p>{% endif %}`.

- [ ] **Step 4: Run the tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py tests/test_roles_actions.py tests/test_remote_actions.py tests/test_style.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add sentinel/web.py sentinel/actions.py sentinel/templates/actions.html tests/test_actions_server.py
git commit -m "feat(actions): propose the 2.0 kinds from the Actions page"
```

---

### Task 17: `actplan2`: steps, risks and safety facts per kind

**Files:**
- Create: `sentinel/actplan2.py`
- Modify: `sentinel/actplan.py` (`build`, first line of the body, line 36), `sentinel/aiuses.py` (`safety_facts`,
  after `p = a["params"]` at line 66), `sentinel/templates/action.html` (line 30, lines 113-116)
- Test: `tests/test_actions_server.py`

**Interfaces:**
- `actplan2.KINDS = actions.NEW`
- `actplan2.build(conn, a, scope=None) -> dict` with the keys of `actplan.build` (`kind, server, container, name,
  area, remedy=None, steps, risks, after`) plus `project` (the area of a project action, else `None`) and `host`
  (`True` for a recipe of the server itself)
- `actplan2.safety_facts(conn, settings, a) -> tuple[list[str], str]` (floor `"ok"` or `"check"`)

- [ ] **Step 1: Write the failing tests**

```python
from sentinel import aiuses


@pytest.mark.parametrize("kind,params,step,floor", [
    ("stop_container", {"container": "alpha-php"}, "Stops the container", "check"),
    ("start_container", {"container": "alpha-php"}, "Starts the container", "ok"),
    ("rollback_container", {"container": "alpha-php"}, "Puts the previous image back", "check"),
    ("isolate_container", {"container": "alpha-php"}, "Disconnects every network", "check"),
    ("reconnect_container", {"container": "alpha-php"}, "Reconnects its networks", "ok"),
    ("stop_project", {"project": "alpha"}, "Stops every container of the project", "check"),
    ("start_project", {"project": "alpha"}, "Starts every container of the project", "ok"),
    ("run_recipe", {"name": "warm", "project": ""}, "Runs the recipe", "check"),
    ("deploy_commit", {"project": "alpha", "commit": SHA, "recipe": "flush"}, "Fast-forwards the checkout", "check"),
])
def test_plan_and_safety_per_kind(app1, kind, params, step, floor):
    app, s, c = app1
    aid = actions.propose(c, s, kind, params, "own", server=servers.get(c, 1))
    page = as_user(app, "own").get(f"/actions/{aid}").text
    assert step in page and "Checks the sites and reports back" in page
    assert "does not see a running container" not in page
    assert aiuses.safety_facts(c, s, actions.get(c, aid))[1] == floor
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py -k plan_and_safety`
Expected: FAIL (`actplan.build` returns `None` for the new kinds: no "What will happen" card).

- [ ] **Step 3: Implement**

`sentinel/actplan2.py`:

```python
"""What a 2.0 action does, step by step, and the facts its safety check starts from (plan 06)."""
from __future__ import annotations

from . import actions, actplan, servers

KINDS = actions.NEW
UNSAFE = ("stop_container", "isolate_container", "stop_project", "rollback_container", "run_recipe", "deploy_commit")


def _steps(kind: str, name: str, area: dict | None, p: dict) -> tuple[list, list, list]:
    path = (area or {}).get("path") or "its directory"
    if kind == "stop_container":
        return ([("Stops the container", f"`docker stop --time 30 {name}`: 30 s to stop cleanly; it stays stopped.")],
                ["The service is down until someone starts it again."], ["Start it again with Propose the reverse."])
    if kind == "start_container":
        return [("Starts the container", f"`docker start {name}` with its current image and settings.")], \
            ["None expected: nothing changes in the image or the code."], ["Check the service answers."]
    if kind == "rollback_container":
        return ([("Puts the previous image back", f"The image saved before the last update of {name} is tagged "
                  "again and only this container is recreated (`docker compose up -d --no-deps`).")],
                ["Data written by the newer version (database migrations) may not suit the older one."],
                ["Check the site, then decide whether to update again."])
    if kind == "isolate_container":
        return ([("Disconnects every network", f"`docker network disconnect -f` for each network of {name}; the "
                  "probe remembers them and their aliases to reconnect later.")],
                ["It keeps running but nothing reaches it and it reaches nothing (database, cache, internet)."],
                ["Reconnect it with Propose the reverse once you are done looking."])
    if kind == "reconnect_container":
        return [("Reconnects its networks", f"`docker network connect` with the saved aliases for each network {name} "
                 "had when it was isolated.")], ["None expected."], ["Check the service answers."]
    if kind in ("stop_project", "start_project"):
        verb = "Stops" if kind == "stop_project" else "Starts"
        return ([(f"{verb} every container of the project", f"`docker compose {kind.split('_')[0]}` in {path}.")],
                ["The whole site is down until it is started again."] if kind == "stop_project" else ["None expected."],
                ["Check the sites of the project."])
    if kind == "run_recipe":
        return ([("Runs the recipe", f"The command line of recipe {p.get('name')}, written by the server's admin in "
                  "config.json; Sentinel only names it.")],
                ["It runs code on the server; read what the recipe does first."], ["Check the project answers."])
    steps = [("Fetches and checks the commit", f"`git fetch` in {path} as the owner of the checkout, hooks off; "
              "refused on a dirty tree or a commit that is not on origin of the current branch."),
             ("Fast-forwards the checkout", f"`git merge --ff-only {p.get('commit', '')[:12]}`: never a merge commit.")]
    if p.get("recipe"):
        steps.append(("Runs the recipe", f"Recipe {p['recipe']} of the project, after the checkout moved."))
    return steps, ["New code goes live; a broken commit breaks the site (roll back by deploying the old head)."], \
        ["Check the sites of the project and its logs."]


def build(conn, a: dict, scope=None) -> dict:
    srv = servers.get(conn, a["server_id"])
    p = a["params"]
    area = c = None
    if "container" in p:
        area, c = actplan.container_of(conn, a["server_id"], p["container"], scope)
        name = p["container"]
    else:
        area = actions.project_area(conn, a["server_id"], p.get("project") or "")
        name = (area or {}).get("name") or p.get("name") or ""
    runner = f"the probe on {srv['name']}"
    steps, risks, after = _steps(a["kind"], name, area, p)
    steps = [("Waits for approval", "Nothing runs until someone allowed to approve it types a code from their "
              "authenticator app. Unapproved, it expires."), *steps,
             ("Checks the sites and reports back", f"{runner.capitalize()} checks up to 5 sites of the project "
              "before and after, then writes the result here at its next poll (once a minute).")]
    return {"kind": a["kind"], "server": srv, "container": c, "name": name, "area": area, "remedy": None,
            "steps": steps, "risks": risks, "after": after,
            "project": area if "container" not in p else None, "host": a["kind"] == "run_recipe" and not p.get("project")}


def safety_facts(conn, settings, a: dict) -> tuple[list[str], str]:
    plan = build(conn, a)
    lines = list(plan["risks"])
    if not (plan["container"] or plan["project"] or plan["host"]):
        lines.append(f"Sentinel does not see {plan['name'] or 'the target'} in the last inventory of this server.")
    if a["kind"] in ("run_recipe", "deploy_commit"):
        lines.append("This runs code on the server, as the owner of the project (or root for a host recipe).")
    unsafe = a["kind"] in UNSAFE or not (plan["container"] or plan["project"] or plan["host"])
    return lines, "check" if unsafe else "ok"
```

`sentinel/actplan.py` `build`: first line of the body
`if a is not None and a["kind"] in actions.NEW: from . import actplan2; return actplan2.build(conn, a, scope)`
(two lines; the import stays local: `actplan2` imports `actplan`). `sentinel/aiuses.py` `safety_facts`, after
`p = a["params"]`: `if a["kind"] in actions.NEW: from . import actplan2; return actplan2.safety_facts(conn, settings, a)`
(import `actions` there if the module does not already).

`sentinel/templates/action.html`: replace line 30 `{% if plan.container %}` with

```html
    {% if plan.project %}
    <div class="act-facts">
      <div><span class="k">Project</span><a href="{{ u('/project/' ~ (plan.project.key|urlencode)) }}"><b>{{ plan.project.name }}</b></a><span class="sub mono">{{ plan.project.path or '' }}</span></div>
      <div><span class="k">Containers</span><b class="mono">{{ plan.project.containers|map(attribute='name')|join(', ') or 'none' }}</b></div>
    </div>
    {% elif plan.host %}<div class="note">{{ ic('info', 's') }} <span>A recipe of the server itself, not of one project.</span></div>
    {% elif plan.container %}
```

- [ ] **Step 4: Run the tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py tests/test_phase45.py tests/test_roles_actions.py tests/test_style.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add sentinel/actplan2.py sentinel/actplan.py sentinel/aiuses.py sentinel/templates/action.html tests/test_actions_server.py
git commit -m "feat(actions): steps, risks and safety facts of the 2.0 kinds"
```

---

### Task 18: "Propose the reverse" button

**Files:**
- Modify: `sentinel/actions.py` (new `REVERSE`, `reverse`), `sentinel/web.py` (`action_page` render keywords,
  lines 1767-1785), `sentinel/templates/action.html` (inside `<section class="card act-dec">`, after line 112)
- Test: `tests/test_actions_server.py`

**Interfaces:**
- `actions.REVERSE = {"stop_container": "start_container", "start_container": "stop_container", "stop_project":
  "start_project", "start_project": "stop_project", "isolate_container": "reconnect_container",
  "reconnect_container": "isolate_container", "update_container": "rollback_container"}`
- `actions.reverse(a) -> tuple[str, dict] | None` (a DONE action of a kind in `REVERSE`: the undo kind and
  `access.action_target(kind, params)` as its params)

- [ ] **Step 1: Write the failing tests**

```python
def finish(c, aid, status="done"):
    c.execute("UPDATE actions SET status = ?, result = 'ok' WHERE id = ?", (status, aid))
    c.commit()


@pytest.mark.parametrize("kind,params,rev", [
    ("stop_container", {"container": "alpha-php"}, ("start_container", {"container": "alpha-php"})),
    ("isolate_container", {"container": "alpha-php"}, ("reconnect_container", {"container": "alpha-php"})),
    ("start_project", {"project": "alpha"}, ("stop_project", {"project": "alpha"})),
    ("update_container", {"container": "alpha-php"}, ("rollback_container", {"container": "alpha-php"})),
])
def test_reverse(probe1, kind, params, rev):
    s, c, srv = probe1
    aid = actions.propose(c, s, kind, params, "own", server=srv)
    assert actions.reverse(actions.get(c, aid)) is None          # not done yet
    finish(c, aid)
    assert actions.reverse(actions.get(c, aid)) == rev
    finish(c, aid, "failed")
    assert actions.reverse(actions.get(c, aid)) is None


def test_no_reverse_for_recipes_deploys_and_bans(probe1):
    s, c, srv = probe1
    for kind, params in [("run_recipe", {"name": "flush", "project": ""}), ("ban_ip", {"ip": "45.148.10.7"}),
                         ("deploy_commit", {"project": "alpha", "commit": SHA, "recipe": ""})]:
        aid = actions.propose(c, s, kind, params, "own", server=srv)
        finish(c, aid)
        assert actions.reverse(actions.get(c, aid)) is None, kind


def test_reverse_button_by_role(app1):
    app, s, c = app1
    aid = actions.propose(c, s, "stop_container", {"container": "alpha-php"}, "own", server=servers.get(c, 1))
    finish(c, aid)
    dd = as_user(app, "dd")
    assert "Propose the reverse: Start a stopped container" in dd.get(f"/actions/{aid}").text
    r = post(dd, "/actions/propose", kind="start_container", container="alpha-php", server_id="1",
             reason=f"reverse of {aid}")
    assert r.status_code == 303 and count(c, "start_container") == 1
    assert "Propose the reverse" not in as_user(app, "vv").get(f"/actions/{aid}").text
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py -k reverse`
Expected: FAIL with `AttributeError: module 'sentinel.actions' has no attribute 'reverse'`.

- [ ] **Step 3: Implement**

`sentinel/actions.py`, after `NEW`: the `REVERSE` dict above and

```python
def reverse(a) -> tuple[str, dict] | None:
    """The proposal that undoes a done action (stop ↔ start, isolate ↔ reconnect, update → rollback), or None."""
    if a is None or a["status"] != "done" or a["kind"] not in REVERSE:
        return None
    return REVERSE[a["kind"]], access.action_target(a["kind"], a["params"])
```

`sentinel/web.py` `action_page`, in the `render(...)` call: `rev=(r if (r := actions.reverse(a)) and r[0] in
actions.allowed(srv) and useraccess.may_act(conn, user, srv, *r) else None),`.
`sentinel/templates/action.html` after line 112 (`{% endif %}` closing the approve/waiting/what-runs header):

```html
    {% if rev %}<form method="post" action="{{ u('/actions/propose') }}" class="act-rev">
      <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="kind" value="{{ rev[0] }}">
      <input type="hidden" name="server_id" value="{{ a.server_id }}"><input type="hidden" name="reason" value="reverse of {{ a.id }}">
      {% for k, v in rev[1].items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
      <button type="submit" class="btn ghost block">{{ ic('arrow') }} Propose the reverse: {{ kinds[rev[0]] }}</button>
    </form>{% endif %}
```

`ic('arrow')` exists (`action.html:45`). The proposal is an ordinary one: it needs an approval with a fresh TOTP code like any other.

- [ ] **Step 4: Run the tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py tests/test_style.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add sentinel/actions.py sentinel/web.py sentinel/templates/action.html tests/test_actions_server.py
git commit -m "feat(actions): Propose the reverse on a done action"
```

---

### Task 19: Project hub Actions tab, deploy form, recipe suggestions

**Files:**
- Create: `sentinel/projectactions.py`, `sentinel/templates/project/actions.html`,
  `sentinel/templates/project/_deploy_form.html`
- Modify: `sentinel/routes/project.py` (one line in the block `# ---- project tabs ----`)
- Create: `tests/test_project_actions_tab.py`

**Interfaces:**
- `projectactions.TAB = projecthub.Tab(id="actions", label="Actions", icon="bolt", order=100, build=build,
  template="project/actions.html")` (no `perm`: everyone who sees the project sees the tab; S10: the forms only
  for who may act on THIS project)
- `projectactions.build(request, hub) -> dict` = `{history, may, container_kinds, project_kinds, containers, recipes,
  deploy, suggest, actions2, kinds}`
- `projectactions.SUGGEST` (same literal as the probe's `recipes.SUGGEST`), `projectactions.suggestions(area) -> list[dict]`
- macro `deploy_form(srv, project, commit="", recipes=[], csrf="")` (import `with context`)

- [ ] **Step 1: Write the failing tests**

```python
import pytest

from sentinel import actions, projectactions, servers
from tests import probeload
from tests.roles_fixture import as_user, roles_app
from tests.test_actions_server import FEATURES, SHA, STATUS2, meta, on_probe  # noqa: F401  (meta is a fixture)

TAB = "/project/{}/actions"        # plan 02's tab URL; adapt to L.project(slug, key, "actions") if it differs


@pytest.fixture
def app1(tmp_path, meta):
    app, s, c = roles_app(tmp_path)
    on_probe(c)
    return app, s, c


@pytest.mark.parametrize("who,key,forms,code", [
    ("own", "alpha", True, 200), ("mm", "beta", True, 200), ("dd", "alpha", True, 200),
    ("dd", "beta", False, 200), ("vv", "alpha", False, 200), ("v0", "alpha", False, 404),
])
def test_actions_tab_by_role(app1, who, key, forms, code):
    app, s, c = app1
    aid = actions.propose(c, s, "stop_container", {"container": "alpha-php"}, "own", server=servers.get(c, 1))
    r = as_user(app, who).get(TAB.format(key))
    assert r.status_code == code
    if code == 200:
        assert ('value="stop_project"' in r.text) is forms and ('name="commit"' in r.text) is forms
        assert (aid in r.text) is (key == "alpha")          # the history lists this project's actions only
        assert ('value="flush"' in r.text) is (forms and key == "alpha")


def test_actions_tab_old_probe(tmp_path, meta):
    app, s, c = roles_app(tmp_path)
    on_probe(c, status={**STATUS2, "actions": list(servers.LEGACY_ACTION_KINDS), "commands": FEATURES[:4]})
    page = as_user(app, "own").get(TAB.format("alpha")).text
    assert "feature actions2" in page and 'value="stop_project"' not in page


def test_suggestions_match_the_probe():
    assert projectactions.SUGGEST == probeload.load().v2["recipes"].SUGGEST
    rows = projectactions.suggestions({"name": "shop", "kind": "magento2", "containers": [{"name": "shop-php"}]})
    assert rows[0] == {"name": "cache-flush", "label": "Magento cache flush", "project": "shop", "user": "root",
                       "timeout": 120, "argv": ["docker", "exec", "-u", "<container user>", "shop-php", "php",
                                                "bin/magento", "cache:flush"]}
    assert projectactions.suggestions({"name": "x", "kind": "", "containers": []}) == []
```

- [ ] **Step 2: Run to verify it fails**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_actions_tab.py`
Expected: FAIL with `ImportError: cannot import name 'projectactions'`.

- [ ] **Step 3: Implement**

`sentinel/projectactions.py`:

```python
"""The Actions tab of a project page (plan 06): its containers' and its own actions, recipes, deploy, history."""
from __future__ import annotations

import json

from . import access, actions, projecthub, servers

SUGGEST = {
    "magento2": [("cache-flush", "Magento cache flush", ["cache:flush"]),
                 ("maintenance-on", "Magento maintenance on", ["maintenance:enable"]),
                 ("maintenance-off", "Magento maintenance off", ["maintenance:disable"])],
    "laravel": [("cache-clear", "Laravel cache clear", ["cache:clear"]),
                ("down", "Laravel maintenance on", ["down"]), ("up", "Laravel maintenance off", ["up"])],
}
TOOL = {"magento2": ["php", "bin/magento"], "laravel": ["php", "artisan"]}


def suggestions(area: dict) -> list[dict]:
    kind = area.get("kind") or ("magento2" if area.get("magento") else "")
    php = next((c["name"] for c in area.get("containers") or [] if "php" in (c.get("name") or "")), "<php container>")
    return [{"name": n, "label": label, "project": area["name"], "user": "root", "timeout": 120,
             "argv": ["docker", "exec", "-u", "<container user>", php, *TOOL[kind], *args]}
            for n, label, args in SUGGEST.get(kind, [])]


def build(request, hub) -> dict:
    conn, srv, area, user = hub.conn, hub.srv, hub.area, hub.user
    key = area["key"]
    names = sorted({c["name"] for c in area.get("containers") or [] if c.get("name")})
    kinds = set(actions.may_kinds(conn, hub.settings, user, srv))
    may = bool(area.get("path")) and access.can(conn, user, srv, "container_act", project=key)
    recipes = [r for r in actions.may_recipes(conn, hub.settings, user, srv) if r["project"] == key] if may else []
    history = [r for r in actions.listing(conn, server_id=srv["id"])
               if r["params"].get("project") == key or r["params"].get("container") in names][:50]
    show_suggest = may and not recipes and access.can(conn, user, srv, "host_act")
    return {"history": history, "may": may, "containers": names, "recipes": recipes, "kinds": actions.KINDS,
            "container_kinds": [k for k in access.CONTAINER_KINDS if may and k in kinds],
            "project_kinds": [k for k in ("stop_project", "start_project") if may and k in kinds],
            "deploy": may and "deploy_commit" in kinds,
            "suggest": [json.dumps(r) for r in suggestions(area)] if show_suggest else [],
            "actions2": servers.supports(servers.probe_info(srv), "actions2")}


TAB = projecthub.Tab(id="actions", label="Actions", icon="bolt", order=100, build=build, template="project/actions.html")
```

`sentinel/routes/project.py`, block `# ---- project tabs ----`: add `projecthub.register_tab(projectactions.TAB)`
(import `projectactions` with the other `from .. import` names).

`sentinel/templates/project/_deploy_form.html`:

```html
{% macro deploy_form(srv, project, commit="", recipes=[], csrf="") %}
<form method="post" action="{{ u('/actions/propose') }}" class="deploy-f">
  <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="kind" value="deploy_commit">
  <input type="hidden" name="server_id" value="{{ srv.id }}"><input type="hidden" name="project" value="{{ project }}">
  <label class="fld">Commit <span class="hint">the full 40-character id</span>
    <input class="inp mono" name="commit" value="{{ commit }}" maxlength="40" pattern="[0-9a-fA-F]{40}" required autocomplete="off"></label>
  <label class="fld">Then run <select class="inp" name="recipe"><option value="">no recipe</option>{% for r in recipes %}<option value="{{ r.name }}">{{ r.label }}</option>{% endfor %}</select></label>
  <button type="submit" class="btn">{{ ic('bolt') }} Propose the deploy</button>
  <p class="hint">After an approval with a 2FA code the probe fast-forwards the checkout to this commit. It refuses a
    dirty tree, a commit that is not on the current branch and a checkout owned by root.</p>
</form>
{% endmacro %}
```

`sentinel/templates/project/actions.html` (`{% extends "project/_base.html" %}`, `{% block tab %}`, and
`{% from "project/_deploy_form.html" import deploy_form with context %}`), sections in this order:
1. `{% if not actions2 %}` note "This probe runs only the 1.x actions (it does not report the feature actions2)." `{% endif %}`
2. Containers (`{% if container_kinds %}`): table `tbl`, one row per name in `containers`, one small form per kind
   in `container_kinds` (hidden `csrf`, `kind`, `container`, `server_id`, `reason` = "from the project page";
   button text `kinds[k]`).
3. Project (`{% if project_kinds %}`): one form per kind with hidden `project` = `a.key` (`<input type="hidden"
   name="kind" value="stop_project">`).
4. Recipes (`{% if recipes %}`): one form per recipe, hidden `kind=run_recipe`, `recipe=r.name`; `{% elif suggest %}`
   a `<pre class="codeblock">` with one suggestion per line and the text "Ready-made recipes for this project: edit
   the <…> parts and add them to "recipes" in config.json on the server (`sudo sentinel-probe recipes` prints them
   too)."
5. Deploy (`{% if deploy %}`): `{{ deploy_form(srv, a.key, recipes=recipes, csrf=csrf) }}`.
6. History: table of `history` (time, `kinds[r.kind]`, summary as a link `L.action(slug, r.id)`, status), empty
   state "No action on this project yet."
No inline script or style; every form works without JS.

- [ ] **Step 4: Run the tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_actions_tab.py tests/test_style.py tests/test_links_crawl.py tests/test_scope_leaks.py`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add sentinel/projectactions.py sentinel/templates/project/actions.html sentinel/templates/project/_deploy_form.html sentinel/routes/project.py tests/test_project_actions_tab.py
git commit -m "feat(actions): Actions tab on the project page, deploy form, recipe suggestions"
```

---

### Task 20: Action window, old-probe check, README

**Files:**
- Modify: `README.md` (line 156 replaced: "Only four actions exist…"; one line after line 192),
  `sentinel/templates/server_install.html` (one paragraph)
- Test: `tests/test_actions_server.py`

**Interfaces:** none new; this task proves the end-to-end rules (Review Focus) and documents the kinds.

- [ ] **Step 1: Write the tests**

```python
def test_old_probe_refuses_new_kind_gracefully(tmp_path):
    from tests import probeload
    from tests.test_probe_actions import NOW, FakeHttp, Runner, agent_for, cfg_for, item
    old = probeload.load(hooks=False)                       # a 1.9 probe: no action hook
    runner, state = Runner(), tmp_path / "state"
    state.mkdir()
    web = FakeHttp([item("stop_container", {"container": "shop-php"})])
    assert old.poll(cfg_for(), state=state, agent=agent_for(old, tmp_path, runner), http=web, now=NOW) == 0
    [(path, body)] = web.posts
    assert body["ok"] is False and "unknown action" in body["output"] and runner.calls == []


def test_downgraded_probe_gets_nothing(probe1):
    s, c, srv = probe1
    aid = actions.propose(c, s, "stop_container", {"container": "alpha-php"}, "own", server=srv)
    approve(c, s, aid)
    srv = on_probe(c, status={**STATUS2, "actions": list(servers.LEGACY_ACTION_KINDS), "commands": FEATURES[:4]})
    assert actions.pending_for(c, s, srv) == []
    a = actions.get(c, aid)
    assert a["status"] == "failed" and "no longer enabled" in a["result"]


def test_stop_container_inside_action_window(probe1):
    from sentinel import live
    s, c, srv = probe1
    for kind, params in [("stop_container", {"container": "alpha-php"}), ("isolate_container", {"container": "alpha-php"}),
                         ("stop_project", {"project": "alpha"})]:
        approve(c, s, actions.propose(c, s, kind, params, "own", server=srv))
    assert len(actions.pending_for(c, s, srv)) == 3          # delivered_at set: the window starts
    at = int(time.time())
    assert live.in_action_window(c, 1, container="alpha-php", at=at)            # plan 04 signature: keyword-only
    assert live.in_action_window(c, 1, project="alpha", at=at)
    assert not live.in_action_window(c, 1, container="beta-php", project="beta", at=at)
    assert not live.in_action_window(c, 1, container="alpha-php", at=at + 700)
```

- [ ] **Step 2: Run them**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_actions_server.py -k "old_probe or downgraded or action_window"`
Expected: PASS (Tasks 3, 13 and 15 already hold these rules; plan 04 owns `in_action_window`). If
`test_stop_container_inside_action_window` fails, the fault is a project stored by name instead of key (Task 15) —
fix there, never in `live`.

- [ ] **Step 3: Documentation**

`README.md` line 156 → "Thirteen actions exist: block an IP on every site, unblock it, restart or update a
container (also run by the root agent), and with a 2.0 probe: stop, start, roll back, isolate and reconnect a
container, stop and start a project, run a recipe from the probe's config.json, deploy a commit." After line 192 add
"  # 2.0 probe: stop_container,start_container,stop_project,start_project,rollback_container,isolate_container,
reconnect_container; run_recipe and deploy_commit only by editing config.json on the server". In
`server_install.html`, next to the actions the install config enables, add: `<p class="hint">Running a recipe and
deploying a commit run code on this server for whoever controls Sentinel. They stay off until you list them in
"actions" in config.json on the server.</p>` (design §19).

- [ ] **Step 4: Run the whole suite**

Run: `.venv/bin/python probe/build.py --check && .venv/bin/python -m pytest -q -p no:cacheprovider`
Expected: PASS; `--check` prints nothing.

- [ ] **Step 5: Commit**

```bash
git add README.md sentinel/templates/server_install.html tests/test_actions_server.py
git commit -m "feat(actions): action window and old-probe tests, docs of the 2.0 actions"
```

---

## Self-review

| Design section / ruling | Tasks |
|---|---|
| §7.1 nine kinds, argv, undo pairs | 5, 6, 8, 9, 10, 11 (probe); 18 (reverse) |
| §7.1 enabled = local `actions` ∩ server's enabled; root agent keeps 1.x | 3, 13 |
| §7.2 protected containers and projects | 1, 3, 9, 15 |
| §7.2 compose identity and refusals reused | 8, 9 |
| §7.2 site check-after, 1500 chars, redact | 3, 4 |
| §7.3 access: CONTAINER_KINDS, PROJECT_KINDS, `can(project=)`, `action_target`, `sees_action` | 14 |
| §7.3 propose fields, run_recipe project from the probe list, actplan/safety branch per kind | 15, 16, 17 |
| §7.3 "Propose the reverse" | 18 |
| §7.4 recipes rows, CLI, suggestions | 1, 2, 10, 19 |
| §7.5 deploy_commit (git ≥ 2.15, owner, flags, ff-only, hooks off) | 11, 15, 19 |
| §4.3 action/status hooks, `Agent.pre_update` one shared edit | 3, 7 |
| §4.5 / P3 recipes CLI after the gates | 2 |
| §4.6 rollback.json, isolated.json | 6, 7, 8 |
| §5.1 meta/probe.json recipes, protected_containers | 12 |
| §5.2 topology rollback/isolated/protected | 8 |
| §8.3 action window | 15, 20 |
| §9.2 Actions tab, deploy form for plan 03's git tab | 19 |
| §10 permission table, S2, S10 | 14, 16, 19 |
| §17 hostile input, role tests, scope leaks, non-root dry-run | 12, 15, 16, 19 |
| §19 code kinds off until config.json, install page words | 12, 13, 20 |
| P2 kinds only in actions2, P8 git rules | 3, 11 |
| Old probes keep working (§3 rule 12) | 13, 15, 16, 19, 20 |

- [ ] Every task has failing test → run → implement → run → commit.
- [ ] No placeholder; every new name appears in Interfaces before use.
- [ ] Shared files only gain lines, except the lines named as replaced (servers.py 23/490/633/755 and the
  `probe_config` actions line, access.py 235 and the `action_perm` body, web.py 1732-1733/1794/1812, README.md 156,
  tests/test_remote_actions.py 159).
