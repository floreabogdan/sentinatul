# Probe 2.0 plan 01 — probe foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn `probe/sentinel-probe.py` into a deterministic zipapp holding the untouched 1.x module (`sentinel_probe/legacy.py`) plus a real 2.0 package with the `kit` contract, the legacy hooks, the new config keys, CLI (`version`, `check-config`, `explain`, `doctor`), state files and `meta/probe.json` — and give Sentinel the `meta/` ingest registry and a Settings → Probe view of the parts — while 1.9 probes, the installed updater and `probe/install.sh` keep working.

**Architecture:** `probe/build.py` still pastes the 1.x sections into one module, but writes it as member `sentinel_probe/legacy.py` of a stored zip (shebang first) next to the 2.0 modules in `probe/sentinel_probe/`. `legacy` never imports new code; `sentinel_probe/all.py` imports `legacy` and fills `legacy.HOOKS`. Sentinel accepts bundle members under `meta/` and hands each one to the handler registered in `sentinel/meta.py`.

**Tech Stack:** Python 3.9+ stdlib only on the probe (`zipfile`, `zipimport`, `subprocess`, `argparse`, `dataclasses`); FastAPI + Jinja2 + SQLite on Sentinel; pytest; POSIX `sh` for `probe/install.sh`.

**Spec:** `docs/superpowers/specs/2026-11-27-probe-2.0-design.md` (§1, §2 D1 D2 D13, §3, §4, §5 intro + §5.1, §8.2, §16, §17, §19) with the rulings in `.superpowers/sdd/2026-11-27-probe2/check-decisions.md` (P1–P11, S8 — a ruling wins over the design). Facts: `.superpowers/sdd/2026-11-27-probe2/recon-probe.md` §1 §2 §7 §8, `recon-server.md` §3, `check-probe.md` §A §C.

### Consumes from earlier plans

Nothing. This is the first plan; everything it uses exists at commit 3efb823.

### Produces for later plans

| Name | Exact shape |
|---|---|
| Probe package | `probe/sentinel_probe/` = `__init__.py` (empty), `__main__.py` (copied to the zip ROOT as `__main__.py`), `all.py` (wiring; later plans ADD one `from . import <module>` line each), `kit.py`, `config2.py`, `cli2.py`, `explain.py`, `statefiles.py`, `probe_self.py`, `data/` (JSON files, read with `kit.data(name: str) -> bytes` = `pkgutil.get_data(<package>, "data/" + name)`) |
| `kit` | `class Refused(Exception)`; `@dataclass class Ctx(cfg: dict, kind: str, mode: str, root: bool, state: str, legacy: types.ModuleType, now: float, deadline: float, put: Callable[[str, bytes], None], share: dict)`; `@dataclass(frozen=True) class Part(name: str, group: str, fn: Callable, kinds: tuple, budget: float, after: tuple, needs_root: bool, reads: tuple, commands: tuple, config: Optional[str], word: str, params: tuple)`; decorators `collector(name, *, kinds=("audit","inventory"), budget=30.0, after=(), needs_root=False, reads=(), commands=(), config=None)` (fn(ctx) -> None), `beat_part(name, *, budget=8.0, reads=(), commands=(), config=None)` (fn(ctx) -> dict or None), `read_kind(name, *, word, budget=30.0, reads=(), commands=())` (fn(ctx, params) -> dict), `action_kind(name, *, params, commands=())` (fn(agent, p, rid, req) -> tuple[bool, str]); `sh(argv, *, timeout, limit=4 << 20, stdin=None, env=None, user=None, cwd=None) -> tuple[int, bytes, str]`; `left(ctx) -> float`; `run_part(ctx, part, *args)`; `run_collectors(ctx) -> None`; `registry() -> dict` (keys `"collectors","beat","reads","actions"`, each `{name: Part}`); `is_on(ctx, key) -> bool`; `make_ctx(kind, cfg, staging, state, mode, legacy) -> Ctx`; `action_lookup(kind) -> Optional[tuple[frozenset, Callable]]`; `probe_mode(legacy) -> str` (`"root"`/`"user"`); `data(name) -> bytes`; constants `RE_NAME`, `RE_META`, `KINDS = ("audit","inventory","beat","read")`, `GROUPS`, `BUDGET_AUDIT = 300.0`, `BUDGET_INVENTORY = 900.0`, `BUDGET_BEAT = 60.0`, `BUDGET_READ = 60.0`, `BUDGET_TRIAL = 45.0`, `CMD_TRIAL = 5.0`, `ACTION_BUDGET = 900.0`; `LAST_RUN: list[dict]` (`{"name","group","status","seconds"}`). `run_part` returns the part's value and re-raises `Refused`; `sh` raises `AssertionError` for an argv outside the running part's declared prefixes; `make_ctx` accepts `staging=None` (then `put` raises `RuntimeError`) |
| Legacy hooks (`legacy.HOOKS: dict`) | `collect(kind: str, cfg: dict, staging: Path, state: Path, mode: str) -> None`; `pre_upload(cfg: dict, tar_path: Path) -> Path`; `upload_failed(cfg: dict, tar_path: Path, code: int) -> None`; `poll_answer(data: dict, headers: dict, last: dict) -> None`; `poll_main(args: argparse.Namespace) -> int`; `action(kind: str) -> Optional[tuple[frozenset, Callable]]`; `status(out: dict, cfg: dict, state: Path) -> None`; `cli_args(subparsers) -> None`; `cli(args) -> Optional[int]`; `cli_late(args, cfg: dict) -> Optional[int]`; `config(cfg: dict, user_mode: bool) -> None` (raises `legacy.ProbeError`). `poll_end` has NO legacy call site (ruling P6): plan 04's `poll_main` calls its own `live.poll_end(result: dict)` (plan 04 owns `live.py`). Installed by plan 01: `collect` (`probe_self.collect`), `action` (`kit.action_lookup`), `status` (`probe_self.status` — plans 05/06 ADD one line in it), `cli_args`, `cli`, `cli_late` (`cli2.*`), `config` (`config2.check`). Left for later plans: `pre_upload`, `upload_failed`, `poll_main`, `poll_now` (plan 04), `poll_answer` (plans 04/05). Exact legacy call sites: `check_item`/`run_item` admit a kind not in `PARAM_KEYS` when `HOOKS["action"](kind)` is not `None` (the shape plan 06 expects, Task 8); `cli_args(sub)` before `ap.parse_args`; `cli(a)` right after `set_base`, before the user-mode and decommission gates (P3); `cli_late(a, cfg)` after the root check |
| Legacy globals and edits | `legacy.HOOKS: dict = {}`; `legacy.BUNDLE_MODES = ("collect","dry-run","selftest")`; `legacy.PAYLOAD: Path`, `legacy.STARTED_FROM: Path` (P7); `legacy.LAST_POLL: dict` (`{"status": int or None, "paused": bool, "decommission": bool, "again": int or None, "reads": list, "dict": str or None}`, the same dict object, reset at the start of every `poll`); `legacy.build_bundle(kind, cfg, out, state=None, mode="collect")`; `legacy.CAP_STATUSES` incl. `"partial"`; `legacy.PREFIXES` incl. `"meta/"`; `poll` accepts top-level keys `{"items"}` or `{"items","reads"}`; `poll_now` returns `True` every run when `cfg.get("reads")` (P5; the beat rule is plan 04's own hook line); `collect()` uploads what `pre_upload` returns, on 400 the full tar once, `unlink(missing_ok=True)`; `main` ends `return HOOKS["poll_main"](a) if "poll_main" in HOOKS else poll(...)`; `probe/logs.py` `check_log_sources` keeps a `site` host name (lowercased) |
| `Agent.pre_update` | NOT in this plan — left to plan 06 (ruling P2 allows it; only `collector/sentinel-audit.py` `Agent.update_container` changes) |
| Config keys | `config2.KEYS = ("reads","beat","sites","project_depth","docs","git","errors","error_logs","datastore","recipes","protected_containers","dict")`; `config2.LEGACY_KEYS` (the 22 1.x keys); `config2.value(cfg, key, root) -> object` (default applied, fresh copy: `reads` `[]`, `beat` = `root`, `sites` `{"enabled": True, "max": 60, "timeout": 5}`, `project_depth` 3, `docs`/`git`/`errors`/`dict` `True`, `error_logs` `[]`, `datastore` `{"exec": False, "projects": []}`, `recipes`/`protected_containers` `[]`); `config2.unknown_keys(cfg) -> list[str]`; `config2.check(cfg, user_mode) -> None` (raises `legacy.ProbeError`; `recipes`/`protected_containers` only "must be a list" — plan 06 checks rows); `config2.problems(cfg) -> list[str]` (local list `out`, plan 06 ADDS `out += _recipes.problems(cfg)`) |
| CLI | `version [--json]` (`{"version","seq","features","python"}`), `--config F check-config [--user]` (exit 0 `config ok` / exit 2), `explain [--json]`, `doctor`; `cli2.cli_args(subparsers)`, `cli2.cli(args) -> Optional[int]`, `cli2.cli_late(args, cfg) -> Optional[int]`; `explain.LEGACY_EXPLAIN: dict[str, dict]`, `explain.parts(cfg, root)`; `probe_self.features(cfg, state) -> list[str]` |
| `probe_self` | collector `probe-self` (`after=("*",)`, runs last) writing `meta/probe.json` = §5.1 without `recipes`/`protected_containers` (plan 06 adds them); `probe_self.document(ctx) -> dict`, `collect(kind, cfg, staging, state, mode)`, `status(out, cfg, state)` |
| State files | `statefiles.NAMES = ("beat.json","outbox","reads-done.json","rollback.json","isolated.json","errors.json","dict.json","dict.etag","runs.json","reuse.json")` (plan 05 ADDS `"datastore-projects.json"`); `RUN_KEYS = ("kind","at","seconds","rss_kib","bytes","error")`; `statefiles.read_json(state: Path, name: str, default)`; `statefiles.write_json(state: Path, name: str, data) -> None` (0600); `statefiles.record_run(state: Path, entry: dict) -> None` (last 20); `statefiles.update_last_run(state: Path, **fields) -> None`; `statefiles.outbox_size(state: Path) -> dict` (`{"files","bytes"}`) |
| Capability names | `probe-self`, `config`, `kit`; statuses `ok empty denied missing-tool error needs-root partial` |
| `tests/probeload.py` | `ROOT`, `PROBE`, `load(payload: Path = PROBE, name: str | None = None, hooks: bool = True) -> types.ModuleType` (the legacy module; attribute `.v2: dict[str, types.ModuleType]`), `legacy_source(payload: Path = PROBE) -> str`, `members(payload: Path = PROBE) -> dict[str, bytes]` |
| Sentinel `meta` | `sentinel/meta.py`: `@dataclass(frozen=True) class Member(name: str, max_bytes: int, handler: Callable)` with `handler(conn, settings, server, path: Path, name: str, collected_at: str) -> None`; `register(member: Member) -> None`; `caps() -> dict[str, int]`; `cap_for(name: str) -> int`; `receive(conn, settings, server, unpacked: Path, manifest: dict) -> dict[str, str]`; `load_json(path: Path, max_bytes: int) -> object`; helpers `s(v, n) -> str`, `i(v, lo, hi) -> int | None`, `lst(v, n) -> list`, `name(v) -> str`; `DEFAULT_MAX = 256 << 10`; `MAX_DEPTH = 12`; `ERRORS_KEEP = 50`; kv `meta_errors:<slug>` = JSON list of `{"member","msg"}` (reset to `[]` by each upload; handlers may append); `cap_for` already has the longest-prefix rule. `sentinel/metaparts.py` imports every handler module (later plans ADD one import line). `sentinel/metaprobe.py`: handler of `meta/probe.json`, kv `probe_meta:<slug>`, `view(conn, settings, server) -> dict | None` (`None` for a 1.9 probe) with keys `version, seq, mode, features, reads, parts, recipes, protected_containers, log_sources [{"id","type","site"}], runs, outbox, config_problems, truncated, collected_at` |
| Sentinel constants and call sites | `servers.PROBE_FEATURES` gains `"meta"`; `servers.COMMANDS_MAX = 16`; `servers.STATUS_KEYS` gains `"mode"`; `servers.clean_status` keeps `mode` in `("root","user")`; `probeapi.PREFIXES` gains `"meta/"`; `probeapi.CAP_STATUSES` gains `"partial"`; `probeapi.receive` calls `meta.receive(...)` after the inventory block (plan 04 makes it conditional, S3); `server_context` gives the templates `probe_meta` and `meta_errors` |

## Global Constraints

- Stdlib only on the probe; Python 3.9 syntax (no `match`; every new module starts with `from __future__ import annotations`).
- The probe runs as root and as a plain user; for a plain user a root-only part records capability `needs-root`, never an error.
- Never download or install anything; never follow a symlink out of a tree (`open_dir`/`read_at`/`safe_read`, `probe/probe.py:275-349`); never run project code as root.
- Every new command is a fixed argv declared by the part (`commands=`) and run through `kit.sh`; no shell; no string from Sentinel input except values matching a pinned regex.
- Everything `build_bundle` calls runs in `selftest` and `--dry-run` as non-root: a part never raises, records `note(name, status, reason)`, respects its budget; overrun = `partial`, never a failed selftest.
- The bundle is untrusted on Sentinel: type-, length- and pattern-check every value; an optional part catches its own exceptions (the upload is all-or-nothing, `sentinel/probeapi.py:298-323`).
- Web: CSP `script-src 'self'; style-src 'self'`; no inline script, no `style=""`, no `on*=` (tests/test_style.py); works without JS; icons from `sentinel/static/v2/icons.svg`; no new Python dependency (requirements.txt unchanged), no JS library.
- A form POST takes `csrf` and calls `check_csrf`; a state change writes an `audit` row (this plan adds no form).
- This plan adds no table (it uses `kv`); any later table is `CREATE TABLE IF NOT EXISTS` appended to `TABLES` (`sentinel/db.py:387-388`).
- Tests first; after every task `.venv/bin/python -m pytest -q` passes except the baseline failures recorded in Task 1; after any probe source change run `.venv/bin/python probe/build.py` and commit `probe/sentinel-probe.py` with the change.
- `PROBE_VERSION` stays `"1.9.0"` (tests/test_probe.py:71 pins it) until plan 11; `version` prints `PROBE_VERSION`.
- The installed updater is unchanged: manifest format 1, one payload file ≤ `MAX_PROBE = 2 << 20` (`probe/relsig.py:29`), started as `<python3> <payload> [--base B] --config C selftest`, passes on exit 0 + line `selftest ok`.
- `legacy` (everything pasted by `assemble()`) never imports a `sentinel_probe` module; 2.0 modules import each other ONLY relatively (`from . import kit, legacy`) — `tests/probeload.py` loads them under a per-test package name.
- Zip rules (D1): first line `#!/usr/bin/env python3\n`; members sorted by name; `ZIP_STORED`; every date `1980-01-01 00:00:00`; mode 0644 (`external_attr = 0o100644 << 16`, `create_system = 3`); no extra fields; whole file ≤ 1_500_000 bytes.
- Old probes keep working against the new Sentinel (1.9 uploads, polls and updates unchanged).
- Shared files (`sentinel/servers.py`, `sentinel/probeapi.py`, `probe/build.py`, `probe/sentinel_probe/all.py`, `sentinel/metaparts.py`, `sentinel/templates/settings.html`) get ADDED lines only, except the lines a task names explicitly.
- No SAVEPOINT anywhere; a meta handler writes only with `conn.execute`, `db.kv_set`, `hostaudit.add_event`, `deploys.record` and never commits (S8).

## Review Focus

- A stale `probe/sentinel_probe/legacy.py` or `__pycache__/` in the source tree (an editor, `compileall` in CI) must not end up in the zip — Task 4 `test_build_ignores_pycache_and_refuses_legacy_file`.
- An installed tree (`current -> releases/9`) whose release is the zipapp: `identity()` must hash the zip, `running_seq()` must give 9 — Task 5 `test_zipapp_from_current_symlink`.
- A hand-written config with a typo (`"recipies"`) must not stop collect/poll: capability `config` = `error` and a `doctor` line, never fatal — Task 13 `test_unknown_key_is_reported_not_fatal`.
- A collector that overruns must turn into `partial`, never a failed `selftest` (the updater would refuse the release) — Task 12 `test_budget_overrun_is_partial_and_selftest_passes`, Task 13 `test_selftest_survives_an_overrunning_collector`.
- A meta handler that raises after writing must not roll back the audit ingest of the same upload — Task 20 `test_failed_handler_keeps_audit_ingest` (`meta.receive` commits before the first handler).
- A hostile `meta/probe.json` (deep nesting, huge strings, wrong types) must leave the upload accepted and Settings → Probe rendering — Task 21 `test_probe_meta_hostile`, Task 22 `test_parts_section_survives_garbage`.
- A 1.9 payload (`probe/releases/8/`) must still install with HEAD `install.sh` and upload to the new Sentinel — Task 16 `test_head_install_with_release_8_uses_the_import_fallback`, Task 23 `test_old_payload_upload_and_status`.

---

### Task 1: Baseline — the suite at 3efb823

**Files:** none changed (record only).

**Interfaces:** none.

- [ ] **Step 1: Confirm the starting commit and a clean tree**

Run: `git rev-parse --short HEAD && git status --short -- sentinel probe collector tools tests`
Expected: `3efb823` and no line for those paths (the plans and the design under `docs/` are untracked; that is fine).

- [ ] **Step 2: Run the whole suite once**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider`
Expected (measured by the planner on 2026-11-28 in the agent sandbox, 862 s): `5 failed, 2457 passed, 4 skipped`. The 5 failures are sandbox artifacts, not code faults, and are the ONLY allowed failures in every later task:
`tests/test_probe.py::test_installer_in_container` (cp in the container), `tests/test_probe_actions.py::test_update_ownership_rule`, `tests/test_probe_actions.py::test_compose_identity`, `tests/test_probe_actions.py::test_compose_include_and_env_files`, `tests/test_probe_indicators.py::test_magento_db_untrusted_socket_refused` (file ownership / sockets the sandbox does not allow). The three `tests/test_probe_api.py` failures of the recon are fixed by 3efb823 and must stay fixed.
On a developer machine with docker the result may be `0 failed`; write the real line in the task log of this plan's PR description. Do not fix unrelated failures.

- [ ] **Step 3: No commit** (nothing changed).

### Task 2: Sentinel accepts capability status `partial`

Ruling: the server learns a status before any probe sends it (design §4.2 "server first").

**Files:**
- Modify: `sentinel/probeapi.py` (`CAP_STATUSES`, near line 353 at 3efb823)
- Modify: `sentinel/templates/_server_macros.html` (macro `blind`, near line 39)
- Modify: `tests/test_indicators_receiver.py` (`test_old_status_set_unchanged` and the two `counts` dicts near lines 37, 42, 45)
- Modify: `tests/test_servers_web.py` (`test_servers_page_shows_the_capability_report`, counts dict near line 225)
- Create: `tests/test_caps_partial.py`

**Interfaces:**
- `probeapi.CAP_STATUSES = ("ok", "empty", "denied", "missing-tool", "error", "partial")`
- `probeapi.capabilities(settings, slug) -> dict | None` unchanged in shape; `counts` gains key `"partial"`; a `partial` collector is listed in `gaps` (only `ok`/`empty` are not gaps — unchanged rule).

- [ ] **Step 1: Write the failing test** `tests/test_caps_partial.py`

```python
import json

import pytest

from sentinel import probeapi
from sentinel.config import Settings
from tests.test_indicators_receiver import write_caps


@pytest.fixture
def settings(tmp_path):
    return Settings(db_path=tmp_path / "data" / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)


def test_partial_is_counted_and_a_gap(settings):
    write_caps(settings, "meridian", {"topology": {"status": "partial", "reason": "budget 30s used up"},
                                  "users": {"status": "ok", "reason": ""}})
    caps = probeapi.capabilities(settings, "meridian")
    assert caps["counts"] == {"ok": 1, "empty": 0, "denied": 0, "missing-tool": 0, "error": 0, "partial": 1}
    assert [(g["name"], g["status"]) for g in caps["gaps"]] == [("topology", "partial")]


def test_partial_with_hostile_reason(settings):
    write_caps(settings, "meridian", {"x": {"status": "partial", "reason": "<script>" * 500}})
    caps = probeapi.capabilities(settings, "meridian")
    assert caps["counts"]["partial"] == 1
    assert len(json.dumps(caps["gaps"])) < 2000
```

- [ ] **Step 2: Run it** — `.venv/bin/python -m pytest -q tests/test_caps_partial.py` → FAIL (`KeyError`/dict mismatch: no `partial`).

- [ ] **Step 3: Implement**
  - `sentinel/probeapi.py`: `CAP_STATUSES = ("ok", "empty", "denied", "missing-tool", "error", "partial")`.
  - `sentinel/templates/_server_macros.html` macro `blind`: the loop tuple becomes `('ok', 'empty', 'denied', 'missing-tool', 'error', 'partial')` and the tag class expression becomes `'green' if k == 'ok' else ('orange' if k in ('denied', 'error', 'partial') else '')`.
  - `tests/test_indicators_receiver.py`: the two counts dicts gain `"partial": 0`; `test_old_status_set_unchanged` asserts `probeapi.CAP_STATUSES == ("ok", "empty", "denied", "missing-tool", "error", "partial")` (rename it `test_status_set`; the rest of the test unchanged).
  - `tests/test_servers_web.py` near line 225: `{"ok": 1, "empty": 1, "denied": 1, "missing-tool": 1, "error": 1, "partial": 0}`.

- [ ] **Step 4: Run** — `.venv/bin/python -m pytest -q tests/test_caps_partial.py tests/test_indicators_receiver.py tests/test_servers_web.py` → all pass; then the full suite → only the Task 1 failures.

- [ ] **Step 5: Commit** — `git add sentinel/probeapi.py sentinel/templates/_server_macros.html tests/test_caps_partial.py tests/test_indicators_receiver.py tests/test_servers_web.py && git commit -m "probeapi: capability status partial (server first)"`

### Task 3: `tests/probeload.py` — one way to load the probe in tests

Every probe test loads `probe/sentinel-probe.py` by path with `spec_from_file_location`; that cannot load a zip. This task adds ONE helper that loads a plain-file payload (1.x, `probe/releases/8/`) today and the zipapp after Task 4, and migrates the eight test files and the four `read_text()` uses listed in `check-probe.md` §C.

**Files:**
- Create: `tests/probeload.py`, `tests/test_probeload.py`
- Modify: `tests/test_probe.py` (`_load` near line 24, `test_build_check_detects_a_stale_file` near line 48, `test_build_refuses_a_name_defined_twice` near line 56)
- Modify: `tests/test_probe_actions.py` (fixture `probe` near line 34), `tests/test_probe_user_mode.py` (fixture `probe` near line 19), `tests/test_probe_update_client.py` (fixture `probe` near line 24, `_load_from_current` near line 282, `test_started_from_is_set_right_after_the_imports` near line 386), `tests/test_probe_commands.py` (fixture `probe` near line 20), `tests/test_probe_indicators.py` (`test_build_includes_indicators_section` near line 38). `tests/test_probe_logs.py`, `tests/test_probe_image_libs.py` and every `from tests.test_probe import _load` user need no change (they go through `_load`).

**Interfaces:**
- `probeload.ROOT: Path`, `probeload.PROBE: Path` (= `ROOT / "probe" / "sentinel-probe.py"`)
- `probeload.load(payload: Path = PROBE, name: str | None = None, hooks: bool = True) -> types.ModuleType` — returns the legacy module (a fresh one on every call); plain file → `spec_from_file_location(name, payload)`; zip → package `name` (default `f"sentinel_probe_t{n}"`) served from the zip members by `_ZipFinder`, `hooks=True` imports `<name>.all` (fills `HOOKS`), `hooks=False` imports only `<name>.legacy`. The returned module has `.v2: dict[str, types.ModuleType]` (short name → module, `{}` for a plain file).
- `probeload.legacy_source(payload: Path = PROBE) -> str` — the pasted 1.x module text (the file itself for a plain file, member `sentinel_probe/legacy.py` for a zip)
- `probeload.members(payload: Path = PROBE) -> dict[str, bytes]` — zip member name → bytes (`{}` for a plain file)
- Module `__file__` inside a zip load = `f"{payload}/sentinel_probe/<module>.py"` with `payload` exactly as passed (not resolved), the same shape `zipimport` gives, so `legacy.PAYLOAD` (Task 4) works.

- [ ] **Step 1: Write the failing test** `tests/test_probeload.py`

```python
from tests import probeload

OLD = probeload.ROOT / "probe" / "releases" / "8" / "sentinel-probe.py"


def test_load_plain_file_payload():
    mod = probeload.load(OLD, "pl_old")
    assert mod.PROBE_VERSION == "1.9.0" and mod.v2 == {}
    assert probeload.members(OLD) == {}
    assert "# >>> probe-body" in probeload.legacy_source(OLD)


def test_load_twice_gives_fresh_modules():
    a = probeload.load(name="pl_twice")
    a.CAPS["only-in-a"] = {"status": "ok", "reason": ""}
    b = probeload.load(name="pl_twice")
    assert a is not b and "only-in-a" not in b.CAPS


def test_default_names_are_unique():
    assert probeload.load().__name__ != probeload.load().__name__


def test_current_payload_has_the_markers():
    text = probeload.legacy_source()
    assert text.index("# >>> early") < text.index("# >>> probe-body")
```

- [ ] **Step 2: Run** — `.venv/bin/python -m pytest -q tests/test_probeload.py` → FAIL (`ImportError: cannot import name 'probeload'`).

- [ ] **Step 3: Implement** `tests/probeload.py`

```python
"""Load a probe payload in tests: a plain-file module (1.x) or the 2.0 zipapp. One helper for every probe test."""
from __future__ import annotations

import importlib.abc
import importlib.util
import itertools
import sys
import types
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROBE = ROOT / "probe" / "sentinel-probe.py"
_seq = itertools.count(1)


def members(payload: Path = PROBE) -> dict[str, bytes]:
    if not zipfile.is_zipfile(payload):
        return {}
    with zipfile.ZipFile(payload) as z:
        return {i.filename: z.read(i) for i in z.infolist()}


def legacy_source(payload: Path = PROBE) -> str:
    m = members(payload)
    return m["sentinel_probe/legacy.py"].decode() if m else Path(payload).read_text()


class _ZipFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Serves `<pkg>` and `<pkg>.<module>` from the members `sentinel_probe/...` of one zip."""

    def __init__(self, pkg: str, payload: Path):
        self.pkg, self.payload, self.files = pkg, Path(payload), members(payload)

    def _member(self, fullname: str) -> tuple[str, bool] | None:
        if fullname == self.pkg:
            return "sentinel_probe/__init__.py", True
        if not fullname.startswith(self.pkg + "."):
            return None
        rest = fullname[len(self.pkg) + 1:].replace(".", "/")
        if f"sentinel_probe/{rest}/__init__.py" in self.files:
            return f"sentinel_probe/{rest}/__init__.py", True
        if f"sentinel_probe/{rest}.py" in self.files:
            return f"sentinel_probe/{rest}.py", False
        return None

    def find_spec(self, fullname, path=None, target=None):
        found = self._member(fullname)
        if found is None:
            return None
        member, is_pkg = found
        spec = importlib.util.spec_from_loader(fullname, self, origin=f"{self.payload}/{member}", is_package=is_pkg)
        spec.has_location = True
        if is_pkg:
            spec.submodule_search_locations = [f"{self.payload}/{member.rsplit('/', 1)[0]}"]
        return spec

    def exec_module(self, module):
        member = self._member(module.__name__)[0]
        module.__file__ = f"{self.payload}/{member}"
        exec(compile(self.files[member], module.__file__, "exec"), module.__dict__)

    def get_data(self, path):                     # pkgutil.get_data (kit.data) lands here
        rel = str(path)[len(str(self.payload)) + 1:]
        if rel not in self.files:
            raise OSError(f"no member {rel}")
        return self.files[rel]


def _forget(pkg: str) -> None:
    for k in [k for k in sys.modules if k == pkg or k.startswith(pkg + ".")]:
        del sys.modules[k]
    sys.meta_path[:] = [f for f in sys.meta_path if not (isinstance(f, _ZipFinder) and f.pkg == pkg)]


def load(payload: Path = PROBE, name: str | None = None, hooks: bool = True) -> types.ModuleType:
    name = name or f"sentinel_probe_t{next(_seq)}"
    if not zipfile.is_zipfile(payload):
        spec = importlib.util.spec_from_file_location(name, payload)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.v2 = {}
        return mod
    _forget(name)
    sys.meta_path.insert(0, _ZipFinder(name, payload))
    importlib.import_module(f"{name}.all" if hooks else f"{name}.legacy")
    legacy = sys.modules[f"{name}.legacy"]
    legacy.v2 = {k[len(name) + 1:]: m for k, m in sys.modules.items() if k.startswith(name + ".")}
    return legacy
```

- [ ] **Step 4: Migrate the test files** (replace the loader lines only)
  - `tests/test_probe.py`: add `from tests import probeload`; `_load(path, name)` body becomes `return probeload.load(path, name)` (it also loads `collector/*.py` plain files — same path). `test_build_check_detects_a_stale_file`: `stale.write_bytes(PROBE.read_bytes() + b"\n# edited by hand\n")`. `test_build_refuses_a_name_defined_twice`: last line `assert b.clashes(probeload.legacy_source()) == []`.
  - `tests/test_probe_actions.py`, `tests/test_probe_user_mode.py`, `tests/test_probe_update_client.py`, `tests/test_probe_commands.py`: the three `spec`/`module_from_spec`/`exec_module` lines of fixture `probe` become `mod = probeload.load(PROBE, "<the name the fixture used>")` (`sentinel_probe_actions`, `sentinel_probe_user`, `sentinel_probe_update`, `sentinel_probe_commands`), with `from tests import probeload` added; the rest of each fixture unchanged.
  - `tests/test_probe_update_client.py` `_load_from_current`: `return probeload.load(opt / "current" / "sentinel-probe.py", "probe_started_on_7")` (keep the path un-resolved: the test is about the `current` symlink). `test_started_from_is_set_right_after_the_imports`: `text = probeload.legacy_source()`.
  - `tests/test_probe_indicators.py` `test_build_includes_indicators_section`: `text = probeload.legacy_source()` (add the import).

- [ ] **Step 5: Run** — `.venv/bin/python -m pytest -q tests/test_probeload.py tests/test_probe.py tests/test_probe_actions.py tests/test_probe_user_mode.py tests/test_probe_update_client.py tests/test_probe_commands.py tests/test_probe_indicators.py tests/test_probe_logs.py tests/test_probe_image_libs.py` → pass except the Task 1 failures. Then `grep -rn "spec_from_file_location" tests/ | grep -v probeload.py` → only loaders of `probe/build.py`, `probe/sentinel-probe-updater.py`, `probe/relsig.py`, `collector/` and tools (no `sentinel-probe.py` payload).

- [ ] **Step 6: Commit** — `git add tests/ && git commit -m "tests: probeload, one loader for plain-file and zipapp payloads"`

### Task 4: `probe/build.py` writes the deterministic zipapp

**Files:**
- Modify: `probe/build.py` (constants after `EXAMPLE_CONFIG`; `build()`; `main()`; docstring)
- Modify: `probe/probe.py` (the `# >>> early` block near line 56; `identity()` near line 237)
- Create: `probe/sentinel_probe/__init__.py` (empty), `probe/sentinel_probe/__main__.py`, `probe/sentinel_probe/all.py`
- Modify: `ci-pipeline.yml` (the `compileall` line near line 41)
- Modify: `.gitignore` (add `probe/sentinel_probe/legacy.py` and `probe/sentinel_probe/**/__pycache__/`)
- Create: `tests/test_probe_zipapp.py`
- Regenerate: `probe/sentinel-probe.py`

**Interfaces:**
- `build.PKG = HERE / "sentinel_probe"`; `build.LEGACY_MEMBER = "sentinel_probe/legacy.py"`; `build.SHEBANG = b"#!/usr/bin/env python3\n"`; `build.ZIP_DATE = (1980, 1, 1, 0, 0, 0)`; `build.MAX_ZIP = 1_500_000`
- `build.legacy_text() -> str` (what `build()` returned before: the pasted 1.x module)
- `build.package_files() -> dict[str, bytes]` — every file under `PKG`, sorted, member name `sentinel_probe/<rel>`, except `__main__.py` which becomes the ROOT member `__main__.py`; skips directories named `__pycache__` and files ending `.pyc`; `sys.exit("build: probe/sentinel_probe/legacy.py must not exist (legacy.py is generated)")` when `PKG / "legacy.py"` exists; `sys.exit(f"build: symlink in probe/sentinel_probe: {rel}")` for a symlink
- `build.zipapp(legacy: str, files: dict[str, bytes]) -> bytes` — D1 rules; `sys.exit(f"build: zipapp is {n} bytes, more than {MAX_ZIP}")`
- `build.build() -> bytes` = `zipapp(legacy_text(), package_files())`; refuses with `sys.exit("build: the legacy module must not import sentinel_probe")` when `RE_LEGACY_IMPORT.search(legacy)`
- `legacy.PAYLOAD: Path`, `legacy.STARTED_FROM: Path` (ruling P7)
- Zip members after this task: `__main__.py`, `sentinel_probe/__init__.py`, `sentinel_probe/all.py`, `sentinel_probe/legacy.py`

- [ ] **Step 1: Write the failing tests** `tests/test_probe_zipapp.py`

```python
import hashlib
import importlib.util
import shutil
import zipfile

import pytest

from tests import probeload

ROOT, PROBE = probeload.ROOT, probeload.PROBE


def _build():
    spec = importlib.util.spec_from_file_location("probe_build_zip", ROOT / "probe" / "build.py")
    b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(b)
    return b


def test_payload_is_a_deterministic_zipapp():
    data = PROBE.read_bytes()
    assert data.startswith(b"#!/usr/bin/env python3\n") and zipfile.is_zipfile(PROBE)
    with zipfile.ZipFile(PROBE) as z:
        infos = z.infolist()
    names = [i.filename for i in infos]
    assert names == sorted(names)
    assert {"__main__.py", "sentinel_probe/__init__.py", "sentinel_probe/all.py",
            "sentinel_probe/legacy.py"} <= set(names)
    for i in infos:
        assert i.date_time == (1980, 1, 1, 0, 0, 0) and i.compress_type == zipfile.ZIP_STORED
        assert i.external_attr >> 16 == 0o100644 and i.create_system == 3 and i.extra == b""
    assert len(data) <= 1_500_000


def test_build_twice_is_identical():
    b = _build()
    assert b.build() == b.build() == PROBE.read_bytes()


def test_build_ignores_pycache_and_refuses_legacy_file(tmp_path, monkeypatch):
    b = _build()
    pkg = tmp_path / "sentinel_probe"
    shutil.copytree(b.PKG, pkg, ignore=shutil.ignore_patterns("__pycache__"))
    (pkg / "__pycache__").mkdir()
    (pkg / "__pycache__" / "kit.cpython-313.pyc").write_bytes(b"junk")
    (pkg / "stray.pyc").write_bytes(b"junk")
    monkeypatch.setattr(b, "PKG", pkg)
    files = b.package_files()
    assert not [n for n in files if "__pycache__" in n or n.endswith(".pyc")]
    assert "__main__.py" in files and "sentinel_probe/__main__.py" not in files
    (pkg / "legacy.py").write_text("# stale copy\n")
    with pytest.raises(SystemExit, match="legacy.py must not exist"):
        b.package_files()


def test_size_limit_is_enforced(monkeypatch):
    b = _build()
    monkeypatch.setattr(b, "MAX_ZIP", 1000)
    with pytest.raises(SystemExit, match="more than 1000"):
        b.build()


def test_legacy_never_imports_the_package(monkeypatch):
    b = _build()
    heads = [l for l in probeload.legacy_source().splitlines() if l.startswith(("import ", "from "))]
    assert not [l for l in heads if "sentinel_probe" in l or l.startswith("from .")]
    monkeypatch.setattr(b, "legacy_text", lambda: "from . import kit\n")
    with pytest.raises(SystemExit, match="must not import sentinel_probe"):
        b.build()


def test_payload_and_started_from():
    mod = probeload.load(name="zip_payload")
    assert mod.PAYLOAD == PROBE and mod.STARTED_FROM == PROBE.resolve()
    assert mod.identity()["sha256"] == hashlib.sha256(PROBE.read_bytes()).hexdigest()


def test_old_plain_payload_keeps_its_own_rule():
    old = ROOT / "probe" / "releases" / "8" / "sentinel-probe.py"
    assert probeload.load(old, "zip_old").STARTED_FROM == old.resolve()
```

- [ ] **Step 2: Run** — `.venv/bin/python -m pytest -q tests/test_probe_zipapp.py` → FAIL (`zipfile.is_zipfile` false; `PKG` missing).

- [ ] **Step 3: Create the package skeleton**
  - `probe/sentinel_probe/__init__.py`: empty file.
  - `probe/sentinel_probe/__main__.py`:

```python
"""Entry point of the zipapp: python3 sentinel-probe.py [--base B] [--config F] <subcommand>."""
import sys

from sentinel_probe import all as _all  # noqa: F401  (fills legacy.HOOKS)
from sentinel_probe import legacy

sys.exit(legacy.main())
```

  - `probe/sentinel_probe/all.py` (later tasks ADD lines here):

```python
"""Wiring: imports the 1.x module and every 2.0 module, then fills legacy.HOOKS."""
from __future__ import annotations

from . import legacy  # noqa: F401
```

- [ ] **Step 4: Implement the build** in `probe/build.py`
  - imports: add `import io` and `import zipfile`.
  - constants after `EXAMPLE_CONFIG`: `PKG`, `LEGACY_MEMBER`, `SHEBANG`, `ZIP_DATE`, `MAX_ZIP` as in Interfaces, and `RE_LEGACY_IMPORT = re.compile(r"^\s*(from\s+\.|from\s+sentinel_probe|import\s+sentinel_probe)", re.M)`.
  - rename the old `build()` to `legacy_text()` (same body), then add:

```python
def package_files() -> dict[str, bytes]:
    """probe/sentinel_probe/* as zip members: sorted, never __pycache__/*.pyc, never a stale legacy.py."""
    if (PKG / "legacy.py").exists():
        sys.exit("build: probe/sentinel_probe/legacy.py must not exist (legacy.py is generated)")
    out: dict[str, bytes] = {}
    for p in sorted(PKG.rglob("*")):
        rel = p.relative_to(PKG).as_posix()
        if "__pycache__" in p.relative_to(PKG).parts or p.suffix == ".pyc":
            continue
        if p.is_symlink():
            sys.exit(f"build: symlink in probe/sentinel_probe: {rel}")
        if p.is_file():
            out["__main__.py" if rel == "__main__.py" else f"sentinel_probe/{rel}"] = p.read_bytes()
    return out


def zipapp(legacy: str, files: dict[str, bytes]) -> bytes:
    """D1: shebang line, then a stored zip, members sorted, fixed date and mode, no extra fields."""
    members = dict(files)
    members[LEGACY_MEMBER] = legacy.encode()
    buf = io.BytesIO()
    buf.write(SHEBANG)
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for name in sorted(members):
            zi = zipfile.ZipInfo(name, ZIP_DATE)
            zi.compress_type = zipfile.ZIP_STORED
            zi.create_system = 3
            zi.external_attr = 0o100644 << 16
            z.writestr(zi, members[name])
    data = buf.getvalue()
    if len(data) > MAX_ZIP:
        sys.exit(f"build: zipapp is {len(data)} bytes, more than {MAX_ZIP}")
    return data


def build() -> bytes:
    legacy = legacy_text()
    if RE_LEGACY_IMPORT.search(legacy):
        sys.exit("build: the legacy module must not import sentinel_probe")
    return zipapp(legacy, package_files())
```

  - `main()`: `want: dict[Path, bytes] = {a.out: build(), UPDATER_OUT: build_updater().encode(), EXAMPLE: (json.dumps(EXAMPLE_CONFIG, indent=1) + "\n").encode()}`; the clash check runs on `{a.out: legacy_text(), UPDATER_OUT: build_updater()}` (texts, message unchanged); `--check` compares `not p.is_file() or p.read_bytes() != data`; writing uses `p.write_bytes(data)`; chmod `0o755` for `.py` unchanged.
  - docstring first block: `sentinel-probe.py = a zipapp: the line "#!/usr/bin/env python3" + a stored zip of probe/sentinel_probe/* (its __main__.py at the zip root) + member sentinel_probe/legacy.py = the pasted module:` followed by the existing description.

- [ ] **Step 5: P7 in `probe/probe.py`** — the early block becomes:

```python
# >>> early
# the payload this process was started from, resolved before anything else runs: `current` may move while we run.
# Inside the zipapp __file__ is <payload>/sentinel_probe/legacy.py; a 1.x payload is the file itself.
_HERE = Path(os.path.abspath(__file__))
PAYLOAD = _HERE.parents[1] if _HERE.parent.name == "sentinel_probe" else _HERE
STARTED_FROM = PAYLOAD.resolve()
# <<< early
```

  and in `identity()` replace `Path(__file__).read_bytes()` with `PAYLOAD.read_bytes()`. `running_seq()` already uses `STARTED_FROM` (unchanged).

- [ ] **Step 6: CI and ignore files**
  - `ci-pipeline.yml`: `python -m compileall -q -x 'probe/releases/|probe/sentinel-probe\.py' sentinel probe collector tools` (the zipapp is not Python source).
  - `.gitignore`: add `probe/sentinel_probe/legacy.py` and `probe/sentinel_probe/**/__pycache__/`.

- [ ] **Step 7: Build and run**
  - `.venv/bin/python probe/build.py` → three `written: ...` lines.
  - `.venv/bin/python -m pytest -q tests/test_probe_zipapp.py tests/test_probeload.py tests/test_probe.py tests/test_probe_update_client.py tests/test_probe_indicators.py` → pass except the Task 1 failures (`test_build_is_current`, `test_dry_run_cli`, `test_running_seq_is_fixed_at_start` now run the zip).
  - `.venv/bin/python probe/sentinel-probe.py --config tests/fixtures/probe/config.json collect --kind audit --dry-run --out /tmp/zip-dry` → `bundle written: /tmp/zip-dry/... (<n> bytes)`, exit 0.
  - `.venv/bin/python -m compileall -q -x 'probe/releases/|probe/sentinel-probe\.py' sentinel probe collector tools` → exit 0; then `.venv/bin/python probe/build.py --check` → exit 0 (the `__pycache__` that compileall made is ignored).
  - full suite → only the Task 1 failures.

- [ ] **Step 8: Commit** — `git add probe/build.py probe/probe.py probe/sentinel_probe probe/sentinel-probe.py ci-pipeline.yml .gitignore tests/test_probe_zipapp.py && git commit -m "probe: build a deterministic zipapp (legacy module + sentinel_probe package)"`

### Task 5: The zipapp as installed — `current` symlink, updater selftest, Python 3.9

This task proves the installed layout works with the zip (Review Focus 2); it adds tests and changes code only if one fails.

**Files:**
- Modify: `tests/test_probe_zipapp.py` (append tests)
- Modify: `tests/test_probe.py` (`test_runs_on_python39` near line 603)

**Interfaces:** none new.

- [ ] **Step 1: Write the tests** (append to `tests/test_probe_zipapp.py`)

```python
import json
import os
import subprocess
import sys
import tarfile

FIX = ROOT / "tests" / "fixtures" / "probe"


def _installed(tmp_path, seq="9"):
    opt = tmp_path / "opt"
    (opt / "releases" / seq).mkdir(parents=True)
    shutil.copy(PROBE, opt / "releases" / seq / "sentinel-probe.py")
    os.symlink(f"releases/{seq}", opt / "current")
    return opt


def test_zipapp_from_current_symlink(tmp_path):
    opt = _installed(tmp_path)
    mod = probeload.load(opt / "current" / "sentinel-probe.py", "zip_current")
    assert mod.PAYLOAD == opt / "current" / "sentinel-probe.py"
    assert mod.STARTED_FROM == (opt / "releases" / "9" / "sentinel-probe.py").resolve()
    assert mod.running_seq() == 9
    out = tmp_path / "out"
    r = subprocess.run([sys.executable, str(opt / "current" / "sentinel-probe.py"), "--config", str(FIX / "config.json"),
                        "collect", "--kind", "audit", "--dry-run", "--out", str(out)],
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout + r.stderr
    with tarfile.open(next(out.glob("*.tar.gz"))) as t:
        ident = json.loads(t.extractfile("manifest.json").read())["identity"]
    assert ident["sha256"] == hashlib.sha256(PROBE.read_bytes()).hexdigest()


@pytest.mark.skipif(os.geteuid() == 0, reason="plain-user layout")
def test_updater_style_selftest_runs_the_zip(tmp_path):
    """The updater starts <python3> <payload> --base B --config C selftest (user layout, probe/updater.py:368)."""
    opt = _installed(tmp_path)
    opt.chmod(0o700)
    cfg = opt / "config.json"
    cfg.write_text((FIX / "config.json").read_text())
    cfg.chmod(0o600)
    r = subprocess.run([sys.executable, str(opt / "releases" / "9" / "sentinel-probe.py"), "--base", str(opt),
                        "--config", str(cfg), "selftest"], capture_output=True, text=True, timeout=300)
    # config, state and bundle pass from the zip; hello fails: the fixture url has no Sentinel behind it
    assert "selftest step: hello" in r.stdout, r.stdout + r.stderr
    assert "Traceback" not in r.stderr


def test_install_grep_still_matches_the_stored_zip():
    """install.sh:242 greps the payload for user mode; ZIP_STORED keeps the line readable (ruling P1, old path)."""
    assert b"\ndef user_mode_overrides" in PROBE.read_bytes()
```

  Put the new `import` lines at the top of the file with the others. The selftest's `hello` step needs a reachable Sentinel, so the exit code is not asserted; reaching `selftest step: hello` proves the zip started, loaded the config and built the bundle.

- [ ] **Step 2: Extend `test_runs_on_python39`** in `tests/test_probe.py`: put `python -c "import zipfile,sys; sys.exit(0 if zipfile.is_zipfile('/src/probe/sentinel-probe.py') else 1)" && ` at the start of the `sh -c` string, so the 3.9 container proves it ran the zip; the rest unchanged.

- [ ] **Step 3: Run** — `.venv/bin/python -m pytest -q tests/test_probe_zipapp.py tests/test_probe.py::test_runs_on_python39` → pass (the 3.9 test skips without docker). If `test_zipapp_from_current_symlink` fails only on the `PAYLOAD` line because `zipimport` hands out a resolved path, keep `PAYLOAD == STARTED_FROM` semantics by asserting `mod.PAYLOAD.resolve() == mod.STARTED_FROM` instead and say so in the commit message — `running_seq()` and `identity()` must pass unchanged.

- [ ] **Step 4: Commit** — `git add tests/test_probe_zipapp.py tests/test_probe.py && git commit -m "tests: the zipapp from current/, under the updater selftest and on 3.9"`

### Task 6: Legacy edits A — `HOOKS`, `partial`, `meta/`, `build_bundle(mode=)`, the `collect` hook, the upload path

**Files:**
- Modify: `probe/probe.py` (`PREFIXES` near line 68, `CAP_STATUSES` near line 821, `build_bundle` near line 2589, `selftest` near line 3523, `collect` near lines 3676 and 3699-3709 at commit 3efb823), `probe/sentinel-probe.py` (rebuilt)
- Create: `tests/test_probe_hooks.py`

**Interfaces:**
- Consumes: `tests/probeload.py` `load(payload=PROBE, name=None, hooks=True)` (Task 3); `_stub_collection(probe, monkeypatch, tmp_path)` in `tests/test_probe.py`.
- Produces: `legacy.HOOKS: dict = {}`; `legacy.BUNDLE_MODES = ("collect", "dry-run", "selftest")`; `legacy.build_bundle(kind, cfg, out, state=None, mode="collect")` calling `HOOKS["collect"](kind: str, cfg: dict, staging: Path, state: Path, mode: str)`; `legacy.CAP_STATUSES` ends with `"partial"`; `legacy.PREFIXES` ends with `"meta/"`; `collect()` calls `HOOKS["pre_upload"](cfg, tar_path) -> Path` and `HOOKS["upload_failed"](cfg, tar_path, code)`.

- [ ] **Step 1: Write the failing tests** in `tests/test_probe_hooks.py`

```python
import argparse, json, tarfile
from pathlib import Path

import pytest

from . import probeload
from .test_probe import _stub_collection

FIX = probeload.ROOT / "tests" / "fixtures" / "probe"


def _cfg(p):
    return p.load_config(str(FIX / "config.json"), dry_run=True)


def test_collect_hook_gets_mode_and_its_meta_member_is_listed(tmp_path, monkeypatch):
    p = probeload.load(name="hk_collect", hooks=False)
    _stub_collection(p, monkeypatch, tmp_path)
    seen = []
    def hook(kind, cfg, staging, state, mode):
        seen.append((kind, mode, Path(state)))
        (staging / "meta").mkdir()
        (staging / "meta" / "x.json").write_bytes(b'{"schema": 1}')
    p.HOOKS["collect"] = hook
    path = p.build_bundle("audit", _cfg(p), tmp_path / "out", state=tmp_path / "state", mode="dry-run")
    assert seen == [("audit", "dry-run", tmp_path / "state")]
    with tarfile.open(path) as t:
        man = json.loads(t.extractfile("manifest.json").read())
        assert "meta/x.json" in t.getnames()
    assert any(f["path"] == "meta/x.json" for f in man["files"])


def test_a_raising_collect_hook_never_stops_the_bundle(tmp_path, monkeypatch):
    p = probeload.load(name="hk_raise", hooks=False)
    _stub_collection(p, monkeypatch, tmp_path)
    p.HOOKS["collect"] = lambda *a: 1 / 0
    path = p.build_bundle("audit", _cfg(p), tmp_path / "out", state=tmp_path / "state")
    assert path.is_file() and p.CAPS["kit"]["status"] == "error"
    with pytest.raises(AssertionError):
        p.build_bundle("audit", _cfg(p), tmp_path / "out", state=tmp_path / "state", mode="live")


def test_partial_and_meta_are_known():
    p = probeload.load(name="hk_names", hooks=False)
    assert p.CAP_STATUSES[-1] == "partial" and p.PREFIXES[-1] == "meta/"
    p.note("x", "partial", "budget used up")
    assert p.capability_report()["counts"]["partial"] == 1


def test_collect_uploads_slim_then_full_once_and_tolerates_a_moved_tar(tmp_path, monkeypatch):
    p = probeload.load(name="hk_upload", hooks=False)
    p.set_base(tmp_path / "opt")
    (tmp_path / "opt" / "state").mkdir(parents=True)
    full, slim = tmp_path / "full.tar.gz", tmp_path / "slim.tar.gz"
    monkeypatch.setattr(p, "load_mode_config", lambda path, dry_run=False: {"server": "t"})
    monkeypatch.setattr(p, "resolve_kind", lambda kind, state: "audit")
    monkeypatch.setattr(p, "build_bundle", lambda *a, **k: full.write_bytes(b"F") or full)
    sent, failed = [], []
    monkeypatch.setattr(p, "upload", lambda cfg, path: sent.append(path) or (400 if path == slim else 503))
    p.HOOKS["pre_upload"] = lambda cfg, path: slim.write_bytes(b"S") or slim
    p.HOOKS["upload_failed"] = lambda cfg, path, code: failed.append(code) or path.rename(tmp_path / "spool")
    p.collect(argparse.Namespace(kind="audit", dry_run=False, out=None, config=str(FIX / "config.json")))
    assert sent == [slim, full] and failed == [503]
    assert not full.exists() and not slim.exists() and (tmp_path / "spool").exists()
```

  `test_a_raising_collect_hook_never_stops_the_bundle` also pins `assert mode in BUNDLE_MODES` (an `AssertionError` for any other mode).

- [ ] **Step 2: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_hooks.py` → FAIL (`AttributeError: ... 'HOOKS'`).

- [ ] **Step 3: Implement in `probe/probe.py`**
  - after the `PREFIXES` lines: `PREFIXES += ("meta/",)  # probe 2.0: optional parts (design §5)`, then `HOOKS: dict = {}  # filled by sentinel_probe/all.py inside the zipapp; empty = a 1.9 probe` and `BUNDLE_MODES = ("collect", "dry-run", "selftest")`.
  - `CAP_STATUSES` gains `"partial"` as its last item (the server list got it first, Task 2).
  - `build_bundle(kind, cfg, out, state=None, mode="collect")`: first line `assert mode in BUNDLE_MODES, mode`; right before the `classify(host, audit, dock)` call add:

```python
    if "collect" in HOOKS:                      # probe 2.0 parts (sentinel_probe/kit.py); never stops the bundle
        try:
            HOOKS["collect"](kind, cfg, staging, Path(state or STATE), mode)
        except Exception as e:  # noqa: BLE001
            note("kit", "error", f"{type(e).__name__}: {e}")
```

  - call sites pass the mode: `selftest` → `build_bundle("audit", small, work / "out", work / "state", mode="selftest")`; dry run in `collect` → `mode="dry-run"`; the real run keeps the default.
  - the upload block of `collect()` becomes (ruling P4):

```python
        up, code = path, 0
        try:
            if "pre_upload" in HOOKS:
                up = HOOKS["pre_upload"](cfg, path)
            try:
                code = upload(cfg, up)
                if code == 400 and up != path:  # Sentinel refused the slim tar: the full one, once
                    code = upload(cfg, path)
            except ProbeError:
                code = 0
            if code != 200 and "upload_failed" in HOOKS:
                HOOKS["upload_failed"](cfg, path, code)
        finally:
            for p in (up, path):
                p.unlink(missing_ok=True)       # a hook may have moved it to the outbox
```

  The rest of `collect()` (what it does with `code`) is unchanged.

- [ ] **Step 4: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_hooks.py tests/test_probe.py tests/test_probe_17.py` → pass except the Task 1 failures.

- [ ] **Step 5: Commit** — `git add probe/probe.py probe/sentinel-probe.py tests/test_probe_hooks.py && git commit -m "probe: HOOKS, build_bundle mode, collect hook, slim upload path, partial and meta/"`

### Task 7: Legacy edits B — `LAST_POLL`, the `reads` key, `poll_answer`, `poll_main`, the `poll_now` reads rule

**Files:**
- Modify: `probe/probe.py` (`poll` near line 2925, `poll_now` near line 3022, `main` near line 3788 at commit 3efb823), `probe/sentinel-probe.py` (rebuilt)
- Modify: `tests/test_probe_hooks.py` (append)

**Interfaces:**
- Consumes: `legacy.HOOKS` (Task 6); `poll(cfg, state=None, agent=None, http=None, ...)` where `http(method, path, body, headers)` returns `(status, body)` or `(status, body, headers)` with lower-case header names.
- Produces: `legacy.LAST_POLL: dict` = `{"status": int | None, "paused": bool, "decommission": bool, "again": int | None, "reads": list, "dict": str | None}` — the same dict object for the whole process, reset at the first line of every `poll()` call, so it is correct at every return; `poll()` accepts an answer whose keys are `{"items"}` or `{"items", "reads"}`; `HOOKS["poll_answer"](data: dict, headers: dict, last: dict) -> None` called once per accepted answer; `main()` ends with `HOOKS["poll_main"](a)` when installed; `poll_now` returns `True` when `cfg.get("reads")` is non-empty.

- [ ] **Step 1: Write the failing tests** (append to `tests/test_probe_hooks.py`)

```python
def _poll(p, tmp_path, answers):
    """answers: the (code, body, headers) of the GET; every POST answers 200."""
    queue = list(answers)
    def http(method, path, body=None, headers=None):
        return queue.pop(0) if method == "GET" else (200, b'{"ok": true}', {})
    return p.poll(dict(_cfg(p), actions=[], ban="none"), tmp_path, http=http)


def test_last_poll_at_every_return(tmp_path):
    p = probeload.load(name="hk_poll", hooks=False)
    assert _poll(p, tmp_path, [(503, b"", {})]) == 1
    assert p.LAST_POLL == {"status": 503, "paused": False, "decommission": False, "again": None, "reads": [],
                           "dict": None}
    keep = p.LAST_POLL
    assert _poll(p, tmp_path, [(200, b'{"items": [], "reads": []}', {})]) == 0
    assert p.LAST_POLL is keep and p.LAST_POLL["status"] == 200
    assert _poll(p, tmp_path, [(200, b'{"items": [], "other": 1}', {})]) == 1


def test_poll_answer_hook_fills_last(tmp_path):
    p = probeload.load(name="hk_answer", hooks=False)
    def answer(data, headers, last):
        last["reads"] = data.get("reads", [])
        last["again"] = int(headers.get("x-probe-again", 0)) or None
    p.HOOKS["poll_answer"] = answer
    _poll(p, tmp_path, [(200, b'{"items": [], "reads": [{"id": "r1"}]}', {"x-probe-again": "5"})])
    assert p.LAST_POLL["reads"] == [{"id": "r1"}] and p.LAST_POLL["again"] == 5


def test_poll_now_polls_every_run_when_reads_are_on(tmp_path):
    p = probeload.load(name="hk_now", hooks=False)
    cfg = {"actions": [], "updates": "off"}
    p.poll_due(tmp_path, "hourly-poll", p.HOURLY)                 # the hourly slot was just used
    assert p.poll_now(cfg, tmp_path) is False
    assert p.poll_now(dict(cfg, reads=["tail"]), tmp_path) is True


def test_main_hands_poll_to_poll_main(tmp_path, monkeypatch):
    p = probeload.load(name="hk_main", hooks=False)
    monkeypatch.setattr(p, "load_mode_config", lambda path, dry_run=False: {"server": "t", "actions": []})
    monkeypatch.setattr(p.os, "geteuid", lambda: 0)
    p.HOOKS["poll_main"] = lambda args: 7
    assert p.main(["--base", str(tmp_path), "poll"]) == 7
```

  `poll_due(state, name, every, now=None)` records the slot as used when it returns `True`.

- [ ] **Step 2: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_hooks.py -k "poll or main"` → FAIL (`AttributeError: ... 'LAST_POLL'`).

- [ ] **Step 3: Implement in `probe/probe.py`**
  - next to `HOOKS`: `LAST_POLL: dict = {}  # what the last poll() saw (ruling P6); filled in place`.
  - first lines of `poll(...)`:

```python
    LAST_POLL.clear()
    LAST_POLL.update(status=None, paused=False, decommission=False, again=None, reads=[], dict=None)
```

  - right after the HTTP answer is read (its code is known): `LAST_POLL["status"] = code`.
  - the answer check accepts `set(data) in ({"items"}, {"items", "reads"})` (the rest of the condition unchanged); right after the check passes:

```python
    if "poll_answer" in HOOKS:
        try:
            HOOKS["poll_answer"](data, got, LAST_POLL)
        except Exception as e:  # noqa: BLE001 - a 2.0 helper never breaks the 1.x poll
            log(f"poll_answer: {type(e).__name__}: {e}")
```

    (`got` = the response headers dict of the same `http(...)` call.)
  - before `return decommission(...)`: `LAST_POLL["decommission"] = True`; before the `return 0` of the `"paused"` branch: `LAST_POLL["paused"] = True`.
  - `poll_now`: right after the two `PAUSED` lines add `if cfg.get("reads"):` / `return True  # probe 2.0: Sentinel may hold reads (design §4.3)`. Plan 04 adds its own `poll_now` hook line after these; this task does not.
  - `main`: the last line becomes `return HOOKS["poll_main"](a) if "poll_main" in HOOKS else poll(cfg, STATE, cfg_path=a.config)` (still inside the `poll.lock` block).

- [ ] **Step 4: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_hooks.py tests/test_probe_actions.py tests/test_probe_commands.py` → pass except the Task 1 failures.

- [ ] **Step 5: Commit** — `git add probe/probe.py probe/sentinel-probe.py tests/test_probe_hooks.py && git commit -m "probe: LAST_POLL, reads key, poll_answer and poll_main hooks"`

### Task 8: Legacy edits C — `action`, `status`, `cli_args`, `cli`, `cli_late`, `config` hooks; `site` on log sources

**Files:**
- Modify: `probe/probe.py` (`load_config` near line 152, `status` near line 2566, `check_item` near lines 2800-2813, `run_item` near line 2918, `main` near lines 3740-3775 at commit 3efb823), `probe/logs.py` (`check_log_sources` near line 129), `probe/sentinel-probe.py` (rebuilt)
- Modify: `tests/test_probe_hooks.py` (append)

**Interfaces:**
- Consumes: `legacy.HOOKS` (Task 6).
- Produces: call sites `HOOKS["action"](kind) -> Optional[tuple[frozenset, Callable]]` (check_item/run_item, for a kind not in `PARAM_KEYS`; the callable is `fn(agent, p, rid, req) -> tuple[bool, str]`); `HOOKS["status"](out: dict, cfg: dict, state: Path) -> None` (last step of `status()`); `HOOKS["cli_args"](subparsers) -> None` (before `ap.parse_args`); `HOOKS["cli"](args) -> Optional[int]` (right after `set_base`, before the user-mode and decommission gates; `args.config` may still be `None`); `HOOKS["cli_late"](args, cfg) -> Optional[int]` (after the root check, before `uninstall-ban`); `HOOKS["config"](cfg: dict, user_mode: bool) -> None` raising `ProbeError` (end of `load_config`, message prefixed `config <path>: `); log rows keep a valid `site` (lower-case host name) — `RE_LOG_SITE` in `probe/logs.py`.

- [ ] **Step 1: Write the failing tests** (append to `tests/test_probe_hooks.py`)

```python
import datetime as dt


def _item(kind, params):
    now = dt.datetime.now(dt.timezone.utc)
    f = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"id": "r" + "1" * 20, "kind": kind, "params": params, "approved_by": "alix", "approved_at": f(now),
            "expires_at": f(now + dt.timedelta(hours=1))}


def test_without_hooks_the_probe_is_1_9(tmp_path):
    p = probeload.load(name="hk_19", hooks=False)
    assert p.HOOKS == {}
    it = _item("prune_images2", {"keep": 2})
    assert p.check_item(it, {"actions": ["prune_images2"]}, set(), dt.datetime.now(dt.timezone.utc)) \
        == "malformed item (unknown action)"
    assert p.status({"actions": []}, state=tmp_path)["commands"] == list(p.FEATURES)


def test_action_hook_admits_a_2_0_kind(tmp_path):
    p = probeload.load(name="hk_action", hooks=False)
    ran = []
    p.HOOKS["action"] = lambda kind: (frozenset({"keep"}), lambda agent, prm, rid, req: ran.append(prm) or (True, "ok")) \
        if kind == "prune_images2" else None
    it = _item("prune_images2", {"keep": 2})
    now = dt.datetime.now(dt.timezone.utc)
    assert p.check_item(it, {"actions": ["prune_images2"]}, set(), now) is None
    assert p.check_item(dict(it, params={"x": 1}), {"actions": ["prune_images2"]}, set(), now) == "bad parameters"
    assert p.check_item(it, {"actions": []}, set(), now) == "prune_images2 is not enabled on this server"
    assert p.run_item(None, it) == (True, "ok") and ran == [{"keep": 2}]


def test_status_and_config_hooks(tmp_path):
    p = probeload.load(name="hk_status", hooks=False)
    p.HOOKS["status"] = lambda out, cfg, state: out["commands"].append("meta")
    assert p.status({"actions": []}, state=tmp_path)["commands"][-1] == "meta"
    def refuse(cfg, user_mode):
        if "beat" in cfg:
            raise p.ProbeError("beat must be true or false")
    p.HOOKS["config"] = refuse
    bad = tmp_path / "c.json"
    bad.write_text(json.dumps(dict(json.loads((FIX / "config.json").read_text()), beat="yes")))
    with pytest.raises(p.ProbeError, match=r"config .*c\.json: beat must be true or false"):
        p.load_config(str(bad), dry_run=True)


def test_cli_hooks_order(tmp_path, monkeypatch, capsys):
    p = probeload.load(name="hk_cli", hooks=False)
    p.HOOKS["cli_args"] = lambda sub: (sub.add_parser("version"), sub.add_parser("doctor"))
    p.HOOKS["cli"] = lambda a: 0 if a.cmd == "version" else None
    p.HOOKS["cli_late"] = lambda a, cfg: 5 if a.cmd == "doctor" else None
    (tmp_path / p.DECOMMISSIONED).write_text("x")
    assert p.main(["--base", str(tmp_path), "version"]) == 0        # early: before the decommission gate
    assert p.main(["--base", str(tmp_path), "doctor"]) == 0         # late: the gate answers first
    (tmp_path / p.DECOMMISSIONED).unlink()
    monkeypatch.setattr(p, "load_mode_config", lambda path, dry_run=False: {"server": "t"})
    monkeypatch.setattr(p.os, "geteuid", lambda: 0)
    assert p.main(["--base", str(tmp_path), "doctor"]) == 5


def test_log_site():
    p = probeload.load(name="hk_site", hooks=False)
    row = {"id": "web", "type": "nginx", "path": "/var/log/nginx/access.log"}
    assert p.check_log_sources([dict(row, site="Shop.Example.com")])[0]["site"] == "shop.example.com"
    assert "site" not in p.check_log_sources([row])[0]
    with pytest.raises(p.ProbeError, match=r"logs\[0\]: site must be a host name"):
        p.check_log_sources([dict(row, site="a b")])
```

- [ ] **Step 2: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_hooks.py -k "1_9 or action or status or cli or site"` → FAIL.

- [ ] **Step 3: Implement**
  - `check_item`: replace `if kind not in PARAM_KEYS:` / `return "malformed item (unknown action)"` by

```python
    hit = None
    if kind not in PARAM_KEYS:
        hit = HOOKS["action"](kind) if "action" in HOOKS else None
        if hit is None:
            return "malformed item (unknown action)"
```

    the parameter check becomes `set(p) != (PARAM_KEYS[kind] if hit is None else set(hit[0]))`, and right after `if expires <= now:` / `return "expired"` add `if hit is not None:` / `return None  # a 2.0 kind checks the rest itself`.
  - `run_item`: first lines

```python
    if item["kind"] not in PARAM_KEYS and "action" in HOOKS:
        hit = HOOKS["action"](item["kind"])
        if hit is not None:
            return hit[1](agent, item["params"], item["id"], item)
```

  - `status`: before `return out`: `if "status" in HOOKS:` → `try: HOOKS["status"](out, cfg, Path(state or STATE))` / `except Exception as e:  # noqa: BLE001` → `log(f"status hook: {type(e).__name__}: {e}")`.
  - `load_config`: after the `check_log_sources` try block, before the `user_mode` overrides:

```python
    if "config" in HOOKS:
        try:
            HOOKS["config"](cfg, user_mode)
        except ProbeError as e:
            raise ProbeError(f"config {path}: {e}") from None
```

  - `main`: `if "cli_args" in HOOKS:` / `HOOKS["cli_args"](sub)` right before `a = ap.parse_args(argv)`; right after the `set_base` lines: `if "cli" in HOOKS and (rc := HOOKS["cli"](a)) is not None:` / `return rc`; right after the `{a.cmd} must run as root` check: `if "cli_late" in HOOKS and (rc := HOOKS["cli_late"](a, cfg)) is not None:` / `return rc`.
  - `probe/logs.py`: `RE_LOG_SITE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")` next to the other patterns; in `check_log_sources`, before `out.append(src)`:

```python
        if "site" in s:
            site = s["site"].lower() if isinstance(s["site"], str) else ""
            if not RE_LOG_SITE.match(site):
                raise ProbeError(f"{where}: site must be a host name")
            src["site"] = site
```

- [ ] **Step 4: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_hooks.py tests/test_probe_actions.py tests/test_probe_logs.py tests/test_probe_user_mode.py` → pass except the Task 1 failures.

- [ ] **Step 5: Commit** — `git add probe/probe.py probe/logs.py probe/sentinel-probe.py tests/test_probe_hooks.py && git commit -m "probe: action, status, cli and config hooks; log source site"`

### Task 9: `config2` — the twelve 2.0 config keys

**Files:**
- Create: `probe/sentinel_probe/config2.py`, `tests/test_probe_config2.py`
- Modify: `probe/sentinel_probe/all.py` (ADD `from . import config2  # noqa: F401`), `probe/sentinel-probe.py` (rebuilt)

**Interfaces:**
- Consumes: `legacy.ProbeError` (the module imports `from . import legacy`); `tests/probeload.py` `load(...)`, `.v2["config2"]`.
- Produces (design §4.4):
  - `KEYS = ("reads", "beat", "sites", "project_depth", "docs", "git", "errors", "error_logs", "datastore", "recipes", "protected_containers", "dict")`
  - `READS = ("tail", "datastore", "collect")`; `SITES_DEFAULT = {"enabled": True, "max": 60, "timeout": 5}`; `DATASTORE_DEFAULT = {"exec": False, "projects": []}`; `MAX_ERROR_LOGS = 16`; `MAX_PATH = 512`; `MAX_DATASTORE_PROJECTS = 64`; `RE_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")`
  - `LEGACY_KEYS = ("actions", "backups", "ban", "cert_dirs", "docker", "image_libs", "image_libs_max_new", "indicators", "logs", "lynis", "max_upload_mb", "project_dirs", "project_roots", "protected_ips", "protected_keys", "proxy_conf", "proxy_container", "server", "services", "token", "updates", "url")` (every key the 1.x code reads)
  - `value(cfg: dict, key: str, root: bool) -> object` — the configured value or the default, always a fresh copy; `beat` defaults to `root`; `sites` and `datastore` are the default dict updated with the configured keys; `KeyError` for a key not in `KEYS`
  - `check(cfg: dict, user_mode: bool) -> None` — raises `legacy.ProbeError(<message>)` on the first bad value (messages pinned by the test); `user_mode` is accepted for later rules and changes nothing in this plan
  - `unknown_keys(cfg: dict) -> list[str]` — sorted top-level keys in neither `KEYS` nor `LEGACY_KEYS`
  - `problems(cfg: dict) -> list[str]` — non-fatal problems: `[f"unknown key {k!r}" for k in unknown_keys(cfg)]`, built in a local list `out` returned at the end (plan 06 adds two lines before that `return`)

- [ ] **Step 1: Write the failing tests** in `tests/test_probe_config2.py`

```python
import json

import pytest

from . import probeload

P = probeload.load(name="cfg2")
C = P.v2["config2"]


def test_defaults():
    assert C.value({}, "beat", True) is True and C.value({}, "beat", False) is False
    assert C.value({}, "sites", True) == {"enabled": True, "max": 60, "timeout": 5}
    assert C.value({"sites": {"max": 9}}, "sites", True) == {"enabled": True, "max": 9, "timeout": 5}
    assert C.value({}, "project_depth", True) == 3
    assert C.value({}, "datastore", False) == {"exec": False, "projects": []}
    assert [C.value({}, k, True) for k in ("reads", "error_logs", "recipes", "protected_containers")] == [[]] * 4
    assert all(C.value({}, k, False) is True for k in ("docs", "git", "errors", "dict"))
    C.value({}, "datastore", True)["projects"].append("x")
    assert C.value({}, "datastore", True)["projects"] == []
    with pytest.raises(KeyError):
        C.value({}, "nope", True)


@pytest.mark.parametrize("key,bad,msg", [
    ("reads", ["tail", "shell"], "reads must be a list of tail, datastore, collect"),
    ("beat", "yes", "beat must be true or false"),
    ("sites", {"max": 500}, "sites.max must be a whole number from 1 to 200"),
    ("sites", {"timeout": 0}, "sites.timeout must be a number from 1 to 10"),
    ("sites", {"every": 1}, "sites: unknown key 'every'"),
    ("project_depth", 5, "project_depth must be a whole number from 1 to 4"),
    ("project_depth", True, "project_depth must be a whole number from 1 to 4"),
    ("error_logs", ["var/log/x"], "error_logs[0]: path must be absolute and normalised"),
    ("error_logs", ["/var/log/a"] * 17, "error_logs: at most 16 paths"),
    ("datastore", {"exec": "no"}, "datastore.exec must be true or false"),
    ("datastore", {"projects": ["../x"]}, 'datastore.projects must be "*" or a list of project names'),
    ("recipes", {}, "recipes must be a list"),
    ("protected_containers", "x", "protected_containers must be a list"),
])
def test_bad_values_are_refused(key, bad, msg):
    with pytest.raises(P.ProbeError) as e:
        C.check({"server": "t", key: bad}, False)
    assert str(e.value) == msg


def test_good_config_and_unknown_keys():
    cfg = {"server": "t", "reads": ["tail"], "sites": {"enabled": False}, "error_logs": ["/var/log/app/error.log"],
           "datastore": {"exec": True, "projects": "*"}, "recipies": []}
    C.check(cfg, False)
    assert C.unknown_keys(cfg) == ["recipies"]
    assert C.problems(cfg) == ["unknown key 'recipies'"]


def test_configs_sentinel_writes_have_no_unknown_key():
    from sentinel import servers
    for cfg in (json.loads((probeload.ROOT / "probe" / "config.example.json").read_text()),
                json.loads((probeload.ROOT / "tests" / "fixtures" / "probe" / "config.json").read_text()),
                servers.LOCAL_PROBE):
        assert C.unknown_keys(cfg) == []
```

- [ ] **Step 2: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_config2.py` → FAIL (`KeyError: 'config2'`).

- [ ] **Step 3: Implement** `probe/sentinel_probe/config2.py` (starts with `from __future__ import annotations`; imports `copy`, `os`, `re`, `from . import legacy`). One private checker per key, modelled on `check_log_sources` (`probe/logs.py:89-130`); booleans are `isinstance(v, bool)`; whole numbers exclude `bool`; `error_logs` paths: `str`, ≤ `MAX_PATH`, start with `/`, `os.path.normpath(p) == p`, no NUL (message `error_logs[<i>]: path must be absolute and normalised`); `datastore.projects` is `"*"` or a list of at most `MAX_DATASTORE_PROJECTS` strings matching `RE_PROJECT`; `recipes` and `protected_containers` are only checked to be lists (plan 06 checks their rows). Add the import line to `all.py`.

- [ ] **Step 4: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_config2.py` → pass.

- [ ] **Step 5: Commit** — `git add probe/sentinel_probe/config2.py probe/sentinel_probe/all.py probe/sentinel-probe.py tests/test_probe_config2.py && git commit -m "probe 2.0: config2, the new config keys"`

### Task 10: `statefiles` — state files of §4.6

**Files:**
- Create: `probe/sentinel_probe/statefiles.py`, `tests/test_probe_statefiles.py`
- Modify: `probe/sentinel_probe/all.py` (ADD `from . import statefiles  # noqa: F401`), `probe/sentinel-probe.py` (rebuilt)

**Interfaces:**
- Consumes: `legacy._small(path: Path, limit: int) -> bytes | None` (regular file, never through a symlink), `legacy._put(path: Path, data: bytes, mode: int = 0o600) -> None` (atomic).
- Produces:
  - `NAMES = ("beat.json", "outbox", "reads-done.json", "rollback.json", "isolated.json", "errors.json", "dict.json", "dict.etag", "runs.json", "reuse.json")` (later plans may ADD names to this tuple)
  - `RUN_KEYS = ("kind", "at", "seconds", "rss_kib", "bytes", "error")`; `RUNS_KEEP = 20`; `MAX_JSON = 4 << 20`
  - `read_json(state: Path, name: str, default) -> object` — `default` when the file is missing, a symlink, not a regular file, over `MAX_JSON` or not JSON
  - `write_json(state: Path, name: str, data) -> None` — `legacy._put(Path(state) / name, <compact JSON>, 0o600)`
  - `record_run(state: Path, entry: dict) -> None` — appends `{k: entry.get(k) for k in RUN_KEYS}` to `runs.json`, keeps the newest `RUNS_KEEP`
  - `update_last_run(state: Path, **fields) -> None` — updates the newest row, only keys in `RUN_KEYS`; nothing when `runs.json` is empty
  - `outbox_size(state: Path) -> dict` — `{"files": int, "bytes": int}` of the regular files directly in `state/outbox` (`{"files": 0, "bytes": 0}` without the directory)
  - every function raises `ValueError` for a `name` not in `NAMES`

- [ ] **Step 1: Write the failing tests** in `tests/test_probe_statefiles.py`

```python
import os
import stat

import pytest

from . import probeload

S = probeload.load(name="statef").v2["statefiles"]


def test_write_read_0600(tmp_path):
    S.write_json(tmp_path, "beat.json", {"a": 1})
    assert S.read_json(tmp_path, "beat.json", None) == {"a": 1}
    assert stat.S_IMODE((tmp_path / "beat.json").stat().st_mode) == 0o600
    assert S.read_json(tmp_path, "errors.json", []) == []
    with pytest.raises(ValueError):
        S.write_json(tmp_path, "../x.json", {})


def test_symlink_and_garbage_give_the_default(tmp_path):
    (tmp_path / "real").write_text("{}")
    os.symlink(tmp_path / "real", tmp_path / "dict.json")
    (tmp_path / "reuse.json").write_text("{not json")
    assert S.read_json(tmp_path, "dict.json", "d") == "d" and S.read_json(tmp_path, "reuse.json", "d") == "d"


def test_runs_keep_twenty_and_update_last(tmp_path):
    S.update_last_run(tmp_path, bytes=5)                       # nothing to update: no error
    for n in range(25):
        S.record_run(tmp_path, {"kind": "audit", "at": f"t{n}", "seconds": n, "rss_kib": 1, "bytes": 0,
                                "error": "", "extra": "dropped"})
    S.update_last_run(tmp_path, bytes=1234, error="HTTP 503", other=1)
    rows = S.read_json(tmp_path, "runs.json", [])
    assert len(rows) == 20 and rows[0]["at"] == "t5" and set(rows[-1]) == set(S.RUN_KEYS)
    assert rows[-1]["bytes"] == 1234 and rows[-1]["error"] == "HTTP 503"


def test_outbox_size(tmp_path):
    assert S.outbox_size(tmp_path) == {"files": 0, "bytes": 0}
    (tmp_path / "outbox").mkdir()
    (tmp_path / "outbox" / "a.tar.gz").write_bytes(b"x" * 10)
    (tmp_path / "outbox" / "sub").mkdir()
    assert S.outbox_size(tmp_path) == {"files": 1, "bytes": 10}
```

- [ ] **Step 2: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_statefiles.py` → FAIL.

- [ ] **Step 3: Implement** `probe/sentinel_probe/statefiles.py` with the Interfaces above (`from __future__ import annotations`; `json.dumps(data, separators=(",", ":"))`; `outbox_size` uses `os.scandir` with `follow_symlinks=False`). Add the import line to `all.py`.

- [ ] **Step 4: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_statefiles.py` → pass.

- [ ] **Step 5: Commit** — `git add probe/sentinel_probe/statefiles.py probe/sentinel_probe/all.py probe/sentinel-probe.py tests/test_probe_statefiles.py && git commit -m "probe 2.0: state files"`

### Task 11: `kit` part 1 — `Ctx`, `Part`, the four decorators, `registry`, `make_ctx`

**Files:**
- Create: `probe/sentinel_probe/kit.py`, `tests/test_probe_kit.py`
- Modify: `probe/sentinel_probe/all.py` (ADD `from . import kit  # noqa: F401` before the `config2` line), `probe/sentinel-probe.py` (rebuilt)

**Interfaces:**
- Consumes: `config2.value(cfg, key, root)`, `config2.KEYS` (Task 9); `legacy.USER_MODE`, `legacy.note(name, status, reason="")`.
- Produces (design §4.2; code shape below is exact):

```python
class Refused(Exception): ...                      # a read/action refused locally, message goes to Sentinel

@dataclass
class Ctx:
    cfg: dict; kind: str; mode: str; root: bool; state: str; legacy: types.ModuleType
    now: float; deadline: float; put: Callable[[str, bytes], None]; share: dict

@dataclass(frozen=True)
class Part:
    name: str; group: str; fn: Callable; kinds: tuple; budget: float; after: tuple; needs_root: bool
    reads: tuple; commands: tuple; config: Optional[str]; word: str; params: tuple

GROUPS = {"collector": "collectors", "beat": "beat", "read": "reads", "action": "actions"}
KINDS = ("audit", "inventory", "beat", "read")
RE_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
RE_META = re.compile(r"^meta/[A-Za-z0-9][A-Za-z0-9._-]{0,127}(/[A-Za-z0-9][A-Za-z0-9._-]{0,127}){0,2}$")
BUDGET_AUDIT = 300.0; BUDGET_INVENTORY = 900.0; BUDGET_BEAT = 60.0; BUDGET_READ = 60.0
BUDGET_TRIAL = 45.0; CMD_TRIAL = 5.0; ACTION_BUDGET = 900.0
LAST_RUN: list = []                                # rows {"name","group","status","seconds"} of the last run_collectors

def collector(name, *, kinds=("audit", "inventory"), budget=30.0, after=(), needs_root=False,
              reads=(), commands=(), config=None): ...      # decorates fn(ctx) -> None
def beat_part(name, *, budget=8.0, reads=(), commands=(), config=None): ...   # fn(ctx) -> dict | None
def read_kind(name, *, word, budget=30.0, reads=(), commands=()): ...          # fn(ctx, params) -> dict
def action_kind(name, *, params, commands=()): ...          # fn(agent, p, rid, req) -> tuple[bool, str]
def registry() -> dict                     # the module's own dict {"collectors": {name: Part}, "beat": {...}, "reads": {...}, "actions": {...}}
def make_ctx(kind: str, cfg: dict, staging: Optional[Path], state, mode: str, legacy) -> Ctx
def probe_mode(legacy) -> str              # "user" when legacy.USER_MODE or os.geteuid() != 0, else "root"
def is_on(ctx: Ctx, key: str) -> bool
def action_lookup(kind: str) -> Optional[tuple[frozenset, Callable]]
def data(name: str) -> bytes               # pkgutil.get_data(__package__, "data/" + name)
```

  Rules: every decorator returns `fn` unchanged and registers `Part(...)` (beat parts get `kinds=("beat",)`, reads `("read",)`, actions `()`; `word` is `""` except for reads; `params` is `tuple(sorted(params))` for actions, `()` otherwise); a name not matching `RE_NAME` or already in that group raises `ValueError`; `commands` entries are tuples of `str` (`ValueError` otherwise). `make_ctx` asserts `kind in KINDS` and `mode in legacy.BUNDLE_MODES`; budget by kind (`audit` 300, `inventory` 900, `beat` 60, `read` 60), capped at `BUDGET_TRIAL` when `mode != "collect"`; `deadline = time.monotonic() + budget`; `now = time.time()`; `root = probe_mode(legacy) == "root"`; `state = str(state)`; `share = {}`; `put(name, data)` raises `ValueError` when `RE_META` does not match and `RuntimeError("no bundle in this run")` when `staging` is `None`, else writes `staging/name` (parents 0700, file 0600). `is_on`: for a key in `config2.KEYS` take `config2.value(ctx.cfg, key, ctx.root)`; a dict is on when its `"enabled"` is not false, a list when non-empty, anything else by truth; a key outside `config2.KEYS` is `bool(ctx.cfg.get(key, True))`. `action_lookup` returns `None` for an unknown kind, else `(frozenset(part.params), run)` where `run(agent, p, rid, req)` calls `part.fn` with the part recorded as running (Task 12, budget `ACTION_BUDGET`, so `sh` checks its `commands`).

- [ ] **Step 1: Write the failing tests** in `tests/test_probe_kit.py`

```python
import os

import pytest

from . import probeload

P = probeload.load(name="kit")
K = P.v2["kit"]


def test_decorators_register(monkeypatch):
    monkeypatch.setattr(K, "_REG", {g: {} for g in K.GROUPS.values()})
    @K.collector("t-one", after=("t-zero",), commands=(("uname", "-r"),), config="docs")
    def one(ctx):
        return None
    @K.read_kind("tail", word="reads")
    def tail(ctx, params):
        return {}
    @K.action_kind("prune_images2", params=("keep", "dry"))
    def prune(agent, p, rid, req):
        return True, "ok"
    reg = K.registry()
    assert reg is K.registry() and set(reg) == {"collectors", "beat", "reads", "actions"}
    part = reg["collectors"]["t-one"]
    assert (part.group, part.kinds, part.after, part.commands, part.config) == \
        ("collector", ("audit", "inventory"), ("t-zero",), (("uname", "-r"),), "docs")
    assert reg["reads"]["tail"].word == "reads" and reg["reads"]["tail"].kinds == ("read",)
    params, run = K.action_lookup("prune_images2")
    assert params == frozenset({"keep", "dry"}) and run(None, {}, "r1", {}) == (True, "ok")
    assert K.action_lookup("nope") is None
    for bad in ("Bad", "-x", "a" * 65):
        with pytest.raises(ValueError):
            K.collector(bad)(one)
    with pytest.raises(ValueError):
        K.collector("t-one")(one)
    with pytest.raises(ValueError):
        K.collector("t-two", commands=("uname",))(one)


def test_make_ctx_budgets_and_put(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    c = K.make_ctx("inventory", {"server": "t"}, tmp_path / "s", tmp_path / "st", "collect", P)
    assert 899 < c.deadline - K.time.monotonic() <= 900 and c.root is True and c.state == str(tmp_path / "st")
    assert K.make_ctx("audit", {}, None, tmp_path, "dry-run", P).deadline - K.time.monotonic() <= 45
    c.put("meta/docs/shop/README.md", b"x")
    assert (tmp_path / "s" / "meta" / "docs" / "shop" / "README.md").read_bytes() == b"x"
    for bad in ("audit.json", "meta/../x", "meta/a/b/c/d"):
        with pytest.raises(ValueError):
            c.put(bad, b"")
    with pytest.raises(RuntimeError):
        K.make_ctx("read", {}, None, tmp_path, "collect", P).put("meta/x.json", b"")
    with pytest.raises(AssertionError):
        K.make_ctx("hourly", {}, None, tmp_path, "collect", P)


def test_probe_mode_and_is_on(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert K.probe_mode(P) == "user"
    c = K.make_ctx("audit", {"docs": False, "sites": {"enabled": False}, "reads": ["tail"]}, None, tmp_path, "collect", P)
    assert c.root is False
    assert (K.is_on(c, "docs"), K.is_on(c, "sites"), K.is_on(c, "reads"), K.is_on(c, "git")) == (False, False, True, True)
    assert K.is_on(c, "beat") is False and K.is_on(c, "indicators") is True
```

- [ ] **Step 2: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_kit.py` → FAIL (`KeyError: 'kit'`).

- [ ] **Step 3: Implement** `probe/sentinel_probe/kit.py` (`from __future__ import annotations`; imports `os`, `pkgutil`, `re`, `time`, `types`, `dataclasses`, `pathlib.Path`, `typing.Callable, Optional`; `from . import config2, legacy`). The module dict is `_REG = {g: {} for g in GROUPS.values()}` and `registry()` returns it (tests and later plans patch entries with `monkeypatch.setitem` and `dataclasses.replace`). `put` writes with `os.open(path, O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW, 0o600)`. Stub `_running(part, budget, mode)` as a context manager that Task 12 fills in; `action_lookup`'s `run` uses it.

- [ ] **Step 4: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_kit.py` → pass.

- [ ] **Step 5: Commit** — `git add probe/sentinel_probe/kit.py probe/sentinel_probe/all.py probe/sentinel-probe.py tests/test_probe_kit.py && git commit -m "probe 2.0: kit contexts, parts and registry"`

### Task 12: `kit` part 2 — `run_part`, `left`, `sh`, `run_collectors`, budgets (P9)

**Files:**
- Modify: `probe/sentinel_probe/kit.py`, `tests/test_probe_kit.py` (append), `probe/sentinel-probe.py` (rebuilt)

**Interfaces:**
- Consumes: Task 11 names; `legacy.note`, `legacy.CAPS`, `legacy.CMD_ENV` (`{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/root"}`, `collector/sentinel-audit.py:739`).
- Produces:
  - `left(ctx) -> float` — seconds left for the running part: `max(0.0, min(ctx.deadline, <running part deadline>) - time.monotonic())`; without a running part, `ctx.deadline` alone
  - `run_part(ctx, part, *args)` — runs one part whatever `ctx.kind` is and returns the part's value (`None` when skipped). Order: `part.config` set and `not is_on(ctx, part.config)` → `note(part.name, "empty", "off in config.json")`; `part.needs_root and not ctx.root` → `note(part.name, "needs-root", "runs as root only")`; `left(ctx) <= 0` → `note(part.name, "partial", "no time left in this run")`; otherwise call `part.fn(ctx, *args)` under `_running(part, min(part.budget, left(ctx)), ctx.mode)`. `Refused` is re-raised; any other exception → `note(part.name, "error", f"{type(e).__name__}: {e}")` and `None`. When the part ends after its own deadline or after `ctx.deadline` → `note(part.name, "partial", f"budget of {part.budget:g} s used up")`; when it ended in time and noted nothing under its own name → `note(part.name, "ok")`.
  - `sh(argv, *, timeout, limit=4 << 20, stdin=None, env=None, user=None, cwd=None) -> tuple[int, bytes, str]` — `AssertionError` when no part is running or `tuple(argv)` does not start with one of its `commands`; effective timeout `min(timeout, time left of the running part)`, and `≤ CMD_TRIAL` when its mode is not `collect`; time left `<= 0` → `(-1, b"", "no time left")`; runs `subprocess.Popen(argv, stdin=PIPE if stdin else DEVNULL, stdout=PIPE, stderr=PIPE, env=env or dict(legacy.CMD_ENV), cwd=cwd, start_new_session=True)`; timeout → kill the process group, `(-1, out[:limit], f"timeout after {t:g} s")`; `FileNotFoundError` → `(127, b"", f"missing tool: {argv[0]}")`; `user=name`: when root, drop to that account (`pwd.getpwnam`, `os.setgid`/`os.initgroups`/`os.setuid` in `preexec_fn`, `HOME` of the account), when not root → `(-1, b"", f"needs root to run as {name}")`; returns `(rc, stdout[:limit], stderr text first 300 chars when rc != 0 else "")`
  - `run_collectors(ctx) -> None` — clears `LAST_RUN`, takes `registry()["collectors"]` parts whose `kinds` hold `ctx.kind`, orders them topologically by `after` then by name (a name in `after` that is not registered is ignored; parts with `"*"` in `after` run after all others — used by `probe-self`), runs each through `run_part`, appends `{"name", "group": "collector", "status": legacy.CAPS[name]["status"], "seconds": round(t, 2)}` to `LAST_RUN`; never raises; at the end `note("kit", "partial", "budget used up")` when `left(ctx) <= 0`, else `note("kit", "ok")`
  - `_running(part, budget, mode)` — context manager pushing `(part, time.monotonic() + budget, mode)` on `_STACK` and popping it in `finally`

- [ ] **Step 1: Write the failing tests** (append to `tests/test_probe_kit.py`)

```python
import sys
import time


@pytest.fixture
def reg(monkeypatch):
    monkeypatch.setattr(K, "_REG", {g: {} for g in K.GROUPS.values()})
    monkeypatch.setattr(P, "CAPS", {})
    return K.registry()


def _ctx(tmp_path, mode="collect", cfg=None, kind="audit"):
    return K.make_ctx(kind, cfg or {"server": "t"}, tmp_path / "s", tmp_path / "st", mode, P)


def test_order_and_statuses(reg, tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    seen = []
    K.collector("zz-last", after=("*",))(lambda c: seen.append("zz-last"))
    K.collector("b", after=("a",))(lambda c: seen.append("b"))
    K.collector("a")(lambda c: seen.append("a"))
    K.collector("c-off", config="docs")(lambda c: seen.append("c-off"))
    K.collector("d-root", needs_root=True)(lambda c: seen.append("d-root"))
    K.collector("e-boom")(lambda c: 1 / 0)
    K.collector("f-inv", kinds=("inventory",))(lambda c: seen.append("f-inv"))
    K.run_collectors(_ctx(tmp_path, cfg={"server": "t", "docs": False}))
    assert seen == ["a", "b", "zz-last"]
    st = {k: v["status"] for k, v in P.CAPS.items()}
    assert st == {"a": "ok", "b": "ok", "zz-last": "ok", "c-off": "empty", "d-root": "needs-root",
                  "e-boom": "error", "kit": "ok"}
    assert P.CAPS["c-off"]["reason"] == "off in config.json"
    assert [r["name"] for r in K.LAST_RUN] == ["a", "b", "c-off", "d-root", "e-boom", "zz-last"]


def test_sh_checks_declared_prefixes(reg, tmp_path):
    with pytest.raises(AssertionError):
        K.sh(["true"], timeout=5)                                  # no part running
    out = {}
    def part(c):
        out["ok"] = K.sh([sys.executable, "-c", "print('hi')"], timeout=5)
        out["missing"] = K.sh(["/nonexistent/tool"], timeout=5)
        with pytest.raises(AssertionError):
            K.sh(["rm", "-rf", "/"], timeout=5)
    K.collector("p", commands=((sys.executable, "-c"), ("/nonexistent/tool",)))(part)
    K.run_part(_ctx(tmp_path), reg["collectors"]["p"])
    assert out["ok"] == (0, b"hi\n", "") and out["missing"][0] == 127
    assert out["missing"][2] == "missing tool: /nonexistent/tool"


def test_trial_caps_each_command_at_cmd_trial(reg, tmp_path, monkeypatch):
    monkeypatch.setattr(K, "CMD_TRIAL", 0.5)
    got = {}
    K.collector("slow", commands=((sys.executable, "-c"),))(
        lambda c: got.update(r=K.sh([sys.executable, "-c", "import time; time.sleep(5)"], timeout=60)))
    t = time.monotonic()
    K.run_part(_ctx(tmp_path, mode="dry-run"), reg["collectors"]["slow"])
    assert time.monotonic() - t < 3 and got["r"][0] == -1 and got["r"][2].startswith("timeout after")


def test_budget_overrun_is_partial_and_selftest_passes(reg, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(K, "BUDGET_TRIAL", 0.3)
    def greedy(c):
        while K.left(c) > 0:
            time.sleep(0.05)
        time.sleep(0.1)
    K.collector("greedy", budget=0.2)(greedy)
    K.collector("late")(lambda c: None)
    ctx = _ctx(tmp_path, mode="selftest")
    K.run_collectors(ctx)                                          # never raises
    assert P.CAPS["greedy"]["status"] == "partial" and P.CAPS["late"]["status"] == "partial"
    assert P.CAPS["kit"]["status"] == "partial"


def test_refused_propagates(reg, tmp_path):
    def r(c, params):
        raise K.Refused("project not allowed")
    K.read_kind("datastore", word="reads")(r)
    with pytest.raises(K.Refused, match="project not allowed"):
        K.run_part(_ctx(tmp_path, kind="read"), reg["reads"]["datastore"], {})
```

  The end-to-end form of the budget rule (a full `selftest` with an overrunning collector returns 0 and prints `selftest ok`) is `test_selftest_survives_an_overrunning_collector` in Task 13, once the collect hook is installed.

- [ ] **Step 2: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_kit.py` → the five new tests FAIL.

- [ ] **Step 3: Implement** the Interfaces above in `kit.py` (no threads; `_STACK: list = []`; topological order by repeated passes over the name-sorted list; a cycle falls back to name order).

- [ ] **Step 4: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_kit.py` → pass.

- [ ] **Step 5: Commit** — `git add probe/sentinel_probe/kit.py probe/sentinel-probe.py tests/test_probe_kit.py && git commit -m "probe 2.0: kit runner, sh and budgets"`

### Task 13: Wiring — `probe_self.py`, `meta/probe.json`, the `collect`/`status`/`config`/`action` hooks

**Files:**
- Create: `probe/sentinel_probe/probe_self.py`, `tests/test_probe_self.py`
- Modify: `probe/sentinel_probe/all.py` (ADD the lines below), `tests/test_probe.py` (`test_audit_bundle_has_no_inventory` near line 330: its `names == {...}` assertion), `probe/sentinel-probe.py` (rebuilt)

**Interfaces:**
- Consumes: `kit.make_ctx`, `kit.run_collectors`, `kit.collector`, `kit.registry`, `kit.is_on`, `kit.probe_mode`, `kit.LAST_RUN`, `kit.action_lookup` (Tasks 11-12); `config2.check`, `config2.problems`, `config2.value` (Task 9); `statefiles.record_run`, `statefiles.read_json`, `statefiles.outbox_size` (Task 10); `legacy.note`, `legacy.CAPS`, `legacy.PROBE_VERSION`, `legacy.running_seq() -> int | None`, `legacy.status(cfg, agent=None, state=None) -> dict`, `legacy.FEATURES`.
- Produces:
  - collector `probe-self` (`kinds=("audit", "inventory")`, `after=("*",)`, `budget=5.0`, no reads, no commands) — `probe_self.part(ctx) -> None` writes `meta/probe.json` through `ctx.put`
  - `probe_self.document(ctx) -> dict` — §5.1 without `recipes` and `protected_containers` (plan 06 adds both): `{"schema": 1, "version": legacy.PROBE_VERSION, "seq": legacy.running_seq(), "mode": kit.probe_mode(legacy), "features": <status commands>, "reads": config2.value(cfg, "reads", root), "parts": [{"name", "group", "on", "status", "seconds"}], "log_sources": [{"id", "type", "site"}], "runs": <runs.json>, "outbox": statefiles.outbox_size(state), "config_problems": config2.problems(cfg)}`; `parts` lists every registered part of every group sorted by (group, name), `on` from `kit.is_on(ctx, part.config)` (`True` without `config`), `status` from `legacy.CAPS` (`""` when not run), `seconds` from `kit.LAST_RUN` (`0`); `site` is `""` when the log row has none; `parts`, `log_sources` cut at 200 rows and `runs` at 20, a cut list's key goes into a top-level `"truncated": [...]`
  - `probe_self.collect(kind, cfg, staging, state, mode) -> None` = `HOOKS["collect"]`: `ctx = kit.make_ctx(kind, cfg, staging, state, mode, legacy)`; `note("config", "error", "; ".join(problems)[:200])` when `config2.problems(cfg)` is non-empty, else `note("config", "ok")`; `kit.run_collectors(ctx)`; in mode `collect` only, `statefiles.record_run(state, {"kind": kind, "at": <UTC ISO "%Y-%m-%dT%H:%M:%SZ">, "seconds": <rounded 2>, "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, "bytes": 0, "error": ""})` (plan 04 fills `bytes`/`error` with `update_last_run`)
  - `probe_self.status(out, cfg, state) -> None` = `HOOKS["status"]` (plans 05 and 06 each ADD one line in this function): appends `"meta"` to `out["commands"]` when absent and sets `out["mode"] = kit.probe_mode(legacy)`
  - `all.py` ends with:

```python
from . import probe_self  # noqa: F401

legacy.HOOKS["config"] = config2.check
legacy.HOOKS["collect"] = probe_self.collect
legacy.HOOKS["status"] = probe_self.status
legacy.HOOKS["action"] = kit.action_lookup
```

- [ ] **Step 1: Write the failing tests** in `tests/test_probe_self.py`

```python
import json
import tarfile
import time

from . import probeload
from .test_probe import FIX, _stub_collection


def _bundle(P, monkeypatch, tmp_path, kind="audit", mode="collect", **extra):
    _stub_collection(P, monkeypatch, tmp_path)
    cfg = dict(P.load_config(str(FIX / "config.json"), dry_run=True), **extra)
    path = P.build_bundle(kind, cfg, tmp_path / "out", state=tmp_path / "state", mode=mode)
    with tarfile.open(path, "r:gz") as t:
        return {m.name: t.extractfile(m).read() for m in t.getmembers() if m.isreg()}


def test_hooks_installed():
    P = probeload.load(name="ps_hooks")
    assert {"collect", "status", "config", "action"} <= set(P.HOOKS)
    st = P.status({"actions": []}, state=None)
    assert st["commands"][-1] == "meta" and st["mode"] in ("root", "user")


def test_probe_json_in_the_bundle(tmp_path, monkeypatch):
    P = probeload.load(name="ps_doc")
    files = _bundle(P, monkeypatch, tmp_path)
    doc = json.loads(files["meta/probe.json"])
    assert doc["schema"] == 1 and doc["version"] == P.PROBE_VERSION
    assert {"meta"} <= set(doc["features"]) and doc["outbox"] == {"files": 0, "bytes": 0}
    me = [p for p in doc["parts"] if p["name"] == "probe-self"][0]
    assert (me["group"], me["on"]) == ("collector", True)
    assert "recipes" not in doc and doc["config_problems"] == []
    assert json.loads(files["capabilities.json"])["collectors"]["config"]["status"] == "ok"
    runs = P.v2["statefiles"].read_json(tmp_path / "state", "runs.json", [])
    assert len(runs) == 1 and runs[0]["kind"] == "audit" and runs[0]["bytes"] == 0


def test_unknown_key_is_reported_not_fatal(tmp_path, monkeypatch):
    P = probeload.load(name="ps_unknown")
    files = _bundle(P, monkeypatch, tmp_path, mode="dry-run", recipies=[])
    caps = json.loads(files["capabilities.json"])["collectors"]
    assert caps["config"]["status"] == "error" and caps["config"]["reason"] == "unknown key 'recipies'"
    assert json.loads(files["meta/probe.json"])["config_problems"] == ["unknown key 'recipies'"]
    assert not (tmp_path / "state" / "runs.json").exists()          # dry-run records no run


def test_selftest_survives_an_overrunning_collector(tmp_path, monkeypatch, capsys):
    P = probeload.load(name="ps_budget")
    K = P.v2["kit"]
    monkeypatch.setattr(K, "BUDGET_TRIAL", 0.5)
    K.collector("t-greedy", budget=0.2)(lambda c: time.sleep(0.8))
    files = _bundle(P, monkeypatch, tmp_path, mode="selftest")
    caps = {k: v["status"] for k, v in json.loads(files["capabilities.json"])["collectors"].items()}
    assert caps["t-greedy"] == "partial" and caps["probe-self"] == "partial" and caps["kit"] == "partial"
```

  `capabilities.json` is `capability_report()` (`probe/probe.py:936-947`): `{"schema", "probe_version", "collected_at", "user", "as_root", "counts", "collectors": {name: {"status", "reason"}}}`. The budget rule is pinned at the `build_bundle(mode="selftest")` level, which is exactly what the `bundle` step of `selftest` calls (`probe/probe.py:3523`); the `hello` step is network and unchanged.

- [ ] **Step 2: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_self.py` → FAIL (`KeyError: 'meta/probe.json'`).

- [ ] **Step 3: Implement** `probe/sentinel_probe/probe_self.py` with the Interfaces above (`from __future__ import annotations`; `from . import config2, kit, legacy, statefiles`; `features` = `legacy.status(ctx.cfg, state=Path(ctx.state))["commands"]` inside `try`, falling back to `list(legacy.FEATURES) + ["meta"]`); write the `all.py` lines. In `tests/test_probe.py::test_audit_bundle_has_no_inventory` change the last assertion to `assert {n for n in names if not n.startswith("meta/")} == {"manifest.json", "audit.json", "capabilities.json", "host/facts.json"}` and add `assert "meta/probe.json" in names`.

- [ ] **Step 4: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_self.py tests/test_probe.py tests/test_probe_17.py tests/test_probe_hooks.py tests/test_probe_kit.py` → pass except the Task 1 failures. Then `.venv/bin/python -m pytest -q tests/ -k probe` → no new failures (a test that pins an exact capability list gets the three names `config`, `kit`, `probe-self` added to its expected set; name each such test in the commit message).

- [ ] **Step 5: Commit** — `git add probe/sentinel_probe/probe_self.py probe/sentinel_probe/all.py probe/sentinel-probe.py tests/test_probe_self.py tests/test_probe.py && git commit -m "probe 2.0: meta/probe.json and the collect, status, config, action hooks"`

### Task 14: `cli2` — `version [--json]`, `check-config [--user]`, `doctor`

**Files:**
- Create: `probe/sentinel_probe/cli2.py`, `tests/test_probe_cli2.py`
- Modify: `probe/sentinel_probe/all.py` (ADD the lines below), `probe/sentinel_probe/probe_self.py` (ADD `features(cfg, state) -> list[str]`, used by `document` too), `probe/sentinel-probe.py` (rebuilt)

**Interfaces:**
- Consumes: hook call sites of Task 8 (`cli` runs right after `set_base`, before the user-mode and decommission gates, `args.config` may be `None`; `cli_late` runs after them with the loaded `cfg`); `legacy.load_config(path, dry_run=False, user_mode=False)`, `legacy.DEFAULT_CONFIG`, `legacy.STATE`, `legacy.ProbeError`, `legacy.running_seq()`; `config2.problems`; `statefiles.read_json`, `statefiles.outbox_size`; `kit.registry`, `legacy.CMD_ENV`.
- Produces:
  - `cli2.cli_args(subparsers) -> None` — adds `version` (`--json`), `check-config` (`--user`), `explain` (`--json`, Task 15), `doctor` (plan 06 ADDS `recipes.add_cli(subparsers)` here)
  - `cli2.cli(args) -> Optional[int]` — answers `version`, `check-config`, `explain`; `None` for anything else
  - `cli2.cli_late(args, cfg) -> Optional[int]` — answers `doctor`; `None` otherwise (plan 06 ADDS its `recipes_cmd` lines first)
  - `version` prints `legacy.PROBE_VERSION` (`1.9.0` until plan 11); `version --json` prints one line `{"version": PROBE_VERSION, "seq": running_seq(), "features": probe_self.features({}, legacy.STATE), "python": "3.<minor>"}` — this is what `install.sh` uses to tell a 2.0 payload from a 1.x one (P1)
  - `check-config` loads `args.config or legacy.DEFAULT_CONFIG` with `load_config(path, dry_run=args.user)` (`--user` = no owner/mode check — the same call `install.sh:320` makes today); a `ProbeError` → prints `config error: <message>` to stderr, exit 2; otherwise prints `warning: <problem>` per `config2.problems(cfg)` and then `config ok`, exit 0
  - `doctor` prints, in this order: `config: ok` or `config problem: <p>` per problem; `missing tool: <argv0>` for each distinct first word of every registered part's `commands` that `shutil.which(argv0, path=legacy.CMD_ENV["PATH"])` cannot find (`tools: all found` when none); `run: <at> <kind> <seconds> s <rss_kib> KiB <bytes> bytes <error or ok>` per `runs.json` row, newest last (`runs: none yet`); `outbox: <files> files, <bytes> bytes`; exit 0
  - `probe_self.features(cfg, state) -> list[str]` — `legacy.status(cfg, state=Path(state))["commands"]`, falling back to `list(legacy.FEATURES) + ["meta"]` on any exception
  - `all.py` ADD: `from . import cli2  # noqa: F401`, `legacy.HOOKS["cli_args"] = cli2.cli_args`, `legacy.HOOKS["cli"] = cli2.cli`, `legacy.HOOKS["cli_late"] = cli2.cli_late`

- [ ] **Step 1: Write the failing tests** in `tests/test_probe_cli2.py`

```python
import json
import subprocess
import sys

import pytest

from . import probeload
from .test_probe import FIX

PROBE = str(probeload.PROBE)


def _run(*args, base):
    return subprocess.run([sys.executable, PROBE, "--base", str(base), *args], capture_output=True, text=True, timeout=60)


def test_version_plain_and_json(tmp_path):
    r = _run("version", base=tmp_path)
    assert r.returncode == 0 and r.stdout.strip() == "1.9.0"
    v = json.loads(_run("version", "--json", base=tmp_path).stdout)
    assert v["version"] == "1.9.0" and "meta" in v["features"] and v["python"] == f"3.{sys.version_info.minor}"
    assert set(v) == {"version", "seq", "features", "python"}


def test_version_answers_even_when_decommissioned(tmp_path):
    (tmp_path / "DECOMMISSIONED.txt").write_text("x")
    assert _run("version", base=tmp_path).stdout.strip() == "1.9.0"


def test_check_config(tmp_path):
    good = tmp_path / "c.json"
    good.write_text(json.dumps(dict(json.loads((FIX / "config.json").read_text()), recipies=[])))
    r = _run("--config", str(good), "check-config", "--user", base=tmp_path)
    assert r.returncode == 0 and r.stdout.splitlines() == ["warning: unknown key 'recipies'", "config ok"]
    bad = tmp_path / "b.json"
    bad.write_text(json.dumps(dict(json.loads((FIX / "config.json").read_text()), beat="yes")))
    r = _run("--config", str(bad), "check-config", "--user", base=tmp_path)
    assert r.returncode == 2 and r.stderr.strip().endswith("beat must be true or false")
    assert r.stderr.startswith("config error: ")


def test_doctor(tmp_path, monkeypatch, capsys):
    P = probeload.load(name="cli_doctor")
    S = P.v2["statefiles"]
    P.set_base(str(tmp_path))
    S.record_run(P.STATE, {"kind": "audit", "at": "2026-11-28T10:00:00Z", "seconds": 1.5, "rss_kib": 9000,
                           "bytes": 1200, "error": ""})
    K = P.v2["kit"]
    K.collector("t-tool", commands=(("no-such-tool-xyz", "--x"),))(lambda c: None)
    assert P.v2["cli2"].cli_late(type("A", (), {"cmd": "doctor"})(), {"server": "t", "recipies": []}) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == "config problem: unknown key 'recipies'"
    assert "missing tool: no-such-tool-xyz" in out
    assert "run: 2026-11-28T10:00:00Z audit 1.5 s 9000 KiB 1200 bytes ok" in out
    assert out[-1] == "outbox: 0 files, 0 bytes"
```

- [ ] **Step 2: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_cli2.py` → FAIL (`invalid choice: 'version'`).

- [ ] **Step 3: Implement** `cli2.py` (`from __future__ import annotations`; `argparse`, `json`, `shutil`, `sys`; `from . import config2, kit, legacy, probe_self, statefiles`), `probe_self.features`, and the `all.py` lines. `doctor` reads `legacy.STATE` (already moved by `set_base`). `explain` is dispatched to `explain.main(args)` from Task 15; until then `cli` returns `None` for it.

- [ ] **Step 4: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_cli2.py tests/test_probe.py tests/test_probe_hooks.py tests/test_probe_user_mode.py` → pass except the Task 1 failures.

- [ ] **Step 5: Commit** — `git add probe/sentinel_probe/cli2.py probe/sentinel_probe/probe_self.py probe/sentinel_probe/all.py probe/sentinel-probe.py tests/test_probe_cli2.py && git commit -m "probe 2.0: version, check-config and doctor"`

### Task 15: `explain [--json]` and `LEGACY_EXPLAIN`

**Files:**
- Create: `probe/sentinel_probe/explain.py`, `tests/test_probe_explain.py`
- Modify: `probe/sentinel_probe/cli2.py` (dispatch `explain`), `probe/sentinel_probe/all.py` (ADD `from . import explain  # noqa: F401`), `probe/sentinel-probe.py` (rebuilt)

**Interfaces:**
- Consumes: `kit.registry()`, `kit.is_on`, `kit.make_ctx`; `legacy.load_config`, `legacy.DEFAULT_CONFIG`, `legacy.ProbeError`; `tests/probeload.py` `legacy_source(payload=PROBE) -> str`.
- Produces:
  - `explain.LEGACY_EXPLAIN: dict[str, dict]` — the 1.x collectors, each `{"reads": tuple[str, ...], "commands": tuple[tuple[str, ...], ...]}`; at 3efb823:

```python
LEGACY_EXPLAIN = {
    "packages":   {"reads": ("/var/lib/dpkg/status", "/var/lib/rpm/*"),
                   "commands": (("dpkg-query",), ("rpm",), ("apt-get",), ("needs-restarting",))},
    "docker":     {"reads": ("/var/run/docker.sock", "<compose files>"), "commands": (("docker",),)},
    "firewall":   {"reads": (), "commands": (("iptables",), ("ip6tables",), ("nft",), ("ufw",),
                                             ("fail2ban-client",), ("ip",))},
    "network":    {"reads": ("/proc/net/*",), "commands": (("ss",),)},
    "ssh":        {"reads": ("/etc/ssh/sshd_config", "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys"),
                   "commands": (("sshd",), ("ssh-keygen",))},
    "web":        {"reads": ("/etc/nginx/**", "/etc/apache2/**", "/etc/letsencrypt/live/*/cert.pem"),
                   "commands": (("nginx",), ("openssl",))},
    "logs":       {"reads": ("<logs[].path>",), "commands": (("journalctl",),)},
    "indicators": {"reads": ("/etc/passwd", "/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/*", "/var/log/wtmp",
                             "/var/log/btmp", "<project_roots>/*/app/etc/env.php"),
                   "commands": (("atq",), ("crontab",), ("last",), ("lastb",), ("mysql",), ("mariadb",), ("rpm", "-V"))},
    "lynis":      {"reads": ("<lynis tool directory>",), "commands": (("lynis",),)},
    "projects":   {"reads": ("<project_roots>/*/composer.json", "<project_roots>/*/composer.lock",
                             "<project_roots>/*/package-lock.json"), "commands": ()},
}
```

  - `explain.parts(cfg: dict, root: bool) -> list[dict]` — every registered part of every group sorted by (group, name): `{"name", "group", "on": bool, "reason": str, "reads": list[str], "commands": list[list[str]]}`; reason `"off in config.json"` when `part.config` is off, `"runs as root only"` when `part.needs_root and not root`, `""` when on
  - `explain.main(args) -> int` — loads `args.config or legacy.DEFAULT_CONFIG` with `load_config(path, dry_run=True)`; on `ProbeError` prints `config error: <message>` to stderr and explains with `cfg = {}`; text: one line `<group> <name>: on` or `<group> <name>: off (<reason>)`, then `  reads: <patterns joined by ", ">` and `  runs: <each prefix joined by spaces, prefixes joined by "; ">` when non-empty, then a line `1.x collectors:` and the same two lines per `LEGACY_EXPLAIN` entry (`<name>: on`); `--json` prints `{"parts": parts(...), "legacy": LEGACY_EXPLAIN}` with tuples as lists; exit 0

- [ ] **Step 1: Write the failing tests** in `tests/test_probe_explain.py`

```python
import ast
import json
import subprocess
import sys

from . import probeload

P = probeload.load(name="explain")
E = P.v2["explain"]
RUNNERS = {"run", "run_out", "capture", "ind_run"}


def _programs(source: str) -> set[str]:
    """First words of every argv literal handed to a 1.x runner, and every tool name given to ind_tool()."""
    found = set()
    for n in ast.walk(ast.parse(source)):
        if not isinstance(n, ast.Call):
            continue
        f = n.func.id if isinstance(n.func, ast.Name) else getattr(n.func, "attr", None)
        if f == "ind_tool" and n.args and isinstance(n.args[0], ast.Constant):
            found.add(n.args[0].value)
        if f in RUNNERS and n.args:
            a = n.args[0]
            a = a.left if isinstance(a, ast.BinOp) else a
            if isinstance(a, (ast.List, ast.Tuple)) and a.elts and isinstance(a.elts[0], ast.Constant) \
                    and isinstance(a.elts[0].value, str):
                found.add(a.elts[0].value)
    return found


def test_every_legacy_argv_literal_is_explained():
    declared = {c[0] for row in E.LEGACY_EXPLAIN.values() for c in row["commands"]}
    missing = _programs(probeload.legacy_source()) - declared
    assert not missing, f"add these programs to LEGACY_EXPLAIN: {sorted(missing)}"


def test_parts_are_explained_with_their_switch():
    rows = {r["name"]: r for r in E.parts({"server": "t"}, True)}
    assert rows["probe-self"] == {"name": "probe-self", "group": "collector", "on": True, "reason": "",
                                  "reads": [], "commands": []}


def test_explain_cli_text_and_json(tmp_path):
    cmd = [sys.executable, str(probeload.PROBE), "--base", str(tmp_path), "--config", str(tmp_path / "none.json")]
    r = subprocess.run(cmd + ["explain"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "collector probe-self: on" in r.stdout and "1.x collectors:" in r.stdout
    assert r.stderr.startswith("config error: ")
    j = json.loads(subprocess.run(cmd + ["explain", "--json"], capture_output=True, text=True, timeout=60).stdout)
    assert j["legacy"]["docker"]["commands"] == [["docker"]] and any(p["name"] == "probe-self" for p in j["parts"])
```

- [ ] **Step 2: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_explain.py` → FAIL.

- [ ] **Step 3: Implement** `explain.py` as above; in `cli2.cli` dispatch `if args.cmd == "explain": return explain.main(args)` (import `explain` relatively). When `test_every_legacy_argv_literal_is_explained` names a program, add it to the matching `LEGACY_EXPLAIN` row (the list above is complete at 3efb823: `apt-get`, `docker`, `dpkg-query`, `fail2ban-client`, `ip`, `iptables`, `journalctl`, `needs-restarting`, `nft`, `nginx`, `openssl`, `rpm`, `ss`, `ssh-keygen`, `sshd`, `ufw`, plus the `ind_tool` names `atq`, `crontab`, `last`, `lastb`, `mariadb`, `mysql`, `rpm`).

- [ ] **Step 4: Run** — `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q tests/test_probe_explain.py tests/test_probe_cli2.py` → pass.

- [ ] **Step 5: Commit** — `git add probe/sentinel_probe/explain.py probe/sentinel_probe/cli2.py probe/sentinel_probe/all.py probe/sentinel-probe.py tests/test_probe_explain.py && git commit -m "probe 2.0: explain, with the 1.x command table"`

### Task 16: `install.sh` keeps both config paths (P1)

**Files:**
- Modify: `probe/install.sh` (the config block near lines 306-334 at commit 3efb823)
- Create: `tests/test_install_both_paths.py`

**Interfaces:**
- Consumes: `version --json` and `--config F check-config [--user]` of the zipapp (Task 14); `make_files(keys, seq, version, payload)` (`tests/test_probe_releases.py`), `make_key`, `relsig`, `ROOT`, `FAKE_CRONTAB`, `TOKEN` (`tests/test_install_user.py`).
- Produces: `install.sh` asks the payload `"$PYTHON" "$SRC/sentinel-probe.py" version --json`; JSON output → the 2.0 path (`check-config`, then a small heredoc that only adds Sentinel's IP to `protected_ips`, then `check-config` again, then the same `config ok: server …, url …` line and the marker line `sentinel-probe install: config checked by sentinel-probe.py check-config`); anything else → today's import heredoc, byte for byte. The user-mode `grep -q '^def user_mode_overrides'` (line 242) is unchanged: the zip stores `legacy.py` uncompressed (Task 4), so the grep still finds the line.

- [ ] **Step 1: Write the failing test** in `tests/test_install_both_paths.py`

```python
import json
import os
import shutil
import subprocess
import sys

import pytest

from .test_install_user import FAKE_CRONTAB, ROOT, TOKEN, make_key, relsig
from .test_probe_releases import make_files

MARK = "sentinel-probe install: config checked by sentinel-probe.py check-config"
pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="the --user install refuses root")


def _src(tmp_path, payload: bytes, **cfg_extra):
    src = tmp_path / "src"
    src.mkdir()
    pem, n = make_key(tmp_path / "key")
    for name, data in make_files({"pem": pem}, 9, "1.4.0", payload).items():
        (src / name).write_bytes(data)
    (src / "release-key.json").write_text(relsig.key_json(n))
    shutil.copy(ROOT / "probe" / "sentinel-probe-updater.py", src / "sentinel-probe-updater.py")
    shutil.copy(ROOT / "probe" / "install.sh", src / "install.sh")
    cfg = json.loads((ROOT / "probe" / "config.example.json").read_text())
    cfg["token"] = ""
    (src / "config.json").write_text(json.dumps(dict(cfg, **cfg_extra)))
    return src


def _install(tmp_path, payload: bytes, **cfg_extra):
    src = _src(tmp_path, payload, **cfg_extra)
    (tmp_path / "home").mkdir()
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "crontab").write_text(FAKE_CRONTAB)
    (tmp_path / "bin" / "crontab").chmod(0o755)
    env = {"HOME": str(tmp_path / "home"), "PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin", "LC_ALL": "C",
           "FAKE_CRONTAB_FILE": str(tmp_path / "crontab.txt"), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run(["sh", str(src / "install.sh"), "--user", "--python", sys.executable, "--token-stdin"],
                          env=env, capture_output=True, text=True, input=TOKEN + "\n", timeout=180)


def test_head_install_with_the_zipapp_uses_check_config(tmp_path):
    r = _install(tmp_path, (ROOT / "probe" / "sentinel-probe.py").read_bytes())
    assert r.returncode == 0, r.stdout + r.stderr
    assert MARK in r.stdout and "config ok: server " in r.stdout
    cfg = json.loads((tmp_path / "home" / ".sentinel-probe" / "config.json").read_text())
    assert cfg["protected_ips"]                                   # Sentinel's address added on this path too


def test_head_install_with_release_8_uses_the_import_fallback(tmp_path):
    r = _install(tmp_path, (ROOT / "probe" / "releases" / "8" / "sentinel-probe.py").read_bytes())
    assert r.returncode == 0, r.stdout + r.stderr
    assert MARK not in r.stdout and "config ok: server " in r.stdout


def test_zipapp_bad_config_changes_nothing(tmp_path):
    r = _install(tmp_path, (ROOT / "probe" / "sentinel-probe.py").read_bytes(), beat="yes")
    assert r.returncode != 0 and "beat must be true or false" in r.stderr
    assert not (tmp_path / "home" / ".sentinel-probe").exists()
```

  `make_files` signs with the key in the release dir, as in `tests/test_install_user.py:39-54`; the release-8 bytes are the real 1.x payload, so the second test is the "HEAD install.sh + payload of `probe/releases/8/`" gate of design §17.

- [ ] **Step 2: Run** — `.venv/bin/python -m pytest -q tests/test_install_both_paths.py` → `test_head_install_with_the_zipapp_uses_check_config` FAILS (the import heredoc cannot `exec_module` a zip: `SyntaxError` or `source code cannot contain null bytes`); the release-8 test passes already.

- [ ] **Step 3: Implement** in `probe/install.sh`, replacing only the `"$PYTHON" - "$CONFIG_TMP" … <<'PY' … PY` command (keep the `CONFIG_TMP` lines above it):

```sh
CHECK_USER=""
[ "$USER_INSTALL" -eq 1 ] && CHECK_USER="--user"
if "$PYTHON" "$SRC/sentinel-probe.py" version --json 2>/dev/null \
        | "$PYTHON" -c 'import json, sys; json.loads(sys.stdin.read())' >/dev/null 2>&1; then
    # probe 2.0 (a zipapp): the payload checks its own config; nothing is imported here
    "$PYTHON" "$SRC/sentinel-probe.py" --config "$CONFIG_TMP" check-config $CHECK_USER \
        || die "invalid config $CONFIG_FROM: nothing changed"
    "$PYTHON" - "$CONFIG_TMP" "$SENTINEL_IP" <<'PY' || die "invalid config $CONFIG_FROM: nothing changed"
import json, sys
path, ip = sys.argv[1:3]
with open(path) as f:
    cfg = json.load(f)
ips = cfg.get("protected_ips") or []
if ip not in ips:
    cfg["protected_ips"] = list(ips) + [ip]
    with open(path, "w") as f:
        json.dump(cfg, f, indent=1)
        f.write("\n")
    print(f"sentinel-probe install: added {ip} (Sentinel) to protected_ips")
print(f"sentinel-probe install: config ok: server {cfg['server']}, url {cfg['url']}")
PY
    "$PYTHON" "$SRC/sentinel-probe.py" --config "$CONFIG_TMP" check-config $CHECK_USER >/dev/null \
        || die "invalid config $CONFIG_FROM: nothing changed"
    echo "sentinel-probe install: config checked by sentinel-probe.py check-config"
else
    <today's command, unchanged: "$PYTHON" - "$CONFIG_TMP" "$SENTINEL_IP" "$SRC/sentinel-probe.py" "$USER_INSTALL" <<'PY' … PY>
fi
```

  The `else` branch is the existing lines 313-334 moved one level in, with no other change. `version` is answered by the `cli` hook before the user-mode and decommission gates, so it works as root and as the installing user.

- [ ] **Step 4: Run** — `.venv/bin/python -m pytest -q tests/test_install_both_paths.py tests/test_install_user.py tests/test_probe_install_tar.py` → pass. `sh -n probe/install.sh` → no output.

- [ ] **Step 5: Commit** — `git add probe/install.sh tests/test_install_both_paths.py && git commit -m "install.sh: check a 2.0 payload's config with check-config, keep the 1.x path"`

### Task 17: Release tool and Sentinel's release store treat the zipapp as bytes

**Files:**
- Create: `tests/test_probe_release_zip.py`
- Modify: nothing else (`tools/probe_release.py` `_build` near line 128 and `make_manifest` near line 119 already work on bytes; `sentinel/probereleases.py` and `sentinel/web.py` near lines 2126-2138 serve the payload as bytes) — this task pins that with tests and fixes only what a test proves wrong.

**Interfaces:**
- Consumes: `tools/probe_release.py` `_build(root: Path) -> bytes`, `make_manifest(version, seq, payload: bytes, changelog, min_from_seq, needs_reinstall, now) -> bytes`; `probe/relsig.py` `MAX_PROBE = 2 << 20`; `probe/build.py` `MAX_ZIP = 1_500_000` (Task 4).
- Produces: tests only.

- [ ] **Step 1: Write the tests** in `tests/test_probe_release_zip.py`

```python
import datetime as dt
import hashlib
import importlib.util
import json
import zipfile

from . import probeload

ROOT = probeload.ROOT


def _mod(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_release_build_is_the_committed_zipapp():
    pr = _mod("tools/probe_release.py", "probe_release_zip")
    built = pr._build(ROOT)
    assert built == (ROOT / "probe" / "sentinel-probe.py").read_bytes()
    assert built.startswith(b"#!/usr/bin/env python3\n") and zipfile.is_zipfile(ROOT / "probe" / "sentinel-probe.py")


def test_manifest_hashes_the_zip_bytes_and_fits_the_updater():
    pr = _mod("tools/probe_release.py", "probe_release_zip2")
    relsig = _mod("probe/relsig.py", "relsig_zip")
    payload = (ROOT / "probe" / "sentinel-probe.py").read_bytes()
    m = json.loads(pr.make_manifest("1.9.0", 9, payload, "- x", 1, False, dt.datetime(2026, 11, 28)))
    assert m["format"] == 1 and m["size"] == len(payload) and m["sha256"] == hashlib.sha256(payload).hexdigest()
    assert len(payload) <= 1_500_000 < relsig.MAX_PROBE
```

- [ ] **Step 2: Run** — `.venv/bin/python -m pytest -q tests/test_probe_release_zip.py tests/test_probe_releases.py tests/test_probe_release_tool.py tests/test_probe_releases_web.py` → pass. A failure here means a text-mode read of the payload: change that read to `read_bytes()` in the file the traceback names and re-run.

- [ ] **Step 3: Commit** — `git add tests/test_probe_release_zip.py && git commit -m "tests: the release tool and store handle the zipapp payload"`

### Task 18: Sentinel status words — `meta`, `COMMANDS_MAX = 16`, status key `mode`

**Files:**
- Modify: `sentinel/servers.py` (`PROBE_FEATURES` near line 755, `COMMANDS_MAX` near line 756, `STATUS_KEYS` near line 751, `clean_status` near line 806 at commit 3efb823)
- Create: `tests/test_servers_status_v2.py`

**Interfaces:**
- Consumes: `servers.clean_status(status) -> dict`, `servers.probe_info(server) -> dict`.
- Produces: `"meta"` in `servers.PROBE_FEATURES` (plans 04 and 05 ADD their own words `beat`, `reads`, `again`, `dict`); `servers.COMMANDS_MAX = 16` (the one changed value: eight 1.x and 2.0 words do not fit in 8); `"mode"` in `servers.STATUS_KEYS`; `clean_status` keeps `mode` only when it is `"root"` or `"user"`; readers use `servers.probe_info(srv).get("mode", "root")` (absent = root, a 1.9 probe).

- [ ] **Step 1: Write the failing tests** in `tests/test_servers_status_v2.py`

```python
from sentinel import servers


def test_meta_word_and_room_for_sixteen():
    assert "meta" in servers.PROBE_FEATURES and servers.COMMANDS_MAX == 16
    words = list(servers.PROBE_FEATURES) * 3 + ["shell", 7]
    assert servers.clean_status({"commands": words})["commands"] == list(servers.PROBE_FEATURES)


def test_mode_kept_only_when_known():
    assert "mode" in servers.STATUS_KEYS
    assert servers.clean_status({"mode": "user"})["mode"] == "user"
    assert servers.clean_status({"mode": "root"})["mode"] == "root"
    for bad in ("admin", "", None, 1, ["root"]):
        assert "mode" not in servers.clean_status({"mode": bad})


def test_a_1_9_status_has_no_mode_and_reads_as_root():
    old = {"version": "1.9.0", "commands": ["pause", "decommission", "set-token", "rescan"], "state": "running"}
    out = servers.clean_status(old)
    assert "mode" not in out and out["commands"] == old["commands"]
    assert servers.probe_info({"probe_info": "{}"}).get("mode", "root") == "root"
```

- [ ] **Step 2: Run** — `.venv/bin/python -m pytest -q tests/test_servers_status_v2.py` → FAIL.

- [ ] **Step 3: Implement** — `PROBE_FEATURES = (... "rescan",` then ADD `"meta",` inside the tuple (keep the four 1.x words first); `COMMANDS_MAX = 16`; `STATUS_KEYS` ADD `"mode"` as the last item; in `clean_status`, right before `return out`:

```python
    if status.get("mode") in ("root", "user"):      # probe 2.0: plain-user or root (absent = root, a 1.9 probe)
        out["mode"] = status["mode"]
```

- [ ] **Step 4: Run** — `.venv/bin/python -m pytest -q tests/test_servers_status_v2.py tests/test_servers_logs_status.py tests/test_probe_api.py tests/test_servers_web.py` → pass.

- [ ] **Step 5: Commit** — `git add sentinel/servers.py tests/test_servers_status_v2.py && git commit -m "servers: meta feature word, 16 status words, probe mode"`

### Task 19: `sentinel/meta.py` — the ingest registry (§8.2, S8)

**Files:**
- Create: `sentinel/meta.py`, `sentinel/metaparts.py`, `tests/test_meta.py`

**Interfaces:**
- Consumes: `db.kv_set(conn, key, value: str) -> None` (`sentinel/db.py:921`), `db.kv_get(conn, key, default=None)`; `logging`.
- Produces (exact):

```python
DEFAULT_MAX = 256 << 10        # cap of a meta/ member no handler registered (a newer probe's part: accepted, ignored)
MAX_DEPTH = 12
ERRORS_KEEP = 50
RE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

@dataclass(frozen=True)
class Member:
    name: str                  # exact member name ("meta/probe.json") or a prefix ending in "/" ("meta/docs/")
    max_bytes: int
    handler: Callable          # handler(conn, settings, server, path: Path, name: str, collected_at: str) -> None

def register(member: Member) -> None        # ValueError: name not under "meta/", or registered twice
def caps() -> dict[str, int]                 # {member.name: member.max_bytes}
def cap_for(name: str) -> int                # exact name first, then the longest registered prefix, else DEFAULT_MAX
def receive(conn, settings, server, unpacked: Path, manifest: dict) -> dict[str, str]
def load_json(path: Path, max_bytes: int) -> object
def s(v, n: int) -> str                      # v when a str of at most n characters (control characters removed), else ""
def i(v, lo: int, hi: int) -> int | None     # v when an int (not bool) with lo <= v <= hi, else None
def lst(v, n: int) -> list                   # the first n items when v is a list, else []
def name(v) -> str                           # v when it matches RE_NAME, else ""
```

  `receive` rules: `collected_at = (manifest.get("identity") or {}).get("collected_at")` or the current UTC time `"%Y-%m-%dT%H:%M:%SZ"`; the member names are the `path` of each dict in `manifest.get("files") or []` that starts with `meta/`, in manifest order; first `db.kv_set(conn, f"meta_errors:{server['slug']}", "[]")` and `conn.commit()` (this also commits whatever the 1.x ingest left open); then per member name with a registered handler (exact, else longest prefix) whose file under `unpacked` is a regular file and not a symlink: `try: handler(conn, settings, server, path, name, collected_at); conn.commit(); result[name] = "ok"` / `except Exception as e: conn.rollback(); result[name] = f"{type(e).__name__}: {e}"[:300]; log.warning(...)`; the failures are appended as `{"member": name, "msg": <text>}` to the kv list (newest `ERRORS_KEEP` kept), written and committed once at the end. A name without a handler gets `"no handler"` (not an error, not in the kv). The whole function is inside `try/except Exception` and never raises (a failure of the bookkeeping itself is logged). No SAVEPOINT.
  `load_json`: reads at most `max_bytes + 1` bytes (`ValueError(f"{path.name} over {max_bytes} bytes")` when larger), decodes UTF-8, `json.loads`, then `ValueError(f"{path.name}: nested deeper than 12")` when lists/dicts nest deeper than `MAX_DEPTH`; any decode or parse error is a `ValueError`.
  `sentinel/metaparts.py`: a docstring and nothing else yet (`"""Imports every meta/ handler module so it registers itself; one line per module."""`); Task 21 adds its first line.

- [ ] **Step 1: Write the failing tests** in `tests/test_meta.py`

```python
import json

import pytest

from sentinel import db, meta, servers
from sentinel.db import connect
from tests.test_phase23 import settings_for


@pytest.fixture
def reg(monkeypatch):
    monkeypatch.setattr(meta, "_MEMBERS", {})
    return meta


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, _token = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    yield c, s, servers.get(c, sid), tmp_path / "unpacked"
    c.close()


def _bundle(root, files: dict[str, bytes]):
    for n, b in files.items():
        (root / n).parent.mkdir(parents=True, exist_ok=True)
        (root / n).write_bytes(b)
    return {"identity": {"collected_at": "2026-11-28T10:00:00Z"}, "files": [{"path": n} for n in files]}


def test_register_and_caps(reg):
    meta.register(meta.Member("meta/probe.json", 256 << 10, lambda *a: None))
    meta.register(meta.Member("meta/docs/", 64 << 10, lambda *a: None))
    assert meta.caps() == {"meta/probe.json": 256 << 10, "meta/docs/": 64 << 10}
    assert meta.cap_for("meta/docs/shop/README.md") == 64 << 10 and meta.cap_for("meta/new.json") == meta.DEFAULT_MAX
    with pytest.raises(ValueError):
        meta.register(meta.Member("meta/probe.json", 1, lambda *a: None))
    with pytest.raises(ValueError):
        meta.register(meta.Member("audit.json", 1, lambda *a: None))


def test_one_failing_handler_rolls_back_alone(reg, env):
    conn, settings, server, tmp_path = env
    def good(c, st, srv, path, name, at):
        db.kv_set(c, "t:good", at)
    def bad(c, st, srv, path, name, at):
        db.kv_set(c, "t:bad", "half")
        raise ValueError("schema 1 expected")
    meta.register(meta.Member("meta/a.json", 1 << 10, good))
    meta.register(meta.Member("meta/b.json", 1 << 10, bad))
    man = _bundle(tmp_path, {"meta/a.json": b"{}", "meta/b.json": b"{}", "meta/c.json": b"{}"})
    out = meta.receive(conn, settings, server, tmp_path, man)
    assert out == {"meta/a.json": "ok", "meta/b.json": "ValueError: schema 1 expected", "meta/c.json": "no handler"}
    assert db.kv_get(conn, "t:good") == "2026-11-28T10:00:00Z" and db.kv_get(conn, "t:bad") is None
    errs = json.loads(db.kv_get(conn, "meta_errors:" + server["slug"]))
    assert errs == [{"member": "meta/b.json", "msg": "ValueError: schema 1 expected"}]


def test_receive_never_raises_and_skips_symlinks(reg, env):
    conn, settings, server, tmp_path = env
    meta.register(meta.Member("meta/a.json", 1 << 10, lambda *a: (_ for _ in ()).throw(KeyError("x"))))
    (tmp_path / "meta").mkdir(parents=True)
    (tmp_path / "meta" / "a.json").symlink_to("/etc/passwd")
    assert meta.receive(conn, settings, server, tmp_path, {"files": [{"path": "meta/a.json"}, "junk", 7]}) == {}
    assert meta.receive(conn, settings, server, tmp_path, {"probe_version": "1.9.0", "files": []}) == {}
    assert meta.receive(conn, settings, server, tmp_path, "not a manifest") == {}


def test_load_json_limits(tmp_path):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"a": [[[[[[[[[[[[[1]]]]]]]]]]]]}))
    with pytest.raises(ValueError, match="nested deeper than 12"):
        meta.load_json(p, 1 << 10)
    p.write_text(json.dumps({"a": "x" * 100}))
    with pytest.raises(ValueError, match="over 50 bytes"):
        meta.load_json(p, 50)
    p.write_bytes(b"\xff{")
    with pytest.raises(ValueError):
        meta.load_json(p, 50)
    p.write_text('{"schema": 1}')
    assert meta.load_json(p, 50) == {"schema": 1}


def test_helpers():
    assert meta.s("ab\x00c", 10) == "abc" and meta.s("abc", 2) == "" and meta.s(5, 9) == ""
    assert meta.i(5, 0, 9) == 5 and meta.i(True, 0, 9) is None and meta.i(10, 0, 9) is None
    assert meta.lst([1, 2, 3], 2) == [1, 2] and meta.lst("abc", 2) == []
    assert meta.name("shop-php_1.x") == "shop-php_1.x" and meta.name("../x") == "" and meta.name("a" * 129) == ""
```

  The `env` fixture is the one `tests/test_probe_api.py:19-29` uses (`settings_for` from `tests/test_phase23.py`, `servers.add(conn, slug, name, ip, port) -> (id, token)`), without the web app.

- [ ] **Step 2: Run** — `.venv/bin/python -m pytest -q tests/test_meta.py` → FAIL (`ImportError: cannot import name 'meta'`).

- [ ] **Step 3: Implement** `sentinel/meta.py` (`_MEMBERS: dict[str, Member] = {}` keyed by name, insertion order kept; `log = logging.getLogger("sentinel.meta")`; the depth check walks the parsed value iteratively) and `sentinel/metaparts.py`.

- [ ] **Step 4: Run** — `.venv/bin/python -m pytest -q tests/test_meta.py` → pass.

- [ ] **Step 5: Commit** — `git add sentinel/meta.py sentinel/metaparts.py tests/test_meta.py && git commit -m "meta: the ingest registry for meta/ bundle members"`

### Task 20: `probeapi` accepts `meta/` and calls `meta.receive`

**Files:**
- Modify: `sentinel/probeapi.py` (imports near line 18, `PREFIXES` near line 27, `_check_member` near line 158, `receive` near line 312 at commit 3efb823)
- Create: `tests/test_probe_api_meta.py`

**Interfaces:**
- Consumes: `meta.cap_for(name) -> int`, `meta.receive(conn, settings, server, unpacked, manifest) -> dict[str, str]`, `meta.register`, `meta.Member` (Task 19); the `api` fixture, `bundle`, `post`, `db`, `row`, `probe_dirs` of `tests/test_probe_api.py`.
- Produces: `"meta/"` in `probeapi.PREFIXES`; a `meta/` member larger than `meta.cap_for(name)` → `BundleError(f"{name[:120]} over {cap >> 10} KB")` (HTTP 400, nothing stored); `meta.receive(...)` called inside `receive`'s `try`, after the `if manifest["kind"] == "inventory":` block — the call site plan 04 makes conditional for a stale audit (S3). The answer of `receive` is unchanged (`{"kind", "files", "indicators"}`).

- [ ] **Step 1: Write the failing tests** in `tests/test_probe_api_meta.py`

```python
import json

from sentinel import db as sdb, meta
from tests.test_probe_api import api, bundle, db, post, probe_dirs, row  # noqa: F401  (api is a fixture)


def test_meta_member_is_accepted_and_kept(api):
    body = bundle(files={"meta/probe.json": b'{"schema": 1}', "meta/new-part.json": b"{}"})
    r = post(api["tc"], api["meridian"], body)
    assert r.status_code == 200, r.text
    stamp = probe_dirs(api, "meridian")[0]
    assert (api["data"] / "probe" / "meridian" / stamp / "meta" / "new-part.json").exists()


def test_meta_member_over_its_cap_is_rejected(api):
    big = b'{"x": "' + b"a" * (meta.DEFAULT_MAX + 10) + b'"}'
    r = post(api["tc"], api["meridian"], bundle(files={"meta/unknown.json": big}))
    assert r.status_code == 400 and "meta/unknown.json over 256 KB" in r.text
    assert probe_dirs(api, "meridian") == []


def test_failed_handler_keeps_audit_ingest(api, monkeypatch):
    monkeypatch.setattr(meta, "_MEMBERS", {})
    def boom(conn, settings, server, path, name, at):
        conn.execute("UPDATE servers SET name = 'half-written' WHERE id = ?", (server["id"],))
        raise RuntimeError("handler bug")
    meta.register(meta.Member("meta/boom.json", 1 << 10, boom))
    r = post(api["tc"], api["meridian"], bundle(files={"meta/boom.json": b"{}"}))
    assert r.status_code == 200 and r.json() == {"ok": True, "indicators": "none"}
    srv = row(api, api["meridian_id"])
    assert srv["last_upload_at"] and srv["name"] == "MERIDIAN"            # 1.x ingest kept, the handler's write rolled back
    with db(api) as c:
        assert c.execute("SELECT COUNT(*) FROM ssh_keys WHERE server_id = ?", (api["meridian_id"],)).fetchone()[0]
        errs = json.loads(sdb.kv_get(c, "meta_errors:meridian"))
    assert errs == [{"member": "meta/boom.json", "msg": "RuntimeError: handler bug"}]


def test_a_1_9_bundle_has_no_meta_and_clears_old_errors(api):
    with db(api) as c:
        sdb.kv_set(c, "meta_errors:meridian", '[{"member": "meta/x.json", "msg": "old"}]')
        c.commit()
    assert post(api["tc"], api["meridian"], bundle()).status_code == 200
    with db(api) as c:
        assert sdb.kv_get(c, "meta_errors:meridian") == "[]"
```

- [ ] **Step 2: Run** — `.venv/bin/python -m pytest -q tests/test_probe_api_meta.py` → FAIL (`member path not allowed: meta`).

- [ ] **Step 3: Implement** in `sentinel/probeapi.py`, ADDED lines only:

```python
from . import meta, metaparts  # noqa: F401  (metaparts registers the meta/ handlers)
```

  `PREFIXES`: ADD `"meta/",` as the last item. In `_check_member`, right after the `capabilities.json` cap lines:

```python
    if name.startswith("meta/") and m.isreg() and m.size > meta.cap_for(name):
        raise BundleError(f"{name[:120]} over {meta.cap_for(name) >> 10} KB")
```

  In `receive`, inside the `try`, after the whole `if manifest["kind"] == "inventory":` block (same indent as that `if`):

```python
        meta.receive(conn, settings, server, unpacked, manifest)      # probe 2.0 parts: never raises (S8)
```

- [ ] **Step 4: Run** — `.venv/bin/python -m pytest -q tests/test_probe_api_meta.py tests/test_probe_api.py tests/test_meta.py` → pass.

- [ ] **Step 5: Commit** — `git add sentinel/probeapi.py tests/test_probe_api_meta.py && git commit -m "probeapi: accept meta/ members, cap them, hand them to meta.receive"`

### Task 21: `sentinel/metaprobe.py` — the handler of `meta/probe.json`

**Files:**
- Create: `sentinel/metaprobe.py`, `tests/test_metaprobe.py`
- Modify: `sentinel/metaparts.py` (ADD its first import line)

**Interfaces:**
- Consumes: `meta.Member`, `meta.register`, `meta.load_json`, `meta.s`, `meta.i`, `meta.lst`, `meta.name` (Task 19); `db.kv_set`, `db.kv_get`.
- Produces:
  - `metaprobe.MEMBER = "meta/probe.json"`, `metaprobe.MAX = 256 << 10`, registered as `meta.Member(MEMBER, MAX, handle)` at import.
  - `handle(conn, settings, server, path: Path, name: str, collected_at: str) -> None` — raises `ValueError` when the document is not a dict with `"schema": 1`; otherwise writes kv `probe_meta:<slug>` = JSON of `clean(doc) | {"collected_at": collected_at}`; never commits (S8).
  - `clean(doc: dict) -> dict` with exactly these keys: `version` (`s(v, 32)`), `seq` (`i(v, 0, 10**6)`), `mode` (`"root"`/`"user"`, else `"root"`), `features` (names, ≤32), `reads` (subset of `tail`, `datastore`, `collect`), `parts` (≤200 rows `{"name": name(v), "group": one of collector/beat/read/action, "on": bool, "status": one of ok/empty/denied/missing-tool/error/needs-root/partial, "seconds": float 0–3600 rounded to 0.1}`; rows with an empty name or unknown group dropped; unknown status → `"error"`), `recipes` (≤32 rows `{"name": name(v), "label": s(v, 128), "project": name(v)}`, empty name dropped), `protected_containers` (≤64 strings, each `s(v, 128)`, empties dropped), `log_sources` (≤64 rows `{"id": name(v), "type": s(v, 32), "site": s(v, 253)}`; `site` `""` when absent), `runs` (≤20 rows `{"kind": s(v, 16), "at": s(v, 32), "seconds": float or None, "rss_kib": i(v, 0, 1 << 30), "bytes": i(v, 0, 1 << 40), "error": s(v, 300)}`), `outbox` (`{"files": i(..., 0, 10**6) or 0, "bytes": i(..., 0, 1 << 40) or 0}`), `config_problems` (≤50 strings `s(v, 300)`), `truncated` (≤8 names). `recipes` and `protected_containers` are read already, so plan 06 needs no handler change (plan 01's probe sends neither key; both come out `[]`).
  - `view(conn, settings, server) -> dict | None` — the parsed kv `probe_meta:<slug>`, `None` when absent (a 1.9 probe) or not a JSON object.

- [ ] **Step 1: Write the failing tests** in `tests/test_metaprobe.py`

```python
import json

import pytest

from sentinel import db as sdb, meta, metaprobe, servers
from sentinel.db import connect
from tests.test_phase23 import settings_for
from tests.test_probe_api import api, bundle, db, post  # noqa: F401  (api is a fixture)

DOC = {"schema": 1, "version": "2.0.0", "seq": 9, "mode": "user", "features": ["meta", "x y"],
       "reads": ["tail", "shell"], "parts": [{"name": "topology", "group": "collector", "on": True,
                                             "status": "ok", "seconds": 0.83},
                                            {"name": "../x", "group": "collector"},
                                            {"name": "beat", "group": "beat", "on": False, "status": "weird"}],
       "log_sources": [{"id": "nginx-access", "type": "nginx"}], "outbox": {"files": 1, "bytes": 10},
       "config_problems": ["unknown key 'recipies'"]}


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    yield c, s, servers.get(c, sid), tmp_path
    c.close()


def test_registered():
    assert meta.caps()["meta/probe.json"] == 256 << 10


def test_clean_and_view(env):
    c, s, srv, tmp = env
    assert metaprobe.view(c, s, srv) is None                         # a 1.9 probe: nothing yet
    (tmp / "probe.json").write_text(json.dumps(DOC))
    metaprobe.handle(c, s, srv, tmp / "probe.json", "meta/probe.json", "2026-11-28T10:00:00Z")
    v = metaprobe.view(c, s, srv)
    assert v["mode"] == "user" and v["features"] == ["meta"] and v["reads"] == ["tail"]
    assert v["parts"] == [{"name": "topology", "group": "collector", "on": True, "status": "ok", "seconds": 0.8},
                          {"name": "beat", "group": "beat", "on": False, "status": "error", "seconds": 0.0}]
    assert v["log_sources"] == [{"id": "nginx-access", "type": "nginx", "site": ""}]
    assert v["recipes"] == [] and v["protected_containers"] == [] and v["collected_at"] == "2026-11-28T10:00:00Z"


def test_wrong_schema_raises(env):
    c, s, srv, tmp = env
    (tmp / "probe.json").write_text('{"schema": 2}')
    with pytest.raises(ValueError):
        metaprobe.handle(c, s, srv, tmp / "probe.json", "meta/probe.json", "x")


@pytest.mark.parametrize("raw", [
    json.dumps({"schema": 1, "parts": [[[[[[[[[[[[[[1]]]]]]]]]]]]]]}),
    json.dumps({"schema": 1, "version": "v" * 100000, "parts": "nope", "runs": {"a": 1}, "outbox": [1],
                "features": [None, 7, {"x": 1}], "config_problems": [{"x": "y"}] * 1000}),
    json.dumps({"schema": 1, "parts": [{"name": "p%d" % n, "group": "collector", "seconds": 1e308}
                                       for n in range(5000)]}),
    "\x00garbage",
])
def test_probe_meta_hostile(api, raw):
    r = post(api["tc"], api["meridian"], bundle(files={"meta/probe.json": raw.encode()}))
    assert r.status_code == 200, r.text                                # the upload is accepted whatever probe.json holds
    with db(api) as c:
        v = metaprobe.view(c, api["s"], servers.get(c, api["meridian_id"]))
        errs = json.loads(sdb.kv_get(c, "meta_errors:meridian"))
    assert v is None or (len(v["parts"]) <= 200 and all(p["seconds"] <= 3600 for p in v["parts"])
                         and len(v["version"]) <= 32 and all(isinstance(x, str) for x in v["config_problems"]))
    assert v is not None or errs[0]["member"] == "meta/probe.json"
```

- [ ] **Step 2: Run** — `.venv/bin/python -m pytest -q tests/test_metaprobe.py` → FAIL (`ImportError`).

- [ ] **Step 3: Implement** `sentinel/metaprobe.py` (only `meta.s/i/lst/name` read values; floats via a local `_secs(v)` = `round(min(max(float(v), 0.0), 3600.0), 1)` when `v` is an int or float and not a bool and finite, else `0.0` for parts and `None` for runs) and ADD to `sentinel/metaparts.py`:

```python
from . import metaprobe  # noqa: F401  meta/probe.json
```

- [ ] **Step 4: Run** — `.venv/bin/python -m pytest -q tests/test_metaprobe.py tests/test_probe_api_meta.py tests/test_meta.py` → pass.

- [ ] **Step 5: Commit** — `git add sentinel/metaprobe.py sentinel/metaparts.py tests/test_metaprobe.py && git commit -m "metaprobe: store what meta/probe.json says, bounded"`

### Task 22: Settings → Probe shows the parts and the problems

**Files:**
- Modify: `sentinel/routes/servers.py` (`server_context`, the returned `dict(...)` near line 203 at commit 3efb823), `sentinel/templates/settings.html` (Probe panel, after the `</div>` that closes `<div class="grid g-main">` near line 132)
- Create: `tests/test_settings_probe_parts.py`

**Interfaces:**
- Consumes: `metaprobe.view(conn, settings, server) -> dict | None` (Task 21), kv `meta_errors:<slug>` (Task 19), `db.kv_get`; the `web` fixture of `tests/test_servers_web.py` (users `bob` = owner, `ana`; server 2 = `meridian`), `login`, `member` from `tests/test_sentinel.py`.
- Produces: `server_context(...)` ADDS two keys: `probe_meta` (= `metaprobe.view(conn, settings, s)` for a remote server, else `None`) and `meta_errors` (the parsed kv list, `[]` when absent or not a JSON list). The panel shows a card `<h2>Probe parts</h2>` with: when `probe_meta` is `None` the empty state `No parts reported yet: a 2.0 probe sends them (feature word "meta").`; otherwise the mode line `Runs as root` / `Runs as a plain user`, one table row per part (`name`, `group`, `on`/`off`, status tag, seconds), each config problem as `<li>` under `Config problems`, each `meta_errors` row as `<li><code>member</code> msg</li>` under `Ingest problems`. Seen by whoever sees the settings tab (owner, manager; `menu.settings_view`), nobody else.

- [ ] **Step 1: Write the failing tests** in `tests/test_settings_probe_parts.py`

```python
import json

from sentinel import auth, db as sdb
from sentinel.db import connect
from tests.test_sentinel import login, member
from tests.test_servers_web import web  # noqa: F401  (fixture)

URL = "/s/meridian/settings/probe"


def _store(s, meta_doc, errors):
    c = connect(s.db_path)
    if meta_doc is not None:
        sdb.kv_set(c, "probe_meta:meridian", meta_doc)
    sdb.kv_set(c, "meta_errors:meridian", errors)
    c.commit()
    c.close()


def _users(s):
    c = connect(s.db_path)
    auth.create_user(c, "mia", "a-long-enough-password", "viewer", server_ids=(2,))
    member(c, "mia", 2, "manager")
    auth.create_user(c, "dev", "a-long-enough-password", "viewer", server_ids=(2,))
    member(c, "dev", 2, "developer")
    c.commit()
    c.close()


def test_empty_state_names_the_feature_word(web):
    tc, s = web
    login(tc, "bob")
    page = tc.get(URL).text
    assert "Probe parts" in page and 'feature word "meta"' in page


def test_parts_and_problems_per_role(web):
    tc, s = web
    _users(s)
    doc = {"mode": "user", "parts": [{"name": "topology", "group": "collector", "on": True, "status": "partial",
                                      "seconds": 2.5}], "config_problems": ["unknown key 'recipies'"]}
    _store(s, json.dumps(doc), json.dumps([{"member": "meta/topology.json", "msg": "ValueError: bad"}]))
    for who in ("bob", "mia"):
        login(tc, who)
        page = tc.get(URL).text
        assert "Runs as a plain user" in page and "topology" in page and "partial" in page
        assert "unknown key &#39;recipies&#39;" in page and "meta/topology.json" in page
        tc.cookies.clear()
    login(tc, "dev")
    assert tc.get(URL).status_code == 404


def test_parts_section_survives_garbage(web):
    tc, s = web
    login(tc, "bob")
    for meta_doc, errors in (("not json", "{also not"), ("[1, 2]", '{"member": 1}'),
                             (json.dumps({"parts": "x", "config_problems": 5}), json.dumps([1, None, "x"]))):
        _store(s, meta_doc, errors)
        r = tc.get(URL)
        assert r.status_code == 200 and "Probe parts" in r.text
```

  `tc.cookies.clear()` logs the first user out before the next `login`; if `login` at 3efb823 already replaces the session cookie, drop that line.

- [ ] **Step 2: Run** — `.venv/bin/python -m pytest -q tests/test_settings_probe_parts.py` → FAIL (`Probe parts` missing).

- [ ] **Step 3: Implement**. In `server_context`, ADD these lines before the `return dict(` line and two keyword arguments inside it:

```python
        from .. import metaprobe
        pmeta = metaprobe.view(conn, settings, s) if not servers.is_local(s) else None
        try:
            merrs = json.loads(db_kv_get(conn, f"meta_errors:{s['slug']}") or "[]")
        except ValueError:
            merrs = []
        merrs = [e for e in merrs if isinstance(e, dict)] if isinstance(merrs, list) else []
```

```python
                      probe_meta=pmeta, meta_errors=merrs,     # probe 2.0: meta/probe.json and ingest problems
```

  (`db_kv_get`: ADD the import line `from ..db import kv_get as db_kv_get` below `from ..db import audit` near line 21; `json` is imported already at line 7.) The template treats every value defensively: `{% set pm = probe_meta if probe_meta is mapping else none %}`, `{% for p in (pm.parts if pm and pm.parts is iterable and pm.parts is not string else []) %}`, rows whose `p` is not a mapping are skipped, `config_problems` the same way. The card, ADDED after the `</div>` closing the grid:

```html
    <section class="card sec" id="probe-parts">
      <div class="card-h"><span class="tile sm">{{ ic('inventory', 's') }}</span><h2>Probe parts</h2></div>
      {% if not pm %}<p class="small muted">No parts reported yet: a 2.0 probe sends them (feature word "meta").</p>
      {% else %}
      <p class="small">{{ 'Runs as a plain user' if pm.mode == 'user' else 'Runs as root' }}</p>
      <table class="tbl"><thead><tr><th>Part</th><th>Group</th><th>On</th><th>Status</th><th>Seconds</th></tr></thead><tbody>
      {% for p in parts %}<tr><td><code>{{ p.name }}</code></td><td>{{ p.group }}</td><td>{{ 'on' if p.on else 'off' }}</td>
        <td><span class="tag">{{ p.status }}</span></td><td>{{ p.seconds }}</td></tr>{% endfor %}
      </tbody></table>
      {% if problems %}<h3>Config problems</h3><ul class="small">{% for x in problems %}<li>{{ x }}</li>{% endfor %}</ul>{% endif %}
      {% endif %}
      {% if meta_errors %}<h3>Ingest problems</h3><ul class="small">{% for e in meta_errors %}<li><code>{{ e.member }}</code> {{ e.msg }}</li>{% endfor %}</ul>{% endif %}
    </section>
```

  with `{% set parts = ... %}` and `{% set problems = ... %}` right above it built by the defensive rules (strings only for `problems`).

- [ ] **Step 4: Run** — `.venv/bin/python -m pytest -q tests/test_settings_probe_parts.py tests/test_servers_web.py tests/test_parity.py tests/test_coverage.py` → pass.

- [ ] **Step 5: Commit** — `git add sentinel/routes/servers.py sentinel/templates/settings.html tests/test_settings_probe_parts.py && git commit -m "settings: Probe parts card (parts, config and ingest problems)"`

### Task 23: Both probes against the new Sentinel, non-root dry-run, full suite

**Files:**
- Create: `tests/test_probe2_compat.py`

**Interfaces:**
- Consumes: `probeload.load(payload, name, hooks)`, `probeload.ROOT`, `probeload.PROBE` (Task 3); `_stub_collection(probe, monkeypatch, tmp_path)`, `FIX` (`tests/test_probe.py:20,275`); `api`, `post`, `db`, `probe_dirs` (`tests/test_probe_api.py`); `metaprobe.view` (Task 21); `servers.clean_status` (Task 18).
- Produces: tests only. This is the design §17 gate "old 1.9 payload runs poll/upload against the new Sentinel" and the non-root dry-run test of plan 01's one new part, `probe-self`.

- [ ] **Step 1: Write the tests** in `tests/test_probe2_compat.py`

```python
import json
import os
import subprocess
import sys
import tarfile

import pytest

from sentinel import db as sdb, metaprobe, servers
from tests import probeload
from tests.test_phase23 import audit
from tests.test_probe import FIX, _stub_collection
from tests.test_probe_api import api, db, post, probe_dirs  # noqa: F401  (api is a fixture)

OLD = probeload.ROOT / "probe" / "releases" / "8" / "sentinel-probe.py"


def _bundle(probe, monkeypatch, tmp_path, kind="inventory"):
    _stub_collection(probe, monkeypatch, tmp_path)
    monkeypatch.setattr(probe, "audit_data", lambda cfg, compose_files=None, days=90: audit(hostname="meridian-real"))
    cfg = json.loads((FIX / "config.json").read_text())
    cfg.update(server="meridian", project_roots=[str(FIX / "projects")])
    return probe.build_bundle(kind, cfg, tmp_path / "out", state=tmp_path / "state")


def test_old_payload_upload_and_status(api, monkeypatch, tmp_path):
    old = probeload.load(OLD, "sp_old_r8")
    r = post(api["tc"], api["meridian"], _bundle(old, monkeypatch, tmp_path).read_bytes())
    assert r.status_code == 200, r.text
    with db(api) as c:
        srv = servers.get(c, api["meridian_id"])
        assert metaprobe.view(c, api["s"], srv) is None and sdb.kv_get(c, "meta_errors:meridian") == "[]"
    st = servers.clean_status(old.status(json.loads((FIX / "config.json").read_text())))
    assert "mode" not in st and "meta" not in st["commands"]


def test_new_payload_upload_reports_parts(api, monkeypatch, tmp_path):
    new = probeload.load(name="sp_new_compat")
    path = _bundle(new, monkeypatch, tmp_path)
    with tarfile.open(path) as t:
        assert "meta/probe.json" in t.getnames()
    assert post(api["tc"], api["meridian"], path.read_bytes()).status_code == 200
    with db(api) as c:
        v = metaprobe.view(c, api["s"], servers.get(c, api["meridian_id"]))
    assert v["version"] == "1.9.0" and any(p["name"] == "probe-self" for p in v["parts"])


@pytest.mark.skipif(os.geteuid() == 0, reason="the point is a plain user")
def test_dry_run_as_plain_user_every_new_part(tmp_path):
    r = subprocess.run([sys.executable, str(probeload.PROBE), "--config", str(FIX / "config.json"), "collect",
                        "--kind", "audit", "--dry-run", "--out", str(tmp_path)],
                       capture_output=True, text=True, timeout=600, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert r.returncode == 0, r.stderr
    [path] = tmp_path.glob("test-srv-audit-*.tar.gz")
    with tarfile.open(path) as t:
        doc = json.load(t.extractfile("meta/probe.json"))
        caps = json.load(t.extractfile("capabilities.json"))["collectors"]
    new_parts = [p for p in doc["parts"] if p["group"] == "collector"]
    assert new_parts and all(p["status"] in ("ok", "empty", "needs-root", "partial") for p in new_parts)
    assert caps["kit"]["status"] in ("ok", "partial") and "config" in caps
```

- [ ] **Step 2: Run** — `.venv/bin/python -m pytest -q tests/test_probe2_compat.py` → pass (3 passed; the plain-user test is skipped only as root). A failure in the first test means the new Sentinel broke a 1.9 probe: fix Sentinel, never the release-8 payload.

- [ ] **Step 3: Run the gates** —
  - `python3 probe/build.py --check` → exit 0.
  - `.venv/bin/python -c "import os; n = os.path.getsize('probe/sentinel-probe.py'); print(n); assert n <= 1_500_000"` → a number ≤ 1500000.
  - `.venv/bin/python -m compileall -q -x 'probe/releases/|probe/sentinel-probe\.py' sentinel probe collector tools` → exit 0.
  - `.venv/bin/python -m pytest -q` → no failure other than the five recorded in Task 1 (`tests/test_probe.py::test_installer_in_container`, `tests/test_probe_actions.py::test_update_ownership_rule`, `::test_compose_identity`, `::test_compose_include_and_env_files`, `tests/test_probe_indicators.py::test_magento_db_untrusted_socket_refused`); record the real counts in the commit message.
  - `grep -n 'PROBE_VERSION = ' probe/probe.py` → `PROBE_VERSION = "1.9.0"`.

- [ ] **Step 4: Commit** — `git add tests/test_probe2_compat.py && git commit -m "probe 2.0 foundation: 1.9 and zipapp against the new Sentinel (suite: <counts>)"`

### Task 24: Manual format check on redwood-staging, meridian and birch (P11)

Plans 03 and later start only after this task passes on all three hosts. Nothing is installed, nothing is uploaded, no cron or systemd unit is touched.

**Files:**
- Modify: `docs/runbooks/redwood-staging-probe.md` (ADD a section `## 7. Probe 2.0 format check (plan 01)` at the end)

**Interfaces:**
- Consumes: the built `probe/sentinel-probe.py` of this branch; SSH access to the three hosts (`servers` skill).
- Produces: the recorded outputs of the three commands per host in the runbook.

- [ ] **Step 1: Find each host's own interpreter and config.** On each host run `crontab -l 2>/dev/null; sudo crontab -l 2>/dev/null; systemctl cat 'sentinel-probe*' 2>/dev/null | grep ExecStart` and take the Python path and the `--config` / `--base` values from the installed probe line (root install: `/opt/sentinel-probe/python3` and `/opt/sentinel-probe/config.json`; user mode: the `--base` directory and its `config.json`). Write them down as `PY`, `BASE` (user mode only) and `CFG`.

- [ ] **Step 2: Copy the zipapp** — `scp probe/sentinel-probe.py <host>:/tmp/sentinel-probe-2.0-check.pyz` for each host.

- [ ] **Step 3: Run the three commands** as the account the installed probe runs as (root via `sudo` for a root install, the probe user for user mode), adding `--base "$BASE"` before the subcommand in user mode:

```bash
"$PY" /tmp/sentinel-probe-2.0-check.pyz version --json
"$PY" /tmp/sentinel-probe-2.0-check.pyz --config "$CFG" check-config      # user mode: check-config --user
mkdir -p /tmp/sp-check && "$PY" /tmp/sentinel-probe-2.0-check.pyz --config "$CFG" collect --kind audit --dry-run --out /tmp/sp-check
```

  Expected: `version --json` prints one JSON object with `"version": "1.9.0"` and the host's Python as `"python"`; `check-config` exits 0 and prints `config ok` (any `warning:` lines are recorded, not fixed here); the dry run exits 0, prints `bundle written: /tmp/sp-check/<server>-audit-<stamp>.tar.gz (<n> bytes)`, and `tar tzf` of it lists `meta/probe.json` and `capabilities.json`. Also run `tar xzOf /tmp/sp-check/*.tar.gz capabilities.json | "$PY" -c "import json,sys; c=json.load(sys.stdin)['collectors']; print({k: v['status'] for k, v in c.items() if v['status'] not in ('ok', 'empty')})"` and record the result.

- [ ] **Step 4: Clean up** — `rm -rf /tmp/sentinel-probe-2.0-check.pyz /tmp/sp-check` on each host; check the installed probe still runs from its own path (`ls -l /opt/sentinel-probe/current` or the user-mode `current` link unchanged).

- [ ] **Step 5: Record** in the new runbook section: date, host, interpreter path and version, install mode, and the exact output of the three commands plus the non-ok capability dict. A host where any command fails is a stop: write the failure in the runbook, fix it in plan 01's code (with a test that reproduces it), rebuild, and repeat this task.

- [ ] **Step 6: Commit** — `git add docs/runbooks/redwood-staging-probe.md && git commit -m "runbook: probe 2.0 format check on redwood-staging, meridian, birch"`

---

## Self-review

**Spec coverage (design section / ruling → tasks):**
- §1, §2 D1 (one signed zipapp payload, updater format 1) → Tasks 4, 5, 17; D2 (legacy pasted, never imports new code, `HOOKS`) → Tasks 4 (`test_legacy_never_imports_the_package`), 6, 7, 8; D13 (registries, shared files ADD-only) → Tasks 11, 13, 19, 21, Global Constraints.
- §3 rules → Global Constraints; non-root dry-run → Tasks 12, 13, 23.
- §4.1 layout, zip rules, size, CI compileall, `probeload`, release tool as bytes → Tasks 3, 4, 5, 17; install.sh both paths (P1) → Task 16.
- §4.2 `kit` (Ctx, Part, decorators, `sh` prefixes, `run_collectors`, registry, budgets P9, `partial`) → Tasks 2, 6, 11, 12.
- §4.3 hooks and legacy edits (P2 left to plan 06, P3, P4, P6, P7) → Tasks 4 (PAYLOAD/STARTED_FROM), 6, 7, 8, 13, 14.
- §4.4 config keys, unknown keys reported not fatal, `site` on log rows → Tasks 8, 9, 13.
- §4.5 CLI `version`, `check-config`, `explain`, `doctor` → Tasks 14, 15.
- §4.6 state files → Task 10 (`runs.json` written by Task 13).
- §5 intro + §5.1 `meta/` members, caps, `meta/probe.json` → Tasks 6, 13, 19, 20, 21.
- §6.1 feature word `meta`, `COMMANDS_MAX`, status key `mode` → Tasks 13, 18.
- §8.2 + S8 `meta.py` registry, per-handler commit/rollback, `meta_errors` → Tasks 19, 20; Settings → Probe → Task 22.
- §16 row 01 (baseline, manual host check) → Tasks 1, 24 (P11). §17 tests (hostile ingest 21, role 22, 1.9 compat 16 + 23, budget 12 + 13, explain literal 15, size 4, Python 3.9 5). §19 → Tasks 5, 24.

**Placeholder scan:** no "TBD", no "handle edge cases", no "similar to Task N"; every step has the code, the command and the expected result. Line numbers are hints at commit 3efb823; every edit is anchored to a name.

**Names consumed by plans 02–08 and 10:** plans 02, 08, 10 consume nothing. Every plan-01 name listed in the "Consumes" tables of plans 03, 04, 05, 06, 07 is in "Produces for later plans" with the same name and signature: `kit.{Refused, Ctx, Part, collector, beat_part, read_kind, action_kind, sh, left, run_part, run_collectors, registry, is_on, make_ctx, probe_mode, action_lookup, data, RE_NAME, CMD_TRIAL}`; `HOOKS` keys `collect, pre_upload, upload_failed, poll_answer, poll_main, action, status, cli_args, cli, cli_late, config`; `legacy.LAST_POLL`, `build_bundle(..., mode=)`, `PREFIXES`, `CAP_STATUSES`, poll `reads` key, `poll_now` reads rule, tolerant `unlink`; `config2.{KEYS, value, check, problems}`; `cli2.{cli_args, cli_late}`; `statefiles.{NAMES, read_json, write_json, record_run, update_last_run, outbox_size}`; `probe_self.status`, part `probe-self`; `probeload.load(hooks=)`; `meta.{Member, register, caps, cap_for, receive, load_json, s, i, lst, name}`, kv `meta_errors:<slug>`, `metaparts.py`; `metaprobe.{view}` with `recipes`, `protected_containers`, `log_sources`; `servers.{PROBE_FEATURES, COMMANDS_MAX, STATUS_KEYS}`. Nothing renamed.

**Type consistency:** `state` is a directory (`Path` in legacy, `str` in `Ctx.state`); `LAST_POLL` is one dict object; `live.poll_end(result: dict)` is plan 04's; `meta.receive` returns `dict[str, str]` and never raises; `metaprobe.view` returns `None` for a 1.9 probe.

**Review focus:** each item names the task and the test that pins it.

**Proportion:** 24 tasks. The plan is longer than the brief's 1600-line target because each task repeats its signatures and carries full test code (the brief's self-contained rule); no task duplicates another.
