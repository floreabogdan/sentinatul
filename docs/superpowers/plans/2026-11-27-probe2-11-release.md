# Probe 2.0 — plan 11: documentation, version 2.0.0, end-to-end gates, release and rollout

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship probe 2.0.0 as one signed release (seq 9): docs that say what Sentinel and the probe now do, `PROBE_VERSION = "2.0.0"`, one end-to-end test that runs the real zipapp against a test Sentinel, the 1.9 compatibility gate, a canary report command, and a runbook that takes Alix from "Sentinel deployed" to "2.0 on redwood-staging, meridian, birch and a plain-user account" with a rollback for every step.

**Architecture:** Plans 01–10 built every feature behind feature words while `PROBE_VERSION` stayed `1.9.0`. This plan changes no feature. It bumps the version and the tests that pin it, writes the `## 2.0.0` changelog section the release tool demands, adds the gates of design §17 as tests (`tests/test_probe2_e2e.py`, `tests/test_probe2_compat.py`, `tests/test_release_2_0.py`, `tests/test_docs_2_0.py`), adds one small measurement the canary needs (the previous beat's duration rides in the beat body), a read-only report `python -m sentinel canary`, and the runbook section that orders the manual steps. Every step that needs the signing key, SSH to a client server or a root-owned `config.json` is a **MANUAL (Alix)** step with exact commands; the implementer never signs and never connects to production.

**Tech Stack:** Python 3.12 server (FastAPI, SQLite, Jinja2, pytest); probe Python 3.9 stdlib only, shipped as the zipapp `probe/sentinel-probe.py`; `tools/probe_release.py` (stdlib + openssl + git); POSIX sh `deploy/deploy.sh`. No new dependency.

**Spec:** `docs/superpowers/specs/2026-11-27-probe-2.0-design.md` §1, §3, §4, §16 (row 11), §17, §18, §19; rulings `.superpowers/sdd/2026-11-27-probe2/check-decisions.md` (P1, P5, P10, P11, S5 win over the design); `.superpowers/sdd/2026-11-27-probe2/check-probe.md` B3, B5, section C.

### Consumes from earlier plans

| Name | Defining plan | Design § |
|---|---|---|
| `tests/probeload.py` `ROOT`, `PROBE`, `load(payload: Path = PROBE, name: str \| None = None, hooks: bool = True)` (legacy module; `.v2` dict of 2.0 modules), `members` | 01 | 4.1 |
| `kit.sh(argv, *, timeout, limit=4 << 20, stdin=None, env=None, user=None, cwd=None) -> tuple[int, bytes, str]`, `kit.registry() -> {"collectors","beat","reads","actions"}`, `kit.make_ctx(kind, cfg, staging, state, mode, legacy) -> Ctx`, `kit.probe_mode(legacy)`, `kit.BUDGET_TRIAL = 45.0` | 01 | 4.2 |
| `config2.KEYS` (12 keys), `config2.check(cfg, user_mode)`, `config2.problems(cfg)`, `config2.value(cfg, key, root)` | 01 | 4.4 |
| CLI `version [--json]`, `--config F check-config [--user]` (exit 0 + `config ok` / exit 2), `explain [--json]`, `doctor`; `explain.LEGACY_EXPLAIN`, `explain.parts(cfg, root)` | 01 | 4.5 |
| `statefiles.read_json(state, name, default)`, `statefiles.write_json(state, name, data)` | 01 | 4.6 |
| `legacy.build_bundle(kind, cfg, out, state=None, mode="collect")`, `legacy.poll(cfg, state=None, agent=None, http=None, now=None, fetch=None, cfg_path=None) -> int` (`http(method, path, body, headers)` returns `(status, body)` or `(status, body, headers)`), `legacy._http(cfg, method, path, body=None, headers=None, limit=1 << 20, timeout=60) -> (status, bytes, headers)`, `legacy.PROBE_VERSION` (`probe/probe.py:62`) | 01 / 1.x | 4.3 |
| `tests/test_probe2_compat.py` (`OLD`, `_bundle`, `test_old_payload_upload_and_status`, `test_new_payload_upload_reports_parts`, `test_dry_run_as_plain_user_every_new_part`) | 01 | 17 |
| `sentinel/metaprobe.py` `view(conn, settings, server) -> dict \| None` | 01 | 5.1 |
| `tests/test_probe_api.py` fixture `api` (keys `tc`, `s`, `data`, `meridian`, `meridian_id`), `post(tc, token, raw)`, `db(api)` | 1.x / 01 | — |
| `tests/seed_rich.py` `rich_app(tmp_path, **kw) -> (app, settings, conn)`, `seed_rich(c, s) -> dict`, `ROLES = ("own", "mm", "dd", "vv")`; `tests/test_links_crawl.py` `crawl(tc, start=("/",), cap=CAP) -> dict[str, Page]`, `Page(status, url, html)`, `KNOWN == []`; `tests.roles_fixture.as_user` | 02 | 9.1 |
| `sentinel/projecthub.py` `ordered() -> list[Tab]`, `visible(hub) -> list[Tab]`, `Tab(id, label, icon, order, perm="", build=None, template="", badge=None)`; routes `/s/<slug>/project/{key}` and `/s/<slug>/project/{key}/{tab}` | 02 | 9.2 |
| Tables `projects`, `containers` (plan 03); `probe_beats(server_id, at, data)` newest 300 per server, `live._probe` keeps `version`, `seq`, `rss_kib`, `outbox`, `last` (plan 04) | 03, 04 | 8.1 |
| Probe `beat.body(cfg, state, root, now) -> dict`, `beat.step(cfg, state, result)`; state `beat.json` = `{"at", "tried", "cursor", "site_pos", "stats_pos"}`; route `POST /api/probe/v1/beat` (gzip JSON, answer `{"ok": true, "parts": {...}}`) | 04 | 6.3 |
| Event kinds `probe_silent`, `probe_back` (source `live`, only for servers advertising `beat`) | 04 | 8.3, S5 |
| `sentinel/reads.py` `request(conn, settings, server, kind, params, user, project_key="") -> str`, `get(conn, server_id, rid) -> dict \| None`; probe `reads.answer_all(cfg, state, items, root, now=None) -> int`; probe `tail.tail(ctx, params) -> dict` (rows `{"s", "m"}`); `legacy.LAST_POLL["reads"]` | 05 | 6.2 |
| `servers.probe_reads(server) -> tuple[str, ...]`; feature words `reads`, `again`, `beat`, `meta`, `dict` in `servers.PROBE_FEATURES` | 05, 04, 01, 09 | 6.1 |
| `actions2.run_kind(kind, agent, p, rid, req) -> tuple[bool, str]`; `servers.LEGACY_ACTION_KINDS`, `servers.CODE_KINDS`; `tests/test_actions_server.py` `probe1` fixture, `approve(c, s, aid)`, `on_probe(c, status=...)`, `STATUS2`, `FEATURES`; `tests/test_probe_actions.py` `NOW`, `FakeHttp`, `Runner`, `agent_for`, `cfg_for`, `item`; the `server_install.html` hint "Running a recipe and deploying a commit run code on this server…" | 06 | 7.1, 19 |
| `recipes.SUGGEST`, CLI `recipes` | 06 | 7.4 |
| `Settings.ai_url_small` (`SENTINEL_AI_URL_SMALL`), `Settings.ai_model_small` (`SENTINEL_AI_MODEL_SMALL`), `docs/ai-models.md` | 08 | 11 |
| `Settings.abusech_key` (`SENTINEL_ABUSECH_KEY`) | 09 | 12.1 |
| `SENTINEL_JIRA_URL` (server), `SENTINEL_API_TOKEN` + `SENTINEL_URL` (laptop agent); runbooks `docs/runbooks/monthly-links-agent.md`, `docs/runbooks/fix-orders-agent.md`; pages `/admin/links`, `/admin/tokens`, `/admin/fix-orders` | 10 | 15 |
| `tools/probe_release.py`: `read_releases(root)`, `changelog_section(root, version) -> str \| None`, `make_manifest(version, seq, payload, changelog, min_from_seq, needs_reinstall, now) -> bytes`, `_build(root) -> bytes`, `prepare(...)`, `sign(...)`; `probe/relsig.py` `MAX_PROBE = 2 << 20`, `MAX_CHANGELOG = 16384`, `parse_manifest(raw)` | 1.x | 16 |
| `sentinel/probeupdates.py` `CANARY_SLUG`, `canary_ok(conn, seq, now=None, canary=CANARY_SLUG)`, `rolled_back_anywhere(conn, seq)`, table `probe_updates(server_id, seq, state, recorded_at, …)` | 1.x | 16 |

### Produces for later plans

| Name | Where | Used by |
|---|---|---|
| `PROBE_VERSION = "2.0.0"`; `probe/CHANGELOG.md` section `## 2.0.0`; release seq 9 (signed by Alix) | `probe/probe.py:62`, `probe/CHANGELOG.md`, `probe/releases/9/` | every later probe release (2.0.1+) |
| Beat body key `probe.beat_seconds` (float 0..600, the previous beat's build+send time); `beat.json` key `"seconds"` | `probe/sentinel_probe/beat.py`, `sentinel/live.py` `_probe` | canary report, later Settings → Probe |
| `canary.gates(conn, settings, server, seq, *, hours=48, now=None) -> dict`, `canary.text(report) -> str`, `canary.LIMIT_RSS_KIB = 262144`, `canary.LIMIT_BEAT_SECONDS = 25.0`; CLI `python -m sentinel canary SLUG --seq N [--hours H]` (exit 0 all gates pass, 1 otherwise) | `sentinel/canary.py`, `sentinel/__main__.py` | runbook, every later probe release |
| `tests/test_probe2_e2e.py` helpers `Bridge(tc, token)` (an `http` callable for `legacy.poll` and a drop-in for `legacy._http`), `fake_docker(calls)` (a `kit.sh` stand-in) | tests | later end-to-end tests |
| Runbook section `## 8. Probe 2.0 rollout` (after plan 01's `## 7. Probe 2.0 format check (plan 01)`) in `docs/runbooks/redwood-staging-probe.md` (deploy order, release, canary, fleet, config rollout, rollback, acceptance A–M) | docs | every later probe release |

## Global Constraints

- Probe: Python 3.9 stdlib only; runs as root and as a plain user; a feature a plain user cannot do notes capability `needs-root`, never an error (§3.1).
- Probe never downloads or installs, never follows a symlink out of a tree, never runs project code as root (§3.2). Every command is a fixed argv declared by its part and run through `kit.sh`; no shell (§3.3).
- Everything `build_bundle` calls runs in updater selftest and `--dry-run` as non-root and never raises; budget overrun = `partial` (§3.4, P9).
- Sentinel treats every bundle and beat value as hostile (§3.5): the new beat key is read through the same clamp helpers as `rss_kib`.
- CSP `script-src 'self'; style-src 'self'`: no inline `<script>`, no `style=""`, no `on*=` (`tests/test_style.py`); pages work without JS (§3.6).
- Form POSTs carry `csrf` + `check_csrf`; state changes write `audit` (§3.7). This plan adds no form.
- Tests first; `.venv/bin/python -m pytest -q -p no:cacheprovider` passes after every task, except the five sandbox failures recorded in plan 01 Task 1 (`tests/test_probe.py::test_installer_in_container`, `tests/test_probe_actions.py::test_update_ownership_rule`, `tests/test_probe_actions.py::test_compose_identity`, `tests/test_probe_actions.py::test_compose_include_and_env_files`, `tests/test_probe_indicators.py::test_magento_db_untrusted_socket_refused`) when run in the sandbox (§3.11).
- After any probe source change run `.venv/bin/python probe/build.py`; `test_build_is_current` must pass; the zipapp stays ≤ `1_500_000` bytes (§4.1, §17).
- Old probes keep working against the new Sentinel: a 1.9 probe uploads, polls and updates unchanged; a new probe never talks to an older Sentinel — release 9 reaches servers only from a Sentinel that already runs all of plans 01–11 (§3 rule 12).
- ONE release, 2.0.0, seq 9; no intermediate 1.9.1 (§16, ruling P11 overrides check-probe B3).
- Shared files (`README.md`, `probe/README.md`, `docs/runbooks/redwood-staging-probe.md`, `sentinel/templates/server_install.html`, `sentinel/__main__.py`, `tests/test_probe2_compat.py`) only get ADDED lines, except the version pins listed in Task 1 (among them `test_new_payload_upload_reports_parts` in `tests/test_probe2_compat.py`, whose `"1.9.0"` becomes `"2.0.0"`) and the one "Order:" sentence added in Task 13.
- Where a plan differs from the design, the docs follow the plan (cross-review.md E): the MySQL client runs with `--batch` and without `--raw` (plan 05 Task 18; design §14 :1386 says `--raw`); a vhost's `proxy_pass` is a list (plan 03; design :349 shows a string); permissions `logs`, `datastore` (plan 05) and `fix_order` (plan 10).
- English only, plain words (D14). Docs never contain a token, a key, a password or a client host address beyond what `README.md` already names.
- The implementer never runs `tools/probe_release.py sign`, never needs `~/.ssh/sentinel/release-key.pem`, never opens SSH to redwood-staging, meridian, birch or a client account, never runs `deploy/deploy.sh`. Those steps are **MANUAL (Alix)**.
- One commit per task. Do not push.

## Review Focus

1. **The real zipapp, not the source tree, is what talks to Sentinel** — a test that imports `probe/probe.py` passes while the committed `probe/sentinel-probe.py` is stale or missing a module. Expected: the end-to-end test loads `probeload.PROBE` (the built zipapp) and Task 8 first asserts `zipfile.is_zipfile(probeload.PROBE)` and that `"sentinel_probe/beat.py"` is a member. Test `test_e2e_uses_the_built_zipapp` in Task 8.
2. **A 1.9 probe meets a Sentinel that has release 9** — Sentinel must offer seq 9 in `X-Probe-Release` only by the existing manual/canary rules, and the 1.9 poll body and reply shape must stay `{"items": [...]}` without `X-Probe-Again`. Test `test_old_payload_polls_against_new_sentinel` in Task 11.
3. **A hostile or broken beat value for the new key** (`"beat_seconds": "NaN"`, `-1`, `1e309`, a list) — expected: stored as `None`, the beat still `200`, the canary report treats `None` as "not measured", never as a pass. Test `test_beat_seconds_clamped` in Task 6 and `test_canary_unmeasured_is_not_a_pass` in Task 7.
4. **A changelog section the manifest refuses** (over 16384 characters, a tab, a bidi mark, a Markdown table) — `prepare` would stop on Alix's laptop. Expected: caught in the repo. Test `test_changelog_2_0_0_fits_the_manifest` in Task 1 runs it through `make_manifest` + `relsig.parse_manifest`.
5. **An example `config.json` in the docs that the probe refuses** — Alix copies it to birch and `check-config` exits 2. Expected: every ```json block under the 2.0 section of `probe/README.md` passes `config2.check` in the mode it is labelled for. Test `test_readme_examples_pass_check_config` in Task 2.

---

## Tasks

1. Version 2.0.0, the tests that pin it, CHANGELOG `## 2.0.0`
2. `probe/README.md`: 2.0 config keys and two example `config.json`
3. `probe/README.md`: CLI, `explain`, what the probe reads and runs, recipes, data-store checks
4. `README.md`: what Sentinel does now, actions, reads, the two lifted rules, environment
5. Install page: plain words for `reads`, `run_recipe`, `deploy_commit`
6. Beat duration in the beat (`probe.beat_seconds`)
7. `sentinel/canary.py` and `python -m sentinel canary`
8. End-to-end 1: the zipapp builds a bundle with fake docker, uploads, beats
9. End-to-end 2: a `tail` read and a `stop_container` action through the real poll
10. End-to-end 3: every project tab for every role, crawler
11. Old probes: release 8 polls and uploads; the installed updater takes the zipapp
12. Release preconditions for 2.0.0 seq 9 (everything `prepare` and `sign` check, minus the key)
13. Runbook: deploy order, release, canary, fleet
14. Runbook: per-server config rollout, rollback, acceptance checklist A–M (with a page test)
15. Close-out: build, size, compile, full suite, version grep
16. MANUAL (Alix): deploy Sentinel first
17. MANUAL (Alix): prepare and sign 2.0.0 (seq 9), deploy the release
18. MANUAL (Alix): canary redwood-staging, 48 hours
19. MANUAL (Alix): meridian, then birch, then a plain-user account
20. MANUAL (Alix): per-server config rollout and final acceptance

---

### Task 1: Version 2.0.0, the tests that pin it, CHANGELOG `## 2.0.0`

**Files:**
- Modify: `probe/probe.py:62` (`PROBE_VERSION = "1.9.0"` → `"2.0.0"`), `probe/CHANGELOG.md` (new section inserted above `## 1.9.0`, line 7 at commit 3efb823), `probe/sentinel-probe.py` (rebuilt)
- Modify (version pins only): `tests/test_probe.py:71`; `tests/test_probe2_compat.py` (`test_new_payload_upload_reports_parts`, `v["version"] == "1.9.0"`); the plan 01 CLI test that asserts `version` prints `1.9.0`; the plan 04 beat test that asserts `doc["probe"]["version"] == "1.9.0"`; any other assertion found by Step 3
- Create: `tests/test_release_2_0.py`

**Interfaces:**
- Consumes: `tools/probe_release.py` `changelog_section`, `make_manifest`, `_relsig`; `probeload.load`, `probeload.PROBE`.
- Produces: `PROBE_VERSION = "2.0.0"`; the `## 2.0.0` text that goes into the signed manifest.

- [ ] **Step 1: Write the failing tests** in `tests/test_release_2_0.py`

```python
import datetime as dt
import json
import re
import subprocess
import sys
import unicodedata

from tests import probeload
from tests.test_probe_release_tool import _load_tool

ROOT = probeload.ROOT
tool = _load_tool()                               # tools/probe_release.py, loaded the way its own tests load it
WORDS = ("zipapp", "heartbeat", "tail", "datastore", "recipe", "deploy_commit", "run_recipe",
         "explain", "doctor", "plain user", "outbox", "dictionary")


def test_probe_is_2_0_0():
    assert probeload.load(name="sp_v200").PROBE_VERSION == "2.0.0"
    r = subprocess.run([sys.executable, str(probeload.PROBE), "version", "--json"],
                       capture_output=True, text=True, timeout=60)
    v = json.loads(r.stdout)
    assert r.returncode == 0 and v["version"] == "2.0.0"
    assert {"meta", "beat", "reads", "again", "dict"} <= set(v["features"])


def test_changelog_2_0_0_is_first():
    heads = re.findall(r"^## (\S+)", (ROOT / "probe" / "CHANGELOG.md").read_text(), re.M)
    assert heads[:2] == ["2.0.0", "1.9.0"]


def test_changelog_2_0_0_fits_the_manifest():
    text = tool.changelog_section(ROOT, "2.0.0")
    assert text and len(text) <= 16384
    assert not [ch for ch in text if ch != "\n" and unicodedata.category(ch) in ("Cc", "Cf")]
    assert "|" not in text and "```" not in text and "**" not in text      # plain sentences, no markup
    rs = tool._relsig(ROOT)
    raw = tool.make_manifest("2.0.0", 9, probeload.PROBE.read_bytes(), text, 1, False, dt.datetime(2026, 12, 1))
    m = rs.parse_manifest(raw)
    assert (m["version"], m["seq"], m["changelog"], m["needs_reinstall"]) == ("2.0.0", 9, text, False)
    assert [w for w in WORDS if w not in text] == []
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_release_2_0.py`
  Expected: 3 FAIL (`'1.9.0' == '2.0.0'`, `['1.9.0', '1.8.0']`, `changelog_section` returns `None`).

- [ ] **Step 3: Find every pin.** Run `grep -rn '1\.9\.0' tests/ | grep -v 'probe/releases'` and sort each hit:
  - an assertion about what the CURRENT payload or source says (`probe.PROBE_VERSION == "1.9.0"`, `version` output, `meta/probe.json` `version`, beat body `probe.version`, `metaprobe.view(...)["version"]`) → change the literal to `"2.0.0"`;
  - a fixture that imitates an OLD 1.9 probe (`V19 = {"version": "1.9.0", …}`, `old = {"version": "1.9.0", "commands": [...]}`, `{"probe_version": "1.9.0", "files": []}` given to `meta.receive`, `tests/test_probe_releases.py:436`, `tests/test_probe_release_tool.py` fake trees, `make_manifest("1.9.0", …)` in plan 01's release-tool test) → unchanged.
  When unsure: if the value is compared with something the 2.0 payload produced, it is the first kind.

- [ ] **Step 4: Implement.** `probe/probe.py:62` → `PROBE_VERSION = "2.0.0"`. Insert into `probe/CHANGELOG.md` directly above `## 1.9.0` (keep one blank line before it), this exact text:

```markdown
## 2.0.0

- The probe is now one zipapp file with the same name, sentinel-probe.py, signed like every release. The installed updater takes it as it took every 1.x release: no reinstall, the same selftest, the same rollback within one hour.
- New collectors describe each project (from the project roots, docker compose labels, web server vhosts and mounts, and marker files), its containers and how they connect, its documentation files (cut at 48 KB, secrets masked) and its git state. git runs as the owner of the directory, never as root, never fetches.
- A heartbeat every 4 minutes from the poll timer carries CPU and memory per container, docker events, a check of each site (at most 60, 5 seconds each) and the probe's own memory, so Sentinel can tell a silent probe from a quiet server. A plain user sends no heartbeat unless config.json says "beat": true.
- Reads: Sentinel can ask for the last lines of one container log (tail), a fresh audit or inventory (collect) and data-store checks (datastore), each only when the key is listed in "reads" in config.json on the server. Log lines are masked before they leave the server. A plain user answers only collect, within 5 minutes.
- Data-store checks run fixed read-only queries from a catalogue shipped with the probe against MySQL or MariaDB and Redis, with the application's own account. Running the database's own client inside its container needs "datastore": {"exec": true}.
- Nine new actions, each approved in Sentinel with a 2FA code and each enabled only when it is listed in "actions" in config.json: stop and start a container, stop and start a project, roll back a container to its previous image, isolate a container from its networks and reconnect it, run a recipe and deploy a commit. run_recipe runs an argv list typed by the admin in config.json; Sentinel only names the recipe. deploy_commit fetches and fast-forwards a git checkout as its owner and can run one recipe after it. Containers listed in "protected_containers" are never stopped or isolated.
- Failed uploads wait in state/outbox and are sent again after 5 minutes; an inventory whose files did not change is sent as a short note instead of the whole bundle.
- A dictionary of attack paths from Sentinel is kept in state/dict.json and matched against the access logs on the server; only the counts of hits are sent.
- New commands: version --json, check-config, explain (every path the probe reads and every command it runs, and whether each is on), doctor (config problems, missing tools, run times, outbox size, last errors) and recipes (configured and suggested recipes per project type).
- New optional config.json keys: reads, beat, sites, project_depth, docs, git, errors, error_logs, datastore, recipes, protected_containers and dict. An unknown key is reported by doctor and on the Probe page, it never stops the probe.
```

  Then `.venv/bin/python probe/build.py` and change the pins found in Step 3.

- [ ] **Step 5: Run** `.venv/bin/python probe/build.py --check && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_release_2_0.py tests/test_probe.py tests/test_probe2_compat.py`
  Expected: PASS (as root, `test_dry_run_as_plain_user_every_new_part` is skipped; in the sandbox only `test_installer_in_container` may fail). Then the whole suite: no new failure.

- [ ] **Step 6: Commit**

```bash
git add probe/probe.py probe/sentinel-probe.py probe/CHANGELOG.md tests/
git commit -m "probe: version 2.0.0 and its changelog section"
```

---

### Task 2: `probe/README.md`: 2.0 config keys and two example `config.json`

**Files:**
- Modify: `probe/README.md` (ADD a section `## Probe 2.0 (2.0.0)` between the paragraph that ends "…config parsing is linear (lines over 4 KB are skipped)." and `## Plain-user mode (1.4.0)`, line 49 at commit 3efb823)
- Create: `tests/test_docs_2_0.py`

**Interfaces:**
- Consumes: `config2.KEYS`, `config2.unknown_keys(cfg)`; CLI `--config F check-config [--user]`.
- Produces: helpers in `tests/test_docs_2_0.py`: `section(path: Path, head: str) -> str` (from `head` to the next line starting `## `), `json_blocks(text: str) -> list[tuple[str, str]]` (pairs `(mode, raw)` of every block written as `<!-- example: root -->` or `<!-- example: user -->` followed by a ```json fence). Tasks 3, 4, 13 and 14 add tests to this file.

- [ ] **Step 1: Write the failing tests** in `tests/test_docs_2_0.py`

```python
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from tests import probeload

ROOT = probeload.ROOT
PROBE_README = ROOT / "probe" / "README.md"
HEAD = "## Probe 2.0 (2.0.0)"


def section(path: Path, head: str) -> str:
    text = path.read_text()
    start = text.index(head)
    end = text.find("\n## ", start + len(head))
    return text[start:] if end < 0 else text[start:end]


def json_blocks(text: str) -> list[tuple[str, str]]:
    return re.findall(r"<!-- example: (root|user) -->\n```json\n(.*?)\n```", text, re.S)


def test_readme_names_every_config_key():
    sec = section(PROBE_README, HEAD)
    keys = probeload.load(name="sp_docs_keys").v2["config2"].KEYS
    assert [k for k in keys if f"`{k}`" not in sec] == []


def test_readme_examples_pass_check_config(tmp_path):
    blocks = json_blocks(section(PROBE_README, HEAD))
    assert sorted(mode for mode, _ in blocks) == ["root", "user"]
    config2 = probeload.load(name="sp_docs_cfg").v2["config2"]
    for mode, raw in blocks:
        cfg = json.loads(raw)
        assert config2.unknown_keys(cfg) == [], mode
        d = tmp_path / mode
        d.mkdir(mode=0o700)
        path = d / "config.json"
        path.write_text(raw)
        os.chmod(path, 0o600)
        argv = [sys.executable, str(probeload.PROBE), "--config", str(path), "check-config"]
        r = subprocess.run(argv + (["--user"] if mode == "user" else []), capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and "config ok" in r.stdout, (mode, r.stdout, r.stderr)


def test_user_example_never_acts():
    [(_, raw)] = [b for b in json_blocks(section(PROBE_README, HEAD)) if b[0] == "user"]
    cfg = json.loads(raw)
    assert cfg.get("actions", []) == [] and "recipes" not in cfg and set(cfg.get("reads", [])) <= {"collect"}
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_docs_2_0.py`
  Expected: FAIL with `ValueError: substring not found` (no section yet).

- [ ] **Step 3: Write the section.** Under `## Probe 2.0 (2.0.0)` one paragraph: 2.0 is one zipapp file with the old name; it updates itself from 1.9 through the installed updater (no reinstall); every new key is optional and off or safe by default; `config.json` stays root's (0600) and Sentinel never writes `recipes` into it. Then `### Config keys (2.0)`: a table with columns key, default, what it allows, one row per key of `config2.KEYS`, values from design §4.4:

| key | default | what it allows |
|---|---|---|
| `reads` | `[]` | which reads Sentinel may ask for: any of `"tail"`, `"datastore"`, `"collect"`; a plain user only `"collect"` |
| `beat` | `true` as root, `false` as a plain user | the heartbeat every 4 minutes from the poll timer |
| `sites` | `{"enabled": true, "max": 60, "timeout": 5}` | the site check of the heartbeat |
| `project_depth` | `3` (at most `4`) | how deep under a project root the marker files are looked for |
| `docs` | `true` | README and similar files of each project, cut at 48 KB, secrets masked |
| `git` | `true` | git facts per project (as the directory owner, never as root, never fetches) |
| `errors` | `true` | error signatures from the projects' own logs |
| `error_logs` | `[]` | at most 16 more log files to read errors from |
| `datastore` | `{"exec": false, "projects": []}` | data-store checks for the listed projects (`"*"` = all); `exec: true` lets the probe run the database image's own `mysql`/`mariadb` client inside that container |
| `recipes` | `[]` | at most 32 named argv lists that the action `run_recipe` may run |
| `protected_containers` | `[]` | container name globs no action may stop, isolate or roll back |
| `dict` | `true` | keep Sentinel's dictionary of attack paths and count hits in the access logs |

  Then `### Example: full root install` with the marker line `<!-- example: root -->` directly above a ```json block holding every 1.x key of `probe/config.example.json` plus: `"actions": ["restart_container", "update_container", "stop_container", "start_container", "stop_project", "start_project", "rollback_container", "isolate_container", "reconnect_container", "run_recipe"]`, `"reads": ["tail", "datastore", "collect"]`, `"beat": true`, `"sites": {"enabled": true, "max": 60, "timeout": 5}`, `"project_depth": 3`, `"docs": true`, `"git": true`, `"errors": true`, `"error_logs": ["/var/www/shop/var/log/exception.log"]`, `"datastore": {"exec": false, "projects": ["shop"]}`, `"recipes": [{"name": "cache-flush", "label": "Flush the Magento cache", "project": "shop", "argv": ["docker", "exec", "shop-php", "bin/magento", "cache:flush"], "user": "root", "timeout": 120}]`, `"protected_containers": ["*-db", "nginx-proxy"]`, `"dict": true`, `"token": "sp_REPLACE_WITH_THE_KEY_FROM_SENTINEL"`. One sentence under it: `deploy_commit` is left out on purpose; add it to `actions` only on a server where Alix wants Sentinel to deploy.
  Then `### Example: plain-user install` with `<!-- example: user -->` and a ```json block: `server`, `url`, `token` as above, `"project_roots": ["/home/shop/public_html"]`, `"docker": false`, `"actions": []`, `"ban": "none"`, `"updates": "manual"`, `"reads": ["collect"]`, `"beat": true`, `"sites": {"enabled": true, "max": 10, "timeout": 5}`, `"dict": true`. One sentence: the crontab of a plain user polls every 5 minutes, so a `collect` read is answered within 5 minutes; actions, recipes, `tail` and `datastore` need root.
  If `check-config` refuses an example, change the example to what the checker accepts, never the checker.

- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_docs_2_0.py`
  Expected: 3 passed.

- [ ] **Step 5: Commit**

```bash
git add probe/README.md tests/test_docs_2_0.py
git commit -m "docs(probe): 2.0 config keys and two checked config.json examples"
```

---

### Task 3: `probe/README.md`: CLI, `explain`, what the probe reads and runs, recipes, data-store checks

**Files:**
- Modify: `probe/README.md` (ADD subsections at the end of `## Probe 2.0 (2.0.0)`, after the plain-user example of Task 2)
- Test: `tests/test_docs_2_0.py` (ADD tests)

**Interfaces:**
- Consumes: `section`, `HEAD`, `PROBE_README` (Task 2); `kit.registry()`; CLI `explain --json`; `recipes.SUGGEST`.
- Produces: nothing new.

- [ ] **Step 1: Write the failing tests** (ADD to `tests/test_docs_2_0.py`)

```python
COMMANDS = ("version --json", "check-config", "check-config --user", " explain", "explain --json", " doctor",
            " recipes", "collect --kind audit --dry-run")


def test_readme_lists_the_commands():
    sec = section(PROBE_README, HEAD)
    assert [c for c in COMMANDS if c not in sec] == []


def test_readme_names_every_part():
    sec = section(PROBE_README, HEAD)
    reg = probeload.load(name="sp_docs_parts").v2["kit"].registry()
    names = sorted({name for group in reg.values() for name in group})
    assert [n for n in names if f"`{n}`" not in sec] == []


def test_readme_recipe_suggestions_and_exec_rule():
    sec = section(PROBE_README, HEAD)
    sug = probeload.load(name="sp_docs_sug").v2["recipes"].SUGGEST
    assert [r["name"] for rows in sug.values() for r in rows if f"`{r['name']}`" not in sec] == []
    assert '"exec": true' in sec and "MYSQL_PWD" in sec
    assert "--batch" in sec and "without `--raw`" in sec          # plan 05 Task 18, not design §14 :1386
```

  (If `recipes.SUGGEST` is shaped `{kind: [ {"name": …}, … ]}` this runs as written; plan 06 Task 2 defines it that way. If its rows are tuples, read the name from the first item.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_docs_2_0.py -k "commands or every_part or exec_rule"`
  Expected: 3 FAIL (missing words).

- [ ] **Step 3: Write the subsections.**
  - `### Commands (2.0)`: an indented block with these lines, each followed by one plain sentence of what it prints and its exit code:

```
    P=/opt/sentinel-probe; PY=$P/python3; SP=$P/current/sentinel-probe.py
    $PY $SP version --json                              # {"version": "2.0.0", "seq": 9, "features": [...], "python": "3.x"}
    $PY $SP --config $P/config.json check-config        # "config ok", exit 0; problems one per line, exit 2
    $PY $SP --config ~/.sentinel-probe/config.json check-config --user
    $PY $SP --config $P/config.json explain             # what each part reads and runs, and whether it is on
    $PY $SP --config $P/config.json explain --json
    $PY $SP --config $P/config.json doctor              # config problems, unknown keys, missing tools, run times, outbox, last errors
    $PY $SP --config $P/config.json recipes             # recipes in config.json and suggested ones per project type (JSON)
    $PY $SP --config $P/config.json collect --kind audit --dry-run --out /tmp/sp-check
```

  - `### What the probe reads and runs (explain)`: one sentence that `explain` is the authority and this table is a copy at 2.0.0. Produce the table by running `.venv/bin/python probe/sentinel-probe.py --config tests/fixtures/probe/config.json explain --json` and writing one row per part: part name in backticks, group (`collector`, `beat`, `read`, `action`), the paths it reads, the argv prefixes it runs, the config key that turns it on (or "always"). Below the table, the `LEGACY_EXPLAIN` paragraph from `explain.LEGACY_EXPLAIN` in plain words (what 1.x collectors read).
  - `### Recipes`: rules from design §7.4 — name `^[a-z0-9][a-z0-9-]{0,39}$`, label at most 80 characters, project `""` or a project name, argv 1 to 32 strings of at most 300 characters, `argv[0]` an absolute path or `docker` or `systemctl`, `user` root or an existing account, `timeout` 10 to 1800 seconds; a recipe runs in the poll unit's sandbox (`MemoryMax=256M`, `/usr` and `/etc` read-only); Sentinel only names a recipe, it never sends an argv; the suggestions (each name in backticks) for `magento2`: `cache-flush`, `maintenance-on`, `maintenance-off`; for `laravel`: `cache-clear`, `down`, `up`; `run_recipe` and `deploy_commit` are code execution for whoever controls Sentinel, so they stay off until listed in `actions`.
  - `### Data-store checks`: two sentences pointing to `## Reads and data-store checks (2.0)` (plan 05) for the catalogue, then the rule lifted by D8 in plain words: with `"datastore": {"exec": true}` the probe may run the database image's own `mysql` or `mariadb` client inside that database container and nothing else inside any container; the password goes in as `MYSQL_PWD` for at most 10 seconds and is visible to root in `/proc/<pid>/environ` during that time (design §19); without `exec` only a client on the host and a TCP or socket connection are used. The client runs with `--batch` and without `--raw`, so a tab or newline inside a value arrives escaped and never forges a column (this follows plan 05 Task 18; design §14 still says `--raw`, the plan wins). Every query is one read-only `SELECT` from the shipped catalogue, run with the application's own database account.

- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_docs_2_0.py`
  Expected: 6 passed.

- [ ] **Step 5: Commit**

```bash
git add probe/README.md tests/test_docs_2_0.py
git commit -m "docs(probe): 2.0 commands, explain table, recipes, data-store exec rule"
```

---

### Task 4: `README.md`: what Sentinel does now, actions, reads, the two lifted rules, new env vars

**Files:**
- Modify: `README.md` (ADD one section `## Probe 2.0 and the project pages` directly above `## CLI`, line 220 at commit 3efb823; existing lines stay, including the plan 06 action line and the plan 08 AI env rows)
- Test: `tests/test_docs_2_0.py` (ADD tests)

**Interfaces:**
- Consumes: `section` (Task 2); `projecthub.ordered() -> list[Tab]` with `Tab.label` (plan 02); `actions2` kind names (plan 06); env names `SENTINEL_AI_URL_SMALL`, `SENTINEL_AI_MODEL_SMALL` (plan 08), `SENTINEL_ABUSECH_KEY` (plan 09), `SENTINEL_JIRA_URL`, `SENTINEL_API_TOKEN`, `SENTINEL_URL` (plan 10).
- Produces: `README = ROOT / "README.md"`, `MAIN_HEAD = "## Probe 2.0 and the project pages"`, `NEW_KINDS` in `tests/test_docs_2_0.py` (Task 14 uses `NEW_KINDS`).

- [ ] **Step 1: Write the failing tests** (ADD to `tests/test_docs_2_0.py`)

```python
README = ROOT / "README.md"
MAIN_HEAD = "## Probe 2.0 and the project pages"
NEW_KINDS = ("stop_container", "start_container", "stop_project", "start_project", "rollback_container",
             "isolate_container", "reconnect_container", "run_recipe", "deploy_commit")
ENV = ("SENTINEL_AI_URL_SMALL", "SENTINEL_AI_MODEL_SMALL", "SENTINEL_ABUSECH_KEY", "SENTINEL_JIRA_URL",
       "SENTINEL_API_TOKEN")
PAGES = ("/s/<slug>/discovery", "/s/<slug>/traffic", "/admin/intel", "/admin/links", "/admin/tokens",
         "/admin/fix-orders")


def test_main_readme_lists_tabs_pages_actions_reads():
    from sentinel import projecthub
    import sentinel.routes.project  # noqa: F401  registers the tabs (plan 02 `# ---- project tabs ----`)
    sec = section(README, MAIN_HEAD)
    assert len(projecthub.ordered()) >= 8
    assert [t.label for t in projecthub.ordered() if t.label not in sec] == []
    assert [p for p in PAGES if p not in sec] == []
    assert [k for k in NEW_KINDS if f"`{k}`" not in sec] == []
    assert [r for r in ("`tail`", "`datastore`", "`collect`") if r not in sec] == []


def test_main_readme_names_the_two_lifted_rules():
    sec = section(README, MAIN_HEAD)
    assert "sentinel/remotelogs.py" in sec and "`logs` permission" in sec
    assert '"datastore": {"exec": true}' in sec and "inside a container" in sec


def test_main_readme_lists_new_env():
    sec = section(README, MAIN_HEAD)
    assert [e for e in ENV if f"`{e}`" not in sec] == []
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_docs_2_0.py -k main_readme`
  Expected: 3 FAIL (`ValueError: substring not found`).

- [ ] **Step 3: Write the section** in plain words, in this order:
  - `### What Sentinel shows now`: one line per capability A–M of design §1 with the page it lives on (projects found four ways and the Discovery page `/s/<slug>/discovery`; the project page `/s/<slug>/project/<key>` and its tabs, naming every tab label from `projecthub.ordered()`; the live strip; the Logs tab; the Config, Data, Reports and Traffic tabs; `/s/<slug>/traffic`; `/admin/intel`; `/admin/links`, `/admin/tokens`, `/admin/fix-orders`; Server → Settings → Probe; every name is a link).
  - `### Actions (2.0)`: the nine kinds in backticks, one sentence each, and the two conditions: an action runs only when it is listed in `actions` in config.json on the server AND enabled for the server in Sentinel; each is approved with a 2FA code. One paragraph: `run_recipe` and `deploy_commit` are code execution for whoever controls Sentinel; they stay off until the server's admin lists them; Sentinel names a recipe, the argv lives only in config.json.
  - `### Reads (2.0)`: `tail`, `datastore`, `collect`; no 2FA code, gated by role (`logs` and `datastore` permissions) and by the `reads` list in config.json; a read not answered in 120 seconds fails; a plain-user probe answers only `collect`, within 5 minutes.
  - `### Two rules that changed`: (1) the old rule in `sentinel/remotelogs.py` "no page shows raw lines" now has one exception: the Logs tab shows masked lines of one container to people who hold the `logs` permission on that project; nothing else shows lines. (2) The old rule "the probe runs nothing inside a container" now has one exception: with `"datastore": {"exec": true}` in config.json the probe runs the database image's own `mysql` or `mariadb` client inside that database container for the data-store checks.
  - `### New environment variables`: a table name, where it is read, default: `SENTINEL_AI_URL_SMALL` (Sentinel, empty = the small jobs use the big model), `SENTINEL_AI_MODEL_SMALL` (Sentinel), `SENTINEL_ABUSECH_KEY` (Sentinel, abuse.ch feeds; empty = those feeds are skipped), `SENTINEL_JIRA_URL` (Sentinel, Jira links), `SENTINEL_API_TOKEN` and `SENTINEL_URL` (Alix's laptop, the links and fix-order agents in `docs/runbooks/monthly-links-agent.md` and `docs/runbooks/fix-orders-agent.md`). If plan 08 or 10 already added a row for one of these names elsewhere in README.md, keep it and repeat the name here.
  - `### Rolling out 2.0`: one line pointing to section 8 ("Probe 2.0 rollout") of `docs/runbooks/redwood-staging-probe.md`.

- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_docs_2_0.py`
  Expected: 9 passed.

- [ ] **Step 5: Commit**

```bash
git add README.md tests/test_docs_2_0.py
git commit -m "docs: README section for probe 2.0, project pages, actions, reads and env"
```

---

### Task 5: Install page: what `reads`, `run_recipe` and `deploy_commit` allow, in plain words

**Files:**
- Create: `sentinel/templates/_probe_allows.html`
- Modify: `sentinel/templates/server_install.html` (ADD `{% if not local %}{% include "_probe_allows.html" %}{% endif %}` between the `{% endif %}` that closes the install `<section>` (line 57 at commit 3efb823) and `{% if first %}`; the plan 06 hint line stays where plan 06 put it)
- Test: `tests/test_install_allows.py`

**Interfaces:**
- Consumes: install screen fixture pattern of `tests/test_probe_install_tar.py:163` (`https_app`, `with_release`, `as_user`, `post`).
- Produces: `ALLOWS` (tuple of the three exact sentences) in `tests/test_install_allows.py`; Task 14 checks the same sentences appear in the runbook.

- [ ] **Step 1: Write the failing test** `tests/test_install_allows.py`

```python
import html

from tests.roles_fixture import as_user
from tests.test_probe_install_tar import https_app, post, with_release

ALLOWS = (
    "A read listed in \"reads\" lets Sentinel ask this server for the last lines of a container log, "
    "a fresh audit or inventory, or the data-store checks, without a 2FA code, to people whose role allows it.",
    "run_recipe runs a command that the server's admin wrote in config.json; whoever controls Sentinel "
    "can start it, so list it in \"actions\" only if you trust Sentinel with that command.",
    "deploy_commit fetches a git checkout and moves it forward to a commit chosen in Sentinel, as the owner "
    "of the directory, and can run one recipe after it; this is code execution on this server for whoever "
    "controls Sentinel.",
)


def _page(tmp_path):
    app, s, c = https_app(tmp_path)
    with_release(s, c, 8)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="birch2", name="Redwood Birch", address="66.77.77.14",
             ssh_user="alix", ssh_port="35722", variant="full", ban="none")
    assert r.status_code == 200
    return html.unescape(r.text)


def test_install_page_says_what_each_allows(tmp_path):
    page = _page(tmp_path)
    assert [a for a in ALLOWS if a not in page] == []
    assert "All three stay off until they are listed in config.json on the server." in page


def test_install_page_allows_block_has_no_inline_style(tmp_path):
    from pathlib import Path
    tpl = Path("sentinel/templates/_probe_allows.html").read_text()
    assert "style=" not in tpl and "<script" not in tpl and " on" + "click" not in tpl
```

  (If `tests/test_probe_install_tar.py` names its helpers differently, import the ones its test at line 163 uses; the assertions stay.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_install_allows.py`
  Expected: FAIL (`FileNotFoundError` for the template, and the first test lists the three missing sentences).

- [ ] **Step 3: Create `sentinel/templates/_probe_allows.html`**: a `<section class="card sec-s">` with `<div class="card-h"><span class="tile sm">{{ ic('shield', 's') }}</span><h2>What config.json allows</h2></div>`, then a `<div class="adm-plain">` with three rows in the pattern of the "After install.sh" rows (`<div>{{ ic(...) }}<div>TITLE<span class="s">SENTENCE</span></div></div>`), titles `reads`, `run_recipe`, `deploy_commit`, sentences exactly `ALLOWS` (in the template the double quotes are written `&quot;` or plain `"`; the test unescapes), and a closing `<p class="small muted">All three stay off until they are listed in config.json on the server.</p>`. Use an icon already in `sentinel/static/v2/icons.svg` (check with `grep -o 'id="[a-z-]*"' sentinel/static/v2/icons.svg`; if `shield` is missing use `gear`). Add the include line to `server_install.html`.

- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_install_allows.py tests/test_probe_install_tar.py tests/test_style.py`
  Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add sentinel/templates/_probe_allows.html sentinel/templates/server_install.html tests/test_install_allows.py
git commit -m "install page: say in plain words what reads, run_recipe and deploy_commit allow"
```

---

### Task 6: The beat carries its own duration (`probe.beat_seconds`)

The canary gate "beat < 25 s" (design §17) has no number to read: plan 04 sends `rss_kib` but not how long a beat took. This task adds the smallest measurement: each beat sends the duration of the PREVIOUS successful beat (body build + send), kept in `beat.json`.

**Files:**
- Modify: `probe/sentinel_probe/beat.py` (`step` and `body`, plan 04 Task 19), `sentinel/live.py` (`_probe`, plan 04 Task 2), `probe/sentinel-probe.py` (rebuilt)
- Test: `tests/test_probe_beat.py` (ADD one test), `tests/test_live.py` (ADD one test)

**Interfaces:**
- Consumes: `beat.step`, `beat.body`, `live.poll_end`, fixture `B` and helper `ok(**kw)` of `tests/test_probe_beat.py`; `live.receive(conn, settings, server, raw, now=None)`, `live.last_beat(conn, server_id)`, `live._f(v, lo, hi)`; `tests/live_fixture.py` `live_db(tmp_path)`, `beat_body(**kw)`.
- Produces: beat body key `probe.beat_seconds` (float, 3 decimals, or `null` on the first beat); `beat.json` key `"seconds"`; stored summary `probe.beat_seconds` = `live._f(v, 0, 600)` (None for anything else). `"beat.json"` is already in `statefiles.NAMES` (plan 01), so no new state file.

- [ ] **Step 1: Write the failing tests**

ADD to `tests/test_probe_beat.py`:

```python
def test_beat_carries_previous_duration(B):
    P, v, sent, st = B
    v["live"].poll_end(ok())
    assert sent[0][1]["probe"].get("beat_seconds") is None          # first beat: nothing measured yet
    saved = v["statefiles"].read_json(st, "beat.json", {})
    assert isinstance(saved["seconds"], float) and 0 <= saved["seconds"] < 25
    v["statefiles"].write_json(st, "beat.json", dict(saved, at=saved["at"] - 300, tried=saved["tried"] - 300))
    v["live"].poll_end(ok())
    assert sent[1][1]["probe"]["beat_seconds"] == saved["seconds"]
```

ADD to `tests/test_live.py`:

```python
def test_beat_seconds_clamped(tmp_path):
    s, c, srv = live_db(tmp_path)
    for i, bad in enumerate(("NaN", -1, 1e309, float("nan"), [1], True, 601)):
        doc = beat_body(probe={"version": "2.0.0", "seq": 9, "rss_kib": 41200, "beat_seconds": bad})
        assert live.receive(c, s, srv, json.dumps(doc).encode(), now=AT + 300 * i)["ok"] is True
        assert live.last_beat(c, srv["id"])["probe"]["beat_seconds"] is None, bad
    doc = beat_body(probe={"version": "2.0.0", "seq": 9, "rss_kib": 41200, "beat_seconds": 3.25})
    live.receive(c, s, srv, json.dumps(doc).encode(), now=AT + 3000)
    assert live.last_beat(c, srv["id"])["probe"]["beat_seconds"] == 3.25
```

  (`AT` is the fixed epoch `tests/test_live.py` already uses; if it has none, add `AT = 1_800_000_000` at the top.)

- [ ] **Step 2: Run** `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_beat.py tests/test_live.py -k "duration or beat_seconds"`
  Expected: 2 FAIL (`KeyError: 'seconds'`; `KeyError: 'beat_seconds'`).

- [ ] **Step 3: Implement.**
  - `beat.step`: `t0 = time.monotonic()` before `body(...)`; on a 200 answer write `beat.json` with the keys plan 04 writes plus `"seconds": round(time.monotonic() - t0, 3)`; on any other answer keep the old `"seconds"` with the other old values.
  - `beat.body`: `probe["beat_seconds"] = saved.get("seconds")`, where `saved` is the `beat.json` dict `body` already reads for `ctx.share["beat_state"]`.
  - `live._probe`: `"beat_seconds": _f(v.get("beat_seconds"), 0, 600)` next to `rss_kib`. `_f` must refuse `bool`, NaN and infinities; if plan 04's `_f` lets NaN through (NaN fails every comparison, so a `lo <= v <= hi` check already refuses it; `math.isfinite` makes it explicit), add `math.isfinite(v)` to `_f`.
  - `.venv/bin/python probe/build.py`.

- [ ] **Step 4: Run** `.venv/bin/python probe/build.py --check && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_beat.py tests/test_live.py tests/test_live_route.py`
  Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/beat.py probe/sentinel-probe.py sentinel/live.py tests/test_probe_beat.py tests/test_live.py
git commit -m "beat: send the previous beat's duration (probe.beat_seconds)"
```

---

### Task 7: `sentinel/canary.py` and `python -m sentinel canary`

A read-only report of the four canary gates of design §17 for one server and one release, so Alix checks them with one command instead of reading four pages.

**Files:**
- Create: `sentinel/canary.py`, `tests/test_canary.py`
- Modify: `sentinel/__main__.py` (ADD a subparser `canary` after the `parity` subparser near line 228 at commit 3efb823, and its dispatch after the `parity` dispatch near line 325)

**Interfaces:**
- Consumes: tables `probe_updates(server_id, seq, state, reason, at, recorded_at)`, `events(ts, source, kind, severity, title, server_id)`, `probe_beats(server_id, at, data)` (plan 04); `servers.parse_time(text) -> datetime | None`; `probeupdates.rolled_back_anywhere(conn, seq)`; `live.KEEP_BEATS = 300` (plan 04).
- Produces:
  - `LIMIT_RSS_KIB = 262144` (256 MiB), `LIMIT_BEAT_SECONDS = 25.0`, `FRESH_BEAT = 600` (seconds), `GATES = ("installed", "hours", "no_rollback", "no_probe_silent", "beats", "memory", "beat_time")`
  - `gates(conn, settings, server, seq: int, *, hours: int = 48, now: datetime | None = None) -> dict` → `{"server": slug, "seq": seq, "since": ISO | None, "covered_from": ISO | None, "beats": int, "gates": [{"name": str, "ok": True | False | None, "detail": str}], "ok": bool}`; `ok` is True only when every gate's `ok` is True (`None` = not measured = not a pass).
  - `text(report: dict) -> str`: one line per gate, `PASS`, `FAIL` or `NOT MEASURED`, the name, the detail; last line `canary <slug> seq <n>: PASS` or `: FAIL`.
  - CLI `python -m sentinel canary SLUG --seq N [--hours H]`: prints `text(...)`; exit 0 when `ok`, 1 otherwise, 2 for an unknown slug (`unknown server: <slug>` on stderr).

- [ ] **Step 1: Write the failing tests** `tests/test_canary.py`

```python
import datetime as dt
import json
import subprocess
import sys

from sentinel import canary, servers
from tests.live_fixture import live_db

NOW = dt.datetime(2026, 12, 3, 12, 0, tzinfo=dt.timezone.utc)


def iso(t):
    return t.isoformat(timespec="seconds")


def confirmed(c, srv, hours_ago, seq=9):
    c.execute("INSERT INTO probe_updates(server_id, seq, state, recorded_at) VALUES (?, ?, 'confirmed', ?)",
              (srv["id"], seq, iso(NOW - dt.timedelta(hours=hours_ago))))


def beat(c, srv, minutes_ago, rss=41200, secs=3.5):
    at = int((NOW - dt.timedelta(minutes=minutes_ago)).timestamp())
    data = {"probe": {"version": "2.0.0", "seq": 9, "rss_kib": rss, "beat_seconds": secs}}
    c.execute("INSERT INTO probe_beats(server_id, at, data) VALUES (?, ?, ?)", (srv["id"], at, json.dumps(data)))


def by_name(r):
    return {g["name"]: g["ok"] for g in r["gates"]}


def test_canary_all_gates_pass(tmp_path):
    s, c, srv = live_db(tmp_path)
    confirmed(c, srv, 49)
    for m in range(4, 1200, 4):
        beat(c, srv, m)
    r = canary.gates(c, s, srv, 9, now=NOW)
    assert list(by_name(r)) == list(canary.GATES) and r["ok"] is True, r
    assert canary.text(r).splitlines()[-1] == "canary meridian seq 9: PASS"


def test_canary_each_gate_fails(tmp_path):
    s, c, srv = live_db(tmp_path)
    confirmed(c, srv, 30)                                      # only 30 h
    beat(c, srv, 30, rss=300000, secs=31.0)                    # over 256 MiB, over 25 s, newest 30 min old
    c.execute("INSERT INTO probe_updates(server_id, seq, state, recorded_at) VALUES (?, 9, 'rolled_back', ?)",
              (srv["id"], iso(NOW - dt.timedelta(hours=2))))
    c.execute("INSERT INTO events(ts, source, kind, severity, title, server_id) VALUES (?, 'live', 'probe_silent',"
              " 'high', 'Probe stopped sending its beat', ?)", (iso(NOW - dt.timedelta(hours=3)), srv["id"]))
    r = canary.gates(c, s, srv, 9, now=NOW)
    g = by_name(r)
    assert (g["hours"], g["no_rollback"], g["no_probe_silent"], g["beats"], g["memory"], g["beat_time"]) == \
        (False, False, False, False, False, False)
    assert r["ok"] is False and canary.text(r).endswith(": FAIL")


def test_canary_unmeasured_is_not_a_pass(tmp_path):
    s, c, srv = live_db(tmp_path)
    confirmed(c, srv, 49)
    beat(c, srv, 4, rss=None, secs=None)                       # what live._probe stores for hostile values
    r = canary.gates(c, s, srv, 9, now=NOW)
    g = by_name(r)
    assert g["memory"] is None and g["beat_time"] is None and r["ok"] is False
    assert "NOT MEASURED" in canary.text(r)


def test_canary_never_installed(tmp_path):
    s, c, srv = live_db(tmp_path)
    r = canary.gates(c, s, srv, 9, now=NOW)
    assert by_name(r)["installed"] is False and r["since"] is None and r["ok"] is False


def test_canary_reports_its_coverage(tmp_path):
    s, c, srv = live_db(tmp_path)
    confirmed(c, srv, 49)
    for m in range(4, 4 * 301, 4):
        beat(c, srv, m)
    r = canary.gates(c, s, srv, 9, now=NOW)
    assert r["beats"] == 300 and r["covered_from"] == iso(NOW - dt.timedelta(minutes=1200))


def test_canary_cli_unknown_server(tmp_path, monkeypatch):
    s, c, srv = live_db(tmp_path)
    c.commit()
    env = {"SENTINEL_DB": str(s.db_path), "PATH": "/usr/bin:/bin"}
    r = subprocess.run([sys.executable, "-m", "sentinel", "canary", "nope", "--seq", "9"],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 2 and "unknown server: nope" in r.stderr
```

  (`SENTINEL_DB` is the variable `Settings` reads the database path from; if the CLI tests of `tests/test_cli.py` start the CLI another way, start it that way; the assertions stay.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_canary.py`
  Expected: FAIL (`ImportError: cannot import name 'canary'`).

- [ ] **Step 3: Implement `sentinel/canary.py`.** Gates, in `GATES` order:
  - `installed`: the earliest `probe_updates` row with this `server_id`, `seq` and `state = 'confirmed'`; its `recorded_at` is `since`. None → `False`, detail `seq <n> is not confirmed on <slug>`; every later gate is then `None` with detail `not installed`.
  - `hours`: `now - since >= hours` → True; else False, detail `<h> h of <hours>`.
  - `no_rollback`: no row `state = 'rolled_back'` for this server and seq → True; detail adds `rolled back on another server` when `probeupdates.rolled_back_anywhere(conn, seq)` is true (that alone fails the gate too).
  - `no_probe_silent`: `SELECT COUNT(*) FROM events WHERE server_id = ? AND kind = 'probe_silent' AND ts >= since` is 0.
  - `beats`: the newest `probe_beats.at` of the server is at most `FRESH_BEAT` seconds before `now`.
  - `memory`: the largest `probe.rss_kib` among beats with `at >= since`; none present → `None`; else `< LIMIT_RSS_KIB`; detail `peak <n> MiB`.
  - `beat_time`: the largest `probe.beat_seconds` among the same beats; none → `None`; else `< LIMIT_BEAT_SECONDS`; detail `slowest <x> s`.
  `covered_from` = the oldest beat `at` (ISO) the report saw after `since`; `beats` = how many. Plan 04 keeps only the newest `live.KEEP_BEATS = 300` beats per server (about 20 h), so one report covers at most ~20 h: `text` prints `covers beats from <covered_from>` on its first line, and the runbook (Task 13) runs it at 20 h, 40 h and 48 h. Every value read from `probe_beats.data` goes through `json.loads` in a `try`; a row that does not parse counts as not measured.
  CLI: `p = sub.add_parser("canary", help="check the 2.0 canary gates of one server")`, `p.add_argument("slug")`, `p.add_argument("--seq", type=int, required=True)`, `p.add_argument("--hours", type=int, default=48)`; dispatch: look up the server by slug (unknown → stderr + `return 2`), `r = canary.gates(conn, settings, srv, args.seq, hours=args.hours)`, `print(canary.text(r))`, `return 0 if r["ok"] else 1`.

- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_canary.py`
  Expected: 6 passed.

- [ ] **Step 5: Commit**

```bash
git add sentinel/canary.py sentinel/__main__.py tests/test_canary.py
git commit -m "canary: read-only report of the 2.0 canary gates"
```

---

### Task 8: End-to-end 1: the zipapp builds a bundle with fake docker, uploads it, sends a beat

**Files:**
- Create: `tests/test_probe2_e2e.py`

**Interfaces:**
- Consumes: `probeload.load`, `probeload.PROBE`, `probeload.members`; `_stub_collection`, `FIX` (`tests/test_probe.py`); `audit` (`tests/test_phase23.py`); `api`, `post`, `db` (`tests/test_probe_api.py`); `INSPECT` (`tests/test_probe_topology.py`, plan 03 Task 1); `metaprobe.view`; `live.last_beat`; `beat.step(cfg, state, result)`; `legacy._http_raw(cfg, path, data, headers=None, limit=1 << 16, timeout=60) -> (status, headers, body)`; `legacy._http(cfg, method, path, body=None, headers=None, limit=1 << 20, timeout=60) -> (status, body, headers)`; `sites.check_site` (plan 04 Task 18).
- Produces (in `tests/test_probe2_e2e.py`, used by Tasks 9 and 10):
  - `ID = "0123456789abcdef" * 4`; `LOGS = b"line one\nline two password=hunter2\nline three\n"`
  - `fake_docker(calls: list) -> Callable` — a stand-in for `kit.sh(argv, *, timeout, **kw)`: appends `tuple(argv)` to `calls`, answers `("docker", "ps", "-a", "-q", "--no-trunc")` → `(0, (ID + "\n").encode(), "")`; `("docker", "network", "ls"…)`, `("docker", "volume", "ls"…)`, `("docker", "stats"…)`, `("docker", "events"…)` → `(0, b"", "")`; `("docker", "inspect", "--format", …)` → `(0, b"running\n", "")`; any other `("docker", "inspect", …)` → `(0, json.dumps([INSPECT]).encode(), "")`; `("docker", "logs", …)` → `(0, LOGS, "")`; `("docker", "stop", …)` → `(0, b"shop-php\n", "")`; anything else → `(127, b"", "not found")`.
  - `class Bridge(tc, token)`: `__call__(method, path, body=None, headers=None) -> (status, bytes, headers)` (the `http` of `legacy.poll`), `.http(cfg, method, path, body=None, headers=None, limit=1 << 20, timeout=60)` (drop-in for `legacy._http`), `.http_raw(cfg, path, data, headers=None, limit=1 << 16, timeout=60) -> (status, headers, body)` (drop-in for `legacy._http_raw`); `.calls` list of `(method, path, status)`. Every request carries `Authorization: Bearer <token>`; headers come back with lower-case names.
  - `installed(api, monkeypatch, tmp_path, cfg_extra: dict | None = None) -> SimpleNamespace(P, v, cfg, state, calls, bridge)` — loads the zipapp, stubs 1.x collection, injects `fake_docker` into `v["kit"].sh`, forces root mode, routes `_http` and `_http_raw` through the bridge, stubs `v["sites"].check_site` to the "up" answer of plan 04's sites tests, builds an inventory bundle and posts it; asserts 200.

- [ ] **Step 1: Write the failing tests** `tests/test_probe2_e2e.py`

```python
import json
import tarfile
import time
import zipfile
from contextlib import closing
from types import SimpleNamespace

from sentinel import db as sdb, live, metaprobe, servers
from tests import probeload
from tests.test_phase23 import audit
from tests.test_probe import FIX, _stub_collection
from tests.test_probe_api import api, post  # noqa: F401  (api is a fixture)
from tests.test_probe_topology import INSPECT

ID = "0123456789abcdef" * 4
LOGS = b"line one\nline two password=hunter2\nline three\n"
# fake_docker, Bridge, installed: as specified in the Interfaces block


def test_e2e_uses_the_built_zipapp():
    assert zipfile.is_zipfile(probeload.PROBE)
    names = set(probeload.members(probeload.PROBE))
    assert {"__main__.py", "sentinel_probe/beat.py", "sentinel_probe/topology.py", "sentinel_probe/tail.py",
            "sentinel_probe/actions2.py"} <= names
    assert probeload.load(name="sp_e2e_v").__file__.startswith(str(probeload.PROBE))


def test_e2e_bundle_upload_and_beat(api, monkeypatch, tmp_path):
    e = installed(api, monkeypatch, tmp_path)
    assert ("docker", "ps", "-a", "-q", "--no-trunc") in e.calls and not [c for c in e.calls if c[0] != "docker"]
    with closing(sdb.connect(api["s"].db_path)) as c:
        srv = servers.get(c, api["meridian_id"])
        v = metaprobe.view(c, api["s"], srv)
        assert v["version"] == "2.0.0" and v["mode"] == "root"
        assert not [p for p in v["parts"] if p["status"] == "error"], v["parts"]
        assert "shop-php" in {r[0] for r in c.execute("SELECT name FROM containers WHERE server_id = ?", (srv["id"],))}
    e.v["beat"].step(e.cfg, e.state, {"status": 200, "paused": False, "decommission": False, "again": None,
                                       "reads": [], "dict": None})
    assert ("POST", "/api/probe/v1/beat", 200) in e.bridge.calls
    with closing(sdb.connect(api["s"].db_path)) as c:
        b = live.last_beat(c, api["meridian_id"])
        assert b["probe"]["version"] == "2.0.0" and 0 < b["probe"]["rss_kib"] < 262144
        assert servers.get(c, api["meridian_id"])["last_beat_at"]
```

  (`probeload.members(path)` lists the zip member names, plan 01 Task 3; `load(...).__file__` is the zipapp path plus the module path inside it. If plan 03 keys containers by another column than `name`, use that column; the value stays `shop-php`.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe2_e2e.py`
  Expected: `test_e2e_uses_the_built_zipapp` PASSES (plan 01 built it); `test_e2e_bundle_upload_and_beat` FAILS with `NameError: name 'installed' is not defined`.

- [ ] **Step 3: Write `fake_docker`, `Bridge` and `installed`** exactly as the Interfaces block says. In `installed`: `P = probeload.load(name=f"sp_e2e_{id(tmp_path)}")`, `v = P.v2`; `_stub_collection(P, monkeypatch, tmp_path)`; `monkeypatch.setattr(P, "audit_data", lambda cfg, compose_files=None, days=90: audit(hostname="meridian-e2e"))`; `cfg = json.loads((FIX / "config.json").read_text())`, `cfg.update(server="meridian", url="https://sentinel.test", token=api["meridian"], project_roots=[str(FIX / "projects")], **(cfg_extra or {}))`; `monkeypatch.setattr(v["kit"], "sh", fake_docker(calls))`; `monkeypatch.setattr(v["kit"], "probe_mode", lambda lg: "root")`; `monkeypatch.setattr(P, "_http", bridge.http)`; `monkeypatch.setattr(P, "_http_raw", bridge.http_raw)`; `monkeypatch.setattr(P, "STATE", state)`; `v["live"].CURRENT.update(cfg=cfg, state=state)`; `path = P.build_bundle("inventory", cfg, tmp_path / "out", state=state)`; `assert post(api["tc"], api["meridian"], path.read_bytes()).status_code == 200`. The test never touches the network: `Bridge` calls `api["tc"]` (a `TestClient`), the site check is stubbed.

- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe2_e2e.py`
  Expected: 2 passed. A failure here is a real 2.0 bug between two plans: fix it in the module that broke the contract (its own plan's tests must still pass), never by loosening this test.

- [ ] **Step 5: Commit**

```bash
git add tests/test_probe2_e2e.py
git commit -m "test: end-to-end 2.0 zipapp bundle, upload and beat against a test Sentinel"
```

---

### Task 9: End-to-end 2: a `tail` read and a `stop_container` action through the real poll

**Files:**
- Modify: `tests/test_probe2_e2e.py` (ADD tests)

**Interfaces:**
- Consumes: `installed`, `Bridge`, `LOGS` (Task 8); `reads.request(conn, settings, server, kind, params, user, project_key="") -> str`, `reads.last(conn, server_id, kind, params) -> dict | None` (plan 05); `actions.propose(conn, settings, kind, params, by, reason="", server=None) -> str`, `actions.get(conn, aid)` (1.x/plan 06); `legacy.poll(cfg, state=None, agent=None, http=None, now=None, …)`, `legacy.LAST_POLL`, `live.poll_end(result)` (plans 04/05).
- Produces: nothing new.

- [ ] **Step 1: Write the failing tests** (ADD)

```python
def _poll(e):
    rc = e.P.poll(e.cfg, state=e.state, http=e.bridge)
    e.v["live"].poll_end(dict(e.P.LAST_POLL))
    return rc


def _project_of(c, server_id, container="shop-php"):
    return c.execute("SELECT project_key FROM containers WHERE server_id = ? AND name = ?",
                     (server_id, container)).fetchone()[0]


def test_e2e_tail_read_answered_and_masked(api, monkeypatch, tmp_path):
    e = installed(api, monkeypatch, tmp_path, {"reads": ["tail"]})
    with closing(sdb.connect(api["s"].db_path)) as c:
        srv = servers.get(c, api["meridian_id"])
        assert "tail" in servers.probe_reads(srv)
        rid = reads.request(c, api["s"], srv, "tail", {"container": "shop-php", "lines": 3}, None,
                            _project_of(c, srv["id"]))
    assert _poll(e) == 0
    assert ("POST", f"/api/probe/v1/reads/{rid}", 200) in e.bridge.calls
    assert ("docker", "logs") in {c[:2] for c in e.calls}
    with closing(sdb.connect(api["s"].db_path)) as c:
        res = reads.last(c, api["meridian_id"], "tail", {"container": "shop-php", "lines": 3})["result"]
    text = " ".join(line["m"] for line in res["lines"])
    assert len(res["lines"]) == 3 and "line one" in text and "hunter2" not in text


def test_e2e_tail_refused_when_not_in_reads(api, monkeypatch, tmp_path):
    e = installed(api, monkeypatch, tmp_path)                # config.json without "reads"
    with closing(sdb.connect(api["s"].db_path)) as c:
        assert "tail" not in servers.probe_reads(servers.get(c, api["meridian_id"]))
    assert _poll(e) == 0 and ("docker", "logs") not in {c[:2] for c in e.calls}


def test_e2e_stop_container_action(api, monkeypatch, tmp_path):
    e = installed(api, monkeypatch, tmp_path, {"actions": ["stop_container"]})
    with closing(sdb.connect(api["s"].db_path)) as c:
        c.execute("UPDATE servers SET actions = ? WHERE id = ?", (json.dumps(["stop_container"]), api["meridian_id"]))
        c.commit()
        srv = servers.get(c, api["meridian_id"])
        aid = actions.propose(c, api["s"], "stop_container", {"container": "shop-php"}, "own", server=srv)
        c.execute("UPDATE actions SET status = 'queued', decided_by = 'own', decided_at = ? WHERE id = ?",
                  (sdb.now(), aid))                          # the 2FA approval itself is tested in plan 06
        c.commit()
    assert _poll(e) == 0
    assert ("docker", "stop", "--time", "30", "shop-php") in e.calls
    with closing(sdb.connect(api["s"].db_path)) as c:
        a = actions.get(c, aid)
    assert a["status"] == "done" and "shop-php stopped" in a["result"]
```

  Add `from sentinel import actions, reads` to the imports. (If `containers` names its project column differently in plan 03, use that column. If `legacy.poll` needs an explicit agent, pass `agent=agent_for(e.P, tmp_path, Runner())` from `tests/test_probe_actions.py`; the assertions stay. If `sdb.now` is not the helper `sentinel/actions.py` uses for `decided_at`, use that one.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe2_e2e.py -k "tail or stop_container"`
  Expected: FAIL with `NameError: name 'reads' is not defined` until the import is added; with the import, these tests exercise only code of plans 04–06 and PASS. A remaining failure is a contract bug between plans: fix the module, not the test.

- [ ] **Step 3: Run the file** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe2_e2e.py`
  Expected: 5 passed.

- [ ] **Step 4: Commit**

```bash
git add tests/test_probe2_e2e.py
git commit -m "test: end-to-end tail read and stop_container through the real 2.0 poll"
```

---

### Task 10: End-to-end 3: every project tab for every role, and the crawler

Plans 02–10 each tested their own tab. This task checks the finished set together on the rich seed (which every plan added rows to): each role sees exactly the tabs its menu links, each linked tab renders, each other tab is refused, and the crawler still finds no dead link.

**Files:**
- Create: `tests/test_probe2_pages.py`

**Interfaces:**
- Consumes: `tests/seed_rich.py` `rich_app(tmp_path, **kw) -> (app, settings, conn)`, `ROLES = ("own", "mm", "dd", "vv")`; `tests.roles_fixture.as_user(app, who)`; `projecthub.ordered() -> list[Tab]`; `tests/test_links_crawl.py` (plan 02, with plans 03–10's additions).
- Produces: `project_url(c, key) -> str` (in this file).

- [ ] **Step 1: Write the tests** `tests/test_probe2_pages.py`

```python
import re

import pytest

from sentinel import projecthub
from tests.roles_fixture import as_user
from tests.seed_rich import ROLES, rich_app


@pytest.fixture(scope="module")
def rich(tmp_path_factory):
    return rich_app(tmp_path_factory.mktemp("pages2"))


def project_url(c, key):
    slug = c.execute("SELECT s.slug FROM projects p JOIN servers s ON s.id = p.server_id WHERE p.key = ?",
                     (key,)).fetchone()[0]
    return f"/s/{slug}/project/{key}"


def linked_tabs(html, base):
    return set(re.findall(re.escape(base) + r'/([a-z][a-z0-9-]*)"', html))


@pytest.mark.parametrize("role", ROLES)
def test_every_tab_for_every_role(rich, role):
    app, s, c = rich
    tc = as_user(app, role)
    base = project_url(c, "alpha")
    over = tc.get(base)
    assert over.status_code == 200
    links = linked_tabs(over.text, base)
    ids = [t.id for t in projecthub.ordered() if t.id]
    assert links <= set(ids) | {"container"}, links - set(ids)
    for tab in ids:
        r = tc.get(f"{base}/{tab}")
        if tab in links:
            assert r.status_code == 200, (role, tab, r.status_code)
            assert "Traceback" not in r.text and 'style="' not in r.text and "<script>" not in r.text
        else:
            assert r.status_code in (403, 404), (role, tab, r.status_code)
    if role == "own":
        assert links >= set(ids) - {"people"}, set(ids) - links     # the owner sees every tab of a 2.0 project


def test_viewer_sees_no_tab_of_a_foreign_project(rich):
    app, s, c = rich
    vv = as_user(app, "vv")
    base = project_url(c, "beta")
    for tab in [""] + [t.id for t in projecthub.ordered() if t.id]:
        assert vv.get(base + (f"/{tab}" if tab else "")).status_code == 404, tab
```

  (`"people"` is left out of the owner assertion only if plan 02 shows it under a permission the seed's owner lacks; if the owner sees it, drop the `- {"people"}`. The `"container"` entry is the container page path `…/project/<key>/container/<name>` that the tabs link to.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe2_pages.py`
  Expected: PASS (5 passed). A tab that answers 500 for one role, or a tab linked but refused, is a bug in the plan that owns the tab: fix there.

- [ ] **Step 3: Run the crawler and the leak tests** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_links_crawl.py tests/test_scope_leaks.py`
  Expected: PASS; `KNOWN == []` (plan 02 Task 25); `test_every_get_route_reached` lists no route.

- [ ] **Step 4: Commit**

```bash
git add tests/test_probe2_pages.py
git commit -m "test: every project tab for every role on the rich seed"
```

---

### Task 11: Old probes: release 8 polls and uploads; the installed updater takes the zipapp

Rule 12 and design §17 "old probes" gate. Plan 01 Task 23 already proves a release-8 probe *uploads* against the new Sentinel (`test_old_payload_upload_and_status`). This task adds the *poll* of a release-8 probe through the real route, and proves that an updater installed by 1.9 (never replaced, design D1) swaps to the 2.0 zipapp bytes and starts it.

**Files:**
- Modify: `tests/test_probe2_compat.py` (plan 01 Task 23; ADD the tests below at the end of the file; the one existing line that changes is the version assertion of `test_new_payload_upload_reports_parts`, already done in Task 1)

**Interfaces:**
- Consumes: `OLD`, `_bundle` (`tests/test_probe2_compat.py`); `Bridge` (`tests/test_probe2_e2e.py`, Task 8); `api`, `post` (`tests/test_probe_api.py`); `add_release(c, seq, version=None, **over)` (`tests/test_probe_updates.py:16`); `up`, `keys`, `base`, `Run`, `hand_over`, `current`, `status`, `NOW` (`tests/test_updater.py:20-93`); `make_files(keys, seq, version, payload=..., **over)` (`tests/test_probe_releases.py:57`); `servers.probe_info(server)`, `servers.probe_reads(server)`; `legacy.poll(...)`; `agent_for`, `Runner` (`tests/test_probe_actions.py`).
- Produces: nothing new.

- [ ] **Step 1: Write the tests** (ADD to `tests/test_probe2_compat.py`; add the imports to its import block)

```python
import json
import subprocess
import sys
from contextlib import closing

from sentinel import db as sdb, servers
from tests.test_probe2_e2e import Bridge
from tests.test_probe_actions import Runner, agent_for
from tests.test_probe_releases import make_files
from tests.test_probe_updates import add_release
from tests.test_updater import NOW as UP_NOW, Run, base, current, hand_over, keys, status, up  # noqa: F401 (fixtures)

NEW_HEADERS = ("x-probe-again", "x-probe-dict", "x-probe-command", "x-probe-release")


def test_old_payload_polls_against_new_sentinel(api, monkeypatch, tmp_path):
    old = probeload.load(OLD, "sp_old_r8_poll")
    assert old.PROBE_VERSION == "1.9.0"
    with closing(sdb.connect(api["s"].db_path)) as c:
        add_release(c, 9, "2.0.0")                       # release 9 is known; nobody asked for it
    cfg = {"server": "meridian", "url": "https://sentinel.test", "token": api["meridian"], "actions": [], "updates": "manual"}
    bridge, seen = Bridge(api["tc"], api["meridian"]), []

    def http(method, path, body=None, headers=None):
        r = bridge(method, path, body, headers)
        seen.append(r[2])
        return r
    (tmp_path / "state").mkdir()
    rc = old.poll(cfg, state=str(tmp_path / "state"), agent=agent_for(old, tmp_path, Runner()), http=http)
    assert rc == 0
    assert ("GET", "/api/probe/v1/actions", 200) in bridge.calls
    assert not [k for k in seen[0] if k in NEW_HEADERS], seen[0]
    with closing(sdb.connect(api["s"].db_path)) as c:
        srv = servers.get(c, api["meridian_id"])
        info = servers.probe_info(srv)
        assert info["version"] == "1.9.0" and "mode" not in info
        assert servers.probe_reads(srv) == () and srv["last_poll_at"] and not srv["last_beat_at"]


def test_installed_updater_swaps_to_the_2_0_zipapp(up, base, keys):
    payload = probeload.PROBE.read_bytes()
    hand_over(base, make_files(keys, 9, "2.0.0", payload=payload, min_from_seq=7), seq=9)
    run = Run()
    assert up.tick(base, now=UP_NOW, run=run, after_swap=["systemctl", "start", "x"]) == 0
    assert current(base) == "releases/9"
    assert (base / "releases" / "9" / "sentinel-probe.py").read_bytes() == payload
    assert run.calls[0] == [str(base / "python3"), str(base / "releases" / "9" / "sentinel-probe.py"),
                            "--config", str(base / "config.json"), "selftest"]
    assert status(base)["state"] == "swapped" and status(base)["reason"] == "2.0.0"
    r = subprocess.run([sys.executable, str(base / "current" / "sentinel-probe.py"), "version", "--json"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and json.loads(r.stdout)["version"] == "2.0.0"
```

  (`Run` answers the selftest with `selftest ok`; plan 01's `test_updater_style_selftest_runs_the_zip` already runs the real selftest of the zipapp. The `Bridge` returns headers with lower-case names. If `legacy.poll` of release 8 needs `now=`, pass `now=NOW` from `tests/test_probe_actions.py`.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe2_compat.py`
  Expected: PASS (all tests of the file, plan 01's three and these two). If `test_old_payload_polls_against_new_sentinel` fails on `x-probe-again` or `x-probe-dict`, the plan that sends that header (05 or 09) sends it to a probe that does not advertise the feature word: fix the route there (rule 12), not this test.

- [ ] **Step 3: Run the older compat suites** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_api.py tests/test_probe_update_client.py tests/test_updater.py tests/test_live_e2e.py`
  Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add tests/test_probe2_compat.py
git commit -m "test: release-8 probe polls the new Sentinel; the 1.9 updater swaps to the 2.0 zipapp"
```

---

### Task 12: Release preconditions for 2.0.0 seq 9

Everything `tools/probe_release.py prepare` and `sign` check, run in the repo on a copy, with a throwaway key, so Alix's laptop run (Task 17) cannot stop on a check the implementer could have caught. The real key is never used.

**Files:**
- Modify: `tests/test_release_2_0.py` (Task 1; ADD the fixture and tests)

**Interfaces:**
- Consumes: module-level `tool` (Task 1, `_load_tool()`); fixture `keypair` and helpers `git`, `Ask`, `NOW` (`tests/test_probe_release_tool.py:25-252`; the fixture named `tool` there is NOT imported, it would hide the module-level `tool`); `relsig` from `tests/relsig_util.load_relsig()`; `prepare(root, version, min_from_seq=1, needs_reinstall=False, run_tests=True, build=None, now=None) -> Path` (`tools/probe_release.py:147`); `sign(root, version, ask=input, openssl="openssl", build=None) -> Path` (`tools/probe_release.py:241`); `read_releases(root) -> list[tuple[int, str, str]]` (`tools/probe_release.py:76`).
- Produces: nothing new.

- [ ] **Step 1: Write the tests** (ADD to `tests/test_release_2_0.py`)

```python
import hashlib
import json
import shutil

import pytest

from tests.relsig_util import load_relsig
from tests.test_probe_release_tool import NOW, Ask, git, keypair  # noqa: F401 (keypair is a fixture)

relsig = load_relsig()
COPY = ("probe/probe.py", "probe/sentinel-probe.py", "probe/CHANGELOG.md", "probe/relsig.py")


def _payload(root):
    return (ROOT / "probe" / "sentinel-probe.py").read_bytes()


@pytest.fixture
def real_repo(tmp_path, keypair, monkeypatch):
    """The real probe files, releases.txt cut after seq 8, a throwaway release key."""
    key_dir, n = keypair
    monkeypatch.setattr(tool, "KEY_DIR", key_dir)
    root = tmp_path / "repo"
    (root / "probe").mkdir(parents=True)
    for rel in COPY:
        shutil.copy(ROOT / rel, root / rel)
    rows = [ln for ln in (ROOT / "probe" / "releases.txt").read_text().splitlines()
            if ln.startswith("#") or int(ln.split()[0]) <= 8]
    (root / "probe" / "releases.txt").write_text("\n".join(rows) + "\n")
    (root / "probe" / "release-key.json").write_text(relsig.key_json(n))
    (root / ".gitignore").write_text("dist/\n__pycache__/\n")
    git(root, "init", "-q", "-b", "main")
    for k, v in (("user.name", "Test"), ("user.email", "t@example.com"), ("commit.gpgsign", "false"),
                 ("tag.gpgsign", "false")):
        git(root, "config", k, v)
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "probe: 2.0.0 sources")
    return root


def test_release_8_is_1_9_0_and_9_is_next():
    rows = [r[:2] for r in tool.read_releases(ROOT)]
    assert rows[7] == (8, "1.9.0")
    assert rows[8:] in ([], [(9, "2.0.0")])               # before and after Alix's prepare commit


def test_prepare_2_0_0_is_seq_9(real_repo):
    payload = _payload(real_repo)
    out = tool.prepare(real_repo, "2.0.0", run_tests=False, build=_payload, now=NOW)
    assert out == real_repo / "dist" / "probe-release-9"
    m = json.loads((out / "manifest.json").read_bytes())
    assert (m["version"], m["seq"], m["min_from_seq"], m["needs_reinstall"]) == ("2.0.0", 9, 1, False)
    assert m["size"] == len(payload) <= 1_500_000 and m["sha256"] == hashlib.sha256(payload).hexdigest()
    assert m["changelog"] == tool.changelog_section(ROOT, "2.0.0")
    assert (real_repo / "probe" / "releases.txt").read_text().splitlines()[-1] == f"9 2.0.0 {m['sha256']}"
    assert git(real_repo, "log", "-1", "--format=%s").strip() == "probe: release 2.0.0 (seq 9)"


def test_sign_2_0_0_with_a_throwaway_key(real_repo):
    tool.prepare(real_repo, "2.0.0", run_tests=False, build=_payload, now=NOW)
    out = tool.sign(real_repo, "2.0.0", ask=Ask("2.0.0"), build=_payload)
    assert out == real_repo / "probe" / "releases" / "9"
    files = {p.name: p.read_bytes() for p in out.iterdir()}
    key = relsig.load_key((real_repo / "probe" / "release-key.json").read_bytes())
    m = relsig.check_release(key, files["manifest.json"], files["manifest.sig"], files["sentinel-probe.py"])
    assert (m["version"], m["seq"]) == ("2.0.0", 9) and files["sentinel-probe.py"] == _payload(real_repo)
    assert "probe-v2.0.0" in git(real_repo, "tag").split()
```

  (`m["min_from_seq"] == 1` and `needs_reinstall` false are the decision: every signed 1.x probe updates in place, no reinstall, design D1. `ROOT` is the import already at the top of the file from Task 1.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_release_2_0.py`
  Expected: PASS (6 passed: Task 1's three and these three). `prepare` raising `Stop("... not what the sources build ...")` cannot happen here (the build is the committed bytes); a `Stop` from `parse_manifest` means the `## 2.0.0` section breaks a manifest rule: fix `probe/CHANGELOG.md` (Task 1).

- [ ] **Step 3: Run the release tool tests** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_release_tool.py tests/test_probe_release_zip.py tests/test_probe_releases.py`
  Expected: PASS.

- [ ] **Step 4: Commit**

```bash
git add tests/test_release_2_0.py
git commit -m "test: prepare and sign 2.0.0 as seq 9 on a copy with a throwaway key"
```

---

### Task 13: Runbook: deploy order, release, canary, fleet

**Files:**
- Modify: `docs/runbooks/redwood-staging-probe.md` (ADD section `## 8. Probe 2.0 rollout` at the end, after plan 01's `## 7. Probe 2.0 format check (plan 01)`; also ADD to the "Order:" paragraph near line 8 at commit 3efb823 the sentence "Probe 2.0 is rolled out with section **8**.")
- Modify: `tests/test_docs_2_0.py` (ADD)

**Interfaces:**
- Consumes: `section(path, head)` (Task 2); `canary` CLI (Task 7); `tools/probe_release.py prepare|sign`; `deploy/deploy.sh`; `python -m sentinel probe-release list|yank|restore|bundle` (`sentinel/__main__.py:100-137`); `sentinel-probe-updater.py status` (`probe/updater.py:543`); pages `/admin/servers/<id>` (Probe updates, "Update now", owner + TOTP), `/admin/probe-releases`, `/s/<slug>/settings/probe` (plan 01 Task 22), `/s/<slug>/projects`, `/s/<slug>/timeline`.
- Produces: `RUNBOOK`, `ROLL_HEAD = "## 8. Probe 2.0 rollout"`, `SUBS` (the eight sub-headings, in order) in `tests/test_docs_2_0.py`; Task 14 adds the last three sub-sections.

- [ ] **Step 1: Write the failing tests** (ADD to `tests/test_docs_2_0.py`)

```python
RUNBOOK = ROOT / "docs" / "runbooks" / "redwood-staging-probe.md"
ROLL_HEAD = "## 8. Probe 2.0 rollout"
SUBS = ("### 8.1 Deploy Sentinel first", "### 8.2 Prepare and sign 2.0.0 (seq 9)",
        "### 8.3 Canary: redwood-staging, 48 hours", "### 8.4 meridian, then birch", "### 8.5 A plain-user account",
        "### 8.6 Config per server", "### 8.7 Rollback", "### 8.8 Acceptance: capabilities A–M")
ROLL_CMDS = (
    "/var/www/utils/sentinel/deploy/deploy.sh",
    "python3 tools/probe_release.py prepare 2.0.0",
    "python3 tools/probe_release.py sign 2.0.0",
    'git commit -m "probe: signed release 2.0.0 (seq 9)"',
    "git push origin probe-v2.0.0",
    "docker compose exec -T app python -m sentinel probe-release list",
    "docker compose exec -T app python -m sentinel canary redwood-staging --seq 9 --hours 20",
    "docker compose exec -T app python -m sentinel canary redwood-staging --seq 9 --hours 40",
    "docker compose exec -T app python -m sentinel canary redwood-staging --seq 9 --hours 48",
    "docker compose exec -T app python -m sentinel canary meridian --seq 9 --hours 24",
    "docker compose exec -T app python -m sentinel canary birch --seq 9 --hours 24",
    "sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/sentinel-probe-updater.py status",
    "sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py --config /opt/sentinel-probe/config.json doctor",
    "sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py --config /opt/sentinel-probe/config.json explain",
    "systemctl show sentinel-probe-poll.service -p MemoryLimit",
    "~/.sentinel-probe/python3 ~/.sentinel-probe/current/sentinel-probe.py --base ~/.sentinel-probe --config ~/.sentinel-probe/config.json check-config --user",
    "sh ~/.sentinel-probe/install.sh --uninstall --user",
)


def test_runbook_rollout_order():
    sec = section(RUNBOOK, ROLL_HEAD)
    at = [sec.index(h) for h in SUBS[:5]]
    assert at == sorted(at)
    assert sec.index("### 8.1") < sec.index("prepare 2.0.0") < sec.index("Update now")   # rule 12: Sentinel first
    assert sec.count("MANUAL (Alix)") >= 5
    assert "Probe 2.0 is rolled out with section **8**." in RUNBOOK.read_text()


def test_runbook_release_and_canary_commands():
    sec = section(RUNBOOK, ROLL_HEAD)
    assert [c for c in ROLL_CMDS if c not in sec] == []
    for limit in ("256 MiB", "25 seconds", "probe_silent", "no rollback"):
        assert limit in sec, limit
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_docs_2_0.py -k runbook`
  Expected: FAIL with `ValueError: substring not found` (no section 8 yet).

- [ ] **Step 3: Write section 8, sub-sections 8.1–8.5.** Plain words, every command in a ```` ```sh ```` block, each block preceded by the line `MANUAL (Alix)` and a line saying where it runs (laptop, redwood-staging as `dev` in `/var/www/utils/sentinel`, or the client server). `ssh redwood-staging`, `ssh meridian`, `ssh birch` are Alix's host aliases. Content:
  - Opening paragraph: one signed release 2.0.0 (seq 9), no intermediate release (design §16, ruling P11); the order is fixed: Sentinel first (rule 12: a 1.9 probe keeps working against the new Sentinel; a 2.0 probe must never meet an older one), then the release, then redwood-staging for 48 hours, then meridian, then birch, then one plain-user account; config keys come last, server by server (8.6).
  - `### 8.1 Deploy Sentinel first`: `ssh redwood-staging`, then `cd /var/www/utils/sentinel && /var/www/utils/sentinel/deploy/deploy.sh`; then `docker compose exec -T app python -m sentinel probe-release list` (newest active release is still seq 8, 1.9.0). Wait 5 minutes and check on `/admin/servers` that every probe polled in the last 2 minutes and that its last upload is newer than the deploy; open `/s/redwood-staging/projects` and one project's Overview. Auto-update stays off: `docker compose exec -T app env | grep SENTINEL_PROBE_AUTO_UPDATE` prints nothing or `=0`.
  - `### 8.2 Prepare and sign 2.0.0 (seq 9)`: on the laptop, in a clean checkout of the merged branch: `git pull --ff-only`, `python3 tools/probe_release.py prepare 2.0.0` (runs the whole test suite; Docker must be running for the installer test; writes `dist/probe-release-9/`, commits `probe/releases.txt`), `python3 tools/probe_release.py sign 2.0.0` (shows the summary, asks to type `2.0.0`, then the key passphrase; writes `probe/releases/9/`, tags `probe-v2.0.0`), `git add probe/releases/9 && git commit -m "probe: signed release 2.0.0 (seq 9)" && git push && git push origin probe-v2.0.0`. Then on redwood-staging `/var/www/utils/sentinel/deploy/deploy.sh` again (the image carries `probe/releases/9/`; Sentinel imports it at start) and `docker compose exec -T app python -m sentinel probe-release list` shows `9 2.0.0 active`. Nothing is offered yet: offers need "Update now".
  - `### 8.3 Canary: redwood-staging, 48 hours`: `/admin/servers/<id of redwood-staging>` → Probe updates → "Update now" (owner + TOTP). Within 2 minutes on the host: the updater status command (`current` seq 9, "on probation", then "confirmed" once it polled and uploaded), `version --json` (`"version": "2.0.0"`), `doctor` (no config problem, no missing tool except the ones the host lacks), `explain`, `systemctl list-timers 'sentinel-probe*'`, `journalctl -u sentinel-probe-poll.service --since -1h --no-pager | tail -n 50`. Pages: `/s/redwood-staging/settings/probe` (version 2.0.0, mode root, no part `error`), `/s/redwood-staging/projects`, the Overview live strip of one project, `/s/redwood-staging/timeline` (no `probe_silent`). The gates (design §17): no rollback, no `probe_silent`, the poll process under 256 MiB, every beat under 25 seconds. Run the canary report at 20 h, 40 h and 48 h after the update (`--hours 20`, `--hours 40`, `--hours 48`, the three commands of `ROLL_CMDS`): Sentinel keeps the newest 300 beats (about 20 hours), so each report covers about the last 20 hours and the three together cover the 48. Each must end with `canary redwood-staging seq 9: PASS`; a `FAIL` or `NOT MEASURED` line stops the rollout: go to 8.7.
  - `### 8.4 meridian, then birch`: meridian: "Update now" on its server page (allowed: confirmed on redwood-staging more than 24 h ago), the same host commands over `ssh meridian`, then after 24 h `canary meridian --seq 9 --hours 24` → PASS. birch last (systemd 229, standalone Python, design §19): before "Update now", `ssh birch` and `sudo /opt/sentinel-probe/python3 -c 'import zipimport, zlib, ssl, sqlite3; print("ok")'` → `ok`; `systemctl --version | head -n 1` → `systemd 229`; after the update `systemctl show sentinel-probe-poll.service -p MemoryLimit` → `MemoryLimit=268435456`; the same host commands; after 24 h `canary birch --seq 9 --hours 24` → PASS.
  - `### 8.5 A plain-user account`: on redwood-staging, `sudo useradd -m -s /bin/bash sp-user`; in Sentinel Servers → Add with slug `rs-user`, the plain-user variant; run the install screen's commands as that user (`sudo -iu sp-user`). Check as `sp-user`: the `check-config --user` command of `ROLL_CMDS` prints `config ok`; `crontab -l | grep -c '# sentinel-probe'` prints `2`; `/s/rs-user/settings/probe` shows mode user, the root-only parts as "not available without root" (never `error`), no beat and so no `probe_silent`; "Collect now" on `/s/rs-user` is answered within 5 minutes only when `"reads": ["collect"]` is in its config. Remove it after one day: `sh ~/.sentinel-probe/install.sh --uninstall --user` as `sp-user`, archive `rs-user` in Sentinel, `sudo userdel -r sp-user`.

- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_docs_2_0.py -k runbook`
  Expected: PASS (2 passed).

- [ ] **Step 5: Commit**

```bash
git add docs/runbooks/redwood-staging-probe.md tests/test_docs_2_0.py
git commit -m "runbook: probe 2.0 rollout: deploy order, release, canary, fleet, plain user"
```

---

### Task 14: Runbook: per-server config rollout, rollback, acceptance checklist A–M

**Files:**
- Modify: `docs/runbooks/redwood-staging-probe.md` (ADD sub-sections 8.6–8.8 at the end of section 8)
- Modify: `tests/test_docs_2_0.py` (ADD)

**Interfaces:**
- Consumes: `section`, `RUNBOOK`, `ROLL_HEAD`, `SUBS` (Task 13); `ALLOWS` (`tests/test_install_allows.py`, Task 5); `rich_app`, `as_user`; `project_url(c, key)` (`tests/test_probe2_pages.py`, Task 10); install.sh refusal `die "installed release $OLD_SEQ is newer than $SEQ"` (`probe/install.sh:274-275`); `deploy/deploy.sh` image tag `redwood/sentinel:previous`.
- Produces: `CAPS = "ABCDEFGHIJKLM"` and `acceptance_rows(text) -> dict[str, list[str]]` in `tests/test_docs_2_0.py`.

- [ ] **Step 1: Write the failing tests** (ADD to `tests/test_docs_2_0.py`)

```python
from tests.roles_fixture import as_user
from tests.seed_rich import rich_app
from tests.test_install_allows import ALLOWS
from tests.test_probe2_pages import project_url

CAPS = "ABCDEFGHIJKLM"
CONFIG_ORDER = ('"protected_containers"', '"reads": ["collect"]', '"reads": ["collect", "tail"]',
                '"datastore": {"exec": false', '"stop_container"', '"recipes"', '"run_recipe"', '"deploy_commit"')


def acceptance_rows(text: str) -> dict[str, list[str]]:
    rows = re.findall(r"^\| ([A-M]) \|(.*)\|\s*$", text, re.M)
    return {cap: re.findall(r"`(/[^`\s]*)`", rest) for cap, rest in rows}


def test_runbook_all_subsections_in_order():
    sec = section(RUNBOOK, ROLL_HEAD)
    at = [sec.index(h) for h in SUBS]
    assert at == sorted(at)


def test_runbook_config_rollout_order():
    sec = section(RUNBOOK, ROLL_HEAD)
    part = sec[sec.index(SUBS[5]):sec.index(SUBS[6])]
    at = [part.index(k) for k in CONFIG_ORDER]
    assert at == sorted(at), CONFIG_ORDER
    assert "check-config" in part and "/s/<slug>/settings/actions" in part
    assert [s for s in ALLOWS if s not in sec] == []


def test_runbook_rollback():
    sec = section(RUNBOOK, ROLL_HEAD)
    part = sec[sec.index(SUBS[6]):sec.index(SUBS[7])]
    for s in ("docker compose exec -T app python -m sentinel probe-release yank 9",
              "installed release 9 is newer than 8", "2.0.1",
              "docker tag redwood/sentinel:previous redwood/sentinel:local && docker compose up -d --no-build app",
              "additive"):
        assert s in part, s


def test_acceptance_rows_a_to_m():
    rows = acceptance_rows(section(RUNBOOK, ROLL_HEAD))
    assert "".join(sorted(rows)) == CAPS
    assert all(rows[c] for c in CAPS if c != "M") and "tests/test_links_crawl.py" in section(RUNBOOK, ROLL_HEAD)


def test_acceptance_pages_open(tmp_path):
    app, s, c = rich_app(tmp_path)
    base = project_url(c, "alpha")                        # /s/<slug>/project/alpha
    slug = base.split("/")[2]
    own = as_user(app, "own")
    for cap, paths in acceptance_rows(section(RUNBOOK, ROLL_HEAD)).items():
        for p in paths:
            url = p.replace("<slug>", slug).replace("<key>", "alpha")
            assert own.get(url).status_code == 200, (cap, url)
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_docs_2_0.py`
  Expected: the five new tests FAIL with `ValueError: substring not found` (no `### 8.6`).

- [ ] **Step 3: Write sub-sections 8.6–8.8.**
  - `### 8.6 Config per server`: the 2.0 keys that only read are on by default as root (`beat`, `sites`, `docs`, `git`, `errors`, `dict`); everything that lets Sentinel ask or act is off until listed. One step a day per server, in this order, each one: `sudoedit /opt/sentinel-probe/config.json`, then the `check-config` command (`sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py --config /opt/sentinel-probe/config.json check-config` → `config ok`; exit 2 = the file is refused, fix it before the next poll), then `explain` shows the part `on`, and `/s/<slug>/settings/probe` lists no config problem:
    1. `"protected_containers"` (the database and proxy containers, globs) and `"error_logs"` if a project logs outside its tree;
    2. `"reads": ["collect"]` ("Collect now" answers);
    3. `"reads": ["collect", "tail"]` (the Logs tab; lines are masked on the server and shown only to people with the `logs` permission);
    4. `"datastore": {"exec": false, "projects": ["<project>"]}` and `"datastore"` added to `"reads"` (the Data tab; the checks use the application's own account; `"exec": true` only where the host has no `mysql` client and you accept that the probe runs the database image's own client inside that container);
    5. the container kinds in `"actions"` (`"stop_container"`, `"start_container"`, `"stop_project"`, `"start_project"`, `"rollback_container"`, `"isolate_container"`, `"reconnect_container"`) and the same boxes ticked on `/s/<slug>/settings/actions`: a kind runs only when both list it;
    6. `"recipes"` (start from the output of `sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/current/sentinel-probe.py --config /opt/sentinel-probe/config.json recipes`) and `"run_recipe"` in `"actions"`, only where Alix wants it;
    7. `"deploy_commit"` last, only where Alix wants it (git 2.15 or newer, a project directory not owned by root, a clean checkout).
    Then the three `ALLOWS` sentences verbatim (the same words as the install page, Task 5) under the line "What these keys allow:".
  - `### 8.7 Rollback`:
    - Probe, first hour: automatic. A release that does not poll and upload within 1 hour is swapped back by the updater and its seq goes into `state/bad-seq` (never taken again on that server); the updater status command shows it; Sentinel records `rolled_back` and stops auto offers of seq 9 everywhere.
    - Probe, after the first hour: stop new offers with `docker compose exec -T app python -m sentinel probe-release yank 9` (or Admin → Probe releases); servers already on 9 keep it. There is no downgrade: `install.sh` refuses a lower seq (`installed release 9 is newer than 8`). The fix is a new release 2.0.1 (seq 10) through 8.2. To stop a bad probe at once until then: pause the server on its page (owner or manager, TOTP; the probe collects, uploads and acts on nothing) or, on the host, `sudo systemctl stop sentinel-probe.timer sentinel-probe-poll.timer sentinel-probe-logs.timer` (the three timers in `probe/systemd/`; the update timer keeps running) (the probe stays installed; `start` them again after the fix).
    - Sentinel: the new tables and columns are additive (`CREATE TABLE IF NOT EXISTS`, `_add_column`), so the previous image runs on the new database: on redwood-staging `docker tag redwood/sentinel:previous redwood/sentinel:local && docker compose up -d --no-build app` and `git checkout <previous commit>`; do not restore the pre-deploy database backup (the data collected since stays). Only before 8.2's second deploy: once a probe runs seq 9, rolling Sentinel back means a 2.0 probe talks to an older Sentinel (rule 12 forbids it): fix forward instead.
  - `### 8.8 Acceptance: capabilities A–M`: one table `| cap | what to look at | page |`, rows `| A | … |` to `| M | … |`, pages as backticked paths with `<slug>` and `<key>` (design §1): A `/s/<slug>/projects`, `/s/<slug>/discovery`; B `/s/<slug>/project/<key>` (AI project sheet); C `/s/<slug>/project/<key>/map`; D `/s/<slug>/project/<key>`, `/s/<slug>/project/<key>/containers`; E `/s/<slug>/project/<key>/logs`; F `/s/<slug>/project/<key>/actions`; G `/s/<slug>/project/<key>/config`; H `/s/<slug>/project/<key>/data`; I `/s/<slug>/project/<key>/reports` (and the weekly mail, Monday 08:00 Europe/Bucharest); J `/s/<slug>/project/<key>/traffic`, `/admin/intel`; K `/admin/links`, `/s/<slug>/project/<key>`; L `/s/<slug>/settings/probe`; M no page: `tests/test_links_crawl.py` passes and every name on the pages above is a link. Alix ticks each row on redwood-staging, meridian and birch after 8.6 step 4.
  (`/s/<slug>/discovery` is plan 03 Task 16; `/admin/intel` plan 09; `/admin/links` plan 10. If one of them has another path in its plan, use that path here: the page test checks every path opens.)

- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_docs_2_0.py`
  Expected: PASS (all tests in the file).

- [ ] **Step 5: Commit**

```bash
git add docs/runbooks/redwood-staging-probe.md tests/test_docs_2_0.py
git commit -m "runbook: probe 2.0 config rollout per server, rollback, acceptance A-M"
```

---

### Task 15: Close-out: build, size, compile, full suite, version

The last task the implementer does. Nothing is signed, nothing connects to a server.

**Files:** none changed (a failure is fixed in the task that owns the code, then this task is run again).

**Interfaces:** Consumes everything above. Produces the branch ready for Task 16.

- [ ] **Step 1: The build is current** `.venv/bin/python probe/build.py --check`
  Expected: exit 0, no output about a difference.

- [ ] **Step 2: Size** `.venv/bin/python -c "import os; n = os.path.getsize('probe/sentinel-probe.py'); print(n); assert n <= 1_500_000"`
  Expected: a number at most `1500000`, exit 0.

- [ ] **Step 3: Version** `.venv/bin/python probe/sentinel-probe.py version && grep -n 'PROBE_VERSION = ' probe/probe.py`
  Expected: `2.0.0`, then `62:PROBE_VERSION = "2.0.0"`.

- [ ] **Step 4: Compile like CI** `.venv/bin/python -m compileall -q -x 'probe/releases/|probe/sentinel-probe\.py' sentinel probe collector tools`
  Expected: exit 0, no output.

- [ ] **Step 5: The 2.0 gates together** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_release_2_0.py tests/test_docs_2_0.py tests/test_install_allows.py tests/test_canary.py tests/test_probe2_e2e.py tests/test_probe2_compat.py tests/test_probe2_pages.py tests/test_links_crawl.py tests/test_scope_leaks.py`
  Expected: PASS (as root, `test_dry_run_as_plain_user_every_new_part` is skipped).

- [ ] **Step 6: The whole suite** `.venv/bin/python -m pytest -q -p no:cacheprovider`
  Expected: in the sandbox at most the five failures of plan 01's baseline (`tests/test_probe.py::test_installer_in_container`, `tests/test_probe_actions.py::test_update_ownership_rule`, `tests/test_probe_actions.py::test_compose_identity`, `tests/test_probe_actions.py::test_compose_include_and_env_files`, `tests/test_probe_indicators.py::test_magento_db_untrusted_socket_refused`), no other failure; on Alix's laptop with Docker: 0 failed. `prepare` (Task 17) runs this suite and stops on any failure.

- [ ] **Step 7: Tree** `git status --short && git log --oneline -15`
  Expected: no output from `git status`; the log shows the commits of Tasks 1–14; no `probe/releases/9/`, no `dist/`, no tag `probe-v2.0.0` (those are Alix's, Task 17).

---

### Task 16: MANUAL (Alix): deploy Sentinel first

Runbook 8.1. The implementer stops after Task 15 and hands over.

- [ ] **Step 1: Merge and deploy** on redwood-staging as `dev`: `cd /var/www/utils/sentinel && /var/www/utils/sentinel/deploy/deploy.sh`
  Expected: deploy.sh ends with the app healthy and `/login` answering 200; it printed the pre-deploy database backup name (`data/sentinel.db.pre-deploy-<stamp>`).

- [ ] **Step 2: Still 1.9 everywhere** `docker compose exec -T app python -m sentinel probe-release list`
  Expected: newest active line is seq 8, `1.9.0`; no seq 9.

- [ ] **Step 3: Old probes unchanged** after 5 minutes, `/admin/servers`: every probe polled within 2 minutes, last upload after the deploy; `/s/redwood-staging/timeline`: no new `probe_silent` (1.9 probes do not advertise `beat`, so none can be raised).

---

### Task 17: MANUAL (Alix): prepare and sign 2.0.0 (seq 9), deploy the release

Runbook 8.2. The signing key is Alix's and lives only on his laptop.

- [ ] **Step 1: Prepare** on the laptop, clean checkout of the merged branch, Docker running: `git pull --ff-only && python3 tools/probe_release.py prepare 2.0.0`
  Expected: the test suite runs and passes, then `prepared …/dist/probe-release-9`, `seq 9, sha256 <64 hex>`; `git log -1 --format=%s` → `probe: release 2.0.0 (seq 9)`.

- [ ] **Step 2: Sign** `python3 tools/probe_release.py sign 2.0.0`
  Expected: the summary names version 2.0.0, seq 9; after typing `2.0.0` and the passphrase it writes `probe/releases/9/` and tag `probe-v2.0.0`.

- [ ] **Step 3: Publish** `git add probe/releases/9 && git commit -m "probe: signed release 2.0.0 (seq 9)" && git push && git push origin probe-v2.0.0`
  Expected: push accepted.

- [ ] **Step 4: Second deploy** on redwood-staging: `/var/www/utils/sentinel/deploy/deploy.sh`, then `docker compose exec -T app python -m sentinel probe-release list`
  Expected: `9 2.0.0` active; `/admin/probe-releases` shows it; no server is offered it yet.

---

### Task 18: MANUAL (Alix): canary redwood-staging, 48 hours

Runbook 8.3.

- [ ] **Step 1: Update now** on `/admin/servers/<id of redwood-staging>` → Probe updates (TOTP).
  Expected: within 2 minutes `sudo /opt/sentinel-probe/python3 /opt/sentinel-probe/sentinel-probe-updater.py status` shows seq 9 on probation, later confirmed; `/s/redwood-staging/settings/probe` shows 2.0.0, mode root, no part `error`.

- [ ] **Step 2: Host checks** `doctor`, `explain`, `version --json` (the commands of runbook 8.3).
  Expected: `"version": "2.0.0"`; `doctor` lists no config problem.

- [ ] **Step 3: Reports at 20 h, 40 h, 48 h** `docker compose exec -T app python -m sentinel canary redwood-staging --seq 9 --hours 20` (then `--hours 40`, `--hours 48`)
  Expected: each ends with `canary redwood-staging seq 9: PASS`. Any `FAIL` or `NOT MEASURED`: stop, runbook 8.7.

---

### Task 19: MANUAL (Alix): meridian, then birch, then a plain-user account

Runbook 8.4 and 8.5.

- [ ] **Step 1: meridian** "Update now", host checks over `ssh meridian`; after 24 h `docker compose exec -T app python -m sentinel canary meridian --seq 9 --hours 24`
  Expected: `canary meridian seq 9: PASS`.

- [ ] **Step 2: birch pre-check** `ssh birch`, `sudo /opt/sentinel-probe/python3 -c 'import zipimport, zlib, ssl, sqlite3; print("ok")'` and `systemctl --version | head -n 1`
  Expected: `ok`, `systemd 229`. Anything else: do not update birch; note it and fix in 2.0.1.

- [ ] **Step 3: birch** "Update now", `systemctl show sentinel-probe-poll.service -p MemoryLimit`, host checks; after 24 h `docker compose exec -T app python -m sentinel canary birch --seq 9 --hours 24`
  Expected: `MemoryLimit=268435456`; `canary birch seq 9: PASS`.

- [ ] **Step 4: Plain user** as in runbook 8.5 (`sp-user`, server `rs-user`).
  Expected: `config ok` from `check-config --user`; `crontab -l | grep -c '# sentinel-probe'` → `2`; Settings → Probe shows mode user, root-only parts "not available without root". Then uninstall and archive as the runbook says.

---

### Task 20: MANUAL (Alix): per-server config rollout and final acceptance

Runbook 8.6 and 8.8.

- [ ] **Step 1: Config steps 1–7 of runbook 8.6**, one step a day per server, each followed by `check-config` → `config ok` and `explain` showing the part on. Steps 6 (`recipes`, `run_recipe`) and 7 (`deploy_commit`) only where Alix wants them.
  Expected: `/s/<slug>/settings/probe` lists no config problem after each step.

- [ ] **Step 2: Acceptance** tick rows A–M of runbook 8.8 on redwood-staging, meridian and birch.
  Expected: every page opens with real data of that server; row M: `tests/test_links_crawl.py` green on the deployed commit.

---

## Self-review

| Spec requirement (prompt-plan-11 / design) | Task |
|---|---|
| `PROBE_VERSION = "2.0.0"` and every pinning test (§16) | 1, 15 |
| `probe/CHANGELOG.md` `## 2.0.0` that the release tool accepts | 1, 12 |
| `probe/README.md`: config keys, root and plain-user example `config.json`, CLI, `explain`, what it reads/runs, recipes, data store | 2, 3 |
| `README.md`: what Sentinel does now, new actions, reads, the two lifted rules (D8), new env vars | 4 |
| Install page plain words for `reads`, `run_recipe`, `deploy_commit` (§19) | 5, 14 (same sentences in the runbook) |
| E2E: real zipapp, bundle from `tests/fixtures/probe/` with fake docker through `kit.sh`, upload, beat | 8 |
| E2E: a `tail` read and one action | 9 |
| E2E: every project tab for every role, crawler | 10 |
| §17 probe and `install.sh` gates (owned by plan 01, re-run here by the whole suite at version 2.0.0): `test_runs_on_python39`, `test_size_limit_is_enforced` (≤ 1_500_000), `test_every_legacy_argv_literal_is_explained`, `test_budget_overrun_is_partial_and_selftest_passes`, `test_head_install_with_release_8_uses_the_import_fallback` | plan 01; 15 step 6 |
| Old probes: release 8 polls and uploads against the new Sentinel (rule 12, §17) | 11 (poll), plan 01 Task 23 (upload), 16 step 3 |
| The 1.9 updater takes the 2.0 zipapp (D1) | 11 |
| `prepare 2.0.0` / `sign 2.0.0`, seq 9, what Alix does by hand | 12, 17 |
| Deploy order: Sentinel first (rule 12) | 13 (8.1 before 8.2, tested), 16 |
| Canary 48 h: no rollback, no `probe_silent`, poll memory < 256 MiB, beat < 25 s | 6 (beat time), 7 (report), 13, 18 |
| meridian, then birch (systemd 229, standalone Python), plain-user account | 13, 19 |
| Per-server config rollout, read-only first, `deploy_commit` last | 14, 20 |
| Rollback probe (updater, yank) and Sentinel (previous image, additive tables) | 14 |
| Acceptance checklist A–M → page | 14 (rows tested to open), 20 |
| MANUAL (Alix) steps with exact commands; implementer never signs or connects | 16–20; Global Constraints |

Checks done:
- Names: `PROBE_VERSION`, `config2.KEYS`, `kit.sh`, `kit.make_ctx`, `legacy.poll`, `legacy._http`, `legacy._http_raw`, `beat.step`, `beat.body`, `live.last_beat`, `reads.request`, `metaprobe.view`, `projecthub.ordered`, `rich_app`, `ROLES`, `actions.propose`, `probe_release.prepare|sign|read_releases|changelog_section|make_manifest` are used with the signatures in the Consumes table. Helpers defined here (`Bridge`, `fake_docker`, `installed`, `project_url`, `section`, `json_blocks`, `acceptance_rows`, `ALLOWS`, `SUBS`) are defined once and used with the same names.
- Task numbers in Review Focus and Global Constraints match the task list (6 beat, 7 canary, 8 zipapp, 11 old poll).
- Runbook numbering: plan 01 owns `## 7.`; this plan adds `## 8.`.
- Review Focus: each of the five lines has its test in the owning task.
- Proportion: the plan describes tests and docs; no feature code beyond `probe.beat_seconds` and `sentinel/canary.py`.
