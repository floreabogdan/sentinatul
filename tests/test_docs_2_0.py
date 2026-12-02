import json
import os
import re
import subprocess
import sys
from pathlib import Path

from tests import probeload
from tests.roles_fixture import as_user
from tests.seed_rich import rich_app
from tests.test_install_allows import ALLOWS
from tests.test_probe2_pages import project_url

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
        # a root config must be root's file; as a plain user (sandbox) --user skips only that ownership check
        user = mode == "user" or os.geteuid() != 0
        r = subprocess.run(argv + (["--user"] if user else []), capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and "config ok" in r.stdout, (mode, r.stdout, r.stderr)


def test_user_example_never_acts():
    [(_, raw)] = [b for b in json_blocks(section(PROBE_README, HEAD)) if b[0] == "user"]
    cfg = json.loads(raw)
    assert cfg.get("actions", []) == [] and "recipes" not in cfg and set(cfg.get("reads", [])) <= {"collect"}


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
    names = [r[0] if isinstance(r, (list, tuple)) else r["name"] for rows in sug.values() for r in rows]
    assert names and [n for n in names if f"`{n}`" not in sec] == []
    assert '"exec": true' in sec and "MYSQL_PWD" in sec
    assert "--batch" in sec and "without `--raw`" in sec          # plan 05 Task 18, not design §14 :1386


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
