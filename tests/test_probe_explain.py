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
