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
    assert r.returncode == 0 and r.stdout.strip() == probeload.VERSION
    v = json.loads(_run("version", "--json", base=tmp_path).stdout)
    assert v["version"] == probeload.VERSION and "meta" in v["features"] and v["python"] == f"3.{sys.version_info.minor}"
    assert set(v) == {"version", "seq", "features", "python"}


def test_version_answers_even_when_decommissioned(tmp_path):
    (tmp_path / "DECOMMISSIONED.txt").write_text("x")
    assert _run("version", base=tmp_path).stdout.strip() == probeload.VERSION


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
