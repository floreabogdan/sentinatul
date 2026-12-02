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
    st = P.status({"actions": [], "beat": False}, state=None)     # beat is on by default only as root (CI)
    assert st["commands"][-1] == "meta" and st["mode"] in ("root", "user")


def test_probe_json_in_the_bundle(tmp_path, monkeypatch):
    P = probeload.load(name="ps_doc")
    files = _bundle(P, monkeypatch, tmp_path)
    doc = json.loads(files["meta/probe.json"])
    assert doc["schema"] == 1 and doc["version"] == P.PROBE_VERSION
    assert {"meta"} <= set(doc["features"]) and doc["outbox"] == {"files": 0, "bytes": 0}
    me = [p for p in doc["parts"] if p["name"] == "probe-self"][0]
    assert (me["group"], me["on"]) == ("collector", True)
    assert doc["recipes"] == [] and doc["protected_containers"] == [] and doc["config_problems"] == []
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
