import json
import os
import subprocess
import sys
import tarfile
from contextlib import closing

import pytest

from sentinel import db as sdb, metaprobe, servers
from tests import probeload
from tests.test_phase23 import audit
from tests.test_probe import FIX, _stub_collection
from tests.test_probe_api import api, db, post, probe_dirs  # noqa: F401  (api is a fixture)
from tests.test_probe2_e2e import Bridge
from tests.test_probe_actions import Runner, agent_for
from tests.test_probe_releases import make_files
from tests.test_probe_updates import add_release
from tests.test_updater import NOW as UP_NOW, Run, base, current, hand_over, keys, status, up  # noqa: F401 (fixtures)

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
    assert v["version"] == new.PROBE_VERSION and any(p["name"] == "probe-self" for p in v["parts"])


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
    reg = probeload.load().v2["kit"].registry()["collectors"]   # plan 04: disk runs in inventory bundles only
    new_parts = [p for p in doc["parts"] if p["group"] == "collector" and "audit" in reg[p["name"]].kinds]
    assert new_parts and all(p["status"] in ("ok", "empty", "needs-root", "partial") for p in new_parts)
    assert caps["kit"]["status"] in ("ok", "partial") and "config" in caps


def test_loading_a_plain_payload_writes_no_bytecode(tmp_path):
    # a stale releases/8/__pycache__ makes probereleases refuse release 8 (seen twice in plan 01)
    (tmp_path / "sentinel-probe.py").write_bytes(OLD.read_bytes())
    probeload.load(tmp_path / "sentinel-probe.py", "sp_old_nopyc")
    assert not (tmp_path / "__pycache__").exists()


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
    cur = probeload.load(name="sp_cur_swap").PROBE_VERSION          # the zipapp of this checkout (2.0.0 or newer)
    hand_over(base, make_files(keys, 9, cur, payload=payload, min_from_seq=7), seq=9)
    run = Run()
    assert up.tick(base, now=UP_NOW, run=run, after_swap=["systemctl", "start", "x"]) == 0
    assert current(base) == "releases/9"
    assert (base / "releases" / "9" / "sentinel-probe.py").read_bytes() == payload
    assert run.calls[0] == [str(base / "python3"), str(base / "releases" / "9" / "sentinel-probe.py"),
                            "--config", str(base / "config.json"), "selftest"]
    assert status(base)["state"] == "swapped" and status(base)["reason"] == cur
    r = subprocess.run([sys.executable, str(base / "current" / "sentinel-probe.py"), "version", "--json"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and json.loads(r.stdout)["version"] == cur
