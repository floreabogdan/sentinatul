"""Plan 11: the built 2.0 zipapp against a test Sentinel, end to end (bundle, upload, beat, reads, actions).
Nothing touches the network: Bridge sends the probe's requests to a TestClient, docker is fake_docker."""
import json
import resource
import tarfile  # noqa: F401  (the bundle is a tar.gz; kept for readers of the plan)
import time  # noqa: F401
import zipfile
from contextlib import closing
from types import SimpleNamespace

from sentinel import actions, db as sdb, live, metaprobe, reads, servers
from tests import probeload
from tests.test_phase23 import audit
from tests.test_probe import FIX, _stub_collection
from tests.test_probe_api import api, post  # noqa: F401  (api is a fixture)
from tests.test_probe_topology import INSPECT

ID = "0123456789abcdef" * 4
LOGS = b"line one\nline two password=hunter2\nline three\n"
SITE_UP = {"status": 200, "ms": 182, "bytes": 51234, "location": "", "tls_ok": True, "tls_days": 61, "error": ""}


def fake_docker(calls: list):
    """A stand-in for kit.sh(argv, *, timeout, **kw): records tuple(argv), answers like a small docker host."""
    def sh(argv, *, timeout=None, **kw):
        cmd = tuple(argv)
        calls.append(cmd)
        if cmd[:5] == ("docker", "ps", "-a", "-q", "--no-trunc"):
            return 0, (ID + "\n").encode(), ""
        if cmd[:5] == ("docker", "ps", "-a", "--format", "{{.Names}}"):    # the tail read's first check (plan 05)
            return 0, b"shop-php\n", ""
        if cmd[:3] in (("docker", "network", "ls"), ("docker", "volume", "ls")) or cmd[:2] in (
                ("docker", "stats"), ("docker", "events")):
            return 0, b"", ""
        if cmd[:2] == ("docker", "inspect") and "--format" in cmd:     # also actions2's `--type container --format`
            return 0, b"running\n", ""
        if cmd[:2] == ("docker", "inspect"):
            return 0, json.dumps([INSPECT]).encode(), ""
        if cmd[:2] == ("docker", "logs"):        # the tail read asks for --timestamps: one RFC 3339 time per line
            return 0, b"".join(b"2026-11-27T10:00:0%dZ %s\n" % (i, line)
                               for i, line in enumerate(LOGS.splitlines())), ""
        if cmd[:2] == ("docker", "stop"):
            return 0, b"shop-php\n", ""
        return 127, b"", "not found"
    return sh


class Bridge:
    """The probe's HTTP, sent to a TestClient with the server's token; headers come back lower-case."""

    def __init__(self, tc, token):
        self.tc, self.token, self.calls = tc, token, []

    def _send(self, method, path, headers, **kw):
        h = {"Authorization": f"Bearer {self.token}", **(headers or {})}
        r = self.tc.request(method, path, headers=h, **kw)
        self.calls.append((method, path, r.status_code))
        return r.status_code, r.content, {k.lower(): v for k, v in r.headers.items()}

    def __call__(self, method, path, body=None, headers=None):
        return self._send(method, path, headers, **({} if body is None else {"json": body}))

    def http(self, cfg, method, path, body=None, headers=None, limit=1 << 20, timeout=60):
        return self(method, path, body, headers)

    def http_raw(self, cfg, path, data, headers=None, limit=1 << 16, timeout=60):
        status, body, hdrs = self._send("POST", path, headers, content=data)
        return status, hdrs, body


def installed(api, monkeypatch, tmp_path, cfg_extra: dict | None = None) -> SimpleNamespace:
    """The zipapp loaded as root on server meridian, an inventory bundle built and uploaded (200)."""
    P = probeload.load(name=f"sp_e2e_{id(tmp_path)}")
    v = P.v2
    _stub_collection(P, monkeypatch, tmp_path)
    monkeypatch.setattr(P, "audit_data", lambda cfg, compose_files=None, days=90: audit(hostname="meridian-e2e"))
    cfg = json.loads((FIX / "config.json").read_text())
    cfg.update(server="meridian", url="https://sentinel.test", token=api["meridian"], project_roots=[str(FIX / "projects")],
               **(cfg_extra or {}))
    calls: list = []
    bridge = Bridge(api["tc"], api["meridian"])
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    monkeypatch.setattr(v["kit"], "sh", fake_docker(calls))
    monkeypatch.setattr(v["kit"], "probe_mode", lambda lg: "root")
    monkeypatch.setattr(P, "_http", bridge.http)
    monkeypatch.setattr(P, "_http_raw", bridge.http_raw)
    monkeypatch.setattr(P, "STATE", state)
    monkeypatch.setattr(v["sites"], "check_site", lambda cfg, site, addr="": dict(SITE_UP, site=site, addr=addr))
    v["live"].CURRENT.update(cfg=cfg, state=state)
    path = P.build_bundle("inventory", cfg, tmp_path / "out", state=state)
    assert post(api["tc"], api["meridian"], path.read_bytes()).status_code == 200
    return SimpleNamespace(P=P, v=v, cfg=cfg, state=state, calls=calls, bridge=bridge)


def test_e2e_uses_the_built_zipapp():
    assert zipfile.is_zipfile(probeload.PROBE)
    names = set(probeload.members(probeload.PROBE))
    assert {"__main__.py", "sentinel_probe/beat.py", "sentinel_probe/topology.py", "sentinel_probe/tail.py",
            "sentinel_probe/actions2.py"} <= names
    assert probeload.load(name="sp_e2e_v").__file__.startswith(str(probeload.PROBE))


def test_e2e_bundle_upload_and_beat(api, monkeypatch, tmp_path):
    e = installed(api, monkeypatch, tmp_path)
    assert ("docker", "ps", "-a", "-q", "--no-trunc") in e.calls
    # every command went through kit.sh (fake_docker) and is a declared command of a part; besides docker that is
    # disk's `nice -n 19 du -sxk` and gitfacts' `git --version` (plans 03/07), answered 127 here
    declared = [c for group in e.v["kit"].registry().values() for p in group.values() for c in p.commands]
    assert [c for c in e.calls if not any(c[:len(d)] == d for d in declared)] == []
    assert {c[0] for c in e.calls} <= {"docker", "nice", "git"}
    with closing(sdb.connect(api["s"].db_path)) as c:
        srv = servers.get(c, api["meridian_id"])
        v = metaprobe.view(c, api["s"], srv)
        assert v["version"] == probeload.VERSION and v["mode"] == "root"
        assert not [p for p in v["parts"] if p["status"] == "error"], v["parts"]
        assert "shop-php" in {r[0] for r in c.execute("SELECT name FROM containers WHERE server_id = ?", (srv["id"],))}
    e.v["beat"].step(e.cfg, e.state, {"status": 200, "paused": False, "decommission": False, "again": None,
                                       "reads": [], "dict": None})
    assert ("POST", "/api/probe/v1/beat", 200) in e.bridge.calls
    with closing(sdb.connect(api["s"].db_path)) as c:
        b = live.last_beat(c, api["meridian_id"])
        # rss_kib is ru_maxrss of the process the probe runs in: here the pytest process, which a long session grows
        # past 256 MiB; the 256 MiB gate is checked on the real server (canary.LIMIT_RSS_KIB, Task 7)
        assert b["probe"]["version"] == probeload.VERSION
        assert 0 < b["probe"]["rss_kib"] <= resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        assert servers.get(c, api["meridian_id"])["last_beat_at"]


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
