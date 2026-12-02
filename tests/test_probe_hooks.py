import argparse, datetime as dt, json, tarfile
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
    monkeypatch.setattr(p.os, "geteuid", lambda: 0)   # collect() refuses a non-root run outside user mode
    full, slim = tmp_path / "full.tar.gz", tmp_path / "slim.tar.gz"
    monkeypatch.setattr(p, "load_mode_config", lambda path, dry_run=False: {"server": "t"})
    monkeypatch.setattr(p, "resolve_kind", lambda kind, state: "audit")
    monkeypatch.setattr(p, "build_bundle", lambda *a, **k: (full.write_bytes(b"F"), full)[1])
    sent, failed = [], []
    monkeypatch.setattr(p, "upload", lambda cfg, path: sent.append(path) or (400 if path == slim else 503))
    p.HOOKS["pre_upload"] = lambda cfg, path: (slim.write_bytes(b"S"), slim)[1]
    p.HOOKS["upload_failed"] = lambda cfg, path, code: failed.append(code) or path.rename(tmp_path / "spool")
    p.collect(argparse.Namespace(kind="audit", dry_run=False, out=None, config=str(FIX / "config.json")))
    assert sent == [slim, full] and failed == [503]
    assert not full.exists() and not slim.exists() and (tmp_path / "spool").exists()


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
