# tests/test_probe_reads.py
import dataclasses
import datetime as dt
import gzip
import json
import pytest
from tests import probeload

NOW = dt.datetime(2026, 11, 27, 12, 0, tzinfo=dt.timezone.utc)


def item(**kw):
    d = {"id": "20261127-aaaa1111", "kind": "collect", "params": {"kind": "audit"}, "by": "own",
         "expires_at": "2026-11-27T12:02:00Z"}
    d.update(kw); return d


@pytest.fixture
def R():
    legacy = probeload.load()
    return legacy, legacy.v2["reads"]


def set_fn(legacy, monkeypatch, fn):
    """Part is frozen: swap the registry entry for a copy with another fn."""
    reg = legacy.v2["kit"].registry()["reads"]
    monkeypatch.setitem(reg, "collect", dataclasses.replace(reg["collect"], fn=fn))


@pytest.mark.parametrize("it,root,why", [
    ("x", True, "bad item"), (dict(item(), extra=1), True, "bad item"),
    (item(id="../../x"), True, "bad id"), (item(kind="shell"), True, "unknown kind"),
    (item(kind="tail"), True, "kind not enabled in config.json"),
    (item(expires_at="2026-11-27T11:59:00Z"), True, "expired"),
    (item(expires_at="2026-11-27T13:00:00Z"), True, "expired"),
    (item(expires_at="tomorrow"), True, "expired"),
    (item(kind="datastore", params={}), False, "plain-user mode"),
    (item(params=[]), True, "bad params")])
def test_check_read_refusals(R, it, root, why):
    legacy, reads = R
    assert reads.check_read(it, {"reads": ["collect", "datastore"]}, {}, NOW, root) == why


def test_check_read_ok_and_done(R):
    legacy, reads = R
    cfg = {"reads": ["collect"]}
    assert reads.check_read(item(), cfg, {}, NOW, True) is None
    assert reads.check_read(item(), cfg, {"20261127-aaaa1111": NOW.isoformat()}, NOW, True) == "already answered"


def test_answer_all_runs_once_and_refuses(R, tmp_path, monkeypatch):
    legacy, reads = R
    sent = []
    http = lambda m, p, b, h: sent.append((p, json.loads(gzip.decompress(b)))) or (200, b"", {})
    set_fn(legacy, monkeypatch, lambda ctx, params: {"started": True})
    cfg = {"reads": ["collect"]}
    items = [item(), item(id="20261127-bbbb2222", kind="tail"), item(id="bad id!")]
    assert reads.answer_all(cfg, tmp_path, items, True, now=NOW, http=http) == 2
    assert sent[0] == ("/api/probe/v1/reads/20261127-aaaa1111", {"ok": True, "error": "", "data": {"started": True}})
    assert sent[1][1]["ok"] is False and "kind not enabled" in sent[1][1]["error"]
    assert reads.answer_all(cfg, tmp_path, [item()], True, now=NOW, http=http) == 1
    assert sent[2][1]["error"] == "refused by the probe: already answered"
    done = json.loads((tmp_path / "reads-done.json").read_text())
    assert "20261127-aaaa1111" in done


def test_answer_all_part_errors_are_redacted(R, tmp_path, monkeypatch):
    legacy, reads = R
    sent = []
    http = lambda m, p, b, h: sent.append(json.loads(gzip.decompress(b))) or (200, b"", {})
    def boom(ctx, params):
        raise legacy.v2["kit"].Refused("password=hunter2 " + "x" * 500)
    set_fn(legacy, monkeypatch, boom)
    reads.answer_all({"reads": ["collect"]}, tmp_path, [item()], True, now=NOW, http=http)
    assert "hunter2" not in sent[0]["error"] and len(sent[0]["error"]) <= 300


def test_status_extra(R, tmp_path, monkeypatch):
    legacy, reads = R
    out = {"commands": ["pause"]}
    monkeypatch.setattr(legacy.v2["kit"], "probe_mode", lambda lg: "user")
    reads.status_extra(out, {"reads": ["collect"]}, tmp_path)
    assert out["commands"] == ["pause", "reads"] and out["reads"] == ["collect"] and out["mode"] == "user"


def test_nonroot_dry_run_never_raises(R, tmp_path):
    legacy, reads = R
    assert reads.answer_all({"reads": []}, tmp_path, [item(), None, 5], False, now=NOW,
                            http=lambda *a: (0, b"", {})) == 0


def test_collect_part_only_marks(R, tmp_path, monkeypatch):
    legacy, reads = R
    ran = []
    monkeypatch.setattr(legacy, "collect", lambda a: ran.append(a.kind) or 0)
    kit = legacy.v2["kit"]
    ctx = kit.make_ctx("read", {"reads": ["collect"]}, None, str(tmp_path), "collect", legacy)
    assert reads.collect(ctx, {"kind": "inventory"}) == {"started": True}
    assert ran == [] and (tmp_path / "collect-want").read_text() == "inventory"
    for bad in ({}, {"kind": "shell"}, {"kind": "audit", "x": 1}, {"kind": ["audit"]}):
        with pytest.raises(kit.Refused, match="bad params"):
            reads.collect(ctx, bad)


def test_run_wanted_once_and_gap(R, tmp_path, monkeypatch):
    legacy, reads = R
    ran = []
    monkeypatch.setattr(legacy, "collect", lambda a: ran.append((a.kind, a.dry_run)) or 0)
    assert reads.run_wanted({}, tmp_path, now=NOW) is None
    (tmp_path / "collect-want").write_text("inventory")
    assert reads.run_wanted({}, tmp_path, now=NOW) == 0 and ran == [("inventory", False)]
    assert not (tmp_path / "collect-want").exists()
    (tmp_path / "collect-want").write_text("audit")
    assert reads.run_wanted({}, tmp_path, now=NOW + dt.timedelta(minutes=5)) is None and len(ran) == 1
    (tmp_path / "collect-want").write_text("rm -rf /")
    assert reads.run_wanted({}, tmp_path, now=NOW + dt.timedelta(minutes=30)) is None and len(ran) == 1
