import hashlib
import io
import json
import os
import tarfile
import time

from tests import probeload


def sha(b):
    return hashlib.sha256(b).hexdigest()


def tar_of(path, members, kind):
    files = [{"path": n, "size": len(b), "sha256": sha(b)} for n, b in members.items()]
    man = json.dumps({"schema": 1, "kind": kind, "files": files}).encode()
    with tarfile.open(path, "w:gz") as t:
        for n, b in [("manifest.json", man)] + list(members.items()):
            ti = tarfile.TarInfo(n)
            ti.size = len(b)
            t.addfile(ti, io.BytesIO(b))
    return path


def members(path):
    with tarfile.open(path, "r:gz") as t:
        names = t.getnames()
        man = json.loads(t.extractfile("manifest.json").read())
    return names, man


def test_spool_newest_wins_and_4xx_dropped(tmp_path, monkeypatch):
    P = probeload.load(); ob = P.v2["outbox"]; monkeypatch.setattr(P, "STATE", tmp_path)
    for k, code in ((1, 0), (2, 503)):
        tar = tmp_path / f"t-audit-2026112{k}T000000Z.tar.gz"; tar.write_bytes(b"a%d" % k)
        ob.spool({}, tar, code)
    assert (tmp_path / "outbox/audit.tar.gz").read_bytes() == b"a2"
    tar = tmp_path / "t-inventory-20261123T000000Z.tar.gz"; tar.write_bytes(b"i")
    ob.spool({}, tar, 401)
    assert not (tmp_path / "outbox/inventory.tar.gz").exists()


def test_retry_pacing_age_and_no_marker(tmp_path, monkeypatch):
    P = probeload.load(); ob = P.v2["outbox"]; monkeypatch.setattr(P, "STATE", tmp_path)
    (tmp_path / "outbox").mkdir(); inv = tmp_path / "outbox/inventory.tar.gz"; inv.write_bytes(b"i")
    old = tmp_path / "outbox/audit.tar.gz"; old.write_bytes(b"a"); os.utime(old, (time.time() - 7 * 3600,) * 2)
    sent = []
    monkeypatch.setattr(P, "upload", lambda cfg, path, sleep=None: (sent.append(path.name), 200)[1])
    ob.step({}, tmp_path, {}); ob.step({}, tmp_path, {})
    assert not old.exists() and sent == ["inventory.tar.gz"] and not inv.exists()
    assert (tmp_path / "last-inventory").exists() and not list((tmp_path / "update").glob("ok-upload-*"))
    (tmp_path / "outbox/audit.tar.gz").write_bytes(b"a")
    ob.step({}, tmp_path, {})
    assert sent == ["inventory.tar.gz"]                                  # .tried is younger than 300 s


def test_decommission_drops_everything(tmp_path):
    P = probeload.load(); ob = P.v2["outbox"]
    (tmp_path / "outbox").mkdir(); (tmp_path / "outbox/audit.tar.gz").write_bytes(b"a")
    assert ob.drop_all in P.v2["live"].ON_DECOMMISSION
    ob.drop_all(tmp_path)
    assert list((tmp_path / "outbox").iterdir()) == []


def test_pre_upload_slim_tar(tmp_path, monkeypatch):
    P = probeload.load(); ob = P.v2["outbox"]; monkeypatch.setattr(P, "STATE", tmp_path)
    big, small = b"x" * 70_000, b"y" * 10
    tar = tar_of(tmp_path / "t-inventory-20261124T000000Z.tar.gz",
                 {"images/abc/big": big, "images/abc/small": small, "samples/s": big}, "inventory")
    asked = []
    def http_raw(cfg, path, data, headers=None, limit=1 << 16, timeout=60):
        asked.append(json.loads(data)); return (200, {}, json.dumps({"have": [sha(big), "f" * 64]}).encode())
    monkeypatch.setattr(P, "_http_raw", http_raw)
    slim = ob.pre_upload({}, tar)
    assert [f["name"] for f in asked[0]["files"]] == ["images/abc/big"]
    names, man = members(slim)
    assert "images/abc/big" not in names and "samples/s" in names and "images/abc/small" in names
    assert {f["path"]: f.get("reuse") for f in man["files"]}["images/abc/big"] is True
    audit = tar_of(tmp_path / "t-audit-20261124T000000Z.tar.gz", {"images/abc/big": big}, "audit")
    assert ob.pre_upload({}, audit) == audit
    monkeypatch.setattr(P, "_http_raw", lambda *a, **k: (500, {}, b""))
    assert ob.pre_upload({}, tar) == tar
