import json
import os
import re
import time

from tests import probeload


def open_fd(p):
    return os.open(p, os.O_RDONLY | os.O_NOFOLLOW)


def ctx(P, tmp_path, mode="collect", cfg=None):
    c = P.v2["kit"].make_ctx("audit", cfg or {"server": "t"}, tmp_path, tmp_path, mode, P)
    c.share["_put"] = {}
    c.put = lambda name, data: c.share["_put"].__setitem__(name, data)
    return c


def test_signature_ignores_volatile_parts():
    er = probeload.load().v2["errors"]
    a = '[2026-11-27 10:00:01] main.CRITICAL: Unable to open "/a/b.php" order 1234 id 0xdeadbeef12 in /var/www/shop/app/code/X.php'
    b = '[2026-11-28 23:59:59] main.CRITICAL: Unable to open "/c.php" order 98 id 0xcafebabe99 in /srv/other/app/code/X.php'
    assert er.signature(a) == er.signature(b) and re.fullmatch(r"[0-9a-f]{16}", er.signature(a))
    assert er.signature(a) != er.signature(a.replace("Unable to open", "Cannot write"))
    assert len(er.normalise("x" * 5000)) == 200 and er.normalise("ÄB") == "äb"


def test_first_run_starts_at_eof_then_reads_new(tmp_path):
    er = probeload.load().v2["errors"]
    log = tmp_path / "exception.log"; log.write_bytes(b"old ERROR line\n")
    cur, budget = {}, [er.READ_MAX]
    assert list(er.lines(open_fd(log), cur, budget)) == [] and cur["off"] == log.stat().st_size
    with log.open("ab") as f: f.write(b"new ERROR one\npartial")
    assert list(er.lines(open_fd(log), cur, budget)) == ["new ERROR one"]


def test_rotation_and_long_line(tmp_path):
    er = probeload.load().v2["errors"]
    log = tmp_path / "x.log"; log.write_bytes(b"a\n" * 1000)
    cur, budget = {}, [er.READ_MAX]
    list(er.lines(open_fd(log), cur, budget))
    log.unlink(); log.write_bytes(b"ERROR rotated\n")                      # new inode, smaller file
    assert list(er.lines(open_fd(log), cur, budget)) == ["ERROR rotated"]
    big = tmp_path / "big.log"; big.write_bytes(b"")
    cur2 = {}; list(er.lines(open_fd(big), cur2, budget))
    big.write_bytes(b"E" * (20 << 20) + b"\nERROR tail\n")
    t = time.monotonic()
    got = list(er.lines(open_fd(big), cur2, [er.READ_MAX + 64]))
    assert time.monotonic() - t < 3 and len(got[0]) == er.LINE_MAX and got[-1] == "ERROR tail"


def test_collector_rows_and_magento_filter(tmp_path, monkeypatch):
    P = probeload.load(); er = P.v2["errors"]
    root = tmp_path / "shop"; (root / "var/log").mkdir(parents=True)
    sysl = root / "var/log/system.log"; sysl.write_bytes(b"")
    c = ctx(P, tmp_path, cfg={"server": "t", "errors": True})
    c.share["discovery"] = {"projects": [{"name": "shop", "path": str(root), "kind": "magento2", "containers": []}]}
    monkeypatch.setattr(P.v2["kit"], "sh", lambda argv, **k: (0, b"", ""))
    er.collect_errors(c)                                                 # first run: cursors at EOF
    sysl.write_bytes(b"[x] main.INFO: fine\n" + b"[x] main.ERROR: boom 1\n" * 3 + b"[x] main.CRITICAL: password=hunter2\n")
    er.collect_errors(c)
    doc = json.loads(c.share["_put"]["meta/errors.json"])
    rows = {r["sample"][:20]: r for r in doc["errors"]}
    assert len(doc["errors"]) == 2 and rows["[x] main.ERROR: boom"]["count"] == 3
    assert all("hunter2" not in r["sample"] for r in doc["errors"]) and doc["errors"][0]["project"] == "shop"


def test_dry_run_non_root_never_raises(tmp_path, monkeypatch):
    P = probeload.load(); kit = P.v2["kit"]
    c = ctx(P, tmp_path, mode="dry-run", cfg={"server": "t", "error_logs": ["/root/secret.log"]}); c.root = False
    c.share["discovery"] = {"projects": [{"name": "x", "path": "/nonexistent", "kind": "laravel", "containers": ["a"]}]}
    monkeypatch.setattr(kit, "sh", lambda argv, **k: (1, b"", "permission denied"))
    kit.run_part(c, kit.registry()["collectors"]["errors"])
    assert not (tmp_path / "errors.json").exists()
