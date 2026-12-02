"""sentinel/probereleases.py: signed probe releases stored by Sentinel (table, files, CLI). Throwaway keys only."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat

import pytest

from sentinel import probereleases
from sentinel.config import Settings
from sentinel.db import connect

from .relsig_util import load_relsig, make_key, openssl_sign

relsig = load_relsig()
NAMES = ("manifest.json", "manifest.sig", "sentinel-probe.py")


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    pem, n = make_key(tmp_path_factory.mktemp("rel-key"))
    other, _ = make_key(tmp_path_factory.mktemp("rel-other"))
    return {"pem": pem, "n": n, "other": other}


@pytest.fixture
def key_file(tmp_path, keys, monkeypatch):
    p = tmp_path / "release-key.json"
    p.write_text(relsig.key_json(keys["n"]))
    monkeypatch.setattr(probereleases, "KEY_FILE", p)
    return p


@pytest.fixture
def settings(tmp_path):
    return Settings(db_path=tmp_path / "data" / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)


@pytest.fixture
def conn(settings):
    c = connect(settings.db_path)
    yield c
    c.close()


def manifest(seq: int, version: str, payload: bytes, **over) -> bytes:
    m = {"format": 1, "version": version, "seq": seq, "sha256": hashlib.sha256(payload).hexdigest(),
         "size": len(payload), "min_python": "3.9", "min_from_seq": 1, "needs_reinstall": False,
         "released_at": "2026-12-01T10:00:00Z", "changelog": f"- release {version}"}
    m.update(over)
    return (json.dumps(m, indent=1, sort_keys=True) + "\n").encode()


def make_files(keys, seq: int, version: str, payload: bytes = b"print('probe')\n", sign_with=None,
               **over) -> dict:
    raw = manifest(seq, version, payload, **over)
    return {"manifest.json": raw, "manifest.sig": openssl_sign(sign_with or keys["pem"], raw),
            "sentinel-probe.py": payload}


def write_dir(src, name, files: dict) -> None:
    """probe/releases/<name>/ as tools/probe_release.py sign writes it."""
    d = src / str(name)
    d.mkdir(parents=True)
    for n, data in files.items():
        (d / n).write_bytes(data)


def audit_rows(conn, action):
    return [r["detail"] for r in conn.execute("SELECT detail FROM audit WHERE action = ? ORDER BY id", (action,))]


# --- add --------------------------------------------------------------------------------------

def test_add_ok_stores_files_and_row(conn, settings, keys, key_file):
    payload = b"#!/usr/bin/env python3\nprint('probe 1.2.0')\n"
    files = make_files(keys, 7, "1.2.0", payload, min_from_seq=5, changelog="- One.\n- Two.")
    assert probereleases.add_files(conn, settings, files, "bob", "1.2.3.4") == 7
    d = probereleases.releases_dir(settings) / "7"
    assert d == settings.db_path.parent / "probe-releases" / "7"
    for name in NAMES:
        assert (d / name).read_bytes() == files[name]
        assert stat.S_IMODE((d / name).stat().st_mode) == 0o640
        assert probereleases.file_path(settings, 7, name) == d / name
    assert stat.S_IMODE(d.stat().st_mode) == 0o750
    assert sorted(p.name for p in d.parent.iterdir()) == ["7"]           # no temp dir left over
    r = probereleases.get(conn, 7)
    sha = hashlib.sha256(payload).hexdigest()
    assert (r["version"], r["sha256"], r["size"], r["min_from_seq"], r["needs_reinstall"], r["min_python"],
            r["released_at"], r["changelog"], r["uploaded_by"], r["yanked_at"]) == (
        "1.2.0", sha, len(payload), 5, 0, "3.9", "2026-12-01T10:00:00Z", "- One.\n- Two.", "bob", None)
    assert r["manifest"].encode() == files["manifest.json"] and r["uploaded_at"]
    assert audit_rows(conn, "probe release added") == [f"1.2.0 (seq 7) sha256 {sha[:12]}"]


def test_add_refuses_without_key(conn, settings, keys, tmp_path, monkeypatch):
    monkeypatch.setattr(probereleases, "KEY_FILE", tmp_path / "missing.json")
    assert probereleases.release_key() is None
    with pytest.raises(probereleases.ReleaseError, match="no release key configured"):
        probereleases.add_files(conn, settings, make_files(keys, 7, "1.2.0"), "bob", None)
    assert probereleases.listing(conn) == []
    assert not probereleases.releases_dir(settings).exists()


def test_release_key_invalid(tmp_path, monkeypatch):
    p = tmp_path / "release-key.json"
    p.write_text('{"alg": "rsa-pkcs1v15-sha256"}')
    monkeypatch.setattr(probereleases, "KEY_FILE", p)
    with pytest.raises(probereleases.ReleaseError):
        probereleases.release_key()


def _assert_nothing_stored(conn, settings):
    assert probereleases.listing(conn) == []
    d = probereleases.releases_dir(settings)
    assert not d.exists() or list(d.iterdir()) == []
    assert audit_rows(conn, "probe release added") == []


def test_add_refuses_bad_signature(conn, settings, keys, key_file):
    with pytest.raises(probereleases.ReleaseError, match="signature"):
        probereleases.add_files(conn, settings, make_files(keys, 7, "1.2.0", sign_with=keys["other"]), "bob", None)
    _assert_nothing_stored(conn, settings)


def test_add_refuses_tampered_probe(conn, settings, keys, key_file):
    raw = manifest(7, "1.2.0", b"print('good')\n")
    data = {"manifest.json": raw, "manifest.sig": openssl_sign(keys["pem"], raw),
            "sentinel-probe.py": b"print('evil')\n"}
    with pytest.raises(probereleases.ReleaseError, match="sha256"):
        probereleases.add_files(conn, settings, data, "bob", None)
    _assert_nothing_stored(conn, settings)


def test_add_refuses_lower_or_equal_seq(conn, settings, keys, key_file):
    probereleases.add_files(conn, settings, make_files(keys, 7, "1.2.0"), "bob", None)
    for seq, version in ((7, "1.3.0"), (6, "1.1.9"), (1, "1.4.0")):
        with pytest.raises(probereleases.ReleaseError, match="seq"):
            probereleases.add_files(conn, settings, make_files(keys, seq, version), "bob", None)
    assert [r["seq"] for r in probereleases.listing(conn)] == [7]
    assert sorted(p.name for p in probereleases.releases_dir(settings).iterdir()) == ["7"]


def test_add_refuses_duplicate_version(conn, settings, keys, key_file):
    probereleases.add_files(conn, settings, make_files(keys, 7, "1.2.0"), "bob", None)
    with pytest.raises(probereleases.ReleaseError, match="1.2.0"):
        probereleases.add_files(conn, settings, make_files(keys, 8, "1.2.0"), "bob", None)
    assert [r["seq"] for r in probereleases.listing(conn)] == [7]


def test_add_refuses_leftover_dir(conn, settings, keys, key_file):
    """A directory for the seq that is not in the table (a crash between rename and insert) is not overwritten."""
    (probereleases.releases_dir(settings) / "7").mkdir(parents=True)
    with pytest.raises(probereleases.ReleaseError, match="exists"):
        probereleases.add_files(conn, settings, make_files(keys, 7, "1.2.0"), "bob", None)
    assert probereleases.listing(conn) == []


def test_listing_counts_servers_and_orders_newest_first(conn, settings, keys, key_file):
    from sentinel import servers
    probereleases.add_files(conn, settings, make_files(keys, 7, "1.2.0", b"a\n"), "bob", None)
    probereleases.add_files(conn, settings, make_files(keys, 9, "1.3.0", b"b\n"), "bob", None)
    sid, _ = servers.add(conn, "meridian", "MERIDIAN", "5.6.7.8", 22)
    conn.execute("UPDATE servers SET probe_sha256 = ? WHERE id = ?", (hashlib.sha256(b"a\n").hexdigest(), sid))
    rows = probereleases.listing(conn)
    assert [(r["seq"], r["servers_on"]) for r in rows] == [(9, 0), (7, 1)]


# --- read_release_dir -------------------------------------------------------------------------

def _good(d):
    write_dir(d, "7", {"manifest.json": b"{}", "manifest.sig": b"s" * 384, "sentinel-probe.py": b"p"})
    return d / "7"


def _bad_symlink(d):
    r = _good(d)
    (r / "sentinel-probe.py").unlink()
    (r / "sentinel-probe.py").symlink_to("/etc/passwd")
    return r


def _bad_dir_symlink(d):
    r = _good(d)
    (d / "8").symlink_to(r)
    return d / "8"


def _bad_member_dir(d):
    r = _good(d)
    (r / "sentinel-probe.py").unlink()
    (r / "sentinel-probe.py").mkdir()
    return r


def _bad_extra(d):
    r = _good(d)
    (r / "extra.txt").write_bytes(b"x")
    return r


def _bad_missing(d):
    r = _good(d)
    (r / "manifest.sig").unlink()
    return r


def _bad_size(name, size):
    def f(d):
        r = _good(d)
        (r / name).write_bytes(b"x" * size)
        return r
    return f


BAD_DIRS = {
    "symlink_file": _bad_symlink,
    "symlink_dir": _bad_dir_symlink,
    "member_is_dir": _bad_member_dir,
    "extra_file": _bad_extra,
    "missing_file": _bad_missing,
    "probe_too_large": _bad_size("sentinel-probe.py", relsig.MAX_PROBE + 1),
    "manifest_too_large": _bad_size("manifest.json", relsig.MAX_MANIFEST + 1),
    "sig_too_large": _bad_size("manifest.sig", 385),
    "a_file": lambda d: d.mkdir() or (d / "7").write_bytes(b"x") and d / "7",
}


@pytest.mark.parametrize("case", sorted(BAD_DIRS))
def test_read_release_dir_refuses(tmp_path, case):
    with pytest.raises(probereleases.ReleaseError):
        probereleases.read_release_dir(BAD_DIRS[case](tmp_path / "src"))


def test_read_release_dir_ok(tmp_path):
    files = probereleases.read_release_dir(_good(tmp_path / "src"))
    assert files == {"manifest.json": b"{}", "manifest.sig": b"s" * 384, "sentinel-probe.py": b"p"}


def test_file_path_refuses_other_names(settings):
    for name in ("../w.db", "release-key.json", "manifest.json/.."):
        with pytest.raises(probereleases.ReleaseError):
            probereleases.file_path(settings, 7, name)


# --- yank -------------------------------------------------------------------------------------

def test_yank_marks_and_audits(conn, settings, keys, key_file):
    probereleases.add_files(conn, settings, make_files(keys, 7, "1.2.0"), "bob", None)
    assert probereleases.yank(conn, 7, "bob", "1.2.3.4") is True
    r = probereleases.get(conn, 7)
    assert r["yanked_at"] and r["yanked_by"] == "bob"
    first = r["yanked_at"]
    assert probereleases.yank(conn, 7, "ana", None) is False                  # twice: no-op
    r = probereleases.get(conn, 7)
    assert (r["yanked_at"], r["yanked_by"]) == (first, "bob")
    assert audit_rows(conn, "probe release yanked") == ["1.2.0 (seq 7)"]
    with pytest.raises(probereleases.ReleaseError):
        probereleases.yank(conn, 99, "bob", None)


def test_yank_and_restore_take_only_the_state_they_read(conn, settings, keys, key_file, monkeypatch):
    """Two owners pressing at once: the UPDATE takes only a release still in the state that was read, so the
    loser changes nothing and writes no audit row (the release row is read before the UPDATE)."""
    probereleases.add_files(conn, settings, make_files(keys, 7, "1.2.0"), "git", None)
    active = probereleases.get(conn, 7)
    assert probereleases.yank(conn, 7, "bob", None) is True
    yanked = probereleases.get(conn, 7)
    monkeypatch.setattr(probereleases, "get", lambda c, seq: active)          # read before bob's yank
    assert probereleases.yank(conn, 7, "ana", None) is False
    assert audit_rows(conn, "probe release yanked") == ["1.2.0 (seq 7)"]
    monkeypatch.undo()
    assert probereleases.get(conn, 7)["yanked_by"] == "bob"
    assert probereleases.restore(conn, 7, "bob", None) is True
    monkeypatch.setattr(probereleases, "get", lambda c, seq: yanked)          # read before bob's restore
    assert probereleases.restore(conn, 7, "ana", None) is False
    monkeypatch.undo()
    assert len(audit_rows(conn, "probe release restored")) == 1
    assert probereleases.get(conn, 7)["yanked_at"] is None and not conn.in_transaction


def test_restore_undoes_yank_and_audits(conn, settings, keys, key_file):
    from sentinel import probeupdates
    probereleases.add_files(conn, settings, make_files(keys, 7, "1.2.0"), "git", None)
    assert probereleases.restore(conn, 7, "bob", None) is False               # active: no-op, no audit row
    assert audit_rows(conn, "probe release restored") == []
    probereleases.yank(conn, 7, "bob", "1.2.3.4")
    assert probeupdates.latest_seq(conn) is None
    assert probereleases.restore(conn, 7, "ana", "1.2.3.5") is True
    r = probereleases.get(conn, 7)
    assert (r["yanked_at"], r["yanked_by"]) == (None, None)
    assert probeupdates.latest_seq(conn) == 7                                  # offerable again
    [row] = audit_rows(conn, "probe release restored")
    assert row.startswith("1.2.0 (seq 7), yanked ") and row.endswith(" by bob")
    assert probereleases.restore(conn, 7, "ana", None) is False               # twice: no-op
    assert len(audit_rows(conn, "probe release restored")) == 1
    with pytest.raises(probereleases.ReleaseError):
        probereleases.restore(conn, 99, "bob", None)


# --- CLI --------------------------------------------------------------------------------------

def test_cli_import_list_yank_restore(settings, keys, key_file, tmp_path, monkeypatch, capsys):
    from sentinel.__main__ import main
    monkeypatch.setenv("SENTINEL_DB", str(settings.db_path))
    src = tmp_path / "releases"
    monkeypatch.setattr(probereleases, "SOURCE_DIR", src)
    write_dir(src, 7, make_files(keys, 7, "1.2.0"))
    assert main(["probe-release", "import"]) == 0
    assert json.loads(capsys.readouterr().out)["probe_releases"]["imported"] == [7]
    assert main(["probe-release", "import"]) == 0                        # again: unchanged
    assert json.loads(capsys.readouterr().out)["probe_releases"]["unchanged"] == [7]
    assert main(["probe-release", "list"]) == 0
    out = capsys.readouterr().out
    assert "1.2.0" in out and "7" in out
    assert main(["probe-release", "yank", "7"]) == 0
    assert "seq 7 yanked" in capsys.readouterr().out
    assert main(["probe-release", "yank", "7"]) == 0                       # again: nothing changes
    assert "seq 7 is already yanked: nothing changed" in capsys.readouterr().out
    main(["probe-release", "list"])
    assert "yanked" in capsys.readouterr().out
    assert main(["probe-release", "restore", "7"]) == 0
    assert "seq 7 restored" in capsys.readouterr().out
    main(["probe-release", "list"])
    assert "active" in capsys.readouterr().out
    assert main(["probe-release", "restore", "7"]) == 0                    # not yanked: nothing changed
    assert "not yanked" in capsys.readouterr().out
    with pytest.raises(SystemExit) as e:
        main(["probe-release", "restore", "99"])
    assert "no release with seq 99" in str(e.value.code)
    write_dir(src, 8, make_files(keys, 8, "1.3.0", sign_with=keys["other"]))
    with pytest.raises(SystemExit) as e:                     # a refused release: exit 1, reason on stderr
        main(["probe-release", "import"])
    assert e.value.code == 1 and "probe/releases/8: refused" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(["probe-release", "add", "x.tar"])               # the upload path is gone
    c = connect(settings.db_path)
    try:
        assert [r["uploaded_by"] for r in c.execute("SELECT uploaded_by FROM probe_releases")] == ["git"]
        assert [tuple(r) for r in c.execute("SELECT username, action FROM audit WHERE action LIKE 'probe release%'"
                                            " ORDER BY id")] \
            == [("git", "probe release added"), ("cli", "probe release yanked"), ("cli", "probe release restored")]
    finally:
        c.close()


def test_schema_is_idempotent(settings):
    connect(settings.db_path).close()
    c = connect(settings.db_path)
    try:
        cols = [r[1] for r in c.execute("PRAGMA table_info(probe_releases)")]
        assert cols == ["seq", "version", "sha256", "size", "manifest", "min_from_seq", "needs_reinstall",
                        "min_python", "released_at", "changelog", "uploaded_at", "uploaded_by", "yanked_at",
                        "yanked_by"]
    finally:
        c.close()


# --- failures while storing (review I1): nothing left behind, a ReleaseError, a retry works --------

def _left_behind(conn, settings):
    d = probereleases.releases_dir(settings)
    return (sorted(p.name for p in d.iterdir()) if d.exists() else [],
            conn.execute("SELECT COUNT(*) FROM probe_releases").fetchone()[0],
            len(audit_rows(conn, "probe release added")))


def test_failed_insert_leaves_nothing_and_retry_works(conn, settings, keys, key_file):
    conn.execute("CREATE TEMP TRIGGER boom BEFORE INSERT ON probe_releases BEGIN SELECT RAISE(ABORT, 'boom'); END")
    data = make_files(keys, 7, "1.2.0")
    with pytest.raises(probereleases.ReleaseError, match="nothing was stored"):
        probereleases.add_files(conn, settings, data, "bob", None)
    assert _left_behind(conn, settings) == ([], 0, 0)
    conn.execute("DROP TRIGGER boom")
    assert probereleases.add_files(conn, settings, data, "bob", None) == 7
    assert _left_behind(conn, settings) == (["7"], 1, 1)


def test_failed_audit_rolls_back_and_removes_files(conn, settings, keys, key_file, monkeypatch):
    def locked(*a, **k):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(probereleases, "audit", locked)
    with pytest.raises(probereleases.ReleaseError, match="database is locked"):
        probereleases.add_files(conn, settings, make_files(keys, 7, "1.2.0"), "bob", None)
    assert _left_behind(conn, settings) == ([], 0, 0)


def test_failed_rename_rolls_back(conn, settings, keys, key_file, monkeypatch):
    def no_rename(a, b):
        raise OSError(39, "Directory not empty")
    monkeypatch.setattr(probereleases.os, "rename", no_rename)
    with pytest.raises(probereleases.ReleaseError, match="nothing was stored"):
        probereleases.add_files(conn, settings, make_files(keys, 7, "1.2.0"), "bob", None)
    monkeypatch.undo()
    assert _left_behind(conn, settings) == ([], 0, 0)


def test_concurrent_same_seq_is_a_release_error(conn, settings, keys, key_file, monkeypatch):
    """Another import stored seq 7 between our checks and our insert: ReleaseError, its files untouched."""
    other = connect(settings.db_path)
    data = make_files(keys, 7, "1.2.0")
    real_mkdtemp = probereleases.tempfile.mkdtemp

    def racing_mkdtemp(**kw):
        monkeypatch.setattr(probereleases.tempfile, "mkdtemp", real_mkdtemp)
        probereleases.add_files(other, settings, data, "ana", None)        # the other upload wins
        return real_mkdtemp(**kw)
    monkeypatch.setattr(probereleases.tempfile, "mkdtemp", racing_mkdtemp)
    try:
        with pytest.raises(probereleases.ReleaseError):
            probereleases.add_files(conn, settings, data, "bob", None)
    finally:
        other.close()
    assert _left_behind(conn, settings) == (["7"], 1, 1)
    assert probereleases.get(conn, 7)["uploaded_by"] == "ana"
    files = data
    for name in NAMES:
        assert probereleases.file_path(settings, 7, name).read_bytes() == files[name]


# --- import from probe/releases/ (releases come only through git) ----------------------------------

@pytest.fixture
def src(tmp_path, monkeypatch):
    d = tmp_path / "releases"
    d.mkdir()
    (d / "README.md").write_text("doc\n")
    monkeypatch.setattr(probereleases, "SOURCE_DIR", d)
    return d


def test_import_in_seq_order_and_idempotent(conn, settings, keys, key_file, src):
    for seq, version in ((10, "1.10.0"), (9, "1.9.0"), (2, "1.2.0")):        # 10 after 9 (numeric, not text)
        write_dir(src, seq, make_files(keys, seq, version, f"v{version}\n".encode()))
    assert probereleases.import_releases(conn, settings) == {"imported": [2, 9, 10], "unchanged": [], "refused": []}
    assert [r["seq"] for r in probereleases.listing(conn)] == [10, 9, 2]
    assert probereleases.get(conn, 9)["uploaded_by"] == "git"
    for name in NAMES:
        assert probereleases.file_path(settings, 9, name).read_bytes() == (src / "9" / name).read_bytes()
    assert probereleases.import_releases(conn, settings) == {"imported": [], "unchanged": [2, 9, 10], "refused": []}
    assert len(audit_rows(conn, "probe release added")) == 3
    last = probereleases.last_import(conn)
    assert last["unchanged"] == [2, 9, 10] and last["at"]


def test_import_skips_invalid_and_keeps_going(conn, settings, keys, key_file, src, caplog):
    write_dir(src, 3, make_files(keys, 3, "1.3.0", sign_with=keys["other"]))   # wrong key
    write_dir(src, 4, make_files(keys, 5, "1.4.0"))                             # manifest seq ≠ directory
    write_dir(src, "x7", make_files(keys, 7, "1.7.0"))                          # not a seq
    write_dir(src, 8, make_files(keys, 8, "1.8.0"))                             # fine
    (src / ".9-tmp").mkdir()                                                    # an interrupted sign: ignored
    with caplog.at_level("ERROR", logger="sentinel.probereleases"):
        res = probereleases.import_releases(conn, settings)
    assert res["imported"] == [8]
    assert [name for name, _ in res["refused"]] == ["3", "4", "x7"]
    assert "signature" in res["refused"][0][1] and "seq 5" in res["refused"][1][1]
    assert sum("refused" in r.message for r in caplog.records) == 3
    assert sorted(p.name for p in probereleases.releases_dir(settings).iterdir()) == ["8"]
    assert probereleases.last_import(conn)["refused"] == res["refused"]


def test_import_refuses_changed_bytes_for_known_seq(conn, settings, keys, key_file, src, caplog):
    write_dir(src, 7, make_files(keys, 7, "1.2.0", b"good\n"))
    probereleases.import_releases(conn, settings)
    stored = {n: probereleases.file_path(settings, 7, n).read_bytes() for n in NAMES}
    for n, data in make_files(keys, 7, "1.2.0", b"other\n").items():          # re-signed, other bytes, same seq
        (src / "7" / n).write_bytes(data)
    with caplog.at_level("ERROR", logger="sentinel.probereleases"):
        res = probereleases.import_releases(conn, settings)
    assert res["imported"] == [] and res["unchanged"] == []
    assert res["refused"][0][0] == "7" and "other bytes" in res["refused"][0][1]
    assert any(r.levelname == "ERROR" and "other bytes" in r.message for r in caplog.records)
    assert {n: probereleases.file_path(settings, 7, n).read_bytes() for n in NAMES} == stored


def test_import_without_key_refuses_all(conn, settings, keys, src, tmp_path, monkeypatch):
    monkeypatch.setattr(probereleases, "KEY_FILE", tmp_path / "missing.json")
    write_dir(src, 7, make_files(keys, 7, "1.2.0"))
    res = probereleases.import_releases(conn, settings)
    assert res["imported"] == [] and "no release key" in res["refused"][0][1]


def test_import_missing_source_dir(conn, settings, tmp_path, monkeypatch):
    monkeypatch.setattr(probereleases, "SOURCE_DIR", tmp_path / "nope")
    assert probereleases.import_releases(conn, settings) == {"imported": [], "unchanged": [], "refused": []}


def test_import_safely_never_raises(conn, settings, monkeypatch, caplog):
    def boom(*a, **k):
        raise RuntimeError("disk on fire")
    monkeypatch.setattr(probereleases, "import_releases", boom)
    with caplog.at_level("ERROR", logger="sentinel.probereleases"):
        assert probereleases.import_safely(conn, settings) is None
    assert "import failed" in caplog.text


def test_repo_has_releases_dir_and_image_copies_it():
    from .relsig_util import ROOT
    assert (ROOT / "probe" / "releases" / "README.md").is_file()
    assert "COPY probe/releases/ ./probe/releases/" in (ROOT / "Dockerfile").read_text().splitlines()
    assert probereleases.SOURCE_DIR == ROOT / "probe" / "releases"


def test_sync_imports_releases(settings, keys, key_file, src, tmp_path, monkeypatch, capsys):
    """sync imports first; a missing collector run later does not undo it."""
    from sentinel.__main__ import main
    monkeypatch.setenv("SENTINEL_DB", str(settings.db_path))
    monkeypatch.setenv("SENTINEL_INBOX", str(tmp_path / "empty-inbox"))
    write_dir(src, 7, make_files(keys, 7, "1.2.0"))
    with pytest.raises(SystemExit):
        main(["sync", "--no-mail"])
    c = connect(settings.db_path)
    try:
        assert [r["seq"] for r in probereleases.listing(c)] == [7]
    finally:
        c.close()
