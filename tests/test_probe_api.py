"""Multi-server part 1, task 7: the probe upload API (token per server, safe unpack, audit ingest, scan queue)."""
import gzip
import hashlib
import io
import itertools
import json
import tarfile

import pytest
from fastapi.testclient import TestClient

from sentinel import hostaudit, probeapi, servers
from sentinel.db import connect
from tests.test_phase23 import audit, settings_for

URL = "/api/probe/v1/upload"


@pytest.fixture
def api(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    meridian, meridian_token = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    birch, birch_token = servers.add(c, "birch", "Birch", "192.0.2.20", 22)
    c.close()
    hostaudit._cache.clear()
    from sentinel.web import create_app
    return {"tc": TestClient(create_app(s)), "s": s, "data": tmp_path, "meridian": meridian_token,
            "birch": birch_token, "meridian_id": meridian, "birch_id": birch}


def _ti(name, size=0, type_=tarfile.REGTYPE, **kw):
    ti = tarfile.TarInfo(name)
    ti.size, ti.type, ti.mode = size, type_, 0o755 if type_ == tarfile.DIRTYPE else 0o644
    for k, v in kw.items():
        setattr(ti, k, v)
    return ti


def bundle(server="meridian", kind="audit", files=None, extra=(), tamper=None, hostname="meridian-host"):
    """A bundle laid out like probe.build_bundle: manifest.json first, then dirs, then files.
    extra: (TarInfo, bytes | None) members added after, not listed; tamper(manifest) edits the manifest."""
    files = dict(files or {})
    files.setdefault("audit.json", json.dumps(audit(hostname=hostname)).encode())
    files.setdefault("host/facts.json", json.dumps({"server": server, "kind": kind}).encode())
    if kind == "inventory":
        files.setdefault("host/var/lib/dpkg/status", b"Package: bash\nStatus: install ok installed\n")
        files.setdefault("images/abc123/var/lib/dpkg/status", b"Package: libc6\n")
        files.setdefault("projects/shop/composer.lock", b"{}")
    dirs = sorted({"/".join(p.split("/")[:i]) for p in files for i in range(1, p.count("/") + 1)})
    manifest = {"schema": 1, "kind": kind, "server": server,
                "identity": {"version": "1.0", "sha256": "f" * 64, "variant": "full", "hostname": hostname,
                             "collected_at": "2026-11-24T10:00:00+00:00"},
                "status": {"version": "1.0", "actions": ["remove_key"], "ban": {"method": "none", "active": False},
                           "update_container": "not enabled in the config"},
                "files": [{"path": p, "size": len(b), "sha256": hashlib.sha256(b).hexdigest()}
                          for p, b in sorted(files.items())]}
    if tamper:
        tamper(manifest)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        mj = json.dumps(manifest).encode()
        t.addfile(_ti("manifest.json", len(mj)), io.BytesIO(mj))
        for d in dirs:
            t.addfile(_ti(d, type_=tarfile.DIRTYPE))
        for p, b in sorted(files.items()):
            t.addfile(_ti(p, len(b)), io.BytesIO(b))
        for ti, b in extra:
            t.addfile(ti, io.BytesIO(b) if b is not None else None)
    return buf.getvalue()


def post(tc, token, body, **kw):
    headers = {"Authorization": f"Bearer {token}"} if token is not None else {}
    return tc.post(URL, content=body, headers={**headers, "Content-Type": "application/gzip"}, **kw)


def db(api):
    return connect(api["s"].db_path)


def row(api, sid):
    with db(api) as c:
        return servers.get(c, sid)


def probe_dirs(api, slug):
    d = api["data"] / "probe" / slug
    return sorted(p.name for p in d.iterdir()) if d.exists() else []


def counts(api):
    with db(api) as c:
        return {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("ssh_keys", "events")}


def test_token_isolation(api):
    tc = api["tc"]
    r = post(tc, api["meridian"], bundle(server="birch"))
    assert r.status_code == 400
    assert probe_dirs(api, "birch") == [] and probe_dirs(api, "meridian") == []
    assert not (hostaudit.audit_dir(api["s"], {"id": 3, "slug": "birch"}) / "audit.json").exists()
    assert row(api, api["birch_id"])["last_upload_at"] is None
    assert "birch" in row(api, api["meridian_id"])["last_error"]

    with db(api) as c:
        servers.set_enabled(c, api["birch_id"], False)
        old = api["meridian"]
        servers.rotate(c, api["meridian_id"])
    body = bundle()
    for token in (None, "", "sp_nope", api["birch"], old):
        assert post(tc, token, body).status_code == 401
    assert tc.post(URL, content=body, headers={"Authorization": f"Basic {old}"}).status_code == 401
    with db(api) as c:
        refused = c.execute("SELECT * FROM audit WHERE action = 'probe token refused'").fetchall()
        assert len(refused) == 1 and refused[0]["detail"] == URL and refused[0]["username"] is None
        assert c.execute("SELECT COUNT(*) FROM ssh_keys").fetchone()[0] == 0


def _many_files(n):
    return [(_ti(f"host/f{i:05d}", 1), b"x") for i in range(n)]


def _drop(path):
    def tamper(m):
        m["files"] = [f for f in m["files"] if f["path"] != path]
    return tamper


def _bad_sha(m):
    m["files"][0]["sha256"] = "0" * 64


def _bad_size(m):
    m["files"][0]["size"] += 1


BAD = {
    "dotdot": dict(extra=[(_ti("../x", 1), b"x")]),
    "dotdot_inside": dict(extra=[(_ti("host/../../x", 1), b"x")]),
    "absolute": dict(extra=[(_ti("/etc/passwd", 1), b"x")]),
    "symlink": dict(extra=[(_ti("host/link", type_=tarfile.SYMTYPE, linkname="/etc/passwd"), None)]),
    "hardlink": dict(extra=[(_ti("host/hard", type_=tarfile.LNKTYPE, linkname="audit.json"), None)]),
    "char_device": dict(extra=[(_ti("host/null", type_=tarfile.CHRTYPE, devmajor=1, devminor=3), None)]),
    "fifo": dict(extra=[(_ti("host/fifo", type_=tarfile.FIFOTYPE), None)]),
    "not_in_manifest": dict(extra=[(_ti("host/extra.txt", 1), b"x")]),
    "listed_missing": dict(tamper=lambda m: m["files"].append({"path": "host/gone", "size": 0,
                                                               "sha256": hashlib.sha256(b"").hexdigest()})),
    "audit_unlisted": dict(tamper=_drop("audit.json")),
    "sha256_mismatch": dict(tamper=_bad_sha),
    "size_mismatch": dict(tamper=_bad_size),
    "other_prefix": dict(extra=[(_ti("other/x", 1), b"x")]),
    "prefix_lookalike": dict(extra=[(_ti("hostile/x", 1), b"x")]),
    "bad_kind": dict(tamper=lambda m: m.update(kind="rootkit")),
    "too_many_files": dict(extra=_many_files(probeapi.MAX_FILES)),
}


@pytest.mark.parametrize("case", list(BAD) + ["too_big_unpacked", "pax_bomb", "not_gzip", "body_too_big",
                                              "body_too_big_chunked"])
def test_bad_bundles_rejected(api, case):
    tc = api["tc"]
    before = counts(api)
    status = 413 if case in ("too_big_unpacked", "pax_bomb", "body_too_big", "body_too_big_chunked") else 400
    if case in BAD:
        body = bundle(**BAD[case])
    elif case == "too_big_unpacked":   # only the header claims 301 MB, the data never follows
        ok = bundle()
        raw = gzip.decompress(ok).rstrip(b"\0")   # drop the end-of-archive blocks (last file ends in "}")
        raw += b"\0" * (-len(raw) % 512)
        big = _ti("host/huge", probeapi.MAX_UNPACKED + 1)
        body = gzip.compress(raw + big.tobuf(tarfile.GNU_FORMAT, "utf-8", "surrogateescape"))
    elif case == "pax_bomb":   # only the header claims a 301 MB PAX header, which tarfile would read whole
        raw = gzip.decompress(bundle()).rstrip(b"\0")
        raw += b"\0" * (-len(raw) % 512)
        body = gzip.compress(raw + _ti("././@PaxHeader", probeapi.MAX_UNPACKED + 1, tarfile.XHDTYPE).tobuf(
            tarfile.USTAR_FORMAT, "utf-8", "surrogateescape"))
    elif case == "not_gzip":
        body = b"this is not a tarball" * 100
    else:
        raw = b"\0" * (probeapi.MAX_UPLOAD + 1)
        body = raw
        if case == "body_too_big_chunked":   # no Content-Length: the streaming check must stop it
            body = (raw[i:i + (1 << 20)] for i in range(0, len(raw), 1 << 20))
    r = post(tc, api["meridian"], body)
    assert r.status_code == status, r.text
    assert probe_dirs(api, "meridian") == []
    assert [p.name for p in (api["data"] / "uploads" / "meridian").glob("*")] == []
    assert counts(api) == before
    srv = row(api, api["meridian_id"])
    assert srv["last_error"] and srv["last_upload_at"] is None
    with db(api) as c:
        assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'probe upload rejected'").fetchone()[0] == 1


def test_unpack_reasons(tmp_path):
    def reason(**kw):
        tgz = tmp_path / "b.tar.gz"
        tgz.write_bytes(bundle(**kw))
        with pytest.raises(probeapi.BundleError) as e:
            probeapi.unpack(tgz, tmp_path / "out", "meridian")
        assert not (tmp_path / "out").exists()
        return str(e.value)
    assert "path" in reason(**BAD["dotdot"]) and "path" in reason(**BAD["absolute"])
    assert "symlink" in reason(**BAD["symlink"]) or "type" in reason(**BAD["symlink"])
    assert "not allowed" in reason(**BAD["other_prefix"])
    assert "not in the manifest" in reason(**BAD["not_in_manifest"])
    assert "sha256" in reason(**BAD["sha256_mismatch"])
    assert "birch" in reason(server="birch")


def test_audit_bundle_ingested(api):
    tc = api["tc"]
    r = post(tc, api["meridian"], bundle())
    assert r.status_code == 200 and r.json() == {"ok": True, "indicators": "none"}
    with db(api) as c:
        keys = c.execute("SELECT server_id FROM ssh_keys").fetchall()
        assert keys and {k["server_id"] for k in keys} == {2}
        srv = servers.get(c, 2)
        assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'probe upload rejected'").fetchone()[0] == 0
    assert srv["last_upload_at"] and srv["last_error"] is None and srv["last_inventory_at"] is None
    assert srv["probe_version"] == "1.0" and srv["probe_sha256"] == "f" * 64
    assert servers.probe_info(srv)["actions"] == ["remove_key"]
    assert hostaudit.load(api["s"], srv)["hostname"] == "meridian-host"
    assert not (api["data"] / "scan-queue").exists() or not list((api["data"] / "scan-queue").iterdir())
    assert len(probe_dirs(api, "meridian")) == 1
    assert len(list((api["data"] / "uploads" / "meridian").glob("*.tar.gz"))) == 1
    assert row(api, api["birch_id"])["last_upload_at"] is None


def test_capabilities_json_is_accepted_and_kept(api):
    caps = {"schema": 1, "collectors": {"sshd_config": {"status": "denied", "reason": "sshd -T needs root"}}}
    r = post(api["tc"], api["meridian"], bundle(files={"capabilities.json": json.dumps(caps).encode()}))
    assert r.status_code == 200, r.text
    stamp = probe_dirs(api, "meridian")[0]
    assert json.loads((api["data"] / "probe" / "meridian" / stamp / "capabilities.json").read_text()) == caps
    # only the root file is whitelisted, not a directory of that name
    bad = bundle(server="birch", files={"capabilities.json/x": b"{}"})
    assert post(api["tc"], api["birch"], bad).status_code == 400


def test_oversized_capabilities_json_is_rejected(api):
    big = json.dumps({"collectors": {f"c{i}": {"status": "ok", "reason": "x" * 100} for i in range(1000)}}).encode()
    assert len(big) > 64 << 10
    r = post(api["tc"], api["meridian"], bundle(files={"capabilities.json": big}))
    assert r.status_code == 400 and "capabilities.json" in r.text


def test_inventory_bundle_queues_scan(api):
    r = post(api["tc"], api["meridian"], bundle(kind="inventory"))
    assert r.status_code == 200
    jobs = list((api["data"] / "scan-queue").glob("*.json"))
    assert len(jobs) == 1 and jobs[0].name.startswith("meridian-")
    job = json.loads(jobs[0].read_text())
    stamp = probe_dirs(api, "meridian")[0]
    assert job == {"server": "meridian", "unpacked": f"probe/meridian/{stamp}", "collected_at": "2026-11-24T10:00:00+00:00"}
    assert jobs[0].name == f"meridian-{stamp}.json"
    unpacked = api["data"] / job["unpacked"]
    assert (unpacked / "host/var/lib/dpkg/status").read_bytes().startswith(b"Package: bash")
    assert (unpacked / "projects/shop/composer.lock").exists()
    srv = row(api, api["meridian_id"])
    assert srv["last_inventory_at"] and srv["last_upload_at"]


def test_rate_limit(api):
    tc = api["tc"]
    assert post(tc, api["meridian"], bundle()).status_code == 200
    r = post(tc, api["meridian"], bundle())
    assert r.status_code == 429
    assert len(probe_dirs(api, "meridian")) == 1
    assert row(api, api["meridian_id"])["last_error"] is None
    assert post(tc, api["birch"], bundle(server="birch")).status_code == 200   # per server


def test_retention(api, monkeypatch):
    monkeypatch.setattr(probeapi, "MIN_INTERVAL", 0)
    tick = itertools.count(1)
    monkeypatch.setattr(probeapi, "_stamp", lambda: f"20261124T{next(tick):06d}Z")
    tc = api["tc"]
    def timed(k):       # distinct collected_at: a bundle no newer than the stored one is dropped (S3, plan 04)
        return {"audit.json": json.dumps(audit(hostname="meridian-host",
                                               collected_at=f"2026-11-24T10:00:{k:02d}+00:00")).encode()}
    assert post(tc, api["meridian"], bundle(kind="inventory", files=timed(0))).status_code == 200
    for k in range(15):
        assert post(tc, api["meridian"], bundle(files=timed(k + 1))).status_code == 200
    kept = probe_dirs(api, "meridian")
    uploads = sorted(p.name for p in (api["data"] / "uploads" / "meridian").iterdir())
    assert len(uploads) == probeapi.KEEP and uploads[0] == "20261124T000003Z.tar.gz"
    # the newest 14 plus the newest inventory, which the nightly re-scan needs
    assert len(kept) == probeapi.KEEP + 1 and kept[0] == "20261124T000001Z" and kept[1] == "20261124T000003Z"


def test_record_status_without_identity(api):
    """The action poll (task 9) reports only the status: no upload time, version or error change."""
    with db(api) as c:
        servers.set_error(c, servers.get(c, 2), "old error")
        servers.record_status(c, servers.get(c, 2), status={"version": "1.1", "actions": [], "secret": "x"})
        srv = servers.get(c, 2)
    assert servers.probe_info(srv) == {"version": "1.1", "actions": []}
    assert srv["last_upload_at"] is None and srv["probe_version"] is None and srv["last_error"] == "old error"


def _stream_bomb(path, ti, size):
    """A gzip whose tar holds `ti` followed by `size` zero bytes, written in 1 MB chunks."""
    with gzip.open(path, "wb", compresslevel=1) as f:
        f.write(ti.tobuf(tarfile.USTAR_FORMAT, "utf-8", "surrogateescape"))
        chunk = b"\0" * (1 << 20)
        left = size + (-size % 512)
        while left:
            n = min(left, len(chunk))
            f.write(chunk[:n])
            left -= n


@pytest.mark.parametrize("ext_size", [probeapi.MAX_UNPACKED + 1, probeapi.EXT_MAX + 1])
def test_pax_bomb_constant_memory(tmp_path, ext_size):
    """A real PAX header with its data present: refused before tarfile reads it, in constant memory."""
    import tracemalloc
    tgz = tmp_path / "bomb.tar.gz"
    _stream_bomb(tgz, _ti("././@PaxHeader", ext_size, tarfile.XHDTYPE), ext_size)
    tracemalloc.start()
    try:
        with pytest.raises(probeapi.BundleTooLarge):
            probeapi.unpack(tgz, tmp_path / "out", "meridian")
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 8 << 20 and not (tmp_path / "out").exists()


def test_gzip_bomb_regular_member_bounded(tmp_path, monkeypatch):
    """Data beyond the declared sizes (trailing junk, desynced headers) is cut by the stream limit."""
    monkeypatch.setattr(probeapi, "STREAM_MAX", 4 << 20)
    tgz = tmp_path / "b.tar.gz"
    _stream_bomb(tgz, _ti("host/big", 8 << 20), 8 << 20)
    with pytest.raises(probeapi.BundleTooLarge):
        probeapi.unpack(tgz, tmp_path / "out", "meridian")


def test_pax_size_override_refused(tmp_path):
    rec = b"size=1000\n"
    rec = str(len(rec) + 3).encode() + b" " + rec
    tgz = tmp_path / "b.tar.gz"
    raw = gzip.decompress(bundle()).rstrip(b"\0")
    raw += b"\0" * (-len(raw) % 512)
    raw += _ti("././@PaxHeader", len(rec), tarfile.XHDTYPE).tobuf(tarfile.USTAR_FORMAT, "utf-8", "surrogateescape")
    raw += rec + b"\0" * (-len(rec) % 512) + b"\0" * 1024
    tgz.write_bytes(gzip.compress(raw))
    with pytest.raises(probeapi.BundleError, match="size"):
        probeapi.unpack(tgz, tmp_path / "out", "meridian")


def test_same_second_uploads_get_distinct_names(api, monkeypatch):
    monkeypatch.setattr(probeapi, "MIN_INTERVAL", 0)
    monkeypatch.setattr(probeapi, "_stamp", lambda: "20261124T100000Z")
    def at(t):          # two identical inventories are "nothing new" (ruling S3, plan 04 Task 11)
        def tamper(m):
            m["identity"]["collected_at"] = t
        return tamper
    for t in ("2026-11-24T10:00:00+00:00", "2026-11-24T10:00:01+00:00"):
        assert post(api["tc"], api["meridian"], bundle(kind="inventory", tamper=at(t))).status_code == 200
    dirs = probe_dirs(api, "meridian")
    assert len(dirs) == 2 and dirs[0] == "20261124T100000Z" and dirs[1].startswith("20261124T100000Z-")
    assert len(list((api["data"] / "uploads" / "meridian").glob("*.tar.gz"))) == 2
    assert len(list((api["data"] / "scan-queue").glob("meridian-*.json"))) == 2


def test_ingest_crash_cleans_up_and_records(api, monkeypatch):
    def boom(*a, **kw):
        raise RuntimeError("db gone")
    monkeypatch.setattr(hostaudit, "ingest", boom)
    tc = TestClient(api["tc"].app, raise_server_exceptions=False)
    assert post(tc, api["meridian"], bundle(kind="inventory")).status_code == 500
    assert probe_dirs(api, "meridian") == []
    assert list((api["data"] / "uploads" / "meridian").glob("*")) == []
    assert not list((api["data"] / "scan-queue").glob("*")) if (api["data"] / "scan-queue").exists() else True
    srv = row(api, api["meridian_id"])
    assert "RuntimeError" in srv["last_error"] and srv["last_upload_at"] is None


def test_refused_token_rows_pruned(api):
    with db(api) as c:
        c.execute("INSERT INTO kv(k, v) VALUES ('probe_401:203.0.113.9', '2026-01-01T00:00:00+00:00')")
        c.execute("INSERT INTO kv(k, v) VALUES ('other_key', '2026-01-01T00:00:00+00:00')")
        c.commit()
    assert post(api["tc"], "sp_nope", bundle()).status_code == 401
    with db(api) as c:
        keys = {r[0] for r in c.execute("SELECT k FROM kv")}
    assert "probe_401:203.0.113.9" not in keys and "other_key" in keys
    assert any(k.startswith("probe_401:") for k in keys)


def test_real_probe_bundle_accepted(api, monkeypatch, tmp_path):
    """Built by the real probe.build_bundle (collectors stubbed): catches drift between the two sides."""
    from tests.test_probe import FIX, PROBE, _load, _stub_collection
    probe = _load(PROBE, "sentinel_probe_t7")
    _stub_collection(probe, monkeypatch, tmp_path)
    monkeypatch.setattr(probe, "audit_data", lambda cfg, compose_files=None, days=90: audit(hostname="meridian-real"))
    cfg = json.loads((FIX / "config.json").read_text())
    cfg.update(server="meridian", project_roots=[str(FIX / "projects")])
    path = probe.build_bundle("inventory", cfg, tmp_path / "out", state=tmp_path / "state")
    r = post(api["tc"], api["meridian"], path.read_bytes())
    assert r.status_code == 200, r.text
    stamp = probe_dirs(api, "meridian")[0]
    unpacked = api["data"] / "probe" / "meridian" / stamp
    assert (unpacked / "images" / ("a" * 64) / "var/lib/dpkg/status").exists()
    assert any((unpacked / "projects").rglob("*.lock")) or any((unpacked / "projects").rglob("*.json"))
    assert hostaudit.load(api["s"], row(api, api["meridian_id"]))["hostname"] == "meridian-real"
    assert list((api["data"] / "scan-queue").glob("meridian-*.json"))


def _hdr(name, size, type_, fmt=tarfile.USTAR_FORMAT):
    return _ti(name, size, type_).tobuf(fmt, "utf-8", "surrogateescape")


def _pax(records: bytes):
    return _hdr("././@PaxHeader", len(records), tarfile.XHDTYPE) + records + b"\0" * (-len(records) % 512)


def _rec(key: str, value: str) -> bytes:
    body = f" {key}={value}\n".encode()
    n = len(body) + 1
    n = len(str(n).encode()) + len(body)
    return str(n).encode() + body


def _tail_bundle(tail: bytes, tmp_path, hidden_size=0):
    """A valid bundle with `tail` appended, then `hidden_size` zero bytes streamed (the hidden header's data)."""
    raw = gzip.decompress(bundle()).rstrip(b"\0")
    raw += b"\0" * (-len(raw) % 512)
    tgz = tmp_path / "b.tar.gz"
    with gzip.open(tgz, "wb", compresslevel=1) as f:
        f.write(raw + tail)
        chunk, left = b"\0" * (1 << 20), hidden_size + (-hidden_size % 512)
        if hidden_size:
            f.write(b"\1")       # not an end-of-archive block
            left -= 1
        while left > 0:
            n = min(left, len(chunk))
            f.write(chunk[:n])
            left -= n
        f.write(b"\0" * 1024)
    return tgz


BYPASS = {
    # the review's two differentials: Solaris X (read whole like x), and a sized directory hiding an x header
    "solaris_X": lambda: (_hdr("././@PaxHeader", probeapi.EXT_MAX + 1, b"X"), probeapi.EXT_MAX + 1),
    "sized_dir_hides_pax": lambda: (_hdr("projects", 1024, tarfile.DIRTYPE)
                                    + _hdr("././@PaxHeader", 200 << 20, tarfile.XHDTYPE) + b"\0" * 512, 200 << 20),
    "sized_old_dir_hides_pax": lambda: (_hdr("projects/", 1024, tarfile.AREGTYPE)
                                        + _hdr("././@PaxHeader", 200 << 20, tarfile.XHDTYPE) + b"\0" * 512,
                                        200 << 20),
    "global_g": lambda: (_hdr("pax_global_header", 512, tarfile.XGLTYPE) + b"\0" * 512, 0),
    "gnu_longname_L": lambda: (_hdr("././@LongLink", 512, tarfile.GNUTYPE_LONGNAME) + b"\0" * 512, 0),
    "gnu_longlink_K": lambda: (_hdr("././@LongLink", 512, tarfile.GNUTYPE_LONGLINK) + b"\0" * 512, 0),
    "sized_symlink": lambda: (_hdr("host/l", 1024, tarfile.SYMTYPE) + b"\0" * 1024, 0),
    "sized_fifo": lambda: (_hdr("host/f", 1024, tarfile.FIFOTYPE) + b"\0" * 1024, 0),
    "contiguous": lambda: (_hdr("host/c", 1, tarfile.CONTTYPE) + b"x" + b"\0" * 511, 0),
    "gnu_sparse": lambda: (_hdr("host/s", 0, tarfile.GNUTYPE_SPARSE), 0),
    "unknown_type": lambda: (_hdr("host/u", 0, b"Z"), 0),
    "pax_size_key": lambda: (_pax(_rec("size", "1000")), 0),
    "pax_sparse_key": lambda: (_pax(_rec("GNU.sparse.map", "0,1")), 0),
    "pax_bad_framing": lambda: (_pax(b"99 path=host/x\n"), 0),
    "pax_hidden_record": lambda: (_pax(b"30 path=host/x\n12 size=9\n" + b"\n" * 3), 0),
}


@pytest.mark.parametrize("case", list(BYPASS))
def test_precheck_whitelist_bypasses(tmp_path, case):
    """Every member type outside the whitelist, and any size tarfile would not skip, is refused by the
    pre-check in constant memory, before tarfile reads a header."""
    import tracemalloc
    tail, hidden = BYPASS[case]()
    tgz = _tail_bundle(tail, tmp_path, hidden)
    tracemalloc.start()
    try:
        with pytest.raises(probeapi.BundleError) as e:
            probeapi._precheck(tgz)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 8 << 20, peak
    with pytest.raises(probeapi.BundleError):
        probeapi.unpack(tgz, tmp_path / "out", "meridian")
    assert not (tmp_path / "out").exists()
    assert any(w in str(e.value) for w in ("type not allowed", "directory header with a size",
                                               "extended header")), str(e.value)


def test_precheck_accepts_pax_long_and_unicode_names(tmp_path):
    """What Python's default PAX format really writes for long / non-ASCII names passes."""
    long = "projects/" + "d" * 120 + "/composer.lock"
    files = {long: b"{}", "projects/café/package-lock.json": b"{}"}
    tgz = tmp_path / "b.tar.gz"
    tgz.write_bytes(bundle(kind="inventory", files=files))
    m = probeapi.unpack(tgz, tmp_path / "out", "meridian")
    assert long in {f["path"] for f in m["files"]} and (tmp_path / "out" / long).exists()


# ---------- probe updater, task 2: the X-Probe-Release offer, hello, the release download ----------

# Far above the real signed releases in probe/releases/, which the app imports at startup.
SEQ = 1000


def _update_env(api, seq=SEQ):
    from sentinel import probereleases, probeupdates
    from tests.test_probe_updates import add_release, report
    s = api["s"]
    c = connect(s.db_path)
    add_release(c, seq)
    files = {n: f"{n} of {seq}".encode() for n in probereleases.NAMES}
    d = probereleases.releases_dir(s) / str(seq)
    d.mkdir(parents=True)
    for n, b in files.items():
        (d / n).write_bytes(b)
    srv = report(c, api["meridian_id"], seq=7)
    probeupdates.request_update(c, srv, seq, "alix", "")
    return c, files


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_poll_offers_release_in_header_only(api):
    c, _ = _update_env(api)
    r = api["tc"].get("/api/probe/v1/actions", headers=_auth(api["meridian"]))
    assert r.status_code == 200 and r.json() == {"items": []}
    assert r.headers["x-probe-release"] == f"{SEQ}; kind=manual"
    assert c.execute("SELECT taken_at FROM probe_update_requests").fetchone()[0]
    r = api["tc"].get("/api/probe/v1/actions", headers=_auth(api["birch"]))     # nothing for birch
    assert r.json() == {"items": []} and "x-probe-release" not in r.headers


def test_no_offer_header_for_probe_1x(api):
    c, _ = _update_env(api)
    servers.record_status(c, servers.get(c, api["meridian_id"]), status={"version": "1.1.0", "actions": []})
    r = api["tc"].get("/api/probe/v1/actions", headers=_auth(api["meridian"]))
    assert "x-probe-release" not in r.headers


def test_hello(api):
    c = connect(api["s"].db_path)
    r = api["tc"].get("/api/probe/v1/hello", headers=_auth(api["meridian"]))
    assert r.status_code == 200 and r.json() == {"ok": True, "server": "meridian"}
    assert servers.get(c, api["meridian_id"])["last_poll_at"] is None
    assert api["tc"].get("/api/probe/v1/hello", headers=_auth("sp_wrong")).status_code == 401
    assert api["tc"].get("/api/probe/v1/hello").status_code == 401


def test_release_download(api):
    c, files = _update_env(api)
    tc = api["tc"]
    for name, data in files.items():
        r = tc.get(f"/api/probe/v1/releases/{SEQ}/{name}", headers=_auth(api["meridian"]))
        assert r.status_code == 200 and r.content == data
        assert r.headers["content-type"] == "application/octet-stream" and r.headers["cache-control"] == "no-store"
    assert tc.get(f"/api/probe/v1/releases/{SEQ}/sentinel-probe.py").status_code == 401
    assert tc.get(f"/api/probe/v1/releases/{SEQ}/sentinel-probe.py", headers=_auth(api["birch"])).status_code == 404
    for path in (f"{SEQ}/config.json", f"{SEQ}/..%2Fsentinel.db", f"{SEQ}/../sentinel.db", "7/manifest.json",
                 "x/manifest.json"):
        assert tc.get(f"/api/probe/v1/releases/{path}", headers=_auth(api["meridian"])).status_code in (404, 422), path
    c.execute("UPDATE probe_releases SET yanked_at = 'x' WHERE seq = ?", (SEQ,))
    c.commit()
    assert tc.get(f"/api/probe/v1/releases/{SEQ}/manifest.json", headers=_auth(api["meridian"])).status_code == 404
