"""Application libraries inside docker images (probe 1.6, plan C1-C3): the export stream reader, the parsers and the
CycloneDX SBOM per image. Docker is faked: a runner that hands out a prepared tar as the `docker export` stream."""
from __future__ import annotations

import io
import json
import os
import tarfile
import time
import zipfile
from pathlib import Path

import pytest

from tests.test_probe import FIX, PROBE, ROOT, _load, _stub_collection

HID = "b" * 64
IID = "sha256:" + HID


@pytest.fixture(scope="module")
def probe():
    return _load(PROBE, "sentinel_probe_image_libs")


def make_tar(entries) -> bytes:
    """entries: (name, bytes) regular files, ("symlink", name, target), ("chr", name), ("dir", name)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w|", format=tarfile.PAX_FORMAT) as t:
        for e in entries:
            if e[0] == "symlink":
                ti = tarfile.TarInfo(e[1]); ti.type = tarfile.SYMTYPE; ti.linkname = e[2]; t.addfile(ti)
            elif e[0] == "chr":
                ti = tarfile.TarInfo(e[1]); ti.type = tarfile.CHRTYPE; ti.devmajor = 1; ti.devminor = 3; t.addfile(ti)
            elif e[0] == "dir":
                ti = tarfile.TarInfo(e[1]); ti.type = tarfile.DIRTYPE; t.addfile(ti)
            else:
                ti = tarfile.TarInfo(e[0]); ti.size = len(e[1]); t.addfile(ti, io.BytesIO(e[1]))
    return buf.getvalue()


class Stream(io.RawIOBase):
    """The export's stdout; with stall_after set it stops after that many bytes until killed (a slow export)."""

    def __init__(self, data: bytes, stall_after: int | None = None):
        self.data, self.pos, self.stall_after, self.killed = data, 0, stall_after, False

    def readable(self):
        return True

    def readinto(self, b):
        if self.killed:
            return 0
        end = len(self.data) if self.stall_after is None else min(len(self.data), self.stall_after)
        while self.pos >= end and self.stall_after is not None and not self.killed:
            time.sleep(0.01)
        if self.killed or self.pos >= len(self.data):
            return 0
        n = min(len(b), end - self.pos)
        b[:n] = self.data[self.pos:self.pos + n]
        self.pos += n
        return n


class Proc:
    def __init__(self, stream):
        self.stdout, self.killed = stream, False

    def kill(self):
        self.killed = self.stdout.killed = True

    def poll(self):
        return 0 if self.killed or self.stdout.pos >= len(self.stdout.data) else None

    def wait(self, timeout=None):
        return 0


class Runner:
    def __init__(self, tar: bytes = b"", size: int = 1000, create_rc: int = 0, stall_after=None, broken=False):
        self.tar, self.size, self.create_rc, self.stall_after, self.broken = tar, size, create_rc, stall_after, broken
        self.calls, self.procs = [], []

    def run(self, cmd, timeout):
        self.calls.append(cmd)
        if cmd[:3] == ["docker", "image", "inspect"]:
            return 0, f"{self.size}\n"
        if cmd[:2] == ["docker", "create"]:
            return self.create_rc, "" if self.create_rc == 0 else "Error: no such image"
        return 0, ""

    def popen(self, cmd):
        self.calls.append(cmd)
        if self.broken:
            raise OSError("docker went away")
        p = Proc(Stream(self.tar, self.stall_after))
        self.procs.append(p)
        return p


PY_META = b"Metadata-Version: 2.1\nName: Django\nVersion: 3.2.0\nSummary: x\n\nlong description\nName: not-this\n"
NPM = json.dumps({"name": "lodash", "version": "4.17.15"}).encode()


def jar(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


LOG4J = jar({"META-INF/MANIFEST.MF": "x",
             "META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties":
                 "#comment\ngroupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"})


def image_tar() -> bytes:
    return make_tar([
        ("dir", "usr"),
        ("usr/lib/python3/dist-packages/Django-3.2.0.dist-info/METADATA", PY_META),
        ("usr/lib/python3/dist-packages/Django-3.2.0.dist-info/RECORD", b"x"),
        ("app/node_modules/lodash/package.json", NPM),
        ("app/node_modules/lodash/fp/package.json", b'{"name": "fp", "version": "1"}'),
        ("app/node_modules/@babel/core/package.json", b'{"name": "@babel/core", "version": "7.1.0"}'),
        ("var/www/vendor/composer/installed.json",
         json.dumps({"packages": [{"name": "guzzlehttp/guzzle", "version": "7.4.0"}]}).encode()),
        ("usr/local/bundle/specifications/rack-2.2.3.gemspec", b"raise 'never evaluated'"),
        ("app/App.deps.json", json.dumps({"libraries": {"Newtonsoft.Json/13.0.1": {"type": "package"},
                                                        "App/1.0.0": {"type": "project"}}}).encode()),
        ("opt/app/lib/log4j-core-2.14.1.jar", LOG4J),
        ("etc/passwd", b"root:x:0:0::/root:/bin/sh\n"),
    ])


# ---------------------------------------------------------------- C1: the export stream

def test_export_yields_only_whitelisted_regular_files(probe):
    r, rep = Runner(image_tar()), {}
    got = dict(probe.image_export_members(IID, r, None, rep))
    assert set(got) == {"usr/lib/python3/dist-packages/Django-3.2.0.dist-info/METADATA",
                        "app/node_modules/lodash/package.json", "app/node_modules/@babel/core/package.json",
                        "var/www/vendor/composer/installed.json", "usr/local/bundle/specifications/rack-2.2.3.gemspec",
                        "app/App.deps.json", "opt/app/lib/log4j-core-2.14.1.jar"}
    assert got["app/node_modules/lodash/package.json"] == NPM
    assert rep["members"] == 7 and not rep["truncated"] and rep["error"] is None
    ctr = "sentinel-probe-libs-" + HID[:12]
    assert ["docker", "create", "--name", ctr, IID, "true"] in r.calls
    assert ["docker", "export", ctr] in r.calls
    assert not any(c[:2] == ["docker", "start"] for c in r.calls)      # never started
    assert r.calls[-1] == ["docker", "rm", "-f", ctr]


def test_node_nested_package_json_not_matched(probe):
    assert probe.lib_member_cap("app/node_modules/x/lib/package.json") is None
    assert probe.lib_member_cap("app/node_modules/x/package.json") == probe.IMAGE_LIBS_MEMBER_MAX
    assert probe.lib_member_cap("app/node_modules/@s/x/package.json") == probe.IMAGE_LIBS_MEMBER_MAX
    assert probe.lib_member_cap("app/node_modules/a/node_modules/b/package.json") == probe.IMAGE_LIBS_MEMBER_MAX
    assert probe.lib_member_cap("app/package.json") is None
    assert probe.lib_member_cap("var/www/vendor/composer/installed.json") == probe.IMAGE_LIBS_INDEX_MAX
    assert probe.lib_member_cap("x/y.jar") == probe.IMAGE_LIBS_JAR_MAX


def test_export_skips_symlinks_and_devices(probe):
    tar = make_tar([("symlink", "app/node_modules/evil/package.json", "/etc/shadow"),
                    ("chr", "usr/lib/python3/site-packages/a-1.dist-info/METADATA"),
                    ("app/node_modules/lodash/package.json", NPM)])
    got = list(probe.image_export_members(IID, Runner(tar), None, {}))
    assert [p for p, _ in got] == ["app/node_modules/lodash/package.json"]


def test_export_member_over_cap_skipped_and_counted(probe):
    big = b'{"name": "big", "version": "1", "pad": "' + b"x" * 2000 + b'"}'
    tar = make_tar([("app/node_modules/big/package.json", big), ("app/node_modules/lodash/package.json", NPM)])
    rep = {}
    got = list(probe.image_export_members(IID, Runner(tar), {"member_max": 1000}, rep))
    assert [p for p, _ in got] == ["app/node_modules/lodash/package.json"]
    assert rep["over_cap"] == 1 and rep["members"] == 1


def test_export_timeout_kills_and_marks_truncated(probe):
    tar = make_tar([("app/node_modules/lodash/package.json", NPM), ("app/node_modules/late/package.json", NPM)])
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        second = t.getmembers()[1].offset                                  # where the second header starts
    r, rep = Runner(tar, stall_after=second), {}                           # stalls after the first member
    t0 = time.monotonic()
    got = list(probe.image_export_members(IID, r, {"wall": 0.3}, rep))
    assert time.monotonic() - t0 < 5
    assert [p for p, _ in got] == ["app/node_modules/lodash/package.json"]       # the partial read is kept
    assert rep["truncated"] is True and rep["error"] is None
    assert r.procs[0].killed
    assert r.calls[-1][:3] == ["docker", "rm", "-f"]


def test_export_container_removed_on_error(probe):
    r, rep = Runner(broken=True), {}
    with pytest.raises(OSError):
        list(probe.image_export_members(IID, r, None, rep))
    assert r.calls[-1] == ["docker", "rm", "-f", "sentinel-probe-libs-" + HID[:12]]
    r2, rep2 = Runner(b"not a tar at all" * 100), {}
    assert list(probe.image_export_members(IID, r2, None, rep2)) == []
    assert rep2["error"] and r2.calls[-1][:3] == ["docker", "rm", "-f"]
    r3, rep3 = Runner(create_rc=1), {}
    assert list(probe.image_export_members(IID, r3, None, rep3)) == []
    assert "create failed" in rep3["error"] and r3.calls[-1][:3] == ["docker", "rm", "-f"]


def test_export_never_writes_image_files_to_disk(probe, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for name in ("extract", "extractall", "makefile"):
        monkeypatch.setattr(tarfile.TarFile, name, lambda *a, **k: pytest.fail("tar member written to disk"))
    got = list(probe.image_export_members(IID, Runner(image_tar()), None, {}))
    assert len(got) == 7
    assert list(tmp_path.iterdir()) == []


def test_export_skips_huge_image(probe):
    r, rep = Runner(image_tar(), size=(8 << 30) + 1), {}
    assert list(probe.image_export_members(IID, r, None, rep)) == []
    assert "over 8 GB" in rep["skipped"]
    assert not any(c[:2] in (["docker", "create"], ["docker", "export"]) for c in r.calls)


# ---------------------------------------------------------------- C2: the parsers

def test_parse_python_metadata(probe):
    assert probe.parse_lib("a/site-packages/Django-3.2.0.dist-info/METADATA", PY_META) == [
        {"type": "library", "name": "django", "version": "3.2.0", "purl": "pkg:pypi/django@3.2.0"}]
    pkg = b"Metadata-Version: 1.0\nName: zope_interface\nVersion: 5.4\n"
    assert probe.parse_lib("x/zope.interface.egg-info/PKG-INFO", pkg)[0]["purl"] == "pkg:pypi/zope-interface@5.4"


def test_parse_npm_package_json(probe):
    assert probe.parse_lib("node_modules/lodash/package.json", NPM)[0]["purl"] == "pkg:npm/lodash@4.17.15"
    c = probe.parse_lib("node_modules/@babel/core/package.json", b'{"name": "@babel/core", "version": "7.1.0"}')
    assert c[0]["purl"] == "pkg:npm/%40babel/core@7.1.0"
    assert c[0]["name"] == "@babel/core"            # the scope is part of the name: "core" is another package
    assert probe.parse_lib("node_modules/x/package.json", b'{"name": "x"}') == []     # no version: nothing


def test_parse_composer_installed_v1_v2(probe):
    v1 = json.dumps([{"name": "guzzlehttp/guzzle", "version": "7.4.0"}, {"name": 3}]).encode()
    v2 = json.dumps({"packages": [{"name": "monolog/monolog", "version": "2.3.5"}], "dev": True}).encode()
    a = probe.parse_lib("vendor/composer/installed.json", v1)
    b = probe.parse_lib("vendor/composer/installed.json", v2)
    assert [c["purl"] for c in a] == ["pkg:composer/guzzlehttp/guzzle@7.4.0"]
    assert a[0]["name"] == "guzzlehttp/guzzle"
    assert [c["purl"] for c in b] == ["pkg:composer/monolog/monolog@2.3.5"]


def test_parse_gemspec_name(probe):
    for path, want in (("specifications/rack-2.2.3.gemspec", "pkg:gem/rack@2.2.3"),
                       ("specifications/rails-html-sanitizer-1.6.0.gemspec", "pkg:gem/rails-html-sanitizer@1.6.0"),
                       ("specifications/nokogiri-1.15.4-x86_64-linux.gemspec", "pkg:gem/nokogiri@1.15.4")):
        assert [c["purl"] for c in probe.parse_lib(path, b"system('rm -rf /')")] == [want]
    assert probe.parse_lib("specifications/noversion.gemspec", b"") == []


def test_parse_deps_json(probe):
    doc = {"libraries": {"Newtonsoft.Json/13.0.1": {"type": "package"}, "App/1.0.0": {"type": "project"},
                         "bad": {"type": "package"}}}
    assert [c["purl"] for c in probe.parse_lib("app/App.deps.json", json.dumps(doc).encode())] == [
        "pkg:nuget/Newtonsoft.Json@13.0.1"]


def test_parse_jar_pom_properties(probe):
    assert probe.parse_lib("opt/log4j-core-2.14.1.jar", LOG4J) == [
        {"type": "library", "name": "log4j-core", "version": "2.14.1", "group": "org.apache.logging.log4j",
         "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]
    nested = jar({"BOOT-INF/lib/inner.jar": LOG4J})          # a jar in a jar: a blind spot, not opened
    assert probe.parse_lib("app.war", nested) == []


def test_parse_zip_bomb_entry_skipped(probe):
    huge = "groupId=g\nartifactId=a\nversion=1\n" + "#" * (probe.IMAGE_LIBS_POM_MAX + 10)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("META-INF/maven/g/a/pom.properties", huge)       # compresses to almost nothing
        z.writestr("META-INF/maven/g/b/pom.properties", "groupId=g\nartifactId=b\nversion=2\n")
    stats = {}
    assert [c["purl"] for c in probe.parse_lib("x.jar", buf.getvalue(), stats)] == ["pkg:maven/g/b@2"]
    assert stats["over_cap"] == 1


def test_parse_garbage_returns_empty(probe):
    stats = {}
    for path, data in (("node_modules/x/package.json", b"\xff\xfe{"), ("vendor/composer/installed.json", b"[1,"),
                       ("a.deps.json", b"null"), ("x.jar", b"PK\x03\x04garbage"), ("x.ear", b""),
                       ("site-packages/a.dist-info/METADATA", b"\x00\x01"),
                       ("node_modules/x/package.json", b'{"name": "x\\u0000y", "version": "1"}'),
                       ("node_modules/x/package.json", json.dumps({"name": "n" * 300, "version": "1"}).encode())):
        assert probe.parse_lib(path, data, stats) == []
    assert stats["bad_files"] >= 4 and stats["dropped"] == 2


def test_purl_encoding_scoped_npm_and_maven(probe):
    assert probe.purl("npm", "core", "7.1.0", "@babel") == "pkg:npm/%40babel/core@7.1.0"
    assert probe.purl("maven", "log4j-core", "2.14.1", "org.apache.logging.log4j") == \
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert probe.purl("composer", "guzzle", "7.4.0", "guzzlehttp") == "pkg:composer/guzzlehttp/guzzle@7.4.0"
    assert probe.purl("gem", "a b", "1.0+x") == "pkg:gem/a%20b@1.0+x"


# ---------------------------------------------------------------- C3: the SBOM per image

def _libs(probe, tmp_path, runner, cfg=None, budget=None, iid=IID, image="shop:1"):
    dest = tmp_path / "staging" / "images" / iid.split(":")[-1]
    return probe.image_libs(iid, dest, tmp_path / "state", cfg or {"docker": True}, image, budget, runner), dest


def test_sbom_shape_is_cyclonedx(probe, tmp_path):
    res, dest = _libs(probe, tmp_path, Runner(image_tar()))
    assert res["status"] == "new" and res["file"] == "app-libs.cdx.json" and res["components"] == 7
    doc = json.loads((dest / "app-libs.cdx.json").read_text())
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.5"
    assert doc["metadata"]["component"]["type"] == "container"
    assert doc["metadata"]["component"]["name"] == "shop:1"
    assert doc["metadata"]["component"]["version"] == IID
    purls = {c["purl"] for c in doc["components"]}
    assert purls == {"pkg:pypi/django@3.2.0", "pkg:npm/lodash@4.17.15", "pkg:npm/%40babel/core@7.1.0",
                     "pkg:composer/guzzlehttp/guzzle@7.4.0", "pkg:gem/rack@2.2.3", "pkg:nuget/Newtonsoft.Json@13.0.1",
                     "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
    lodash = next(c for c in doc["components"] if c["name"] == "lodash")
    assert lodash["properties"] == [{"name": "sentinel:path", "value": "/app/node_modules/lodash/package.json"}]
    assert len({c["bom-ref"] for c in doc["components"]}) == 7


def test_sbom_cached_per_image_id(probe, tmp_path):
    r = Runner(image_tar())
    _libs(probe, tmp_path, r)
    exports = sum(c[:2] == ["docker", "export"] for c in r.calls)
    assert (tmp_path / "state" / "image-libs" / HID / ".libs-done").is_file()
    r2 = Runner(b"")
    res, dest = _libs(probe, tmp_path, r2)
    assert res["status"] == "cached" and res["components"] == 7
    assert r2.calls == [] and exports == 1
    assert json.loads((dest / "app-libs.cdx.json").read_text())["components"]


def test_max_new_images_per_run(probe, tmp_path):
    budget, r = {}, Runner(image_tar())
    got = [_libs(probe, tmp_path, r, {"docker": True, "image_libs_max_new": 2}, budget, f"sha256:{c * 64}")[0]
           for c in "abcd"]
    assert [g["status"] for g in got] == ["new", "new", "waiting", "waiting"]
    assert sum(c[:2] == ["docker", "export"] for c in r.calls) == 2


def test_sbom_truncated_over_cap(probe, tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "IMAGE_LIBS_COMPONENTS", 3)
    res, dest = _libs(probe, tmp_path, Runner(image_tar()))
    doc = json.loads((dest / "app-libs.cdx.json").read_text())
    assert len(doc["components"]) == 3 and res["truncated"] is True
    assert {"name": "sentinel:truncated", "value": "true"} in doc["metadata"]["properties"]
    monkeypatch.setattr(probe, "IMAGE_LIBS_COMPONENTS", 20000)
    monkeypatch.setattr(probe, "IMAGE_LIBS_SBOM_MAX", 2000)
    res, dest = _libs(probe, tmp_path / "b", Runner(image_tar()))
    assert (dest / "app-libs.cdx.json").stat().st_size <= 2000 and res["truncated"] is True
    assert 0 < res["components"] < 7


def _cfg(cfg, **kw):
    return dict(cfg, image_libs=True, **kw)


def _stub_images(probe, monkeypatch, ids):
    monkeypatch.setattr(probe, "docker_facts", lambda cfg: {
        "available": True, "compose_files": [],
        "containers": [{"name": f"c{i}", "image": f"img{i}:1", "image_id": "sha256:" + h, "workdir": None}
                       for i, h in enumerate(ids)]})


@pytest.fixture
def cfg():
    c = json.loads((FIX / "config.json").read_text())
    c["project_roots"] = [str(FIX / "projects")]
    return c


def _bundle(probe, cfg, tmp_path, runner, monkeypatch):
    monkeypatch.setattr(probe, "DockerRunner", lambda: runner)
    path = probe.build_bundle("inventory", cfg, tmp_path / "out", state=tmp_path / "state")
    with tarfile.open(path, "r:gz") as t:
        names = [m.name for m in t.getmembers()]
        caps = json.loads(t.extractfile("capabilities.json").read())
        facts = json.loads(t.extractfile("host/facts.json").read())
        listed = {f["path"] for f in json.loads(t.extractfile("manifest.json").read())["files"]}
    return names, caps, facts, listed


def test_bundle_has_one_sbom_file_per_image(probe, cfg, tmp_path, monkeypatch):
    _stub_collection(probe, monkeypatch, tmp_path)
    ids = ["a" * 64, "c" * 64]
    _stub_images(probe, monkeypatch, ids)
    names, caps, facts, listed = _bundle(probe, _cfg(cfg), tmp_path, Runner(image_tar()), monkeypatch)
    for h in ids:
        assert [n for n in names if n.startswith(f"images/{h}/") and n.endswith(".cdx.json")] == \
            [f"images/{h}/app-libs.cdx.json"]
        assert f"images/{h}/app-libs.cdx.json" in listed
        assert facts["images"][h]["libs"]["components"] == 7
    assert caps["collectors"]["image_libs"]["status"] == "ok"
    assert caps["collectors"]["image_libs"]["reason"].startswith("2 images, 0 waiting")


def test_image_libs_off_in_config(probe, cfg, tmp_path, monkeypatch):
    _stub_collection(probe, monkeypatch, tmp_path)
    r = Runner(image_tar())
    names, caps, facts, _ = _bundle(probe, dict(cfg, image_libs=False), tmp_path, r, monkeypatch)
    assert r.calls == [] and not [n for n in names if n.endswith(".cdx.json")]
    assert "image_libs" not in caps["collectors"]


def test_capability_image_libs_blind_spots(probe, cfg, tmp_path, monkeypatch):
    _stub_collection(probe, monkeypatch, tmp_path)
    _stub_images(probe, monkeypatch, [c * 64 for c in "acdef0"])
    _, caps, facts, _ = _bundle(probe, _cfg(cfg, image_libs_max_new=4), tmp_path, Runner(image_tar()), monkeypatch)
    cap = caps["collectors"]["image_libs"]
    assert cap["status"] == "ok" and cap["reason"] == "4 images, 2 waiting; Go/Rust binaries, nested jars: not checked"
    monkeypatch.setattr(probe, "docker_facts", lambda cfg: {"available": False, "compose_files": [], "containers": []})
    _, caps, _, _ = _bundle(probe, _cfg(cfg), tmp_path / "2", Runner(), monkeypatch)
    assert caps["collectors"]["image_libs"]["status"] == "denied"
    assert "Go/Rust binaries" in caps["collectors"]["image_libs"]["reason"]


def test_bundle_still_under_max_files(probe, cfg, tmp_path, monkeypatch):
    _stub_collection(probe, monkeypatch, tmp_path)
    _stub_images(probe, monkeypatch, ["a" * 64])
    many = make_tar([(f"app/node_modules/p{i}/package.json", json.dumps({"name": f"p{i}", "version": "1"}).encode())
                     for i in range(3000)])
    names, _, facts, _ = _bundle(probe, _cfg(cfg), tmp_path, Runner(many), monkeypatch)
    assert facts["images"]["a" * 64]["libs"]["components"] == 3000
    assert len([n for n in names if n.startswith("images/")]) < 20        # 3000 packages, one file
