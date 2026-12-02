"""Application libraries inside docker images (probe 1.6). A section of the built probe: probe/build.py copies the
part between the markers into sentinel-probe.py, before the probe body, so the helpers used here (run_out, note,
CMD_ENV, RE_IMAGE_ID, PROBE_VERSION) exist when these functions run.

Per image id, once in its life: a created, never started container is exported (`docker export`, an uncompressed tar
of the image layers) and read as a stream. Only whitelisted regular members (package metadata, jars) are read, into
memory, under a size cap; everything else (links, devices, other files) is skipped unread and nothing from the image
is written to disk. The probe parses names and versions itself (no code from the image runs, gemspecs are never
evaluated) and keeps one CycloneDX SBOM per image; Sentinel matches it with `trivy sbom`, offline."""
from __future__ import annotations

import datetime as dt
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.parse
import uuid
import zipfile
from email.parser import HeaderParser
from pathlib import Path

# >>> image-libs
# ---------------------------------------------------------------- application libraries in images (probe 1.6)

IMAGE_LIBS_FILE = "app-libs.cdx.json"
IMAGE_LIBS_WALL = 300.0              # seconds per image export; then the export is killed, what was read is kept
IMAGE_LIBS_IMAGE_MAX = 8 << 30       # images bigger than this (docker image inspect .Size) are skipped
IMAGE_LIBS_MEMBER_MAX = 1 << 20      # one metadata file
IMAGE_LIBS_INDEX_MAX = 8 << 20       # vendor/composer/installed.json, *.deps.json
IMAGE_LIBS_JAR_MAX = 64 << 20        # one jar/war/ear, held in memory while its zip index is read
IMAGE_LIBS_POM_MAX = 64 << 10        # one META-INF/maven/*/*/pom.properties
IMAGE_LIBS_ZIP_ENTRIES = 10000       # entries of one jar looked at
IMAGE_LIBS_COMPONENTS = 20000        # components per SBOM
IMAGE_LIBS_SBOM_MAX = 4 << 20        # one SBOM
IMAGE_LIBS_BUNDLE_MAX = 32 << 20     # all SBOMs of one bundle
IMAGE_LIBS_MAX_NEW = 5               # new image ids exported per inventory run (config image_libs_max_new)
IMAGE_LIBS_NAME_MAX = 214            # a name or version longer than this, or not printable, is dropped
IMAGE_LIBS_BLIND = "Go/Rust binaries, nested jars: not checked"
IMAGE_LIBS_LIMITS = {"wall": IMAGE_LIBS_WALL, "image_max": IMAGE_LIBS_IMAGE_MAX, "member_max": IMAGE_LIBS_MEMBER_MAX,
                     "index_max": IMAGE_LIBS_INDEX_MAX, "jar_max": IMAGE_LIBS_JAR_MAX}

# the whitelist: (member path pattern, cap key); paths are as `docker export` writes them, without a leading "/"
RE_LIB_MEMBERS = (
    (re.compile(r"(?:^|/)(?:site|dist)-packages/[^/]{1,255}\.dist-info/METADATA$"), "member_max"),
    (re.compile(r"(?:^|/)[^/]{1,255}\.egg-info/PKG-INFO$"), "member_max"),
    # the package directory itself (node_modules/<name>/ or node_modules/@<scope>/<name>/), never a deeper file
    (re.compile(r"(?:^|/)node_modules/(?:@[^/]{1,214}/)?[^/@]{1,214}/package\.json$"), "member_max"),
    (re.compile(r"(?:^|/)vendor/composer/installed\.json$"), "index_max"),
    (re.compile(r"(?:^|/)specifications/[^/]{1,255}\.gemspec$"), "member_max"),
    (re.compile(r"[^/]\.deps\.json$"), "index_max"),
    (re.compile(r"[^/]\.(?:jar|war|ear)$"), "jar_max"),
)
RE_GEMSPEC = re.compile(r"^(.{1,214}?)-([0-9][0-9A-Za-z.]{0,100})(?:-[^/]{1,100})?\.gemspec$")
RE_POM = re.compile(r"META-INF/maven/[^/]{1,255}/[^/]{1,255}/pom\.properties")


def lib_member_cap(path: str, limits: dict | None = None) -> int | None:
    """The byte cap of a whitelisted image member, None when it is not one the probe reads."""
    lim = limits or IMAGE_LIBS_LIMITS
    for rx, key in RE_LIB_MEMBERS:
        if rx.search(path):
            return int(lim.get(key, IMAGE_LIBS_LIMITS[key]))
    return None


class DockerRunner:
    """The docker commands of image_libs; tests pass a fake with the same two methods."""

    def run(self, cmd: list[str], timeout: int) -> tuple[int, str]:
        return run_out(cmd, timeout)

    def popen(self, cmd: list[str]):
        return subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=CMD_ENV)


def image_export_members(image_id: str, runner, limits: dict | None = None, report: dict | None = None):
    """Yields (path, bytes) of the whitelisted regular members of an image, read from a `docker export` stream of a
    created, never started container. `report` gets: members (yielded), over_cap (whitelisted but too big, skipped
    unread), truncated (wall time hit: the export was killed, what came before is kept), skipped (why the image was
    not read at all), error. The container is removed whatever happens."""
    lim = {**IMAGE_LIBS_LIMITS, **(limits or {})}
    rep = report if report is not None else {}
    rep.update({"members": 0, "over_cap": 0, "truncated": False, "skipped": None, "error": None})
    hid = image_id.split(":")[-1]
    rc, out = runner.run(["docker", "image", "inspect", "--format", "{{.Size}}", image_id], 60)
    if rc != 0:
        rep["error"] = "docker image inspect failed"
        return
    try:
        size = int(out.strip() or 0)
    except ValueError:
        size = 0
    if size > lim["image_max"]:
        rep["skipped"] = f"image is {size >> 20} MB, over {int(lim['image_max']) >> 30} GB: not read"
        return
    ctr = f"sentinel-probe-libs-{hid[:12]}"
    try:
        rc, out = runner.run(["docker", "create", "--name", ctr, image_id, "true"], 120)
        if rc != 0:
            rep["error"] = f"docker create failed: {out.strip()[-160:]}"
            return
        proc = runner.popen(["docker", "export", ctr])
        deadline = time.monotonic() + float(lim["wall"])
        killed = threading.Event()

        def kill():
            killed.set()
            try:
                proc.kill()
            except OSError:
                pass
        timer = threading.Timer(max(0.0, float(lim["wall"])), kill)
        timer.daemon = True
        timer.start()
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as t:
                for m in t:
                    if killed.is_set() or time.monotonic() > deadline:
                        rep["truncated"] = True
                        break
                    if not m.isreg():           # links, devices, fifos, directories: nothing to read
                        continue
                    name = m.name.removeprefix("./").lstrip("/")
                    cap = lib_member_cap(name, lim)
                    if cap is None:
                        continue
                    if m.size > cap:
                        rep["over_cap"] += 1
                        continue
                    f = t.extractfile(m)
                    data = f.read(cap + 1) if f else b""
                    if len(data) > cap:
                        rep["over_cap"] += 1
                        continue
                    rep["members"] += 1
                    yield name, data
        except (tarfile.TarError, OSError, EOFError, ValueError) as e:
            if killed.is_set() or time.monotonic() > deadline:
                rep["truncated"] = True
            else:
                rep["error"] = f"export unreadable: {type(e).__name__}"
        finally:
            timer.cancel()
            if killed.is_set():
                rep["truncated"] = True
            try:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=30)
            except (OSError, subprocess.TimeoutExpired):
                pass
    finally:
        runner.run(["docker", "rm", "-f", ctr], 60)


# ---- parsers: names and versions only, never raise

def _ok_text(s) -> bool:
    return isinstance(s, str) and 0 < len(s) <= IMAGE_LIBS_NAME_MAX and s.isprintable() and s.strip() == s


def purl(kind: str, name: str, version: str, namespace: str | None = None) -> str:
    """A package URL: every segment percent-encoded (an npm scope "@x" becomes "%40x")."""
    q = lambda s: urllib.parse.quote(s, safe="+")
    ns = "/".join(q(p) for p in namespace.split("/")) + "/" if namespace else ""
    return f"pkg:{kind}/{ns}{q(name)}@{q(version)}"


def _component(kind: str, name: str, version: str, namespace: str | None, stats: dict) -> dict | None:
    if not (_ok_text(name) and _ok_text(version) and (namespace is None or _ok_text(namespace))):
        stats["dropped"] = stats.get("dropped", 0) + 1
        return None
    c = {"type": "library", "name": name, "version": version, "purl": purl(kind, name, version, namespace)}
    if namespace and kind == "maven":
        c["group"] = namespace
    return c


def _sbom_json(data: bytes):
    return json.loads(data.decode("utf-8", "replace"))


def parse_python(data: bytes, stats: dict) -> list[dict]:
    head = data.decode("utf-8", "replace").split("\n\n", 1)[0]
    msg = HeaderParser().parsestr(head)
    name, version = msg.get("Name"), msg.get("Version")
    if not isinstance(name, str) or not isinstance(version, str):
        return []
    name = re.sub(r"[-_.]+", "-", name.strip()).lower()      # the purl spec's pypi name
    return [c for c in [_component("pypi", name, version.strip(), None, stats)] if c]


def parse_npm(data: bytes, stats: dict) -> list[dict]:
    doc = _sbom_json(data)
    name, version = doc.get("name"), doc.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        return []
    full, ns = name, None
    if name.startswith("@") and "/" in name:
        ns, name = name.split("/", 1)
    c = _component("npm", name, version, ns, stats)
    if c and ns:
        c["name"] = full                 # like composer: the scope is part of the name ("@babel/core" is not "core")
    return [c] if c else []


def parse_composer(data: bytes, stats: dict) -> list[dict]:
    doc = _sbom_json(data)
    pkgs = doc.get("packages") if isinstance(doc, dict) else doc     # v2 {"packages": [...]}, v1 a list
    out = []
    for p in pkgs if isinstance(pkgs, list) else []:
        if not isinstance(p, dict) or not isinstance(p.get("name"), str) or not isinstance(p.get("version"), str):
            continue
        vendor, _, name = p["name"].partition("/")
        c = _component("composer", name, p["version"], vendor, stats) if name else None
        if c:
            c["name"] = p["name"]
            out.append(c)
    return out


def parse_gemspec(path: str, stats: dict) -> list[dict]:
    m = RE_GEMSPEC.match(path.rsplit("/", 1)[-1])
    if not m:
        return []
    return [c for c in [_component("gem", m.group(1), m.group(2), None, stats)] if c]


def parse_deps_json(data: bytes, stats: dict) -> list[dict]:
    doc = _sbom_json(data)
    libs = doc.get("libraries") if isinstance(doc, dict) else None
    out = []
    for key, lib in libs.items() if isinstance(libs, dict) else []:
        if not isinstance(lib, dict) or lib.get("type") != "package" or "/" not in key:
            continue
        name, _, version = key.rpartition("/")
        c = _component("nuget", name, version, None, stats)
        if c:
            out.append(c)
    return out


def parse_jar(data: bytes, stats: dict) -> list[dict]:
    """META-INF/maven/<group>/<artifact>/pom.properties of a jar/war/ear held in memory; a jar inside it is not
    opened (a blind spot). The size an entry claims is checked before it is read, and the read is capped anyway."""
    out = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for i, info in enumerate(z.infolist()):
            if i >= IMAGE_LIBS_ZIP_ENTRIES:
                stats["zip_entries_skipped"] = stats.get("zip_entries_skipped", 0) + len(z.infolist()) - i
                break
            if not RE_POM.fullmatch(info.filename):
                continue
            if info.file_size > IMAGE_LIBS_POM_MAX:
                stats["over_cap"] = stats.get("over_cap", 0) + 1
                continue
            with z.open(info) as f:
                text = f.read(IMAGE_LIBS_POM_MAX + 1)
            if len(text) > IMAGE_LIBS_POM_MAX:
                stats["over_cap"] = stats.get("over_cap", 0) + 1
                continue
            props = {}
            for line in text.decode("utf-8", "replace").splitlines():
                k, sep, v = line.partition("=")
                if sep and not k.lstrip().startswith(("#", "!")):
                    props[k.strip()] = v.strip()
            g, a, v = props.get("groupId"), props.get("artifactId"), props.get("version")
            if g and a and v:
                c = _component("maven", a, v, g, stats)
                if c:
                    out.append(c)
    return out


def parse_lib(path: str, data: bytes, stats: dict | None = None) -> list[dict]:
    """CycloneDX components (type, name, version, purl, [group]) of one whitelisted member. Bad input gives [] and
    counts stats["bad_files"]; names or versions that are not printable or too long are dropped (stats["dropped"])."""
    st = stats if stats is not None else {}
    base = path.rsplit("/", 1)[-1]
    try:
        if base in ("METADATA", "PKG-INFO"):
            return parse_python(data, st)
        if base == "package.json":
            return parse_npm(data, st)
        if base == "installed.json":
            return parse_composer(data, st)
        if base.endswith(".gemspec"):
            return parse_gemspec(path, st)
        if base.endswith(".deps.json"):
            return parse_deps_json(data, st)
        if base.endswith((".jar", ".war", ".ear")):
            return parse_jar(data, st)
    except Exception:   # any malformed file of an image: counted, never fatal
        st["bad_files"] = st.get("bad_files", 0) + 1
        return []
    return []


# ---- the SBOM of one image

def cyclonedx(image_id: str, image: str | None, components: list[dict], truncated: bool, stats: dict) -> dict:
    hid = image_id.split(":")[-1]
    props = [{"name": "sentinel:truncated", "value": "true"}] if truncated else []
    props += [{"name": f"sentinel:{k}", "value": str(v)} for k, v in sorted(stats.items()) if v]
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "tools": {"components": [{"type": "application", "name": "sentinel-probe",
                                                   "version": PROBE_VERSION}]},
                         "component": {"type": "container", "bom-ref": f"image:{hid}",
                                       "name": (image or f"sha256:{hid}")[:300], "version": f"sha256:{hid}"},
                         "properties": props},
            "components": components}


def _sbom_bytes(image_id: str, image: str | None, comps: list[dict], truncated: bool, stats: dict) -> tuple[bytes, bool]:
    """The SBOM as JSON under IMAGE_LIBS_SBOM_MAX: components halved until it fits (then truncated)."""
    while True:
        data = json.dumps(cyclonedx(image_id, image, comps, truncated, stats), indent=None).encode()
        if len(data) <= IMAGE_LIBS_SBOM_MAX or not comps:
            return data, truncated
        comps, truncated = comps[:len(comps) // 2], True


def build_sbom(image_id: str, image: str | None, members, report: dict) -> tuple[bytes, dict]:
    """Parses the (path, bytes) members into one SBOM: (JSON bytes, {"components", "truncated", "stats"})."""
    stats: dict = {}
    comps, seen = [], set()
    truncated = False
    for path, data in members:
        for c in parse_lib(path, data, stats):
            key = (c["purl"], path)
            if key in seen:
                continue
            seen.add(key)
            if len(comps) >= IMAGE_LIBS_COMPONENTS:
                truncated = True
                continue
            c["bom-ref"] = f"lib-{len(comps) + 1}"
            c["properties"] = [{"name": "sentinel:path", "value": "/" + path[:1000]}]
            comps.append(c)
    truncated = truncated or bool(report.get("truncated"))
    stats["over_cap"] = stats.get("over_cap", 0) + report.get("over_cap", 0)
    data, truncated = _sbom_bytes(image_id, image, comps, truncated, stats)
    return data, {"components": len(json.loads(data)["components"]), "truncated": truncated, "stats": stats}


def image_libs(image_id: str, dest: Path, state: Path, cfg: dict, image: str | None = None,
               budget: dict | None = None, runner=None) -> dict:
    """The application libraries SBOM of one image into dest/app-libs.cdx.json. Cached per image id in
    <state>/image-libs/<id>/ (an image id is exported once in its life; `.libs-done` marks it read). A new export
    happens only while budget["new"] < image_libs_max_new; budget["bytes"] keeps all SBOMs of a bundle under
    IMAGE_LIBS_BUNDLE_MAX. Returns {"status": cached|new|waiting|skipped|error, "components", "truncated",
    "file", "reason"}."""
    bud = budget if budget is not None else {}
    bud.setdefault("new", 0)
    bud.setdefault("bytes", 0)
    res = {"status": "error", "components": 0, "truncated": False, "file": None, "reason": ""}
    if not RE_IMAGE_ID.match(image_id or ""):
        res["reason"] = "bad image id"
        return res
    hid = image_id.split(":")[-1]
    cache = Path(state) / "image-libs" / hid
    done = cache / ".libs-done"
    if not done.is_file():
        try:
            max_new = int(cfg.get("image_libs_max_new", IMAGE_LIBS_MAX_NEW))
        except (TypeError, ValueError):
            max_new = IMAGE_LIBS_MAX_NEW
        if bud["new"] >= max_new:
            res.update(status="waiting", reason="next run")
            return res
        bud["new"] += 1
        rep: dict = {}
        members = image_export_members(image_id, runner or DockerRunner(), None, rep)
        data, info = build_sbom(image_id, image, members, rep)
        if rep.get("error"):
            res["reason"] = rep["error"]
            return res
        (Path(state) / "tmp").mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = Path(tempfile.mkdtemp(dir=Path(state) / "tmp", prefix="libs-"))
        try:
            meta = {"skipped": rep.get("skipped"), "components": info["components"], "truncated": info["truncated"]}
            if not rep.get("skipped"):
                (tmp / IMAGE_LIBS_FILE).write_bytes(data)
            (tmp / ".libs-done").write_text(json.dumps(meta))
            shutil.rmtree(cache, ignore_errors=True)
            cache.parent.mkdir(parents=True, exist_ok=True)
            os.rename(tmp, cache)
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        res["status"] = "new"
    try:
        meta = json.loads(done.read_text())
    except (OSError, ValueError):
        meta = {}
    if meta.get("skipped"):
        res.update(status="skipped", reason=str(meta["skipped"])[:200])
        return res
    src = cache / IMAGE_LIBS_FILE
    try:
        size = src.lstat().st_size
    except OSError:
        res["reason"] = "cached SBOM missing"
        done.unlink(missing_ok=True)
        return res
    if bud["bytes"] + size > IMAGE_LIBS_BUNDLE_MAX:
        res.update(status="waiting", reason="bundle SBOM budget full")
        return res
    bud["bytes"] += size
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest / IMAGE_LIBS_FILE, follow_symlinks=False)
    res.update(status=res["status"] if res["status"] == "new" else "cached", file=IMAGE_LIBS_FILE,
               components=int(meta.get("components") or 0), truncated=bool(meta.get("truncated")))
    return res


def image_libs_bundle(cfg: dict, dock: dict, facts: dict, staging: Path, state: Path, runner=None) -> None:
    """Inventory bundles: the SBOM of every distinct running image (facts["images"]) into images/<id>/, its summary
    into facts["images"][id]["libs"], and the `image_libs` capability."""
    if not cfg.get("docker") or cfg.get("image_libs", True) is False:
        return
    if not dock.get("available"):
        note("image_libs", "denied", f"no docker access; {IMAGE_LIBS_BLIND}")
        return
    budget = {"new": 0, "bytes": 0}
    count = {"ok": 0, "waiting": 0, "skipped": 0, "error": 0}
    errors = []
    for hid in sorted(facts.get("images") or {}):
        img = facts["images"][hid]
        r = image_libs(f"sha256:{hid}", staging / "images" / hid, state, cfg, img.get("image"), budget, runner)
        img["libs"] = {k: r[k] for k in ("status", "components", "truncated", "file", "reason")}
        key = "ok" if r["status"] in ("new", "cached") else r["status"]
        count[key] = count.get(key, 0) + 1
        if key == "error":
            errors.append(r["reason"])
    if not facts.get("images"):
        note("image_libs", "empty", f"no running image; {IMAGE_LIBS_BLIND}")
        return
    text = f"{count['ok']} images, {count['waiting']} waiting"
    if count["skipped"]:
        text += f", {count['skipped']} too big"
    if count["error"]:
        text += f", {count['error']} failed ({errors[0][:60]})"
    status = "error" if count["error"] and not count["ok"] and not count["waiting"] else "ok"
    note("image_libs", status, f"{text}; {IMAGE_LIBS_BLIND}")
# <<< image-libs
