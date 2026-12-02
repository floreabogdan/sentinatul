import datetime as dt
import hashlib
import importlib.util
import json
import zipfile

from . import probeload

ROOT = probeload.ROOT


def _mod(rel, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_release_build_is_the_committed_zipapp():
    pr = _mod("tools/probe_release.py", "probe_release_zip")
    built = pr._build(ROOT)
    assert built == (ROOT / "probe" / "sentinel-probe.py").read_bytes()
    assert built.startswith(b"#!/usr/bin/env python3\n") and zipfile.is_zipfile(ROOT / "probe" / "sentinel-probe.py")


def test_manifest_hashes_the_zip_bytes_and_fits_the_updater():
    pr = _mod("tools/probe_release.py", "probe_release_zip2")
    relsig = _mod("probe/relsig.py", "relsig_zip")
    payload = (ROOT / "probe" / "sentinel-probe.py").read_bytes()
    m = json.loads(pr.make_manifest("1.9.0", 9, payload, "- x", 1, False, dt.datetime(2026, 11, 28)))
    assert m["format"] == 1 and m["size"] == len(payload) and m["sha256"] == hashlib.sha256(payload).hexdigest()
    assert len(payload) <= 1_500_000 < relsig.MAX_PROBE
