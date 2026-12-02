from tests import probeload

OLD = probeload.ROOT / "probe" / "releases" / "8" / "sentinel-probe.py"


def test_load_plain_file_payload():
    mod = probeload.load(OLD, "pl_old")
    assert mod.PROBE_VERSION == "1.9.0" and mod.v2 == {}
    assert probeload.members(OLD) == {}
    assert "# >>> probe-body" in probeload.legacy_source(OLD)


def test_load_twice_gives_fresh_modules():
    a = probeload.load(name="pl_twice")
    a.CAPS["only-in-a"] = {"status": "ok", "reason": ""}
    b = probeload.load(name="pl_twice")
    assert a is not b and "only-in-a" not in b.CAPS


def test_default_names_are_unique():
    assert probeload.load().__name__ != probeload.load().__name__


def test_current_payload_has_the_markers():
    text = probeload.legacy_source()
    assert text.index("# >>> early") < text.index("# >>> probe-body")
