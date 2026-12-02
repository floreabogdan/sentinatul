import dataclasses
from pathlib import Path

import httpx
from sentinel import feeds, intelfeeds
from tests.roles_fixture import make_roles_db

FX = Path(__file__).parent / "fixtures" / "intel"
KEY = "TESTKEY0123456789"

def _iocs(c, src):
    return {(r["kind"], r["value"]) for r in c.execute("SELECT kind, value FROM intel_iocs WHERE source = ?", (src,))}

def test_urlhaus_skips_corrupt_lines(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert intelfeeds.parse_urlhaus(c, FX / "urlhaus-hostfile.txt") == 5
    assert _iocs(c, "urlhaus") == {("domain", f"bad-0{n}.test") for n in range(1, 6)}

def test_threatfox_kinds(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert intelfeeds.parse_threatfox(c, FX / "threatfox-recent.csv") == 4
    assert _iocs(c, "threatfox") == {("domain", "c2-01.test"), ("ipport", "198.18.0.9:4443"),
                                     ("domain", "drop-01.test"), ("ipport", "198.18.0.10:80")}

def test_threatfox_without_header_fails(tmp_path):
    s, c = make_roles_db(tmp_path)
    p = tmp_path / "t.csv"
    p.write_text('"2026-11-27","1","c2-01.test","domain","botnet_cc"\n')
    try:
        intelfeeds.parse_threatfox(c, p)
        raise AssertionError("no error")
    except ValueError as e:
        assert "header" in str(e)

def test_key_never_stored(tmp_path):
    s, c = make_roles_db(tmp_path)
    s = dataclasses.replace(s, abusech_key=KEY)
    seen = []
    def h(req):
        seen.append(str(req.url))
        return httpx.Response(500)
    client = httpx.Client(transport=httpx.MockTransport(h))
    for f in intelfeeds.FEEDS:
        if f.resolve:
            feeds.fetch(c, f, tmp_path, client, force=True, settings=s)
    assert len(seen) == 2 and all(KEY in u for u in seen)
    dump = "\n".join(c.iterdump())
    assert KEY not in dump and "exports/<KEY>/hostfile.txt" in dump
    assert KEY not in "".join(p.name for p in tmp_path.rglob("*"))

def test_no_repo_file_holds_a_key():
    root = Path(__file__).resolve().parent.parent
    for p in list((root / "tests" / "fixtures" / "intel").iterdir()) + [root / "sentinel" / "intelfeeds.py"]:
        assert "/exports/<KEY>/" in p.read_text() or "exports/" not in p.read_text()
