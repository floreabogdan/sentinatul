# tests/test_probe_dictmatch.py
import json
import os
import time

from tests import probeload
from tests.probe_part_fixture import run_probe_part

SETS = {"version": 3, "domains": {"skim.test"}, "gtm": {"GTM-TST0A1"}, "emails": set(), "paths": set()}

def _site(tmp_path):
    root = tmp_path / "srv" / "shop" / "pub"
    (root / "js").mkdir(parents=True)
    (root / "js" / "app.js").write_text("var a = 1;\nload('https://cdn.skim.test/x.js');\n")
    (root / "footer.phtml").write_text("<script>gtm('GTM-TST0A1')</script>\n")
    (root / "old.php").write_text("skim.test\n")
    old = time.time() - 30 * 86400
    os.utime(root / "old.php", (old, old))
    (root / "img.png").write_bytes(b"skim.test")
    (root / "node_modules").mkdir()
    (root / "node_modules" / "x.js").write_text("skim.test")
    (tmp_path / "outside.js").write_text("skim.test")
    (root / "link.js").symlink_to(tmp_path / "outside.js")
    return root

def test_tokens_and_lines():
    ds = probeload.load().v2["dictmatch"]
    data = b"x\nfoo.skim.test bar\nGTM-TST0A1 GTM-NOPE00 skim.testing\n"
    assert ds.tokens(data, SETS) == [(2, "domain", "skim.test"), (3, "gtm", "GTM-TST0A1")]

def test_tokens_are_linear():
    ds = probeload.load().v2["dictmatch"]
    start = time.monotonic()
    ds.tokens(b"a." * (1 << 20) + b"-" * (1 << 20), SETS)
    assert time.monotonic() - start < 3.0

def test_dict_match_dry_run_non_root(tmp_path, monkeypatch):
    probe = probeload.load()
    root = _site(tmp_path)
    monkeypatch.setattr(probe.v2["dictsync"], "load", lambda state: SETS)
    share = {"discovery": {"projects": [{"name": "shop", "web_roots": [str(root)]}]}}
    ctx, calls = run_probe_part(probe, "dict-match", tmp_path, {}, euid=1000, share=share, monkeypatch=monkeypatch)
    doc = json.loads((tmp_path / "staging" / "meta" / "dicthits.json").read_bytes())
    assert doc["schema"] == 1 and doc["version"] == 3 and calls == []
    got = {(h["file"].rsplit("/", 1)[-1], h["line"], h["kind"], h["value"]) for h in doc["hits"]}
    assert got == {("app.js", 2, "domain", "skim.test"), ("footer.phtml", 1, "gtm", "GTM-TST0A1")}

def test_dict_match_never_raises(tmp_path, monkeypatch):
    probe = probeload.load()
    monkeypatch.setattr(probe.v2["dictsync"], "load", lambda state: SETS)
    share = {"discovery": {"projects": [{"name": "x", "web_roots": ["/nonexistent", "relative", 5]}]}}
    run_probe_part(probe, "dict-match", tmp_path, {}, euid=1000, share=share, monkeypatch=monkeypatch)
    assert json.loads((tmp_path / "staging" / "meta" / "dicthits.json").read_bytes())["hits"] == []
