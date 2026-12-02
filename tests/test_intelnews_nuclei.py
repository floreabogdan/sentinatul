# tests/test_intelnews_nuclei.py
from pathlib import Path

import httpx
from sentinel import db, intelnews
from tests.roles_fixture import make_roles_db

FX = Path(__file__).parent / "fixtures" / "intel" / "nuclei-CVE-2099-0001.yaml"

def test_raw_url():
    b = intelnews.NUCLEI_BLOB
    assert intelnews.raw_url(b + "http/cves/2099/CVE-2099-0001.yaml") == intelnews.NUCLEI_RAW + "http/cves/2099/CVE-2099-0001.yaml"
    assert intelnews.raw_url(b + "../../evil.yaml") is None
    assert intelnews.raw_url("https://evil.test/x.yaml") is None

def test_template_paths():
    assert intelnews.template_paths(FX.read_text()) == [
        ("contains", "/vendor/acme/upload.php?file=x"), ("path", "/acme/debug/../config"), ("path", "/acme/import")]

def test_nuclei_paths_cache_and_cap(tmp_path, monkeypatch):
    s, c = make_roles_db(tmp_path)
    c.execute("INSERT INTO vuln_meta(vuln_id, kev) VALUES('CVE-2099-0001', 1)")
    c.execute("INSERT INTO exploits(vuln_id, source, ref, url) VALUES('CVE-2099-0001', 'nuclei', 'CVE-2099-0001', ?)",
              (intelnews.NUCLEI_BLOB + "http/cves/2099/CVE-2099-0001.yaml",))
    seen = []
    def h(req):
        seen.append(str(req.url))
        return httpx.Response(200, text=FX.read_text())
    client = httpx.Client(transport=httpx.MockTransport(h))
    assert intelnews.nuclei_paths(c, s, client) == 3
    assert intelnews.nuclei_paths(c, s, client) == 0 and len(seen) == 1          # second night: cache, no request
    rows = c.execute("SELECT state, source, ref FROM traffic_patterns WHERE source = 'nuclei'").fetchall()
    assert {tuple(r) for r in rows} == {("proposed", "nuclei", "CVE-2099-0001")}
    c.execute("DELETE FROM traffic_patterns")
    (Path(s.db_path).parent / "nuclei-cache" / "CVE-2099-0001.yaml").unlink()
    db.kv_set(c, f"nuclei_count:{db.now()[:10]}", str(intelnews.NUCLEI_PER_NIGHT))
    assert intelnews.nuclei_paths(c, s, client) == 0 and len(seen) == 1
