from pathlib import Path

import httpx
import pytest
from sentinel import feeds, intelfeeds
from tests.roles_fixture import make_roles_db

FX = Path(__file__).parent / "fixtures" / "intel"

def test_atom_entries(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert intelfeeds.parse_atom(c, FX / "sansec-atom.xml") == 3
    rows = c.execute("SELECT url, source, state, body FROM intel_articles ORDER BY url").fetchall()
    assert [r["url"] for r in rows] == ["https://sansec.io/research/test-skimmer-magento",
                                       "https://sansec.io/research/test-woo-plugin"]
    assert all(r["source"] == "sansec" and r["state"] == "new" and len(r["body"]) <= 300 for r in rows)
    assert intelfeeds.parse_atom(c, FX / "sansec-atom.xml") == 3          # again: no duplicates
    assert c.execute("SELECT COUNT(*) FROM intel_articles").fetchone()[0] == 2

@pytest.mark.parametrize("text", [
    '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><feed xmlns="http://www.w3.org/2005/Atom"/>',
    '<feed xmlns="http://www.w3.org/2005/Atom"><!ENTITY a SYSTEM "file:///etc/passwd"></feed>',
    "<html><body>Sorry, we moved</body></html>",
    "not xml at all <<<"])
def test_atom_hostile(tmp_path, text):
    s, c = make_roles_db(tmp_path)
    p = tmp_path / "a.xml"
    p.write_text(text)
    with pytest.raises(ValueError):
        intelfeeds.parse_atom(c, p)

def test_malware_values_only_from_links(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert intelfeeds.parse_malware(c, FX / "sansec-malware.html") == 15
    got = {(r["kind"], r["value"]) for r in c.execute("SELECT kind, value FROM intel_iocs WHERE source = 'sansec'")}
    assert ("ip", "203.0.113.7") in got and ("gtm", "GTM-TST0A1") in got and ("email", "drop01@mailbox.test") in got
    values = {v for _, v in got}
    assert not values & {"welcome@domain.com", "x@example.org", "info@sansec.io", "ecomscan.com", "evil-01.test"}
    assert not any("<" in v for v in values)

def test_malware_page_without_links_keeps_old_rows(tmp_path):
    s, c = make_roles_db(tmp_path)
    pages = iter([(FX / "sansec-malware.html").read_text(), "<html><p>New design, no links</p></html>"])
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, text=next(pages))))
    feed = next(f for f in intelfeeds.FEEDS if f.name == "sansec-malware")
    assert feeds.fetch(c, feed, tmp_path, client, force=True)["rows"] == 15
    out = feeds.fetch(c, feed, tmp_path, client, force=True)
    assert "only 0 values" in out["error"]
    assert c.execute("SELECT COUNT(*) FROM intel_iocs WHERE source = 'sansec'").fetchone()[0] == 15
    assert c.execute("SELECT ok FROM feed_state WHERE name = 'sansec-malware'").fetchone()[0] == 0

def test_registered():
    names = {f.name for f in feeds.registry()}
    assert {"sansec-research", "sansec-malware"} <= names
