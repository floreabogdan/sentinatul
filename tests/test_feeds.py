"""Public data feeds: generic download helper, exploit references, end of life (no network)."""
import datetime as dt
import json
import shutil
import sqlite3
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from sentinel import auth, eol, exploits, feeds, importer, intel
from sentinel.config import Settings
from sentinel.db import connect
from tests.test_sentinel import login, vuln, write_run

FIX = Path(__file__).parent / "fixtures" / "feeds"


@pytest.fixture
def conn(tmp_path):
    c = connect(tmp_path / "t.db")
    yield c
    c.close()


def settings_for(tmp_path, **kw):
    return Settings(db_path=tmp_path / "t.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False, **kw)


def feed_of(name, fixture, parse):
    return feeds.Feed(name, f"https://feeds.example/{fixture}", fixture, parse)


def transport(calls, status=200, body=None, headers=None):
    def handler(request: httpx.Request):
        calls.append(request)
        if isinstance(status, Exception):
            raise status
        h = {"etag": '"v1"', "last-modified": "Mon, 24 Nov 2026 01:00:00 GMT", **(headers or {})}
        return httpx.Response(status, content=body if body is not None else b"", headers=h)
    return httpx.Client(transport=httpx.MockTransport(handler))


# ---------- generic helper ----------

def test_user_agent_uses_sender_domain():
    assert "contact security@redwood.example" in feeds.user_agent("Sentinel <sentinel@redwood.example>")
    assert "sentinel.preview.example" in feeds.user_agent(None)


def test_fetch_stores_raw_state_and_conditional_requests(conn, tmp_path):
    folder, calls = tmp_path / "feeds", []
    feed = feed_of("msf", "msf.json", exploits.parse_msf)
    client = transport(calls, body=(FIX / "msf.json").read_bytes())
    res = feeds.fetch(conn, feed, folder, client)
    assert res == {"feed": "msf", "rows": 3}
    assert (folder / "msf.json").exists() and not list(folder.glob("*.part*"))
    st = feeds.state(conn)[0]
    assert st["ok"] == 1 and st["rows"] == 3 and st["etag"] == '"v1"' and st["bytes"] > 0 and st["ok_at"]
    assert "if-none-match" not in calls[0].headers

    # within a day: no request at all
    assert feeds.fetch(conn, feed, folder, client) == {"feed": "msf", "skipped": "fresh"}
    assert len(calls) == 1

    # a day later: conditional request, 304 keeps the data
    conn.execute("UPDATE feed_state SET fetched_at = '2000-01-01T00:00:00+00:00'")
    res = feeds.fetch(conn, feed, folder, transport(calls, status=304))
    assert res["unchanged"] and calls[-1].headers["if-none-match"] == '"v1"'
    assert calls[-1].headers["if-modified-since"].startswith("Mon, 24 Nov")
    assert conn.execute("SELECT COUNT(*) FROM exploits WHERE source = 'msf'").fetchone()[0] == 3


@pytest.mark.parametrize("client_kw, error", [
    ({"status": 500}, "HTTP 500"),
    ({"status": httpx.ConnectError("no route")}, "ConnectError"),
    ({"body": b"{not json"}, "JSONDecodeError"),
    ({"body": b"{}"}, "no CVE references"),
])
def test_failure_keeps_previous_data(conn, tmp_path, client_kw, error):
    folder = tmp_path / "feeds"
    feed = feed_of("msf", "msf.json", exploits.parse_msf)
    feeds.fetch(conn, feed, folder, transport([], body=(FIX / "msf.json").read_bytes()))
    before = (folder / "msf.json").read_bytes()
    res = feeds.fetch(conn, feed, folder, transport([], **client_kw), force=True)
    assert error in res["error"]
    st = feeds.state(conn)[0]
    assert st["ok"] == 0 and error in st["error"] and st["rows"] == 3 and st["ok_at"]
    assert conn.execute("SELECT COUNT(*) FROM exploits").fetchone()[0] == 3
    assert (folder / "msf.json").read_bytes() == before and not list(folder.glob("*.part*"))


def test_size_cap(conn, tmp_path, monkeypatch):
    monkeypatch.setattr(feeds, "MAX_BYTES", 100)
    res = feeds.fetch(conn, feed_of("msf", "msf.json", exploits.parse_msf), tmp_path,
                      transport([], body=(FIX / "msf.json").read_bytes()))
    assert "too large" in res["error"] and not (tmp_path / "msf.json").exists()


def test_refresh_offline_and_never_raises(conn, tmp_path):
    s = settings_for(tmp_path)
    folder = feeds.feeds_dir(s)
    folder.mkdir(parents=True)
    shutil.copy(FIX / "nuclei.json", folder / "nuclei.json")
    fs = [feed_of("nuclei", "nuclei.json", exploits.parse_nuclei), feed_of("edb", "edb.csv", exploits.parse_edb)]
    out = feeds.refresh(conn, s, offline=True, feeds=fs)
    assert out[0] == {"feed": "nuclei", "rows": 2, "offline": True}
    assert out[1] == {"feed": "edb", "skipped": "no raw file"}

    def boom(conn, path):
        raise RuntimeError("parser bug")
    out = feeds.refresh(conn, s, client=transport([], body=b"x"), feeds=[feed_of("bad", "bad.txt", boom)])
    assert "parser bug" in out[0]["error"] and "exploit_flags" in out[-1]


def test_registry_urls():
    names = {f.name: f.url for f in feeds.registry()}
    assert set(names) == {"metasploit", "nuclei", "exploitdb", "poc-in-github", "crowdsec-hub", "endoflife", "dbip-country", "osv-magento", "mageos-upstream"} | {
        f.feed for f in intel.SOURCES} | {"intel-webshells", "intel-sslbl", "osv-mal-npm", "osv-mal-npm-recent"} \
        | set(intel.CDN_SRCS) | {f.name for f in __import__("sentinel.intelfeeds").intelfeeds.FEEDS}
    assert all(u.startswith("https://") for u in names.values())


# ---------- exploits ----------

def load_exploits(conn):
    for name, parse in (("msf.json", exploits.parse_msf), ("nuclei.json", exploits.parse_nuclei),
                        ("edb.csv", exploits.parse_edb)):
        parse(conn, FIX / name)
    conn.commit()


def test_parsers_store_ids_only(conn):
    load_exploits(conn)
    rows = {tuple(r) for r in conn.execute("SELECT vuln_id, source, ref, url FROM exploits")}
    assert ("CVE-2024-0001", "msf", "exploit/multi/http/demo_rce",
            "https://www.rapid7.com/db/modules/exploit/multi/http/demo_rce/") in rows
    assert ("CVE-2024-0001", "edb", "50002", "https://www.exploit-db.com/exploits/50002") in rows
    assert ("CVE-2024-0002", "nuclei", "CVE-2024-0002",
            "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2024/CVE-2024-0002.yaml") in rows
    assert len(rows) == 7   # 3 msf, 2 nuclei, 2 edb
    exploits.parse_edb(conn, FIX / "edb.csv")       # re-parse replaces, never duplicates
    assert conn.execute("SELECT COUNT(*) FROM exploits").fetchone()[0] == 7


def test_mark_view_and_badges(conn, tmp_path):
    write_run(tmp_path, "r1", {"img": [vuln("CVE-2024-0001", sev="HIGH", fixed=""), vuln("CVE-2024-0003")]})
    importer.import_run(conn, tmp_path / "r1")
    conn.execute("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES('CVE-2024-0003', 0, 0.01)")
    load_exploits(conn)
    assert exploits.mark(conn) == 2
    got = dict(conn.execute("SELECT vuln_id, exploit FROM v_findings"))
    assert got == {"CVE-2024-0001": "msf,edb", "CVE-2024-0003": "edb"}
    # an exploit without a fix does not raise the priority (high, no fix, no EPSS -> P3)
    assert conn.execute("SELECT priority FROM v_findings WHERE vuln_id = 'CVE-2024-0001'").fetchone()[0] == 3
    assert conn.execute("SELECT epss FROM vuln_meta WHERE vuln_id = 'CVE-2024-0003'").fetchone()[0] == 0.01
    assert exploits.label("msf,edb") == "Public exploit: Metasploit, Exploit-DB"
    assert [r["source"] for r in exploits.refs(conn, "CVE-2024-0001")] == ["Metasploit", "Metasploit", "Exploit-DB"]

    conn.execute("DELETE FROM exploits WHERE source = 'edb'")
    exploits.mark(conn)
    got = dict(conn.execute("SELECT vuln_id, exploit FROM v_findings"))
    assert got == {"CVE-2024-0001": "msf", "CVE-2024-0003": None}


def test_ai_prompt_has_exploit_only_when_known(conn, tmp_path):
    from sentinel import ai
    write_run(tmp_path, "r1", {"img": [vuln("CVE-2024-0001"), vuln("CVE-2024-0009")]})
    importer.import_run(conn, tmp_path / "r1")
    before = ai.vuln_prompt(conn, "CVE-2024-0009")
    load_exploits(conn)
    exploits.mark(conn)
    assert '"public_exploit_code_in": "Metasploit, Exploit-DB"' in ai.vuln_prompt(conn, "CVE-2024-0001")
    assert ai.vuln_prompt(conn, "CVE-2024-0009") == before    # unchanged input hash for the rest


def test_digest_shows_exploit(conn, tmp_path):
    from sentinel import mailer
    write_run(tmp_path, "r1", {"img": [vuln("CVE-2024-0001", sev="CRITICAL")]})
    importer.import_run(conn, tmp_path / "r1")
    load_exploits(conn)
    exploits.mark(conn)
    _, text, html = mailer.build_digest(conn, "2000-01-01", "https://s.example")
    assert "Public exploit: Metasploit, Exploit-DB" in text
    assert "EXPLOIT</span>" in html


# ---------- end of life ----------

def test_eol_parse_and_matching(conn):
    assert eol.parse(conn, FIX / "eol.json") == 11
    r = conn.execute("SELECT * FROM product_versions WHERE product = 'debian' AND branch = '12'").fetchone()
    assert r["eol"] == "2028-06-10" and r["latest"] == "12.12" and r["link"] == "https://endoflife.date/debian"
    assert eol.branch_of("8.0.36", ["8.4", "8.0", "8"]) == "8.0"
    assert eol.branch_of("8.1", ["8.4", "8.0"]) is None
    assert eol.branch_of("12", ["12", "1"]) == "12"
    assert eol.os_of("debian 12.8") == ("debian", "12.8")
    assert eol.os_of("Debian GNU/Linux 12 (bookworm)") == ("debian", "12")
    assert eol.os_of("alpine 3.20.3") == ("alpine-linux", "3.20.3")
    assert eol.os_of("windows 11") is None
    assert eol.image_of("docker.io/library/mysql:8.0.36-debian") == ("mysql", "8.0.36")
    assert eol.image_of("registry:5000/team/redis") == ("redis", None)
    assert eol.image_of("redis:latest") == ("redis", None)
    assert eol.image_of("shop-php") is None
    assert eol.magento_of("magento/product-community-edition 2.4.7-p3") == ("magento", "2.4.7-p3")
    assert eol.magento_of("mage-os/product-community-edition 1.0.5") == (None, "1.0.5")
    today = dt.date(2026, 1, 1)
    row = {"eol": "2026-04-30", "is_eol": 0}
    assert eol.status_of(row, today) == "ending"
    assert eol.status_of({"eol": "2025-12-31", "is_eol": 0}, today) == "eol"
    assert eol.status_of({"eol": None, "is_eol": 0}, today) == "supported"
    assert eol.status_of(None, today) == "unknown"


def eol_run(inbox):
    d = write_run(inbox, "r1", {"host": [vuln("CVE-1")], "docker.io/library/mysql:8.0.36": [],
                                "redis:latest": [], "shop-php": [vuln("CVE-2")]})
    meta = json.loads((d / "meta.json").read_text())
    meta["scans"][0]["kind"] = "host"
    meta.update(schema=2, os="Debian GNU/Linux 12 (bookworm)",
                projects=[{"name": "shop", "path": "/var/www/docker/shop", "lockfiles": [],
                           "magento": "magento/product-community-edition 2.4.7-p3"},
                          {"name": "mage", "path": "/var/www/docker/mage", "lockfiles": [],
                           "magento": "mage-os/product-community-edition 1.0.5"}])
    (d / "meta.json").write_text(json.dumps(meta))
    return d


def test_eol_items(conn, tmp_path):
    from sentinel import insights
    importer.import_run(conn, eol_run(tmp_path / "inbox"))
    eol.parse(conn, FIX / "eol.json")
    rows = eol.items(conn, insights.snapshot(conn), today=dt.date(2026, 1, 1))
    by = {(r["kind"], r["item"], r["where"]): r for r in rows}
    host = by[("os", "Debian", "host")]
    assert host["branch"] == "12" and host["status"] == "supported" and host["latest"] == "12.12"
    my = by[("app", "MySQL", "docker.io/library/mysql:8.0.36")]
    assert my["branch"] == "8.0" and my["status"] == "ending" and my["eol"] == "2026-04-30"
    assert by[("app", "Redis", "redis:latest")]["status"] == "unknown"
    mag = by[("app", "Adobe Commerce", "shop")]
    assert mag["version"] == "2.4.7-p3" and mag["branch"] == "2.4.7" and mag["status"] == "supported"
    mos = by[("app", "Mage-OS 1.0.5 (Magento 2.4.7 line)", "mage")]      # Mage-OS 1.0.5 = Magento 2.4.7-p3
    assert mos["version"] == "1.0.5" and mos["branch"] == "2.4.7" and mos["status"] == "supported"
    # Trivy image OS "debian 12.8" -> branch 12
    assert by[("image-os", "Debian", "shop-php")]["branch"] == "12"
    assert rows[0]["status"] == "ending"     # most urgent first


def test_mageos_maps_to_the_magento_line_it_is_built_on(conn, tmp_path):
    from sentinel import insights
    assert eol.mageos_upstream("3.6.0") == "2.4.9" and eol.mageos_upstream("4.0.0") == "2.4.9"
    assert eol.mageos_upstream("2.3.0") == "2.4.8-p5" and eol.mageos_upstream("1.0.0") == "2.4.6-p2"
    assert eol.mageos_upstream("3.6.1") is None and eol.mageos_upstream("") is None
    d = write_run(tmp_path / "inbox", "r-mageos", {"host": []})    # own run id: snapshots are cached by run
    meta = json.loads((d / "meta.json").read_text())
    meta["scans"][0]["kind"] = "host"
    meta["schema"] = 2
    meta["projects"] = [{"name": "new", "path": "/x/new", "lockfiles": [],
                         "magento": "mage-os/product-community-edition 3.6.0"},
                        {"name": "future", "path": "/x/future", "lockfiles": [],
                         "magento": "mage-os/product-community-edition 9.9.0"}]
    (d / "meta.json").write_text(json.dumps(meta))
    importer.import_run(conn, d)
    eol.parse(conn, FIX / "eol.json")
    by = {r["where"]: r for r in eol.items(conn, insights.snapshot(conn), today=dt.date(2026, 1, 1))
          if r["kind"] == "app" and r["where"] in ("new", "future")}
    assert by["new"]["item"] == "Mage-OS 3.6.0 (Magento 2.4.9 line)" and by["new"]["version"] == "3.6.0"
    assert by["future"]["item"] == "Mage-OS" and by["future"]["status"] == "unknown"    # no EOL claim
    assert by["future"]["branch"] is None and "not mapped" in by["future"]["note"]


def test_eol_page_and_badges(tmp_path):
    settings = Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)
    from sentinel.web import create_app
    tc = TestClient(create_app(settings))
    c = connect(settings.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    login(tc)
    assert "Nothing with a known lifecycle" in tc.get("/eol").text
    importer.import_run(c, eol_run(tmp_path / "inbox"))
    eol.parse(c, FIX / "eol.json")
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES('CVE-1', 1, 0.9)")
    c.execute("INSERT INTO exploits(vuln_id, source, ref, url) VALUES"
              " ('CVE-1', 'msf', 'exploit/x<y>', 'https://www.rapid7.com/db/modules/exploit/x/')")
    exploits.mark(c)
    c.commit()
    c.close()
    page = tc.get("/eol").text
    assert "End of life" in page and "MySQL" in page and "8.0" in page and "Mage-OS" in page
    home = tc.get("/s/redwood-staging/").text
    assert 'href="/s/redwood-staging/eol"' in home
    assert 'class="tag xpl" title="Public exploit: Metasploit"' in home
    assert 'class="tag xpl"' in tc.get("/findings?p=4").text
    v = tc.get("/vuln/CVE-1").text
    assert "Public exploit exists" in v and "exploit/x&lt;y&gt;" in v
    assert tc.get("/vuln/CVE-2").status_code == 200 and "Public exploit exists" not in tc.get("/vuln/CVE-2").text


# ---------- migration ----------

def old_db(path: Path) -> None:
    """A DB as the previous schema left it: vuln_meta without `exploit`, no feed tables."""
    c = connect(path)
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, epss, updated) VALUES('CVE-1', 1, 0.5, 'x')")
    c.commit()
    c.executescript("""
        DROP VIEW IF EXISTS v_findings_due; DROP VIEW IF EXISTS v_findings; DROP VIEW IF EXISTS v_findings_all;
        DROP TABLE accepted_risks; DROP TABLE feed_state; DROP TABLE exploits; DROP TABLE product_versions;
        ALTER TABLE vuln_meta DROP COLUMN exploit;""")
    c.close()


def test_migration_adds_columns_and_tables_idempotently(tmp_path):
    path = tmp_path / "old.db"
    old_db(path)
    raw = sqlite3.connect(path)
    assert "exploit" not in {r[1] for r in raw.execute("PRAGMA table_info(vuln_meta)")}
    raw.close()
    for _ in range(2):
        c = connect(path)
        assert "exploit" in {r["name"] for r in c.execute("PRAGMA table_info(vuln_meta)")}
        assert dict(c.execute("SELECT kev, epss FROM vuln_meta WHERE vuln_id = 'CVE-1'").fetchone()) == {"kev": 1, "epss": 0.5}
        for t in ("feed_state", "exploits", "product_versions"):
            c.execute(f"SELECT * FROM {t}").fetchall()
        c.execute("SELECT exploit FROM v_findings").fetchall()
        c.close()


# ---------- review fixes ----------

def test_eol_link_is_built_not_taken_from_feed(conn, tmp_path):
    data = json.loads((FIX / "eol.json").read_text())
    data["result"][0]["links"]["html"] = "javascript:alert(1)"
    data["result"][1]["name"] = "my sql/../x"
    bad = tmp_path / "eol.json"
    bad.write_text(json.dumps(data))
    eol.parse(conn, bad)
    links = {r[0] for r in conn.execute("SELECT DISTINCT link FROM product_versions")}
    assert links == {"https://endoflife.date/debian", "https://endoflife.date/my%20sql%2F..%2Fx",
                     "https://endoflife.date/magento", "https://endoflife.date/redis"}


def test_failed_feed_is_retried_sooner(conn, tmp_path):
    feed = feed_of("msf", "msf.json", exploits.parse_msf)
    calls = []
    feeds.fetch(conn, feed, tmp_path, transport(calls, status=500))
    assert feeds.fetch(conn, feed, tmp_path, transport(calls)) == {"feed": "msf", "skipped": "retry later"}
    three_h = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=3)).isoformat(timespec="seconds")
    conn.execute("UPDATE feed_state SET fetched_at = ?", (three_h,))
    assert feeds.fetch(conn, feed, tmp_path, transport(calls, body=(FIX / "msf.json").read_bytes()))["rows"] == 3
    conn.execute("UPDATE feed_state SET fetched_at = ?", (three_h,))   # success: once a day again
    assert feeds.fetch(conn, feed, tmp_path, transport(calls)) == {"feed": "msf", "skipped": "fresh"}
    assert len(calls) == 2


def test_empty_table_ignores_etag(conn, tmp_path):
    feed = next(f for f in exploits.FEEDS if f.name == "metasploit")
    calls = []
    body = (FIX / "msf.json").read_bytes()
    feeds.fetch(conn, feed, tmp_path, transport(calls, body=body))
    conn.execute("UPDATE feed_state SET fetched_at = '2000-01-01T00:00:00+00:00'")
    feeds.fetch(conn, feed, tmp_path, transport(calls, status=304))
    assert "if-none-match" in calls[-1].headers
    conn.execute("DELETE FROM exploits")                  # e.g. DB restored from an older backup
    conn.execute("UPDATE feed_state SET fetched_at = '2000-01-01T00:00:00+00:00'")
    assert feeds.fetch(conn, feed, tmp_path, transport(calls, body=body))["rows"] == 3
    assert "if-none-match" not in calls[-1].headers
    assert conn.execute("SELECT COUNT(*) FROM exploits").fetchone()[0] == 3


def test_enrich_network_error_keeps_data_and_does_not_raise(conn, tmp_path):
    from sentinel import enrich
    write_run(tmp_path, "r1", {"img": [vuln("CVE-2024-0001")]})
    importer.import_run(conn, tmp_path / "r1")
    conn.execute("INSERT INTO vuln_meta(vuln_id, kev, epss) VALUES('CVE-2024-0001', 1, 0.3)")
    conn.commit()
    res = enrich.enrich(conn, transport([], status=httpx.ConnectError("no route")))
    assert res["kev"].startswith("error: ConnectError") and res["epss"].startswith("error: ConnectError")
    assert tuple(conn.execute("SELECT kev, epss FROM vuln_meta").fetchone()) == (1, 0.3)

    def handler(request):        # KEV answers garbage after the reset would have run; EPSS works
        if "epss" in request.url.path:
            return httpx.Response(200, json={"data": [{"cve": "CVE-2024-0001", "epss": "0.5", "percentile": "0.9"}]})
        return httpx.Response(200, json={"vulnerabilities": [{"no-cve-id": 1}]})
    res = enrich.enrich(conn, httpx.Client(transport=httpx.MockTransport(handler)))
    assert res["kev"].startswith("error: KeyError") and res["epss"] == 1
    assert tuple(conn.execute("SELECT kev, epss FROM vuln_meta").fetchone()) == (1, 0.5)


def test_eol_only_trusts_official_image_tags(conn, tmp_path):
    from sentinel import insights
    for name in ("mysql:8", "library/mysql:8", "docker.io/library/mysql:8", "bitnami/mysql:8.0",
                 "docker.io/bitnami/redis@sha256:ab"):
        assert eol.official_image(name), name
    for name in ("acme/mysql:8.0.36", "registry.example.com/mysql:8.0", "registry:5000/team/redis",
                 "ghcr.io/library/mysql:8", "localhost/php:8"):
        assert not eol.official_image(name), name
    importer.import_run(conn, write_run(tmp_path / "in", "r1", {"acme/mysql:8.0.36": []}))
    eol.parse(conn, FIX / "eol.json")
    row = next(r for r in eol.items(conn, insights.snapshot(conn), today=dt.date(2026, 1, 1))
               if r["where"] == "acme/mysql:8.0.36")
    assert row["status"] == "unknown" and row["branch"] is None and "not an official image" in row["note"]


def test_eol_reads_only_matchable_products(conn):
    eol.parse(conn, FIX / "eol.json")
    conn.execute("INSERT INTO product_versions(source, product, branch, link) VALUES('endoflife', 'zzz-other', '1', 'x')")
    known = eol._branches(conn)
    assert "zzz-other" not in known and "debian" in known


def test_refresh_removes_day_old_part_files(conn, tmp_path):
    import os
    s = settings_for(tmp_path)
    folder = feeds.feeds_dir(s)
    folder.mkdir(parents=True)
    old, young, raw = folder / "kev.json.part.123", folder / "kev.json.part.456", folder / "kev.json"
    for p in (old, young, raw):
        p.write_text("x")
    two_days = __import__("time").time() - 2 * 86400
    os.utime(old, (two_days, two_days))
    os.utime(raw, (two_days, two_days))
    feeds.refresh(conn, s, offline=True, feeds=[])
    assert not old.exists() and young.exists() and raw.exists()   # a running sync's part and raw files stay
    assert feeds.clean_parts(tmp_path / "nope") == 0


def test_eol_trusts_vendor_images_and_every_product_can_match(conn, tmp_path):
    from sentinel import insights
    vendor = {"opensearchproject/opensearch:2.11.1": "opensearch", "mysql/mysql-server:8.0.32": "mysql",
              "valkey/valkey:8.0": "valkey", "docker.io/opensearchproject/opensearch:2": "opensearch",
              "docker.elastic.co/elasticsearch/elasticsearch:8.15.0": "elasticsearch"}
    for img, product in vendor.items():
        assert eol.official_image(img) and eol.image_of(img)[0] == product, img
    assert not eol.official_image("ghcr.io/opensearchproject/opensearch:2")
    assert not eol.official_image("docker.elastic.co/acme/elasticsearch:8")
    # every name in the image list has at least one trusted image spelling that matches its product
    spelled = {**{k: k for k in eol.IMAGE_PRODUCTS}, "mysql-server": "mysql/mysql-server"}
    for key, product in eol.IMAGE_PRODUCTS.items():
        img = spelled[key] + ":1.0"
        assert eol.official_image(img) and eol.image_of(img)[0] == product, key
    insights._cache.clear()
    importer.import_run(conn, write_run(tmp_path / "in", "r1", {"opensearchproject/opensearch:2.11.1": []}))
    eol.parse(conn, FIX / "eol.json")
    row = next(r for r in eol.items(conn, insights.snapshot(conn), today=dt.date(2026, 1, 1))
               if r["where"] == "opensearchproject/opensearch:2.11.1")
    assert "not an official image" not in (row["note"] or "")


def test_sanity_guard_refuses_empty_or_halved_files_and_keeps_old_rows(conn, tmp_path):
    def parse(conn, path):
        n = int(path.read_text())
        conn.execute("DELETE FROM kv WHERE k LIKE 'g%'")
        conn.executemany("INSERT INTO kv(k, v) VALUES(?, '')", [(f"g{i}",) for i in range(n)])
        return n
    feed = feeds.Feed("g", "https://feeds.example/g", "g.txt", parse, guard=True)
    old = lambda: conn.execute("SELECT COUNT(*) FROM kv WHERE k LIKE 'g%'").fetchone()[0]
    for body, ok in ((b"10", True), (b"0", False), (b"4", False), (b"6", True)):
        conn.execute("UPDATE feed_state SET fetched_at = NULL")
        res = feeds.fetch(conn, feed, tmp_path, transport([], body=body))
        assert ("rows" in res) is ok, res
    assert old() == 6
    st = feeds.state(conn)[0]
    assert st["ok"] == 1 and st["rows"] == 6
    conn.execute("UPDATE feed_state SET fetched_at = NULL")
    feeds.fetch(conn, feed, tmp_path, transport([], body=b"0"))
    st = feeds.state(conn)[0]
    assert st["ok"] == 0 and "refused: 0 rows" in st["error"] and old() == 6
    from sentinel import status
    row = status.feed_rows(conn, dt.datetime.now(dt.timezone.utc))[0]
    assert row["failed"] and "sanity guard" in row["note"]
    with pytest.raises(feeds.FeedRefused):
        feeds.check_sane(100, 49)
    feeds.check_sane(None, 1)


def test_feodo_may_be_empty(conn, tmp_path):
    from sentinel import intel, status
    feodo = next(f for f in feeds.registry() if f.name == "intel-feodo")
    assert feodo.allow_empty and feodo.guard
    assert not any(f.allow_empty for f in feeds.registry() if f.name not in ("intel-feodo", "threatfox-recent"))
    feeds.check_sane(30, 0, allow_empty=True)                       # an empty list is the truth
    with pytest.raises(feeds.FeedRefused):
        feeds.check_sane(30, 3, allow_empty=True)                   # a partial loss is still refused
    res = feeds.fetch(conn, feodo, tmp_path, transport([], body=b"[]"))
    assert res.get("rows") == 0, res
    row = status.feed_rows(conn, dt.datetime.now(dt.timezone.utc))[0]
    assert not row["failed"] and intel.ALLOW_EMPTY == ("intel-feodo",)


def test_tor_list_every_six_hours(conn, tmp_path, monkeypatch):
    from sentinel import intelfeeds          # the Sansec feeds are 6-hourly too (plan 09); this test is the Tor list
    assert {f.name for f in intelfeeds.FEEDS if f.min_age == dt.timedelta(hours=6)} >= {"sansec-research",
                                                                                       "sansec-malware"}
    monkeypatch.setattr(intelfeeds, "FEEDS", [])
    tor = next(f for f in feeds.registry() if f.name == "intel-tor")
    assert tor.min_age == dt.timedelta(hours=6) and [f.name for f in feeds.frequent()] == ["intel-tor"]
    assert [f.name for f in feeds.frequent_due(conn)] == ["intel-tor"]                    # never fetched
    feeds.fetch(conn, tor, tmp_path, transport([], body=b"1.2.3.4\n5.6.7.8\n"))
    assert feeds.frequent_due(conn) == []
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=6, minutes=1)
    assert [f.name for f in feeds.frequent_due(conn, later)] == ["intel-tor"]
    s = Settings(db_path=tmp_path / "t.db", inbox=tmp_path, secret_key="k" * 40)
    started = []
    assert not feeds.start_frequent_if_due(s, spawn=started.append) and started == []      # fresh
    conn.execute("UPDATE feed_state SET fetched_at = '2000-01-01T00:00:00+00:00'")
    conn.commit()
    assert feeds.start_frequent_if_due(s, spawn=started.append) and len(started) == 1      # own thread, not the round


def test_mageos_upstream_map_is_fetched_and_the_hand_table_stays_fallback(conn, tmp_path):
    from sentinel import magentoadv
    feed = next(f for f in feeds.registry() if f.name == eol.MAGEOS_FEED)
    assert feed.url.startswith("https://repo.mage-os.org/") and feed.guard and feed.min_age == dt.timedelta(days=7)
    assert magentoadv.mageos_base("9.9.0")[1].startswith("probable")            # unknown release: nearest lower
    meta = {"packages": {"mage-os/product-community-edition": [
        {"version": "9.9.0", "extra": {"magento_version": "2.4.10"}},
        {"version": "9.9.1-beta1", "extra": {"magento_version": "2.4.10"}},    # not stable: skipped
        {"version": "9.8.0", "extra": {"magento_version": "<script>"}}]}}     # not a Magento version: skipped
    res = feeds.fetch(conn, feed, tmp_path, transport([], body=json.dumps(meta).encode()))
    assert res.get("rows") == 1, res
    assert magentoadv.mageos_base("9.9.0") == ("2.4.10", "Mage-OS 9.9.0 is built on Magento 2.4.10")   # exact now
    assert eol.mageos_upstream("1.0.1") == "2.4.6-p3"                         # hand table still answers
    mini = {"minified": "composer/2.0", "packages": {"mage-os/product-community-edition": [
        {"version": "5.0.0", "extra": {"magento_version": "2.4.9-p1"}}, {"version": "5.0.1"},
        {"version": "5.1.0", "extra": {"magento_version": "2.4.9-p2"}}]}}
    assert eol.parse_mageos_meta(mini) == {"5.0.0": "2.4.9-p1", "5.0.1": "2.4.9-p1", "5.1.0": "2.4.9-p2"}
    eol._fetched.clear()
    eol.load_mageos(conn)                                                      # another process reads it back
    assert eol.mageos_upstream("9.9.0") == "2.4.10"
    eol._fetched.clear()
