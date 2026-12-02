"""audit.server_id: filled where the server is known, back-filled for old rows, filter on /audit."""

import pytest
from fastapi.testclient import TestClient

from sentinel import actions, servers, timeline
from sentinel.db import audit, connect, migrate_audit_server
from tests.test_aiproj import make_web
from tests.test_sentinel import csrf, login


@pytest.fixture
def web(tmp_path):
    return make_web(tmp_path, ai_url="http://llm:8080")


def rows(s, sql="SELECT action, detail, server_id FROM audit ORDER BY id"):
    c = connect(s.db_path)
    out = [tuple(r) for r in c.execute(sql)]
    c.close()
    return out


def test_accept_risk_grant_and_ai_request_record_the_server(web):
    tc, s = web
    login(tc, "bob")
    page = tc.get("/vuln/CVE-1?server=meridian").text
    tc.post("/accepted/add", data={"csrf": csrf(page), "vuln_id": "CVE-1", "reason": "not reachable", "server_id": 2})
    c = connect(s.db_path)
    ana = c.execute("SELECT id FROM users WHERE username = 'ana'").fetchone()[0]
    c.close()
    tc.post(f"/admin/users/{ana}/member", data={"server_id": 2, "role": "developer", "csrf": csrf(page)})
    tc.post("/ai/request", data={"key": "project:meridian:secret", "csrf": csrf(page)})
    tc.post("/ai/request", data={"key": "update:openssl", "csrf": csrf(page)})       # shared note: no server
    got = {a: sid for a, _, sid in rows(s)}
    assert got["risk accepted"] == 2 and got["member set"] == 2
    assert [(d, sid) for a, d, sid in rows(s) if a == "AI text requested"] == [("project:meridian:secret", 2),
                                                                                ("update:openssl", None)]
    assert got["login"] is None


def test_actions_and_server_admin_record_the_server(web):
    tc, s = web
    c = connect(s.db_path)
    servers.set_enabled(c, 2, False, "bob", "192.0.2.1")
    servers.update(c, 2, "bob", "192.0.2.1", name="MERIDIAN 2")
    servers.rotate(c, 2, "bob", "192.0.2.1")
    c.execute("INSERT INTO actions(id, kind, params, summary, proposed_by, proposed_at, status, server_id)"
              " VALUES('a7', 'restart', '{}', 'restart x', 'bob', '2026-01-01', 'proposed', 2)")
    c.commit()
    actions.reject(c, "a7", c.execute("SELECT * FROM users WHERE username = 'bob'").fetchone())
    c.close()
    got = {a: sid for a, _, sid in rows(s)}
    assert got["server disabled"] == got["server edited"] == got["server token rotated"] == 2
    assert got["action rejected"] == 2


def test_old_rows_are_back_filled_only_when_sure(tmp_path):
    db = tmp_path / "s.db"
    c = connect(db)
    c.execute("INSERT INTO servers(id, slug, name, expected_ports, enabled) VALUES(2, 'meridian', 'MERIDIAN corp', '', 1)")
    c.execute("INSERT INTO servers(id, slug, name, expected_ports, enabled) VALUES(3, 'web-2', 'Web 2', '', 1)")
    c.execute("INSERT INTO actions(id, kind, params, summary, proposed_by, proposed_at, server_id)"
              " VALUES('a1', 'restart', '{}', 'restart x', 'bob', '2026-01-01', 3)")
    c.commit()
    c.execute("DROP INDEX audit_server")
    c.execute("ALTER TABLE audit DROP COLUMN server_id")         # an install from before the column
    old = [("risk accepted", "CVE-1 on meridian (all targets) until 2027-01-01: vendor image"),
           ("risk accepted", "CVE-1 on meridian (all targets) until 2027-01-01: also on web-2"),   # two servers: unsure
           ("accepted risk revoked", "CVE-1 on redwood-staging (all targets)"),
           ("server added", "web-2 10.0.0.2 (docker)"), ("server edited", "meridian: name, note"),
           ("server token rotated", "meridian"), ("server disabled", "nope"),
           ("action proposed", "a1 restart x"), ("action result", "a9 FAILED on server 2: x (late)"),
           ("server access granted", "ana +meridian: redwood-staging[-], meridian[-]"),
           ("login", "meridian"), ("key note", "SHA256:x: on meridian"), ("projects changed", "ana on meridian-old: shop")]
    c.executemany("INSERT INTO audit(ts, username, ip, action, detail) VALUES('2026-01-01', 'bob', '', ?, ?)", old)
    c.commit()
    c.close()
    c = connect(db)                                               # the migration runs once
    got = [r[0] for r in c.execute("SELECT server_id FROM audit ORDER BY id")]
    assert got == [2, None, 1, 3, 2, 2, None, 3, 2, 2, None, None, None]
    assert "server_id" in [r[1] for r in c.execute("PRAGMA table_info(audit)")]
    c.execute("UPDATE audit SET server_id = NULL")
    c.commit()
    c.close()
    c = connect(db)                                               # not again: the column already exists
    assert c.execute("SELECT COUNT(*) FROM audit WHERE server_id IS NOT NULL").fetchone()[0] == 0
    assert migrate_audit_server(c) == 8
    c.close()


def test_audit_page_filters_and_names_the_server(web):
    tc, s = web
    c = connect(s.db_path)
    audit(c, "bob", "192.0.2.1", "risk accepted", "CVE-1 on meridian: entry-meridian", server_id=2)
    audit(c, "bob", "192.0.2.1", "risk accepted", "CVE-1 on redwood-staging: entry-local", server_id=1)
    audit(c, "bob", "192.0.2.1", "user invited", "entry-none")
    c.execute("UPDATE servers SET name = 'MERIDIAN <b>corp</b>' WHERE id = 2")
    c.commit()
    c.close()
    login(tc, "bob")
    page = tc.get("/audit").text
    assert "<th>Server</th>" in page and "MERIDIAN &lt;b&gt;corp&lt;/b&gt;" in page and '<option value="none"' in page
    page = tc.get("/audit?on=2").text
    assert "entry-meridian" in page and "entry-local" not in page and "entry-none" not in page
    assert "Server MERIDIAN &lt;b&gt;corp&lt;/b&gt;" in page                       # the filter chip
    page = tc.get("/audit?on=none").text
    assert "entry-none" in page and "entry-meridian" not in page
    page = tc.get("/audit?on=99").text                                       # unknown: ignored
    assert "entry-meridian" in page and "entry-none" in page
    assert tc.get("/audit?on=x'--").status_code == 200
    viewer = TestClient(tc.app)
    login(viewer, "ana")
    page = viewer.get("/audit?on=2")                                         # a viewer: his own rows only
    assert page.status_code == 200 and "entry-meridian" not in page.text and "entry-local" not in page.text


def test_timeline_reads_the_column(web):
    _, s = web
    c = connect(s.db_path)
    audit(c, "bob", "", "server edited", "renamed things", server_id=2)        # no slug in the text
    audit(c, "bob", "", "risk accepted", "CVE-1 on meridian: old style")            # NULL, slug as a word
    audit(c, "bob", "", "risk accepted", "CVE-1 on meridian-old: other")            # NULL, another word
    meridian = servers.get(c, 2)
    got = {r["detail"] for r in timeline._audit(c, meridian, "2000-01-01")}
    c.close()
    assert got == {"renamed things", "CVE-1 on meridian: old style"}
