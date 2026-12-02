import re

from tests.seed_rich import rich_app
from tests.roles_fixture import A_CVE, B_CVE, H_CVE, as_user


def test_affected_rows_open_container_with_the_cve(tmp_path):
    app, s, c = rich_app(tmp_path)
    tc = as_user(app, "own")
    html = tc.get(f"/s/redwood-staging/vuln/{A_CVE}").text
    assert 'data-href="/s/redwood-staging/project/alpha/container/alpha-php"' in html     # #17 container target
    tid = c.execute("SELECT id FROM targets WHERE name = 'host-os'").fetchone()[0]
    host = tc.get(f"/s/redwood-staging/vuln/{H_CVE}").text
    assert f'data-href="/s/redwood-staging/findings?target={tid}&amp;p=3&amp;q={H_CVE}"' in host   # #17 other target
    assert re.search(r'<a href="/s/redwood-staging/update\?pkg=pkg-a&amp;target=\d+">pkg-a</a>', html)   # #18
    assert '<a href="#where">' in html and 'id="where"' in html                          # #20 Targets hit
    acc = tc.get(f"/s/redwood-staging/vuln/{B_CVE}").text
    mm_id = c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0]
    assert f'<a href="/admin/users/{mm_id}">mm</a>' in acc                                # #19 By


def test_urgent_rows(tmp_path):
    app, s, c = rich_app(tmp_path)
    tc = as_user(app, "own")
    html = tc.get("/urgent").text                       # P1 + P2: the CRITICAL findings with a fix are P2
    assert f'data-href="/s/redwood-staging/vuln/{A_CVE}"' in html                          # #47 one server: its page
    assert 'data-href="/s/meridian/vuln/CVE-2099-0005"' in html
    c.execute("INSERT INTO targets(server_id, kind, name) SELECT 2, kind, name FROM targets WHERE name = 'alpha-php'")
    tid2 = c.execute("SELECT MAX(id) FROM targets").fetchone()[0]
    c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, severity, title, first_seen, last_seen)"
              " SELECT ?, vuln_id, pkg, installed, fixed, severity, title, first_seen, last_seen FROM findings"
              " WHERE vuln_id = ?", (tid2, A_CVE))
    c.commit()
    two = tc.get("/urgent").text
    assert f'data-href="/urgent?q={A_CVE}"' in two                                       # #47 two servers: fleet
    g = tc.get("/urgent?group=server&q=CVE-2099&pkg=pkg-a").text
    assert 'data-href="/s/redwood-staging/findings?p=2&amp;q=CVE-2099&amp;pkg=pkg-a"' in g   # #48
