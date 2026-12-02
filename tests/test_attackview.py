# tests/test_attackview.py — an attack type and a country on pages of their own
import datetime as dt

from sentinel import attackview, links, nav
from tests.roles_fixture import as_user, make_roles_db, roles_app

TODAY = dt.date(2026, 11, 30)


def _alerts(c):
    rows = [  # day, scenario, label, sev, ip, country, server
        ("2026-11-30", "crowdsecurity/http-sensitive-files", "Looking for sensitive files", "low", "198.51.100.7", "BG", 1),
        ("2026-11-29", "crowdsecurity/http-sensitive-files", "Looking for sensitive files", "low", "198.51.100.7", "BG", 1),
        ("2026-11-29", "crowdsecurity/http-sensitive-files", "Looking for sensitive files", "low", "203.0.113.9", "NL", 1),
        ("2026-11-20", "crowdsecurity/http-sensitive-files", "Looking for sensitive files", "low", "203.0.113.9", "NL", 1),
        ("2026-11-30", "crowdsecurity/http-sqli", "SQL injection attempt", "high", "198.51.100.7", "BG", 1),
        ("2026-11-30", "crowdsecurity/http-sensitive-files", "Looking for sensitive files", "low", "192.0.2.1", "US", 2),
    ]
    for i, (day, scen, label, sev, ip, cc, sid) in enumerate(rows):
        c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, country, as_name,"
                  " events_count, targets, paths, user_agent, decision, server_id) VALUES(?, ?, ?, ?, ?, ?, ?, 'ACME',"
                  " 3, ?, ?, 'curl/8', 'ban 4h', ?)",
                  (f"u{i}", f"{day}T10:0{i}:00+00:00", scen, label, sev, ip, cc, '["alpha.example.com"]',
                   '["GET /.env \\u2192 404"]' if i else '["GET /.env \\u2192 200"]', sid))
    c.commit()


def test_an_attack_type_is_one_server_and_one_period(tmp_path):
    s, c = make_roles_db(tmp_path)
    _alerts(c)
    v = attackview.view(c, 1, 7, label="Looking for sensitive files", today=TODAY)
    # server 2 is not counted; the alert of the 20th falls in the 7 days before
    assert (v["total"], v["prev"], v["delta"], v["ips"], v["banned"], v["ever"]) == (3, 1, 2, 2, 3, 4)
    assert [d["n"] for d in v["daily"]][-2:] == [2, 1] and len(v["daily"]) == 7
    assert v["top_ips"][0]["ip"] == "198.51.100.7" and v["top_ips"][0]["n"] == 2
    assert [o["name"] for o in v["others"]] == ["BG", "NL"]                     # an attack type lists countries
    assert v["sites"] == [{"name": "alpha.example.com", "n": 3}]
    assert {p["name"] for p in v["paths"]} == {"GET /.env → 200", "GET /.env → 404"}
    assert v["last_day"] == "today" and v["severity"] == "low"
    v30 = attackview.view(c, 1, 30, label="Looking for sensitive files", today=TODAY)
    assert v30["total"] == 4 and len(v30["daily"]) == 30
    v90 = attackview.view(c, 1, 90, label="Looking for sensitive files", today=TODAY)
    assert all(d["week"] for d in v90["daily"]) and sum(d["n"] for d in v90["daily"]) == 4


def test_a_country_lists_its_attack_types_and_an_unknown_slice_is_none(tmp_path):
    s, c = make_roles_db(tmp_path)
    _alerts(c)
    v = attackview.view(c, 1, 7, country="BG", today=TODAY)
    assert v["kind"] == "country" and v["total"] == 3 and v["severity"] == "high"
    assert {o["name"] for o in v["others"]} == {"Looking for sensitive files", "SQL injection attempt"}
    assert attackview.view(c, 1, 7, label="Card testing on checkout", today=TODAY) is None
    assert attackview.view(c, 1, 7, country="US", today=TODAY) is None           # seen on server 2 only
    assert attackview.period_of("30") == 30 and attackview.period_of("12") == 7 and attackview.period_of("x") == 7


def test_every_known_attack_type_is_explained():
    from sentinel import threats
    assert {label for _, _, label in threats.SCENARIOS} <= set(attackview.ABOUT)
    assert attackview.about("something new")["what"]


def test_the_pages_open_for_the_host_roles_only(tmp_path):
    app, _, c = roles_app(tmp_path)
    _alerts(c)
    url = links.attack("redwood-staging", "Looking for sensitive files")
    assert url == "/s/redwood-staging/threats/attack/Looking%20for%20sensitive%20files"
    assert nav.parent_of("/threats/attack/x") == "/threats" and nav.parent_of("/threats") is None
    own = as_user(app, "own")
    r = own.get(url)
    assert r.status_code == 200 and "Should I worry?" in r.text and "answered 200" in r.text
    assert 'href="/s/redwood-staging/ip/198.51.100.7"' in r.text
    assert 'href="/s/redwood-staging/threats/country/BG?days=7"' in r.text
    assert "192.0.2.1" not in r.text                                              # the other server's attacker
    cc = own.get(links.country("redwood-staging", "BG") + "?days=30")
    assert cc.status_code == 200 and "Attacks from" in cc.text and "SQL injection attempt" in cc.text
    assert own.get(links.attack("redwood-staging", "No such thing")).status_code == 404
    assert as_user(app, "vv").get(url).status_code == 404                         # no host pages for this viewer
    assert as_user(app, "vh").get(url).status_code == 200
