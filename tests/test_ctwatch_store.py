"""ct_certs and the ct_new_issuer event (next6 plan 03, Task 6): baseline, renewal, new issuer, second run."""
import json

from sentinel import ctwatch

from tests.roles_fixture import make_roles_db

SITE = "shop.example.com"
LE, SECTIGO = "Let's Encrypt", "Sectigo Limited"


def cert(serial, issuer=LE, names=(SITE,), nb="2026-10-11T00:05:44", na="2027-01-09T00:05:43"):
    return {"serial": serial, "issuer": issuer, "names": list(names), "not_before": nb, "not_after": na}


def events(c):
    return c.execute("SELECT * FROM events WHERE kind = 'ct_new_issuer' ORDER BY id").fetchall()


def rows(c, site=SITE, sid=2):
    return {r["serial"]: r for r in c.execute("SELECT * FROM ct_certs WHERE server_id = ? AND site = ?", (sid, site))}


def test_baseline_run_raises_no_event(tmp_path):
    s, c = make_roles_db(tmp_path)
    n = ctwatch.store(c, 2, SITE, [cert("0a01"), cert("0b01", SECTIGO)], now="2026-11-30T03:05:00+00:00")
    got = rows(c)
    assert n == 0 and events(c) == [] and set(got) == {"0a01", "0b01"}
    assert {r["baseline"] for r in got.values()} == {1}
    r = got["0a01"]
    assert (r["issuer"], json.loads(r["names"]), r["not_before"], r["not_after"], r["first_seen"]) == (
        LE, [SITE], "2026-10-11T00:05:44", "2027-01-09T00:05:43", "2026-11-30T03:05:00+00:00")


def test_renewal_by_a_known_issuer_raises_no_event(tmp_path):
    s, c = make_roles_db(tmp_path)
    ctwatch.store(c, 2, SITE, [cert("0a01")])
    assert ctwatch.store(c, 2, SITE, [cert("0a01"), cert("0a02"), cert("0a03", "LET'S ENCRYPT")]) == 0
    assert events(c) == [] and rows(c)["0a02"]["baseline"] == 0 and rows(c)["0a01"]["baseline"] == 1


def test_new_issuer_raises_exactly_one_event(tmp_path):
    s, c = make_roles_db(tmp_path)
    ctwatch.store(c, 2, SITE, [cert("0a01")])
    new = [cert("0a01"), cert("0b01", SECTIGO, names=(SITE, "www.example.com"), nb="2026-11-29T10:00:00"),
           cert("0b02", SECTIGO)]
    assert ctwatch.store(c, 2, SITE, new, scope="alpha") == 1
    ev = events(c)
    assert len(ev) == 1
    e = ev[0]
    assert (e["source"], e["severity"], e["scope"], e["server_id"]) == ("exposure", "medium", "alpha", 2)
    assert e["title"] == "shop.example.com: a certificate was issued by Sectigo Limited, never used for this site before"
    assert e["ref"] == "/host/exposure/site/shop.example.com"     # final review: refs are in-app paths (mail link)
    assert e["detail"] == ("Valid: 2026-11-29 10:00 to 2027-01-09 00:05 (UTC)\n"
                           "See https://crt.sh/?serial=0b01\n"
                           "Names: shop.example.com, www.example.com")
    assert set(rows(c)) == {"0a01", "0b01", "0b02"}


def test_second_run_raises_nothing(tmp_path):
    s, c = make_roles_db(tmp_path)
    ctwatch.store(c, 2, SITE, [cert("0a01")])
    new = [cert("0a01"), cert("0b01", SECTIGO)]
    assert ctwatch.store(c, 2, SITE, new) == 1
    assert ctwatch.store(c, 2, SITE, new) == 0
    assert ctwatch.store(c, 2, SITE, new + [cert("0b03", SECTIGO)]) == 0      # Sectigo is known by now
    assert len(events(c)) == 1 and events(c)[0]["scope"] == "server"


def test_sites_and_servers_have_their_own_baseline(tmp_path):
    s, c = make_roles_db(tmp_path)
    ctwatch.store(c, 2, SITE, [cert("0a01")])
    assert ctwatch.store(c, 2, "blog.example.com", [cert("0c01", SECTIGO, names=("blog.example.com",))]) == 0
    assert ctwatch.store(c, 1, SITE, [cert("0a01", SECTIGO)]) == 0
    assert events(c) == [] and rows(c, sid=1)["0a01"]["baseline"] == 1 and rows(c, sid=1)["0a01"]["issuer"] == SECTIGO


def test_empty_first_answer_keeps_the_site_in_baseline(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert ctwatch.store(c, 2, SITE, []) == 0 and rows(c) == {}
    assert ctwatch.store(c, 2, SITE, [cert("0a01")]) == 0
    assert rows(c)["0a01"]["baseline"] == 1 and events(c) == []


def test_long_values_fit_the_event(tmp_path):
    s, c = make_roles_db(tmp_path)
    ctwatch.store(c, 2, SITE, [cert("0a01")])
    many = [SITE] + [f"{'n' * 60}{i}.example.com" for i in range(49)]
    assert ctwatch.store(c, 2, SITE, [cert("0b01", "X" * 120, names=many, nb=None, na=None)]) == 1
    e = events(c)[0]
    assert len(e["detail"]) <= 2000 and "See https://crt.sh/?serial=0b01\n" in e["detail"]
    assert e["detail"].startswith("Valid: unknown to unknown (UTC)\n")
    assert len(json.loads(rows(c)["0b01"]["names"])) == 50


def test_new_issuer_event_mails_a_working_link(tmp_path):
    """final review: the mail builds its title link from ref; it must be the site page of that server."""
    from sentinel import mailer
    s, c = make_roles_db(tmp_path)
    ctwatch.store(c, 2, SITE, [cert("0a01")])
    ctwatch.store(c, 2, SITE, [cert("0b01", SECTIGO)])
    link = mailer.server_link("https://sentinel.preview.example", {"slug": "redwood-staging"})
    url = link(events(c)[0]["ref"])
    assert url.startswith("https://sentinel.preview.example/") and url.endswith("/site/shop.example.com")
