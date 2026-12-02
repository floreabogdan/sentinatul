"""'Certificates issued' on the site page (next6 plan 03, Task 9): the list, the roles, the empty states."""
import json

import pytest

from sentinel import ctwatch, exposure, hostaudit

from tests.roles_fixture import as_user, make_client, roles_app

PAGE = "/host/exposure"
ALPHA, BETA = "alpha.example.com", "beta.example.com"
SITES = {ALPHA: "alpha", BETA: "beta"}
BLOCK = 'data-test="ct-certs"'


def add(c, site, serial, issuer="Alpha Usual CA", names=None, nb="2026-10-11T00:05:44", baseline=1):
    c.execute("INSERT INTO ct_certs (server_id, site, serial, issuer, names, not_before, not_after, first_seen,"
              " baseline) VALUES (1, ?, ?, ?, ?, ?, '2027-01-09T00:05:43', '2026-11-30T03:05:00+00:00', ?)",
              (site, serial, issuer, json.dumps(names or [site]), nb, baseline))


def make(tmp_path, monkeypatch, **kw):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES) if sid == 1 else {})
    a, s, c = roles_app(tmp_path, **kw)
    for site in SITES:
        exposure.save_site(c, 1, site)                  # the site page needs its checked row
    c.commit()
    return a, s, c


@pytest.fixture
def app(tmp_path, monkeypatch):
    a, s, c = make(tmp_path, monkeypatch, ct=True)
    add(c, ALPHA, "0a01")
    add(c, ALPHA, "0a02", issuer="Sectigo <b>Limited</b>", nb="2026-11-20T10:00:00", baseline=0,
        names=[ALPHA, "*.example.com", "a.example.com", "b.example.com", "c.example.com"])
    add(c, BETA, "0bee", issuer="Beta Secret CA")
    c.commit()
    return a, s, c


def test_for_site(app):
    a, s, c = app
    got = ctwatch.for_site(c, 1, ALPHA)
    assert [x["serial"] for x in got] == ["0a02", "0a01"]         # newest not_before first
    assert set(got[0]) == {"serial", "issuer", "names", "not_before", "not_after", "first_seen", "baseline", "url"}
    assert got[0]["baseline"] is False and got[1]["baseline"] is True
    assert got[0]["url"] == "https://crt.sh/?serial=0a02" and got[0]["names"][:2] == [ALPHA, "*.example.com"]
    assert got[1]["not_before"] == "2026-10-11T00:05:44" and got[1]["first_seen"] == "2026-11-30T03:05:00+00:00"
    assert len(ctwatch.for_site(c, 1, ALPHA, limit=1)) == 1
    assert ctwatch.for_site(c, 2, ALPHA) == [] and ctwatch.for_site(c, 1, "nosuch.example.com") == []
    c.execute("UPDATE ct_certs SET names = 'not json' WHERE serial = '0a01'")
    assert ctwatch.for_site(c, 1, ALPHA)[1]["names"] == []
    c.rollback()


def test_block_for_each_role(app):
    a, s, c = app
    alpha, beta = f"{PAGE}/site/{ALPHA}", f"{PAGE}/site/{BETA}"
    for name in ("own", "mm"):                                    # they see every site of the server
        tc = as_user(a, name)
        r = tc.get(alpha)
        assert r.status_code == 200 and BLOCK in r.text and "Certificates issued" in r.text, name
        assert "https://crt.sh/?serial=0a02" in r.text and "Beta Secret CA" not in r.text, name
        assert "Beta Secret CA" in tc.get(beta).text, name
    r = as_user(a, "dd").get(alpha)                               # developer of project alpha
    assert r.status_code == 200 and BLOCK in r.text and "Alpha Usual CA" in r.text
    vv = as_user(a, "vv")                                         # viewer of project alpha only
    r = vv.get(alpha)
    assert r.status_code == 200 and BLOCK in r.text and "Alpha Usual CA" in r.text
    r = vv.get(beta)                                              # the viewer of another project
    assert r.status_code == 404 and "Beta Secret CA" not in r.text and "0bee" not in r.text
    r = as_user(a, "v0").get(alpha)
    assert r.status_code == 404 and "Alpha Usual CA" not in r.text
    make_client(c, "out")
    r = as_user(a, "out").get(f"/s/redwood-staging{alpha}")
    assert r.status_code == 404 and "Alpha Usual CA" not in r.text


def test_block_text_is_escaped_and_short(app):
    a, s, c = app
    html = as_user(a, "own").get(f"{PAGE}/site/{ALPHA}").text
    assert "Sectigo &lt;b&gt;Limited&lt;/b&gt;" in html and "Sectigo <b>Limited</b>" not in html
    assert "and 2 more" in html                                   # five names: three shown
    assert "2026-11-20 10:00" in html and "2027-01-09 00:05" in html and "first check" in html
    assert 'href="https://crt.sh/?serial=0a01" rel="noreferrer" target="_blank"' in html


def test_empty_state_when_nothing_is_stored_yet(tmp_path, monkeypatch):
    a, s, c = make(tmp_path, monkeypatch, ct=True)
    html = as_user(a, "own").get(f"{PAGE}/site/{ALPHA}").text
    assert BLOCK in html and "No certificate recorded yet." in html and "switched off" not in html


def test_empty_state_when_the_watch_is_off(tmp_path, monkeypatch):
    a, s, c = make(tmp_path, monkeypatch, ct=False)
    html = as_user(a, "own").get(f"{PAGE}/site/{ALPHA}").text
    assert BLOCK in html and "The certificate watch is switched off (SENTINEL_CT=off)." in html
