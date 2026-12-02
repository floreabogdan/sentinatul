"""The exposure pages (/host/exposure, the evidence page), the Hardening card, the project note, the bell item,
Run now and the owner's switch: who sees and does what."""
from __future__ import annotations

import pytest

from sentinel import exposure, hostaudit
from tests.roles_fixture import as_user, make_client, roles_app
from tests.test_sentinel import csrf

PAGE = "/host/exposure"
SITES = {"alpha.example.com": "alpha", "beta.example.com": "beta"}


def finding(site, key, sev="high", title=None):
    return {"site": site, "check_key": key, "severity": sev, "title": title or f"{key} exposed",
            "detail": "redacted fingerprint", "evidence": {"url": f"https://{site}/x", "status": 200, "size": 120,
                                                           "sha256_first": "a" * 64, "bytes_hashed": 120,
                                                           "fingerprint": "ref: refs/heads/main",
                                                           "checked_at": "2026-11-26T02:10:00+00:00"}}


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid: dict(SITES) if sid == 1 else {})
    a, s, c = roles_app(tmp_path)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    exposure.sync(c, srv, [finding("alpha.example.com", "git-head"), finding("beta.example.com", "dotenv"),
                           finding("11.22.33.44", "port:6379", title="Redis port 6379 open to the internet"),
                           finding("alpha.example.com", "headers", "low", "Missing security headers")],
                  set(SITES) | {"11.22.33.44"}, SITES)
    c.commit()
    return a, s, c


def fid(c, site, key):
    return c.execute("SELECT id FROM exposure_findings WHERE site = ? AND check_key = ?", (site, key)).fetchone()[0]


def test_owner_sees_everything(app):
    a, s, c = app
    tc = as_user(a, "own")
    html = tc.get(PAGE).text
    assert "Seen from the internet" in html and "alpha.example.com" in html and "beta.example.com" in html
    assert "Redis port 6379" in html and "Run now" in html
    host = tc.get("/host").text
    assert 'data-test="exp-card"' in host and "git-head exposed" in host
    ev = tc.get(f"{PAGE}/{fid(c, 'alpha.example.com', 'git-head')}").text
    assert 'data-test="exp-evidence"' in ev and "a" * 64 in ev and "redacted" in ev and "Deny /.git" in ev


def test_project_user_sees_only_his_sites(app):
    a, s, c = app
    vv = as_user(a, "vv")                     # viewer of alpha, no host
    html = vv.get(PAGE + "?project=alpha").text
    assert "alpha.example.com" in html and "beta.example.com" not in html and "Redis" not in html
    assert "Run now" not in html
    assert vv.get(PAGE + "?project=beta").status_code == 404
    assert vv.get(PAGE).status_code == 404 or "beta.example.com" not in vv.get(PAGE).text
    assert vv.get(f"{PAGE}/{fid(c, 'beta.example.com', 'dotenv')}").status_code == 404
    assert vv.get(f"{PAGE}/{fid(c, '11.22.33.44', 'port:6379')}").status_code == 404
    assert vv.get(f"{PAGE}/{fid(c, 'alpha.example.com', 'git-head')}").status_code == 200
    assert 'data-test="exp-note"' in vv.get("/project/alpha").text


def test_outsider_and_client_see_nothing(app):
    a, s, c = app
    make_client(c, "out")
    out = as_user(a, "out")
    assert out.get(f"/s/redwood-staging{PAGE}").status_code == 404
    assert out.get(f"/s/redwood-staging{PAGE}/{fid(c, 'alpha.example.com', 'git-head')}").status_code == 404
    assert as_user(a, "v0").get(PAGE).status_code == 404


def test_bell_item_for_host_viewers(app):
    a, s, c = app
    visible = [c.execute("SELECT * FROM servers WHERE id = 1").fetchone()]

    class Sc:
        host = True
    items = exposure.inbox_items(c, visible, {1: Sc})
    assert len(items) == 1 and items[0]["rank"] == 0 and items[0]["url"].endswith(PAGE)
    Sc.host = False
    assert exposure.inbox_items(c, visible, {1: Sc}) == []


def _run(tc, server_id=1):
    return tc.post(PAGE + "/run", data={"csrf": csrf(tc.get("/me", follow_redirects=True).text),
                                        "server_id": str(server_id)}, follow_redirects=False)


def test_run_now_roles_and_rate_limit(app, monkeypatch):
    a, s, c = app
    spawned = []
    monkeypatch.setattr(exposure, "_spawn", lambda *args: spawned.append(args))
    assert _run(as_user(a, "dd")).status_code == 403
    assert _run(as_user(a, "vh")).status_code == 403
    mm = as_user(a, "mm")
    assert _run(mm).status_code == 303 and len(spawned) == 1 and spawned[0][1:] == ([1], "manual", "mm")
    r = _run(mm)
    assert r.status_code == 303 and len(spawned) == 1                 # rate limited
    assert "30 minutes" in mm.get(PAGE).text
    assert c.execute("SELECT count(*) FROM audit WHERE action = 'exposure check started'").fetchone()[0] == 1


def test_owner_switch(app):
    a, s, c = app
    tc = as_user(a, "own")
    r = tc.post("/admin/servers/2/exposure", data={"csrf": csrf(tc.get("/me", follow_redirects=True).text)},
                follow_redirects=False)
    assert r.status_code == 303 and "/settings/collect" in r.headers["location"]
    assert c.execute("SELECT exposure_enabled FROM servers WHERE id = 2").fetchone()[0] == 0
    mm = as_user(a, "mm")
    r = mm.post("/admin/servers/1/exposure", data={"csrf": csrf(mm.get("/me", follow_redirects=True).text),
                                                  "enabled": "0"}, follow_redirects=False)
    assert r.status_code in (403, 404)
    assert c.execute("SELECT exposure_enabled FROM servers WHERE id = 1").fetchone()[0] == 1
    assert "Check this server&#39;s sites from the internet" in tc.get("/s/meridian/settings/collect").text \
        or "Check this server's sites from the internet" in tc.get("/s/meridian/settings/collect").text


# ---------------------------------------------------------------- phase 2: storefront page, Accept host, Re-check

def _post(tc, path, **data):
    return tc.post(path, data={"csrf": csrf(tc.get("/me", follow_redirects=True).text), "server_id": "1", **data},
                   follow_redirects=False)


def _storefront(c):
    from sentinel import storefront
    inv = {"scripts": {"cdn.widget.example": "https://cdn.widget.example/a.js"}, "forms": {}, "inline": [],
           "pages": ["https://alpha.example.com/"]}
    storefront.store(c, 1, "alpha.example.com", inv, [])
    c.execute("UPDATE exposure_hosts SET accepted_by = NULL, accepted_at = NULL")
    exposure.save_site(c, 1, "alpha.example.com", inventory=storefront.snapshot_json(inv),
                       headers='{"server": "nginx", "set-cookie": "PHPSESSID; secure"}')
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    exposure.sync(c, srv, [finding("alpha.example.com", "script-new:cdn.widget.example", "medium")],
                  set(), SITES)
    c.commit()


def test_storefront_page_and_accept_host(app):
    a, s, c = app
    _storefront(c)
    site = f"{PAGE}/site/alpha.example.com"
    mm = as_user(a, "mm")
    html = mm.get(site).text
    assert 'data-test="exp-hosts"' in html and "cdn.widget.example" in html and "Accept host" in html
    assert "PHPSESSID; secure" in html and "storefront" in mm.get(PAGE).text.lower()
    vv = as_user(a, "vv")                                   # viewer of alpha: sees the page, cannot accept
    assert vv.get(site).status_code == 200 and "Accept host" not in vv.get(site).text
    assert _post(vv, site + "/accept", kind="script", hostname="cdn.widget.example").status_code == 403
    assert as_user(a, "v0").get(site).status_code == 404
    make_client(c, "out")
    assert as_user(a, "out").get(f"/s/redwood-staging{site}").status_code == 404
    assert _post(mm, site + "/accept", kind="script", hostname="cdn.widget.example").status_code == 303
    assert c.execute("SELECT accepted_by FROM exposure_hosts").fetchone()[0] == "mm"
    assert c.execute("SELECT resolved_at FROM exposure_findings WHERE check_key LIKE 'script-new:%'").fetchone()[0]
    assert c.execute("SELECT detail FROM audit WHERE action = 'exposure host accepted'").fetchone()[0] \
        == "alpha.example.com script cdn.widget.example"


def test_recheck_button(app, monkeypatch):
    import httpx
    a, s, c = app
    real = exposure.recheck
    monkeypatch.setattr(exposure, "recheck", lambda *x, **k: real(
        *x, transport=httpx.MockTransport(lambda r: httpx.Response(404)), resolver=lambda h: ["93.184.216.34"],
        wait=lambda: None))
    f = fid(c, "alpha.example.com", "git-head")
    assert "Re-check this finding now" in as_user(a, "own").get(f"{PAGE}/{f}").text
    vh = as_user(a, "vh")
    assert "Re-check this finding now" not in vh.get(f"{PAGE}/{f}").text
    assert _post(vh, f"{PAGE}/{f}/recheck").status_code == 403
    mm = as_user(a, "mm")
    assert _post(mm, f"{PAGE}/{f}/recheck").status_code == 303
    html = mm.get(f"{PAGE}/{f}").text
    assert "verified fixed at" in html and "Re-check this finding now" not in html
    assert c.execute("SELECT detail FROM audit WHERE action = 'exposure finding re-checked'").fetchone()[0] \
        == "alpha.example.com git-head: fixed"
