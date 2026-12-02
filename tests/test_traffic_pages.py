# tests/test_traffic_pages.py
import re
import time

import pytest

from sentinel import hostaudit, trafficdict
from tests.roles_fixture import as_user, roles_app

A, B = "alpha.example.com", "beta.example.com"
TAB = "/s/redwood-staging/project/{}/traffic"
PAGE = "/s/redwood-staging/traffic"

@pytest.fixture
def T(tmp_path, monkeypatch):
    app, s, c = roles_app(tmp_path)
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: {A: "alpha", B: "beta"} if sid == 1 else {})
    h = int(time.time()) // 3600 - 1
    pid = trafficdict.propose(c, "path", "/shell.php", "webshell", "Shell", "seed", severity="critical", state="approved")
    for site, ip, reqs, susp, wave in ((A, "203.0.113.10", 500, 40, 1), (B, "203.0.113.66", 300, 30, 0)):
        c.execute("INSERT INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips, new_ips, "
                  "single_ips, top_tpl, top_tpl_reqs, wave) VALUES(1, ?, ?, ?, ?, 1, 400, 380, 390, '/p/{n}', 300, ?)",
                  (site, h, reqs, susp, wave))
        c.execute("INSERT INTO traffic_ip_hours(server_id, site, ip, hour, reqs, s2, s3, s4, s5, paths, score_max, "
                  "score_sum, flags) VALUES(1, ?, ?, ?, 40, 1, 0, 39, 0, 40, 85, 900, 'probe')", (site, ip, h))
        c.execute("INSERT INTO traffic_ip_hours(server_id, site, ip, hour, reqs, s2, s3, s4, s5, paths, score_max, "
                  "score_sum, flags) VALUES(1, ?, '66.249.66.1', ?, 60, 60, 0, 0, 0, 5, 0, 0, 'good')", (site, h))
        c.execute("INSERT INTO traffic_hits(server_id, project_key, site, pattern_id, day, status_class, hits, ips, "
                  "last_ip, last_at, sample) VALUES(1, ?, ?, ?, date('now'), '2xx', 3, 1, ?, datetime('now'), 'GET /shell.php')",
                  (site.split(".")[0], site, pid, ip))
    c.commit()
    return app, c

def test_tab_shows_project_sites_only(T):
    app, c = T
    r = as_user(app, "own").get(TAB.format("alpha"))
    assert r.status_code == 200
    assert "203.0.113.10" in r.text and "203.0.113.66" not in r.text
    assert "/s/redwood-staging/ip/203.0.113.10" in r.text                     # links.ip
    assert "/shell.php" in r.text and "8.0" in r.text                       # suspicious share 40 / 500
    assert "<svg" in r.text and not re.search(r"<script(?![^>]*\bsrc=)", r.text)   # no inline script
    assert "60.0" in r.text                                                 # good bots: 60 of 100 address requests

@pytest.mark.parametrize("who,code", [("own", 200), ("mm", 200), ("dd", 200), ("vv", 200), ("dn", 200), ("v0", 404),
                                      ("out", 404)])
def test_tab_roles(T, who, code):
    app, c = T
    assert as_user(app, who).get(TAB.format("alpha")).status_code == code

def test_viewer_cannot_open_other_project_tab(T):
    app, c = T
    assert as_user(app, "vv").get(TAB.format("beta")).status_code == 404

@pytest.mark.parametrize("who,sees_b", [("own", True), ("mm", True), ("vv", False), ("vs", True)])
def test_server_page_scope(T, who, sees_b):
    app, c = T
    r = as_user(app, who).get(PAGE, params={"period": "7d"})
    assert r.status_code == 200 and "203.0.113.10" in r.text
    assert ("203.0.113.66" in r.text) is sees_b and (B in r.text) is sees_b

def test_server_page_site_filter_and_404(T):
    app, c = T
    vv = as_user(app, "vv")
    r = vv.get(PAGE, params={"site": B})                                    # not his: ignored
    assert r.status_code == 200 and "203.0.113.66" not in r.text
    assert as_user(app, "v0").get(PAGE).status_code == 404
    assert as_user(app, "out").get(PAGE).status_code == 404

def test_wave_hour_listed_and_marked(T):
    app, c = T
    r = as_user(app, "own").get(TAB.format("alpha"))
    assert "/p/{n}" in r.text and "95%" in r.text                          # new share 380 / 400
    assert 'fill="url(#gbh' in r.text                                       # svg.bars draws a hot bar red

def test_empty_state(tmp_path):
    app, s, c = roles_app(tmp_path)
    r = as_user(app, "own").get(TAB.format("alpha"))
    assert r.status_code == 200 and "No traffic yet" in r.text


def test_bars_axis_labels_fit():
    """The bar chart keeps a four-digit y label whole and prints only the x labels that have room."""
    import re
    from sentinel import svg
    out = str(svg.bars([5, 2526] + [3] * 22, ["30 Nov %02d:00" % i for i in range(24)], "Requests per bar"))
    ys = re.findall(r'<text class="ax" x="([\d.]+)" y="[\d.]+" text-anchor="end">(\d+)<', out)
    assert [v for _, v in ys] == ["0", "1263", "2526"]
    assert all(float(x) - 6.4 * len(v) >= 0 for x, v in ys)          # the label starts inside the picture
    xs = [(float(x), a, t) for x, a, t in re.findall(r'<text class="ax" x="([\d.]+)" y="163" text-anchor="(\w+)">([^<]+)<', out)]
    assert xs[-1][1:] == ("end", "30 Nov 23:00") and xs[-1][0] == 640
    mids = [x for x, a, _ in xs if a == "middle"]
    assert len(xs) < 24 and all(b - a >= 6.4 * 12 for a, b in zip(mids, mids[1:]))
    week = str(svg.bars([1, 2, 3, 4, 5, 6, 7], ["11-2%d" % i for i in range(7)], "Alerts per day", (2,)))
    assert week.count('text-anchor="middle"') == 7 and week.count("url(#gbh") == 1
