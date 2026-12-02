# tests/test_projreports_tab.py
import datetime as dt
from sentinel import ai, projreports as pr
from sentinel.web import create_app
from tests.aiproj_fixture import add_project
from tests.projreports_fixture import report_db
from tests.roles_fixture import as_user


def _app(tmp_path):
    s, c = report_db(tmp_path)
    add_project(c, 1, "beta")
    pr.build_due(c, s, dt.datetime(2026, 11, 30, 2, 5, tzinfo=ai.TZ))
    return create_app(s), s, c


def test_reports_tab_shows_tiles_and_periods(tmp_path):
    app, s, c = _app(tmp_path)
    mm = as_user(app, "mm")                                       # one login per user (TOTP code reuse)
    r = mm.get("/s/redwood-staging/project/alpha/reports")
    assert r.status_code == 200 and "Week 48, 2026" in r.text and "Critical open" in r.text and "+1" in r.text
    p = mm.get("/s/redwood-staging/project/alpha/reports/print", params={"period": "W2026-48"})
    assert p.status_code == 200 and "data-print" in p.text
    assert mm.get("/s/redwood-staging/project/alpha/reports/print", params={"period": "W2026-30"}).status_code == 404


def test_reports_tab_scope_leak(tmp_path):
    app, s, c = _app(tmp_path)
    vv = as_user(app, "vv")                                       # viewer assigned to alpha only
    assert vv.get("/s/redwood-staging/project/alpha/reports").status_code == 200
    assert vv.get("/s/redwood-staging/project/beta/reports").status_code == 404
    assert vv.get("/s/redwood-staging/project/beta/reports/print", params={"period": "W2026-48"}).status_code == 404
    assert as_user(app, "dd").get("/s/redwood-staging/project/beta/reports").status_code == 200    # S10
    assert as_user(app, "out").get("/s/redwood-staging/project/alpha/reports").status_code == 404
    assert "beta" not in vv.get("/s/redwood-staging/project/alpha/reports").text


def test_reports_tab_empty_state_for_19_probe(tmp_path):
    from tests.roles_fixture import roles_app
    app, s, c = roles_app(tmp_path)
    r = as_user(app, "mm").get("/s/redwood-staging/project/alpha/reports")
    assert r.status_code == 200 and "needs project discovery" in r.text
