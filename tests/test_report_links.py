from tests.roles_fixture import B_CVE, as_user
from tests.seed_rich import ALPHA_SITE, rich_app

S = "/s/redwood-staging"


def test_report_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"{S}/report").text
    # the report lists P1/P2 past their due date (v_findings_due): B_CVE is, A_CVE (first seen now) is not yet
    assert f'<a href="{S}/vuln/{B_CVE}">{B_CVE}</a>' in html                                # #53 CVE
    assert f'href="{S}/site/{ALPHA_SITE}"' in html                            # #53 site


def test_settings_back_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    own = as_user(app, "own")
    assert f'href="{S}/settings/collect#exposure"' in own.get(f"{S}/host/exposure").text    # #62
    # the Signs of compromise setting exists for probe servers only (settings.html: not row.local); redwood-staging
    # is the local server in the fixture, so the button is checked on meridian and is absent (no dead fragment) here
    assert 'href="/s/meridian/settings/collect#indicators"' in own.get("/s/meridian/host/indicators").text
    assert "settings/collect#indicators" not in own.get(f"{S}/host/indicators").text
    dd = as_user(app, "dd").get(f"{S}/host/exposure")
    assert dd.status_code != 200 or "settings/collect#exposure" not in dd.text
