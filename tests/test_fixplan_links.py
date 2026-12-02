import re

from tests.seed_rich import rich_app
from tests.roles_fixture import H_CVE, as_user

S = "/s/redwood-staging"


def test_fix_plan_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    tc = as_user(app, "own")
    html = tc.get(f"{S}/fixplan").text
    assert 'href="/s/redwood-staging/project/alpha"' in html                                  # #22 project
    assert 'href="/s/redwood-staging/project/alpha/container/alpha-php"' in html              # #22 target
    assert 'href="#tab=todo"' in html                                                       # #23 Patch updates
    c.execute("UPDATE findings SET fixed = '' WHERE vuln_id = ?", (H_CVE,))                # host-os: no fix yet
    c.commit()
    tid = c.execute("SELECT id FROM targets WHERE name = 'host-os'").fetchone()[0]
    nf = tc.get(f"{S}/fixplan").text
    assert f'data-href="/s/redwood-staging/update?pkg=pkg-h&amp;target={tid}"' in nf          # #21 one destination
    assert f'<a class="mono" href="/s/redwood-staging/update?pkg=pkg-h&amp;target={tid}">pkg-h</a>' in nf
    assert '<a class="chip warn" href="#tab=nofix">' in nf                                  # #23 chip


def test_kev_chip_links_to_the_list():
    from tests.test_style import TEMPLATES
    # the seed has no KEV finding; the chip is checked in the template source
    assert "L.findings(here, kev=1, p=4, fix=1)" in (TEMPLATES / "fixplan.html").read_text()   # #23 KEV chip


def test_fix_plan_item_and_update(tmp_path):
    app, s, c = rich_app(tmp_path)
    tc = as_user(app, "own")
    rid = app.state.seed["remedy"]
    item = tc.get(f"{S}/fixplan/{rid}").text
    assert 'href="/s/redwood-staging/project/alpha/container/alpha-php"' in item              # #24
    assert 'id="cves"' in item and 'href="#cves"' in item                                   # #25
    m = re.search(r'href="(/s/redwood-staging/update\?pkg=[^"]+&amp;target=\d+)"', item)
    assert m                                                                                # #25 package
    up = tc.get(m.group(1).replace("&amp;", "&")).text
    assert '<a href="/s/redwood-staging/project/alpha/fix">Fix</a>' in up                     # #26 crumb
    assert up.count('href="#cves"') >= 3                                                    # #27
