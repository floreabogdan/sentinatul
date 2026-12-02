import re

from tests.seed_rich import rich_app
from tests.roles_fixture import as_user


def test_event_feed_links_to_triage(tmp_path):
    app, s, c = rich_app(tmp_path)
    ev = app.state.seed["event_host"]
    html = as_user(app, "own").get("/s/redwood-staging/access").text      # /host shows no event feed
    assert f'href="/s/redwood-staging/triage/event/{ev}"' in html
    assert 'href="#"' not in html


def test_vtable_package_and_targets_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    own = as_user(app, "own")                       # one login per user
    html = own.get("/s/redwood-staging/findings?p=4").text
    assert re.search(r'<a href="/s/redwood-staging/update\?pkg=[^"]+">', html)
    assert re.search(r'href="/s/redwood-staging/vuln/[^"#]+#where"', html)
    vuln = re.search(r'href="(/s/redwood-staging/vuln/[^"#]+)#where"', html).group(1)
    assert 'id="where"' in own.get(vuln).text
