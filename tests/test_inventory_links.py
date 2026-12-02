from tests.seed_rich import rich_app
from tests.roles_fixture import as_user

S = "/s/redwood-staging"
CPAGE = "/s/redwood-staging/project/alpha/container/alpha-php"


def test_inventory_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"{S}/targets").text
    assert f'data-href="{CPAGE}"' in html                                                   # #29
    assert f'<a href="{CPAGE}"><b>alpha-php</b></a>' in html                                # #28 name
    assert 'href="/software?q=' in html                                                     # #28 image
    assert 'title="Opens the fleet-wide software search"' in html                           # #30


def test_eol_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"{S}/eol").text
    assert 'href="#needs"' in html and 'href="#rest"' in html                               # #33
    assert 'id="needs"' in html


def test_software_links(tmp_path):
    app, s, c = rich_app(tmp_path)
    own = as_user(app, "own")                              # one login per user (a second one finds TOTP set up)
    html = own.get("/software?q=pkg-a").text
    assert 'href="/s/redwood-staging/update?pkg=pkg-a&amp;target=' in html                    # #49 package
    assert f'href="{CPAGE}"' in html                                                        # #50 where
    cat = own.get("/software").text
    assert 'href="#g-1"' in cat and 'id="g-1"' in cat                                       # #51
