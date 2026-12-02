from types import SimpleNamespace

from jinja2 import Environment, FileSystemLoader

from sentinel import links, projecthub
from tests.roles_fixture import as_user
from tests.seed_rich import rich_app
from tests.test_style import TEMPLATES

S = "/s/redwood-staging"


def _macro(name, *args, here="redwood-staging"):
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=True)
    env.globals.update(L=links, here=here, u=lambda p: (f"/s/{here}" if here else "") + p, ic=lambda *a: "")
    return str(getattr(env.get_template("_m2.html").module, name)(*args))


def test_account_and_key_macros():
    assert _macro("account", "deploy") == '<a class="tag mono" href="/s/redwood-staging/access#privileges">deploy</a>'
    assert _macro("login_key", "SHA256:abcdefghijklmnop") == (
        '<a class="mono" href="/s/redwood-staging/access/key?fp=SHA256%3Aabcdefghijklmnop" '
        'title="SHA256:abcdefghijklmnop">abcdefghijkl…</a>')
    assert _macro("login_key", "", "password") == "password"


def test_port_owner():
    snap = SimpleNamespace(areas=[{"key": "alpha", "containers": [{"name": "alpha-php", "ports": "0.0.0.0:8080->80/tcp"}]}])
    assert projecthub.port_owner(snap, 8080) == ("alpha", "alpha-php")
    assert projecthub.port_owner(snap, 80) is None


def test_threats_rows_open_the_ip_page(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get(f"{S}/threats?days=90").text   # the seed's alert is dated 2026-11-20
    assert 'data-href="/s/redwood-staging/ip/198.51.100.77"' in html                          # #39
    assert 'href="/s/redwood-staging/threats?ip=198.51.100.77' in html                        # alerts, second link


def test_fleet_lights_open_hardening():
    assert "/host#protections" not in (TEMPLATES / "fleet.html").read_text()                # #2
