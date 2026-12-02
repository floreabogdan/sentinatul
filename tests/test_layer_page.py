# tests/test_layer_page.py — one layer of the server (kernel, host, images, lockfiles) on a page of its own
from sentinel import links, menu, nav
from tests.roles_fixture import as_user, roles_app


def test_a_layer_opens_on_its_own_page(tmp_path):
    app, _, c = roles_app(tmp_path)
    own = as_user(app, "own")
    assert links.layer("redwood-staging", "image") == "/s/redwood-staging/layer/image"
    assert nav.parent_of("/layer/image") == "/targets" and menu.active_key("server", "/s/redwood-staging/layer/image") == "targets"
    for kind, title in (("kernel", "Kernel"), ("host", "Host OS"), ("image", "Container images"),
                        ("lockfile", "App dependencies")):
        r = own.get(links.layer("redwood-staging", kind))
        assert r.status_code == 200 and f"<h1><span class=\"tile\">" in r.text and title in r.text, kind
        assert 'class="lay-nav"' in r.text and ' style="' not in r.text
    assert own.get("/s/redwood-staging/layer/nope").status_code == 404
    home = own.get("/s/redwood-staging/").text                 # the Overview cards open the layer, not a filter
    assert 'href="/s/redwood-staging/layer/image"' in home and "findings?kind=image" not in home


def test_a_layer_shows_only_what_the_viewer_may_see(tmp_path):
    app, _, c = roles_app(tmp_path)
    img = as_user(app, "own").get("/s/redwood-staging/layer/image").text
    assert "beta" in img                                       # the owner sees the other project's image
    scoped = as_user(app, "vv").get("/s/redwood-staging/layer/image")       # a viewer of project alpha only
    assert scoped.status_code == 200 and "beta" not in scoped.text
