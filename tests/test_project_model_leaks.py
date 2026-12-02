import json

from sentinel import projectmeta, servers
from tests.project_model_fixture import PROJECTS, seed_model
from tests.roles_fixture import as_user, make_client, roles_app

P = "/s/redwood-staging"
PAGES = [f"{P}/project/alpha", f"{P}/project/alpha/map", f"{P}/project/alpha/containers", f"{P}/project/alpha/git",
         f"{P}/project/alpha/fix", f"{P}/project/alpha/vulns", f"{P}/project/alpha/container/alpha-php",
         f"{P}/project/alpha/container/alpha-db", f"{P}/discovery", f"{P}/timeline", f"{P}/projects", f"{P}/"]
B_MARKS = ["beta-php", "beta.example.com", "Beta-doc-secret", "Bob Beta-Author", "beta-secret.example",
           "/project/beta", "lonely", "old.example.ro", "/srv/media"]


def _seed(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed_model(c, s)
    nxt = json.loads(json.dumps(PROJECTS))
    nxt["projects"][1]["git"]["head"] = "c" * 40                           # a beta git_moved event
    p = tmp_path / "next.json"
    p.write_text(json.dumps(nxt))
    projectmeta.on_projects(c, s, servers.get(c, 1), p, "meta/projects.json", "2026-11-29T00:00:00Z")
    c.commit()
    return app, c


def test_project_model_leaks(tmp_path):
    app, c = _seed(tmp_path)
    vv = as_user(app, "vv")
    for page in PAGES:
        r = vv.get(page)
        assert r.status_code in (200, 404), page
        for mark in B_MARKS:
            assert mark not in r.text, (page, mark)
    make_client(c, "vv")         # same client: a second login of a user needs the TOTP code
    for page in PAGES:
        assert "Ana Secret-Author" not in vv.get(page).text, page


def test_owner_sees_everything(tmp_path):
    app, _ = _seed(tmp_path)
    own = as_user(app, "own")
    seen = "".join(own.get(p).text for p in PAGES)
    for mark in ("beta-php", "lonely", "old.example.ro", "/srv/media", "Ana Secret-Author"):
        assert mark in seen, mark
