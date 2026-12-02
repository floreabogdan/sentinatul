from sentinel import invites
from sentinel.routes import members, servers as server_routes
from tests.roles_fixture import make_roles_db


def test_route_modules_register_and_invite_create(tmp_path):
    assert callable(members.register) and callable(server_routes.register)
    s, c = make_roles_db(tmp_path)
    link, sent = invites.create(c, s, "own", "1.2.3.4", "newbie", "", {1: {"role": "viewer", "projects": ["alpha"]}})
    assert link.startswith(s.base_url + "/invite/") and sent == ""
    row = c.execute("SELECT * FROM invites WHERE username = 'newbie'").fetchone()
    assert row["access"] == '{"1": {"role": "viewer", "projects": ["alpha"]}}'
    assert c.execute("SELECT detail FROM audit WHERE action = 'user invited'").fetchone()[0].startswith("newbie")
