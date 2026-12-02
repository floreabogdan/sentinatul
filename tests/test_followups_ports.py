"""servers-admin review round 2, N-1: expected ports take ASCII digits only ("²".isdigit() is True)."""
import pytest

from sentinel import servers

from tests.roles_fixture import as_user, roles_app
from tests.test_probe_key import post


@pytest.mark.parametrize("value", ["²", "80,²", "٨٠", "80,٤٤٣"])
def test_expected_ports_ascii_only(value):
    with pytest.raises(servers.ServerError, match="Expected ports"):
        servers._ports(value)


def test_expected_ports_edit_says_why(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    before = servers.get(c, 2)["expected_ports"]
    r = post(own, "/admin/servers/2/edit", section="collection", roots="", expected_ports="80,²")
    assert r.status_code == 303 and "Expected ports must be" in own.get("/admin/servers/2").text
    assert servers.get(c, 2)["expected_ports"] == before            # nothing written


def test_stored_non_ascii_port_is_skipped(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE servers SET expected_ports = '80,²,٤٤٣,443' WHERE id = 2")      # an older row
    c.commit()
    assert servers.expected_ports(s, servers.get(c, 2)) == (80, 443)


def test_stored_port_with_stray_whitespace_is_kept(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE servers SET expected_ports = '22,\t80,\n443 ' WHERE id = 2")     # hand-edited row
    c.commit()
    assert servers.expected_ports(s, servers.get(c, 2)) == (22, 80, 443)
