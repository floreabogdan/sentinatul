import pytest
from sentinel import access, servers
from tests.roles_fixture import make_roles_db, user


@pytest.mark.parametrize("name,c_alpha,c_beta,p_alpha,p_beta,ds", [
    ("own", True, True, True, True, True),
    ("mm", True, True, True, True, True),
    ("dd", True, False, True, False, False),
    ("dn", False, False, False, False, False),
    ("vv", False, False, False, False, False),
    ("vs", False, False, False, False, False),
    ("out", False, False, False, False, False),
])
def test_logs_and_datastore_perms(tmp_path, name, c_alpha, c_beta, p_alpha, p_beta, ds):
    s, c = make_roles_db(tmp_path)
    u, srv = user(c, name), servers.get(c, 1)
    assert access.can(c, u, srv, "logs", container="alpha-php") is c_alpha
    assert access.can(c, u, srv, "logs", container="beta-php") is c_beta
    assert access.can(c, u, srv, "logs", project="alpha") is p_alpha
    assert access.can(c, u, srv, "logs", project="beta") is p_beta
    assert access.can(c, u, srv, "datastore", project="alpha") is ds


def test_logs_needs_a_target(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert access.can(c, user(c, "dd"), servers.get(c, 1), "logs") is False
