"""Access requests store (sentinel/accessreq.py): who may ask, for what, and who decides."""
import pytest

from sentinel import access, accessreq
from tests.roles_fixture import make_roles_db, user


def test_only_developers_and_managers_request(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert accessreq.can_request(c, user(c, "dd")) and accessreq.can_request(c, user(c, "mm"))
    assert not accessreq.can_request(c, user(c, "vv")) and not accessreq.can_request(c, user(c, "out"))
    assert not accessreq.can_request(c, user(c, "own"))
    assert [r["slug"] for r in accessreq.requestable(c, user(c, "dd"))] == ["meridian"]


def test_create_rules(tmp_path):
    s, c = make_roles_db(tmp_path)
    dd = user(c, "dd")
    rid = accessreq.create(c, dd, 2, "developer", "  need logs " + "x" * 600)
    row = c.execute("SELECT * FROM access_requests WHERE id = ?", (rid,)).fetchone()
    assert row["status"] == "pending" and len(row["note"]) == 500 and row["note"].startswith("need logs")
    with pytest.raises(accessreq.RequestError):
        accessreq.create(c, dd, 2, "developer", "")         # one pending per server
    with pytest.raises(accessreq.RequestError):
        accessreq.create(c, dd, 1, "viewer", "")            # already a member
    with pytest.raises(accessreq.RequestError):
        accessreq.create(c, user(c, "mm"), 2, "manager", "")  # manager is not requestable
    with pytest.raises(accessreq.RequestError):
        accessreq.create(c, user(c, "vv"), 2, "viewer", "")   # a viewer never asks
    with pytest.raises(accessreq.RequestError):
        accessreq.create(c, user(c, "dn"), 99, "viewer", "")  # no such server
    assert accessreq.requestable(c, dd) == []                 # meridian is pending now


def test_disabled_server_not_requestable(tmp_path):
    s, c = make_roles_db(tmp_path)
    c.execute("UPDATE servers SET enabled = 0 WHERE id = 2")
    c.commit()
    assert accessreq.requestable(c, user(c, "dd")) == []
    with pytest.raises(accessreq.RequestError):
        accessreq.create(c, user(c, "dd"), 2, "viewer", "")


def test_approvers_fall_back_to_owner(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert [u["username"] for u in accessreq.approvers(c, 1)] == ["mm"]
    assert [u["username"] for u in accessreq.approvers(c, 2)] == ["own"]


def test_approvers_are_who_can_decide_on_a_disabled_server(tmp_path):
    """members-ui review M5: the request mail goes only to people who can decide it; a manager of a server
    disabled meanwhile cannot (managed_servers skips it), so the owner gets it instead."""
    s, c = make_roles_db(tmp_path)
    rid = accessreq.create(c, user(c, "dd"), 2, "developer", "")
    access.set_member(c, user(c, "mm")["id"], 2, "manager", "test")
    assert [u["username"] for u in accessreq.approvers(c, 2)] == ["mm"]
    c.execute("UPDATE servers SET enabled = 0 WHERE id = 2")
    c.commit()
    assert not accessreq.may_decide(c, user(c, "mm"), accessreq.get(c, rid))
    assert [u["username"] for u in accessreq.approvers(c, 2)] == ["own"]
    assert all(accessreq.may_decide(c, u, accessreq.get(c, rid)) for u in accessreq.approvers(c, 2))
    c.execute("UPDATE servers SET enabled = 0 WHERE id = 1")      # this host: its managers always decide
    c.commit()
    assert [u["username"] for u in accessreq.approvers(c, 1)] == ["mm"]


def test_decide_and_cancel(tmp_path):
    s, c = make_roles_db(tmp_path)
    rid = accessreq.create(c, user(c, "dd"), 2, "developer", "")
    assert not accessreq.may_decide(c, user(c, "mm"), accessreq.get(c, rid))   # mm manages redwood-staging only
    assert accessreq.pending_for(c, user(c, "mm")) == []
    assert [r["id"] for r in accessreq.pending_for(c, user(c, "own"))] == [rid]
    with pytest.raises(accessreq.RequestError):
        accessreq.decide(c, rid, user(c, "mm"), True, "viewer", ["gamma"])     # not his server
    accessreq.decide(c, rid, user(c, "own"), True, "viewer", ["gamma"])
    assert access.memberships(c, user(c, "dd")["id"])[2] == "viewer"
    assert access.projects(c, user(c, "dd")["id"], 2) == {"gamma"}
    assert access.scopes(c, user(c, "dd")["id"], 2) == {"gamma"}
    row = accessreq.get(c, rid)
    assert (row["status"], row["decided_by"], row["decided_role"]) == ("approved", "own", "viewer")
    with pytest.raises(accessreq.RequestError):
        accessreq.decide(c, rid, user(c, "own"), False)
    # cancel: only the requester, only pending
    rid2 = accessreq.create(c, user(c, "dn"), 2, "viewer", "")
    with pytest.raises(accessreq.RequestError):
        accessreq.cancel(c, rid2, user(c, "dd"))
    accessreq.cancel(c, rid2, user(c, "dn"))
    assert accessreq.get(c, rid2)["status"] == "cancelled"
    with pytest.raises(accessreq.RequestError):
        accessreq.cancel(c, rid2, user(c, "dn"))
    assert [r["id"] for r in accessreq.mine(c, user(c, "dn"))] == [rid2]


def test_decide_checks_role_and_projects(tmp_path):
    s, c = make_roles_db(tmp_path)
    own = user(c, "own")
    rid = accessreq.create(c, user(c, "dd"), 2, "developer", "")
    with pytest.raises(accessreq.RequestError):
        accessreq.decide(c, rid, own, True, "superuser", [])
    with pytest.raises(accessreq.RequestError):
        accessreq.decide(c, rid, own, True, "developer", ["alpha"])     # a redwood-staging project
    assert accessreq.get(c, rid)["status"] == "pending"
    assert 2 not in access.memberships(c, user(c, "dd")["id"])
    accessreq.decide(c, rid, own, True, "manager", ["*", "server", "gamma"])
    assert access.projects(c, user(c, "dd")["id"], 2) == {"*", "server"}


def test_decide_refuses_when_already_member(tmp_path):
    s, c = make_roles_db(tmp_path)
    dd = user(c, "dd")
    rid = accessreq.create(c, dd, 2, "viewer", "")
    access.set_member(c, dd["id"], 2, "manager", "own")       # added by hand meanwhile
    with pytest.raises(accessreq.RequestError):
        accessreq.decide(c, rid, user(c, "own"), True, "viewer", [])
    assert access.memberships(c, dd["id"])[2] == "manager"
    accessreq.decide(c, rid, user(c, "own"), False)              # rejecting still works
    assert accessreq.get(c, rid)["status"] == "rejected"


def test_request_rows_go_with_the_user(tmp_path):
    s, c = make_roles_db(tmp_path)
    dd = user(c, "dd")
    accessreq.create(c, dd, 2, "viewer", "")
    c.execute("DELETE FROM users WHERE id = ?", (dd["id"],))
    c.commit()
    assert c.execute("SELECT COUNT(*) FROM access_requests").fetchone()[0] == 0


def test_request_on_removed_server_can_only_be_rejected(tmp_path):
    s, c = make_roles_db(tmp_path)
    dd = user(c, "dd")
    rid = accessreq.create(c, dd, 2, "viewer", "")
    c.execute("DELETE FROM server_members WHERE server_id = 2")
    c.execute("DELETE FROM servers WHERE id = 2")
    c.commit()
    with pytest.raises(accessreq.RequestError):
        accessreq.decide(c, rid, user(c, "own"), True, "viewer", [])
    assert 2 not in access.memberships(c, dd["id"])
    accessreq.decide(c, rid, user(c, "own"), False)
    assert accessreq.get(c, rid)["status"] == "rejected"


def test_approve_refused_when_requester_no_longer_qualifies(tmp_path):
    s, c = make_roles_db(tmp_path)
    dd = user(c, "dd")
    rid = accessreq.create(c, dd, 2, "viewer", "")
    access.set_member(c, dd["id"], 1, "viewer", "own")             # demoted: viewers come by invite only
    with pytest.raises(accessreq.RequestError, match="no longer developer or manager"):
        accessreq.decide(c, rid, user(c, "own"), True, "manager", ["*"])
    access.remove_member(c, dd["id"], 1)                           # offboarded from his server
    with pytest.raises(accessreq.RequestError):
        accessreq.decide(c, rid, user(c, "own"), True, "viewer", [])
    assert accessreq.get(c, rid)["status"] == "pending" and access.memberships(c, dd["id"]) == {}
    accessreq.decide(c, rid, user(c, "own"), False)                # rejecting still works
    assert accessreq.get(c, rid)["status"] == "rejected"


def test_approve_is_one_transaction(tmp_path, monkeypatch):
    s, c = make_roles_db(tmp_path)
    dd = user(c, "dd")
    rid = accessreq.create(c, dd, 2, "viewer", "")

    def boom(*a, **k):
        raise RuntimeError("disk full")
    monkeypatch.setattr(access, "set_scopes", boom)
    with pytest.raises(RuntimeError):
        accessreq.decide(c, rid, user(c, "own"), True, "developer", ["gamma"])
    assert accessreq.get(c, rid)["status"] == "pending"
    assert 2 not in access.memberships(c, dd["id"]) and access.projects(c, dd["id"], 2) == set()


def test_ask_throttle(tmp_path):
    s, c = make_roles_db(tmp_path)
    dd = user(c, "dd")
    for _ in range(accessreq.ASK_LIMIT):
        accessreq.cancel(c, accessreq.create(c, dd, 2, "viewer", ""), dd)
    with pytest.raises(accessreq.RequestError, match="24 hours"):
        accessreq.create(c, dd, 2, "viewer", "")
    c.execute("UPDATE access_requests SET created_at = '2020-01-01T00:00:00+00:00'")   # a day later
    c.commit()
    assert accessreq.create(c, dd, 2, "viewer", "")
