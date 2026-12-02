"""next6 plan 02: scope `read`, one token per user, dead with its user."""
from sentinel import apitokens, loginips
from tests.roles_fixture import make_roles_db, user


def make(c, name, scopes, label=None):
    return apitokens.create(c, user(c, name)["id"], label or f"{name} tok", scopes, 90)


def test_read_is_a_scope_and_reasons_grow():
    assert apitokens.SCOPES == ("links", "fix", "read")
    assert apitokens.USER_SCOPES == ("read",)
    assert apitokens.REASONS == ("ok", "format", "unknown", "expired", "revoked", "not owner", "no user", "disabled")
    assert apitokens.LOCKED_FOREVER == loginips.LOCKED_FOREVER


def test_read_token_of_any_user_works(tmp_path):
    s, c = make_roles_db(tmp_path)
    for name in ("own", "mm", "dd", "vv", "out"):
        tid, tok = make(c, name, ["read"])
        row, why = apitokens.lookup(c, tok)
        assert why == "ok" and row["id"] == tid, name
        assert apitokens.user_of(c, row)["username"] == name
        assert apitokens.has_scope(row, "read") and not apitokens.has_scope(row, "links")


def test_non_owner_token_with_links_stays_dead(tmp_path):
    s, c = make_roles_db(tmp_path)
    for scopes in (["links"], ["fix"], ["links", "read"], ["fix", "read"]):
        _, tok = make(c, "mm", scopes, "mm " + "-".join(scopes))
        assert apitokens.lookup(c, tok) == (None, "not owner"), scopes
    _, tok = make(c, "own", ["links", "fix", "read"])
    assert apitokens.lookup(c, tok)[1] == "ok"


def test_disabled_user_token_is_dead(tmp_path):
    s, c = make_roles_db(tmp_path)
    _, tok = make(c, "vv", ["read"])
    c.execute("UPDATE users SET locked_until = '2099-01-01T00:00:00+00:00' WHERE username = 'vv'")   # a login lock
    c.commit()
    assert apitokens.lookup(c, tok)[1] == "ok"
    c.execute("UPDATE users SET locked_until = ? WHERE username = 'vv'", (loginips.LOCKED_FOREVER,))
    c.commit()
    assert apitokens.lookup(c, tok) == (None, "disabled")
    c.execute("UPDATE users SET locked_until = NULL WHERE username = 'vv'")
    c.commit()
    assert apitokens.lookup(c, tok)[1] == "ok"


def test_deleted_user_token_is_dead_and_revoke_user(tmp_path):
    s, c = make_roles_db(tmp_path)
    uid = user(c, "dd")["id"]
    _, tok = make(c, "dd", ["read"])
    make(c, "dd", ["read"], "dd second")
    _, other = make(c, "mm", ["read"])
    c.execute("DELETE FROM users WHERE id = ?", (uid,))
    c.commit()
    assert apitokens.lookup(c, tok) == (None, "no user")
    assert apitokens.revoke_user(c, uid) == 2
    assert apitokens.lookup(c, tok) == (None, "revoked")
    assert apitokens.revoke_user(c, uid) == 0
    assert apitokens.lookup(c, other)[1] == "ok"


def test_listing_for_and_revoke_own(tmp_path):
    s, c = make_roles_db(tmp_path)
    mm, dd = user(c, "mm")["id"], user(c, "dd")["id"]
    a, _ = make(c, "mm", ["read"])
    b, tok_b = make(c, "dd", ["read"])
    assert [t["id"] for t in apitokens.listing_for(c, mm)] == [a]
    assert apitokens.listing_for(c, mm)[0]["scopes"] == ["read"]
    assert apitokens.revoke_own(c, b, mm) is False
    assert apitokens.lookup(c, tok_b)[1] == "ok"
    assert apitokens.revoke_own(c, b, dd) is True
    assert apitokens.revoke_own(c, b, dd) is False
    assert apitokens.lookup(c, tok_b) == (None, "revoked")


def test_hostile_token_values(tmp_path):
    s, c = make_roles_db(tmp_path)
    for bad in ("", None, 5, "sa_" + "a" * 42, "sa_" + "a" * 44, "sa_" + "'" * 43, "x" * 100000, "sa_" + "ă" * 43):
        assert apitokens.lookup(c, bad) == (None, "format"), repr(bad)[:30]


# ---------- final review: a token dies with "This wasn't me" and stays dead after the access reset ----------
def _disown(c, name):
    u = user(c, name)
    loginips.disown(c, {"user_id": u["id"], "id": 0, "username": name, "ip": "198.51.100.9", "country": None},
                    "198.51.100.9")


def test_disown_revokes_live_tokens(tmp_path):
    s, c = make_roles_db(tmp_path)
    _, tok = make(c, "dd", ["read"])
    _, tok2 = make(c, "dd", ["read"], "dd second")
    _, other = make(c, "mm", ["read"])
    _disown(c, "dd")
    assert apitokens.lookup(c, tok) == (None, "revoked")
    assert apitokens.lookup(c, tok2) == (None, "revoked")
    assert apitokens.lookup(c, other)[1] == "ok"


def test_disown_then_set_password_keeps_the_old_token_dead(tmp_path):
    from sentinel import auth
    s, c = make_roles_db(tmp_path)
    _, tok = make(c, "dd", ["read"])
    _disown(c, "dd")
    auth.set_password(c, "dd", "another-long-password")         # the owner's access reset clears the lock
    assert user(c, "dd")["locked_until"] is None
    assert apitokens.lookup(c, tok) == (None, "revoked")


def test_access_reset_revokes_the_users_tokens(tmp_path, monkeypatch):
    from tests.test_pwned_web import GOOD, LINK, accept, post, world
    app, c, own, _ = world(tmp_path, monkeypatch, pwned=False)
    _, tok = make(c, "dd", ["read"])
    _, other = make(c, "mm", ["read"])
    r = post(own, f"/admin/users/{user(c, 'dd')['id']}/reset")
    link = LINK.search(own.get(r.headers["location"]).text).group(1)
    assert apitokens.lookup(c, tok)[1] == "ok"
    r = accept(app, link, GOOD)
    assert r.status_code == 303
    assert apitokens.lookup(c, tok) == (None, "revoked")
    assert apitokens.lookup(c, other)[1] == "ok"
