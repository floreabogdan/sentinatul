import pytest

from sentinel import apitokens, db
from tests.links_fixture import links_db
from tests.roles_fixture import user


def owner_id(c):
    return user(c, "own")["id"]


def test_create_and_lookup(tmp_path):
    s, c = links_db(tmp_path)
    tid, tok = apitokens.create(c, owner_id(c), "laptop agent", ["links", "fix"], 90)
    assert apitokens.RE_TOKEN.match(tok) and len(tok) == 46
    row = c.execute("SELECT * FROM api_tokens WHERE id = ?", (tid,)).fetchone()
    assert row["token_hash"] == apitokens.hash_of(tok) and tok not in tuple(row)
    assert row["scopes"] == "fix,links"
    got, why = apitokens.lookup(c, tok)
    assert why == "ok" and got["id"] == tid
    assert apitokens.has_scope(got, "links") and not apitokens.has_scope(got, "admin")


@pytest.mark.parametrize("name,scopes,days,msg", [
    ("", ["links"], 90, "Name"), ("<b>", ["links"], 90, "Name"), ("x" * 41, ["links"], 90, "Name"),
    ("ok", [], 90, "scope"), ("ok", ["admin"], 90, "scope"), ("ok", ["links"], 0, "400"),
    ("ok", ["links"], 401, "400")])
def test_create_refuses(tmp_path, name, scopes, days, msg):
    s, c = links_db(tmp_path)
    with pytest.raises(ValueError, match=msg):
        apitokens.create(c, owner_id(c), name, scopes, days)
    assert c.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0] == 0


def test_refusal_reasons(tmp_path):
    s, c = links_db(tmp_path)
    assert apitokens.lookup(c, "sp_" + "a" * 43) == (None, "format")         # a probe token is never a user token
    assert apitokens.lookup(c, "sa_" + "a" * 43) == (None, "unknown")
    a, tok_a = apitokens.create(c, owner_id(c), "a", ["links"], 1)
    c.execute("UPDATE api_tokens SET expires_at = '2000-01-01T00:00:00+00:00' WHERE id = ?", (a,))
    assert apitokens.lookup(c, tok_a) == (None, "expired")
    b, tok_b = apitokens.create(c, owner_id(c), "b", ["links"], 1)
    assert apitokens.revoke(c, b) and not apitokens.revoke(c, b)
    assert apitokens.lookup(c, tok_b) == (None, "revoked")
    d, tok_d = apitokens.create(c, user(c, "mm")["id"], "d", ["links"], 1)    # made for a non-owner by hand
    assert apitokens.lookup(c, tok_d) == (None, "not owner")


def test_listing_hides_hash(tmp_path):
    s, c = links_db(tmp_path)
    apitokens.create(c, owner_id(c), "one", ["fix"], 5)
    rows = apitokens.listing(c)
    assert rows[0]["name"] == "one" and rows[0]["live"] and rows[0]["username"] == "own"
    assert "token_hash" not in rows[0]


def test_rate_ok():
    apitokens._hits.clear()
    assert all(apitokens.rate_ok("k7", now=100.0 + i * 0.1) for i in range(60))
    assert not apitokens.rate_ok("k7", now=106.5)
    assert apitokens.rate_ok("k8", now=106.5)                                 # per token
    assert apitokens.rate_ok("k7", now=160.5)                                 # the window moved on
