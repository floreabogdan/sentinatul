"""Cloudflare plan Task 3: the API client (sentinel/cfapi.py)."""
import httpx
import pytest

from sentinel import cfapi
from tests.cf_fake import ACC, TOKEN, FakeCF, err, ok, standard


def client(fake):
    return cfapi.Client(TOKEN, transport=fake.transport)


def test_bearer_header_base_and_pages():
    f = FakeCF()
    pages = {"1": ok([{"id": 1}], pages=2), "2": ok([{"id": 2}], pages=2)}
    f.on("GET", "/zones", lambda req, body: pages[req.url.params["page"]])
    assert [z["id"] for z in client(f).pages("/zones", {"account.id": ACC})] == [1, 2]
    assert all(c[4] == f"Bearer {TOKEN}" for c in f.calls)
    assert f.calls[0][2] == {"account.id": ACC, "per_page": "50", "page": "1"}


def test_pages_stop_at_the_cap(monkeypatch):
    f = FakeCF().on("GET", "/zones", ok([{"id": 1}], pages=999))
    monkeypatch.setattr(cfapi, "MAX_PAGES", 3)
    assert len(client(f).pages("/zones")) == 3


def test_errors_become_cferror_without_the_token():
    f = FakeCF().on("GET", "/zones", (403, err(9109, f"Invalid access token {TOKEN}")))
    with pytest.raises(cfapi.CfError) as e:
        client(f).get("/zones")
    assert e.value.status == 403 and "9109" in str(e.value) and TOKEN not in str(e.value)


def test_error_text_never_holds_the_token():
    def boom(req, body):
        raise httpx.ConnectError(f"failed {TOKEN}")
    f = FakeCF().on("GET", "/zones", boom)
    with pytest.raises(cfapi.CfError) as e:
        client(f).get("/zones")
    assert TOKEN not in str(e.value) and "ConnectError" in str(e.value)
    c = client(f)
    # repr of the client and of its attributes (what a debugger or a traceback with locals prints)
    assert TOKEN not in repr(c) and TOKEN not in repr(vars(c))


def test_no_redirect_and_body_cap(monkeypatch):
    f = FakeCF().on("GET", "/zones", (302, {"success": True}))
    with pytest.raises(cfapi.CfError):
        client(f).get("/zones")
    monkeypatch.setattr(cfapi, "MAX_BODY", 100)
    f = FakeCF().on("GET", "/zones", ok(["x" * 500]))
    with pytest.raises(cfapi.CfError, match="too big"):
        client(f).get("/zones")


def test_graphql_errors_raise():
    f = FakeCF().on("POST", "/graphql", {"data": None, "errors": [{"message": "does not have access to the path"}]})
    with pytest.raises(cfapi.CfError, match="does not have access"):
        client(f).graphql("{ viewer { zones { x } } }", {})


def test_verify_account_token_then_user_fallback():
    f = standard()
    assert cfapi.verify(client(f), ACC)["status"] == "active"
    assert f.paths() == [f"/accounts/{ACC}/tokens/verify"]
    # the account path answers 404: fall back to /user/tokens/verify
    g = FakeCF().on("GET", f"/accounts/{ACC}/tokens/verify", (404, err(7003, "no")))
    g.on("GET", "/user/tokens/verify", ok({"id": "u", "status": "active", "expires_on": None}))
    assert cfapi.verify(client(g), ACC)["id"] == "u"
    assert g.paths() == [f"/accounts/{ACC}/tokens/verify", "/user/tokens/verify"]


def test_verify_user_token_goes_to_the_user_path():
    # live Cloudflare answers a user token (cfut_) on the account path with 401 "1000: Invalid API Token"
    f = FakeCF().on("GET", f"/accounts/{ACC}/tokens/verify", (401, err(1000, "Invalid API Token")))
    f.on("GET", "/user/tokens/verify", ok({"id": "u", "status": "active"}))
    user = cfapi.Client("cfut_" + "U" * 40, transport=f.transport)
    assert user.kind == "user" and client(f).kind == "account"
    # no expires_on in the answer (a non-expiring token, seen live) → None: no expiry
    assert cfapi.verify(user, ACC) == {"id": "u", "status": "active", "expires_on": None}
    assert f.paths() == ["/user/tokens/verify"]
    with pytest.raises(cfapi.CfError, match="bad id"):
        cfapi.verify(user, "../x")


def test_verify_account_token_falls_back_only_on_404():
    # a cfat_ token does NOT fall back on 401 / code 1000 (ruling F19), nor on any other non-404 status
    for status in (400, 401, 403, 500):
        f = FakeCF().on("GET", f"/accounts/{ACC}/tokens/verify", (status, err(1000, "Invalid API Token")))
        f.on("GET", "/user/tokens/verify", ok({"id": "u", "status": "active"}))
        with pytest.raises(cfapi.CfError) as e:
            cfapi.verify(client(f), ACC)
        assert e.value.status == status and e.value.codes == (1000,) and "/user/tokens/verify" not in f.paths()


def test_verify_legacy_token_falls_back_on_404_or_401_code_1000():
    legacy = "L" * 40                                    # issued before the cfat_/cfut_ prefixes
    for answer in ((404, err(7003, "no")), (401, err(1000, "Invalid API Token"))):
        f = FakeCF().on("GET", f"/accounts/{ACC}/tokens/verify", answer)
        f.on("GET", "/user/tokens/verify", ok({"id": "u", "status": "active", "expires_on": "2027-01-01T00:00:00Z"}))
        c = cfapi.Client(legacy, transport=f.transport)
        assert c.kind == "legacy"
        assert cfapi.verify(c, ACC)["expires_on"] == "2027-01-01T00:00:00Z"
        assert f.paths() == [f"/accounts/{ACC}/tokens/verify", "/user/tokens/verify"]
    # a 401 with another code (or a 403) is a real refusal: no fallback
    for answer in ((401, err(10000, "Authentication error")), (403, err(1000, "Invalid API Token"))):
        f = FakeCF().on("GET", f"/accounts/{ACC}/tokens/verify", answer)
        f.on("GET", "/user/tokens/verify", ok({"id": "u", "status": "active"}))
        with pytest.raises(cfapi.CfError):
            cfapi.verify(cfapi.Client(legacy, transport=f.transport), ACC)
        assert "/user/tokens/verify" not in f.paths()


def test_ids_are_checked_before_they_reach_a_path():
    assert cfapi.check_id(ACC) == ACC
    for bad in ("../zones", "A" * 32, "a" * 31, "a" * 32 + "/x", "a" * 32 + "\n", None):
        with pytest.raises(cfapi.CfError):
            cfapi.check_id(bad)
    f = FakeCF()
    with pytest.raises(cfapi.CfError, match="bad id"):
        cfapi.verify(client(f), "../user")
    assert f.calls == []
