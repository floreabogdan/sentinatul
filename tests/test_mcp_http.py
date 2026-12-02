"""next6 plan 02: POST /mcp over raw HTTP."""
import json

import pytest
from fastapi.testclient import TestClient

from sentinel import apitokens, mcp
from tests.mcp_fixture import H, call, rpc, token_for
from tests.roles_fixture import roles_app

INIT = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "claude-code", "version": "2.1"}}


@pytest.fixture
def env(tmp_path, monkeypatch):
    app, s, c = roles_app(tmp_path)

    def build(conn, settings, user, args):
        if args["text"] == "boom":
            raise RuntimeError("secret-trace")
        return {"user": user["username"], "items": [{"text": args["text"]}] * args["n"]}
    monkeypatch.setitem(mcp.TOOLS, "echo", mcp.Tool("echo", "Test tool.", mcp.schema(
        ("text",), text={"type": "string", "maxLength": 300},
        n={"type": "integer", "minimum": 1, "maximum": 5000, "default": 1}), build))
    apitokens._hits.clear()
    return TestClient(app, raise_server_exceptions=False), s, c


def raw(tc, tok, body, **headers):
    apitokens._hits.clear()
    return tc.post("/mcp", content=body, headers=H(tok, **headers))


def test_initialize_with_both_versions_and_an_unknown_one(env):
    tc, s, c = env
    tok = token_for(c, "mm")
    for sent, got in (("2025-06-18", "2025-06-18"), ("2025-03-26", "2025-03-26"), ("2024-11-05", "2025-06-18")):
        r = rpc(tc, tok, "initialize", {**INIT, "protocolVersion": sent})
        assert r.status_code == 200 and r.headers["content-type"] == "application/json"
        assert "mcp-session-id" not in r.headers and "set-cookie" not in r.headers
        res = r.json()["result"]
        assert res["protocolVersion"] == got and res["capabilities"] == {"tools": {}}
        assert res["serverInfo"]["name"] == "sentinel" and "untrusted" in res["instructions"]
    rows = c.execute("SELECT username, detail FROM audit WHERE action = 'mcp session'").fetchall()
    assert len(rows) == 3 and rows[0]["username"].startswith("api:mm mcp ") and rows[0]["detail"] == "claude-code 2.1"
    assert c.execute("SELECT last_used_at FROM api_tokens WHERE user_id = (SELECT id FROM users WHERE username = 'mm')").fetchone()[0]
    rpc(tc, tok, "initialize", {"clientInfo": {"name": "x\n<b>" + "y" * 200, "version": {"a": 1}}})
    last = c.execute("SELECT detail FROM audit WHERE action = 'mcp session' ORDER BY id DESC").fetchone()[0]
    assert len(last) == 80 and last.startswith("x?<b>yyy")
    assert tok not in " ".join(str(v) for row in c.execute("SELECT * FROM audit") for v in row)


def test_every_users_read_token_works_as_that_user(env):
    tc, s, c = env
    for name in ("own", "mm", "dd", "vv", "v0", "out"):
        assert call(tc, token_for(c, name), "echo", {"text": "hi"}) == (False, {"user": name, "items": [{"text": "hi"}]})
    names = [t["name"] for t in rpc(tc, token_for(c, "vv"), "tools/list").json()["result"]["tools"]]
    assert "echo" in names
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'mcp session'").fetchone()[0] == 0     # calls are not audited


def test_notification_is_202(env):
    tc, s, c = env
    r = raw(tc, token_for(c, "vv"), json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}))
    assert r.status_code == 202 and r.content == b""


def test_get_and_delete_are_405(env):
    tc, s, c = env
    tok = token_for(c, "mm")
    for headers in ({}, H(tok)):
        assert tc.get("/mcp", headers=headers).status_code == 405
        assert tc.delete("/mcp", headers=headers).status_code == 405
    assert tc.get("/mcp").headers["allow"] == "POST"
    assert tc.put("/mcp", content="{}").status_code == 405


def test_wrong_origin_is_403(env):
    tc, s, c = env
    tok = token_for(c, "mm")
    ping = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    for origin in ("https://evil.example", "null", s.base_url + ".evil.example", s.base_url.replace("http://", "https://"), ""):
        r = raw(tc, tok, ping, Origin=origin)
        assert r.status_code == 403 and r.json() == {"error": "Origin not allowed."}, origin
    assert tc.post("/mcp", content=ping, headers={"Origin": "https://evil.example"}).status_code == 403    # before the token
    assert raw(tc, tok, ping, Origin=s.base_url).status_code == 200
    assert raw(tc, tok, ping).status_code == 200


def test_protocol_version_header(env):
    tc, s, c = env
    tok = token_for(c, "mm")
    ping = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    for v in mcp.VERSIONS:
        assert raw(tc, tok, ping, **{"MCP-Protocol-Version": v}).json() == {"jsonrpc": "2.0", "id": 1, "result": {}}
    for v in ("2024-11-05", "x", ""):
        r = raw(tc, tok, ping, **{"MCP-Protocol-Version": v})
        assert r.status_code == 400 and r.json() == {"error": "Unsupported MCP-Protocol-Version."}, v


def test_bad_json_is_parse_error(env):
    tc, s, c = env
    tok = token_for(c, "mm")
    for body in (b"{", b"", b"\xff\xfe", b"NaN", b'{"jsonrpc":"2.0","id":NaN,"method":"ping"}', b"[" * 30000,
                 b'{"id":' + b"9" * 6000 + b"}"):
        r = raw(tc, tok, body)
        assert r.status_code == 400, body[:20]
        assert r.json() == {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}


def test_batch_and_invalid_requests(env):
    tc, s, c = env
    tok = token_for(c, "mm")
    one = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    for body in ([one, one], [], "ping", 7, {"id": 1, "method": "ping"}, {**one, "id": {"x": 1}}):
        r = raw(tc, tok, json.dumps(body))
        assert r.status_code == 400 and r.json()["error"]["code"] == -32600, body
    r = raw(tc, tok, '{"jsonrpc":"2.0","id":"\\ud800","method":"ping"}')        # a lone surrogate must not crash the answer
    assert r.status_code == 200 and r.json()["result"] == {}


def test_body_over_64kb_is_refused(env):
    tc, s, c = env
    tok = token_for(c, "mm")
    ping = '{"jsonrpc":"2.0","id":1,"method":"ping"}'
    assert raw(tc, tok, ping + " " * (65536 - len(ping))).status_code == 200
    r = raw(tc, tok, ping + " " * (65537 - len(ping)))
    assert r.status_code == 413 and r.json() == {"error": "Body too large."}
    assert raw(tc, tok, "x" * 300000).status_code == 413


def test_unknown_method_tool_and_missing_argument(env):
    tc, s, c = env
    tok = token_for(c, "vv")
    def err(method, params):
        apitokens._hits.clear()
        r = rpc(tc, tok, method, params)
        assert r.status_code == 200
        return r.json()["error"]["code"], r.json()["error"]["message"]
    assert err("resources/list", None) == (-32601, "Method not found")
    assert err("tools/call", {"name": "delete_everything", "arguments": {}}) == (-32602, "Unknown tool")
    assert err("tools/call", {"name": "echo", "arguments": {}}) == (-32602, "Missing argument: text")
    assert err("tools/call", {"name": "echo", "arguments": {"text": "x", "n": "2"}}) == (-32602, "Bad argument: n")
    assert err("tools/call", {"name": "echo", "arguments": {"text": "x", "extra": 1}}) == (-32602, "Unknown argument: extra")
    assert err("tools/call", {"name": "echo", "arguments": {"text": "boom"}}) == (-32603, "Internal error")
    apitokens._hits.clear()
    assert "secret-trace" not in rpc(tc, tok, "tools/call", {"name": "echo", "arguments": {"text": "boom"}}).text


def test_result_is_cut_to_30kb(env):
    tc, s, c = env
    is_error, data = call(tc, token_for(c, "vv"), "echo", {"text": "ș" * 300, "n": 5000})
    assert is_error is False and data["truncated"] is True and 0 < len(data["items"]) < 5000 and data["user"] == "vv"
    assert len(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()) <= 30000


def test_token_without_scope_read_is_403(env):
    tc, s, c = env
    r = rpc(tc, token_for(c, "own", ("links", "fix")), "ping")
    assert r.status_code == 403 and r.json() == {"error": "This token may not use 'read'."}
    assert rpc(tc, token_for(c, "own", ("links", "fix", "read")), "ping").status_code == 200


def test_revoked_expired_absent_and_made_up_tokens_are_401(env):
    tc, s, c = env
    ping = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    tok = token_for(c, "mm")
    assert rpc(tc, tok, "ping").status_code == 200
    c.execute("UPDATE api_tokens SET revoked_at = '2026-01-01T00:00:00+00:00'")
    c.commit()
    r = rpc(tc, tok, "ping")
    assert r.status_code == 401 and r.json() == {"error": "Unknown, expired or revoked API token."}
    old = token_for(c, "dd")
    c.execute("UPDATE api_tokens SET expires_at = '2020-01-01T00:00:00+00:00'")
    c.commit()
    assert rpc(tc, old, "ping").status_code == 401
    assert tc.post("/mcp", content=ping).status_code == 401
    assert tc.post("/mcp", content=ping, headers={"Authorization": "Bearer sa_" + "a" * 43}).status_code == 401
    assert tc.post("/mcp", content=ping, headers={"Authorization": "Basic eA=="}).status_code == 401
    mm = token_for(c, "mm", ("links",))            # a links token of a user who is not the owner: dead, not "no scope"
    assert rpc(tc, mm, "ping").status_code == 401


def test_rate_limit_and_no_server_prefix(env):
    tc, s, c = env
    tok = token_for(c, "vv")
    assert rpc(tc, tok, "ping", headers={}).status_code == 200
    assert tc.post("/s/redwood-staging/mcp", content="{}", headers=H(tok)).status_code == 404
    assert tc.get("/s/redwood-staging/mcp").status_code in (303, 404)
    apitokens._hits.clear()
    codes = [rpc(tc, tok, "ping").status_code for _ in range(61)]
    assert codes[:60] == [200] * 60 and codes[60] == 429
