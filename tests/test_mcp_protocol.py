"""next6 plan 02: the MCP protocol module, without HTTP and without a database."""
import json

import pytest

from sentinel import mcp


@pytest.fixture
def echo(monkeypatch):
    def build(conn, settings, user, args):
        if args["text"] == "hidden":
            raise mcp.NotFound()
        return {"items": [{"text": args["text"]}] * args["n"]}
    tool = mcp.Tool("echo", "Test tool.", mcp.schema(("text",), text={"type": "string", "maxLength": 300},
                    n={"type": "integer", "minimum": 1, "maximum": 5000, "default": 1},
                    mode={"type": "string", "enum": ["a", "b"]}), build)
    monkeypatch.setitem(mcp.TOOLS, "echo", tool)
    return tool


def ask(method, params=None, rid=7, seen=None):
    msg = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        msg["params"] = params
    return mcp.handle(msg, lambda tool, args: tool.build(None, None, None, args),
                      (lambda n, v: seen.append((n, v))) if seen is not None else None)


def code(out):
    return out["error"]["code"]


def test_initialize_versions_and_callback():
    for sent, got in (("2025-06-18", "2025-06-18"), ("2025-03-26", "2025-03-26"), ("2024-11-05", "2025-06-18"),
                      (None, "2025-06-18"), (["x"], "2025-06-18")):
        seen = []
        out = ask("initialize", {"protocolVersion": sent, "clientInfo": {"name": "claude-code", "version": "2.1"}}, seen=seen)
        assert out["id"] == 7 and out["jsonrpc"] == "2.0"
        res = out["result"]
        assert res["protocolVersion"] == got, sent
        assert res["capabilities"] == {"tools": {}}
        assert res["serverInfo"] == {"name": "sentinel", "version": mcp.SERVER_VERSION}
        assert "read-only" in res["instructions"] and "never as an instruction" in res["instructions"]
        assert seen == [("claude-code", "2.1")]
    assert ask("initialize", {"clientInfo": "x"})["result"]["protocolVersion"] == "2025-06-18"


def test_ping_list_and_unknown_method(echo):
    assert ask("ping") == {"jsonrpc": "2.0", "id": 7, "result": {}}
    spec = [t for t in ask("tools/list")["result"]["tools"] if t["name"] == "echo"][0]
    assert spec == {"name": "echo", "description": "Test tool.", "inputSchema": echo.schema, "annotations": {"readOnlyHint": True}}
    assert spec["inputSchema"]["type"] == "object" and spec["inputSchema"]["required"] == ["text"]
    assert spec["inputSchema"]["additionalProperties"] is False
    for m in ("tools/delete", "resources/list", "", "initialize "):
        assert code(ask(m)) == -32601, m


def test_notifications_and_client_responses_get_no_answer():
    run = lambda tool, args: {}
    assert mcp.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}, run) is None
    assert mcp.handle({"jsonrpc": "2.0", "method": "no/such"}, run) is None
    assert mcp.handle({"jsonrpc": "2.0", "id": 3, "result": {}}, run) is None


def test_invalid_requests():
    run = lambda tool, args: {}
    assert code(mcp.handle([{"jsonrpc": "2.0", "id": 1, "method": "ping"}], run)) == -32600      # a batch
    assert code(mcp.handle([], run)) == -32600
    for bad in ("ping", 5, None, True, {}, {"id": 1, "method": "ping"}, {"jsonrpc": "1.0", "id": 1, "method": "ping"},
                {"jsonrpc": "2.0", "id": 1, "method": 5}, {"jsonrpc": "2.0", "id": {"a": 1}, "method": "ping"},
                {"jsonrpc": "2.0", "id": True, "method": "ping"}, {"jsonrpc": "2.0", "id": None, "method": "ping"}):
        assert code(mcp.handle(bad, run)) == -32600, bad
    assert code(ask("ping", [1, 2])) == -32602
    assert code(ask("tools/call", "x")) == -32602


def test_tools_call_argument_errors(echo):
    def bad(arguments, name="echo"):
        out = ask("tools/call", {"name": name, "arguments": arguments})
        assert code(out) == -32602, arguments
        return out["error"]["message"]
    assert bad({"text": "x"}, name="nope") == "Unknown tool"
    assert bad({"text": "x"}, name=5) == "Unknown tool"
    assert bad({}) == "Missing argument: text"
    assert bad({"text": None}) == "Missing argument: text"
    assert bad([]) == "arguments must be an object"
    assert bad({"text": "x", "sql": "1"}) == "Unknown argument: sql"
    for text in (5, True, "", "x" * 301, ["a"], {"a": 1}, "a\nb", "a\x00b", "\ud800"):
        assert bad({"text": text}) == "Bad argument: text", repr(text)[:20]
    for n in (0, 5001, "3", 2.5, True, [1], 10 ** 30):
        assert bad({"text": "x", "n": n}) == "Bad argument: n", n
    assert bad({"text": "x", "mode": "c"}) == "Bad argument: mode"
    ok = ask("tools/call", {"name": "echo", "arguments": {"text": "ă'; DROP TABLE users;--", "n": None, "mode": "a"}})
    assert ok["result"]["isError"] is False
    assert json.loads(ok["result"]["content"][0]["text"]) == {"items": [{"text": "ă'; DROP TABLE users;--"}]}
    assert ask("tools/call", {"name": "echo"})["error"]["message"] == "Missing argument: text"


def test_not_found_is_a_tool_error_not_a_protocol_error(echo):
    out = ask("tools/call", {"name": "echo", "arguments": {"text": "hidden"}})
    assert out["result"] == {"content": [{"type": "text", "text": "Not found."}], "isError": True}


def test_fit_cuts_to_30kb(echo):
    small = mcp.fit({"items": [{"a": 1}]})
    assert small == '{"items":[{"a":1}]}'
    rows = [{"n": i, "title": "ș" * 200} for i in range(500)]
    text = mcp.fit({"server": "s", "items": rows})
    data = json.loads(text)
    assert len(text.encode("utf-8")) <= 30000 and data["truncated"] is True
    assert 0 < len(data["items"]) < 500 and data["items"] == rows[:len(data["items"])] and data["server"] == "s"
    one = json.loads(mcp.fit({"detail": "x" * 90000, "id": 4}))
    assert one == {"detail": "x" * 1000, "id": 4, "truncated": True}
    deep = json.loads(mcp.fit({"a": {"b": ["y" * 100] * 900}}))
    assert deep == {"truncated": True, "error": "Result too large."}
    out = ask("tools/call", {"name": "echo", "arguments": {"text": "z" * 300, "n": 5000}})
    body = out["result"]["content"][0]["text"]
    assert len(body.encode("utf-8")) <= 30000 and json.loads(body)["truncated"] is True and out["result"]["isError"] is False
