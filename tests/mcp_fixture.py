"""next6 plan 02: helpers of the MCP tests."""
import itertools
import json

from sentinel import apitokens
from tests.roles_fixture import user

_n = itertools.count(1)


def token_for(c, name, scopes=("read",)):
    """A live token of that user (a roles_fixture name); the rate limiter is reset."""
    apitokens._hits.clear()
    return apitokens.create(c, user(c, name)["id"], f"{name} mcp {next(_n)}", list(scopes), 90)[1]


def H(tok, **extra):
    return {"Authorization": f"Bearer {tok}", "Content-Type": "application/json", **extra}


def rpc(tc, tok, method, params=None, rid=1, headers=None):
    msg = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        msg["params"] = params
    return tc.post("/mcp", content=json.dumps(msg), headers=H(tok, **(headers or {})))


def call(tc, tok, name, args=None):
    """(is_error, data): the decoded JSON of a tool answer, or its error text."""
    apitokens._hits.clear()
    r = rpc(tc, tok, "tools/call", {"name": name, "arguments": args or {}})
    assert r.status_code == 200 and "error" not in r.json(), r.text
    res = r.json()["result"]
    text = res["content"][0]["text"]
    return res["isError"], (text if res["isError"] else json.loads(text))


STAFF_KEYS = {"owner", "pair", "updated_by", "notes"}      # S14: never in an answer to a non-staff user


def keys_of(data) -> set:
    """Every dict key anywhere inside a decoded answer."""
    if isinstance(data, dict):
        return set(data) | {k for v in data.values() for k in keys_of(v)}
    if isinstance(data, list):
        return {k for v in data for k in keys_of(v)}
    return set()
