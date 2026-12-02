# tests/test_readkinds.py
import json
import pytest
from sentinel import readkinds, reads


def res(data):
    return json.loads(readkinds.tail_result(None, None, None, None, data))


@pytest.mark.parametrize("params", [{"container": "../x", "lines": 10}, {"container": "-rm", "lines": 10},
                                    {"container": "a b", "lines": 10}, {"container": "ok", "lines": 0},
                                    {"container": "ok", "lines": 1001}, {"container": "ok", "lines": "100"},
                                    {"container": "ok", "lines": True}, {"container": "x" * 129, "lines": 5}])
def test_tail_validate_refuses(params):
    with pytest.raises(ValueError):
        readkinds.validate_tail(None, None, params)


def test_tail_registered_and_params():
    reads._load()
    assert reads.KINDS["tail"].perm == "logs" and reads.KINDS["tail"].ttl == 120
    assert readkinds.tail_params("shop-php", 200) == {"container": "shop-php", "lines": 200}


def test_tail_result_cleans():
    out = res({"driver": "json-file", "truncated": False, "lines": [
        {"t": "2026-11-27T12:00:00Z", "s": "o", "m": "GET /?token=abc123 200"},
        {"t": "2026-11-27T12:00:01Z", "s": "e", "m": "Authorization: Bearer xyz"},
        {"t": "2026-11-27T12:00:02Z", "s": "e", "m": "x\x1b[31m" + "y" * 5000}]})
    assert out["hidden"] == 1 and len(out["lines"]) == 2
    assert "abc123" not in out["lines"][0]["m"] and out["lines"][1]["s"] == "e"
    assert len(out["lines"][1]["m"]) == 2000 and "\x1b" not in out["lines"][1]["m"]


@pytest.mark.parametrize("data", [{}, {"driver": "x", "lines": "a", "truncated": False},
                                  {"driver": "x", "truncated": False, "lines": [{"t": "", "s": "x", "m": ""}]},
                                  {"driver": "x", "truncated": False, "lines": [{"t": "", "s": "o"}]},
                                  {"driver": "x", "truncated": False, "lines": [{"t": "", "s": "o", "m": 5}]},
                                  {"driver": "x" * 33, "truncated": False, "lines": []},
                                  {"driver": "x", "truncated": "no", "lines": []},
                                  {"driver": "x", "truncated": False,
                                   "lines": [{"t": "", "s": "o", "m": ""}] * 1001}])
def test_tail_result_hostile(data):
    with pytest.raises(ValueError):
        readkinds.tail_result(None, None, None, None, data)


from sentinel import servers
from tests.roles_fixture import as_user, roles_app, user


def test_collect_validate_and_result():
    assert readkinds.validate_collect(None, None, {"kind": "audit"}) == {"kind": "audit"}
    for bad in ({"kind": "rm"}, {}, {"kind": "audit", "x": 1}):
        with pytest.raises(ValueError):
            readkinds.validate_collect(None, None, bad)
    assert json.loads(readkinds.collect_result(None, None, None, None, {"started": True})) == {"started": True}
    with pytest.raises(ValueError):
        readkinds.collect_result(None, None, None, None, {"started": "yes"})


def test_collect_button_roles_and_gap(tmp_path):
    app, s, c = roles_app(tmp_path)
    servers.record_status(c, servers.get(c, 1), status={"commands": ["reads"], "reads": ["collect"]})
    own, dd = as_user(app, "own"), as_user(app, "dd")
    page = own.get("/s/redwood-staging/host").text
    assert 'data-test="collect-audit"' in page and 'data-test="collect-audit"' not in dd.get("/s/redwood-staging/host").text
    tok = page.split('name="csrf" value="')[1].split('"')[0]
    form = {"csrf": tok, "server_id": 1, "kind": "audit"}
    assert own.post("/collect", data=form, follow_redirects=False).status_code == 303
    assert [tuple(r) for r in c.execute("SELECT kind, params FROM reads")] == [("collect", '{"kind":"audit"}')]
    dtok = dd.get("/s/redwood-staging/host").text.split('name="csrf" value="')[1].split('"')[0]
    assert dd.post("/collect", data=dict(form, csrf=dtok), follow_redirects=False).status_code == 403


def test_collect_plain_user_label(tmp_path):
    app, s, c = roles_app(tmp_path)
    servers.record_status(c, servers.get(c, 1), status={"commands": ["reads"], "reads": ["collect"], "mode": "user"})
    page = as_user(app, "own").get("/s/redwood-staging/host").text
    assert 'data-test="collect-wait"' in page and "answers within 5 minutes" in page
    assert readkinds.wait_label(servers.get(c, 2)) == ""                 # root / 1.9 probe: no label


def test_collect_hidden_for_19_probe(tmp_path):
    app, s, c = roles_app(tmp_path)
    assert 'data-test="collect-audit"' not in as_user(app, "own").get("/s/redwood-staging/host").text
