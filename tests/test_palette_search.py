"""Ctrl-K palette search (routes/search.py): every section scoped per role; an external client never
sees other servers, other clients' projects or other people's names."""
from types import SimpleNamespace

from sentinel import access, insights
from sentinel.routes.search import search
from tests.roles_fixture import A_CVE, B_CVE, H_CVE, M_CVE, as_user, make_client, make_roles_db, roles_app, user

IP = "203.0.113.9"


def run(c, name, q, on=""):
    r = search(c, user(c, name), q, on)
    return {(e["kind"], e["title"]) for e in r["jump"] + r["data"]}, r


def titles(found, kind):
    return {t for k, t in found if k == kind}


def alert(c):
    c.execute("INSERT INTO cs_alerts(uuid, ip, server_id) VALUES('u1', ?, 1)", (IP,))
    c.commit()


def test_owner_sees_everything(tmp_path):
    _, c = make_roles_db(tmp_path)
    alert(c)
    f, _ = run(c, "own", "CVE-2099")
    assert titles(f, "cve") == {A_CVE, B_CVE, H_CVE, M_CVE}
    assert titles(run(c, "own", "pkg-")[0], "package") == {"pkg-a", "pkg-b", "pkg-h", "pkg-m"}
    assert "gamma" in titles(run(c, "own", "gam")[0], "project")
    assert "vv" in titles(run(c, "own", "vv")[0], "person")
    assert titles(run(c, "own", "198.51.100.1")[0], "ip") == {"198.51.100.1"}    # the owner: any IP
    assert "Users" in titles(run(c, "own", "users")[0], "page")


def test_manager_people_of_his_server_only(tmp_path):
    _, c = make_roles_db(tmp_path)
    f, _ = run(c, "mm", "CVE-2099")
    assert titles(f, "cve") == {A_CVE, B_CVE, H_CVE}
    assert "vv" in titles(run(c, "mm", "vv")[0], "person") and "vh" in titles(run(c, "mm", "vh")[0], "person")
    assert not titles(run(c, "mm", "own")[0], "person")
    assert "out" not in titles(run(c, "mm", "out")[0], "person")      # a member of meridian only
    assert not titles(run(c, "mm", "MERIDIAN")[0], "server")


def test_developer_no_people_no_other_server(tmp_path):
    _, c = make_roles_db(tmp_path)
    alert(c)
    f, r = run(c, "dd", "CVE-2099", on="redwood-staging")
    assert titles(f, "cve") == {A_CVE, B_CVE, H_CVE}
    assert all(e["url"].startswith("/s/redwood-staging/vuln/") for e in r["data"])
    assert not titles(run(c, "dd", "vv")[0], "person")
    assert titles(run(c, "dd", IP)[0], "ip") == {IP}                 # host_view on the server with alerts
    assert not titles(run(c, "dd", "198.51.100.1")[0], "ip")          # no alerts: nothing to say
    assert not titles(run(c, "dd", "gamma")[0], "project")


def test_viewer_only_his_projects(tmp_path):
    _, c = make_roles_db(tmp_path)
    alert(c)
    assert titles(run(c, "vv", "CVE-2099")[0], "cve") == {A_CVE}
    assert titles(run(c, "vv", "pkg-")[0], "package") == {"pkg-a"}
    assert titles(run(c, "vv", "a")[0] | run(c, "vv", "beta")[0], "project") <= {"alpha"}
    assert "alpha" in titles(run(c, "vv", "alpha")[0], "project")
    assert not titles(run(c, "vv", IP)[0], "ip")                     # no host_view
    assert titles(run(c, "vh", IP)[0], "ip") == {IP}                 # viewer with "server": host_view
    assert not titles(run(c, "vv", "users")[0], "page")
    assert not titles(run(c, "vv", "mm")[0], "person")


def test_external_client_sees_only_his_server(tmp_path):
    _, c = make_roles_db(tmp_path)
    alert(c)
    make_client(c)
    access.set_member(c, user(c, "out")["id"], 2, "manager", "test")    # even as manager of his own server
    c.commit()
    assert titles(run(c, "out", "CVE-2099")[0], "cve") == {M_CVE}
    assert titles(run(c, "out", "pkg-")[0], "package") == {"pkg-m"}
    assert not titles(run(c, "out", "staging")[0], "server")
    assert not (titles(run(c, "out", "alpha")[0], "project") | titles(run(c, "out", "beta")[0], "project"))
    for q in ("own", "mm", "vv", "out", "redwood"):
        assert not titles(run(c, "out", q)[0], "person")
    assert not titles(run(c, "out", IP)[0], "ip")


def test_short_query_and_endpoint(tmp_path):
    app, _, c = roles_app(tmp_path)
    assert search(c, user(c, "own"), "C") == {"jump": [], "data": []}
    tc = as_user(app, "vv")
    r = tc.get("/search.json", params={"q": "CVE-2099", "on": "redwood-staging"})
    assert r.status_code == 200 and "no-store" in r.headers.get("cache-control", "")
    body = r.json()
    assert [e["title"] for e in body["data"] if e["kind"] == "cve"] == [A_CVE]
    assert set(body["data"][0]) == {"kind", "title", "sub", "url"}


def _kind(res, kind):
    return [e for e in res["jump"] + res["data"] if e["kind"] == kind]


def test_palette_container_and_image(tmp_path):
    _, c = make_roles_db(tmp_path)
    res = search(c, user(c, "own"), "alpha-p", "redwood-staging")
    assert _kind(res, "container")[0]["url"] == "/s/redwood-staging/project/alpha/container/alpha-php"   # #60
    assert _kind(res, "image")[0]["url"] == "/software?q=alpha-php&on=redwood-staging"
    assert not _kind(search(c, user(c, "vv"), "beta-p", "redwood-staging"), "container")         # scope


def test_palette_domain(tmp_path, monkeypatch):
    _, c = make_roles_db(tmp_path)
    area = {"key": "alpha", "name": "alpha", "containers": [], "vhosts": ["shop.example.ro"], "tids": []}
    fake = SimpleNamespace(areas=[area], restrict=lambda scope: fake)
    monkeypatch.setattr(insights, "snapshot", lambda conn, sid: fake)
    res = search(c, user(c, "own"), "shop.ex", "redwood-staging")
    assert _kind(res, "domain")[0]["url"] == "/s/redwood-staging/project/alpha/sites"            # no exposure row


def test_palette_sshkey_needs_host_view(tmp_path):
    _, c = make_roles_db(tmp_path)
    c.execute("INSERT INTO ssh_keys(server_id, fingerprint, user, comment) VALUES(1, 'SHA256:zzkey+1/q', 'deploy', 'ci')")
    res = search(c, user(c, "own"), "zzkey", "redwood-staging")
    assert _kind(res, "sshkey")[0]["url"] == "/s/redwood-staging/access/key?fp=SHA256%3Azzkey%2B1%2Fq"   # #60
    assert not _kind(search(c, user(c, "vv"), "zzkey", "redwood-staging"), "sshkey")   # no host_view


def test_palette_package_ip_cve_stay_on_the_server(tmp_path):
    _, c = make_roles_db(tmp_path)
    own = user(c, "own")
    assert _kind(search(c, own, "pkg-a", "redwood-staging"), "package")[0]["url"] == \
        "/s/redwood-staging/update?pkg=pkg-a"                                                     # #59
    assert _kind(search(c, own, "pkg-a"), "package")[0]["url"] == "/software?q=pkg-a"
    assert _kind(search(c, own, M_CVE, "meridian"), "cve")[0]["url"] == f"/s/meridian/vuln/{M_CVE}"      # #57 guard
    c.execute("INSERT INTO cs_alerts(uuid, ip, server_id) VALUES('u2', ?, 2)", (IP,))
    alert(c)
    assert _kind(search(c, own, IP, "meridian"), "ip")[0]["url"] == f"/s/meridian/ip/{IP}"             # #58
