"""Sentinel side of probe 1.8: new areas (javascript, integrity), iframe hosts graded like script hosts, web file
hashes ("seen on N servers"), hash-bound "mark clean" and known-bad hashes confirmed from a sample."""
from __future__ import annotations

from sentinel import indicators, servers
from tests.roles_fixture import as_user
from tests.test_indicators_ingest import AREAS_MAP, env, events, finding, payload  # noqa: F401
from tests.test_indicators_ui import ALPHA, BETA, PAGE, SAMPLE_SHA, app, iid, section  # noqa: F401
from tests.test_sentinel import csrf

SHELL = "c" * 64


def test_new_areas_stored_and_named(env):
    s, c, srv = env
    js = finding(path="/var/www/docker/alpha/pub/media/x.js", rule="js-card-exfil", area="javascript")
    integ = finding(path="/etc/pam.d/sshd", rule="pam-exec", area="integrity", detail="ATT&CK T1556.003")
    indicators.ingest(c, srv, payload([js, integ]), AREAS_MAP)
    rows = {r["rule"]: r for r in indicators.open_for(c, srv["id"])}
    assert set(rows) == {"js-card-exfil", "pam-exec"} and rows["js-card-exfil"]["scope"] == "alpha"
    assert {"javascript", "integrity"} <= set(indicators.STORED_AREAS)
    names = {a["area"]: a["name"] for a in indicators.view(c, s, srv)["areas"]}
    assert names["javascript"] == "JavaScript files (skimmers)"
    assert names["integrity"] == "Package files and hidden persistence"
    # gone, then back: a stored area reopens with an event
    indicators.ingest(c, srv, payload([integ]), AREAS_MAP)
    n = len(events(c, srv["id"]))
    indicators.ingest(c, srv, payload([js, integ]), AREAS_MAP)
    assert len(events(c, srv["id"])) == n + 1 and "Back after it was gone" in events(c, srv["id"])[-1]["detail"]


def test_iframe_host_graded_by_the_server_list(env):
    s, c, srv = env
    f = dict(finding(path="db:shop:cms_block:7:footer iframe evil.example", rule="db-external-iframe",
                     area="magento_db"), host="evil.example")
    indicators.ingest(c, srv, payload([f]), AREAS_MAP)
    row = indicators.open_for(c, srv["id"])[0]
    assert row["host"] == "evil.example"
    indicators.set_script_hosts(c, srv, ["evil.example"], "own", None)
    assert indicators.open_for(c, srv["id"]) == []
    other = dict(finding(rule="eval-decode"), host="evil.example")       # host kept only for the host rules
    assert indicators._clean_finding(other)["host"] is None


def hashes_payload(rows, findings=()):
    p = payload(findings)
    p["hashes"] = [{"path": path, "sha256": sha, "size": 10} for path, sha in rows]
    return p


def second_server(c):
    sid, _ = servers.add(c, "other", "Other", "192.0.2.11", 22)
    return servers.get(c, sid)


def test_hashes_stored_and_seen_on_servers(env):
    s, c, srv = env
    other = second_server(c)
    indicators.ingest(c, srv, hashes_payload([("/var/www/a/pub/x.php", SHELL), ("/var/www/a/b.js", "d" * 64),
                                              ("bad", "not-a-sha")]), AREAS_MAP)
    indicators.ingest(c, other, hashes_payload([("/srv/www/y.php", SHELL)]), [])
    rows = {r["path"]: r for r in indicators.hash_rows(c, srv["id"])}
    assert set(rows) == {"/var/www/a/pub/x.php", "/var/www/a/b.js"}
    assert rows["/var/www/a/pub/x.php"]["seen_on"] == 2 and rows["/var/www/a/b.js"]["seen_on"] == 1
    # the page row of a finding on that content says so too
    indicators.ingest(c, srv, payload([finding(path="/var/www/a/pub/x.php", sha=SHELL)]), AREAS_MAP)
    v = indicators.view(c, s, srv)
    assert v["rows"][0]["seen_on"] == 2 and len(v["hashes"]) == 2


def test_mark_clean_is_bound_to_the_content(env):
    s, c, srv = env
    f = finding(sha=SHELL)
    indicators.ingest(c, srv, payload([f]), AREAS_MAP)
    assert indicators.set_verdict(c, srv, SHELL, "clean", "mm", "192.0.2.1") == 1
    assert indicators.open_for(c, srv["id"]) == []
    n = len(events(c, srv["id"]))
    indicators.ingest(c, srv, payload([]), AREAS_MAP)                     # gone ...
    indicators.ingest(c, srv, payload([f]), AREAS_MAP)                    # ... back with the same content: quiet
    assert indicators.open_for(c, srv["id"]) == [] and len(events(c, srv["id"])) == n
    changed = finding(sha="e" * 64)                                       # same file, other content: a finding
    indicators.ingest(c, srv, payload([changed]), AREAS_MAP)
    assert [r["sha256"] for r in indicators.open_for(c, srv["id"])] == ["e" * 64]
    assert len(events(c, srv["id"])) == n + 1
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'hash marked clean'").fetchone()[0] == 1


def test_clean_on_one_server_only(env):
    s, c, srv = env
    other = second_server(c)
    indicators.ingest(c, other, payload([finding(sha=SHELL)]), [])
    indicators.set_verdict(c, srv, SHELL, "clean", "mm", None)
    assert len(indicators.open_for(c, other["id"])) == 1


def test_bad_hash_flags_every_server_that_has_it(env):
    s, c, srv = env
    other = second_server(c)
    indicators.ingest(c, other, hashes_payload([("/srv/www/pub/media/y.php", SHELL)]), [])
    assert indicators.set_verdict(c, srv, SHELL, "bad", "own", None, "eval-decode") == 1
    rows = indicators.open_for(c, other["id"])
    assert [(r["rule"], r["path"], r["severity"]) for r in rows] == [
        ("known-bad-hash", "/srv/www/pub/media/y.php", "critical")]          # confirmed: certain (batch 19 #4)
    assert "eval-decode" in rows[0]["detail"]
    assert (events(c, other["id"])[-1]["kind"], events(c, other["id"])[-1]["severity"]) == ("known-bad-hash", "critical")
    # a third server reporting the content later gets it at ingest
    third_id, _ = servers.add(c, "third", "Third", "192.0.2.12", 22)
    third = servers.get(c, third_id)
    out = indicators.ingest(c, third, hashes_payload([("/var/www/z/pub/q.php", SHELL)]), [])
    assert out["bad_hashes"] == 1 and indicators.open_for(c, third_id)[0]["rule"] == "known-bad-hash"
    assert indicators.open_for(c, third_id)[0]["severity"] == "critical"
    # not closed by a later bundle that does not list it (hashes are sent on change only) ...
    indicators.ingest(c, third, payload([]), [])
    assert len(indicators.open_for(c, third_id)) == 1
    # ... but closed when the path has other content
    indicators.ingest(c, third, hashes_payload([("/var/www/z/pub/q.php", "f" * 64)]), [])
    assert indicators.open_for(c, third_id) == []


def verdict(tc, i, value, server_id=1):
    data = {"csrf": csrf(tc.get(PAGE).text), "server_id": str(server_id), "verdict": value, "back": PAGE}
    return tc.post(f"/host/indicators/{i}/verdict", data=data, follow_redirects=False)


def test_verdict_routes_permissions(app):
    a, s, c = app
    own, mm = as_user(a, "own"), as_user(a, "mm")
    assert verdict(as_user(a, "dd"), iid(c, ALPHA), "clean").status_code == 403
    assert verdict(mm, iid(c, BETA), "bad").status_code == 403                      # owner only
    assert verdict(own, iid(c, ALPHA), "bad").status_code == 400                    # no sample
    assert verdict(own, iid(c, ALPHA), "evil").status_code == 400
    r = verdict(mm, iid(c, ALPHA), "clean")
    assert r.status_code == 303
    assert [x["path"] for x in indicators.open_for(c, 1)] == [BETA]
    assert indicators.get(c, 1, iid(c, ALPHA))["ack_by"] == indicators.CLEAN_BY
    assert verdict(own, iid(c, BETA), "bad").status_code == 303
    assert c.execute("SELECT verdict FROM hash_verdicts WHERE sha256 = ?", ("b" * 64,)).fetchone()[0] == "bad"


def test_verdict_buttons_on_the_page(app):
    a, s, c = app
    own = section(as_user(a, "own").get(PAGE).text)
    assert "Mark content clean" in own and "Confirm malicious" in own
    mm = section(as_user(a, "mm").get(PAGE).text)
    assert "Mark content clean" in mm and "Confirm malicious" not in mm


def test_certain_18_rules_critical_heuristics_stay_high(env):
    """Batch 19 #4: the certain probe 1.8 rules are raised to critical on import; the "looks like" ones stay high."""
    s, c, srv = env
    certain = [("js-card-exfil", "javascript"), ("js-checkout-gate-exfil", "javascript"),
               ("db-card-exfil", "magento_db"), ("db-checkout-gate-exfil", "magento_db"),
               ("process-socket-shell", "processes"), ("process-miner", "processes")]
    heuristic = [("js-encoded-checkout", "javascript"), ("js-websocket-atob", "javascript"),
                 ("js-eval-decode", "javascript"), ("js-fromcharcode-long", "javascript"),
                 ("db-websocket-atob", "magento_db"), ("process-web-spawn", "processes"),
                 ("process-deleted-library", "processes"), ("eval-decode", "webroot")]
    fs = [finding(path=f"/var/www/docker/alpha/pub/media/{rule}.js", rule=rule, area=area) for rule, area in
          certain + heuristic]
    indicators.ingest(c, srv, payload(fs), AREAS_MAP)
    got = {r["rule"]: r["severity"] for r in indicators.open_for(c, srv["id"])}
    assert {r: got[r] for r, _ in certain} == {r: "critical" for r, _ in certain}
    assert {r: got[r] for r, _ in heuristic} == {r: "high" for r, _ in heuristic}
    ev = {e["kind"]: e["severity"] for e in events(c, srv["id"])}
    assert ev["process-miner"] == "critical" and ev["js-eval-decode"] == "high"
