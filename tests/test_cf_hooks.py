"""Cloudflare plan Task 13: POST /hooks/cloudflare/<id>."""
import json

import pytest
from fastapi.testclient import TestClient

from sentinel import cfhooks, cloudflare, exposure, hostaudit
from tests.cf_fake import ACC, KEY, TOKEN, Z1, standard
from tests.roles_fixture import as_user, roles_app

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
DDOS = {"name": "HTTP DDoS Attack Alert", "text": "We detected a DDoS attack on alpha.example.com",
        "data": {"attack_id": "x1", "target_hostname": "alpha.example.com", "zone_name": "example.com",
                 "requests_per_second": 12000},
        "ts": 1764590400, "account_id": ACC, "alert_type": "advanced_ddos_attack_l7_alert",
        "alert_correlation_id": "corr-1", "alert_event": "ALERT_STATE_EVENT_START"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES1) if sid == 1 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1) if srv["id"] == 1 else [])
    cfhooks.SEEN.clear()
    cfhooks.FAILED.clear()
    cfhooks.REFUSED_AT.clear()
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key=KEY)
    cid = cloudflare.add(c, s, name="Redwood", account_id=ACC, token=TOKEN, by="own", transport=standard().transport)
    secret = cloudflare.new_hook_secret(c, cid)
    c.commit()
    hook = c.execute("SELECT hook_id FROM cf_conns").fetchone()[0]
    return TestClient(a), c, f"/hooks/cloudflare/{hook}", secret


def post(tc, url, secret, body, **headers):
    raw = body if isinstance(body, (bytes, str)) else json.dumps(body)
    return tc.post(url, content=raw, headers={"cf-webhook-auth": secret, "content-type": "application/json",
                                              **headers})


def events(c):
    return c.execute("SELECT * FROM events WHERE kind = 'cf_alert' ORDER BY id").fetchall()


def test_ddos_alert_becomes_a_scoped_event_once(env):
    tc, c, url, secret = env
    assert post(tc, url, secret, DDOS).status_code == 204
    assert post(tc, url, secret, DDOS).status_code == 204              # Cloudflare retried: no second event
    ev = c.execute("SELECT * FROM events WHERE kind = 'cf_alert'").fetchall()
    assert len(ev) == 1 and ev[0]["severity"] == "high" and ev[0]["scope"] == "alpha" and ev[0]["server_id"] == 1
    assert "alpha.example.com" in ev[0]["title"] and ev[0]["ref"].endswith("/site/alpha.example.com")
    end = {**DDOS, "alert_event": "ALERT_STATE_EVENT_END"}
    post(tc, url, secret, end)
    assert c.execute("SELECT severity, title FROM events WHERE kind = 'cf_alert' ORDER BY id DESC").fetchone()[0] == "low"
    assert c.execute("SELECT title FROM events WHERE kind = 'cf_alert' ORDER BY id DESC").fetchone()[0].endswith(" — ended")
    assert c.execute("SELECT COUNT(*), MIN(mapped) FROM cf_hooks").fetchone()[:] == (2, 1)


def test_test_message_is_stored_without_event(env):
    tc, c, url, secret = env
    assert post(tc, url, secret, {"text": "Hello World! This is a test message"}).status_code == 204
    assert c.execute("SELECT alert_type FROM cf_hooks").fetchone()[0] == "test"
    assert c.execute("SELECT COUNT(*) FROM events WHERE kind = 'cf_alert'").fetchone()[0] == 0


def test_rejects_bad_secret_big_body_and_bad_json(env):
    tc, c, url, secret = env
    assert post(tc, url, "wrong", DDOS).status_code == 401
    assert tc.post(url, content=json.dumps(DDOS)).status_code == 401
    assert post(tc, url[:-1] + ("0" if url[-1] != "0" else "1"), secret, DDOS).status_code == 404
    assert post(tc, "/hooks/cloudflare/nothex", secret, DDOS).status_code == 404
    assert post(tc, url, secret, b"{" + b" " * 70000 + b"}").status_code == 413
    assert post(tc, url, secret, "not json").status_code == 400
    assert post(tc, url, secret, "[1, 2]").status_code == 400
    assert post(tc, url, secret, {**DDOS, "data": "x"}).status_code == 400
    assert tc.post("/s/redwood-staging" + url, content=json.dumps(DDOS),
                   headers={"cf-webhook-auth": secret}).status_code == 404
    assert c.execute("SELECT COUNT(*) FROM events WHERE kind = 'cf_alert'").fetchone()[0] == 0
    audits = [r[0] for r in c.execute("SELECT detail FROM audit WHERE action = 'cloudflare webhook refused'")]
    assert len(audits) == 1 and secret not in " ".join(audits)


def test_rate_limit(env, monkeypatch):
    tc, c, url, secret = env
    monkeypatch.setattr(cfhooks, "RATE", 3)
    codes = [post(tc, url, secret, {"text": f"t{i}"}).status_code for i in range(5)]
    assert codes == [204, 204, 204, 429, 429]


def test_refused_requests_cannot_block_real_deliveries(env, monkeypatch):
    tc, c, url, secret = env
    monkeypatch.setattr(cfhooks, "RATE", 3)
    codes = [post(tc, url, "wrong", DDOS).status_code for _ in range(5)]
    assert codes == [401, 401, 401, 429, 429]                      # someone with only the URL is throttled...
    assert post(tc, url, secret, DDOS).status_code == 204          # ...but Cloudflare's delivery still lands
    assert len(events(c)) == 1


def test_alert_without_type_is_not_a_test_message(env):
    tc, c, url, secret = env
    body = {k: v for k, v in DDOS.items() if k != "alert_type"}
    assert post(tc, url, secret, body).status_code == 204
    ev = events(c)
    assert len(ev) == 1 and ev[0]["title"].startswith("Cloudflare: HTTP DDoS Attack Alert on alpha.example.com")
    assert c.execute("SELECT alert_type FROM cf_hooks").fetchone()[0] == ""
    bare = {"alert_correlation_id": "only-corr", "text": "something happened"}
    assert post(tc, url, secret, bare).status_code == 204
    assert events(c)[-1]["title"] == "Cloudflare: alert" and len(events(c)) == 2
    assert post(tc, url, secret, {"text": "Hello World!", "data": {}}).status_code == 204
    assert len(events(c)) == 2 and c.execute("SELECT alert_type FROM cf_hooks ORDER BY id DESC").fetchone()[0] == "test"


def test_email_crossing_the_cut_never_reaches_an_event(env):
    tc, c, url, secret = env
    for i, cut in enumerate((500, 495, 490, 485)):            # the address straddles the 500-char cut
        text = "x" * (cut - 10) + " alix.kent@redwood.test and more"
        name = "N" * (120 - 6 - i) + " a.b@redwood.test"
        post(tc, url, secret, {**DDOS, "alert_correlation_id": f"cut-{i}", "text": text, "name": name})
    ev = events(c)
    assert len(ev) == 4
    for e in ev:
        for leak in ("@", "alix", "kent", "redwood", "a.b"):
            assert leak not in e["detail"] and leak not in e["title"], (leak, e["detail"][-40:], e["title"])
    assert all(len(e["detail"]) <= 500 for e in ev)


def test_unmapped_target_goes_to_staff_of_the_account_servers(env):
    tc, c, url, secret = env
    body = {**DDOS, "alert_correlation_id": "corr-2",
            "data": {"target_hostname": "shop.unknown.example", "zone_name": "unknown.example"}}
    post(tc, url, secret, body)
    ev = c.execute("SELECT scope, server_id FROM events WHERE kind = 'cf_alert'").fetchall()
    assert [tuple(r) for r in ev] == [("server", 1)]


# ---------------------------------------------------------------- lead ruling F13 and the spec R10 details

def test_other_account_or_bad_ts_refused(env):
    tc, c, url, secret = env
    assert post(tc, url, secret, {**DDOS, "account_id": "b" * 32}).status_code == 400
    assert post(tc, url, secret, {**DDOS, "account_id": 7}).status_code == 400
    assert post(tc, url, secret, {**DDOS, "ts": "1764590400"}).status_code == 400
    assert post(tc, url, secret, {**DDOS, "ts": True}).status_code == 400
    assert post(tc, url, secret, {**DDOS, "ts": 1.5}).status_code == 400
    assert post(tc, url, secret, '{"ts": NaN}').status_code == 400
    assert post(tc, url, secret, "[" * 5000 + "]" * 5000).status_code == 400           # too deep: no 500
    assert post(tc, url, secret, b"\xff\xfe{}").status_code == 400
    assert c.execute("SELECT COUNT(*) FROM cf_hooks").fetchone()[0] == 0
    assert post(tc, url, secret, {**DDOS, "account_id": ACC.upper()}).status_code == 204


def test_streamed_body_over_the_cap_is_413(env):
    tc, c, url, secret = env

    def chunks():
        for _ in range(20):
            yield b" " * 8192
    r = tc.post(url, content=chunks(), headers={"cf-webhook-auth": secret})
    assert r.status_code == 413 and r.content == b""
    assert c.execute("SELECT COUNT(*) FROM cf_hooks").fetchone()[0] == 0


def test_no_secret_or_disabled_connection_is_404(env):
    tc, c, url, secret = env
    c.execute("UPDATE cf_conns SET enabled = 0")
    c.commit()
    assert post(tc, url, secret, DDOS).status_code == 404
    c.execute("UPDATE cf_conns SET enabled = 1, hook_hash = NULL")
    c.commit()
    assert post(tc, url, secret, DDOS).status_code == 404
    assert post(tc, url, "", DDOS).status_code == 404


def test_refusals_audited_once_a_minute(env, monkeypatch):
    tc, c, url, secret = env
    clock = [1000.0]
    monkeypatch.setattr(cfhooks, "_clock", lambda: clock[0])
    for _ in range(3):
        assert post(tc, url, "wrong", DDOS).status_code == 401
    clock[0] += 61
    assert post(tc, url, "wrong", DDOS).status_code == 401
    rows = c.execute("SELECT username, ip, detail FROM audit WHERE action = 'cloudflare webhook refused'").fetchall()
    assert len(rows) == 2 and rows[0]["username"] is None and rows[0]["detail"] == "#1" and rows[0]["ip"]


def test_answers_never_echo_the_input(env):
    tc, c, url, secret = env
    marker = "<script>zz-echo</script>"
    for body in ({**DDOS, "name": marker}, marker, {**DDOS, "data": marker}):
        r = post(tc, url, secret, body)
        assert r.content == b"" and r.status_code in (204, 400)
    assert post(tc, url, marker, DDOS).content == b""


def test_targets_from_zone_tag_and_hostname_string(env):
    tc, c, url, secret = env
    post(tc, url, secret, {**DDOS, "alert_correlation_id": "c-host", "alert_type": "universal_ssl_event_type",
                           "data": {"hostnames": "beta.example.com, x.example.com", "zone_name": "example.com"}})
    assert [(r["scope"], r["severity"]) for r in events(c)] == [("beta", "medium")]
    post(tc, url, secret, {**DDOS, "alert_correlation_id": "c-zone", "alert_type": "some_other_alert",
                           "data": {"zone_tag": Z1}})
    last = events(c)[1:]
    assert sorted(r["scope"] for r in last) == ["alpha", "beta", "server"]
    assert {r["severity"] for r in last} == {"low"}
    assert {r["ref"] for r in last} == {"/site/alpha.example.com", "/site/beta.example.com", "/site/host.example.com"}


def test_no_server_at_all_stays_on_the_admin_page(env, monkeypatch):
    tc, c, url, secret = env
    c.execute("DELETE FROM cf_sites")
    c.commit()
    assert post(tc, url, secret, DDOS).status_code == 204
    assert c.execute("SELECT mapped, target, zone FROM cf_hooks").fetchone()[:] == (0, "alpha.example.com",
                                                                                   "example.com")
    assert events(c) == []


def test_strings_cut_cleaned_and_emails_kept_out_of_events(env):
    tc, c, url, secret = env
    body = {**DDOS, "name": "N" * 300 + "\x1b[31m", "text": "Account alix.kent@redwood.test's Account\x00 " + "t" * 900,
            "alert_correlation_id": "c" * 200, "alert_type": "advanced_ddos_" + "a" * 200}
    assert post(tc, url, secret, body).status_code == 204
    h = c.execute("SELECT * FROM cf_hooks").fetchone()
    assert len(h["name"]) == 120 and len(h["text"]) == 500 and len(h["correlation"]) == 80
    assert len(h["alert_type"]) == 80 and "\x00" not in h["text"] and "\x1b" not in h["name"]
    ev = events(c)[0]
    assert "redwood.test" not in ev["detail"] + ev["title"] and "@" not in ev["detail"]
    assert "\x00" not in ev["detail"]


def test_raw_body_never_logged(env, caplog):
    tc, c, url, secret = env
    with caplog.at_level("DEBUG"):
        post(tc, url, secret, {**DDOS, "text": "zz-unique-body-marker"})
        post(tc, url, "wrong", {**DDOS, "text": "zz-unique-body-marker"})
    assert "zz-unique-body-marker" not in caplog.text and secret not in caplog.text


def test_admin_page_lists_last_webhooks(env):
    tc, c, url, secret = env
    for i in range(12):
        post(tc, url, secret, {**DDOS, "name": f"Alert {i:02d}", "alert_correlation_id": f"k{i}"})
    page = as_user(tc.app, "own").get("/admin/cloudflare/1")
    assert page.status_code == 200 and 'id="hooks"' in page.text
    assert "Alert 11" in page.text and "Alert 02" in page.text and "Alert 01" not in page.text
    assert secret not in page.text


def test_switch_off_answers_404_and_stores_nothing(tmp_path, monkeypatch):
    """Final batch (cc), ruling F33: with SENTINEL_CLOUDFLARE off the endpoint is as if the hook did not exist."""
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES1) if sid == 1 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1) if srv["id"] == 1 else [])
    cfhooks.SEEN.clear()
    cfhooks.FAILED.clear()
    cfhooks.REFUSED_AT.clear()
    a, s, c = roles_app(tmp_path, cloudflare=False, secrets_key=KEY)
    cid = cloudflare.add(c, s, name="Redwood", account_id=ACC, token=TOKEN, by="own", transport=standard().transport)
    secret = cloudflare.new_hook_secret(c, cid)
    c.commit()
    url = f"/hooks/cloudflare/{c.execute('SELECT hook_id FROM cf_conns').fetchone()[0]}"
    tc = TestClient(a)
    assert post(tc, url, secret, DDOS).status_code == 404
    assert post(tc, url, "wrong", DDOS).status_code == 404
    assert c.execute("SELECT COUNT(*) FROM cf_hooks").fetchone()[0] == 0
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare webhook refused'").fetchone()[0] == 0
