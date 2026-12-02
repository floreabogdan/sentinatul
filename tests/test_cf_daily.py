"""Cloudflare plan Tasks 6–9: the daily round."""
import dataclasses
import json
import datetime as dt

import pytest

from sentinel import cloudflare, exposure, hostaudit
from tests.cf_fake import ACC, KEY, TOKEN, Z1, Z2, ok, standard, SETTINGS_GOOD
from tests.roles_fixture import make_roles_db

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
SITES2 = {"gamma.example.com": "gamma"}
NOW = dt.datetime(2026, 12, 1, 5, 0, tzinfo=dt.timezone.utc)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope",
                        lambda conn, sid=1: dict(SITES1) if sid == 1 else dict(SITES2) if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1 if srv["id"] == 1 else SITES2))
    s, c = make_roles_db(tmp_path, cloudflare=True, secrets_key=KEY)
    return s, c


def connect(s, c, fake):
    cid = cloudflare.add(c, s, name="Redwood", account_id=ACC, token=TOKEN, by="own", transport=fake.transport)
    c.commit()
    return cid


def open_keys(c):
    return {(r["server_id"], r["site"], r["check_key"]) for r in c.execute(
        "SELECT server_id, site, check_key FROM exposure_findings WHERE resolved_at IS NULL")}


def test_good_zone_gives_only_dns_findings(env):
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    got = open_keys(c)
    assert (1, "host.example.com", "cf-dns-only") in got
    assert (1, "alpha.example.com", "cf-origin-leak") in got          # host + mail are DNS-only on its address
    assert (1, "beta.example.com", "cf-origin-leak") in got           # CNAME to alpha: same origin
    assert not any(k[2] == "cf-origin-leak" for k in got if k[1] == "gamma.example.com")
    assert not any(k[2].startswith(("cf-ssl", "cf-min-tls", "cf-always", "cf-security")) for k in got)
    leak = c.execute("SELECT detail FROM exposure_findings WHERE check_key = 'cf-origin-leak'"
                     " AND site = 'alpha.example.com'").fetchone()[0]
    assert "host.example.com" in leak and "mail.example.com" in leak
    row = c.execute("SELECT proxied, origin FROM cf_sites WHERE site = 'alpha.example.com'").fetchone()
    assert tuple(row) == (1, "203.0.113.10")


def test_bad_settings_name_the_setting_on_every_site_of_both_servers(env):
    s, c = env
    bad = {**SETTINGS_GOOD, "ssl": "flexible", "min_tls_version": "1.0", "always_use_https": "off",
           "security_level": "essentially_off"}
    fake = standard(settings=bad)
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    got = open_keys(c)
    for sid, site in ((1, "alpha.example.com"), (2, "gamma.example.com")):
        for key in ("cf-ssl-flexible", "cf-min-tls", "cf-always-https", "cf-security-level"):
            assert (sid, site, key) in got, (site, key)
    d = c.execute("SELECT detail, severity FROM exposure_findings WHERE check_key = 'cf-ssl-flexible'").fetchone()
    assert "SSL/TLS > Overview" in d[0] and d[1] == "high"
    ev = c.execute("SELECT title, scope, server_id FROM events WHERE kind = 'exposure_found'"
                   " AND title LIKE '%Flexible%'").fetchall()
    assert {r["server_id"] for r in ev} == {1, 2}                     # one grouped event per server and project


def test_findings_resolve_when_fixed_and_when_unmapped(env):
    s, c = env
    fake = standard(settings={**SETTINGS_GOOD, "ssl": "flexible"})
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    fake2 = standard()
    cloudflare.round_conn(c, s, cid, transport=fake2.transport, now=NOW)
    assert not any(k[2] == "cf-ssl-flexible" for k in open_keys(c))
    cloudflare.delete(c, cid)
    assert cloudflare.resolve_orphans(c) >= 1
    assert not any(k[2].startswith("cf-") for k in open_keys(c))


def test_expiring_or_bad_certificate(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/zones/{Z1}/ssl/certificate_packs", ok([
        {"id": "p", "status": "pending_validation", "hosts": ["example.com", "*.example.com"],
         "certificates": [{"expires_on": "2026-12-08T00:00:00Z"}]}]))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    sev = {r[0]: r[1] for r in c.execute("SELECT site, severity FROM exposure_findings WHERE check_key = 'cf-cert'")}
    assert sev.get("alpha.example.com") == "high"


def test_nightly_exposure_run_keeps_cf_findings(env):
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    before = open_keys(c)
    exposure.sync(c, {"id": 1}, [], set(SITES1), SITES1)               # a nightly run that found nothing
    assert {k for k in before if k[0] == 1} <= open_keys(c)
    fid = c.execute("SELECT id FROM exposure_findings WHERE check_key = 'cf-dns-only'").fetchone()[0]
    srv = dict(c.execute("SELECT * FROM servers WHERE id = 1").fetchone())
    result, text = exposure.recheck(c, s, srv, fid, "own")
    assert result == "" and "Cloudflare" in text


def test_one_failing_zone_does_not_end_the_round(env):
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    fake.on("GET", f"/zones/{Z1}/dns_records", (500, {"success": False, "errors": [{"code": 1, "message": "x"}]}))
    out = cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert out["failed"] == 1 and out["zones"] == 2
    assert "x" in c.execute("SELECT last_error FROM cf_conns").fetchone()[0]


# ---- beyond the plan's tests: lead ruling F9, live response shapes (2026-12-01)

def test_round_verifies_the_token_first_and_refreshes_its_expiry(env):
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    fake.on("GET", f"/accounts/{ACC}/tokens/verify", ok({"id": "t1", "status": "active"}))   # never expires (F19)
    fake.calls.clear()
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert fake.paths()[0] == f"/accounts/{ACC}/tokens/verify"
    assert c.execute("SELECT token_expires FROM cf_conns").fetchone()[0] is None
    fake.on("GET", f"/accounts/{ACC}/tokens/verify", ok({"id": "t1", "status": "expired"}))
    fake.calls.clear()
    out = cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert out["failed"] == 1 and fake.paths() == [f"/accounts/{ACC}/tokens/verify"]
    err = c.execute("SELECT last_error FROM cf_conns").fetchone()[0]
    assert "expired" in err and TOKEN not in err


def test_backup_and_replaced_certificate_packs_are_not_findings(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/zones/{Z1}/ssl/certificate_packs", ok([     # as Cloudflare lists a Universal SSL zone
        {"id": "p1", "status": "active", "hosts": ["example.com", "*.example.com"],
         "certificates": [{"expires_on": "2027-02-07T06:54:28.000000Z"}]},
        {"id": "p2", "status": "backup_issued", "backup": True, "hosts": ["example.com", "*.example.com"],
         "certificates": [{"expires_on": "2026-12-03T10:20:10.000000Z"}]},
        {"id": "p3", "status": "pending_deletion", "hosts": ["example.com", "*.example.com"],
         "certificates": [{"expires_on": "2026-12-02T00:00:00Z"}]}]))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert not any(k[2] == "cf-cert" for k in open_keys(c))
    assert c.execute("SELECT COUNT(*) FROM cf_certs WHERE zone_id = ?", (Z1,)).fetchone()[0] == 3
    fake.on("GET", f"/zones/{Z1}/ssl/certificate_packs", ok([
        {"id": "p1", "status": "active", "hosts": ["example.com", "*.example.com"],
         "certificates": [{"expires_on": "2026-12-08T00:00:00Z"}, {"expires_on": "2027-02-01T00:00:00Z"}]}]))
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    f = c.execute("SELECT title, severity FROM exposure_findings WHERE check_key = 'cf-cert'"
                  " AND site = 'alpha.example.com'").fetchone()
    assert tuple(f) == ("Cloudflare edge certificate expires in 6 days", "medium")


def test_zone_settings_do_not_land_on_dns_only_sites(env):
    s, c = env
    fake = standard(settings={**SETTINGS_GOOD, "ssl": "flexible"})
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    got = open_keys(c)
    assert (1, "alpha.example.com", "cf-ssl-flexible") in got
    assert (1, "host.example.com", "cf-ssl-flexible") not in got      # its traffic does not pass Cloudflare


def test_dns_only_cname_to_a_proxied_name_is_no_leak_but_a_wildcard_counts(env):
    s, c = env
    from tests.cf_fake import DNS1
    fake = standard()
    dns = [r for r in DNS1 if r["name"] not in ("host.example.com", "mail.example.com")] + [
        {"id": "r6", "name": "www.example.com", "type": "CNAME", "content": "alpha.example.com", "proxied": False},
        {"id": "r7", "name": "*.example.com", "type": "A", "content": "203.0.113.10", "proxied": True}]
    fake.on("GET", f"/zones/{Z1}/dns_records", ok(dns))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    got = open_keys(c)
    assert not any(k[2] == "cf-origin-leak" for k in got)             # www resolves to Cloudflare's addresses
    assert (1, "host.example.com", "cf-dns-only") not in got          # host has no record: the proxied wildcard
    row = c.execute("SELECT proxied, origin FROM cf_sites WHERE site = 'host.example.com'").fetchone()
    assert tuple(row) == (1, "203.0.113.10")


def test_deleting_a_connection_on_the_admin_page_closes_its_findings(tmp_path, monkeypatch):
    import pyotp

    from tests.roles_fixture import as_user, roles_app
    monkeypatch.setattr(hostaudit, "vhost_scope",
                        lambda conn, sid=1: dict(SITES1) if sid == 1 else dict(SITES2) if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1 if srv["id"] == 1 else SITES2))
    fake = standard()
    monkeypatch.setattr(cloudflare, "TRANSPORT", fake.transport)
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key=KEY)
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert any(k[2].startswith("cf-") for k in open_keys(c))
    tc = as_user(a, "own")
    c.execute("UPDATE users SET totp_last = 0")
    c.commit()
    csrf = tc.get("/admin/cloudflare").text.split('name="csrf" value="')[1].split('"')[0]
    r = tc.post(f"/admin/cloudflare/{cid}/delete", data={"csrf": csrf, "code": pyotp.TOTP(tc.secret).now()},
                follow_redirects=False)
    assert r.status_code == 303
    assert not any(k[2].startswith("cf-") for k in open_keys(c))
    assert c.execute("SELECT COUNT(*) FROM events WHERE kind = 'exposure_resolved'").fetchone()[0] >= 1


def test_hsts_needs_the_origins_last_headers_and_min_tls_yields_to_tls_legacy(env):
    s, c = env
    exposure.save_site(c, 1, "alpha.example.com", headers='{"server": "nginx"}')
    exposure.save_site(c, 2, "gamma.example.com", headers='{"strict-transport-security": "max-age=31536000"}')
    c.execute("INSERT INTO exposure_findings(server_id, site, check_key, severity, title, detail, evidence,"
              " first_seen, last_seen) VALUES(2, 'gamma.example.com', 'tls-legacy', 'medium', 't', 'd', '{}', 'x', 'x')")
    off = {"strict_transport_security": {"enabled": False, "max_age": 0}}
    fake = standard(settings={**SETTINGS_GOOD, "security_header": off, "min_tls_version": "1.1"})
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    got = open_keys(c)
    assert {k[1] for k in got if k[2] == "cf-hsts"} == {"alpha.example.com"}   # beta: never looked at; gamma: origin
    assert (1, "alpha.example.com", "cf-min-tls") in got
    assert (2, "gamma.example.com", "cf-min-tls") not in got                    # the tls-legacy finding says it
    ev = json.loads(c.execute("SELECT evidence FROM exposure_findings WHERE check_key = 'cf-min-tls'").fetchone()[0])
    assert ev == {"zone": "example.com", "setting": "min_tls_version", "value": "1.1"}


# ---- Task 7: Security Insights, audit log, token expiry

INSIGHTS = {"count": 3, "issues": [
    {"id": "i1", "issue_type": "always_use_https_not_enabled", "issue_class": "always_use_https_not_enabled",
     "severity": "Moderate", "subject": "alpha.example.com", "dismissed": False,
     "resolve_text": "Turn on Always Use HTTPS.", "timestamp": "2026-11-30T10:00:00Z"},
    {"id": "i2", "issue_type": "user_without_mfa", "severity": "Critical", "subject": "someone@example.com",
     "dismissed": False, "resolve_text": "Require 2FA.", "timestamp": "2026-11-30T10:00:00Z"},
    {"id": "i3", "issue_type": "exposed_infrastructure", "severity": "Low", "subject": "example.com",
     "dismissed": False, "resolve_text": "Check.", "timestamp": "2026-11-30T10:00:00Z"}]}
AUDIT = [{"id": "a1", "action": {"type": "update", "result": "success", "time": "2026-12-01T03:10:00Z"},
          "actor": {"type": "user", "email": "staff@client.example"},
          "resource": {"type": "zone_setting", "product": "ssl"}, "zone": {"id": Z1, "name": "example.com"}},
         {"id": "a2", "action": {"type": "create", "time": "2026-12-01T03:20:00Z"}, "actor": {"type": "token"},
          "resource": {"product": "dns_records"}, "zone": {"id": Z1, "name": "example.com"}}]


def test_insights_become_findings_or_stay_on_the_admin_page(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", ok(INSIGHTS))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    got = open_keys(c)
    assert (1, "alpha.example.com", "cf-insight-always_use_https_not_enabled") in got
    assert (2, "gamma.example.com", "cf-insight-exposed_infrastructure") in got      # zone-wide: every site
    assert not any("user_without_mfa" in k[2] for k in got)
    assert c.execute("SELECT COUNT(*) FROM cf_insights WHERE resolved_at IS NULL").fetchone()[0] == 3
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", ok({"count": 0, "issues": []}))
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert c.execute("SELECT COUNT(*) FROM cf_insights WHERE resolved_at IS NULL").fetchone()[0] == 0
    assert not any(k[2].startswith("cf-insight") for k in open_keys(c))


def test_insights_without_permission_do_not_fail_the_round(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", (403, {"success": False, "errors": [
        {"code": 10000, "message": "Authentication error"}]}))
    cid = connect(s, c, fake)
    out = cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert out["failed"] == 0
    assert "Security Insights" in (c.execute("SELECT last_error FROM cf_conns").fetchone()[0] or "")


def test_audit_log_becomes_grouped_events_without_emails(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/logs/audit", ok(AUDIT))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    ev = c.execute("SELECT * FROM events WHERE kind = 'cf_change'").fetchall()
    assert {(r["server_id"], r["scope"]) for r in ev} >= {(1, "alpha"), (2, "gamma")}
    assert all("2 changes" in r["title"] for r in ev)
    assert not any("staff@client.example" in (r["detail"] + r["title"]) for r in ev)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW + dt.timedelta(minutes=1))
    params = [x[2] for x in fake.calls if x[1].endswith("/logs/audit")]
    assert params[-1]["since"] > params[0]["since"]                  # the cursor moved


def test_token_expiry_warns_once_a_week(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/tokens/verify",
            ok({"id": "t1", "status": "active", "expires_on": "2026-12-20T00:00:00Z"}))
    cid = connect(s, c, fake)
    for days in (0, 1, 8):
        cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW + dt.timedelta(days=days))
    ev = c.execute("SELECT * FROM events WHERE kind = 'cf_token_expiring'").fetchall()
    assert len({r["ts"][:10] for r in ev}) == 2 and {r["scope"] for r in ev} == {"server"}


# ---- beyond the plan's tests: lead rulings F10, F19, F25; live response shapes (2026-12-01)

def test_insights_are_paged_and_keyed_by_issue_class(env):
    s, c = env
    fake = standard()
    issues = [{"id": f"x{n}", "issue_type": "configuration_suggestion", "issue_class": f"class_{n}",
               "severity": "Low", "subject": "This account", "resolve_text": "t"} for n in range(150)]
    issues[149].update(issue_type="insecure_configuration", issue_class="ssl_not_strict", subject="example.com",
                       severity="Critical")
    issues[148].update(issue_type="insecure_configuration", issue_class="always_use_https_not_enabled",
                       subject="alpha.example.com", severity="Moderate")

    def page(req, body):
        p = int(req.url.params.get("page", "1"))
        assert req.url.params["per_page"] == "100" and req.url.params["dismissed"] == "false"
        return {"success": True, "errors": [], "result": {"count": 150, "page": p, "per_page": 100,
                                                          "issues": issues[(p - 1) * 100:p * 100]}}
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", page)
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert len([x for x in fake.calls if x[1].endswith("/insights")]) == 2
    assert c.execute("SELECT COUNT(*) FROM cf_insights WHERE resolved_at IS NULL").fetchone()[0] == 150
    got = open_keys(c)          # two insights of one issue_type on one site stay two findings
    assert {(1, "alpha.example.com", "cf-insight-ssl_not_strict"),
            (1, "alpha.example.com", "cf-insight-always_use_https_not_enabled")} <= got
    sev = c.execute("SELECT severity FROM exposure_findings WHERE check_key = 'cf-insight-ssl_not_strict'"
                    " AND site = 'gamma.example.com'").fetchone()[0]
    assert sev == "high"
    assert c.execute("SELECT zone_id FROM cf_insights WHERE issue_id = 'x148'").fetchone()[0] == Z1


def test_zone_round_leaves_insight_findings_alone(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", ok(INSIGHTS))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", (403, {"success": False, "errors": [
        {"code": 10000, "message": "Authentication error"}]}))
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert (1, "alpha.example.com", "cf-insight-always_use_https_not_enabled") in open_keys(c)
    assert (1, "alpha.example.com", "cf-origin-leak") in open_keys(c)
    err = c.execute("SELECT last_error FROM cf_conns").fetchone()[0]
    assert err == "Security Insights: no permission"


def test_insights_fall_back_to_the_zones_without_the_account_permission(env):
    """Seen live 2026-12-01: a token with Zone > Security Center Insights Read only gets 403 on the account path."""
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", (403, {"success": False, "errors": [
        {"code": 10000, "message": "Authentication error"}]}))
    fake.on("GET", f"/zones/{Z1}/security-center/insights", ok({"count": 1, "issues": INSIGHTS["issues"][:1]}))
    fake.on("GET", f"/zones/{Z2}/security-center/insights", ok({"count": 0, "issues": []}))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert (1, "alpha.example.com", "cf-insight-always_use_https_not_enabled") in open_keys(c)
    err = c.execute("SELECT last_error FROM cf_conns").fetchone()[0]
    assert err == "Security Insights: zones only (no account permission)"


def test_audit_log_is_paged_skips_reads_and_unmapped_zones(env):
    s, c = env
    fake = standard()
    view = {"id": "a3", "action": {"type": "view", "time": "2026-12-01T03:30:00Z"}, "actor": {"type": "token"},
            "resource": {"product": "dns_records"}, "zone": {"id": Z1, "name": "example.com"}}
    other = {"id": "a4", "action": {"type": "update", "time": "2026-12-01T03:40:00Z"}, "actor": {"type": "user"},
             "resource": {"product": "ssl"}, "zone": {"id": "9" * 32, "name": "elsewhere.net"}}
    account = {"id": "a5", "action": {"type": "create", "time": "2026-12-01T03:50:00Z"}, "actor": {"type": "user"},
               "resource": {"type": "account.token"}}

    def page(req, body):
        assert req.url.params["limit"] == "200"
        if req.url.params.get("cursor") == "c2":
            return {"success": True, "errors": [], "result": [AUDIT[1], view, other, account], "result_info": {}}
        return {"success": True, "errors": [], "result": [AUDIT[0]], "result_info": {"count": 1, "cursor": "c2"}}
    fake.on("GET", f"/accounts/{ACC}/logs/audit", page)
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert len([x for x in fake.calls if x[1].endswith("/logs/audit")]) == 2
    ev = c.execute("SELECT * FROM events WHERE kind = 'cf_change'").fetchall()
    assert {r["title"] for r in ev} == {"Cloudflare: 2 changes on example.com"}
    assert {(r["server_id"], r["scope"]) for r in ev} == {(1, "alpha"), (1, "beta"), (1, "server"), (2, "gamma")}
    d = ev[0]["detail"].splitlines()
    assert d == ["03:10 update ssl (user)", "03:20 create dns_records (token)"]
    assert all(r["ref"] == f"/admin/cloudflare/{cid}" and r["severity"] == "low" for r in ev)
    assert c.execute("SELECT v FROM kv WHERE k = ?", (f"cf_audit:{cid}",)).fetchone()[0] == (
        NOW - cloudflare.AUDIT_OVERLAP).isoformat(timespec="seconds")          # final batch (g): 5 minutes back


def test_audit_log_without_permission_and_never_expiring_token(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/logs/audit", (403, {"success": False, "errors": [
        {"code": 10000, "message": "Authentication error"}]}))
    fake.on("GET", f"/accounts/{ACC}/tokens/verify", ok({"id": "t1", "status": "active"}))     # F19
    cid = connect(s, c, fake)
    out = cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert out["failed"] == 0
    assert c.execute("SELECT last_error FROM cf_conns").fetchone()[0] == "audit log: no permission"
    assert c.execute("SELECT kv.v FROM kv WHERE k = ?", (f"cf_audit:{cid}",)).fetchone() is None
    assert not c.execute("SELECT 1 FROM events WHERE kind = 'cf_token_expiring'").fetchone()


def test_token_expiry_event_names_the_date_on_every_mapped_server(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/tokens/verify",
            ok({"id": "t1", "status": "active", "expires_on": "2026-12-20T00:00:00Z"}))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    ev = c.execute("SELECT * FROM events WHERE kind = 'cf_token_expiring' ORDER BY server_id").fetchall()
    assert [r["server_id"] for r in ev] == [1, 2]
    assert ev[0]["title"] == "Cloudflare token of Redwood expires on 2026-12-20" and ev[0]["severity"] == "medium"
    assert "docs/runbooks/cloudflare.md" in ev[0]["detail"] and ev[0]["source"] == "cloudflare"
    assert TOKEN not in " ".join(str(tuple(r)) for r in c.execute("SELECT * FROM events"))
    assert c.execute("SELECT expiry_warned FROM cf_conns").fetchone()[0] == NOW.isoformat(timespec="seconds")


def test_refresh_button_runs_the_whole_round_and_the_page_lists_insights(tmp_path, monkeypatch):
    import pyotp

    from tests.roles_fixture import as_user, roles_app
    monkeypatch.setattr(hostaudit, "vhost_scope",
                        lambda conn, sid=1: dict(SITES1) if sid == 1 else dict(SITES2) if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1 if srv["id"] == 1 else SITES2))
    fake = standard(settings={**SETTINGS_GOOD, "ssl": "flexible"})
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", ok(INSIGHTS))
    monkeypatch.setattr(cloudflare, "TRANSPORT", fake.transport)
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key=KEY)
    cid = connect(s, c, fake)
    assert not open_keys(c)
    tc = as_user(a, "own")
    c.execute("UPDATE users SET totp_last = 0")
    c.commit()
    csrf = tc.get("/admin/cloudflare").text.split('name="csrf" value="')[1].split('"')[0]
    r = tc.post(f"/admin/cloudflare/{cid}/refresh", data={"csrf": csrf})
    got = open_keys(c)
    assert (1, "alpha.example.com", "cf-ssl-flexible") in got
    assert (1, "alpha.example.com", "cf-insight-always_use_https_not_enabled") in got
    assert "Checked again" in r.text
    page = tc.get(f"/admin/cloudflare/{cid}").text
    assert "Security Insights" in page and "user_without_mfa" in page and "Require 2FA." in page
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare zones refreshed'").fetchone()[0] == 1
    c.execute("UPDATE cf_insights SET resolved_at = 'x'")
    c.commit()
    assert "Cloudflare reports nothing." in tc.get(f"/admin/cloudflare/{cid}").text


def test_origin_probe(env, monkeypatch):
    s, c = env
    monkeypatch.setattr(cloudflare, "public_ip", lambda ip: True)    # the fake DNS uses documentation addresses
    fake = standard()
    cid = connect(s, c, fake)
    asked = []

    def tls(host, ip, wait=None, timeout=None):
        asked.append((host, ip))
        return {"connect": host == "alpha.example.com", "error": "", "days_left": 50}
    cloudflare.round_conn(c, s, cid, transport=fake.transport, tls=tls, now=NOW)
    assert ("alpha.example.com", "203.0.113.10") in asked
    assert ("host.example.com", "203.0.113.10") not in asked          # DNS-only: nothing to bypass
    assert (1, "alpha.example.com", "cf-origin-open") in open_keys(c)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, tls=lambda *a, **k: {"connect": False,
                                                                                   "error": "refused"}, now=NOW)
    assert (1, "alpha.example.com", "cf-origin-open") not in open_keys(c)


def test_origin_probe_walks_a_cursor_skips_private_and_closes_when_unproxied(env, monkeypatch):
    s, c = env
    from tests.cf_fake import DNS1
    fake = standard()
    cid = connect(s, c, fake)
    asked = []

    def tls(host, ip, wait=None, timeout=None):
        asked.append(host)
        return {"connect": True, "trusted": True, "error": ""}
    cloudflare.round_conn(c, s, cid, transport=fake.transport, tls=tls, now=NOW)
    assert asked == []                                                # documentation addresses are never probed
    monkeypatch.setattr(cloudflare, "public_ip", lambda ip: True)
    monkeypatch.setattr(cloudflare, "ORIGIN_PROBES", 2)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, tls=tls, now=NOW)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, tls=tls, now=NOW)
    assert asked == ["alpha.example.com", "beta.example.com", "gamma.example.com", "alpha.example.com"]
    assert {k for k in open_keys(c) if k[2] == "cf-origin-open"} == {
        (1, "alpha.example.com", "cf-origin-open"), (1, "beta.example.com", "cf-origin-open"),
        (2, "gamma.example.com", "cf-origin-open")}

    def detail(site):
        return c.execute("SELECT detail FROM exposure_findings WHERE check_key = 'cf-origin-open' AND site = ?",
                         (site,)).fetchone()[0]
    assert "Authenticated Origin Pulls" in detail("alpha.example.com")
    assert "a trusted certificate" in detail("alpha.example.com")
    untrusted = lambda *a, **k: {"connect": True, "trusted": False,                          # noqa: E731
                                 "error": "self-signed certificate"}
    fake.on("GET", f"/zones/{Z1}/dns_records", ok([dict(r, proxied=False) if r["name"] == "beta.example.com" else r
                                                   for r in DNS1]))
    cloudflare.round_conn(c, s, cid, transport=fake.transport, tls=untrusted, now=NOW)   # probes gamma, alpha
    got = {k for k in open_keys(c) if k[2] == "cf-origin-open"}
    assert got == {(1, "alpha.example.com", "cf-origin-open"), (2, "gamma.example.com", "cf-origin-open")}
    assert "untrusted certificate (e.g. Cloudflare Origin CA)" in detail("alpha.example.com")   # any TLS answer
    refused = lambda *a, **k: {"connect": False, "trusted": False, "error": "refused"}       # noqa: E731
    cloudflare.round_conn(c, s, cid, transport=fake.transport, tls=refused, now=NOW)
    assert not {k for k in open_keys(c) if k[2] == "cf-origin-open"}   # beta closed already: DNS only, not probed


def test_origin_tls_is_one_handshake_and_any_tls_answer(monkeypatch):
    import ssl

    class Sock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    calls, waits = [], []
    answer = {}

    def handshake(ip, host, ctx, timeout):
        calls.append((ip, host, timeout))
        if "raise" in answer:
            raise answer["raise"]
        return Sock()
    monkeypatch.setattr(exposure, "_handshake", handshake)
    bad = ssl.SSLCertVerificationError(1, "certificate verify failed")
    bad.verify_message = "self-signed certificate"
    for raise_, want in ((None, (True, True)), (bad, (True, False)), (ConnectionRefusedError(), (False, False)),
                         (TimeoutError(), (False, False)), (ssl.SSLError(1, "handshake failure"), (False, False))):
        calls.clear(), waits.clear(), answer.clear()
        if raise_ is not None:
            answer["raise"] = raise_
        got = cloudflare.origin_tls("alpha.example.com", "45.155.205.233", wait=lambda: waits.append(1))
        assert (got["connect"], got["trusted"]) == want
        assert calls == [("45.155.205.233", "alpha.example.com", exposure.TIMEOUT)] and waits == [1]   # one only
    calls.clear()
    for ip in ("10.0.0.1", "127.0.0.1", "203.0.113.10", "::1", "not-an-ip"):
        assert cloudflare.origin_tls("alpha.example.com", ip, wait=lambda: None)["connect"] is False
    assert calls == []                                                 # private or reserved: never connected


def test_refresh_button_does_not_probe_origins(tmp_path, monkeypatch):
    from tests.roles_fixture import as_user, roles_app
    monkeypatch.setattr(hostaudit, "vhost_scope",
                        lambda conn, sid=1: dict(SITES1) if sid == 1 else dict(SITES2) if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1 if srv["id"] == 1 else SITES2))
    monkeypatch.setattr(cloudflare, "public_ip", lambda ip: True)
    probed = []
    monkeypatch.setattr(cloudflare, "origin_tls", lambda *a, **k: probed.append(a) or {"connect": True})
    fake = standard()
    monkeypatch.setattr(cloudflare, "TRANSPORT", fake.transport)
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key=KEY)
    cid = connect(s, c, fake)
    tc = as_user(a, "own")
    csrf = tc.get("/admin/cloudflare").text.split('name="csrf" value="')[1].split('"')[0]
    r = tc.post(f"/admin/cloudflare/{cid}/refresh", data={"csrf": csrf})
    assert "Checked again" in r.text
    assert probed == []                                                # only the scheduled round probes
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert probed                                                      # the daily default: origin_tls


def test_due_once_a_day_after_four(env):
    s, c = env
    spawned = []
    assert not cloudflare.start_if_due(s, now=NOW, spawn=spawned.append)      # no connection yet
    connect(s, c, standard())
    early = NOW.replace(hour=3)
    assert not cloudflare.due(c, early) and cloudflare.due(c, NOW)
    assert cloudflare.start_if_due(s, now=NOW, spawn=spawned.append) and spawned
    assert not cloudflare.start_if_due(s, now=NOW, spawn=spawned.append)
    off = dataclasses.replace(s, cloudflare=False)                             # Settings is frozen
    assert not cloudflare.start_if_due(off, now=NOW + dt.timedelta(days=1), spawn=spawned.append)


def test_run_round_every_connection_and_bad_key_is_one_error(env, monkeypatch):
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    out = cloudflare.run_round(s, transport=fake.transport, tls=lambda *a, **k: {"connect": False}, now=NOW)
    assert out["conns"] == 1 and out["failed"] == 0
    other = dataclasses.replace(s, secrets_key="x" * 64)                # the key changed: cannot decrypt
    out = cloudflare.run_round(other, transport=fake.transport, now=NOW)
    assert out["failed"] == 1
    assert "SENTINEL_SECRETS_KEY" in c.execute("SELECT last_error FROM cf_conns").fetchone()[0]


def test_purge(env):
    s, c = env
    old, new = "2026-10-01T00:00:00+00:00", "2026-11-30T00:00:00+00:00"
    for ts in (old, new):
        c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts) VALUES('z', 1, 'a', ?)", (ts,))
        c.execute("INSERT INTO cf_hooks(conn_id, received_at) VALUES(1, ?)", (ts,))
    c.execute("INSERT INTO cf_counts(zone_id, server_id, site, hour, action, source, country, n, exact)"
              " VALUES('z', 1, 'a', '2025-09-01T00', 'block', 'waf', 'RO', 1, 0)")
    got = cloudflare.purge(c, NOW)
    assert got == {"events": 1, "counts": 1, "hooks": 0, "insights": 0}
    assert c.execute("SELECT COUNT(*) FROM cf_events").fetchone()[0] == 1


def test_purge_keeps_open_and_recent_insights_and_recent_hooks(env):
    s, c = env
    for issue, resolved in (("open", None), ("recent", "2026-11-01T00:00:00+00:00"),
                            ("stale", "2026-08-01T00:00:00+00:00")):
        c.execute("INSERT INTO cf_insights(conn_id, issue_id, resolved_at) VALUES(1, ?, ?)", (issue, resolved))
    c.execute("INSERT INTO cf_hooks(conn_id, received_at) VALUES(1, '2026-08-01T00:00:00+00:00')")
    c.execute("INSERT INTO cf_counts(zone_id, server_id, site, hour, action, source, country, n, exact)"
              " VALUES('z', 1, 'a', '2026-11-30T23', 'block', 'waf', 'RO', 1, 0)")
    assert cloudflare.purge(c, NOW) == {"events": 0, "counts": 0, "hooks": 1, "insights": 1}
    assert {r[0] for r in c.execute("SELECT issue_id FROM cf_insights")} == {"open", "recent"}


def test_run_round_purges_and_one_broken_connection_does_not_stop_the_others(env, monkeypatch):
    s, c = env
    fake = standard()
    first = connect(s, c, fake)
    c.execute("INSERT INTO cf_conns(name, account_id, token_enc, token_hint, hook_id, created_by, created_at)"
              " SELECT 'Second', account_id || '2', token_enc, token_hint, hook_id || '2', created_by, created_at"
              " FROM cf_conns")
    c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts) VALUES('z', 1, 'a', '2026-10-01T00:00:00+00:00')")
    c.commit()
    seen = []

    def flaky(conn, settings, cid, **kw):
        seen.append(cid)
        if cid == first:
            raise RuntimeError("boom")
        return {"zones": 0, "failed": 0, "new": 0, "resolved": 0}
    monkeypatch.setattr(cloudflare, "round_conn", flaky)
    out = cloudflare.run_round(s, transport=fake.transport, tls=lambda *a, **k: {"connect": False}, now=NOW)
    assert out == {"conns": 2, "failed": 1} and len(seen) == 2
    errors = dict(c.execute("SELECT id, last_error FROM cf_conns").fetchall())
    assert "RuntimeError" in errors[first] and "boom" not in errors[first]
    assert c.execute("SELECT COUNT(*) FROM cf_events").fetchone()[0] == 0      # the round purged too


def test_run_round_skips_disabled_connections_and_a_running_round(env, monkeypatch):
    s, c = env
    cid = connect(s, c, standard())
    c.execute("UPDATE cf_conns SET enabled = 0 WHERE id = ?", (cid,))
    c.commit()
    monkeypatch.setattr(cloudflare, "round_conn", lambda *a, **k: pytest.fail("disabled connection ran"))
    assert cloudflare.run_round(s, now=NOW) == {"conns": 0, "failed": 0}
    assert not cloudflare.start_if_due(s, now=NOW, spawn=lambda *a: pytest.fail("spawned"))
    assert cloudflare._lock.acquire(blocking=False)
    try:
        assert cloudflare.running() and cloudflare.run_round(s, now=NOW) == {}
        c.execute("UPDATE cf_conns SET enabled = 1")
        c.commit()
        assert not cloudflare.start_if_due(s, now=NOW, spawn=lambda *a: pytest.fail("spawned"))
    finally:
        cloudflare._lock.release()
    from sentinel.db import kv_get
    assert kv_get(c, "cf_daily_last") is None                          # it starts on the watcher's next turn


def test_default_spawn_runs_the_round_in_its_own_thread(env, monkeypatch):
    import threading
    s, c = env
    done, seen = threading.Event(), []

    def fake_round(settings):
        seen.append((settings is s, threading.current_thread().name))
        done.set()
    monkeypatch.setattr(cloudflare, "run_round", fake_round)
    cloudflare._spawn(s)
    assert done.wait(5) and seen == [(True, "sentinel-cloudflare")]


def test_the_watcher_starts_it_after_the_certificate_watch():
    import inspect
    from sentinel import watch
    src = inspect.getsource(watch.start)
    assert "cloudflare.start_if_due(settings)" in src
    assert src.index("ctwatch.start_if_due(settings)") < src.index("cloudflare.start_if_due(settings)")


# ---- final batch A (2026-12-01): rulings F26, F29, F30 and the Task 6–9 review notes

def test_a_setting_that_cannot_be_read_keeps_its_finding(env):
    s, c = env
    fake = standard(settings={**SETTINGS_GOOD, "ssl": "flexible", "always_use_https": "off"})
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert {(1, "alpha.example.com", "cf-ssl-flexible"), (1, "alpha.example.com", "cf-always-https")} <= open_keys(c)
    fake.on("GET", f"/zones/{Z1}/settings/ssl", (403, {"success": False, "errors": [{"code": 9109, "message": "no"}]}))
    fake.on("GET", f"/zones/{Z1}/settings/always_use_https", ok({"id": "always_use_https", "value": "on"}))
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    got = open_keys(c)
    assert (1, "alpha.example.com", "cf-ssl-flexible") in got                  # not read: neither found nor fixed
    assert (1, "alpha.example.com", "cf-always-https") not in got              # read and fixed: closed


def test_audit_log_overlaps_five_minutes_without_counting_twice_and_notes_a_cut(env):
    s, c = env
    fake = standard()
    late = {"id": "a6", "action": {"type": "update", "time": "2026-12-01T04:58:00Z"}, "actor": {"type": "user"},
            "resource": {"product": "waf"}, "zone": {"id": Z1, "name": "example.com"}}
    fake.on("GET", f"/accounts/{ACC}/logs/audit", ok(AUDIT + [late]))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert json.loads(c.execute("SELECT v FROM kv WHERE k = ?", (f"cf_audit_ids:{cid}",)).fetchone()[0]) == ["a6"]
    new = {**late, "id": "a7", "action": {"type": "create", "time": "2026-12-01T05:30:00Z"}}
    fake.on("GET", f"/accounts/{ACC}/logs/audit", ok([late, new]))             # a6 again: inside the overlap
    fake.calls.clear()
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW + dt.timedelta(hours=1))
    assert [x[2]["since"] for x in fake.calls if x[1].endswith("/logs/audit")] == ["2026-12-01T04:55:00+00:00"]
    titles = [r[0] for r in c.execute("SELECT DISTINCT title FROM events WHERE kind = 'cf_change' ORDER BY id")]
    assert titles == ["Cloudflare: 3 changes on example.com", "Cloudflare: 1 change on example.com"]
    assert c.execute("SELECT last_error FROM cf_conns").fetchone()[0] is None

    def endless(req, body):
        return {"success": True, "errors": [], "result": [], "result_info": {"cursor": "more"}}
    fake.on("GET", f"/accounts/{ACC}/logs/audit", endless)
    fake.calls.clear()
    out = cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW + dt.timedelta(days=1))
    assert len([x for x in fake.calls if x[1].endswith("/logs/audit")]) == cloudflare.AUDIT_PAGES
    assert out["failed"] == 0 and "audit log truncated" in c.execute("SELECT last_error FROM cf_conns").fetchone()[0]


def test_an_expired_token_warns_once_more_then_stops(env):
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    c.execute("UPDATE cf_conns SET write_enc = 'x', write_hint = 'cfat_…WWWW', write_expires = '2026-12-03T00:00:00Z'")
    c.commit()
    for days in (0, 3, 10, 17, 40):
        cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW + dt.timedelta(days=days),
                              tls=lambda *a, **k: {"connect": False})
    titles = [r[0] for r in c.execute("SELECT title FROM events WHERE kind = 'cf_token_expiring' AND server_id = 1"
                                      " ORDER BY id")]
    assert titles == ["Cloudflare token of Redwood expires on 2026-12-03", "Cloudflare token of Redwood expired on 2026-12-03"]


def test_kv_cursors_go_with_the_connection(env, monkeypatch):
    s, c = env
    monkeypatch.setattr(cloudflare, "public_ip", lambda ip: True)
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/logs/audit", ok(AUDIT))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW, tls=lambda *a, **k: {"connect": False})
    keys = [f"{k}:{cid}" for k in cloudflare.KV_KEYS]
    assert all(c.execute("SELECT 1 FROM kv WHERE k = ?", (k,)).fetchone() for k in keys)
    cloudflare.delete(c, cid)
    assert not any(c.execute("SELECT 1 FROM kv WHERE k = ?", (k,)).fetchone() for k in keys)


def test_insights_cut_by_the_page_cap_close_nothing(env, monkeypatch):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", ok(INSIGHTS))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    key = (1, "alpha.example.com", "cf-insight-always_use_https_not_enabled")
    assert key in open_keys(c)
    monkeypatch.setattr(cloudflare, "INSIGHT_PAGES", 2)

    def page(req, body):
        p = int(req.url.params["page"])
        return {"success": True, "errors": [], "result": {"count": 5000, "page": p, "per_page": 100, "issues": [
            {"id": f"p{p}-{n}", "issue_type": "x", "severity": "Low", "subject": "This account"} for n in range(100)]}}
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", page)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert c.execute("SELECT COUNT(*) FROM cf_insights WHERE resolved_at IS NULL").fetchone()[0] == 203
    assert key in open_keys(c)
    assert "Security Insights: more than 2 pages" in c.execute("SELECT last_error FROM cf_conns").fetchone()[0]


def test_origin_probe_keeps_the_finding_when_the_probe_says_nothing(env, monkeypatch):
    s, c = env
    monkeypatch.setattr(cloudflare, "public_ip", lambda ip: True)
    fake = standard()
    cid = connect(s, c, fake)
    key = (1, "alpha.example.com", "cf-origin-open")
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW, tls=lambda *a, **k: {"connect": True})
    assert key in open_keys(c)
    detail = c.execute("SELECT detail FROM exposure_findings WHERE check_key = 'cf-origin-open'").fetchone()[0]
    assert "Cloudflare's IP ranges" in detail and "Authenticated Origin Pulls, this check still sees" in detail
    asked = []

    def broken(host, ip, wait=None):
        asked.append(host)
        if host == "alpha.example.com":
            raise UnicodeError("label too long")
        return {"connect": False, "inconclusive": True, "error": "Network is unreachable"}
    for tls in (lambda *a, **k: {"connect": False, "inconclusive": True}, broken):
        cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW, tls=tls)
        assert key in open_keys(c)
    assert len(asked) > 1                                                 # one bad site did not end the probe
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW, tls=lambda *a, **k: {"connect": False})
    assert key not in open_keys(c)


def test_origin_tls_no_route_or_a_bad_name_is_inconclusive(monkeypatch):
    import errno
    import ssl
    for exc, inconclusive in ((OSError(errno.ENETUNREACH, "Network is unreachable"), True),
                              (UnicodeError("label empty or too long"), True),
                              (ConnectionRefusedError(), False), (ConnectionResetError(), False),
                              (TimeoutError(), False), (ssl.SSLError(1, "handshake failure"), False)):
        def handshake(ip, host, ctx, timeout, exc=exc):
            raise exc
        monkeypatch.setattr(exposure, "_handshake", handshake)
        got = cloudflare.origin_tls("alpha.example.com", "45.155.205.233", wait=lambda: None)
        assert got["connect"] is False and bool(got.get("inconclusive")) is inconclusive, exc


def test_run_round_runs_the_origin_probe(env, monkeypatch):
    s, c = env
    monkeypatch.setattr(cloudflare, "public_ip", lambda ip: True)
    fake = standard()
    connect(s, c, fake)
    asked = []
    cloudflare.run_round(s, transport=fake.transport, now=NOW,
                         tls=lambda host, ip, wait=None: asked.append(host) or {"connect": True})
    assert "alpha.example.com" in asked and (1, "alpha.example.com", "cf-origin-open") in open_keys(c)


def test_run_round_survives_a_failure_it_cannot_note(env, monkeypatch):
    import sqlite3
    s, c = env
    fake = standard()
    first = connect(s, c, fake)
    c.execute("INSERT INTO cf_conns(name, account_id, token_enc, token_hint, hook_id, created_by, created_at)"
              " SELECT 'Second', account_id || '2', token_enc, token_hint, hook_id || '2', created_by, created_at"
              " FROM cf_conns")
    c.commit()
    seen = []

    def flaky(conn, settings, cid, **kw):
        seen.append(cid)
        if cid == first:
            raise RuntimeError("boom")
        return {"failed": 0}

    class Locked:                                     # the database refuses the last_error note
        def __init__(self, real):
            self.real = real

        def execute(self, sql, *a):
            if sql.startswith("UPDATE cf_conns SET last_error"):
                raise sqlite3.OperationalError("database is locked")
            return self.real.execute(sql, *a)

        def __getattr__(self, name):
            return getattr(self.real, name)
    real_connect = cloudflare.connect
    monkeypatch.setattr(cloudflare, "connect", lambda path: Locked(real_connect(path)))
    monkeypatch.setattr(cloudflare, "round_conn", flaky)
    assert cloudflare.run_round(s, transport=fake.transport, now=NOW) == {"conns": 2, "failed": 1}
    assert len(seen) == 2


def test_purge_runs_daily_with_the_switch_off_or_no_connection(env):
    from sentinel.db import kv_get
    s, c = env
    off = dataclasses.replace(s, cloudflare=False)
    for settings in (off, s):                                   # switched off; on but no connection
        c.execute("DELETE FROM kv WHERE k = 'cf_purge_last'")
        c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts) VALUES('z', 1, 'a', '2026-10-01T00:00:00+00:00')")
        c.commit()
        assert not cloudflare.start_if_due(settings, now=NOW.replace(hour=3), spawn=lambda *a: pytest.fail("spawn"))
        assert c.execute("SELECT COUNT(*) FROM cf_events").fetchone()[0] == 1        # before 04:00 UTC: not yet
        assert not cloudflare.start_if_due(settings, now=NOW, spawn=lambda *a: pytest.fail("spawned"))
        assert c.execute("SELECT COUNT(*) FROM cf_events").fetchone()[0] == 0
        assert kv_get(c, "cf_purge_last") == NOW.date().isoformat()
    c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts) VALUES('z', 1, 'a', '2026-10-01T00:00:00+00:00')")
    c.commit()
    cloudflare.start_if_due(off, now=NOW, spawn=lambda *a: pytest.fail("spawned"))
    assert c.execute("SELECT COUNT(*) FROM cf_events").fetchone()[0] == 1            # once a day


def test_retention_columns_are_indexed(env):
    s, c = env
    names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert {"cf_hooks_received", "cf_counts_hour", "cf_insights_resolved"} <= names
    from sentinel import db
    db.migrate_cloudflare(c)                                     # idempotent


# ---- final review (2026-12-01): I1, I2, M2, M4, N3, N4

def other_writer_blocked(path) -> str:
    """'' when another connection can take the write lock right now, else SQLite's error."""
    import sqlite3
    other = sqlite3.connect(path, timeout=0)
    try:
        other.execute("BEGIN IMMEDIATE")
        other.execute("ROLLBACK")
        return ""
    except sqlite3.OperationalError as e:
        return str(e)
    finally:
        other.close()


def test_no_write_lock_is_held_across_a_cloudflare_call_or_a_handshake(env, monkeypatch):
    """I1: add(), the round's token and zones stage, and the origin probe make every network call (here a fake that
    checks the database) with no write transaction open: other writers never wait on Cloudflare or an origin."""
    import httpx
    s, c = env
    monkeypatch.setattr(cloudflare, "public_ip", lambda ip: True)
    fake, stuck, asked = standard(), [], []

    def check(where):
        asked.append(where)
        if err := other_writer_blocked(s.db_path):
            stuck.append((where, err))

    transport = httpx.MockTransport(lambda req: (check(req.url.path), fake.handler(req))[1])
    cid = cloudflare.add(c, s, name="Redwood", account_id=ACC, token=TOKEN, by="own", transport=transport)
    c.commit()
    cloudflare.round_conn(c, s, cid, transport=transport, now=NOW,
                          tls=lambda host, ip, wait=None: check(f"tls {host}") or {"connect": False})
    assert stuck == []
    assert any(a.endswith("/zones") for a in asked) and "tls alpha.example.com" in asked


def test_origin_tls_host_unreachable_closes_net_unreachable_does_not(monkeypatch):
    """I2: a REJECT firewall (icmp-host-prohibited / admin-prohibited) arrives as EHOSTUNREACH: closed. ENETUNREACH
    (Sentinel's own network) stays inconclusive."""
    import errno
    for code, inconclusive in ((errno.EHOSTUNREACH, False), (errno.ENETUNREACH, True)):
        def handshake(ip, host, ctx, timeout, code=code):
            raise OSError(code, "unreachable")
        monkeypatch.setattr(exposure, "_handshake", handshake)
        got = cloudflare.origin_tls("alpha.example.com", "45.155.205.233", wait=lambda: None)
        assert got["connect"] is False and bool(got.get("inconclusive")) is inconclusive, code


def test_read_zones_again_waits_for_the_round_lock_and_once_a_minute(env):
    """M2: never alongside the daily round; at most once a minute per connection."""
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    with cloudflare._lock:
        with pytest.raises(cloudflare.CfUserError, match="A Cloudflare round is running; try again in a minute."):
            cloudflare.manual_round(c, s, cid, transport=fake.transport, now=NOW)
    assert cloudflare.manual_round(c, s, cid, transport=fake.transport, now=NOW)["zones"] == 2
    assert not cloudflare.running()
    with pytest.raises(cloudflare.CfUserError, match="less than a minute ago"):
        cloudflare.manual_round(c, s, cid, transport=fake.transport, now=NOW + dt.timedelta(seconds=50))
    assert cloudflare.manual_round(c, s, cid, transport=fake.transport, now=NOW + dt.timedelta(minutes=1))["zones"] == 2


def test_an_expired_read_token_warns_once(env):
    """M4: a read token past its end date fails verify, yet its "expired on" event comes, once."""
    from tests.cf_fake import err
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    c.execute("UPDATE cf_conns SET token_expires = '2026-12-03T00:00:00Z'")
    c.commit()
    fake.on("GET", f"/accounts/{ACC}/tokens/verify", err(1000, "Invalid API Token"), status=401)
    for days in (3, 10, 17):
        assert cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW + dt.timedelta(days=days))["failed"]
    titles = [r[0] for r in c.execute("SELECT title FROM events WHERE kind = 'cf_token_expiring' AND server_id = 1")]
    assert titles == ["Cloudflare token of Redwood expired on 2026-12-03"]
    assert c.execute("SELECT last_error FROM cf_conns").fetchone()[0].startswith("token: ")


def test_a_gone_zone_takes_its_certificates(env):
    """N3."""
    from tests.cf_fake import ZONES
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    c.execute("INSERT OR IGNORE INTO cf_certs(zone_id, pack_id) VALUES(?, 'p-test')", (Z1,))
    c.commit()
    fake.on("GET", "/zones", ok([z for z in ZONES if z["id"] != Z1]))
    cloudflare.refresh_zones(c, cid, cloudflare._client(TOKEN, fake.transport))
    assert c.execute("SELECT COUNT(*) FROM cf_certs WHERE zone_id = ?", (Z1,)).fetchone()[0] == 0


def test_an_odd_page_count_is_a_cloudflare_error():
    """N4: the zone-level `except CfError` catches it."""
    from sentinel import cfapi
    from tests.cf_fake import FakeCF
    fake = FakeCF().on("GET", "/zones", {**ok([]), "result_info": {"total_pages": "many"}})
    with pytest.raises(cfapi.CfError):
        cfapi.Client(TOKEN, transport=fake.transport).pages("/zones")
