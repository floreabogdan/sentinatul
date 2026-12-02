"""The verdict sentences of plan 05 (next6 design §6.2): IP page, project Overview, check page, vulnerability page."""
import datetime as dt
import re

import pytest

from sentinel import verdict
from tests.roles_fixture import A_CVE, M_CVE, as_user, roles_app
from tests.test_phase23 import audit, client2, login, write_audit  # noqa: F401  (client2 is a fixture)

SRV = "/s/redwood-staging"


def line(html):
    """(tone, text) of the verdict line of a page, or None."""
    m = re.search(r'<p class="vline vline-(bad|warn|ok|info)" data-test="verdict">([^<]*)</p>', html)
    return (m.group(1), m.group(2)) if m else None


@pytest.mark.parametrize("kw, tone, text", [
    (dict(kinds=["scan", "scan"], alerts=14, blocked=False),
     "bad", "14 CrowdSec alerts, scanner, on 2 public lists, not blocked."),
    (dict(kinds=["bad"], alerts=1, failed=3, scans=2, blocked=False),
     "bad", "Listed attacker, 1 CrowdSec alert, 3 failed SSH sign-ins in 7 days, not blocked."),
    (dict(kinds=["bad", "anon"], blocked=True), "ok", "Listed attacker, on 2 public lists, blocked now."),
    (dict(kinds=["anon"], blocked=False), "warn", "Tor exit node, on 1 public list, not blocked."),
    (dict(failed=1), "warn", "1 failed SSH sign-in in 7 days."),
    (dict(blocked=False), "info", "Nothing recorded about this address, not blocked."),
    (dict(), "info", "Nothing recorded about this address."),
    (dict(kinds=["good"], blocked=False), "ok", "Known good service, not blocked."),
    (dict(kinds=["cdn"], blocked=False), "info", "CDN address, not blocked."),
    (dict(alerts=2, blocked=False, protected=True), "info", "2 CrowdSec alerts, never blocked (protected)."),
    (dict(scans=5, blocked=False), "warn", "5 automated scans in 30 days, not blocked."),
    (dict(kinds=["scan"], failed=2, scans=1, blocked=False),
     "warn", "2 failed SSH sign-ins in 7 days, scanner, 1 automated scan in 30 days, not blocked."),
    (dict(kinds=["<b>x", "", None]), "info", "Nothing recorded about this address."),      # unknown kinds: ignored
])
def test_ip_sentences(kw, tone, text):
    v = verdict.ip(**kw)
    assert v == {"tone": tone, "text": text}
    assert v["text"].endswith(".") and v["text"].count(", ") <= 3       # at most three facts and the block state


@pytest.mark.parametrize("kw, tone, text", [
    (dict(protected=True, cf_hits=1234, cf_sites=3),
     "info", "Seen only at Cloudflare: blocked or challenged about 1,234 times on 3 sites you can see;"
             " never blocked on this server (protected)."),
    (dict(blocked=False, cf_hits=1, cf_sites=1),
     "warn", "Seen only at Cloudflare: blocked or challenged about 1 time on 1 site you can see;"
             " not blocked on this server."),
    (dict(blocked=False, cf_block="proposed"),
     "info", "Seen only at Cloudflare: an edge block waits for approval; not blocked on this server."),
    (dict(cf_hits=5, cf_sites=2, cf_block="done"),
     "ok", "Seen only at Cloudflare: blocked or challenged about 5 times on 2 sites you can see, blocked at the edge."),
    (dict(alerts=2, blocked=True, cf_hits=7, cf_sites=1),
     "ok", "2 CrowdSec alerts, about 7 requests blocked or challenged at Cloudflare; blocked on this server now."),
    (dict(blocked=False, cf_hits=0, cf_block=None), "info", "Nothing recorded about this address, not blocked."),
])
def test_ip_sentences_with_cloudflare(kw, tone, text):
    """Cloudflare plan: with edge data the IP page never says "nothing recorded"; the block state is the server's."""
    assert verdict.ip(**kw) == {"tone": tone, "text": text}


def test_partial_and_styles_exist():
    from pathlib import Path
    root = Path(__file__).parent.parent / "sentinel"
    assert (root / "templates" / "_verdict.html").read_text().strip() == (
        '{% if verdict %}<p class="vline vline-{{ verdict.tone }}" data-test="verdict">{{ verdict.text }}</p>'
        '{% endif %}')
    css = (root / "static" / "v2" / "app.css").read_text()
    for cls in (".vline ", ".vline-bad ", ".vline-warn ", ".vline-ok ", ".vline-info "):
        assert css.count("\n" + cls + "{") == 1, cls


# ---- the IP page (Task 6) ----
def test_ip_page_line_and_roles(tmp_path):
    from tests.test_intel import load          # loads the public lists from tests/fixtures/intel, no network
    app, s, c = roles_app(tmp_path)
    load(c, tmp_path / "f", {"intel-tor"})     # 171.25.193.25 is a Tor exit node in the fixture
    c.commit()
    own = as_user(app, "own")
    page = own.get(f"{SRV}/ip/171.25.193.25").text
    tone, text = line(page)
    assert tone == "warn" and re.fullmatch(r"Tor exit node, on 1 public list(, not blocked)?\.", text)
    assert page.index('data-test="verdict"') < page.index('data-test="ip-facts"')      # first thing under the title
    tone, text = line(own.get(f"{SRV}/ip/192.0.2.9").text)     # also Tor in the fixture, but a documentation address
    assert (tone, text) == ("info", "Tor exit node, on 1 public list, never blocked (protected).")
    c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, server_id) VALUES('u1', ?,"
              " 'crowdsecurity/ssh-bf', 'SSH brute force', 'high', '171.25.193.25', 1)",
              (dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),))
    c.commit()
    tone, text = line(own.get(f"{SRV}/ip/171.25.193.25").text)
    assert tone == "bad" and text.startswith("1 CrowdSec alert, Tor exit node, on 1 public list")
    assert line(as_user(app, "vh").get(f"{SRV}/ip/171.25.193.25").text) == (tone, text)    # viewer with the host pages
    r = as_user(app, "vv").get(f"{SRV}/ip/171.25.193.25")                                  # viewer of project alpha only
    assert r.status_code in (403, 404) and line(r.text) is None


def test_ip_page_hostile_address(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    for bad in ("%3Cscript%3E", "1.2.3.4%22%3E%3Cb%3E", "999.1.1.1"):
        r = own.get(f"{SRV}/ip/{bad}")
        assert r.status_code == 404 and line(r.text) is None, bad
    tone, text = line(own.get(f"{SRV}/ip/45.9.8.7").text)              # a public address nothing is known about
    assert tone == "info" and re.fullmatch(r"Nothing recorded about this address(, not blocked)?\.", text)


# ---- the project Overview (Task 7) ----
@pytest.mark.parametrize("kw, tone, text", [
    (dict(), "ok", "Nothing urgent."),
    (dict(updates=1), "info", "1 package to update."),
    (dict(p2=3, updates=4), "warn", "3 P2 findings to fix this week, 4 packages to update."),
    (dict(p1=2, containers_down=1), "bad", "2 P1 findings to fix now, 1 container not running."),
    (dict(sites_down=1, p1=1, containers_down=2, p2=9, new_errors=5, updates=7),
     "bad", "1 site down, 1 P1 finding to fix now, 2 containers not running."),
    (dict(new_errors=1), "warn", "1 new error."),
    (dict(containers_down=1, new_errors=2, updates=3), "warn", "1 container not running, 2 new errors, 3 packages to update."),
])
def test_project_sentences(kw, tone, text):
    assert verdict.project(**kw) == {"tone": tone, "text": text}


def test_project_takes_only_numbers():
    """S14: no owner, pair or updated-by can be passed in, so none can be printed."""
    import inspect
    assert set(inspect.signature(verdict.project).parameters) == {
        "p1", "p2", "sites_down", "containers_down", "new_errors", "updates"}


def test_project_line_on_the_overview_only_and_the_same_for_a_client(tmp_path):
    from tests.roles_fixture import make_client
    from tests.seed_rich import rich_app
    app, s, c = rich_app(tmp_path)
    base = f"{SRV}/project/alpha"
    own = as_user(app, "own")
    page = own.get(base).text
    tone, text = line(page)
    assert text.endswith(".") and text.count(", ") <= 2
    assert page.index('data-test="verdict"') < page.index('data-test="hub-tabs"')      # under the title
    assert line(own.get(f"{base}/fix").text) is None                    # the other tabs have no line
    assert line(as_user(app, "dd").get(base).text) == (tone, text)      # developer of alpha: the same facts
    make_client(c, "vv")                                                # vv: viewer of alpha, now not staff (S14)
    vv = as_user(app, "vv")
    assert line(vv.get(base).text) == (tone, text)
    for (name,) in c.execute("SELECT username FROM users").fetchall():
        assert not re.search(rf"\b{re.escape(name)}\b", text), name     # no person in the sentence
    r = vv.get(f"{SRV}/project/beta")                                   # a project he is not on
    assert r.status_code == 404 and line(r.text) is None


# ---- the check page (Task 8) ----
@pytest.mark.parametrize("kw, tone, text", [
    (dict(level="good"), "ok", "This check passes."),
    (dict(level="good", muted_until="2026-12-20", hint=True), "ok", "This check passes."),
    (dict(level="bad", hint=True), "bad", "A problem, see the AI suggestions on Hardening."),
    (dict(level="bad"), "bad", "A problem, no written fix yet."),
    (dict(level="warn", hint=True), "warn", "A warning, see the AI suggestions on Hardening."),
    (dict(level="warn"), "warn", "A warning, no written fix yet."),
    (dict(level="bad", muted_until="2026-12-20", hint=True), "info", "A problem, muted until 2026-12-20."),
    (dict(level="warn", muted_until="2026-12-20T10:00:00+00:00"), "info", "A warning, muted until 2026-12-20."),
    (dict(level="<b>"), "warn", "A warning, no written fix yet."),                       # unknown level: a warning
    (dict(level="bad", muted_until="<script>"), "bad", "A problem, no written fix yet."),    # not a date: ignored
])
def test_check_sentences(kw, tone, text):
    assert verdict.check(**kw) == {"tone": tone, "text": text}


def test_check_page_line(client2):
    from tests.test_posture_ui import POSTURE
    tc, s = client2
    login(tc)
    write_audit(s, audit(posture=POSTURE))
    keys = set(re.findall(r'href="/s/redwood-staging/check/([^"]+)"', tc.get("/access").text + tc.get("/host").text))
    assert keys
    for k in sorted(keys | {"docker-privileged"}):
        page = tc.get(f"/s/redwood-staging/check/{k}").text
        tone, text = line(page)
        chip = re.search(r'<span class="chip (bad|warn|good)">', page).group(1)       # the level the page shows
        if chip == "good":
            assert (tone, text) == ("ok", "This check passes."), k
            continue
        assert tone in (chip, "info") and text.startswith("A problem, " if chip == "bad" else "A warning, "), k
        if tone != "info":                                                          # same words as "How to fix"
            assert text.endswith("no written fix yet.") is ("No written fix yet;" in page), k
            assert text.endswith("see the AI suggestions on Hardening.") is ("No written fix yet;" not in page), k
        assert page.index('data-test="verdict"') < page.index("What is checked"), k
    r = tc.get("/check/nope-not-a-check")
    assert r.status_code == 404 and line(r.text) is None


def test_check_page_not_for_a_user_without_the_host_pages(tmp_path):
    app, s, c = roles_app(tmp_path)
    r = as_user(app, "vv").get(f"{SRV}/check/docker-privileged")       # viewer of project alpha only
    assert r.status_code in (403, 404) and line(r.text) is None


# ---- the vulnerability page (Task 9) ----
@pytest.mark.parametrize("kw, tone, text", [
    (dict(targets=3, days_open=12, fixes=["2.4.7-p3"], priority=1),
     "bad", "Open for 12 days on 3 targets, a fix exists: update to 2.4.7-p3."),
    (dict(targets=1, days_open=1, fixes=[], priority=2), "warn", "Open for 1 day on 1 target, no fix yet."),
    (dict(targets=2, days_open=0, fixes=["1.1", "3.0", "1.1", ""], priority=3),
     "info", "Open since today on 2 targets, a fix exists (the version differs by target)."),
    (dict(targets=1, fixes=["9" * 60], priority=4), "info", "Open on 1 target, a fix exists: update to " + "9" * 40 + "."),
    (dict(targets=1, days_open=400), "info", "Open for 400 days on 1 target, no fix yet."),
    (dict(targets=0, resolved=True), "ok", "Resolved on every target you can see."),
    (dict(targets=0), "info", "Not open on this server."),
    (dict(), "info", "Not open on this server."),
])
def test_vuln_sentences(kw, tone, text):
    assert verdict.vuln(**kw) == {"tone": tone, "text": text}


@pytest.mark.parametrize("value, want", [
    ("2026-11-18T09:00:00+00:00", 12), ("2026-11-30", 0), ("2026-12-05", 0), ("", None), (None, None),
    ("<script>", None), ("2026-13-40", None),
])
def test_days_since(value, want):
    assert verdict.days_since(value, dt.date(2026, 11, 30)) == want


def test_vuln_page_line_counts_only_the_users_targets(tmp_path):
    app, s, c = roles_app(tmp_path)
    beta = c.execute("SELECT id FROM targets WHERE name = 'beta-php'").fetchone()[0]
    c.execute("INSERT OR IGNORE INTO findings(target_id, vuln_id, pkg, installed, fixed, severity, title, first_seen,"
              " last_seen) SELECT ?, vuln_id, pkg, installed, fixed, severity, title, first_seen, last_seen"
              " FROM findings WHERE vuln_id = ? LIMIT 1", (beta, A_CVE))
    c.commit()
    shape = r"Open (for \d+ days?|since today) on (\d+) targets?, (a fix exists.*|no fix yet)\."
    own = as_user(app, "own")                  # one login per user and app: keep the client, never log in twice
    page = own.get(f"{SRV}/vuln/{A_CVE}").text
    tone, text = line(page)
    own_n = int(re.fullmatch(shape, text).group(2))
    assert page.index('data-test="verdict"') < page.index('class="grid g5 vu-facts"')
    _, text = line(as_user(app, "dd").get(f"{SRV}/vuln/{A_CVE}").text)        # developer: every project of the server
    assert re.fullmatch(shape, text)
    _, text = line(as_user(app, "vv").get(f"{SRV}/vuln/{A_CVE}").text)        # viewer of alpha only
    vv_n = int(re.fullmatch(shape, text).group(2))
    assert 1 <= vv_n < own_n                                                  # beta-php is not counted for him
    assert line(own.get(f"{SRV}/vuln/{M_CVE}").text) == ("info", "Not open on this server.")
    r = as_user(app, "v0").get(f"{SRV}/vuln/{A_CVE}")                         # no project at all: no page
    assert r.status_code in (403, 404) and line(r.text) is None


def test_vuln_page_escapes_the_fix_version(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE findings SET fixed = '<b>9.9' WHERE vuln_id = ?", (A_CVE,))     # the scanner's text: outside input
    c.commit()
    page = as_user(app, "own").get(f"{SRV}/vuln/{A_CVE}").text
    assert "update to &lt;b&gt;9.9." in line(page)[1] and "<b>9.9" not in page
