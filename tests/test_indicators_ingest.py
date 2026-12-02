"""Sentinel side of the probe 1.4 indicators: tables, ingest, events, Sentinel's own critical-hash diff (A10)."""
from __future__ import annotations

import datetime as dt
import hashlib
import json

import pytest

from sentinel import indicators, mailer, servers
from sentinel.db import connect, kv_set
from tests.test_phase23 import settings_for

AREAS_MAP = [("alpha", "/var/www/docker/alpha"), ("beta", "/var/www/docker/beta")]


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 22)
    return s, c, servers.get(c, sid)


def key(area, path, rule, sha):
    return hashlib.sha256(f"{area}|{path}|{rule}|{sha}".encode()).hexdigest()[:32]


def finding(path="/var/www/docker/alpha/pub/media/x.php", rule="eval-decode", sev="high", area="webroot",
            sha="a" * 64, baseline=False, **kw):
    return {"key": key(area, path, rule, sha), "area": area, "rule": rule, "severity": sev, "path": path,
            "sha256": sha, "snippet": kw.get("snippet", "eval(base64_decode('...'))"), "detail": kw.get("detail", ""),
            "baseline": baseline}


def payload(findings=(), critical=(), status="ok", overflow=0, as_root=True, user="root", reason=""):
    return {"schema": 1, "collected_at": "2026-11-25T10:00:00+00:00", "user": user, "as_root": as_root,
            "areas": {a: {"status": status if a != "magento_db" else "off", "reason": reason, "scope": "all",
                          "parts": []} for a in indicators.AREAS},
            "findings": list(findings), "critical": list(critical), "overflow": overflow}


def events(c, sid):
    return [dict(r) for r in c.execute("SELECT * FROM events WHERE server_id = ? AND source = 'indicators'"
                                       " ORDER BY id", (sid,))]


def test_ingest_creates_rows_and_event(env):
    s, c, srv = env
    out = indicators.ingest(c, srv, payload([finding()]), AREAS_MAP)
    assert out == {"new": 1, "gone": 0, "changed_critical": 0, "outbound": 0}
    rows = indicators.open_for(c, srv["id"])
    assert len(rows) == 1 and rows[0]["rule"] == "eval-decode" and rows[0]["scope"] == "alpha"
    ev = events(c, srv["id"])
    assert len(ev) == 1 and ev[0]["severity"] == "high" and ev[0]["kind"] == "eval-decode"
    assert "pub/media/x.php" in ev[0]["title"]
    out = indicators.ingest(c, srv, payload([finding()]), AREAS_MAP)        # the same again: nothing new
    assert out["new"] == 0 and len(events(c, srv["id"])) == 1


def test_baseline_medium_no_event(env):
    s, c, srv = env
    indicators.ingest(c, srv, payload([finding(rule="long-base64", sev="medium", baseline=True)]), AREAS_MAP)
    assert len(indicators.open_for(c, srv["id"])) == 1 and events(c, srv["id"]) == []


def test_baseline_high_raises_event(env):
    s, c, srv = env
    indicators.ingest(c, srv, payload([finding(baseline=True)]), AREAS_MAP)
    ev = events(c, srv["id"])
    assert len(ev) == 1 and ev[0]["severity"] == "high" and "baseline" in ev[0]["detail"]


def test_gone_only_when_area_ok(env):
    s, c, srv = env
    indicators.ingest(c, srv, payload([finding()]), AREAS_MAP)
    for p in (payload([], status="error"), payload([], overflow=3),
              payload([], reason="partial: budget reached, continues next run")):
        assert indicators.ingest(c, srv, p, AREAS_MAP)["gone"] == 0
        assert len(indicators.open_for(c, srv["id"])) == 1
    assert indicators.ingest(c, srv, payload([]), AREAS_MAP)["gone"] == 1
    assert indicators.open_for(c, srv["id"]) == []
    assert indicators.closed_for(c, srv["id"])[0]["gone_at"]
    indicators.ingest(c, srv, payload([finding()]), AREAS_MAP)            # back: open again, a second event
    assert len(indicators.open_for(c, srv["id"])) == 1
    assert len([e for e in events(c, srv["id"]) if e["kind"] != "area-error"]) == 2


def test_reappeared_finding_clears_ack_and_raises_event(env):
    """Review round 2 I1: reported, acknowledged, gone (cleaned), then the same file with the same content is back:
    the acknowledgement is cleared, it counts as new and raises an event (mailed by the normal rules)."""
    s, c, srv = env
    f = finding(sev="high")
    indicators.ingest(c, srv, payload([f]), AREAS_MAP)
    iid = indicators.open_for(c, srv["id"])[0]["id"]
    assert indicators.acknowledge(c, srv["id"], iid, "mm")
    indicators.ingest(c, srv, payload([f]), AREAS_MAP)                    # still there: stays acknowledged
    assert indicators.open_for(c, srv["id"]) == []
    assert indicators.ingest(c, srv, payload([]), AREAS_MAP)["gone"] == 1
    before = len(events(c, srv["id"]))
    assert indicators.ingest(c, srv, payload([f]), AREAS_MAP)["new"] == 1
    rows = indicators.open_for(c, srv["id"])
    assert [r["id"] for r in rows] == [iid] and rows[0]["ack_by"] is None and rows[0]["ack_at"] is None
    ev = events(c, srv["id"])[before:]
    assert len(ev) == 1 and ev[0]["severity"] == "high" and ev[0]["detail"].startswith("Back after it was gone.")
    assert indicators.ingest(c, srv, payload([f]), AREAS_MAP)["new"] == 0  # and only once
    assert len(events(c, srv["id"])) == before + 1


def test_reappeared_baseline_finding_is_not_baseline_any_more(env):
    s, c, srv = env
    indicators.ingest(c, srv, payload([finding(sev="medium", baseline=True)]), AREAS_MAP)
    assert events(c, srv["id"]) == []
    indicators.ingest(c, srv, payload([]), AREAS_MAP)
    indicators.ingest(c, srv, payload([finding(sev="medium", baseline=True)]), AREAS_MAP)
    ev = events(c, srv["id"])
    assert len(ev) == 1 and ev[0]["severity"] == "medium"
    assert indicators.open_for(c, srv["id"])[0]["baseline"] == 0


def test_area_turning_error_raises_one_event(env):
    s, c, srv = env
    indicators.ingest(c, srv, payload([]), AREAS_MAP)
    for _ in range(2):
        indicators.ingest(c, srv, payload([], status="error", reason="tool crashed"), AREAS_MAP)
    errs = [e for e in events(c, srv["id"]) if e["kind"] == "area-error"]
    assert len(errs) == len(indicators.AREAS) - 1 and errs[0]["severity"] == "medium"   # once per area (not the
    # magento_db one, off in payload()), not once per run
    assert "tool crashed" in errs[0]["detail"]


def test_webroot_memory_lost_is_high_every_time(env):
    """Batch 12: a broken web root memory (files.json) means a new baseline: a high event, each time it happens,
    instead of the medium "check failed" one."""
    s, c, srv = env
    lost = "web root memory too large: a new baseline starts next run"
    for status in ("error", "error", "ok", "error"):
        indicators.ingest(c, srv, payload([], status=status, reason=lost if status == "error" else ""), AREAS_MAP)
    ev = events(c, srv["id"])
    mem = [e for e in ev if e["kind"] == "webroot-memory-lost"]
    assert len(mem) == 3 and {e["severity"] for e in mem} == {"high"}
    assert "new baseline" in mem[0]["title"] and "too large" in mem[0]["detail"]
    assert not [e for e in ev if e["kind"] == "area-error" and "web root memory" in e["detail"]
                and e["title"].endswith(indicators.AREA_NAMES["webroot"])]


def test_events_per_bundle_capped_with_a_summary(env):
    """Review M6: a flood of findings is 50 events and one summary, not thousands of mails."""
    s, c, srv = env
    many = [finding(path=f"/var/www/docker/beta/pub/media/s{i}.php", sha=f"{i:064x}") for i in range(80)]
    out = indicators.ingest(c, srv, payload(many), AREAS_MAP)
    ev = events(c, srv["id"])
    assert out["new"] == 80 and len(indicators.open_for(c, srv["id"])) == 80
    assert len(ev) == indicators.MAX_EVENTS + 1
    summary = [e for e in ev if e["kind"] == "many-findings"]
    assert len(summary) == 1 and summary[0]["severity"] == "high" and "30 more" in summary[0]["title"]
    big = [finding(path=f"/x/{i}", sha=f"{i:064x}") for i in range(indicators.MAX_FINDINGS + 100)]
    indicators.ingest(c, srv, payload(big), AREAS_MAP)
    assert c.execute("SELECT COUNT(*) FROM indicators WHERE path LIKE '/x/%'").fetchone()[0] == indicators.MAX_FINDINGS


def test_insane_numbers_are_clamped(env):
    """Review M7: a size sqlite cannot store, or a bool as overflow, never breaks the ingest."""
    s, c, srv = env
    crit = {"path": "/var/www/docker/beta/pub/index.php", "sha256": "1" * 64, "size": 1 << 70, "mtime": 0}
    indicators.ingest(c, srv, payload([finding()], critical=[crit]), AREAS_MAP)
    assert c.execute("SELECT size FROM indicator_hashes").fetchone()[0] is None
    p = payload([])
    p["overflow"] = True
    assert indicators.ingest(c, srv, p, AREAS_MAP)["gone"] == 0       # not a count: the list counts as trimmed
    p["overflow"] = -1
    assert indicators.ingest(c, srv, p, AREAS_MAP)["gone"] == 0


def test_same_path_new_sha_is_new_finding(env):
    s, c, srv = env
    indicators.ingest(c, srv, payload([finding()]), AREAS_MAP)
    out = indicators.ingest(c, srv, payload([finding(sha="b" * 64)]), AREAS_MAP)
    assert out == {"new": 1, "gone": 1, "changed_critical": 0, "outbound": 0}
    assert [r["sha256"] for r in indicators.open_for(c, srv["id"])] == ["b" * 64]
    assert len(events(c, srv["id"])) == 2


def test_critical_hash_change_found_by_sentinel(env):
    s, c, srv = env
    crit = {"path": "/var/www/docker/beta/pub/index.php", "sha256": "1" * 64, "size": 900, "mtime": 0}
    assert indicators.ingest(c, srv, payload(critical=[crit]), AREAS_MAP)["changed_critical"] == 0
    assert indicators.ingest(c, srv, payload(critical=[crit]), AREAS_MAP)["changed_critical"] == 0
    # the probe's own baseline was wiped (no finding sent), the hash differs from Sentinel's copy
    out = indicators.ingest(c, srv, payload(critical=[dict(crit, sha256="2" * 64)]), AREAS_MAP)
    assert out["changed_critical"] == 1
    rows = indicators.open_for(c, srv["id"])
    assert [(r["rule"], r["severity"], r["area"], r["scope"]) for r in rows] == [
        ("critical-file-changed", "high", "webroot", "beta")]
    assert rows[0]["snippet"] == ""
    ev = events(c, srv["id"])
    assert len(ev) == 1 and ev[0]["kind"] == "critical-file-changed" and ev[0]["scope"] == "beta"
    # the next run does not report it, but the Sentinel-made finding stays until acknowledged
    indicators.ingest(c, srv, payload(critical=[dict(crit, sha256="2" * 64)]), AREAS_MAP)
    assert len(indicators.open_for(c, srv["id"])) == 1


def test_critical_change_back_to_earlier_content_raises_event(env):
    """Review round 3 I1: O → X (ack) → O (ack) → X again: the row of X is reopened with an event."""
    s, c, srv = env
    crit = {"path": "/var/www/docker/beta/app/etc/env.php", "sha256": "1" * 64}
    x = dict(crit, sha256="2" * 64)

    def ack_all():
        for r in indicators.open_for(c, srv["id"]):
            assert indicators.acknowledge(c, srv["id"], r["id"], "mm")

    indicators.ingest(c, srv, payload(critical=[crit]), AREAS_MAP)
    indicators.ingest(c, srv, payload(critical=[x]), AREAS_MAP)
    ack_all()
    indicators.ingest(c, srv, payload(critical=[crit]), AREAS_MAP)
    ack_all()
    before = len(events(c, srv["id"]))
    assert before == 2
    out = indicators.ingest(c, srv, payload(critical=[x]), AREAS_MAP)
    assert out["changed_critical"] == 1 and out["new"] == 1
    ev = events(c, srv["id"])[before:]
    assert len(ev) == 1 and ev[0]["detail"].startswith("Changed back to a content seen before.")
    rows = indicators.open_for(c, srv["id"])
    assert len(rows) == 1 and rows[0]["sha256"] == "2" * 64 and rows[0]["ack_at"] is None


def test_process_back_after_gone_reopens_quietly_keeping_ack(env):
    """Review round 3 I2 (Alix, batch 14): processes/network/tmp/logins come and go: no event, ack kept."""
    s, c, srv = env
    f = finding(path="pid:1234 /usr/bin/xmrig", rule="process-miner", area="processes", sev="high")
    indicators.ingest(c, srv, payload([f]), AREAS_MAP)
    iid = indicators.open_for(c, srv["id"])[0]["id"]
    assert indicators.acknowledge(c, srv["id"], iid, "mm")
    indicators.ingest(c, srv, payload([]), AREAS_MAP)
    before = len(events(c, srv["id"]))
    assert indicators.ingest(c, srv, payload([f]), AREAS_MAP)["new"] == 0
    assert len(events(c, srv["id"])) == before and indicators.open_for(c, srv["id"]) == []
    row = indicators.get(c, srv["id"], iid)
    assert row["gone_at"] is None and row["ack_by"] == "mm"


def test_event_scope_is_area_of_path(env):
    s, c, srv = env
    indicators.ingest(c, srv, payload([
        finding(), finding(path="/var/www/docker/alphabet/x.php"), finding(path="crontab:www", area="crontab",
                                                                           rule="shell-dev-tcp")]), AREAS_MAP)
    assert [e["scope"] for e in events(c, srv["id"])] == ["alpha", "server", "server"]
    assert [e["ref"] for e in events(c, srv["id"])] == ["/host/indicators?project=alpha", "/host/indicators", "/host/indicators"]
    assert len(indicators.open_for(c, srv["id"], scope="alpha")) == 1


def test_ack_keeps_row_hides_from_open(env):
    s, c, srv = env
    indicators.ingest(c, srv, payload([finding()]), AREAS_MAP)
    iid = indicators.open_for(c, srv["id"])[0]["id"]
    assert not indicators.acknowledge(c, srv["id"] + 1, iid, "mm")              # another server's id: no
    assert indicators.acknowledge(c, srv["id"], iid, "mm")
    assert not indicators.acknowledge(c, srv["id"], iid, "mm")                  # once
    assert indicators.open_for(c, srv["id"]) == []
    row = indicators.closed_for(c, srv["id"])[0]
    assert row["ack_by"] == "mm" and row["ack_at"] and row["gone_at"] is None


def test_availability_from_latest_bundle(env):
    s, c, srv = env
    p = payload(as_root=False, user="oakdale")
    p["areas"]["crontab"]["parts"] = [{"name": "other users' crontabs", "status": "needs-root"}]
    p["areas"]["persistence"]["scope"] = "own-user"
    p["areas"]["processes"] = {"status": "needs-root", "reason": "hidepid", "scope": "all", "parts": []}
    indicators.ingest(c, srv, p, AREAS_MAP)
    p2 = payload(as_root=False, user="oakdale")
    p2["areas"]["processes"] = {"status": "bogus", "reason": 5, "scope": "x", "parts": [{"name": 1}]}
    del p2["areas"]["tmp"]
    indicators.ingest(c, srv, p2, AREAS_MAP)
    av = {a[0]: a for a in indicators.availability(c, srv["id"])}
    assert list(av) == list(indicators.AREAS)
    assert av["processes"] == ("processes", "error", "all", "", [])         # unknown status → error
    assert av["crontab"][4] == []                                           # the latest bundle wins
    assert av["magento_db"][1] == "off"
    assert indicators.probe_user(c, srv["id"]) == ("oakdale", False)


def test_bad_findings_are_dropped(env):
    s, c, srv = env
    bad = [finding(sev="critical"), dict(finding(), key="x"), dict(finding(), area="kernel"), "nope",
           dict(finding(), rule="Bad Rule!")]
    indicators.ingest(c, srv, payload(bad + [finding(snippet="<b>" * 200)]), AREAS_MAP)
    rows = indicators.open_for(c, srv["id"])
    assert len(rows) == 1 and len(rows[0]["snippet"]) == 200


def _mail_env(s, c, srv, monkeypatch):
    c.execute("INSERT INTO users(username, pw_hash, role, email) VALUES('own', 'x', 'admin', ?)",
              (mailer_owner := "owner@redwood.example",))
    c.commit()
    sent = []
    monkeypatch.setattr(mailer, "recipients", lambda conn, settings, server: [(mailer_owner, {"*"})])
    monkeypatch.setattr(mailer, "_send_event_mail", lambda conn, settings, addr, rows, hostname, server:
                        sent.append([r["severity"] for r in rows]) or "subject")
    return sent


def test_low_indicator_event_not_mailed(env, monkeypatch):
    s, c, srv = env
    sent = _mail_env(s, c, srv, monkeypatch)
    indicators.ingest(c, srv, payload([finding(rule="authorized-key", sev="low", area="persistence",
                                               path="/home/oakdale/.ssh/authorized_keys")]), AREAS_MAP)
    assert len(events(c, srv["id"])) == 1
    assert mailer.send_events(c, s) == "nothing new" and sent == []


def test_known_port_outbound_is_page_only_and_pruned(env, monkeypatch):
    s, c, srv = env
    sent = _mail_env(s, c, srv, monkeypatch)
    row = finding(path="1.1.1.1:443", rule="network-outbound-known-port", sev="low", area="network", sha="b" * 64,
                  snippet="")
    out = indicators.ingest(c, srv, payload([row]), AREAS_MAP)
    assert out["new"] == 1 and events(c, srv["id"]) == []
    assert [r["rule"] for r in indicators.open_for(c, srv["id"])] == ["network-outbound-known-port"]
    assert mailer.send_events(c, s) == "nothing new" and sent == []
    indicators.ingest(c, srv, payload([]), AREAS_MAP)                # the connection ended: gone
    assert indicators.open_for(c, srv["id"]) == []
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=15)).isoformat(timespec="seconds")
    c.execute("UPDATE indicators SET gone_at = ?", (old,))
    keep = finding(path="/var/www/docker/alpha/pub/media/y.php", sha="c" * 64)
    indicators.ingest(c, srv, payload([keep]), AREAS_MAP)
    c.execute("UPDATE indicators SET gone_at = ? WHERE rule = 'eval-decode'", (old,))
    indicators.ingest(c, srv, payload([]), AREAS_MAP)
    assert [r["rule"] for r in c.execute("SELECT rule FROM indicators")] == ["eval-decode"]   # only quiet rows go


def test_medium_indicator_event_uses_15_min_throttle(env, monkeypatch):
    s, c, srv = env
    sent = _mail_env(s, c, srv, monkeypatch)
    ago = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=10)).isoformat(timespec="seconds")
    kv_set(c, mailer._kv("events_mailed", srv), ago)
    indicators.ingest(c, srv, payload([finding(rule="new-php-file", sev="medium")]), AREAS_MAP)
    assert "throttled" in mailer.send_events(c, s) and sent == []
    indicators.ingest(c, srv, payload([finding(rule="new-php-file", sev="medium"), finding()]), AREAS_MAP)
    mailer.send_events(c, s)                                    # a high one waits: the 5-minute throttle applies
    assert sent == [["high", "medium"]]


def test_receiver_ingests_indicators(tmp_path):
    from fastapi.testclient import TestClient

    from sentinel.web import create_app
    from tests.test_probe_api import bundle, post
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, token = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 22)
    c.execute("UPDATE servers SET ind_enabled = 1 WHERE id = ?", (sid,))
    c.commit()
    tc = TestClient(create_app(s))
    ind = json.dumps(payload([finding()])).encode()
    assert post(tc, token, bundle(files={"indicators.json": ind})).status_code == 200
    assert len(indicators.open_for(c, sid)) == 1
    bad = b'{"schema": 2}'
    c.execute("UPDATE servers SET last_upload_at = NULL WHERE id = ?", (sid,))
    c.commit()
    assert post(tc, token, bundle(files={"indicators.json": bad})).status_code == 200       # audit still counts


# --- A11: the probe file itself and the plain-user heartbeat ------------------------------------------------

def add_release(c, seq, sha):
    c.execute("INSERT INTO probe_releases(seq, version, sha256, size, manifest, min_from_seq, needs_reinstall,"
              " min_python, released_at, changelog, uploaded_at) VALUES(?, ?, ?, 1, '{}', 1, 0, '3.9', 'x', '', 'x')",
              (seq, f"1.{seq}.0", sha))
    c.commit()


def upload(c, srv, sha):
    servers.record_status(c, servers.get(c, srv["id"]), {"version": "1.4.0", "sha256": sha}, {"version": "1.4.0"})


def probe_events(c, sid, kind):
    return [e for e in events(c, sid) if e["kind"] == kind]


def test_unknown_probe_sha_raises_high_event_once(env):
    s, c, srv = env
    add_release(c, 3, "3" * 64)
    upload(c, srv, "e" * 64)
    upload(c, srv, "e" * 64)
    ev = probe_events(c, srv["id"], "probe_file_changed")
    assert len(ev) == 1 and ev[0]["severity"] == "high"
    assert ev[0]["title"] == "Probe file changed without a release" and "e" * 64 in ev[0]["detail"]


def test_known_release_sha_no_event(env, monkeypatch):
    s, c, srv = env
    upload(c, srv, "e" * 64)                                    # no signed release yet: nothing to compare with
    add_release(c, 3, "3" * 64)
    upload(c, srv, "3" * 64)
    monkeypatch.setattr(servers, "release_sha256", lambda: "4" * 64)
    upload(c, srv, "4" * 64)                                    # the file shipped with this Sentinel
    upload(c, srv, "not-a-sha")
    assert probe_events(c, srv["id"], "probe_file_changed") == []


def test_sha_change_to_unknown_again_new_event(env):
    s, c, srv = env
    add_release(c, 3, "3" * 64)
    for sha in ("e" * 64, "e" * 64, "d" * 64, "3" * 64, "d" * 64):
        upload(c, srv, sha)
    assert [e["detail"].split()[7] for e in probe_events(c, srv["id"], "probe_file_changed")] == [
        "e" * 64 + ",", "d" * 64 + ",", "d" * 64 + ","]


def test_plain_user_late_heartbeat_is_high(env):
    s, c, srv = env
    now = dt.datetime.now(dt.timezone.utc)
    late = (now - dt.timedelta(hours=4)).isoformat(timespec="seconds")
    c.execute("UPDATE servers SET last_upload_at = ? WHERE id = ?", (late, srv["id"]))
    c.commit()
    assert not indicators.check_heartbeat(c, s, servers.get(c, srv["id"]))      # unknown mode (root?): page only
    indicators.ingest(c, srv, payload(as_root=False, user="oakdale"), AREAS_MAP)
    c.execute("UPDATE servers SET last_upload_at = ? WHERE id = ?", (late, srv["id"]))
    c.commit()
    assert indicators.check_heartbeat(c, s, servers.get(c, srv["id"]))
    assert not indicators.check_heartbeat(c, s, servers.get(c, srv["id"]))      # once per late spell
    ev = probe_events(c, srv["id"], "probe_late")
    assert len(ev) == 1 and ev[0]["severity"] == "high" and ev[0]["scope"] == "server"
    fresh = now.isoformat(timespec="seconds")
    c.execute("UPDATE servers SET last_upload_at = ? WHERE id = ?", (fresh, srv["id"]))
    c.commit()
    assert not indicators.check_heartbeat(c, s, servers.get(c, srv["id"]))
    later = now + dt.timedelta(hours=4)
    assert indicators.check_heartbeat(c, s, servers.get(c, srv["id"]), later)  # late again: a new event
    # a root probe that is late keeps the page light only
    indicators.ingest(c, srv, payload(as_root=True), AREAS_MAP)
    c.execute("UPDATE servers SET last_upload_at = ? WHERE id = ?", (late, srv["id"]))
    c.commit()
    assert not indicators.check_heartbeat(c, s, servers.get(c, srv["id"]))


def test_watch_runs_heartbeat_check(env, monkeypatch):
    s, c, srv = env
    from sentinel import watch
    seen = []
    monkeypatch.setattr(indicators, "check_heartbeat", lambda conn, settings, server: seen.append(server["slug"]))
    watch.run_once(s, mail=False)
    assert seen == ["meridian"]


def test_watch_ages_samples_out_without_uploads(env):
    """Review M9: a server that stopped uploading still loses its samples after 30 days."""
    import os
    import time

    from sentinel import watch
    s, c, srv = env
    d = indicators.samples_dir(s, srv["slug"])
    d.mkdir(parents=True)
    old = d / ("a" * 64)
    old.write_bytes(b"x")
    os.utime(old, (time.time() - 31 * 86400,) * 2)
    watch.run_once(s, mail=False)
    assert not old.exists()


# --- batch 11.3: the server's own allowed script hosts ------------------------------------------------------------

def script(host, where="cms_block:7:footer"):
    f = finding(path=f"db:shop:{where} script {host}", rule="db-external-script", area="magento_db",
                sha="d" * 64, snippet=f'<script src="https://{host}/x.js">', detail=f"{where}: script from {host}")
    f["host"] = host
    return f


def test_parse_script_hosts_hostnames_only():
    got, bad = indicators.parse_script_hosts("CDN.Example.com\n*.shop.example, cdn.example.com.\n"
                                             "https://x.example/a\n1.2.3.4\nlocalhost\nexample.com:443")
    assert got == ["cdn.example.com", "shop.example"]
    assert bad == ["https://x.example/a", "1.2.3.4", "localhost", "example.com:443"]
    assert indicators.parse_script_hosts("a" * 300 + ".com")[0] == []


def test_parse_script_hosts_refuses_shared_suffixes():
    """Review round 2 M4: allowing github.io (or co.uk, cloudfront.net, ...) would allow every attacker's site
    under it; a full subdomain is fine."""
    got, bad = indicators.parse_script_hosts("github.io acme.github.io *.cloudfront.net d1x.cloudfront.net co.uk "
                                             "shop.co.uk s3.amazonaws.com bucket.s3.amazonaws.com herokuapp.com "
                                             "netlify.app vercel.app azurewebsites.net appspot.com blogspot.com "
                                             "firebaseapp.com web.app pages.dev workers.dev storage.googleapis.com")
    assert got == ["acme.github.io", "d1x.cloudfront.net", "shop.co.uk", "bucket.s3.amazonaws.com"]
    assert len(bad) == 15 and all(b.endswith("(shared by many sites: give the full subdomain)") for b in bad)
    assert bad[0].startswith("github.io ")


def test_shared_suffix_saved_earlier_is_ignored(env):
    s, c, srv = env
    c.execute("UPDATE servers SET ind_script_hosts = ? WHERE id = ?", ("github.io\nacme.github.io", srv["id"]))
    srv = dict(c.execute("SELECT * FROM servers WHERE id = ?", (srv["id"],)).fetchone())
    assert indicators.script_hosts(srv) == ["acme.github.io"]
    indicators.ingest(c, srv, payload([script("evil.github.io"), script("acme.github.io", "cms_page:2")]), AREAS_MAP)
    assert [r["host"] for r in indicators.open_for(c, srv["id"])] == ["evil.github.io"]


def test_script_host_regex_is_linear():
    import time as _t
    t = _t.process_time()
    for text in ("a-" * 5000, "a." * 5000 + "-", ("a" * 61 + ".") * 100 + "1"):
        indicators.RE_HOSTNAME.fullmatch(text)
        indicators.parse_script_hosts(text)
    assert _t.process_time() - t < 1


def test_server_script_hosts_applied_at_ingest(env):
    s, c, srv = env
    out = indicators.set_script_hosts(c, srv, ["trusted.example"], "own", "127.0.0.1")
    assert out["added"] == ["trusted.example"]
    srv = servers.get(c, srv["id"])
    indicators.ingest(c, srv, payload([script("cdn.trusted.example"), script("evil.example")]), AREAS_MAP)
    assert [r["host"] for r in indicators.open_for(c, srv["id"])] == ["evil.example"]
    assert [e["title"] for e in events(c, srv["id"])] == [
        "Indicator db-external-script (magento_db): db:shop:cms_block:7:footer script evil.example"]
    assert c.execute("SELECT detail FROM audit WHERE action = 'indicator script hosts'").fetchone()[0] == \
        "meridian: added trusted.example"


def test_changing_script_hosts_regrades_without_probe(env):
    s, c, srv = env
    indicators.ingest(c, srv, payload([script("evil.example"), script("pay.example")]), AREAS_MAP)
    assert len(indicators.open_for(c, srv["id"])) == 2
    out = indicators.set_script_hosts(c, servers.get(c, srv["id"]), ["pay.example"], "own", None)
    assert out["closed"] == 1
    assert [r["host"] for r in indicators.open_for(c, srv["id"])] == ["evil.example"]
    # the same bundle again: the allowed one stays closed even when the area is partial
    srv = servers.get(c, srv["id"])
    indicators.ingest(c, srv, payload([script("evil.example"), script("pay.example")], reason=indicators.PARTIAL),
                      AREAS_MAP)
    assert [r["host"] for r in indicators.open_for(c, srv["id"])] == ["evil.example"]
    # taken off the list: the next bundle that still has it opens it again
    indicators.set_script_hosts(c, srv, [], "own", None)
    srv = servers.get(c, srv["id"])
    indicators.ingest(c, srv, payload([script("evil.example"), script("pay.example")]), AREAS_MAP)
    assert sorted(r["host"] for r in indicators.open_for(c, srv["id"])) == ["evil.example", "pay.example"]


def test_script_hosts_capped(env):
    s, c, srv = env
    with pytest.raises(ValueError):
        indicators.set_script_hosts(c, srv, [f"h{i}.example" for i in range(101)], "own", None)


def test_host_field_only_for_script_rule(env):
    s, c, srv = env
    f = finding()
    f["host"] = "evil.example"
    bad = script("x.example")
    bad["host"] = "not a host"
    indicators.ingest(c, srv, payload([f, bad]), AREAS_MAP)
    assert {r["rule"]: r["host"] for r in indicators.open_for(c, srv["id"])} == {
        "eval-decode": None, "db-external-script": None}


def test_polyshell_is_critical_on_import(env):
    s, c, srv = env
    shell = finding("/var/www/docker/alpha/pub/media/custom_options/quote/a/x.jpg", rule="polyshell-custom-options",
                    snippet="<?php system(")
    indicators.ingest(c, srv, payload([finding(), shell]), AREAS_MAP)
    rows = indicators.open_for(c, srv["id"])
    assert [(r["rule"], r["severity"]) for r in rows][0] == ("polyshell-custom-options", "critical")   # sorted first
    assert {e["kind"]: e["severity"] for e in events(c, srv["id"])} == {"polyshell-custom-options": "critical",
                                                                       "eval-decode": "high"}
    assert indicators.open_counts(c, srv["id"]) == (2, 2)
