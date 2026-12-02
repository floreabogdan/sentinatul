"""staging-on-probe A4: parity of the probe (rs-shadow) with the old collector on redwood-staging."""
from __future__ import annotations

import copy
import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from sentinel import hostaudit, importer, parity, servers
from sentinel.db import connect
from tests.test_phase23 import settings_for
from tests.test_sentinel import csrf, login, member

ROOT = Path(__file__).resolve().parent.parent
NOW = dt.datetime(2026, 11, 25, 12, 0, tzinfo=dt.timezone.utc)


def vuln(vid, pkg, sev, ver="1"):
    return {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": ver, "Severity": sev}


def report(os_vulns=(), lib_vulns=(), pkgs=100):
    res = [{"Target": "os", "Class": "os-pkgs", "Packages": [{"Name": f"p{i}"} for i in range(pkgs)],
            "Vulnerabilities": list(os_vulns)}]
    if lib_vulns:
        res.append({"Target": "app", "Class": "lang-pkgs", "Vulnerabilities": list(lib_vulns)})
    return {"Results": res}


BASE = {
    ("host", "redwood-staging"): report([vuln("CVE-1", "openssl", "HIGH")], pkgs=500),
    ("kernel", "6.1.0-28-amd64"): report([vuln("CVE-K1", "linux", "UNKNOWN")], pkgs=1),
    ("image", "nginx:1.27"): report([vuln("CVE-2", "libc", "CRITICAL")]),
    ("image", "redis:7"): report([vuln("CVE-3", "zlib", "LOW")]),
    ("lockfile", "shop/composer.lock"): report([vuln("CVE-4", "guzzle", "MEDIUM")]),
}


def write_run(base: Path, stamp: str, scans: dict, server: str | None = None) -> Path:
    run = base / stamp
    run.mkdir(parents=True)
    meta = {"collected_at": "2026-11-25T04:30:00+00:00", "hostname": "redwood-staging", "scans": []}
    if server:
        meta["server"] = server
    for i, ((kind, name), rep) in enumerate(scans.items()):
        f = f"{kind}-{i}.json"
        (run / f).write_text(json.dumps(rep))
        meta["scans"].append({"kind": kind, "name": name, "file": f, "ok": True,
                              **({"project": name.split("/")[0]} if kind == "lockfile" else {})})
    (run / "meta.json").write_text(json.dumps(meta))
    return run


AUDIT = {
    "collected_at": "2026-11-25T11:07:00+00:00", "as_root": True,
    "sshd": {"passwordauthentication": "no", "permitrootlogin": "prohibit-password"},
    "users": [{"name": "dev", "uid": 1000, "login_shell": True}],
    "sudo": {"rules": [], "groups": {}},
    "fail2ban": {"jails": [{"jail": "sshd", "banned_now": 2}]},
    "listeners": [{"proto": "tcp", "port": 443, "public": True, "process": "docker-proxy"}],
    "firewall": {"ufw": "Status: inactive", "iptables_input_policy": "ACCEPT"},
    "updates": {"security": 0},
    "certs": [{"cn": "a.ro", "days_left": 60, "expires": "2027-01-24"}],
    "lynis": {"hardening_index": 71, "warnings": [], "suggestions": []},
    "ssh_keys": [{"user": "dev", "fingerprint": "SHA256:aaa", "comment": "alix"}],
    "logins": {"days": 30, "by_key": {"SHA256:aaa": {"last": "2026-11-25T09:00:00+00:00"}},
               "accepted": [{"user": "dev", "ip": "66.77.77.30", "ts": "2026-11-25T09:00:00+00:00",
                             "method": "publickey", "fingerprint": "SHA256:aaa"}],
               "failed": {"hourly_24h": [["2026-11-25T08:00", 4], ["2026-11-25T09:00", 7]]}},
}


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    hostaudit._cache.clear()
    sid, _ = servers.add_shadow(c, s)
    yield s, c, sid
    c.close()


def load(s, c, local=None, probe=None, audit_local=None, audit_probe=None):
    """Import a collector run for server 1 and a probe run for rs-shadow, write both audits."""
    importer.import_run(c, write_run(s.inbox, "20261125T043000Z", local if local is not None else BASE))
    importer.import_run(c, write_run(s.inbox / "rs-shadow", "20261125T043500Z",
                                     probe if probe is not None else BASE, server="rs-shadow"))
    hostaudit._cache.clear()
    (s.host_dir / "audit.json").write_text(json.dumps(audit_local or AUDIT))
    shadow_dir = s.host_dir / "servers" / "rs-shadow"
    shadow_dir.mkdir(parents=True, exist_ok=True)
    (shadow_dir / "audit.json").write_text(json.dumps(audit_probe or AUDIT))


def by_id(rows):
    return {r.id: r for r in rows}


def test_parity_equal_counts_ok(env):
    s, c, _ = env
    load(s, c)
    rows = by_id(parity.compare(c, s, now_=NOW))
    for item in ("host-packages", "kernel", "images", "lockfiles", "checks", "ssh-keys", "logins", "certs",
                 "lynis", "fail2ban-firewall-ports"):
        assert rows[item].ok is True, (item, rows[item])
    assert rows["image-libs"].ok is None and "1.6" in rows["image-libs"].note
    assert rows["images"].local == rows["images"].probe == "2 images"


def test_parity_image_diff_flagged_with_names(env):
    s, c, _ = env
    probe = dict(BASE)
    del probe[("image", "redis:7")]
    probe[("image", "mysql:8")] = report()
    probe[("image", "nginx:1.27")] = report([vuln("CVE-2", "libc", "CRITICAL"), vuln("CVE-9", "curl", "HIGH")])
    load(s, c, probe=probe)
    row = by_id(parity.compare(c, s, now_=NOW))["images"]
    assert row.ok is False
    assert "only collector: redis:7" in row.note and "only probe: mysql:8" in row.note
    assert "nginx:1.27 (C1 vs C1 H1)" in row.note


def test_parity_image_libraries_of_the_collector_ignored(env):
    s, c, _ = env
    local = dict(BASE)       # `trivy image` also finds libraries; the probe (until 1.6) only OS packages
    local[("image", "nginx:1.27")] = report([vuln("CVE-2", "libc", "CRITICAL")], [vuln("CVE-L", "lodash", "HIGH")])
    load(s, c, local=local)
    assert by_id(parity.compare(c, s, now_=NOW))["images"].ok is True


def test_parity_check_status_diff(env):
    s, c, _ = env
    other = copy.deepcopy(AUDIT)
    other["sshd"]["passwordauthentication"] = "yes"
    load(s, c, audit_probe=other)
    row = by_id(parity.compare(c, s, now_=NOW))["checks"]
    assert row.ok is False and "ssh-passwords (good vs bad)" in row.note


def test_parity_missing_lynis_flagged(env):
    s, c, _ = env
    other = copy.deepcopy(AUDIT)
    other["lynis"] = None
    load(s, c, audit_probe=other)
    row = by_id(parity.compare(c, s, now_=NOW))["lynis"]
    assert row.ok is False and row.probe == "-" and "no Lynis report" in row.note
    other["lynis"] = {"hardening_index": 73}
    load_audit_only(s, other)
    assert by_id(parity.compare(c, s, now_=NOW))["lynis"].ok is True          # ±2
    other["lynis"] = {"hardening_index": 74}
    load_audit_only(s, other)
    assert by_id(parity.compare(c, s, now_=NOW))["lynis"].ok is False


def load_audit_only(s, probe_audit):
    hostaudit._cache.clear()
    (s.host_dir / "servers" / "rs-shadow" / "audit.json").write_text(json.dumps(probe_audit))


def test_parity_package_tolerance(env):
    s, c, _ = env
    probe = dict(BASE)
    probe[("host", "redwood-staging")] = report([vuln("CVE-1", "openssl", "HIGH")], pkgs=510)     # +2 %
    load(s, c, probe=probe)
    assert by_id(parity.compare(c, s, now_=NOW))["host-packages"].ok is True


def test_parity_package_tolerance_exceeded(env):
    s, c, _ = env
    probe = dict(BASE)
    probe[("host", "redwood-staging")] = report([vuln("CVE-1", "openssl", "HIGH")], pkgs=520)     # +4 %
    load(s, c, probe=probe)
    row = by_id(parity.compare(c, s, now_=NOW))["host-packages"]
    assert row.ok is False and row.local.startswith("500 pkgs") and row.probe.startswith("520 pkgs")


def test_parity_logins_only_the_common_window(env):
    s, c, _ = env
    other = copy.deepcopy(AUDIT)          # the probe ran later: a login after the collector's audit is not a diff
    other["collected_at"] = "2026-11-25T11:40:00+00:00"
    other["logins"]["accepted"].append({"user": "dev", "ip": "66.77.77.30", "ts": "2026-11-25T11:30:00+00:00",
                                        "method": "publickey"})
    other["logins"]["failed"]["hourly_24h"].append(["2026-11-25T11:00", 3])
    load(s, c, audit_probe=other)
    assert by_id(parity.compare(c, s, now_=NOW))["logins"].ok is True
    other["logins"]["failed"]["hourly_24h"][0] = ["2026-11-25T08:00", 5]
    load_audit_only(s, other)
    row = by_id(parity.compare(c, s, now_=NOW))["logins"]
    assert row.ok is False and "2026-11-25T08:00" in row.note


def test_parity_kernel_missing_says_so(env):
    s, c, _ = env
    load(s, c, local={}, probe={})
    assert by_id(parity.compare(c, s, now_=NOW))["kernel"].note == "no kernel scan on either side"


def test_parity_no_shadow_yet(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    rows = parity.compare(c, s, now_=NOW)
    assert all(r.ok is not True for r in rows if r.id != "image-libs")
    assert "server add-shadow" in by_id(rows)["images"].note


def uploads(c, sid, start, hours, monkeypatch, skip=(), seq_at=None):
    """Hourly uploads of the probe on `sid` from `start` for `hours` hours (except the hours in `skip`);
    from hour `seq_at` on it reports release 3 instead of 2 (a new probe installed mid-week)."""
    for h in range(hours):
        if h in skip:
            continue
        t = (start + dt.timedelta(hours=h)).isoformat(timespec="seconds")
        monkeypatch.setattr(servers, "_now", lambda t=t: t)
        seq = 3 if seq_at is not None and h >= seq_at else 2
        servers.record_status(c, servers.get(c, sid), identity={"version": "1.3.0", "sha256": "ab"},
                              status={"version": "1.3.0", "release_seq": seq})


def test_parity_uploads_7d(env, monkeypatch):
    s, c, sid = env
    uploads(c, sid, NOW - dt.timedelta(days=8), 8 * 24, monkeypatch)
    row = by_id(parity.compare(c, s, now_=NOW))["uploads-7d"]
    assert row.ok is True and row.probe == "8.0 days without a gap over 3 h" and row.note == ""


def test_parity_uploads_7d_survives_a_new_release(env, monkeypatch):
    """Alix, batch 10: only upload gaps count; a probe update during the shadow week does not restart it."""
    s, c, sid = env
    uploads(c, sid, NOW - dt.timedelta(days=8), 8 * 24, monkeypatch, seq_at=4 * 24)
    srv = servers.get(c, sid)
    assert srv["release_since"] > (NOW - dt.timedelta(days=5)).isoformat()      # the canary clock did restart
    assert by_id(parity.compare(c, s, now_=NOW))["uploads-7d"].ok is True


def test_parity_uploads_7d_gap_restarts(env, monkeypatch):
    s, c, sid = env
    # a 4 h hole (3 missed uploads) 3 days ago
    uploads(c, sid, NOW - dt.timedelta(days=8), 8 * 24, monkeypatch, skip=(5 * 24, 5 * 24 + 1, 5 * 24 + 2))
    row = by_id(parity.compare(c, s, now_=NOW))["uploads-7d"]
    assert row.ok is False and "gap of 4 h 0 min" in row.note and "of 7 days" in row.note
    # a 2 h hole does not count
    c.execute("UPDATE servers SET upload_streak_since = NULL, last_upload_at = NULL WHERE id = ?", (sid,))
    c.commit()
    uploads(c, sid, NOW - dt.timedelta(days=8), 8 * 24, monkeypatch, skip=(5 * 24,))
    assert by_id(parity.compare(c, s, now_=NOW))["uploads-7d"].ok is True


def test_parity_uploads_7d_silent_now(env, monkeypatch):
    s, c, sid = env
    uploads(c, sid, NOW - dt.timedelta(days=9), 8 * 24, monkeypatch)            # stopped a day ago
    row = by_id(parity.compare(c, s, now_=NOW))["uploads-7d"]
    assert row.ok is False and "older than 3 h" in row.note


def test_parity_cli_prints_table(env):
    s, c, _ = env
    load(s, c)
    env_ = {**os.environ, "SENTINEL_DB": str(s.db_path), "SENTINEL_INBOX": str(s.inbox),
            "SENTINEL_HOST_DIR": str(s.host_dir)}
    out = subprocess.run([sys.executable, "-m", "sentinel", "parity"], cwd=ROOT, env=env_, capture_output=True,
                         text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert "host-packages" in out.stdout and "images" in out.stdout and "difference" in out.stdout


# ---------------------------------------------------------------- A5: the written checklist

SPEC_IDS = ("host-packages", "kernel", "images", "image-libs", "lockfiles", "checks", "ssh-keys", "logins", "certs",
            "lynis", "fail2ban-firewall-ports", "act-ban", "act-restart", "act-update", "act-key", "uploads-7d",
            "canary", "alix")


def test_checklist_ids_fixed():
    assert tuple(i.id for i in parity.CHECKLIST) == SPEC_IDS
    assert parity.CHECKLIST[-1].id == parity.LAST == "alix"
    assert {i.id for i in parity.CHECKLIST if not i.auto} == {"act-ban", "act-restart", "act-update", "act-key", "alix"}


def test_every_auto_item_has_a_report_row(env):
    s, c, _ = env
    report = {r.id for r in parity.compare(c, s, now_=NOW)}
    assert {i.id for i in parity.CHECKLIST if i.auto} <= report


def test_alix_item_last(env):
    s, c, _ = env
    with pytest.raises(parity.ChecklistError):
        parity.tick(c, "alix", "alix")
    for i in parity.CHECKLIST[:-1]:
        parity.tick(c, i.id, "alix")
    assert not parity.green(c)
    parity.tick(c, "alix", "alix", "collector can go")
    assert parity.green(c)


def test_green_only_when_all_ticked(env):
    s, c, _ = env
    for i in parity.CHECKLIST:
        if i.id != "alix":
            parity.tick(c, i.id, "alix")
    parity.tick(c, "alix", "alix")
    parity.untick(c, "kernel", "alix")
    assert not parity.green(c)
    assert "alix" not in parity.ticks(c)          # unticking any item reopens the last one


def test_untick_audited(env):
    s, c, _ = env
    parity.tick(c, "kernel", "alix", "same 6.1.0-28", ip="66.77.77.30")
    parity.untick(c, "kernel", "alix", ip="66.77.77.30")
    log = [tuple(r) for r in c.execute("SELECT action, detail, server_id FROM audit WHERE action LIKE 'parity%'"
                                       " ORDER BY id")]
    assert log == [("parity ticked", "kernel: same 6.1.0-28", 1), ("parity unticked", "kernel", 1)]


def test_migrate_parity_idempotent(tmp_path):
    from sentinel.db import migrate_parity
    c = connect(tmp_path / "x.db")
    migrate_parity(c)
    migrate_parity(c)
    assert [r[1] for r in c.execute("PRAGMA table_info(parity_checklist)")] == ["item", "ticked_by", "ticked_at", "note"]


@pytest.fixture
def web(tmp_path):
    from fastapi.testclient import TestClient
    from sentinel import auth
    from sentinel.web import create_app
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    auth.create_user(c, "alix", "a-long-enough-password", "admin")
    c.execute("UPDATE users SET email = ? WHERE username = 'alix'", (auth.SUPERADMIN_EMAIL,))
    auth.create_user(c, "bob", "a-long-enough-password", "admin")
    member(c, "bob", 1)
    sid, _ = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 38501)
    c.commit()
    c.close()
    hostaudit._cache.clear()
    return TestClient(create_app(s)), s, sid


def test_parity_section_only_local_owner(web):
    tc, s, sid = web
    login(tc, "alix")
    page = tc.get("/admin/servers/1").text
    assert 'id="parity"' in page and "Alix confirms" in page and "server add-shadow" in page
    assert 'id="parity"' not in tc.get(f"/admin/servers/{sid}").text
    tc.cookies.clear()
    login(tc, "bob")                       # bob manages server 1: reads its page, no checklist
    page = tc.get("/admin/servers/1")
    assert page.status_code == 200 and 'id="parity"' not in page.text


def test_tick_owner_only_403(web):
    tc, s, _ = web
    login(tc, "bob")
    token = csrf(tc.get("/").text)
    assert tc.post("/admin/servers/1/parity/kernel", data={"csrf": token}).status_code == 403
    c = connect(s.db_path)
    assert parity.ticks(c) == {}


def test_tick_route_csrf_unknown_and_flow(web):
    tc, s, sid = web
    login(tc, "alix")
    token = csrf(tc.get("/admin/servers/1").text)
    assert tc.post("/admin/servers/1/parity/kernel", data={"csrf": "bad"}).status_code == 400
    assert tc.post("/admin/servers/1/parity/nope", data={"csrf": token}).status_code == 404
    assert tc.post(f"/admin/servers/{sid}/parity/kernel", data={"csrf": token}).status_code == 404
    r = tc.post("/admin/servers/1/parity/kernel", data={"csrf": token, "note": "<b>same</b>"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/s/redwood-staging/settings/probe"
    page = tc.get("/admin/servers/1").text
    assert "&lt;b&gt;same&lt;/b&gt;" in page and "Untick" in page
    tc.post("/admin/servers/1/parity/alix", data={"csrf": token})          # refused: not last
    c = connect(s.db_path)
    assert set(parity.ticks(c)) == {"kernel"}
    tc.post("/admin/servers/1/parity/kernel", data={"csrf": token, "do": "untick"})
    assert parity.ticks(c) == {}


def test_parity_report_only_on_demand(web, monkeypatch):
    """Review M1: a plain load of redwood-staging's page never computes the report; ?parity=report does; green folds."""
    tc, s, _ = web
    login(tc, "alix")
    calls = []
    real = parity.compare
    monkeypatch.setattr(parity, "compare", lambda *a, **k: calls.append(1) or real(*a, **k))
    page = tc.get("/admin/servers/1").text
    assert calls == [] and "Show the report" in page and "<th>Report</th>" not in page
    page = tc.get("/admin/servers/1?parity=report").text
    assert calls == [1] and "<th>Report</th>" in page and "Hide the report" in page
    c = connect(s.db_path)
    for i in parity.CHECKLIST:
        parity.tick(c, i.id, "alix")
    calls.clear()
    page = tc.get("/admin/servers/1?parity=report").text
    assert calls == [] and "green: the old collector can go" in page and "<summary class=\"small\">The ticked list</summary>" in page


# ---------------------------------------------------------------- image-libs (probe 1.6, plan C7)

def lib_report(n, vulns=(), cls="lang-pkgs"):
    return {"Target": "app", "Class": cls, "Packages": [{"Name": f"lib{i}"} for i in range(n)],
            "Vulnerabilities": list(vulns)}


def libs_runs(s, c, local: dict, probe: dict | None):
    """A local --local-images run (trivy image: OS + library results) and a probe run with the SBOM scans."""
    run = s.inbox / "20261126T043000Z"
    run.mkdir(parents=True)
    scans = []
    for i, (name, res) in enumerate(local.items()):
        (run / f"image-{i}.json").write_text(json.dumps({"Results": [report()["Results"][0], res]}))
        scans.append({"kind": "image", "name": name, "file": f"image-{i}.json", "ok": True})
    (run / "meta.json").write_text(json.dumps({"collected_at": "2026-11-26T04:30:00+00:00", "images_only": True,
                                               "scans": scans}))
    importer.import_run(c, run)
    probe_scans = {("image", n): report() for n in local}
    pr = write_run(s.inbox / "rs-shadow", "20261126T043500Z", probe_scans, server="rs-shadow")
    if probe is not None:
        meta = json.loads((pr / "meta.json").read_text())
        for i, (name, res) in enumerate(probe.items()):
            (pr / f"libs-{i}.json").write_text(json.dumps({"Results": [res]}))
            meta["scans"].append({"kind": "image", "name": name, "file": f"libs-{i}.json", "ok": True, "part": "libs"})
        (pr / "meta.json").write_text(json.dumps(meta))
    importer.import_run(c, pr)


def test_parity_image_libs_equal_ok(env):
    s, c, _ = env
    hi = [vuln("CVE-L1", "lodash", "HIGH"), vuln("CVE-L2", "guzzlehttp/guzzle", "CRITICAL"), vuln("CVE-L3", "x", "LOW")]
    libs_runs(s, c, {"shop/php:8.2": lib_report(100, hi), "nginx:1.27": lib_report(0)},
              {"shop/php:8.2": lib_report(97, hi[:2]), "nginx:1.27": lib_report(0)})      # 3 % fewer: within 5 %
    row = by_id(parity.compare(c, s, now_=NOW))["image-libs"]
    assert row.ok is True, row
    assert row.local == "2 images, 100 libraries, 2 high/critical" and row.probe == "2 images, 97 libraries, 2 high/critical"
    rows = parity.compare(c, s, now_=NOW)
    assert [r.id for r in rows].index("image-libs") == [r.id for r in rows].index("lockfiles") - 1


def test_parity_image_libs_missing_go_binary_listed(env):
    s, c, _ = env
    go = vuln("CVE-GO", "stdlib", "HIGH")
    local = {"traefik:3": {"Target": "usr/local/bin/traefik", "Class": "lang-pkgs", "Type": "gobinary",
                           "Packages": [{"Name": f"go{i}"} for i in range(40)], "Vulnerabilities": [go]},
             "shop/php:8.2": lib_report(50)}
    libs_runs(s, c, local, {"traefik:3": lib_report(0), "shop/php:8.2": lib_report(50)})
    row = by_id(parity.compare(c, s, now_=NOW))["image-libs"]
    assert row.ok is False
    assert "traefik:3: 40 vs 0 libraries" in row.note
    assert "traefik:3: high/critical only trivy image: stdlib; only probe: -" in row.note
    assert "shop/php" not in row.note


def test_parity_image_libs_waits_for_16(env):
    s, c, _ = env
    libs_runs(s, c, {"shop/php:8.2": lib_report(10)}, None)       # a 1.5 probe: no library scan
    row = by_id(parity.compare(c, s, now_=NOW))["image-libs"]
    assert row.ok is None and "waits for probe 1.6" in row.note
    assert parity.ITEMS["image-libs"].auto
