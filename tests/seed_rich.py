"""A rich seed for the link crawler and later plans: every page of redwood-staging has rows to show.
Add-only: plans 03-11 append their seed lines at the end of seed_rich."""
import json
import time

from sentinel import datastore, exposure, fixplan, hostaudit, indicators, insights, servers, threats
from tests import live_fixture
from tests.project_model_fixture import seed_model
from tests.roles_fixture import roles_app
from tests.test_exposure_web import finding as exposure_finding
from tests.test_indicators_ingest import finding as indicator_finding
from tests.test_indicators_ingest import payload
from tests.test_phase23 import audit, write_audit
from tests.test_scope_leaks import seed
from tests.test_ui1b import ALERTS, add_alert

ROLES = ("own", "mm", "dd", "vv")
ALPHA_SITE = "alpha.example.com"
AREAS_MAP = [("alpha", "/var/www/docker/alpha"), ("beta", "/var/www/docker/beta")]
ALPHA_INDICATOR = "/var/www/docker/alpha/pub/media/shell.php"


def seed_rich(c, s) -> dict:
    seed(c)
    c.execute("DELETE FROM accepted_risks WHERE reason = 'alpha-reason-ok'")   # A_CVE on alpha-php stays open
    write_audit(s, audit(hostname="redwood-staging"))
    threats.store(c, ALERTS)
    add_alert(c, uuid="extra-1", ip="198.51.100.77", country="DE", severity="low", label="SSH brute force",
              created_at="2026-11-20T10:00:00+00:00")
    srv1 = servers.get(c, 1)
    sites = {ALPHA_SITE: "alpha", "beta.example.com": "beta"}
    exposure.sync(c, srv1, [exposure_finding(ALPHA_SITE, "git-head"), exposure_finding("beta.example.com", "dotenv")],
                  set(sites), sites)
    exposure.save_site(c, 1, ALPHA_SITE)          # the site page needs its checked row
    indicators.ingest(c, srv1, payload([indicator_finding(path=ALPHA_INDICATOR)]), AREAS_MAP)
    # plan 02 Task 10: the exposure sites are the projects' vhosts (alpha-php serves ALPHA_SITE)
    run = c.execute("SELECT id, meta FROM runs WHERE server_id = 1 ORDER BY id DESC LIMIT 1").fetchone()
    meta = json.loads(run["meta"])
    for ct in meta.get("containers") or []:
        host = {"alpha-php": ALPHA_SITE, "beta-php": "beta.example.com"}.get(ct.get("name"))
        if host:
            ct["virtual_host"] = host
    c.execute("UPDATE runs SET meta = ? WHERE id = ?", (json.dumps(meta), run["id"]))
    c.commit()
    insights._cache.clear()
    hostaudit._cache.clear()
    seed_model(c, s)                              # plan 03: meta/topology.json + meta/projects.json
    live_fixture.seed_pages(c, s, int(time.time()))   # plan 04: beats, error_sigs, attacks

    def one(sql, *args):
        return c.execute(sql, args).fetchone()[0]
    # plan 05 Task 22: alpha's two data stores, a weekly mysql plan, two results; probe 2.0 status with reads
    from tests.test_datastore_server import STORES as DS_STORES
    facts = json.loads(one("SELECT facts FROM projects WHERE server_id = 1 AND key = 'alpha'") or "{}")
    facts["stores"] = DS_STORES
    c.execute("UPDATE projects SET facts = ? WHERE server_id = 1 AND key = 'alpha'", (json.dumps(facts),))
    c.execute("INSERT OR REPLACE INTO datastore_plans(server_id, project_key, store, checks, weekly, approved_by, approved_at)"
              " VALUES(1, 'alpha', 'mysql', ?, 1, 'own', '2026-11-27T09:00:00+00:00')",
              (json.dumps(["mysql.version", "magento.admins"]),))
    for check, status, rows, found in (
            ("mysql.version", "ok", [["8.0.36"]], []),
            ("magento.admins", "finding", [["eve", "eve@example.com", "2026-11-26 22:00:00", None, 1]], ["new admin eve"])):
        c.execute("INSERT OR REPLACE INTO datastore_results(server_id, project_key, store, check_id, at, status, data)"
                  " VALUES(1, 'alpha', 'mysql', ?, '2026-11-27T10:00:00+00:00', ?, ?)",
                  (check, status, json.dumps({"rows": rows, "error": "", "findings": found, "target": "alpha-db",
                                              "columns": datastore.CATALOGUE[check]["columns"]})))
    servers.record_status(c, servers.get(c, 1), status={"commands": ["reads", "again"],
                                                        "reads": ["tail", "datastore", "collect"], "mode": "root"})
    c.commit()
    remedy = next(r["rid"] for r in fixplan.build(c, 1, None, None)["remedies"] if r["target"] == "alpha-php")
    _seed_config(c)                               # plan 07: config facts of two live containers
    _seed_traffic(c)                              # plan 09: traffic, wave hour, samples
    _seed_jobs(c)                                 # next6-06: one finished job, so /jobs has a row to crawl
    fix_order = _seed_links(c)                    # plan 10: links, a suggestion, a token, a fix order
    agent_token = _seed_agent_token(c)            # next6 plan 02: one read token of a manager, listed on /me
    teams_hook = _seed_teams(c)                   # next6 plan 01: one Teams link, off
    _seed_soft404(c)                              # next6 plan 04: one site that answers 200 for any address
    # next6 plan 03: two certificates seen for ALPHA_SITE (the "Certificates issued" block of the site page)
    for serial, ca, base in (("05d50b82ef46", "Usual CA", 1), ("06cf4726b638", "Other CA", 0)):
        c.execute("INSERT OR IGNORE INTO ct_certs (server_id, site, serial, issuer, names, not_before, not_after,"
                  " first_seen, baseline) VALUES (1, ?, ?, ?, ?, '2026-10-11T00:05:44', '2027-01-09T00:05:43',"
                  " '2026-11-27T03:05:00+00:00', ?)", (ALPHA_SITE, serial, ca, json.dumps([ALPHA_SITE]), base))
    c.commit()
    return {
        "event_alpha": one("SELECT id FROM events WHERE title LIKE '%alpha-event-ok%' ORDER BY id LIMIT 1"),
        "event_host": one("SELECT id FROM events WHERE title = 'host-event-secret' ORDER BY id LIMIT 1"),
        "action_alpha": "a1",
        "remedy": remedy,
        "fp": "SHA256:aaa",
        "site_alpha": ALPHA_SITE,
        "exposure_fid": one("SELECT id FROM exposure_findings WHERE site = ? AND check_key = 'git-head'", ALPHA_SITE),
        "model": True,
        "indicator": one("SELECT id FROM indicators WHERE server_id = 1 AND path = ?", ALPHA_INDICATOR),
        "datastore_check": "magento.admins",
        "fix_order": fix_order,
        "agent_token": agent_token,
        "teams_hook": teams_hook,
    }


def _seed_links(c) -> int:
    """plan 10: approved links of alpha, one pending suggestion for beta, one API token, one fix order with a PR."""
    from sentinel import apitokens, db as sdb
    now = sdb.now()
    c.execute("INSERT OR REPLACE INTO project_links(server_id, project_key, owner, repo_url, jira_key, env, notes,"
              " updated_by, updated_at) VALUES(1, 'alpha', 'Ana Owner', 'https://github.com/redwood/alpha-shop',"
              " 'SLV2', 'staging', 'Seed note', 'own', ?)", (now,))
    c.execute("INSERT INTO link_suggestions(server_id, project_key, field, value, evidence, token_id, created_at)"
              " VALUES(1, 'beta', 'repo_url', 'https://github.com/redwood/beta', 'git remote of beta', 0, ?)", (now,))
    own = c.execute("SELECT id FROM users WHERE username = 'own'").fetchone()[0]
    apitokens.create(c, own, "seed laptop", ["links", "fix"], 90)
    tid, installed, fixed = c.execute(
        "SELECT t.id, f.installed, f.fixed FROM findings f JOIN targets t ON t.id = f.target_id"
        " WHERE t.server_id = 1 AND t.name = 'alpha-php' AND f.vuln_id = 'CVE-2099-0001'").fetchone()
    items = [{"pkg": "pkg-a", "eco": "", "installed": installed, "fixed": fixed or installed, "lockfile": "",
              "vulns": ["CVE-2099-0001"], "tid": tid}]
    cur = c.execute("INSERT INTO fix_orders(server_id, project_key, state, items, created_by, created_at, branch,"
                    " pr_url, updated_at) VALUES(1, 'alpha', 'pr_open', ?, 'own', ?, '', ?, ?)",
                    (json.dumps(items), now, "https://github.com/redwood/alpha-shop/pull-requests/7", now))
    oid = cur.lastrowid
    c.execute("UPDATE fix_orders SET branch = ? WHERE id = ?", (f"sentinel/fix-{oid}", oid))
    c.commit()
    return oid


def _seed_config(c):
    at = "2026-11-28T03:00:00Z"
    names = [r["name"] for r in c.execute(
        "SELECT name FROM containers WHERE server_id = 1 AND gone_at IS NULL ORDER BY name LIMIT 2")]
    for n in names:
        for rt, key, val in (("container", "mem_limit", "2147483648"), ("container", "cpus", "0"),
                             ("php", "@flavour", "fpm"), ("php", "@version", "8.3.4"), ("php", "@files", "[]"),
                             ("php", "memory_limit", "512M"), ("php", "display_errors", "On")):
            c.execute("INSERT OR REPLACE INTO config_facts (server_id, container, runtime, key, value, source, at) "
                      "VALUES (1, ?, ?, ?, ?, 'file', ?)", (n, rt, key, val, at))
    c.commit()


def rich_app(tmp_path, **kw):
    """(app, settings, conn) on make_roles_db plus seed_rich; the ids are in app.state.seed."""
    app, s, c = roles_app(tmp_path, **kw)
    app.state.seed = seed_rich(c, s)
    return app, s, c


def _seed_traffic(c) -> None:
    """plan 09: one day of alpha traffic with a wave hour, one answered webshell hit, one proposed pattern,
    one template and four quality samples."""
    import time
    from sentinel import db as sdb, trafficdict
    trafficdict.ensure_seed(c)
    now = sdb.now()
    pid = c.execute("SELECT id FROM traffic_patterns WHERE kind = 'path' AND state = 'approved' "
                    "AND family = 'sensitive-file' ORDER BY id LIMIT 1").fetchone()[0]
    trafficdict.propose(c, "path", "/seed-shell.php", "webshell", "Seed shell", "ai-label", severity="high")
    h0 = int(time.time()) // 3600 - 24
    for k in range(24):
        wave = 1 if k == 20 else 0
        c.execute("INSERT OR REPLACE INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips,"
                  " new_ips, single_ips, top_tpl, top_tpl_reqs, top_ua, top_ua_reqs, wave)"
                  " VALUES(1, ?, ?, ?, ?, ?, ?, ?, ?, '/catalog/product/view/id/{n}', ?, 'Mozilla/5.0', ?, ?)",
                  (ALPHA_SITE, h0 + k, 2400 if wave else 300, 12, 1 if k == 3 else 0, 420 if wave else 40,
                   390 if wave else 4, 400 if wave else 10, 1500 if wave else 60, 900 if wave else 100, wave))
    c.execute("INSERT OR REPLACE INTO traffic_ip_hours(server_id, site, ip, hour, reqs, s2, s3, s4, s5, paths,"
              " score_max, score_sum, flags) VALUES(1, ?, '203.0.113.50', ?, 45, 2, 0, 43, 0, 44, 90, 1800, 'probe')",
              (ALPHA_SITE, h0 + 3))
    c.execute("INSERT OR REPLACE INTO traffic_hits(server_id, project_key, site, pattern_id, day, status_class, hits,"
              " ips, last_ip, last_at, sample) VALUES(1, 'alpha', ?, ?, date('now'), '2xx', 1, 1, '203.0.113.50', ?,"
              " 'GET /app/etc/env.php')", (ALPHA_SITE, pid, now))
    c.execute("INSERT OR REPLACE INTO traffic_templates(template, hits, s2, s4, servers, sites, first_seen, last_seen,"
              " sample, label, state) VALUES('/wp-content/plugins/{s}/readme.txt', 140, 0, 140, 3, 5, ?, ?,"
              " 'GET /wp-content/plugins/x/readme.txt', '', 'new')", (now, now))
    for hot, status, score in ((1, 200, 85), (1, 404, 60), (0, 200, 10), (0, 301, 0)):
        c.execute("INSERT INTO traffic_samples(server_id, site, at, line, score, hot, status, feats)"
                  " VALUES(1, ?, ?, 'GET /seed', ?, ?, ?, '[\"tool\"]')", (ALPHA_SITE, now, score, hot, status))
    c.commit()


def _seed_teams(c) -> int:
    """One Teams link, routed to project alpha of server 1 and OFF, so nothing in a test ever posts (decision 8)."""
    from sentinel import teams
    url = ("https://prod-00.westeurope.logic.azure.com/workflows/5eed0000/triggers/manual/paths/invoke"
           "?api-version=2016-06-01&sig=SeedOnlyNotARealSignature")
    hid = teams.add(c, "ops channel", url, "high", False, False, "own")
    teams.set_routes(c, hid, 1, False, ["alpha"])
    c.execute("UPDATE teams_hooks SET enabled = 0 WHERE id = ?", (hid,))
    c.commit()
    return hid


def _seed_agent_token(c) -> int:
    """next6 plan 02: one live read token of mm, so /me and /admin/tokens list an agent token; returns its id."""
    from sentinel import apitokens
    uid = c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0]
    tid, _ = apitokens.create(c, uid, "mm agent", ["read"], 90)
    c.commit()
    return tid


SOFT_SITE = "catchall.example.com"                # next6 plan 04


def _seed_soft404(c) -> None:
    """next6 plan 04: a site of no project with exposure_sites.soft404 = 1 and traffic ("not counted" has a row)."""
    exposure.save_site(c, 1, SOFT_SITE)
    c.execute("UPDATE exposure_sites SET soft404 = 1, soft404_at = checked_at WHERE server_id = 1 AND site = ?",
              (SOFT_SITE,))
    c.execute("INSERT OR REPLACE INTO traffic_site_hours(server_id, site, hour, reqs, suspicious, attack_hits, ips)"
              " VALUES(1, ?, ?, 900, 30, 25, 40)", (SOFT_SITE, int(time.time()) // 3600 - 2))
    c.commit()


def _seed_jobs(c) -> None:
    from sentinel import jobs
    jobs.finish(c, jobs.start(c, "exposure", 1, total=3, by_user="mm", step="checking the open ports"), True,
                "2 of 2 sites checked.")
