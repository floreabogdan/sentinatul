"""SQLite storage. One file, no ORM."""
from __future__ import annotations

import datetime as dt
import os
import re
import sqlite3
import threading
import time
from pathlib import Path

LOCAL_SERVER = 1        # redwood-staging, the server sentinel itself runs on
SCHEMA_VERSION = 1      # PRAGMA user_version: 1 = servers table + server_id everywhere


def _seed_address() -> str:
    """SQL literal for the address of server 1 in a fresh DB: SENTINEL_LOCAL_ADDRESS when it is an IP, else NULL.
    Validated by ipaddress, so inlining it in the schema script is safe."""
    import ipaddress
    try:
        return "'" + str(ipaddress.ip_address(os.environ.get("SENTINEL_LOCAL_ADDRESS", "").strip())) + "'"
    except ValueError:
        return "NULL"

# the two tables whose UNIQUE / PRIMARY KEY gained server_id (rebuilt by migrate_servers)
TARGETS = """targets(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL DEFAULT 1, kind TEXT NOT NULL, name TEXT NOT NULL,
  project TEXT, os TEXT, eosl INTEGER DEFAULT 0, pkg_count INTEGER DEFAULT 0, active INTEGER DEFAULT 1,
  last_run_id INTEGER, last_seen TEXT, error TEXT, UNIQUE(server_id, kind, name))"""
SSH_KEYS = """ssh_keys(
  server_id INTEGER NOT NULL DEFAULT 1, fingerprint TEXT NOT NULL, user TEXT NOT NULL, file TEXT, type TEXT,
  bits INTEGER, comment TEXT, options TEXT, first_seen TEXT, last_present TEXT, removed_at TEXT, last_used TEXT,
  last_ip TEXT, PRIMARY KEY(server_id, fingerprint, user))"""
SERVERS = ["""CREATE TABLE IF NOT EXISTS servers(
  id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL, address TEXT,
  variant TEXT NOT NULL DEFAULT 'full', token_hash TEXT UNIQUE, note TEXT, enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT, last_upload_at TEXT, last_inventory_at TEXT, last_poll_at TEXT, probe_version TEXT,
  probe_sha256 TEXT, probe_info TEXT, expected_ports TEXT, project_roots TEXT,
  ban TEXT NOT NULL DEFAULT 'none', actions TEXT NOT NULL DEFAULT '[]', last_error TEXT)""",
           """INSERT OR IGNORE INTO servers(id, slug, name, address, variant, token_hash)
  VALUES(1, 'redwood-staging', 'redwood-staging', """ + _seed_address() + """, 'local', NULL)"""]

SCHEMA = ";\n".join(SERVERS) + """;
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY, dir TEXT UNIQUE NOT NULL, hostname TEXT, collected_at TEXT,
  imported_at TEXT, meta TEXT, server_id INTEGER NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS runs_server ON runs(server_id);
CREATE TABLE IF NOT EXISTS """ + TARGETS + """;
CREATE INDEX IF NOT EXISTS targets_server ON targets(server_id);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  vuln_id TEXT NOT NULL, pkg TEXT NOT NULL, installed TEXT NOT NULL, fixed TEXT DEFAULT '',
  status TEXT, severity TEXT, cvss REAL, title TEXT, url TEXT, published TEXT,
  first_seen TEXT, last_seen TEXT, resolved_at TEXT,
  UNIQUE(target_id, vuln_id, pkg, installed));
CREATE INDEX IF NOT EXISTS findings_vuln ON findings(vuln_id);
CREATE TABLE IF NOT EXISTS vuln_meta(
  vuln_id TEXT PRIMARY KEY, kev INTEGER DEFAULT 0, kev_added TEXT, kev_due TEXT,
  kev_ransomware TEXT, kev_name TEXT, epss REAL, epss_pct REAL, updated TEXT, exploit TEXT,
  ssvc_exploitation TEXT, ssvc_automatable TEXT, ssvc_at TEXT);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, totp_secret TEXT,
  totp_last INTEGER DEFAULT 0, role TEXT NOT NULL DEFAULT 'viewer', created TEXT,
  failed INTEGER DEFAULT 0, locked_until TEXT, last_login TEXT, session_token TEXT);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts TEXT, username TEXT, ip TEXT, action TEXT, detail TEXT);
-- audit.server_id (NULL = not about one server) is added in connect() and back-filled by migrate_audit_server
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
-- one row per AI text a user asked for on demand (/ai/request) that queued work for the model: the quota
CREATE TABLE IF NOT EXISTS ai_usage(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, ts TEXT NOT NULL, ai_key TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ai_usage_user ON ai_usage(user_id, ts);
CREATE TABLE IF NOT EXISTS invites(
  id INTEGER PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, username TEXT NOT NULL, email TEXT,
  role TEXT NOT NULL DEFAULT 'viewer', created TEXT, created_by TEXT, expires TEXT, used_at TEXT);
-- members-ui: a developer or manager asks for access to another server; its managers (or the owner) decide.
-- server_id has no FK (like every server_id here): code that deletes a server must delete its access_requests
-- in the same transaction, or a reused id would let a stale request grant access to another server.
CREATE TABLE IF NOT EXISTS access_requests(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  server_id INTEGER NOT NULL, role TEXT NOT NULL, note TEXT, created_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',          -- pending|approved|rejected|cancelled
  decided_by TEXT, decided_at TEXT, decided_role TEXT);
CREATE INDEX IF NOT EXISTS access_requests_open ON access_requests(server_id, status);
-- phase 2/3: things that happened (host changes, CrowdSec alerts), mailed once
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,
  severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT, ref TEXT, notified_at TEXT,
  server_id INTEGER NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS events_server ON events(server_id, ts);
-- every SSH key ever seen in an authorized_keys file
CREATE TABLE IF NOT EXISTS """ + SSH_KEYS + """;
-- CVE description from Trivy (context for the AI explanation)
CREATE TABLE IF NOT EXISTS vuln_text(vuln_id TEXT PRIMARY KEY, description TEXT);
-- phase 4: AI texts, generated one at a time by the background worker
CREATE TABLE IF NOT EXISTS ai_notes(
  key TEXT PRIMARY KEY,            -- vuln:CVE-.. | host:checks | threat:<ip> | digest:<date>
  kind TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',   -- pending|running|done|error
  input_hash TEXT, text TEXT, error TEXT, choice TEXT,
  requested_by TEXT, requested_at TEXT, done_at TEXT, seconds REAL);
-- ai-foundation: earlier versions of a text (the last 5 per key; report keys keep all), see ai.save()
CREATE TABLE IF NOT EXISTS ai_note_history(
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, text TEXT, structured TEXT, based_on TEXT,
  model TEXT, prompt_version TEXT, input_hash TEXT, trigger TEXT, done_at TEXT);
CREATE INDEX IF NOT EXISTS ai_note_history_key ON ai_note_history(key, id);
-- ai-foundation: every model call (hourly budget, status page health); kept 14 days
CREATE TABLE IF NOT EXISTS ai_runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, key TEXT NOT NULL, kind TEXT NOT NULL,
  ok INTEGER NOT NULL, seconds REAL, error TEXT, trigger TEXT);
CREATE INDEX IF NOT EXISTS ai_runs_ts ON ai_runs(ts);
-- phase 5: whitelisted server actions, run by the root host agent only after an admin approves
CREATE TABLE IF NOT EXISTS actions(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, params TEXT NOT NULL, summary TEXT NOT NULL,
  reason TEXT, proposed_by TEXT NOT NULL, proposed_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'proposed', -- proposed|queued|done|failed|rejected|expired
  decided_by TEXT, decided_at TEXT, result TEXT, done_at TEXT,
  server_id INTEGER NOT NULL DEFAULT 1, delivered_at TEXT);
-- what a user gets mailed: '*' everything, 'server' host/SSH/attacks outside projects, or an area key
CREATE TABLE IF NOT EXISTS user_notify(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, scope TEXT NOT NULL,
  PRIMARY KEY(user_id, scope));
-- pre-roles key notes, one per fingerprint shown on every server: kept for a rollback, read once by migrate_roles
CREATE TABLE IF NOT EXISTS key_notes(
  fingerprint TEXT PRIMARY KEY, note TEXT NOT NULL, updated_by TEXT, updated_at TEXT);
-- who owns a key and what it is for, per server (written by its managers, shown to who sees its host)
CREATE TABLE IF NOT EXISTS server_key_notes(
  server_id INTEGER NOT NULL, fingerprint TEXT NOT NULL, note TEXT NOT NULL, updated_by TEXT, updated_at TEXT,
  PRIMARY KEY(server_id, fingerprint));
-- whose SSH key it is: one Sentinel account per fingerprint, on every server (set on the key's page)
CREATE TABLE IF NOT EXISTS key_owners(
  fingerprint TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  set_by TEXT, set_at TEXT);
-- which kinds of mail a person gets from a server (sentinel/mailkinds.py); no row = the default
CREATE TABLE IF NOT EXISTS user_mail_kinds(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, server_id INTEGER NOT NULL,
  kind TEXT NOT NULL, value TEXT NOT NULL, set_at TEXT, PRIMARY KEY (user_id, server_id, kind));
-- "Waiting for you" (sentinel/inbox.py): what each person snoozed (until a date) or marked done; personal
CREATE TABLE IF NOT EXISTS inbox_state(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, item_key TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('snoozed', 'done')), until TEXT, at TEXT NOT NULL,
  PRIMARY KEY (user_id, item_key));
-- where each user logged in to Sentinel from (login-ips): one row per user and network (IPv4 or IPv6 /64)
CREATE TABLE IF NOT EXISTS login_ips(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  net TEXT NOT NULL, ip TEXT NOT NULL, country TEXT,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 1,
  how TEXT NOT NULL,
  mailed_at TEXT, mail_error TEXT,
  deny_hash TEXT, deny_expires TEXT,
  disowned_at TEXT, disowned_via TEXT,
  UNIQUE(user_id, net));
CREATE INDEX IF NOT EXISTS login_ips_net ON login_ips(net);
-- key removals asked from the web UI; applied on the host by the root audit (sentinel-audit)
CREATE TABLE IF NOT EXISTS key_requests(
  id TEXT PRIMARY KEY, user TEXT NOT NULL, fingerprint TEXT NOT NULL, comment TEXT,
  requested_by TEXT, requested_at TEXT, status TEXT NOT NULL DEFAULT 'pending', detail TEXT, done_at TEXT,
  server_id INTEGER NOT NULL DEFAULT 1, delivered_at TEXT);
CREATE TABLE IF NOT EXISTS cs_alerts(
  id INTEGER PRIMARY KEY, uuid TEXT UNIQUE NOT NULL, created_at TEXT, scenario TEXT, label TEXT,
  severity TEXT, ip TEXT, country TEXT, as_name TEXT, events_count INTEGER, targets TEXT, paths TEXT,
  user_agent TEXT, decision TEXT, raw TEXT, server_id INTEGER NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS cs_alerts_created ON cs_alerts(created_at);
-- logs-part5: log lines shipped by probes (sentinel/remotelogs.py), per server/source/UTC day; gaps kept 90 days
CREATE TABLE IF NOT EXISTS log_intake(
  server_id INTEGER NOT NULL, source_id TEXT NOT NULL, type TEXT NOT NULL, day TEXT NOT NULL,
  lines INTEGER NOT NULL DEFAULT 0, bytes_gz INTEGER NOT NULL DEFAULT 0, last_at TEXT,
  last_file TEXT NOT NULL DEFAULT '', PRIMARY KEY(server_id, source_id, day));
CREATE TABLE IF NOT EXISTS log_gaps(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, source_id TEXT NOT NULL, at TEXT NOT NULL,
  reason TEXT NOT NULL, from_ts TEXT, to_ts TEXT, bytes INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS log_gaps_server ON log_gaps(server_id, at);
-- Signed probe releases (sentinel/probereleases.py); the files are in <data>/probe-releases/<seq>/.
CREATE TABLE IF NOT EXISTS probe_releases(
  seq INTEGER PRIMARY KEY, version TEXT UNIQUE NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
  manifest TEXT NOT NULL, min_from_seq INTEGER NOT NULL, needs_reinstall INTEGER NOT NULL, min_python TEXT NOT NULL,
  released_at TEXT NOT NULL, changelog TEXT NOT NULL, uploaded_at TEXT NOT NULL, uploaded_by TEXT,
  yanked_at TEXT, yanked_by TEXT);
-- Probe self-update (sentinel/probeupdates.py): "Update now" requests (open until closed_at) and what the
-- probe reported about each update (downloaded, refused, swapped, confirmed, rolled_back).
CREATE TABLE IF NOT EXISTS probe_update_requests(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, seq INTEGER NOT NULL, requested_by TEXT,
  requested_at TEXT NOT NULL, taken_at TEXT, closed_at TEXT, result TEXT);
CREATE TABLE IF NOT EXISTS probe_updates(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, seq INTEGER NOT NULL, state TEXT NOT NULL, reason TEXT,
  at TEXT, recorded_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS probe_updates_server ON probe_updates(server_id, recorded_at);
-- every release handed to a probe in a poll (X-Probe-Release): update reports for any other seq are ignored
CREATE TABLE IF NOT EXISTS probe_offers(
  server_id INTEGER NOT NULL, seq INTEGER NOT NULL, kind TEXT NOT NULL, offered_at TEXT NOT NULL,
  PRIMARY KEY(server_id, seq));

-- Public data feeds (sentinel/feeds.py): one row per feed, last attempt and last good state.
CREATE TABLE IF NOT EXISTS feed_state (
  name TEXT PRIMARY KEY, url TEXT, fetched_at TEXT, ok INTEGER, error TEXT, rows INTEGER,
  etag TEXT, last_modified TEXT, ok_at TEXT, bytes INTEGER, seconds REAL);
-- Public exploit references per CVE (ids only, no exploit content): source msf|nuclei|edb|poc.
CREATE TABLE IF NOT EXISTS exploits (
  vuln_id TEXT NOT NULL, source TEXT NOT NULL, ref TEXT NOT NULL, url TEXT,
  PRIMARY KEY (vuln_id, source, ref));
-- CrowdSec Hub index (sentinel/cshub.py): metadata only, never the rules. cves / attacks: comma lists from
-- labels.classification (cve.CVE-…, attack.T…) of scenarios and AppSec rules.
CREATE TABLE IF NOT EXISTS cs_hub (
  name TEXT PRIMARY KEY, type TEXT NOT NULL, label TEXT, cves TEXT NOT NULL DEFAULT '',
  attacks TEXT NOT NULL DEFAULT '');
-- CVEs a server's CrowdSec alerts of the last 7 days aimed at (rebuilt by cshub.refresh_attacks). The priority
-- view makes an open finding of such a CVE P1: being attacked now. sources: who saw it, "crowdsec", "cloudflare"
-- or "cloudflare,crowdsec" (sorted; '' on rows of before the Cloudflare plan, until the next rebuild).
CREATE TABLE IF NOT EXISTS cve_attacks (
  server_id INTEGER NOT NULL, vuln_id TEXT NOT NULL, first_at TEXT, last_at TEXT, n INTEGER NOT NULL DEFAULT 0,
  scenario TEXT, sources TEXT NOT NULL DEFAULT '', PRIMARY KEY (server_id, vuln_id));
-- Exploit intelligence diff (sentinel/escalate.py): the last seen state of every open (server, CVE), and one row
-- per escalation ("became more dangerous": KEV, ransomware, new exploit, EPSS jump, SSVC, attacked, priority up).
CREATE TABLE IF NOT EXISTS vuln_state (
  server_id INTEGER NOT NULL, vuln_id TEXT NOT NULL, priority INTEGER, kev INTEGER, ransomware INTEGER,
  sources TEXT, epss REAL, ssvc TEXT, attacked INTEGER, seen_at TEXT, PRIMARY KEY (server_id, vuln_id));
CREATE TABLE IF NOT EXISTS escalations (
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, vuln_id TEXT NOT NULL, at TEXT NOT NULL,
  prev_priority INTEGER, priority INTEGER, reasons TEXT NOT NULL, title TEXT NOT NULL, urgent INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS escalations_server ON escalations(server_id, at);
-- Release branches with support dates (endoflife.date).
CREATE TABLE IF NOT EXISTS product_versions (
  source TEXT NOT NULL, product TEXT NOT NULL, branch TEXT NOT NULL, label TEXT, product_label TEXT,
  released TEXT, latest TEXT, latest_date TEXT, support_until TEXT, eol TEXT, is_eol INTEGER,
  lts INTEGER, link TEXT, PRIMARY KEY (source, product, branch));
-- Magento 2 core advisories (GHSA via OSV, sentinel/magentoadv.py); ranges = JSON
-- [[introduced, fixed|null, last_affected|null], ...] of the core composer packages.
CREATE TABLE IF NOT EXISTS magento_advisories (
  id TEXT PRIMARY KEY, cve TEXT, aliases TEXT, severity TEXT, cvss REAL, summary TEXT,
  published TEXT, modified TEXT, url TEXT, refs TEXT, ranges TEXT NOT NULL);
-- Accepted risks: an admin decided not to fix vuln_id on a server (one target, or all when
-- target_id is NULL) until `expires` (YYYY-MM-DD, inclusive, UTC). Revoked rows stay for history.
-- No foreign keys: targets come and go with the scans; an acceptance outlives them.
CREATE TABLE IF NOT EXISTS accepted_risks (
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, vuln_id TEXT NOT NULL, target_id INTEGER,
  reason TEXT NOT NULL, expires TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL,
  revoked_by TEXT, revoked_at TEXT);
CREATE INDEX IF NOT EXISTS ix_accepted_risks ON accepted_risks(server_id, vuln_id);
-- one row per server and UTC day (sentinel/stats.py): the open distinct CVEs by priority as the day's last
-- import left them (rewritten after a feed update and an accept/revoke), so the Fleet trend reads rows
-- instead of replaying every finding. new_urgent: P1/P2 first seen that day; fixed: resolved that day.
CREATE TABLE IF NOT EXISTS server_stats(
  server_id INTEGER NOT NULL, day TEXT NOT NULL, run_id INTEGER, p1 INTEGER NOT NULL DEFAULT 0,
  p2 INTEGER NOT NULL DEFAULT 0, p3 INTEGER NOT NULL DEFAULT 0, p4 INTEGER NOT NULL DEFAULT 0,
  kev INTEGER NOT NULL DEFAULT 0, fixable INTEGER NOT NULL DEFAULT 0, new_urgent INTEGER NOT NULL DEFAULT 0,
  fixed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(server_id, day));
"""

VIEWS = """
-- Every finding (open or resolved) with its priority:
--   P1 exploited in the wild (CISA KEV) or critical with EPSS >= 10%
--   P2 critical with a fix available, or critical/high/unrated with EPSS >= 5%
--      (kernel CVEs come from the Debian tracker without a severity),
--      or critical/high with a public exploit (vuln_meta.exploit: Metasploit, Nuclei, Exploit-DB, PoC on GitHub)
--      and a fix, or critical/high/unrated with CISA SSVC Exploitation=poc and Automatable=yes
--   P1 also: CISA SSVC (Vulnrichment) Exploitation=active, or this server's CrowdSec alerts of the last 7 days
--      aim at the CVE (cve_attacks: being attacked now). These only raise a priority, never lower one.
--   A "probable" match (findings.status says so: the advisory names the version only loosely) is P3 at best,
--      whatever the CVE: it is shown, it is not an alarm.
-- connect() (ensure_views) replaces the views whenever their SQL here differs from the DB's, so a rule
-- change reaches existing DBs.
--   P3 other critical/high      P4 the rest
-- v_findings: only the open ones on targets present in the latest run.
DROP VIEW IF EXISTS v_findings_due;
DROP VIEW IF EXISTS v_findings;
DROP VIEW IF EXISTS v_findings_all;
CREATE VIEW v_findings_all AS
SELECT f.*, t.kind, t.name AS target, t.project, t.active,
       COALESCE(m.kev, 0) AS kev, m.epss, m.epss_pct, m.kev_added, m.kev_due, m.kev_ransomware,
       m.exploit, m.ssvc_exploitation, m.ssvc_automatable,
       EXISTS (SELECT 1 FROM cve_attacks a WHERE a.server_id = t.server_id AND a.vuln_id = f.vuln_id) AS attacked,
       CASE
         WHEN COALESCE(f.status, '') LIKE '%probable:%' THEN
           CASE WHEN f.severity IN ('CRITICAL', 'HIGH') THEN 3 ELSE 4 END
         WHEN COALESCE(m.kev, 0) = 1 OR m.ssvc_exploitation = 'active' THEN 1
         WHEN EXISTS (SELECT 1 FROM cve_attacks a WHERE a.server_id = t.server_id AND a.vuln_id = f.vuln_id) THEN 1
         WHEN f.severity = 'CRITICAL' AND COALESCE(m.epss, 0) >= 0.10 THEN 1
         WHEN (f.severity = 'CRITICAL' AND f.fixed <> '')
              OR (f.severity IN ('CRITICAL', 'HIGH', 'UNKNOWN') AND COALESCE(m.epss, 0) >= 0.05)
              OR (f.severity IN ('CRITICAL', 'HIGH') AND f.fixed <> '' AND COALESCE(m.exploit, '') <> '')
              OR (f.severity IN ('CRITICAL', 'HIGH', 'UNKNOWN') AND m.ssvc_exploitation = 'poc'
                  AND m.ssvc_automatable = 'yes') THEN 2
         WHEN f.severity IN ('CRITICAL', 'HIGH') THEN 3
         ELSE 4
       END AS priority,
       t.server_id
FROM findings f
JOIN targets t ON t.id = f.target_id
LEFT JOIN vuln_meta m ON m.vuln_id = f.vuln_id;
CREATE VIEW v_findings AS
SELECT * FROM v_findings_all WHERE resolved_at IS NULL AND active = 1;
-- v_findings_due: the open ones nobody accepted (an expired or revoked acceptance no longer counts).
-- Urgent counts, the dashboard, mails and the fix plan read this one.
CREATE VIEW v_findings_due AS
SELECT * FROM v_findings f WHERE NOT EXISTS (
  SELECT 1 FROM accepted_risks a WHERE a.server_id = f.server_id AND a.vuln_id = f.vuln_id
    AND (a.target_id IS NULL OR a.target_id = f.target_id)
    AND a.revoked_at IS NULL AND a.expires >= date('now'));
"""
# Probe 1.4 compromise indicators (sentinel/indicators.py): one row per server and finding key; Sentinel's own copy
# of the critical-file hashes the probe reports; the latest status of every indicator area.
INDICATOR_TABLES = """
CREATE TABLE IF NOT EXISTS indicators(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, key TEXT NOT NULL, area TEXT NOT NULL, rule TEXT NOT NULL,
  severity TEXT NOT NULL, path TEXT NOT NULL DEFAULT '', sha256 TEXT NOT NULL DEFAULT '', snippet TEXT, detail TEXT,
  sample TEXT, baseline INTEGER NOT NULL DEFAULT 0, scope TEXT NOT NULL DEFAULT 'server', first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL, gone_at TEXT, ack_by TEXT, ack_at TEXT, UNIQUE(server_id, key));
CREATE INDEX IF NOT EXISTS indicators_server ON indicators(server_id, gone_at);
CREATE TABLE IF NOT EXISTS indicator_hashes(
  server_id INTEGER NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER, seen_at TEXT NOT NULL,
  PRIMARY KEY(server_id, path));
CREATE TABLE IF NOT EXISTS indicator_areas(
  server_id INTEGER NOT NULL, area TEXT NOT NULL, status TEXT NOT NULL, scope TEXT NOT NULL DEFAULT 'all',
  reason TEXT, parts TEXT NOT NULL DEFAULT '[]', collected_at TEXT, user TEXT, as_root INTEGER,
  PRIMARY KEY(server_id, area));
"""
# triage (sentinel/triage.py, mutes.py, rescan.py): the state of an event / alert, its notes, muted checks and
# event kinds (like accepted risks: reason + inclusive expiry date) and "Rescan now" requests for a probe.
TRIAGE_TABLES = """
CREATE TABLE IF NOT EXISTS triage(
  object_kind TEXT NOT NULL, object_ref TEXT NOT NULL, server_id INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'new', owner_id INTEGER, updated_by TEXT, updated_at TEXT, resolved_at TEXT,
  PRIMARY KEY(object_kind, object_ref));
CREATE INDEX IF NOT EXISTS triage_server ON triage(server_id, status);
CREATE TABLE IF NOT EXISTS triage_notes(
  id INTEGER PRIMARY KEY, object_kind TEXT NOT NULL, object_ref TEXT NOT NULL, server_id INTEGER NOT NULL,
  author TEXT NOT NULL, at TEXT NOT NULL, body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS triage_notes_object ON triage_notes(object_kind, object_ref);
CREATE TABLE IF NOT EXISTS mutes(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, target TEXT NOT NULL, reason TEXT NOT NULL,
  expires TEXT NOT NULL, created_by TEXT, created_at TEXT, revoked_by TEXT, revoked_at TEXT);
CREATE INDEX IF NOT EXISTS mutes_server ON mutes(server_id, target);
CREATE TABLE IF NOT EXISTS rescans(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, requested_by TEXT, requested_at TEXT NOT NULL,
  picked_at TEXT, done_at TEXT);
CREATE INDEX IF NOT EXISTS rescans_server ON rescans(server_id, requested_at);
"""
# saved views (sentinel/views.py): a named filter URL of a list page; server_id NULL = the fleet page /urgent
SAVED_VIEW_TABLES = """
CREATE TABLE IF NOT EXISTS saved_views(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, server_id INTEGER, page TEXT NOT NULL, name TEXT NOT NULL,
  query TEXT NOT NULL DEFAULT '', shared INTEGER NOT NULL DEFAULT 0, created_at TEXT, updated_at TEXT);
CREATE INDEX IF NOT EXISTS saved_views_user ON saved_views(user_id);
"""
# probe 1.7: outbound peers (remote ip:port, per container) from indicators.json "outbound", kept 14 days after last
# seen (sentinel/indicators.py outbound_peers() is the reader, e.g. for blocklist matching); health samples from
# audit.json "health" (sentinel/health.py: disk trends, backup sizes, 30 days).
PROBE17_TABLES = """
CREATE TABLE IF NOT EXISTS net_outbound(
  server_id INTEGER NOT NULL, container TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL, port INTEGER NOT NULL,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY(server_id, container, ip, port));
CREATE INDEX IF NOT EXISTS net_outbound_ip ON net_outbound(ip);
CREATE TABLE IF NOT EXISTS health_samples(
  server_id INTEGER NOT NULL, at TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, value REAL NOT NULL,
  extra REAL, PRIMARY KEY(server_id, kind, name, at));
"""
# automations (sentinel/rules.py, nudges.py, maintenance.py; plans/automations-ideas.md 2.1, 4, 5.3): rule switches
# and thresholds per server (server_id 0 = the fleet default), what a rejected rule proposal mutes, every automatic
# mail (escalations: dedup and the one-per-hour cap; 90 days) and maintenance windows (reason, at most 24 h).
AUTOMATION_TABLES = """
CREATE TABLE IF NOT EXISTS rule_settings(
  server_id INTEGER NOT NULL, rule TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, params TEXT NOT NULL DEFAULT '{}',
  set_by TEXT, set_at TEXT, PRIMARY KEY(server_id, rule));
CREATE TABLE IF NOT EXISTS rule_mutes(
  server_id INTEGER NOT NULL, rule TEXT NOT NULL, subject TEXT NOT NULL, until TEXT NOT NULL, by TEXT, reason TEXT,
  PRIMARY KEY(server_id, rule, subject));
-- mail_log: msg = 1 is one message that left (ok = 1) or failed (ok = 0); msg = 0 is a marker of the nudges
-- ("this event was reminded"), kept so a reminder is sent once.
CREATE TABLE IF NOT EXISTS mail_log(
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, addr TEXT NOT NULL, server_id INTEGER,
  ref TEXT NOT NULL DEFAULT '', subject TEXT, ok INTEGER NOT NULL DEFAULT 1, msg INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS mail_log_kind ON mail_log(kind, ref);
CREATE INDEX IF NOT EXISTS mail_log_addr ON mail_log(addr, kind, ts);
CREATE TABLE IF NOT EXISTS maintenance(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, reason TEXT NOT NULL, starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL, created_by TEXT NOT NULL, ended_by TEXT, ended_at TEXT);
CREATE INDEX IF NOT EXISTS maintenance_server ON maintenance(server_id, ends_at);
-- deploy markers the probe reports (pub/static/deployed_version.txt): events near one are labelled "during deploy"
CREATE TABLE IF NOT EXISTS deploys(
  server_id INTEGER NOT NULL, project TEXT NOT NULL, version TEXT NOT NULL, at TEXT NOT NULL,
  PRIMARY KEY(server_id, project, version, at));
"""
# probe 1.8: sha256 of new or changed web/JS files per server (indicators.json "hashes": the latest per path, for
# "seen on N servers"), and verdicts on a hash: "clean" (one server, owner or manager: findings on exactly that
# content are acknowledged, also when they come back) and "bad" (confirmed from a sample by the owner: every server
# that has the content gets a known-bad-hash finding). sentinel/indicators.py hash section.
PROBE18_TABLES = """
CREATE TABLE IF NOT EXISTS web_hashes(
  server_id INTEGER NOT NULL, path TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER, seen_at TEXT NOT NULL,
  PRIMARY KEY(server_id, path));
CREATE INDEX IF NOT EXISTS web_hashes_sha ON web_hashes(sha256);
CREATE TABLE IF NOT EXISTS hash_verdicts(
  server_id INTEGER NOT NULL, sha256 TEXT NOT NULL, verdict TEXT NOT NULL, by_user TEXT, at TEXT NOT NULL,
  note TEXT, PRIMARY KEY(server_id, sha256));
CREATE INDEX IF NOT EXISTS hash_verdicts_sha ON hash_verdicts(sha256, verdict);
CREATE TABLE IF NOT EXISTS file_origins(
  sha256 TEXT NOT NULL, tail TEXT NOT NULL, result TEXT NOT NULL, source TEXT NOT NULL, note TEXT,
  by_user TEXT, at TEXT NOT NULL, PRIMARY KEY(sha256, tail));
CREATE TABLE IF NOT EXISTS pkg_files(
  package TEXT NOT NULL, version TEXT NOT NULL, rel TEXT NOT NULL, sha256 TEXT NOT NULL,
  PRIMARY KEY(package, version, rel));
CREATE TABLE IF NOT EXISTS pkg_fetches(
  package TEXT NOT NULL, version TEXT NOT NULL, status TEXT NOT NULL, source TEXT, at TEXT NOT NULL,
  PRIMARY KEY(package, version));
"""
# audit 2026-12-02: file_origins = content known good (result 'clean') or known modified ('modified') wherever a
# file with that sha256 sits at a path ending in `tail`: from the owner's "clean everywhere" verdict (source
# 'verdict') or from the official Composer package (source 'package', sentinel/pkgverify.py). pkg_files caches the
# sha256 of every file of a fetched package version; pkg_fetches remembers a fetch (ok / missing / error).
# config advisor (probe 2.0, design §13, plan 07): allow-listed config values per container and runtime
CONFIG_TABLES = """
CREATE TABLE IF NOT EXISTS config_facts (
  server_id INTEGER NOT NULL, container TEXT NOT NULL, runtime TEXT NOT NULL, key TEXT NOT NULL,
  value TEXT NOT NULL, source TEXT NOT NULL DEFAULT '', at TEXT NOT NULL,
  PRIMARY KEY (server_id, container, runtime, key));
"""
TABLES = (SCHEMA + INDICATOR_TABLES + TRIAGE_TABLES + SAVED_VIEW_TABLES + PROBE17_TABLES + AUTOMATION_TABLES
          + PROBE18_TABLES)
TABLES += CONFIG_TABLES
# project model (probe 2.0, design §8.1): what a project is, its docs, git, containers and the edges between them
PROJECT_TABLES = """
CREATE TABLE IF NOT EXISTS projects (server_id INTEGER NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT 'unknown', facts TEXT NOT NULL DEFAULT '{}', facts_hash TEXT NOT NULL DEFAULT '', docs_hash TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, gone_at TEXT, PRIMARY KEY (server_id, key), UNIQUE (server_id, path));
CREATE TABLE IF NOT EXISTS project_docs (server_id INTEGER NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL, text TEXT NOT NULL, sha256 TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY (server_id, key, name));
CREATE TABLE IF NOT EXISTS project_git (server_id INTEGER NOT NULL, key TEXT NOT NULL, at TEXT NOT NULL, branch TEXT NOT NULL DEFAULT '', head TEXT NOT NULL DEFAULT '', remote TEXT NOT NULL DEFAULT '', dirty INTEGER, behind INTEGER, PRIMARY KEY (server_id, key, at));
CREATE TABLE IF NOT EXISTS containers (server_id INTEGER NOT NULL, name TEXT NOT NULL, project_key TEXT NOT NULL DEFAULT '', facts TEXT NOT NULL, state TEXT NOT NULL DEFAULT '', health TEXT NOT NULL DEFAULT '', image TEXT NOT NULL DEFAULT '', image_id TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, gone_at TEXT, PRIMARY KEY (server_id, name));
CREATE TABLE IF NOT EXISTS edges (server_id INTEGER NOT NULL, kind TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY (server_id, kind, src, dst, detail));
"""
TABLES += PROJECT_TABLES
# live (probe 2.0, design §8.1, plan 04): beat samples, their roll-ups, docker events, error signatures, disk usage
LIVE_TABLES = """
CREATE TABLE IF NOT EXISTS container_samples (server_id INTEGER NOT NULL, container TEXT NOT NULL, at INTEGER NOT NULL, cpu REAL, mem INTEGER, mem_limit INTEGER, rx INTEGER, tx INTEGER, pids INTEGER, PRIMARY KEY (server_id, container, at));
CREATE TABLE IF NOT EXISTS container_hours (server_id INTEGER NOT NULL, container TEXT NOT NULL, hour INTEGER NOT NULL, n INTEGER NOT NULL, cpu_avg REAL, cpu_max REAL, mem_avg INTEGER, mem_max INTEGER, PRIMARY KEY (server_id, container, hour));
CREATE TABLE IF NOT EXISTS site_samples (server_id INTEGER NOT NULL, site TEXT NOT NULL, at INTEGER NOT NULL, status INTEGER, ms INTEGER, tls_ok INTEGER, tls_days INTEGER, error TEXT NOT NULL DEFAULT '', PRIMARY KEY (server_id, site, at));
CREATE TABLE IF NOT EXISTS site_hours (server_id INTEGER NOT NULL, site TEXT NOT NULL, hour INTEGER NOT NULL, n INTEGER NOT NULL, ok INTEGER NOT NULL, ms_avg INTEGER, ms_max INTEGER, PRIMARY KEY (server_id, site, hour));
CREATE TABLE IF NOT EXISTS docker_events (server_id INTEGER NOT NULL, at INTEGER NOT NULL, action TEXT NOT NULL, container TEXT NOT NULL, image TEXT NOT NULL DEFAULT '', exit_code INTEGER, project_key TEXT NOT NULL DEFAULT '', PRIMARY KEY (server_id, at, action, container));
CREATE TABLE IF NOT EXISTS probe_beats (server_id INTEGER NOT NULL, at INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (server_id, at));
CREATE TABLE IF NOT EXISTS error_sigs (server_id INTEGER NOT NULL, project_key TEXT NOT NULL, sig TEXT NOT NULL, source TEXT NOT NULL, sample TEXT NOT NULL, count INTEGER NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'new', PRIMARY KEY (server_id, project_key, sig));
CREATE TABLE IF NOT EXISTS disk_usage (server_id INTEGER NOT NULL, day TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, bytes INTEGER NOT NULL, extra TEXT NOT NULL DEFAULT '', PRIMARY KEY (server_id, day, kind, name));
CREATE INDEX IF NOT EXISTS docker_events_ct ON docker_events(server_id, container, at);
CREATE INDEX IF NOT EXISTS container_samples_at ON container_samples(at);
CREATE INDEX IF NOT EXISTS site_samples_at ON site_samples(at);
"""
TABLES += LIVE_TABLES
# reads (probe 2.0, design §8.1, plan 05): read-only asks to a probe, data-store check plans and results
READS_TABLES = """
CREATE TABLE IF NOT EXISTS reads (                  -- state: requested | sent | done | failed | expired
  id TEXT PRIMARY KEY, server_id INTEGER NOT NULL, kind TEXT NOT NULL, params TEXT NOT NULL,
  params_hash TEXT NOT NULL,                        -- sha256 of the canonical JSON of params
  project_key TEXT NOT NULL DEFAULT '', by_user TEXT NOT NULL, state TEXT NOT NULL,
  requested_at TEXT NOT NULL, sent_at TEXT, done_at TEXT, error TEXT NOT NULL DEFAULT '',
  result TEXT);                                     -- JSON, cleaned; only the newest finished result per
                                                    -- (server_id, kind, params_hash) is kept; all rows older than 1 hour are dropped
CREATE TABLE IF NOT EXISTS datastore_plans (
  server_id INTEGER NOT NULL, project_key TEXT NOT NULL, store TEXT NOT NULL, checks TEXT NOT NULL,
  weekly INTEGER NOT NULL DEFAULT 0, approved_by TEXT NOT NULL, approved_at TEXT NOT NULL,
  PRIMARY KEY (server_id, project_key, store));
CREATE TABLE IF NOT EXISTS datastore_results (      -- status: ok | finding | error | denied; newest 20 per check
  server_id INTEGER NOT NULL, project_key TEXT NOT NULL, store TEXT NOT NULL, check_id TEXT NOT NULL,
  at TEXT NOT NULL, status TEXT NOT NULL, data TEXT NOT NULL,
  PRIMARY KEY (server_id, project_key, store, check_id, at));
CREATE INDEX IF NOT EXISTS reads_server ON reads(server_id, state);
CREATE INDEX IF NOT EXISTS reads_triple ON reads(server_id, kind, params_hash);
"""
TABLES += READS_TABLES
# project reports (probe 2.0, plan 08): weekly and monthly per-project report data, built by code
REPORT_TABLES = """
CREATE TABLE IF NOT EXISTS project_reports (        -- period: 'W2026-48' | 'M2026-11'
  server_id INTEGER NOT NULL, project_key TEXT NOT NULL, period TEXT NOT NULL, built_at TEXT NOT NULL,
  data TEXT NOT NULL, PRIMARY KEY (server_id, project_key, period));
"""
TABLES += REPORT_TABLES
# threat intel, dictionary and traffic (probe 2.0, plan 09); INTEL_TABLES is the older intel-list group (below)
TRAFFIC_TABLES = """
CREATE TABLE IF NOT EXISTS intel_articles (         -- state: new | matched | none | ignored
  id INTEGER PRIMARY KEY, source TEXT NOT NULL, url TEXT NOT NULL UNIQUE, title TEXT NOT NULL,
  published TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '', fetched_at TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'new', applies TEXT NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS intel_iocs (             -- kind: domain | ip | ipport | gtm | email | url
  source TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, threat TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY (source, kind, value));
CREATE TABLE IF NOT EXISTS traffic_patterns (       -- kind: path | prefix | suffix | contains | ua
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL, family TEXT NOT NULL,
  label TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'medium', source TEXT NOT NULL, ref TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'proposed',           -- proposed | approved | rejected | auto
  created_at TEXT NOT NULL, decided_by TEXT NOT NULL DEFAULT '', decided_at TEXT, UNIQUE (kind, value));
CREATE TABLE IF NOT EXISTS traffic_hits (           -- one row per pattern/site/day/status class
  server_id INTEGER NOT NULL, project_key TEXT NOT NULL DEFAULT '', site TEXT NOT NULL, pattern_id INTEGER NOT NULL,
  day TEXT NOT NULL, status_class INTEGER NOT NULL, hits INTEGER NOT NULL, ips INTEGER NOT NULL,
  last_ip TEXT NOT NULL DEFAULT '', last_at TEXT NOT NULL, sample TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (server_id, site, pattern_id, day, status_class));
CREATE TABLE IF NOT EXISTS traffic_ip_hours (       -- kept 14 days
  server_id INTEGER NOT NULL, site TEXT NOT NULL, ip TEXT NOT NULL, hour INTEGER NOT NULL,
  reqs INTEGER NOT NULL, s2 INTEGER NOT NULL, s3 INTEGER NOT NULL, s4 INTEGER NOT NULL, s5 INTEGER NOT NULL,
  paths INTEGER NOT NULL, score_max INTEGER NOT NULL, score_sum INTEGER NOT NULL, flags TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (server_id, site, ip, hour));
CREATE TABLE IF NOT EXISTS traffic_site_hours (     -- kept 90 days
  server_id INTEGER NOT NULL, site TEXT NOT NULL, hour INTEGER NOT NULL, reqs INTEGER NOT NULL,
  suspicious INTEGER NOT NULL, attack_hits INTEGER NOT NULL, ips INTEGER NOT NULL,
  new_ips INTEGER NOT NULL DEFAULT 0, single_ips INTEGER NOT NULL DEFAULT 0,   -- filled when the hour closes
  top_tpl TEXT NOT NULL DEFAULT '', top_tpl_reqs INTEGER NOT NULL DEFAULT 0,
  top_ua TEXT NOT NULL DEFAULT '', top_ua_reqs INTEGER NOT NULL DEFAULT 0, wave INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (server_id, site, hour));
CREATE TABLE IF NOT EXISTS traffic_shape_hours (    -- kept 2 days; kind: tpl | ua; value '*' = everything past the cap
  server_id INTEGER NOT NULL, site TEXT NOT NULL, hour INTEGER NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
  reqs INTEGER NOT NULL, PRIMARY KEY (server_id, site, hour, kind, value));
CREATE TABLE IF NOT EXISTS traffic_templates (      -- fleet-wide path shapes; state: new | proposed | labelled
  template TEXT PRIMARY KEY, hits INTEGER NOT NULL, s2 INTEGER NOT NULL, s4 INTEGER NOT NULL,
  servers INTEGER NOT NULL, sites INTEGER NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  sample TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT 'new');
CREATE TABLE IF NOT EXISTS traffic_offsets (path TEXT PRIMARY KEY, offset INTEGER NOT NULL, seen_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS traffic_samples ( -- quality sample; hot = score >= 50; kept 7 days, marked rows 60 days
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, site TEXT NOT NULL, at TEXT NOT NULL, line TEXT NOT NULL,
  score INTEGER NOT NULL, hot INTEGER NOT NULL, status INTEGER NOT NULL, feats TEXT NOT NULL DEFAULT '[]',
  mark TEXT NOT NULL DEFAULT '', marked_by TEXT NOT NULL DEFAULT '', marked_at TEXT);
CREATE TABLE IF NOT EXISTS traffic_template_days ( -- unanswered (status >= 400) requests per template; kept 8 days (Task 18)
  template TEXT NOT NULL, day TEXT NOT NULL, server_id INTEGER NOT NULL, site TEXT NOT NULL, hits INTEGER NOT NULL,
  PRIMARY KEY (template, day, server_id, site));
CREATE INDEX IF NOT EXISTS traffic_ip_hours_ip ON traffic_ip_hours(ip, hour);
CREATE INDEX IF NOT EXISTS traffic_hits_day ON traffic_hits(day);
CREATE INDEX IF NOT EXISTS intel_iocs_value ON intel_iocs(kind, value);
CREATE INDEX IF NOT EXISTS traffic_samples_at ON traffic_samples(hot, at);
"""
TABLES += TRAFFIC_TABLES
# links, API tokens and fix orders (probe 2.0, design §8.1, plan 10)
LINK_TABLES = """
CREATE TABLE IF NOT EXISTS project_links (server_id INTEGER NOT NULL, project_key TEXT NOT NULL, owner TEXT NOT NULL DEFAULT '', repo_url TEXT NOT NULL DEFAULT '', jira_key TEXT NOT NULL DEFAULT '', pair_server_id INTEGER, pair_key TEXT NOT NULL DEFAULT '', env TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', updated_by TEXT NOT NULL DEFAULT '', updated_at TEXT, PRIMARY KEY (server_id, project_key));
CREATE TABLE IF NOT EXISTS link_suggestions (id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, project_key TEXT NOT NULL, field TEXT NOT NULL, value TEXT NOT NULL, evidence TEXT NOT NULL DEFAULT '', token_id INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL, decided_by TEXT NOT NULL DEFAULT '', decided_at TEXT);
CREATE TABLE IF NOT EXISTS api_tokens (id INTEGER PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, user_id INTEGER NOT NULL, scopes TEXT NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT, expires_at TEXT NOT NULL, revoked_at TEXT);
CREATE TABLE IF NOT EXISTS fix_orders (id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, project_key TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'open', items TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL, branch TEXT NOT NULL DEFAULT '', pr_url TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS link_suggestions_open ON link_suggestions(state, server_id, project_key);
CREATE INDEX IF NOT EXISTS fix_orders_project ON fix_orders(server_id, project_key, state);
CREATE INDEX IF NOT EXISTS fix_orders_state ON fix_orders(state);
"""
TABLES += LINK_TABLES
# Microsoft Teams links (sentinel/teams.py, next6 plan 01). url is a secret: pages show teams.mask(url).
TEAMS_TABLES = """
CREATE TABLE IF NOT EXISTS teams_hooks (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL,
  min_severity TEXT NOT NULL DEFAULT 'high',     -- 'high' = critical + high; 'medium' = also medium
  approvals INTEGER NOT NULL DEFAULT 0,          -- 1 = also "an action waits for approval"
  all_servers INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  fails INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', last_ok_at TEXT,
  created_by TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS teams_routes (
  hook_id INTEGER NOT NULL, server_id INTEGER NOT NULL,
  project_key TEXT NOT NULL DEFAULT '',          -- '' = the whole server
  PRIMARY KEY (hook_id, server_id, project_key));
CREATE TABLE IF NOT EXISTS teams_log (
  hook_id INTEGER NOT NULL, kind TEXT NOT NULL,  -- 'event' | 'action' | 'more'
  ref_id INTEGER NOT NULL, ts TEXT NOT NULL, status INTEGER NOT NULL,
  PRIMARY KEY (hook_id, kind, ref_id));
"""
TABLES += TEAMS_TABLES
SCHEMA = TABLES + VIEWS     # the whole schema as one script; connect() runs TABLES, then ensure_views()

# (name, CREATE VIEW statement) in creation order; the statement is the text SQLite keeps in sqlite_master.sql
VIEW_DEFS = [(m.group(1), m.group(0)) for m in re.finditer(r"CREATE VIEW (\w+) AS\b.*?(?=;)", VIEWS, re.S)]


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


# database file -> its PRAGMA schema_version after connect() last brought it up to date in this process. The
# schema script and the migrations need the write lock (CREATE ... IF NOT EXISTS too): run on every connection,
# one long writer (a big import) made every request and the watcher wait and fail with "database is locked".
_READY: dict[str, int] = {}
_READY_LOCK = threading.Lock()


def _schema_version(conn: sqlite3.Connection) -> int:
    return conn.execute("PRAGMA schema_version").fetchone()[0]


def connect(path: Path, any_thread: bool = False) -> sqlite3.Connection:
    """any_thread: the connection may be used from another thread than the one that opened it, one thread at a
    time (the web's per-request connection: see web.db). Everywhere else Python's same-thread check stays on.
    The schema and the migrations run once per process and file (again when the schema changed meanwhile)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30, check_same_thread=not any_thread)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    key = str(path.resolve())
    if key in _READY and _READY[key] == _schema_version(conn):
        return conn
    with _READY_LOCK:
        _setup(conn, path)
        _READY[key] = _schema_version(conn)
    return conn


def _setup(conn: sqlite3.Connection, path: Path) -> None:
    _set_wal(conn)
    migrate_servers(conn, path)
    # Before the views: they read vuln_meta.exploit (sources with a public exploit, comma list).
    if _columns(conn, "vuln_meta"):
        for col in ("exploit", "ssvc_exploitation", "ssvc_automatable", "ssvc_at"):   # ssvc: sentinel/ssvc.py
            _add_column(conn, "vuln_meta", col, "TEXT")
    conn.executescript(TABLES)
    ensure_views(conn)
    _add_column(conn, "users", "email", "TEXT")
    _add_column(conn, "ai_notes", "prio", "INTEGER NOT NULL DEFAULT 5")     # 0 = someone waits
    # ai-foundation (ai-uses.md 3.2). Not 'server_id': db.counts() would then count notes per server.
    for col, decl in (("about_server_id", "INTEGER"),   # NULL = server-neutral (vuln:, update:, today:)
                      ("prompt_version", "TEXT"),       # kind@N of the generator that wrote it
                      ("model", "TEXT"),                # the model id the worker saw
                      ("based_on", "TEXT"),             # JSON [{label, ...}] of the facts given to the model
                      ("trigger", "TEXT"),              # visit | event:<x> | cron:<x> | regen:<user> | auto
                      ("structured", "TEXT"),           # validated JSON answer (schema kinds)
                      ("expires_at", "TEXT")):          # dated notes (today:) leave the store after it
        _add_column(conn, "ai_notes", col, decl)
    _add_column(conn, "events", "scope", "TEXT")                            # area keys (comma) or 'server'
    _add_column(conn, "invites", "access", "TEXT")      # JSON {server_id: [scopes]}; NULL = server 1
    if _add_column(conn, "audit", "server_id", "INTEGER"):                  # NULL = not about one server
        migrate_audit_server(conn)
    conn.execute("CREATE INDEX IF NOT EXISTS audit_server ON audit(server_id, id)")
    conn.execute("CREATE INDEX IF NOT EXISTS audit_user_action ON audit(username, action, ts)")   # 2FA locks
    migrate_probe_updates(conn)
    migrate_alias(conn)
    migrate_fleet(conn)
    migrate_collector(conn)
    migrate_parity(conn)
    migrate_indicators(conn)
    migrate_logs(conn)
    migrate_exposure(conn)
    migrate_intel(conn)
    migrate_reads(conn)
    migrate_live(conn)
    _add_column(conn, "findings", "path", "TEXT")      # probe 1.6: where a library sits inside an image
    _add_column(conn, "findings", "source", "TEXT")    # NULL = the scanner; 'magento-advisory' (magentoadv.py)
    # probe 1.7: backup files to watch, one "name: /absolute/glob" per line (config.json "backups")
    _add_column(conn, "servers", "backups", "TEXT NOT NULL DEFAULT ''")
    _add_column(conn, "actions", "rule", "TEXT")          # automations: the rule that proposed it (NULL = a person/AI)
    _add_column(conn, "actions", "evidence", "TEXT")      # JSON: the facts the rule saw
    _add_column(conn, "mail_log", "msg", "INTEGER NOT NULL DEFAULT 0")   # 1 = one message, 0 = a nudge marker
    if conn.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")     # fresh DB: nothing to migrate
    conn.commit()
    migrate_access(conn)
    migrate_roles(conn)
    migrate_staff(conn)
    migrate_project_model(conn)
    migrate_links_api(conn)
    migrate_ct(conn)
    migrate_jobs(conn)
    migrate_cloudflare(conn)          # Cloudflare plan


def migrate_links_api(conn: sqlite3.Connection) -> None:
    """Plan 10: servers.env again (a no-op when migrate_project_model added it); idempotent."""
    _add_column(conn, "servers", "env", "TEXT NOT NULL DEFAULT ''")
    conn.commit()


def migrate_project_model(conn: sqlite3.Connection) -> None:
    """servers.env: the free-text environment of a server (production, staging...); idempotent."""
    _add_column(conn, "servers", "env", "TEXT NOT NULL DEFAULT ''")
    conn.commit()


def migrate_live(conn: sqlite3.Connection) -> None:
    """Probe 2.0 live columns: the last beat and the collected_at of the newest audit / inventory; idempotent."""
    for col in ("last_beat_at", "audit_collected_at", "inventory_collected_at"):
        _add_column(conn, "servers", col, "TEXT")
    conn.commit()


def migrate_indicators(conn: sqlite3.Connection) -> None:
    """Probe 1.4 indicator switches per server (Sentinel -> server page -> Collection), all off by default."""
    for col in ("ind_enabled", "ind_samples", "ind_magento_db"):
        _add_column(conn, "servers", col, "INTEGER NOT NULL DEFAULT 0")
    # extra script hosts allowed on this server's shops, one per line; Sentinel applies them when ingesting
    _add_column(conn, "servers", "ind_script_hosts", "TEXT NOT NULL DEFAULT ''")
    # why the last indicators.json was not stored ('' = stored, or none sent); review round 3 M3
    _add_column(conn, "servers", "ind_dropped", "TEXT NOT NULL DEFAULT ''")
    _add_column(conn, "indicators", "host", "TEXT")          # db-external-script: the script's host


def migrate_logs(conn: sqlite3.Connection) -> None:
    """logs-part5: daily log budget and intake rate per server, alerts split per server, ban proposal groups."""
    _add_column(conn, "servers", "log_daily_mb", "INTEGER NOT NULL DEFAULT 100")
    _add_column(conn, "servers", "logs_received_at", "TEXT")
    _add_column(conn, "cs_alerts", "n_events", "INTEGER NOT NULL DEFAULT 0")    # this server's events in the alert
    _add_column(conn, "cs_alerts", "mixed", "TEXT NOT NULL DEFAULT ''")         # other servers' slugs, comma list
    _add_column(conn, "actions", "group_id", "TEXT")                            # one ban on several servers
    conn.execute("CREATE INDEX IF NOT EXISTS cs_alerts_server ON cs_alerts(server_id, created_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS actions_group ON actions(group_id)")


def purge_old(conn: sqlite3.Connection, now: dt.datetime | None = None, days: int = 365,
              batch: int = 5000) -> dict:
    """Delete cs_alerts and events older than `days` (decision 6: one year), in batches so the writer lock is
    held briefly. Returns {table: rows deleted}."""
    now = now or dt.datetime.now(dt.timezone.utc)
    cut = (now - dt.timedelta(days=days)).isoformat(timespec="seconds")
    out = {}
    for table, col in (("cs_alerts", "created_at"), ("events", "ts")):
        n = 0
        while True:
            cur = conn.execute(f"DELETE FROM {table} WHERE id IN (SELECT id FROM {table} WHERE {col} < ? "
                               f"LIMIT ?)", (cut, batch))
            conn.commit()
            n += cur.rowcount
            if cur.rowcount < batch:
                break
        out[table] = n
    return out


# SENTINEL_STAFF_DOMAINS: comma-separated, e.g. "@example.com,@example.org"; empty or unset = the default below
STAFF_DOMAINS = tuple(d.strip() for d in os.environ.get("SENTINEL_STAFF_DOMAINS", "").split(",") if d.strip()) \
    or ("@redwood.example", "@redwood.test")


def migrate_staff(conn: sqlite3.Connection) -> None:
    """users.staff: 1 = Redwood staff (sees every person's name), 0 = external client. Set once from the
    e-mail domain (and the owner); after that only Alix changes it, so a later run never overwrites him."""
    _add_column(conn, "users", "staff", "INTEGER NOT NULL DEFAULT 0")
    if kv_get(conn, "users_staff_init"):
        return
    from .config import SUPERADMIN_EMAIL
    conn.execute("UPDATE users SET staff = 1 WHERE lower(coalesce(email, '')) = ? OR "
                 + " OR ".join("lower(coalesce(email, '')) LIKE ?" for _ in STAFF_DOMAINS),
                 (SUPERADMIN_EMAIL.lower(), *(f"%{d}" for d in STAFF_DOMAINS)))
    kv_set(conn, "users_staff_init", now())
    conn.commit()


def is_staff_email(email: str | None) -> bool:
    return (email or "").strip().lower().endswith(STAFF_DOMAINS)


def _set_wal(conn: sqlite3.Connection, wait: float = 30) -> None:
    """PRAGMA journal_mode = WAL. On a new file (not WAL yet) the switch needs an exclusive lock and SQLite
    answers `database is locked` at once, without the busy timeout, while parallel connects hold the file:
    retry for up to `wait` seconds. A DB already in WAL (it is persistent) never takes this path."""
    deadline = time.monotonic() + wait
    while True:
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            return
        except sqlite3.OperationalError as e:
            if "locked" not in str(e) or time.monotonic() > deadline:
                raise
            time.sleep(0.02)


def _add_column(conn: sqlite3.Connection, table: str, col: str, decl: str) -> bool:
    """ALTER TABLE ADD COLUMN unless the column is there. True only when this connection added it."""
    if col in _columns(conn, table):
        return False
    try:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
    except sqlite3.OperationalError:     # another connection added it in the meantime
        if col not in _columns(conn, table):
            raise
        return False
    return True


def _views_current(conn: sqlite3.Connection) -> bool:
    have = {r[0]: r[1] for r in conn.execute("SELECT name, sql FROM sqlite_master WHERE type = 'view'")}
    return all(have.get(name) == sql for name, sql in VIEW_DEFS)


def ensure_views(conn: sqlite3.Connection) -> bool:
    """Create the VIEWS, or replace them when their SQL changed. Returns True when it wrote them.

    Parallel connects (one per web request) must not drop and create them as separate statements: one
    connection's CREATE then hits another's (`view v_findings_all already exists`) and readers in between
    see no view. So: a no-op when the DB already has these exact views, else drop + create in one
    BEGIN IMMEDIATE transaction, re-checked once the write lock is held.
    """
    if _views_current(conn):
        return False
    conn.execute("BEGIN IMMEDIATE")
    try:
        if _views_current(conn):     # another connection replaced them while we waited for the lock
            conn.rollback()
            return False
        for name, _ in reversed(VIEW_DEFS):     # dependents first
            conn.execute(f"DROP VIEW IF EXISTS {name}")
        for _, sql in VIEW_DEFS:
            conn.execute(sql)
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return True


ACCESS_SCHEMA = """
-- part 2: which servers a viewer may see (admins see every enabled server, no rows needed)
CREATE TABLE IF NOT EXISTS user_servers(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, server_id INTEGER NOT NULL,
  PRIMARY KEY(user_id, server_id));
-- a user's projects on a server = what they get mailed about there:
-- '*' every project and the host, 'server' host/SSH/attacks outside projects, or an area key
CREATE TABLE IF NOT EXISTS user_scopes(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, server_id INTEGER NOT NULL,
  scope TEXT NOT NULL, PRIMARY KEY(user_id, server_id, scope));
"""


def migrate_access(conn: sqlite3.Connection) -> bool:
    """Part 2, once: per-user server access + per-server projects, keeping today's visibility and mail.

    Today a viewer sees only server 1 and an admin every enabled server; user_notify scopes apply to
    server 1, and on the other servers only admins with '*' get mail. So: every viewer gets server 1,
    every user_notify row becomes a server-1 scope, and admins with '*' also get '*' on every other
    server. user_notify is left as it was (rollback); it is no longer read. Returns True when it ran.
    """
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'user_servers'").fetchone():
        return False
    conn.execute("BEGIN IMMEDIATE")
    try:
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'user_servers'").fetchone():
            conn.rollback()      # another process migrated while we waited for the lock
            return False
        for stmt in ACCESS_SCHEMA.split(";"):
            if stmt.strip():
                conn.execute(stmt)
        conn.execute("INSERT OR IGNORE INTO user_servers(user_id, server_id) SELECT id, ? FROM users"
                     " WHERE role <> 'admin'", (LOCAL_SERVER,))
        conn.execute("INSERT OR IGNORE INTO user_scopes(user_id, server_id, scope)"
                     " SELECT user_id, ?, scope FROM user_notify", (LOCAL_SERVER,))
        conn.execute("INSERT OR IGNORE INTO user_scopes(user_id, server_id, scope)"
                     " SELECT n.user_id, s.id, '*' FROM user_notify n JOIN users u ON u.id = n.user_id"
                     " JOIN servers s ON s.id <> ? WHERE n.scope = '*' AND u.role = 'admin'", (LOCAL_SERVER,))
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return True


# input_hash of a vuln or update AI note written before roles (the old prompt named redwood-staging's
# targets, projects and sites): stale for everyone, shown only to who sees all of redwood-staging (ai.view)
LEGACY_NOTE_HASH = "legacy-v1"

ROLES_SCHEMA = """
-- roles: a user's role on one server (the owner, auth.SUPERADMIN_EMAIL, has no rows: he sees everything)
CREATE TABLE IF NOT EXISTS server_members(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, server_id INTEGER NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('manager', 'developer', 'viewer')),
  added_by TEXT, added_at TEXT, PRIMARY KEY(user_id, server_id));
CREATE INDEX IF NOT EXISTS server_members_server ON server_members(server_id);
-- the projects assigned to a member on a server: an area key, '*' (all projects) or 'server' (the host)
CREATE TABLE IF NOT EXISTS user_projects(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, server_id INTEGER NOT NULL,
  item TEXT NOT NULL, assigned_by TEXT, assigned_at TEXT, PRIMARY KEY(user_id, server_id, item));
"""


def migrate_roles(conn: sqlite3.Connection) -> bool:
    """Roles, once: every user except the owner becomes developer on the local server, no projects;
    every written vuln and update AI note is marked LEGACY_NOTE_HASH; key notes are copied per server.

    users.role, user_servers and user_scopes are left as they were (rollback; user_scopes stays the
    mail list). Returns True when it ran.
    """
    from .config import SUPERADMIN_EMAIL
    probe = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'server_members'"
    if conn.execute(probe).fetchone():
        return False
    conn.execute("BEGIN IMMEDIATE")
    try:
        if conn.execute(probe).fetchone():
            conn.rollback()      # another process migrated while we waited for the lock
            return False
        for stmt in ROLES_SCHEMA.split(";"):
            if stmt.strip():
                conn.execute(stmt)
        conn.execute("INSERT OR IGNORE INTO server_members(user_id, server_id, role, added_by, added_at)"
                     " SELECT id, ?, 'developer', 'migration', ? FROM users"
                     " WHERE lower(trim(coalesce(email, ''))) <> ?", (LOCAL_SERVER, now(), SUPERADMIN_EMAIL))
        # vuln and update notes written before roles may carry the old prompt's names (some vuln notes were
        # re-stamped with today's hash; old update notes were per server): mark them all stale; the planner
        # rewrites vuln notes at refresh priority, update notes show as stale until someone asks again
        conn.execute("UPDATE ai_notes SET input_hash = ? WHERE (key LIKE 'vuln:%' OR key LIKE 'update:%')"
                     " AND text IS NOT NULL", (LEGACY_NOTE_HASH,))
        # key notes become per server: each old note goes to every server that has the key, else local
        conn.execute("INSERT OR IGNORE INTO server_key_notes(server_id, fingerprint, note, updated_by, updated_at)"
                     " SELECT DISTINCT k.server_id, n.fingerprint, n.note, n.updated_by, n.updated_at"
                     " FROM key_notes n JOIN ssh_keys k ON k.fingerprint = n.fingerprint")
        conn.execute("INSERT OR IGNORE INTO server_key_notes(server_id, fingerprint, note, updated_by, updated_at)"
                     " SELECT ?, fingerprint, note, updated_by, updated_at FROM key_notes n"
                     " WHERE NOT EXISTS (SELECT 1 FROM ssh_keys k WHERE k.fingerprint = n.fingerprint)",
                     (LOCAL_SERVER,))
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return True


# Audit rows written before audit.server_id: the server is read from the detail text only where the
# entry's format names it for sure. Anything else stays NULL (not about one server, or unknown).
_AUDIT_SLUG_FIRST = ("server added", "server token rotated", "server enabled", "server disabled", "server edited")
_AUDIT_ON_SLUG = ("risk accepted", "accepted risk revoked", "projects changed", "key removal requested",
                  "action approved", "action result")
_AUDIT_BY_ACTION_ID = ("action proposed", "action approved", "action rejected")


def migrate_audit_server(conn: sqlite3.Connection) -> int:
    """Back-fill audit.server_id of old rows (once, right after the column is added). Returns rows set."""
    slugs = {r[0]: r[1] for r in conn.execute("SELECT slug, id FROM servers")}
    acts = set(_AUDIT_SLUG_FIRST + _AUDIT_ON_SLUG + _AUDIT_BY_ACTION_ID + ("server access granted",
                                                                           "server access revoked"))
    marks = ",".join("?" * len(acts))
    n = 0
    for rid, action, detail in conn.execute(f"SELECT id, action, detail FROM audit WHERE server_id IS NULL"
                                            f" AND action IN ({marks})", sorted(acts)).fetchall():
        sid = _audit_server_of(conn, slugs, action, detail or "")
        if sid is not None:
            conn.execute("UPDATE audit SET server_id = ? WHERE id = ?", (sid, rid))
            n += 1
    return n


def _audit_server_of(conn: sqlite3.Connection, slugs: dict, action: str, detail: str) -> int | None:
    if action in _AUDIT_SLUG_FIRST:                       # "<slug> ...", "<slug>: ...", "<slug>"
        return slugs.get(re.split(r"[ :]", detail, maxsplit=1)[0])
    if action in ("server access granted", "server access revoked"):   # "<user> +<slug>: ..." / "-<slug>"
        m = re.match(r"\S+ [+-]([a-z0-9][a-z0-9-]*):", detail)
        return slugs.get(m.group(1)) if m else None
    if action in _AUDIT_BY_ACTION_ID:                     # "<action id> <summary>"
        r = conn.execute("SELECT server_id FROM actions WHERE id = ?", (detail.split(" ", 1)[0],)).fetchone()
        if r is not None:
            return r[0]
    if action in _AUDIT_ON_SLUG:                          # "... on <slug> ..." / "on server <id>": one server only
        found = {slugs[m] for m in re.findall(r"(?<![\w-])on ([a-z0-9][a-z0-9-]*)(?![\w-])", detail) if m in slugs}
        found |= {int(m) for m in re.findall(r"(?<![\w-])on server (\d+)\b", detail)
                  if int(m) in slugs.values()}
        return found.pop() if len(found) == 1 else None
    return None


def _columns(conn: sqlite3.Connection, table: str) -> list[str]:
    return [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]


AUTO_UPDATE_SLUGS = ("redwood-staging", "meridian", "birch")    # Redwood's own servers: local policy "auto"


def migrate_probe_updates(conn: sqlite3.Connection) -> None:
    """Probe self-update columns: servers.auto_update (the toggle, off) and servers.update_policy (the
    `updates` key Sentinel writes into the probe's config.json; 'auto' on Redwood's own servers)."""
    for col, decl in (("auto_update", "INTEGER NOT NULL DEFAULT 0"),
                      ("update_policy", "TEXT NOT NULL DEFAULT 'manual'")):
        if col in _columns(conn, "servers"):
            continue
        try:
            conn.execute(f"ALTER TABLE servers ADD COLUMN {col} {decl}")
        except sqlite3.OperationalError:     # another process added it in the meantime
            if col not in _columns(conn, "servers"):
                raise
            continue
        if col == "update_policy":
            conn.execute(f"UPDATE servers SET update_policy = 'auto' WHERE slug IN "
                         f"({', '.join('?' * len(AUTO_UPDATE_SLUGS))})", AUTO_UPDATE_SLUGS)


def migrate_alias(conn: sqlite3.Connection) -> None:
    """servers-admin: servers.alias (Alix's own short name, shown next to the display name), filled once
    with the server's current name (its slug when the name is empty); ssh_user/ssh_port for the probe
    install commands (not back-filled)."""
    for col, decl in (("alias", "TEXT NOT NULL DEFAULT ''"), ("ssh_user", "TEXT NOT NULL DEFAULT ''"),
                      ("ssh_port", "INTEGER")):
        if col in _columns(conn, "servers"):
            continue
        try:
            conn.execute(f"ALTER TABLE servers ADD COLUMN {col} {decl}")
        except sqlite3.OperationalError:     # another process added it in the meantime
            if col not in _columns(conn, "servers"):
                raise
            continue
        if col == "alias":
            conn.execute("UPDATE servers SET alias = CASE WHEN trim(name) = '' THEN slug ELSE trim(name) END"
                         " WHERE alias = ''")


FLEET_COLUMNS = ("probe_command", "command_by", "command_at", "archived_at", "archived_by", "decommission_report",
                 "release_since", "release_gap")


def migrate_fleet(conn: sqlite3.Connection) -> None:
    """probe-fleet B1: the server lifecycle. probe_command (NULL, 'pause' or 'decommission') with who asked and
    when; archived_at/archived_by once the server is archived (read-only); the probe's decommission report (json);
    release_since: when the probe first reported its current release_seq (B16, the canary's 24 h healthy run);
    release_gap: the longest wait, in seconds, between two uploads since then (review M-2)."""
    for col in FLEET_COLUMNS:
        if col in _columns(conn, "servers"):
            continue
        try:
            conn.execute(f"ALTER TABLE servers ADD COLUMN {col} TEXT")
        except sqlite3.OperationalError:     # another process added it in the meantime
            if col not in _columns(conn, "servers"):
                raise


def migrate_parity(conn: sqlite3.Connection) -> None:
    """staging-on-probe A5: the written parity checklist (sentinel/parity.py CHECKLIST), one row per ticked item."""
    conn.execute("CREATE TABLE IF NOT EXISTS parity_checklist(item TEXT PRIMARY KEY, ticked_by TEXT NOT NULL,"
                 " ticked_at TEXT NOT NULL, note TEXT)")


def migrate_collector(conn: sqlite3.Connection) -> None:
    """staging-on-probe A1: servers.collector, who brings the server's data: 'probe' (the probe API; every
    remote server) or 'collector' (the old root agent + Trivy collector; the local server until `server
    use-probe` switches it). Only the run that adds the column sets the local row, so a later switch stays.
    servers.shadow_of (A3): the id of the server a shadow probe row mirrors (rs-shadow), NULL otherwise.
    servers.upload_streak_since / upload_streak_gap (shadow week, Alix batch 10): since when the probe uploads
    without a gap over 3 h, whatever release it runs, and the gap that last restarted that count (seconds)."""
    if _add_column(conn, "servers", "collector", "TEXT NOT NULL DEFAULT 'probe'"):
        conn.execute("UPDATE servers SET collector = 'collector' WHERE id = ?", (LOCAL_SERVER,))
    _add_column(conn, "servers", "shadow_of", "INTEGER")
    _add_column(conn, "servers", "upload_streak_since", "TEXT")
    _add_column(conn, "servers", "upload_streak_gap", "INTEGER")
    _add_column(conn, "servers", "extra_domains", "TEXT")   # typed by hand when the probe misses a site


def migrate_servers(conn: sqlite3.Connection, db_path: Path) -> Path | None:
    """Bring a pre-multi-server DB to SCHEMA_VERSION 1: everything already there becomes server 1.

    Backs the DB up next to itself first (mode 600) and returns the backup path; None when there was
    nothing to migrate (fresh DB, or already migrated). All or nothing: any failure rolls back.
    """
    old = _columns(conn, "targets")
    if not old or "server_id" in old:
        return None
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = db_path.with_name(f"{db_path.name}.pre-servers-{stamp}")
    try:
        os.close(os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:     # another process started in the same second
        backup = backup.with_name(f"{backup.name}-{os.getpid()}")
        os.close(os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    dest = sqlite3.connect(backup)
    conn.backup(dest)           # before BEGIN: a backup from inside our own write transaction blocks
    dest.close()
    os.chmod(backup, 0o600)

    conn.execute("PRAGMA foreign_keys = OFF")      # a no-op inside a transaction, so before BEGIN
    try:
        conn.execute("BEGIN IMMEDIATE")
        if "server_id" in _columns(conn, "targets"):    # another process migrated while we waited
            conn.rollback()
            backup.unlink()
            return None
        conn.execute("DROP VIEW IF EXISTS v_findings_due")
        conn.execute("DROP VIEW IF EXISTS v_findings")
        conn.execute("DROP VIEW IF EXISTS v_findings_all")
        for stmt in SERVERS:
            conn.execute(stmt)
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        for table in ("runs", "events", "cs_alerts", "actions", "key_requests"):
            if table in tables:     # a DB older than phase 2 lacks some; SCHEMA creates them afterwards
                conn.execute(f"ALTER TABLE {table} ADD COLUMN server_id INTEGER NOT NULL DEFAULT 1")
        for table in ("actions", "key_requests"):
            if table in tables:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN delivered_at TEXT")
        for table, shape in (("targets", TARGETS), ("ssh_keys", SSH_KEYS)):
            if table not in tables:
                continue
            cols = ", ".join(_columns(conn, table))
            conn.execute(f"CREATE TABLE {table}_new" + shape.removeprefix(table))
            conn.execute(f"INSERT INTO {table}_new(server_id, {cols}) SELECT 1, {cols} FROM {table}")
            conn.execute(f"DROP TABLE {table}")
            conn.execute(f"ALTER TABLE {table}_new RENAME TO {table}")
        if conn.execute("PRAGMA foreign_key_check").fetchall():
            raise RuntimeError("migration: foreign key check failed")
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.execute("PRAGMA foreign_keys = ON")
    return backup


COUNT_SQL = [   # Task 12 Step 1, the before/after numbers of a migration: (key, table, condition)
    ("runs", "runs", ""),
    ("targets_active", "targets", "active = 1"),
    ("findings_open", "v_findings", ""),
    *((f"p{p}", "v_findings", f"priority = {p}") for p in (1, 2, 3, 4)),
    ("ssh_keys", "ssh_keys", ""), ("events", "events", ""), ("cs_alerts", "cs_alerts", ""),
    ("actions", "actions", ""), ("key_requests", "key_requests", ""), ("ai_notes", "ai_notes", ""),
]


def counts(conn: sqlite3.Connection, server_id: int = LOCAL_SERVER) -> dict:
    """Row counts of one server. Also runs on the old schema: server_id is filtered only where it exists."""
    out = {}
    for key, table, cond in COUNT_SQL:
        cols = _columns(conn, table)
        if not cols:            # table not there yet (DB older than phase 2)
            out[key] = 0
            continue
        scoped = "server_id" in cols
        where = [c for c in (cond, "server_id = ?" if scoped else "") if c]
        what = "COUNT(DISTINCT vuln_id)" if key in ("p1", "p2", "p3", "p4") else "COUNT(*)"
        sql = f"SELECT {what} FROM {table}" + (" WHERE " + " AND ".join(where) if where else "")
        out[key] = conn.execute(sql, (server_id,) if scoped else ()).fetchone()[0]
    return out


def kv_get(conn: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = conn.execute("SELECT v FROM kv WHERE k = ?", (key,)).fetchone()
    return row["v"] if row else default


def kv_set(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute("INSERT INTO kv(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", (key, value))


def audit(conn: sqlite3.Connection, username: str | None, ip: str | None, action: str, detail: str = "",
          server_id: int | None = None) -> None:
    """server_id: the server the entry is about; None when it is about no single server (logins, users)."""
    conn.execute("INSERT INTO audit(ts, username, ip, action, detail, server_id) VALUES(?, ?, ?, ?, ?, ?)",
                 (now(), username, ip, action, detail[:500], server_id))
    conn.commit()


# Outside-in exposure check (sentinel/exposure.py): one row per run, one per (server, site, check) finding. The
# evidence is a small JSON (status, size, hash of the first bytes, a redacted fingerprint), never the body.
EXPOSURE_TABLES = """
CREATE TABLE IF NOT EXISTS exposure_runs(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, started_at TEXT NOT NULL, finished_at TEXT,
  trigger TEXT NOT NULL, by_user TEXT, sites INTEGER NOT NULL DEFAULT 0, requests INTEGER NOT NULL DEFAULT 0,
  findings INTEGER NOT NULL DEFAULT 0, error TEXT);
CREATE INDEX IF NOT EXISTS exposure_runs_server ON exposure_runs(server_id, id);
CREATE TABLE IF NOT EXISTS exposure_findings(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, site TEXT NOT NULL, check_key TEXT NOT NULL,
  severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '{}',
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, resolved_at TEXT, UNIQUE(server_id, site, check_key));
CREATE INDEX IF NOT EXISTS exposure_findings_server ON exposure_findings(server_id, resolved_at);
CREATE TABLE IF NOT EXISTS exposure_hosts(
  server_id INTEGER NOT NULL, site TEXT NOT NULL, kind TEXT NOT NULL, host TEXT NOT NULL, url TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, accepted_by TEXT, accepted_at TEXT,
  PRIMARY KEY(server_id, site, kind, host));
CREATE TABLE IF NOT EXISTS exposure_sites(
  server_id INTEGER NOT NULL, site TEXT NOT NULL, checked_at TEXT NOT NULL, inventory TEXT NOT NULL DEFAULT '{}',
  headers TEXT NOT NULL DEFAULT '{}', PRIMARY KEY(server_id, site));
"""


def migrate_exposure(conn: sqlite3.Connection) -> None:
    """Exposure check tables and the per-server switch (Server settings > What we collect), on by default."""
    conn.executescript(EXPOSURE_TABLES)
    _add_column(conn, "servers", "exposure_enabled", "INTEGER NOT NULL DEFAULT 1")
    # phase 2: "Re-check this finding now" and the run's inside-vs-outside port table (JSON list)
    _add_column(conn, "exposure_findings", "rechecked_at", "TEXT")
    _add_column(conn, "exposure_findings", "recheck_result", "TEXT")
    _add_column(conn, "exposure_runs", "ports", "TEXT")
    _add_column(conn, "exposure_sites", "soft404", "INTEGER NOT NULL DEFAULT 0")    # next6 plan 04
    _add_column(conn, "exposure_sites", "soft404_at", "TEXT")                        # next6 plan 04


INTEL_TABLES = """
CREATE TABLE IF NOT EXISTS intel_nets(
  src TEXT NOT NULL, list TEXT NOT NULL, net TEXT NOT NULL, start BLOB NOT NULL, end BLOB NOT NULL,
  score INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  PRIMARY KEY(src, net));
CREATE INDEX IF NOT EXISTS intel_nets_start ON intel_nets(src, start);
CREATE TABLE IF NOT EXISTS intel_paths(
  src TEXT NOT NULL, path TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY(src, path));
CREATE TABLE IF NOT EXISTS observed(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, source TEXT NOT NULL,
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 1, listed TEXT NOT NULL DEFAULT '',
  UNIQUE(server_id, kind, value, source));
CREATE INDEX IF NOT EXISTS observed_seen ON observed(last_seen);
CREATE INDEX IF NOT EXISTS observed_value ON observed(kind, value);
CREATE TABLE IF NOT EXISTS intel_hashes(
  src TEXT NOT NULL, hash TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL, PRIMARY KEY(src, hash));
CREATE TABLE IF NOT EXISTS dnsbl(
  server_id INTEGER NOT NULL, ip TEXT NOT NULL, zones TEXT NOT NULL DEFAULT '', checked_at TEXT NOT NULL,
  listed_since TEXT, PRIMARY KEY(server_id, ip));
CREATE TABLE IF NOT EXISTS target_packages(
  target_id INTEGER NOT NULL, eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
  PRIMARY KEY(target_id, eco, name, version));
CREATE INDEX IF NOT EXISTS target_packages_name ON target_packages(eco, name);
CREATE TABLE IF NOT EXISTS mal_packages(
  eco TEXT NOT NULL, name TEXT NOT NULL, id TEXT NOT NULL, ranges TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '',
  modified TEXT, PRIMARY KEY(eco, name, id));
CREATE TABLE IF NOT EXISTS yara_results(
  server_id INTEGER NOT NULL, sha256 TEXT NOT NULL, ruleset TEXT NOT NULL, rules TEXT NOT NULL DEFAULT '[]',
  scanned_at TEXT NOT NULL, PRIMARY KEY(server_id, sha256, ruleset));
CREATE TABLE IF NOT EXISTS badkey_checks(
  fingerprint TEXT PRIMARY KEY, list TEXT, version TEXT NOT NULL, checked_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS badkey_alerts(
  server_id INTEGER NOT NULL, fingerprint TEXT NOT NULL, user TEXT NOT NULL, alerted_at TEXT NOT NULL,
  PRIMARY KEY(server_id, fingerprint, user));
"""


def migrate_intel(conn: sqlite3.Connection) -> None:
    """Threat intel lists (sentinel/intel.py) and the observed-indicator store."""
    conn.executescript(INTEL_TABLES)
    conn.executescript(AGENT_TABLES)
    _add_column(conn, "servers", "dict_version", "INTEGER NOT NULL DEFAULT 0")   # probe 2.0 plan 09: dictionary sent


# Automated scan detection (sentinel/agentscan.py): read offsets of the shipped web logs, the 2 h state of
# each active address, and the flagged addresses (one row per server, address and UTC day).
AGENT_TABLES = """
CREATE TABLE IF NOT EXISTS agent_offsets(path TEXT PRIMARY KEY, offset INTEGER NOT NULL, seen_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_state(
  server_id INTEGER NOT NULL, ip TEXT NOT NULL, last_ts INTEGER NOT NULL, state TEXT NOT NULL,
  PRIMARY KEY(server_id, ip));
CREATE INDEX IF NOT EXISTS agent_state_last ON agent_state(last_ts);
CREATE TABLE IF NOT EXISTS agent_scans(
  server_id INTEGER NOT NULL, ip TEXT NOT NULL, day TEXT NOT NULL, first_ts TEXT NOT NULL, last_ts TEXT NOT NULL,
  score INTEGER NOT NULL, level TEXT NOT NULL, tool TEXT NOT NULL DEFAULT '', reasons TEXT NOT NULL DEFAULT '[]',
  requests INTEGER NOT NULL DEFAULT 0, misses INTEGER NOT NULL DEFAULT 0, paths INTEGER NOT NULL DEFAULT 0,
  sensitive INTEGER NOT NULL DEFAULT 0, cves TEXT NOT NULL DEFAULT '', notified TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(server_id, ip, day));
CREATE INDEX IF NOT EXISTS agent_scans_server ON agent_scans(server_id, day);
"""


def migrate_reads(conn: sqlite3.Connection) -> None:
    """Probe 2.0 reads: who watches a server's reads (servers.watch_until, epoch s) — plan 05."""
    _add_column(conn, "servers", "watch_until", "INTEGER")


CT_TABLES = """
CREATE TABLE IF NOT EXISTS ct_certs (
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, site TEXT NOT NULL,
  serial TEXT NOT NULL, issuer TEXT NOT NULL, names TEXT NOT NULL,   -- names: JSON list, at most 50
  not_before TEXT, not_after TEXT, first_seen TEXT NOT NULL, baseline INTEGER NOT NULL DEFAULT 0,
  UNIQUE (server_id, site, serial));
"""


def migrate_ct(conn: sqlite3.Connection) -> None:
    """Certificate Transparency watch (next6 plan 03): the certificates seen for each site (sentinel/ctwatch.py)."""
    conn.executescript(CT_TABLES)


JOB_TABLES = """
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, server_id INTEGER, ref TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL,            -- 'queued' | 'running' | 'done' | 'failed'
  step TEXT NOT NULL DEFAULT '', done INTEGER NOT NULL DEFAULT 0, total INTEGER NOT NULL DEFAULT 0,
  message TEXT NOT NULL DEFAULT '', by_user TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL, updated_at TEXT NOT NULL, finished_at TEXT);
CREATE INDEX IF NOT EXISTS jobs_state ON jobs(state, updated_at);
CREATE INDEX IF NOT EXISTS jobs_ref ON jobs(kind, ref);
"""


def migrate_jobs(conn: sqlite3.Connection) -> None:
    """next6-06: the jobs table (long work with real progress, sentinel/jobs.py); idempotent."""
    conn.executescript(JOB_TABLES)
    conn.commit()


CF_TABLES = """
CREATE TABLE IF NOT EXISTS cf_conns(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, account_id TEXT NOT NULL UNIQUE,
  token_enc TEXT NOT NULL, token_hint TEXT NOT NULL, token_expires TEXT,
  write_enc TEXT, write_hint TEXT, write_expires TEXT,
  hook_id TEXT NOT NULL UNIQUE, hook_hash TEXT,                       -- sha256 hex of the webhook secret
  list_id TEXT,                                                      -- the sentinel_block list, once created
  created_by TEXT NOT NULL, created_at TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  last_ok TEXT, last_error TEXT, expiry_warned TEXT);
CREATE TABLE IF NOT EXISTS cf_zones(
  zone_id TEXT PRIMARY KEY, conn_id INTEGER NOT NULL, name TEXT NOT NULL, status TEXT, plan TEXT,
  groups INTEGER NOT NULL DEFAULT 0,                                 -- firewallEventsAdaptiveGroups enabled
  settings TEXT,                                                     -- JSON {ssl, min_tls_version, ...}
  rule_state TEXT, seen_at TEXT);
CREATE TABLE IF NOT EXISTS cf_sites(
  zone_id TEXT NOT NULL, server_id INTEGER NOT NULL, site TEXT NOT NULL,
  proxied INTEGER, origin TEXT, PRIMARY KEY(zone_id, server_id, site));
CREATE INDEX IF NOT EXISTS cf_sites_site ON cf_sites(server_id, site);            -- zone_for, the site card (Task 11)
CREATE TABLE IF NOT EXISTS cf_certs(
  zone_id TEXT NOT NULL, pack_id TEXT NOT NULL, status TEXT, hosts TEXT, expires TEXT, seen_at TEXT,
  PRIMARY KEY(zone_id, pack_id));
CREATE TABLE IF NOT EXISTS cf_insights(
  conn_id INTEGER NOT NULL, issue_id TEXT NOT NULL, zone_id TEXT, subject TEXT, issue_type TEXT,
  severity TEXT, text TEXT, first_seen TEXT, last_seen TEXT, resolved_at TEXT, PRIMARY KEY(conn_id, issue_id));
CREATE INDEX IF NOT EXISTS cf_insights_resolved ON cf_insights(resolved_at);         -- the purge
CREATE TABLE IF NOT EXISTS cf_events(
  id INTEGER PRIMARY KEY, zone_id TEXT NOT NULL, server_id INTEGER NOT NULL DEFAULT 0, site TEXT NOT NULL,
  ts TEXT NOT NULL, action TEXT, source TEXT, ip TEXT, country TEXT, path TEXT, cve TEXT, ray TEXT,
  weight INTEGER NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS cf_events_site ON cf_events(server_id, site, ts);
CREATE INDEX IF NOT EXISTS cf_events_ip ON cf_events(ip, ts);
CREATE INDEX IF NOT EXISTS cf_events_ts ON cf_events(ts);
CREATE INDEX IF NOT EXISTS cf_events_cve ON cf_events(server_id, cve, ts) WHERE cve IS NOT NULL;   -- cve_hits, Threats
CREATE TABLE IF NOT EXISTS cf_counts(
  zone_id TEXT NOT NULL, server_id INTEGER NOT NULL DEFAULT 0, site TEXT NOT NULL, hour TEXT NOT NULL,
  action TEXT NOT NULL, source TEXT NOT NULL, country TEXT NOT NULL, n INTEGER NOT NULL, exact INTEGER NOT NULL,
  PRIMARY KEY(zone_id, server_id, site, hour, action, source, country));
CREATE INDEX IF NOT EXISTS cf_counts_site ON cf_counts(server_id, site, hour);   -- the site card (Task 11)
CREATE INDEX IF NOT EXISTS cf_counts_hour ON cf_counts(hour);                     -- the purge
CREATE TABLE IF NOT EXISTS cf_hooks(
  id INTEGER PRIMARY KEY, conn_id INTEGER NOT NULL, received_at TEXT NOT NULL, alert_type TEXT, alert_event TEXT,
  correlation TEXT, name TEXT, text TEXT, zone TEXT, target TEXT, mapped INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS cf_hooks_once ON cf_hooks(conn_id, correlation, alert_event)
  WHERE correlation != '';
CREATE INDEX IF NOT EXISTS cf_hooks_received ON cf_hooks(received_at);            -- the purge
CREATE TABLE IF NOT EXISTS cf_blocks(
  id TEXT PRIMARY KEY, conn_id INTEGER NOT NULL, kind TEXT NOT NULL, net TEXT NOT NULL, hours INTEGER NOT NULL,
  reason TEXT, status TEXT NOT NULL, proposed_by TEXT NOT NULL, proposed_at TEXT NOT NULL,
  decided_by TEXT, decided_at TEXT, done_at TEXT, expires_at TEXT, item_id TEXT, result TEXT);
"""


def migrate_cloudflare(conn: sqlite3.Connection) -> None:
    """Cloudflare plan: accounts, zones, the zone→site map, findings' inputs, edge events, webhooks, edge blocks."""
    conn.executescript(CF_TABLES)
    _add_column(conn, "cf_blocks", "tries", "INTEGER NOT NULL DEFAULT 0")   # transient errors so far (cfblock)
    _add_column(conn, "cve_attacks", "sources", "TEXT NOT NULL DEFAULT ''")   # who saw the attack (cshub)
    conn.commit()
