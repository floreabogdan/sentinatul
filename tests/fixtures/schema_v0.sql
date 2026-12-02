-- Schema of a DB opened by sentinel.db.connect() at commit a1a6929 (before servers/server_id),
-- including the columns connect() adds by ALTER (users.email, ai_notes.prio, events.scope).
-- Generated from sqlite_master; used by tests/test_servers_db.py to build pre-migration DBs.

CREATE TABLE runs(
  id INTEGER PRIMARY KEY, dir TEXT UNIQUE NOT NULL, hostname TEXT, collected_at TEXT,
  imported_at TEXT, meta TEXT);
CREATE TABLE targets(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, project TEXT, os TEXT,
  eosl INTEGER DEFAULT 0, pkg_count INTEGER DEFAULT 0, active INTEGER DEFAULT 1,
  last_run_id INTEGER, last_seen TEXT, error TEXT, UNIQUE(kind, name));
CREATE TABLE findings(
  id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  vuln_id TEXT NOT NULL, pkg TEXT NOT NULL, installed TEXT NOT NULL, fixed TEXT DEFAULT '',
  status TEXT, severity TEXT, cvss REAL, title TEXT, url TEXT, published TEXT,
  first_seen TEXT, last_seen TEXT, resolved_at TEXT,
  UNIQUE(target_id, vuln_id, pkg, installed));
CREATE INDEX findings_vuln ON findings(vuln_id);
CREATE TABLE vuln_meta(
  vuln_id TEXT PRIMARY KEY, kev INTEGER DEFAULT 0, kev_added TEXT, kev_due TEXT,
  kev_ransomware TEXT, kev_name TEXT, epss REAL, epss_pct REAL, updated TEXT);
CREATE TABLE users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL, totp_secret TEXT,
  totp_last INTEGER DEFAULT 0, role TEXT NOT NULL DEFAULT 'viewer', created TEXT,
  failed INTEGER DEFAULT 0, locked_until TEXT, last_login TEXT, session_token TEXT, email TEXT);
CREATE TABLE audit(
  id INTEGER PRIMARY KEY, ts TEXT, username TEXT, ip TEXT, action TEXT, detail TEXT);
CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE invites(
  id INTEGER PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, username TEXT NOT NULL, email TEXT,
  role TEXT NOT NULL DEFAULT 'viewer', created TEXT, created_by TEXT, expires TEXT, used_at TEXT);
CREATE TABLE events(
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,
  severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT, ref TEXT, notified_at TEXT, scope TEXT);
CREATE INDEX events_ts ON events(ts);
CREATE TABLE ssh_keys(
  fingerprint TEXT NOT NULL, user TEXT NOT NULL, file TEXT, type TEXT, bits INTEGER, comment TEXT,
  options TEXT, first_seen TEXT, last_present TEXT, removed_at TEXT, last_used TEXT, last_ip TEXT,
  PRIMARY KEY(fingerprint, user));
CREATE TABLE vuln_text(vuln_id TEXT PRIMARY KEY, description TEXT);
CREATE TABLE ai_notes(
  key TEXT PRIMARY KEY,            -- vuln:CVE-.. | host:checks | threat:<ip> | digest:<date>
  kind TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',   -- pending|running|done|error
  input_hash TEXT, text TEXT, error TEXT, choice TEXT,
  requested_by TEXT, requested_at TEXT, done_at TEXT, seconds REAL, prio INTEGER NOT NULL DEFAULT 5);
CREATE TABLE actions(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, params TEXT NOT NULL, summary TEXT NOT NULL,
  reason TEXT, proposed_by TEXT NOT NULL, proposed_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'proposed', -- proposed|queued|done|failed|rejected|expired
  decided_by TEXT, decided_at TEXT, result TEXT, done_at TEXT);
CREATE TABLE user_notify(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, scope TEXT NOT NULL,
  PRIMARY KEY(user_id, scope));
CREATE TABLE key_notes(
  fingerprint TEXT PRIMARY KEY, note TEXT NOT NULL, updated_by TEXT, updated_at TEXT);
CREATE TABLE key_requests(
  id TEXT PRIMARY KEY, user TEXT NOT NULL, fingerprint TEXT NOT NULL, comment TEXT,
  requested_by TEXT, requested_at TEXT, status TEXT NOT NULL DEFAULT 'pending', detail TEXT, done_at TEXT);
CREATE TABLE cs_alerts(
  id INTEGER PRIMARY KEY, uuid TEXT UNIQUE NOT NULL, created_at TEXT, scenario TEXT, label TEXT,
  severity TEXT, ip TEXT, country TEXT, as_name TEXT, events_count INTEGER, targets TEXT, paths TEXT,
  user_agent TEXT, decision TEXT, raw TEXT);
CREATE INDEX cs_alerts_created ON cs_alerts(created_at);
CREATE VIEW v_findings_all AS
SELECT f.*, t.kind, t.name AS target, t.project, t.active,
       COALESCE(m.kev, 0) AS kev, m.epss, m.epss_pct, m.kev_added, m.kev_due, m.kev_ransomware,
       CASE
         WHEN COALESCE(m.kev, 0) = 1 THEN 1
         WHEN f.severity = 'CRITICAL' AND COALESCE(m.epss, 0) >= 0.10 THEN 1
         WHEN (f.severity = 'CRITICAL' AND f.fixed <> '')
              OR (f.severity IN ('CRITICAL', 'HIGH', 'UNKNOWN') AND COALESCE(m.epss, 0) >= 0.05) THEN 2
         WHEN f.severity IN ('CRITICAL', 'HIGH') THEN 3
         ELSE 4
       END AS priority
FROM findings f
JOIN targets t ON t.id = f.target_id
LEFT JOIN vuln_meta m ON m.vuln_id = f.vuln_id;
CREATE VIEW v_findings AS
SELECT * FROM v_findings_all WHERE resolved_at IS NULL AND active = 1;
