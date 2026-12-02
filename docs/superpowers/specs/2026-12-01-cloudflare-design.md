# Cloudflare integration — design

Date: 2026-12-01. Branch `cloudflare` (from `main` at `6bf7f52`). Research: `docs/ideas/research/cloudflare-api.md`
(endpoints, permissions, plan limits, risks; read it before this spec). Plan:
`docs/superpowers/plans/2026-12-01-cloudflare.md`.

Owner's decision (Alix, translated): "1. Free; one Cloudflare account serves several servers, so do not tie
Cloudflare to a single server. 2. Yes, do everything." So this design covers the research doc's MVP **and** its
"later" items: webhooks, the approval-gated edge block, the CVE-path escalation, and the origin bypass probe.

## 1. What the user gets

- **Administration → Cloudflare** (owner and managers): add a Cloudflare *account* connection (name, account ID,
  read-only account API token, optional write token). Sentinel verifies the token, lists the account's zones and
  shows which Sentinel sites (on any server) each zone covers. Tokens are encrypted, shown never again, and the page
  warns 30 days before a token expires.
- **Once a day** Sentinel reads each zone's DNS records, security settings, edge certificates, Security Insights
  and the account audit log. Bad settings become exposure findings on the sites they affect, naming the exact
  Cloudflare setting ("SSL/TLS → Overview → Full (strict)"). A DNS-only record that reveals the origin address of a
  proxied site is a high finding; when the origin answers TLS for the site directly, Sentinel says the edge can be
  bypassed. Audit-log changes appear on the project timeline.
- **Every 15 minutes** Sentinel reads the zone's security events and keeps them per site. The site page gets a
  card **Blocked at Cloudflare** (24 h: blocked, challenged, top paths, top IPs, top countries, by source; Free
  zones say "estimate (sampled)"). The IP page says "Cloudflare blocked this IP N times on site X". An edge event
  on a path tied to a CVE of that server marks the finding "attacked now", exactly like a CrowdSec alert does.
- **Cloudflare notifications** (DDoS, Security Insights, certificates…) can be sent to Sentinel by a webhook and
  become Sentinel events on the affected sites.
- **Block at Cloudflare**: a proposal on the IP page, approved with a fresh authenticator code, adds the IP to one
  Sentinel-owned IP list that one WAF custom rule per zone blocks. Unblock works the same way; timed blocks are
  lifted by Sentinel when they expire.

## 2. Requirements

- **R1 Accounts, not servers.** A connection is one Cloudflare account. It is global (no `server_id`). Zones map to
  Sentinel sites by host name across **all** enabled servers; one zone may cover sites of several servers and
  projects. A site maps to the zone whose name is the longest suffix of the site name (`shop.example.com` →
  `example.com`, or `shop.example.com` if that is a zone of its own).
- **R2 Tokens.** Account API tokens (`cfat_…`) are recommended; user tokens (`cfut_…`) are accepted. Read token
  permissions are exactly the research doc §2.1 list (runbook copies it). The write token is optional, separate,
  and only used by the edge block (Account Filter Lists Edit + Zone WAF Edit). Tokens are encrypted at rest
  (R11), never shown after the form that received them (the page shows `cfat_…a1b2` — prefix and last 4), never
  in logs, audit detail, events, mails, MCP answers, exceptions or pages.
- **R3 Verification** (amended by rulings F19, F20, F23). Adding a connection or a token verifies it by its
  prefix: `cfut_` (user token) → `GET /user/tokens/verify` directly; `cfat_` (account token) →
  `GET /accounts/{account_id}/tokens/verify`, falling back to `/user/tokens/verify` only when that answers 404; no
  prefix (legacy) → the account path, falling back to `/user/tokens/verify` on 404 or on 401 with Cloudflare error
  code 1000. Status must be `active`. `expires_on` is stored; a token without `expires_on` has no expiry
  (`token_expires` NULL, never warned). From 30 days before it the admin page shows a warning and one
  `cf_token_expiring` event a week is raised on every server that has a site in the account; once it has passed,
  one last "expired on" event. Account check (F20/F23): when the read token was not verified on the account path
  (a user token), adding the connection or replacing the read token also calls `GET /accounts/{account_id}`; a
  refusal reads "This token cannot see that Cloudflare account." The write token gets no account check.
- **R4 Daily round** (UTC hour 4, once per day, own thread, like `ctwatch`): per connection: verify the token,
  list zones (learn `plan`), refresh the zone→site map, then per zone: DNS records, five zone settings, certificate
  packs, GraphQL `settings` (is the grouped dataset available), then per account: Security Insights, audit logs
  since the last cursor. Then the origin probe and the retention purge.
- **R5 Findings.** Daily-round findings are rows of `exposure_findings` with `check_key` starting `cf-`, on every
  mapped site of the zone. They are owned by the Cloudflare round: the nightly exposure run never resolves them,
  "Re-check now" refuses them ("checked again by the next Cloudflare round"), the Cloudflare round resolves them
  when gone. Keys and severities: §5.
- **R6 Security events** (every 15 min, own thread): per zone, the window from the zone's cursor to now − 1 min
  (first time: last hour; at most 6 h per poll), one GraphQL query: `firewallEventsAdaptive` (all plans; up to
  1,000 rows, weighted by `sampleInterval`) and, when the zone's `settings` say it is enabled (Pro+),
  `firewallEventsAdaptiveGroups` by hour/action/source/host/country for exact counts. Raw rows go to `cf_events`,
  hourly counts to `cf_counts` (`exact` = 1 only from the grouped dataset).
- **R7 Site card** "Blocked at Cloudflare" on `/s/<slug>/site/<site>` when the site maps to a zone; 24 h totals
  (blocked / challenged / logged), top 5 paths, IPs, countries, by source; "estimate (sampled)" when any count of
  the window is not exact; "not proxied" when the site's own record is DNS-only.
- **R8 IP page**: a line per site the user may see: "Cloudflare blocked this IP N times on <site> (30 days)",
  "about N" when sampled.
- **R9 Attacked now.** `cshub.refresh_attacks` also counts `cf_events` of the last 7 days whose request matched
  an exploit pattern (`agentscan.exploit_of` on path + query at ingest; only the CVE id is kept): row
  `(server_id, cve)` with scenario `cloudflare: <site> <path>`. Escalation then works unchanged
  (`escalate.run`, priority 1 through `v_findings_all.attacked`).
- **R10 Webhooks.** `POST /hooks/cloudflare/<hook_id>`: no login, no CSRF; authenticated by the header
  `cf-webhook-auth` equal to the connection's webhook secret (Sentinel generates it, 32 bytes, shows it once,
  stores its SHA-256; compare with `hmac.compare_digest`). Body ≤ 64 KiB, JSON object, `ts` int, string fields
  capped; `account_id`, when present, must equal the connection's. Answers: 204 ok, 401 bad/missing secret, 404
  unknown hook or prefixed path, 413 too big, 400 invalid, 429 over 60 a minute per connection. Duplicate
  `(alert_correlation_id, alert_event)` is stored once. The alert becomes one `cf_alert` event on every server that
  has a mapped site named by `data.zone_name`/`zone_tag`/`target_hostname`/`hostnames`; unmapped alerts stay on the
  admin page.
- **R11 Encryption at rest** with the stdlib only (`sentinel/secretbox.py`): HMAC-SHA256 counter-mode keystream
  + encrypt-then-MAC, keys derived from `SENTINEL_SECRETS_KEY` (env, ≥ 32 characters, never in the database). No
  key → the admin page explains how to set it and refuses to store tokens. A wrong key → "cannot decrypt" on the
  connection, nothing else breaks.
- **R12 Edge block.** New table `cf_blocks` (not `actions`: actions are server-bound and delivered to probes).
  Kinds `block` / `unblock`; hours from `actions.BAN_HOURS`; network checked by `actions._network` (≤ /24 v4,
  ≤ /48 v6) and `actions.protected(settings, net, conn=conn)` (the never-block list, plus every Sentinel server
  address). Who may propose and approve: the owner, or a user who is manager on **every** server that has a site
  mapped to the account. Approval needs `auth.step_up` (fresh TOTP), refused attempts audited as
  "cloudflare action refused". Approved items are executed by the watcher's next turn with the write token: ensure
  the list `sentinel_block` (kind ip) exists, ensure each mapped zone's custom-rules entrypoint holds one rule
  `ip.src in $sentinel_block` → `block` (ref `sentinel_block`), add/remove the list item, wait for the bulk
  operation. A zone with no room (Free: 5 rules) is reported in the result, not fatal. Expired timed blocks are
  lifted by Sentinel (system `unblock`, no approval, audited). Proposals expire after `settings.action_hours`.
- **R13 Scoping.** Admin page: owner sees every connection; a non-owner manager sees and manages the connections he
  created. Site card, IP lines and MCP tool show data only for sites the user may see on servers he may see
  (`routes.exposure.allowed_sites` per server — the same rule as the site page). Account-level data (unmapped
  zones, insights without a site, webhooks without a site, audit actors) appears only on the admin page.
- **R14 Retention** (GDPR): `cf_events` (IP, country, path) ≤ 30 days; `cf_counts` 400 days; `cf_hooks` 90 days;
  resolved `cf_insights` 90 days; `cf_blocks` kept (audit trail, no visitor data beyond the IP the team chose to
  block). User agents, query strings, request bodies and audit-log actor e-mails are never stored.
- **R15 MCP**: one read-only tool `list_cloudflare(server, site?)` (shaped like `list_exposure`) → the site card
  data of every visible site of that server that sits in a connected zone (or of the one `site`); `"Not found."` for
  a site the user may not see; an empty list when nothing is connected (the MCP sweep demands a non-error answer
  for every role). No tool returns a token, a hint, the account ID or webhook data.
- **R16 AI**: `cfat_`/`cfut_` shapes are added to `ai.SECRETS` (redacted before any model call).
- **R17 No new dependency**, outbound HTTP through `httpx` with timeout, `follow_redirects=False`, body cap, an
  injectable `transport`; no test touches the network (tests use `tests/cf_fake.py`, an `httpx.MockTransport`).
- **R18 Feature switch** `SENTINEL_CLOUDFLARE` (default `on`; tests default `off` in `tests/conftest.py`). With no
  connection nothing runs and nothing is shown except the admin page's empty state.

## 3. Data model (all `CREATE TABLE IF NOT EXISTS`, no FK, UTC ISO text timestamps)

```sql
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
CREATE TABLE IF NOT EXISTS cf_certs(
  zone_id TEXT NOT NULL, pack_id TEXT NOT NULL, status TEXT, hosts TEXT, expires TEXT, seen_at TEXT,
  PRIMARY KEY(zone_id, pack_id));
CREATE TABLE IF NOT EXISTS cf_insights(
  conn_id INTEGER NOT NULL, issue_id TEXT NOT NULL, zone_id TEXT, subject TEXT, issue_type TEXT,
  severity TEXT, text TEXT, first_seen TEXT, last_seen TEXT, resolved_at TEXT, PRIMARY KEY(conn_id, issue_id));
CREATE TABLE IF NOT EXISTS cf_events(
  id INTEGER PRIMARY KEY, zone_id TEXT NOT NULL, server_id INTEGER NOT NULL DEFAULT 0, site TEXT NOT NULL,
  ts TEXT NOT NULL, action TEXT, source TEXT, ip TEXT, country TEXT, path TEXT, cve TEXT, ray TEXT,
  weight INTEGER NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS cf_events_site ON cf_events(server_id, site, ts);
CREATE INDEX IF NOT EXISTS cf_events_ip ON cf_events(ip, ts);
CREATE INDEX IF NOT EXISTS cf_events_ts ON cf_events(ts);
CREATE TABLE IF NOT EXISTS cf_counts(
  zone_id TEXT NOT NULL, server_id INTEGER NOT NULL DEFAULT 0, site TEXT NOT NULL, hour TEXT NOT NULL,
  action TEXT NOT NULL, source TEXT NOT NULL, country TEXT NOT NULL, n INTEGER NOT NULL, exact INTEGER NOT NULL,
  PRIMARY KEY(zone_id, server_id, site, hour, action, source, country));
CREATE TABLE IF NOT EXISTS cf_hooks(
  id INTEGER PRIMARY KEY, conn_id INTEGER NOT NULL, received_at TEXT NOT NULL, alert_type TEXT, alert_event TEXT,
  correlation TEXT, name TEXT, text TEXT, zone TEXT, target TEXT, mapped INTEGER NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS cf_hooks_once ON cf_hooks(conn_id, correlation, alert_event)
  WHERE correlation != '';
CREATE TABLE IF NOT EXISTS cf_blocks(
  id TEXT PRIMARY KEY, conn_id INTEGER NOT NULL, kind TEXT NOT NULL, net TEXT NOT NULL, hours INTEGER NOT NULL,
  reason TEXT, status TEXT NOT NULL, proposed_by TEXT NOT NULL, proposed_at TEXT NOT NULL,
  decided_by TEXT, decided_at TEXT, done_at TEXT, expires_at TEXT, item_id TEXT, result TEXT);
```

`server_id = 0` in `cf_events`/`cf_counts` means "host of the zone not mapped to a Sentinel site" (seen on the admin
page only). Statuses of `cf_blocks`: `proposed`, `queued`, `done`, `failed`, `expired`, `rejected`, `lifted`.

kv keys: `cf_daily_last` (UTC date), `cf_poll_last` (ISO), `cf_ev:<zone_id>` (event cursor), `cf_audit:<conn_id>`
(audit cursor).

## 4. Cloudflare endpoints called (base `https://api.cloudflare.com/client/v4`)

| Purpose | Call | Token |
|---|---|---|
| verify | `GET /accounts/{acc}/tokens/verify`, fallback `GET /user/tokens/verify` | read, write |
| zones | `GET /zones?account.id={acc}&per_page=50&page=N` | read |
| DNS | `GET /zones/{z}/dns_records?per_page=500&page=N` | read |
| settings | `GET /zones/{z}/settings/{ssl,min_tls_version,always_use_https,security_header,security_level}` | read |
| certificates | `GET /zones/{z}/ssl/certificate_packs?status=all` | read |
| insights | `GET /accounts/{acc}/security-center/insights?per_page=100&page=N` | read |
| audit log | `GET /accounts/{acc}/logs/audit?since=…&before=…&limit=200` | read |
| GraphQL | `POST /graphql` (`settings`, `firewallEventsAdaptive`, `firewallEventsAdaptiveGroups`) | read |
| lists | `GET/POST /accounts/{acc}/rules/lists`, `GET/POST/DELETE …/lists/{id}/items`, `GET …/lists/bulk_operations/{op}` | write |
| WAF rule | `GET /zones/{z}/rulesets/phases/http_request_firewall_custom/entrypoint`, `POST /zones/{z}/rulesets/{rs}/rules`, `PUT …/entrypoint` (only when absent) | write |

Pagination capped at 20 pages; one request at a time with ≥ 0.3 s between calls per process (well under 1,200 /
5 min REST and 300 / 5 min GraphQL). Body cap 5 MB, timeout 20 s.

## 5. Findings (exposure_findings, check_key, severity, title; detail names the Cloudflare setting)

| key | sev | when |
|---|---|---|
| `cf-ssl-flexible` | high | SSL mode `off` or `flexible` (origin traffic in plain HTTP) |
| `cf-ssl-full` | medium | SSL mode `full` (origin certificate not checked) |
| `cf-min-tls` | medium | minimum TLS 1.0/1.1 and no open `tls-legacy` finding on the site |
| `cf-always-https` | medium | Always Use HTTPS off |
| `cf-hsts` | low | HSTS off in Cloudflare and no HSTS header seen by the exposure check |
| `cf-security-level` | low | security level `off` / `essentially_off` |
| `cf-cert` | high / medium | an edge certificate pack covering the site not active, or expiring ≤ 14 days |
| `cf-dns-only` | low | the site's own record is DNS-only (no WAF, origin visible) |
| `cf-origin-leak` | high | a DNS-only A/AAAA record of the zone points at the origin address of a proxied site |
| `cf-origin-open` | medium | the origin address answers TLS with a valid certificate for the site (edge bypass) |
| `cf-insight-<type>` | Critical→high, Moderate→medium, Low→low | an undismissed Security Insight whose subject is the site or its zone |

The origin probe uses `exposure.tls_info(site, origin_ip)` under `exposure.LIMITER`, at most 30 sites a round, only
for proxied mapped sites whose origin is a public address.

## 6. Schedules

- Watch loop, every turn (60 s): `cloudflare.start_if_due(settings)` (daily, hour 4 UTC),
  `cfedge.start_if_due(settings)` (15 min), in `run_once`: `cfblock.run_queued(settings)` (executes approved
  blocks and expired unblocks). `sentinel sync` is not changed (the other feeds are watch-only too).
- `cshub.refresh_attacks` already runs every watch turn and now merges `cfedge.cve_hits`.

## 7. UI placement

- Admin menu: owner "System" group and the manager menu get **Cloudflare** (`/admin/cloudflare`, icon `globe`).
- `/admin/cloudflare`: connections table (name, account, zones, sites mapped, token state/expiry, last round) +
  "New connection" form (+ authenticator code). `/admin/cloudflare/{id}`: zones (plan, sampled/exact, sites
  mapped, settings summary, rule state), unmapped insights, last 10 webhook alerts (a manager: only those about his sites), webhook URL + "New webhook
  secret", write token set/remove, blocks (proposed / active / history with Approve / Reject), Delete.
- Site page: card "Blocked at Cloudflare" after the Traffic card. IP page: lines in a card "At Cloudflare" and a
  "Block at Cloudflare" form for users who may propose.
- Empty states: no key → "Set SENTINEL_SECRETS_KEY first"; no connection → how to create the token
  (runbook link); zone without mapped site → "no Sentinel site".

## 8. Security

- Every POST: CSRF + one audit line; token-changing POSTs and block approvals need a fresh authenticator code.
- Audit detail lists names and IDs only (`#3 redwood (account …a1b2)`), never a token or hint.
- Webhook endpoint: constant-time secret compare, body cap before parsing, JSON depth/size bounds, no echo of input
  in answers, no session, prefixed path (`/s/<slug>/hooks/…`) → 404.
- Cloudflare text (setting values, insight text, alert text) is stored capped and rendered escaped (Jinja
  autoescape); control characters stripped.
- Write token used only by `cfblock`; the read path never decrypts it.
- The admin page never renders `token_enc`/`write_enc`; `SELECT *` on `cf_conns` is not passed to templates.

## 9. Real client IP (task 9 of the brief)

Already handled: `deploy/nginx-proxy-realip-cloudflare.conf` (`real_ip_header CF-Connecting-IP` + Cloudflare
ranges) is installed on redwood-staging; CrowdSec reads the nginx-proxy log, so it sees visitor addresses; the probe
raises `real_ip_missing` when an access log shows Cloudflare addresses. No code change; the runbook tells a client
server to install the same file, and `docs/NEXT.md` already lists elmwood as pending.

## 10. Out of scope

Logpush/Logpull (Enterprise), Bot Management, Page Shield, rate-limiting rules, Zero Trust, editing any zone
setting from Sentinel, the hardening score (host-level, `posture.py`; Cloudflare data feeds the site's exposure
verdict instead), secret scanning in `probe/` (probe untouched), Cloudflare's CrowdSec bouncer list (never shared
with `sentinel_block`).

## 11. Open decisions taken by the planner

1. Encryption at rest: no mechanism existed (Teams links, TOTP secrets and env keys are plain) → new stdlib
   `secretbox` with a key outside the database.
2. "Manager only": owner sees all; managers see their own connections.
3. Daily work runs in the watch loop only (like CT and exposure), not in `sentinel sync`.
4. Edge blocks in their own table and executed by the watcher, not by probes.
5. Webhook secret generated by Sentinel per connection (stored as a hash), not typed by the user.
6. Findings live in `exposure_findings` (`cf-` prefix) so the site verdict, the exposure pages, mails and the MCP
   `list_exposure` tool pick them up unchanged.
