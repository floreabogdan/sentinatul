# Cloudflare API for Sentinel (Redwood and client accounts)

Analysed 2026-12-01. Sources: Cloudflare developer docs and API reference only (developers.cloudflare.com).
Every claim links its source. Anything not confirmed there is in section 9.

Question (Alix): should we connect Redwood's and our clients' Cloudflare accounts to Sentinel, and what can we
read from the API (statistics, attack blocks, anything else useful)?

**Short answer: yes, read-only, one scoped token per Cloudflare account. Start with config + inventory
(DNS, TLS settings, Security Insights) and a 24 h security-events summary per site. All of that works on
the Free plan. Skip logs (Logpush/Logpull), bot scores and attack scores: paid or Enterprise only.**

## 1. Access model

### API token, never the Global API Key

- The API reference calls API tokens "the preferred authorization scheme"; the Global API Key is "the
  previous authorization scheme" (<https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/>).
- A token has policies (Account / User / Zone) scoped to specific accounts or zones. "Read" = read + list.
  Optional **expiry** (TTL) and **Client IP Address Filtering**. The secret is shown once
  (<https://developers.cloudflare.com/fundamentals/api/get-started/create-token/>).
- Verify a token with `GET /user/tokens/verify` (same page).
- Two kinds of token:
  - **User token** (prefix `cfut_`): tied to a person. It dies when that person leaves.
  - **Account API token** (prefix `cfat_`): a service principal owned by the account, survives staff changes.
    Created by a Super Admin or a member with "API Token Provisioning"; it can only get a subset of the
    creator's permissions (<https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/>).
    Compatible with Account Analytics, DNS, SSL/TLS, Rulesets, Custom Lists, Managed Rules,
    Client-side security, Zone management. **Not** compatible with Page Rules and Super Bot Fight Mode
    (same page).

### How a client gives us access

| Option | How | Pros | Cons |
|---|---|---|---|
| A. Client creates an **account API token** for us (recommended) | Client: Manage Account > API Tokens, read-only template from section 1.3, IP filter = Sentinel's IP, expiry 12 months | Least privilege; survives people leaving on both sides; revocable by the client; no Redwood login in their account | Client must do 5 minutes of clicking; we must handle renewal before expiry |
| B. Redwood user is a **member** of the client account, Redwood creates a user token | Client invites a Redwood email with a read-only role; Redwood user makes a token scoped to that account | One place to manage many clients | Token tied to one Redwood person (`cfut_`); member roles are wider than a token; global rate limit (1200/5 min) is per user and shared by all clients (section 4) |
| C. Global API Key | — | — | Full access to everything that user can do. Do not use. |

For **Redwood's own** account: option A too (an account API token), not a staff member's user token.

Per-client tokens also split the rate budget: the 1200/5 min limit is "per user/account token"
(<https://developers.cloudflare.com/fundamentals/api/reference/limits/>), and the GraphQL account-based
limit is per account (<https://developers.cloudflare.com/analytics/graphql-api/account-based-rate-limiting/>).

### Read-only permission set

Names from <https://developers.cloudflare.com/fundamentals/api/reference/permissions/> (the dashboard says
"Edit", the API reference says "Write" for the same thing).

| Permission | Scope | Used for |
|---|---|---|
| Zone Read | zone | list zones, plan of each zone |
| Analytics Read (zone) / Account Analytics Read | zone / account | GraphQL: requests, security events (<https://developers.cloudflare.com/analytics/graphql-api/getting-started/authentication/api-token-auth/>) |
| DNS Read | zone | `GET /zones/{zone_id}/dns_records`, field `proxied` (<https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/list/>) |
| Zone Settings Read | zone | min TLS, Always Use HTTPS, HSTS, security level (<https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/>) |
| SSL and Certificates Read | zone | `GET /zones/{zone_id}/ssl/certificate_packs` (<https://developers.cloudflare.com/api/resources/ssl/subresources/certificate_packs/methods/list/>) |
| Zone WAF Read / Firewall Services Read | zone | WAF custom rules, managed rules, IP access rules (read) |
| Account Security Center Insights Read / Zone Security Center Insights Read | account / zone | Security Insights findings (<https://developers.cloudflare.com/security/security-insights/roles-and-permissions/>) |
| Account Settings Read | account | Audit Logs v2 (<https://developers.cloudflare.com/fundamentals/account/account-security/audit-logs/>) |
| Client-side security Read (formerly Page Shield) | zone | detected scripts (optional, phase 2) |
| Notifications Read | account | see which alerts the client has (optional) |

Do **not** ask for: Logs Read (only useful with Logpush/Logpull, section 2.4), any Edit/Write permission
(until section 3 is approved), Bot Management Read (Enterprise data).

## 2. Data available and plan limits

### 2.1 Dataset × plan

| Data | Free | Pro | Business | Enterprise | Source |
|---|---|---|---|---|---|
| HTTP traffic, sampled (`httpRequestsAdaptiveGroups`) | yes, ≥31 days | yes | yes | yes | [GraphQL limits](https://developers.cloudflare.com/analytics/graphql-api/limits/) |
| Security events, raw sampled rows (`firewallEventsAdaptive`) | yes | yes | yes | yes | [GraphQL limits](https://developers.cloudflare.com/analytics/graphql-api/limits/) |
| Security events, grouped counts (`firewallEventsAdaptiveGroups`) | **no** (error "does not have access to the path") | yes | yes | yes | [GraphQL limits](https://developers.cloudflare.com/analytics/graphql-api/limits/) |
| Security events, account-wide | no | no | no | yes | [GraphQL limits](https://developers.cloudflare.com/analytics/graphql-api/limits/) |
| Security Events dashboard | sampled logs only | full | full | full, + account level | [Security Events](https://developers.cloudflare.com/waf/analytics/security-events/) |
| Security events retention | 31 days | 31 days | 31 days | 31 days | [Security Events](https://developers.cloudflare.com/waf/analytics/security-events/) |
| Security Analytics (all traffic, incl. unmitigated) | zone | zone | zone + account | zone + account, 90 days | [Security Analytics](https://developers.cloudflare.com/waf/analytics/security-analytics/) |
| Attack score (WAF ML) | no | no | one field only | yes | [Detections](https://developers.cloudflare.com/waf/detections/) |
| Bot score 1–99 | no | no | no | Bot Management only | [Bot score](https://developers.cloudflare.com/bots/concepts/bot-score/) |
| Leaked credentials detection | yes (password leaked; on by default) | + username+password | + username+password | all | [Leaked credentials](https://developers.cloudflare.com/waf/detections/leaked-credentials/) |
| Logpush (raw logs to storage) | yes, usage billed | yes, usage billed | yes, usage billed | yes | [Logpush](https://developers.cloudflare.com/logs/logpush/), [pricing](https://developers.cloudflare.com/logs/logpush/pricing/) |
| Logpull (pull raw logs by API) | no | no | no | yes (legacy) | [Logpull](https://developers.cloudflare.com/logs/logpull/) |
| DNS records, zone settings, certificate packs | yes | yes | yes | yes | API reference pages in 1.3 |
| Security Insights | yes | yes | yes | yes | [Security Insights](https://developers.cloudflare.com/security/security-insights/) |
| Audit logs (18 months) | yes | yes | yes | yes | [Audit logs](https://developers.cloudflare.com/fundamentals/account/account-security/review-audit-logs/) |

Notes:

- "Adaptive" datasets are **sampled**; "Groups" datasets are aggregates
  (<https://developers.cloudflare.com/analytics/graphql-api/features/data-sets/>). Counts from sampled rows are
  estimates. On Free we only get sampled rows, so a Free site's "blocked 24 h" number is an estimate.
- Max query window for security events: 30 days (Enterprise 31)
  (<https://developers.cloudflare.com/waf/analytics/security-events/>).
- Per-zone limits (how far back, max window, enabled) can be asked from the GraphQL `settings` node before
  querying (<https://developers.cloudflare.com/analytics/graphql-api/features/discovery/settings/>). Sentinel
  should do that instead of hard-coding the table above.
- The old **Zone Analytics REST API** (`GET /zones/{zone_id}/analytics/dashboard`) is **sunset** and answers
  with an error; GraphQL replaces it
  (<https://developers.cloudflare.com/analytics/graphql-api/migration-guides/zone-analytics/>).
- What a security event carries (action, source/rule, client IP, country, path, user agent, ray ID) is shown
  in the tutorial <https://developers.cloudflare.com/analytics/graphql-api/tutorials/querying-firewall-events/>.

### 2.2 WAF, rules and tools (config to read)

| Feature | Free | Pro | Business | Enterprise | Source |
|---|---|---|---|---|---|
| WAF custom rules | 5 | 20 | 100 | 1000 | [Custom rules](https://developers.cloudflare.com/waf/custom-rules/) |
| Rate limiting rules | 1 (path only, 10 s) | 2 (≤1 min period) | 5 (≤10 min) | 100 | [Rate limiting](https://developers.cloudflare.com/waf/rate-limiting-rules/) |
| Free Managed Ruleset | yes | yes | yes | yes | [Managed rules](https://developers.cloudflare.com/waf/managed-rules/) |
| Cloudflare Managed Ruleset + OWASP | no | yes | yes | yes | [Managed rules](https://developers.cloudflare.com/waf/managed-rules/) |
| IP Access rules | yes (country block: Ent) | yes | yes | yes, 50,000/account | [IP Access rules](https://developers.cloudflare.com/waf/tools/ip-access-rules/) |
| Custom lists (IP lists) | 1 list | 10 | 10 | 1000; 10,000 items total (Ent 500k) | [Lists](https://developers.cloudflare.com/waf/tools/lists/) |
| Super Bot Fight Mode | no (Bot Fight Mode) | yes | yes | Bot Management | [Bot plans](https://developers.cloudflare.com/bots/plans/) |
| Client-side security: script monitoring | yes | yes | yes | yes | [Client-side security](https://developers.cloudflare.com/client-side-security/) |
| Client-side security: connections/cookies, new-script alerts | no | no | yes | yes | same |
| Client-side security: malicious script / code change detection | Advanced add-on | Advanced add-on | Advanced add-on | Advanced add-on | same |
| API Shield | mostly Enterprise add-on | | | | [API Shield plans](https://developers.cloudflare.com/api-shield/plans/) |

- Legacy **Firewall Rules** are deprecated and moved to WAF custom rules
  (<https://developers.cloudflare.com/firewall/>, <https://developers.cloudflare.com/waf/reference/legacy/firewall-rules-upgrade/>).
  Use the Rulesets API, not `/firewall/rules`.
- The old "Exposed Credentials Check" is deprecated in favour of leaked credentials detection
  (<https://developers.cloudflare.com/waf/managed-rules/>). The default scan locations include the Magento
  login, and a managed transform can add an `Exposed-Credential-Check` header to the origin request
  (<https://developers.cloudflare.com/waf/detections/leaked-credentials/>). **Value for Sentinel: medium** —
  Magento could log it; a cheap signal for credential stuffing on admin/customer login.
- Client-side security (formerly Page Shield) overlaps Sentinel's storefront script watch. The free part
  only lists scripts; the detection that matters (malicious / changed code) is a paid add-on. **Value for
  Sentinel: low** — our own watch already does more for free.
- API Shield: **Value for Sentinel: none** for Magento storefronts.

### 2.3 Settings, TLS, DNS (all plans)

- `GET /zones/{zone_id}/settings/{setting_id}` returns, among others: `min_tls_version`, `ssl`, `tls_1_3`,
  `always_use_https`, `security_header` (HSTS: enabled, max_age, include_subdomains, preload, nosniff),
  `security_level` (`off` … `high`, `under_attack`). Each value carries `editable` (plan dependent) and
  `modified_on` (<https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/>).
- Certificate packs: `GET /zones/{zone_id}/ssl/certificate_packs`, status and expiry
  (<https://developers.cloudflare.com/api/resources/ssl/subresources/certificate_packs/methods/list/>).
- DNS records: `proxied` boolean per record
  (<https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/list/>). A DNS-only
  A/AAAA/CNAME answers with the real origin IP and exposes the origin; Cloudflare also has no HTTP analytics
  for DNS-only records (<https://developers.cloudflare.com/dns/proxy-status/>).
- Under Attack mode is a last resort (JS interstitial for all visitors, skews analytics); it can be set per
  path with a configuration rule (<https://developers.cloudflare.com/fundamentals/reference/under-attack-mode/>).

**Value for Sentinel: high.** Exact config instead of guessing from outside probes, and the origin-leak
check is something Sentinel cannot do well from outside today.

### 2.4 Logs

- Logpush is available on all plans now, but billed by volume on Free/Pro/Business: 25 GB/account/month
  included per destination class, then $0.03/GB (R2) or $0.10/GB (external)
  (<https://developers.cloudflare.com/logs/logpush/pricing/>). A HTTP record is 1.5–3 kB; 1M requests/day ≈
  1.5–3 GB/day (<https://developers.cloudflare.com/logs/logpush/>). No backfill (same page).
- Dataset availability "depends on the Cloudflare products on your account"; zone datasets include
  `firewall_events` and `http_requests` (<https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/>).
- Logpull is Enterprise-only and legacy (<https://developers.cloudflare.com/logs/logpull/>).

**Value for Sentinel: skip for now.** GraphQL sampled events cover the use cases; Logpush needs a receiving
endpoint, storage and per-client billing talks.

### 2.5 Security Insights (Security Center)

- All plans. Findings include: **unproxied A/AAAA/CNAME record** ("exposes an origin that accepts web
  connections directly"), **dangling CNAME** (subdomain takeover), min TLS 1.2 not enforced, no Always Use
  HTTPS, no HSTS, managed rules not deployed or only logging, DDoS protection not enforced, **account users
  without MFA**, missing DMARC/SPF, Bot Fight Mode off, security.txt missing
  (<https://developers.cloudflare.com/security/security-insights/>). Insights may lag.
- API: `/accounts/{account_id}/security-center/insights` and `/zones/{zone_id}/security-center/insights`,
  permission "Account/Zone Security Center Insights Read"
  (<https://developers.cloudflare.com/security/security-insights/roles-and-permissions/>).

**Value for Sentinel: high, cheap.** One call per account gives a ready list for the hardening score.

### 2.6 Notifications and webhooks (push instead of poll)

| Alert | Plan | Source |
|---|---|---|
| HTTP DDoS Attack Alert | all | [Notifications](https://developers.cloudflare.com/notifications/notification-available/) |
| Security Events Alert (spike) | Business, Enterprise | same |
| Security Insights notification | all | same |
| Universal SSL alert (issuance/renewal/expiry) | all | same |
| Client-side security new script / new domain | Business+ | same |
| Traffic anomalies, bot detection | Enterprise | same |

- Webhooks: all plans; Cloudflare sends the secret in header `cf-webhook-auth`; only to a public IP on port
  80/443; sent from Cloudflare IP ranges
  (<https://developers.cloudflare.com/notifications/get-started/configure-webhooks/>, payload:
  <https://developers.cloudflare.com/notifications/reference/webhook-payload-schema/>).
- The webhook is configured **in the client's account**. Either the client sets it up, or our token needs
  Notifications Edit. **Value for Sentinel: medium** — the DDoS alert works on Free and is a real-time signal
  we cannot get by polling.

### 2.7 Audit logs

- Audit Logs v2: `GET /accounts/{account_id}/logs/audit?since=&before=`, permission Audit Logs Read or
  Account Settings Read, 18 months retention, actors user / account token / Cloudflare admin / system
  (<https://developers.cloudflare.com/fundamentals/account/account-security/audit-logs/>). v1 still works
  (<https://developers.cloudflare.com/fundamentals/account/account-security/review-audit-logs/>); the v1
  transition plan is "to be communicated".

**Value for Sentinel: medium** — "someone turned off the WAF rule / changed DNS" on a client zone.

## 3. Write actions (proposals only, approval-gated with 2FA like "block IP")

| Action | Endpoint | Permission | Plan | Source |
|---|---|---|---|---|
| Block one IP at the edge (IP Access rule) | `POST /{accounts_or_zones}/{id}/firewall/access_rules/rules`, `mode: block/challenge/…` | Account Firewall Access Rules Write (account scope) | all | [API](https://developers.cloudflare.com/api/resources/firewall/subresources/access_rules/methods/create/), [IP Access rules](https://developers.cloudflare.com/waf/tools/ip-access-rules/) |
| Add IP to a custom list used by one WAF custom rule (recommended by Cloudflare over access rules) | `POST /accounts/{account_id}/rules/lists/{list_id}/items` (async, `operation_id`, 1 pending bulk op per account) | Account Filter Lists Edit | all (Free: 1 list) | [API](https://developers.cloudflare.com/api/resources/rules/subresources/lists/subresources/items/methods/create/), [Lists](https://developers.cloudflare.com/waf/tools/lists/) |
| Under Attack mode | `PATCH /zones/{zone_id}/settings/security_level` → `under_attack` | Zone Settings Write | all | [Zone settings API](https://developers.cloudflare.com/api/resources/zones/subresources/settings/methods/get/), [Under Attack](https://developers.cloudflare.com/fundamentals/reference/under-attack-mode/) |

- Cloudflare recommends custom rules + IP lists instead of IP Access rules
  (<https://developers.cloudflare.com/waf/tools/ip-access-rules/>). Best design: one list "sentinel-block"
  per account + one custom rule `ip.src in $sentinel_block` → block. Sentinel only adds/removes list items.
  It costs 1 of the 5 Free custom rules and the only Free list.
- Lists API limits: 1,000,000 item changes and 30,000 requests per 12 h; 429 while a write is still being
  processed (<https://developers.cloudflare.com/waf/tools/lists/lists-api/>). CrowdSec-managed lists are
  limited to one bulk operation per 24 h per account (same page) — so do not share a list with a CrowdSec
  Cloudflare integration.
- Rulesets API: avoid concurrent updates of the same ruleset; update the whole ruleset in one call
  (<https://developers.cloudflare.com/ruleset-engine/rulesets-api/>).
- Edge blocks only stop traffic that comes through Cloudflare. If the origin is reachable directly
  (section 2.3), the attacker bypasses the edge; the server-side block stays needed.

Write tokens should be **separate** from the read token, so a leak of the polling token cannot change a
client's zone. **Value for Sentinel: medium, later.**

## 4. Rate limits and polling budget

- REST: 1,200 requests / 5 min per user or account token, cumulative across dashboard, key and token;
  exceeding blocks all calls for 5 min (429); 200 req/s per IP
  (<https://developers.cloudflare.com/fundamentals/api/reference/limits/>).
- GraphQL: 300 queries / 5 min per user, on top of the general limit; a zone-scoped query can cover up to
  10 zones (<https://developers.cloudflare.com/analytics/graphql-api/limits/>). The general limits page
  says "varies by query cost, max 320/5 min" (<https://developers.cloudflare.com/fundamentals/api/reference/limits/>).
- Account-based GraphQL limiting (header `X-Rate-Limit-Type: account-based`): 1 rps per account and per
  zone, Enterprise 15/10 rps; error code `budget`
  (<https://developers.cloudflare.com/analytics/graphql-api/account-based-rate-limiting/>).
- Lists and Rulesets have their own limits (section 3).

Budget example, 100 zones on one token: security events every 15 min = 10 queries (10 zones each) per
15 min ≈ 3.3 per 5 min, 1% of the GraphQL quota. Config/DNS/certs/insights once a day ≈ 5 REST calls ×
100 zones = 500/day. Polling is not the constraint; plan limits are.

## 5. Mapping to Sentinel

| Cloudflare data | Sentinel place | What it shows |
|---|---|---|
| `firewallEventsAdaptive` (sampled) / `…Groups` (Pro+) | site page (`sentinel/routes/site.py`) | blocked/challenged last 24 h, top paths, top IPs, top countries, by rule source |
| same, filtered by `clientIP` | IP profile (`sentinel/web.py` `ip_page`) | "Cloudflare blocked this IP N times on site X" next to CrowdSec alerts |
| `httpRequestsAdaptiveGroups` | site page | requests 24 h, 4xx/5xx share; baseline for "attacked right now" |
| events whose path matches a CVE path (Trivy/advisory) | priority on vulnerabilities | "CVE-… is being probed on this site now" |
| DNS records with `proxied=false` on A/AAAA/CNAME | exposure (`sentinel/exposure.py`) | origin IP leaked by a DNS-only record; plus a direct probe of the origin IP to prove CF bypass |
| zone settings (min TLS, Always HTTPS, HSTS, security level) | exposure / hardening score | config truth; the current `tls-legacy`-at-CDN finding (`exposure.check_site`) can name the exact setting |
| certificate packs | exposure / CT watch | edge cert status and expiry |
| Security Insights | hardening score | ready findings incl. dangling CNAME, users without MFA |
| audit logs v2 | project timeline | config changes on the client zone |
| DDoS / Security Events webhooks | alerts | push alert instead of polling |
| CrowdSec decisions vs edge events | IP profile, threats | "seen on server" vs "stopped at edge"; if CrowdSec sees an IP that should be behind CF, the origin is reached directly |

Real client IP: Cloudflare sends `CF-Connecting-IP` to the origin (recommended over X-Forwarded-For);
`True-Client-IP` is Enterprise only; add `Cf-Ray` to origin logs to match a server log line with an edge
event (<https://developers.cloudflare.com/fundamentals/reference/http-headers/>,
<https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/>).
CrowdSec and Magento logs must use it, or every attacker looks like a Cloudflare IP. Authenticated Origin
Pulls can make the origin accept only Cloudflare
(<https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/>).

### Risks

- **Secrets.** Tokens are client secrets. Encrypt at rest, show once, never in logs/MCP/exports, store
  expiry and warn 30 days before. Use IP filtering to Sentinel's egress IP and an expiry
  (<https://developers.cloudflare.com/fundamentals/api/get-started/create-token/>). New tokens have
  scannable prefixes `cfut_`/`cfat_` (same page) — add them to our own secret scanning.
- **Consent / contract.** Clients own the accounts. Get written consent stating read-only scope, the data
  kept and retention; the client can revoke the token any time.
- **GDPR.** Security events contain client IPs, user agents, paths: personal data. Keep aggregates long,
  raw sampled rows short (e.g. 30 days, same as Cloudflare's 31-day retention), only for security purposes;
  viewers see only their own projects (existing role model).
- **Cost.** Read-only API: no cost. Paid only if we want Logpush beyond 25 GB/month, attack/bot scores
  (Business/Enterprise), or client-side security Advanced.
- **Free-plan blind spots.** Free gives only sampled rows, no grouped security events, no attack score.
  The site page must say "estimate (sampled)" on Free zones.

## 6. Recommendation

**Worth doing.** It is the only way to see attacks that Cloudflare stops before they reach our servers,
and it closes a real gap (origin exposed by DNS-only records). It costs nothing on Free/Pro.

MVP (size: **medium**, ~1–2 weeks):

1. Admin page: add a Cloudflare connection = one read-only account API token per Cloudflare account
   (Redwood + each client), encrypted, verified with `/user/tokens/verify`; map zones to Sentinel sites
   (match by hostname).
2. Daily job: DNS records (`proxied`), zone settings, certificate packs, Security Insights → exposure
   findings and hardening score. Read `settings` node to know what each zone's plan allows.
3. Every 15–30 min: `firewallEventsAdaptive` last 24 h per site (aggregate in Sentinel; Free = sampled) →
   site page card "Blocked at Cloudflare", IP profile line.
4. Mark Free zones "sampled".

Later: webhooks (DDoS, Security Insights), CVE-path "attacked now" priority, audit logs, approval-gated
edge block via one custom list + one custom rule (separate write token).

Skip: Logpush/Logpull, Bot Management / bot score, attack score, API Shield, client-side security (our
storefront watch covers it), the Global API Key, Redwood staff as members of client accounts.

## 7. Endpoints used (all current on 2026-12-01)

| Purpose | Endpoint |
|---|---|
| verify token | `GET /user/tokens/verify` |
| zones | `GET /zones` |
| DNS | `GET /zones/{zone_id}/dns_records` |
| settings | `GET /zones/{zone_id}/settings/{setting_id}` |
| certs | `GET /zones/{zone_id}/ssl/certificate_packs` |
| insights | `GET /accounts/{account_id}/security-center/insights` |
| audit | `GET /accounts/{account_id}/logs/audit` |
| analytics | `POST /client/v4/graphql` (`firewallEventsAdaptive`, `httpRequestsAdaptiveGroups`, `settings`) |
| block (later) | `POST /accounts/{account_id}/rules/lists/{list_id}/items` |

Not to use: `/zones/{zone_id}/analytics/dashboard` (sunset), `/zones/{zone_id}/firewall/rules` (legacy
Firewall Rules, deprecated), Logpull `/logs/received` (Enterprise, legacy).

## 8. Sources

- API tokens: <https://developers.cloudflare.com/fundamentals/api/get-started/create-token/>,
  <https://developers.cloudflare.com/fundamentals/api/get-started/account-owned-tokens/>,
  <https://developers.cloudflare.com/fundamentals/api/reference/permissions/>
- Limits: <https://developers.cloudflare.com/fundamentals/api/reference/limits/>,
  <https://developers.cloudflare.com/analytics/graphql-api/limits/>,
  <https://developers.cloudflare.com/analytics/graphql-api/account-based-rate-limiting/>
- Analytics: <https://developers.cloudflare.com/analytics/graphql-api/features/data-sets/>,
  <https://developers.cloudflare.com/analytics/graphql-api/migration-guides/zone-analytics/>,
  <https://developers.cloudflare.com/waf/analytics/security-events/>,
  <https://developers.cloudflare.com/waf/analytics/security-analytics/>
- WAF: <https://developers.cloudflare.com/waf/custom-rules/>, <https://developers.cloudflare.com/waf/managed-rules/>,
  <https://developers.cloudflare.com/waf/rate-limiting-rules/>, <https://developers.cloudflare.com/waf/tools/lists/>,
  <https://developers.cloudflare.com/waf/detections/>
- Logs: <https://developers.cloudflare.com/logs/logpush/>, <https://developers.cloudflare.com/logs/logpull/>
- Security Insights, notifications, audit: see sections 2.5–2.7.

## 9. Not verified

- Exact per-plan lookback/window for the aggregated `httpRequests1hGroups` / `1dGroups` datasets: the limits
  page says they have their own per-plan limits; numbers not copied. Use the `settings` node.
- The zone-scoped variant permission for creating IP Access rules (the API page lists only "Account Firewall
  Access Rules Write").
- Exact read permission per WAF endpoint (Zone WAF Read vs Firewall Services Read vs Account Rulesets Read):
  check the API reference page of each endpoint when building.
- Whether the GraphQL `firewallEventsAdaptive` sampling rate on Free differs from paid plans (docs only say
  "sampled").
- Pricing of Pro/Business plans and of the Client-side security Advanced add-on (not on developers docs).
- Whether "Audit Logs Read" exists as a token permission: the audit-logs v2 page names it, the permissions
  table did not show it; "Account Settings Read" works per the same page.
