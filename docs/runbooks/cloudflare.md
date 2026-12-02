# Runbook: Cloudflare accounts

Who does it: the owner (Alix) or a server manager, once per Cloudflare account, and again before a token expires.
The tokens are made by someone with access to the Cloudflare account (the client, or us for Redwood's own account).
What it gives: Sentinel reads the account with a read-only token. It checks zone settings, DNS, edge certificates
and Security Insights once a day, reads what Cloudflare blocked or challenged every 15 minutes, takes Cloudflare's
alerts by webhook and, with a second, optional token, blocks an address at Cloudflare after an approval.

Sentinel changes nothing in the client's Cloudflare configuration. The only things it ever creates are its own IP
list and its own WAF rule (section 5). It never edits or deletes a rule, list or setting it did not create.

## 0. Once per Sentinel install

- `SENTINEL_SECRETS_KEY` in `.env`: at least 32 characters. It encrypts the tokens and is never stored in the
  database. Generate it with `python -c 'import secrets; print(secrets.token_hex(32))'` and keep a copy in the
  password manager. If it is lost, the stored tokens cannot be read: on each connection page paste a new read token
  (**Replace read token**) and save the write token again (**Remove**, then save). Until it is set,
  `/admin/cloudflare` says so and shows no form.
- `SENTINEL_CLOUDFLARE` (on by default): `off` stops every background Cloudflare call of the watcher (daily round,
  15-minute poll, block worker). The pages stay. What an admin does by hand still calls Cloudflare: **Connect**,
  **Read zones again**, **Replace read token** and **Save write token**. Approved blocks wait, and a timed block
  whose time is up stays live at Cloudflare until the switch is on again; the block worker then lifts it. The
  webhook URL answers 404 meanwhile, as if the hook did not exist, and stores nothing.
- `SENTINEL_BASE_URL` must be Sentinel's public address (`https://sentinel.preview.example`): the webhook URL on the
  connection page is built from it.
- After changing `.env`: `docker compose up -d app`.

## 1. Make the read token in Cloudflare

Use an **account API token** (it starts with `cfat_`). It belongs to the account, not to a person, so it keeps
working when someone leaves. A user token (`cfut_`) works too, but it dies with its user. Never the Global API Key.
Old tokens without a prefix are accepted, but Sentinel cannot recognise them in text, so it cannot hide one from the
AI model if it is ever pasted into a note: make a new `cfat_` token instead.

1. Log in to `https://dash.cloudflare.com` and pick the account. You must be Super Administrator or have "API Token
   Provisioning".
2. Go to **Manage account** > **Account API tokens** > **Create Token**, and make a custom token.
3. Name it `Sentinel read`.
4. Under **Permissions** add each line below, all **Read** (pick the scope, then the permission group, then Read):

   | Scope | Permission | Sentinel uses it for |
   |---|---|---|
   | Zone | Zone Read | the zones and their plan |
   | Zone | DNS Read | which names are proxied; DNS-only records that show the server's address |
   | Zone | Zone Settings Read | SSL mode, minimum TLS, Always Use HTTPS, HSTS, security level |
   | Zone | SSL and Certificates Read | edge certificates and their end dates |
   | Zone | Analytics Read | blocked and challenged requests (GraphQL) |
   | Account | Account Analytics Read | the same, for account-level queries |
   | Zone | Zone WAF Read | the zone's WAF rules (read only) |
   | Account | Account Security Center Insights Read | Security Insights |
   | Zone | Zone Security Center Insights Read | Security Insights of each zone |
   | Account | Account Settings Read | the audit log (who changed what) |

   Nothing else, and no Edit permission on this token.
5. **Account Resources**: this account. **Zone Resources**: all zones of this account (or only our sites' zones).
6. **Client IP Address Filtering**: Operator **Is in**, value `11.22.33.44` (Sentinel's server; add its IPv6
   address too if it has one). The token then works only from Sentinel.
7. **TTL**: end date 12 months from today. Put the date in the calendar.
8. **Continue to summary**, then **Create Token**. Copy the token: Cloudflare shows it once. Paste it only in
   Sentinel, never in a chat, ticket, commit or mail.
9. Note the **Account ID**: account home page, right column (32 hexadecimal characters).

Without Security Center Insights Read or Account Settings Read the connection still works; its page then shows
"Last error: Security Insights: no permission" (or "audit log: no permission") after each round.
Without Analytics Read the edge events stay empty and the connection shows "edge events: no Analytics Read
permission" (written to the log at most once a day). A token Cloudflare refuses for another reason (revoked,
expired) shows "edge events: <Cloudflare's reason>" instead.

## 2. Add the connection in Sentinel

1. Open `https://sentinel.preview.example/admin/cloudflare`. The owner sees every connection; a manager sees the
   connections he added.
2. Fill in **Name** (the client), **Account ID** and **Token**, type a fresh 2FA code, click **Connect**.
3. Sentinel checks the token with Cloudflare (it must be active; a user token must see that account, else "This
   token cannot see that Cloudflare account."), stores it encrypted and lists the zones. One connection per
   account: a second one is refused.
4. The connection page shows the zones (plan; security events "exact" or "estimate (sampled)"), the Sentinel sites
   under them, open Security Insights, the tokens (`cfat_…a1b2`: kind and last 4 characters, never more) and the
   last webhooks.

A site goes to the zone whose name is the longest end of the site name: `shop.example.com` goes to the zone
`shop.example.com` if there is one, else to `example.com`. Sites on several servers can share one account.

## 3. What Sentinel does with it

**Daily round**, once a day after 04:00 UTC, in the watcher. It checks the token and its end date, reads the zones,
maps the sites and writes findings on the Exposure page of each site's server. Their keys start with `cf-`:

| Key | Severity | When |
|---|---|---|
| `cf-ssl-flexible` | high | SSL mode Off or Flexible |
| `cf-ssl-full` | medium | SSL mode Full (the origin certificate is not checked) |
| `cf-min-tls` | medium | Cloudflare accepts TLS 1.0 or 1.1 |
| `cf-always-https` | medium | Always Use HTTPS is off |
| `cf-hsts` | low | no HSTS, neither at Cloudflare nor at the origin |
| `cf-security-level` | low | security level off |
| `cf-cert` | high / medium | no active edge certificate / it expires within 14 days |
| `cf-dns-only` | low | the site is not proxied (grey cloud) |
| `cf-origin-leak` | high | a DNS-only record shows the address of the site's server |
| `cf-origin-open` | medium | the server answers HTTPS for the site on its own address, around Cloudflare |
| `cf-insight-<type>` | from Cloudflare | an open Security Insight |

`cf-origin-open` is one TLS handshake from Sentinel to the server's public address, at most 30 sites per account
a day. A firewall that rejects (host unreachable), drops (timeout) or resets the connection closes the finding;
network down or no route from Sentinel says nothing about the server, so the finding stays as it is. Fix it at the
origin firewall: allow ports 80 and 443 only from Cloudflare's IP ranges. With
Authenticated Origin Pulls the server still answers the handshake, so the finding stays: dismiss it. A setting the
token cannot read (403/404) keeps its finding as it was. A fixed finding closes at the next round. **Read zones
again** on the connection page runs that account's round now (without the handshakes), at most once a minute per
connection; while the daily round runs it says "A Cloudflare round is running; try again in a minute."
The account's audit log becomes one low event per zone and round
("Cloudflare: N changes on example.com"), without the e-mail of who made them. It reads up to 5 minutes before
now (late entries come next time, never twice) and at most 600 entries a round; above that, Last error says "audit
log truncated". Above 1,000 open Security Insights the rest is not read and none is closed that round.

**Token end date**: from 30 days before it, `/admin/cloudflare` shows "expires soon" and every server with a site in
the account gets one medium event a week (`cf_token_expiring`). Once the date has passed the page says "expired" and
the servers get one last event ("expired on"). A token with no end date gets no warning.

**Edge events**, every 15 minutes: the requests Cloudflare blocked or challenged on zones with a Sentinel site (at
most the last 6 hours; a longer gap is skipped, not filled in). Each poll stops 5 minutes before now, because
Cloudflare shows events a few minutes late; the next poll starts where the last one stopped, so nothing is counted
twice. One poll reads at most 1,000 sampled rows per zone: above that the oldest of that window are missing and the
site card says "Window truncated". They show:
- on the site page, card **Blocked at Cloudflare** (last 24 hours in whole hours: counts by source and country, top
  paths, top addresses);
- on the Threats page, card **CVE exploits stopped at Cloudflare** ("attacked & vulnerable" when the server has an
  open finding of that CVE, else "probed, not vulnerable");
- on the IP page, card **At Cloudflare** (last 30 days, only the sites you may see);
- in the MCP tool `list_cloudflare` (one server, optionally one site; never the account, token, webhooks or
  insights);
- in "being attacked now": a blocked or challenged request whose path exploits a known CVE counts like a CrowdSec
  alert.

**Free plan**: Cloudflare gives only sampled events there, so the counts are marked **estimate (sampled)**. Where
Cloudflare allows the grouped query (paid plans) the hourly counts are exact. Paths and addresses are samples on
every plan.

## 4. Webhooks (Cloudflare alerts)

1. On the connection page, card **Webhook**, type a fresh 2FA code and click **Make the secret**. Sentinel shows the
   secret **once**, on that answer only, and keeps just its hash. Copy it and the URL above it
   (`https://sentinel.preview.example/hooks/cloudflare/<id>`).
2. In Cloudflare (new menu: **Manage account** > **Notifications**, at the bottom of the left menu; or
   `https://dash.cloudflare.com/<account id>/notifications`): **Notifications** > **Destinations** > **Webhooks** > **Create**. Name `Sentinel`, paste the URL
   and the secret, **Save and Test**. Cloudflare sends the secret in the `cf-webhook-auth` header. The test shows
   under **Last webhooks** as "test" and makes no event.
3. **Notifications** > **Add**, and send at least these to the `Sentinel` webhook: HTTP DDoS Attack Alert, Security
   Insights, Universal SSL alerts. Security Events Alert needs Business or Enterprise.

An alert becomes an event on the site it names (on every Sentinel site of the zone when it names only the zone).
DDoS is high; Security Insights, security events, SSL and certificates are medium; anything else and every "ended"
alert is low. An alert for no Sentinel site goes to the staff of the account's servers. E-mail addresses in alert
texts become `[e-mail]` in events.

Sentinel answers `204`; `401` for a wrong or missing secret; `413` over 64 KiB; `400` for a body that is not a
Cloudflare alert of this account; `429` over 60 deliveries a minute. Wrong secrets go to the audit log ("cloudflare
webhook refused", at most once a minute). **Make a new secret** replaces the old one at once: put the new one in
Cloudflare straight away.

## 5. Write token and blocks at Cloudflare (optional)

Needed only for **Block at Cloudflare**. Keep it apart from the read token.

1. In Cloudflare make a second token the same way (section 1), named `Sentinel write`, with only:
   - Account | **Account Filter Lists Edit**
   - Zone | **Zone WAF Edit**

   Same Client IP Address Filtering and TTL. It needs no Read permission. A user token (`cfut_`) works too.
2. On the connection page, **Edge blocking**: paste it, type a fresh 2FA code, **Save write token**.

What Sentinel creates, the first time a block runs, and nothing else:
- one IP list per account, `sentinel_block` (kind IP, description "Sentinel: approved edge blocks. Managed by
  Sentinel.");
- in every zone with a Sentinel site, one WAF custom rule: action Block, expression `ip.src in $sentinel_block`,
  description "Sentinel: approved blocks (managed by Sentinel)". It goes after the zone's own rules, so the client's
  skip and allow rules still win. A zone rule of the client's own whose expression uses `$sentinel_block` counts as
  the rule: Sentinel adds no second one.

Free plan limits: one custom list per account, 5 custom rules per zone. When the list cannot be made, the block
fails and says why (free the list, or make a list named `sentinel_block`, kind IP, yourself). When a zone has no room
for the rule, the address still goes into the list and the result says "no room for the Sentinel rule" for that
zone: the list blocks nothing there until the rule exists. Any other refusal of the rule (a token without the zone
WAF permission, say) reads "rule not added: <Cloudflare's reason>". With no site mapped to a zone of the account the
result says "no mapped zone": the list item blocks nothing until a zone has the rule.

A busy or unreachable Cloudflare (429, 5xx, no answer) or a list that is gone keeps an approved row queued: the
watcher tries again each minute, at most 10 times, then marks it failed ("gave up after 10 tries"). Lifting an
address that is no longer in the list (removed at Cloudflare by hand) is done, with "already gone at Cloudflare".

Who may block: the owner, or a manager of **every** server with a site in that account (no site mapped: the owner
only). The flow:
1. Propose on `/admin/cloudflare-blocks` (an address or range, at most a /24 or a /48; 24 hours, 7 days, 30 days or
   permanently) or on the IP page, card **Block at Cloudflare**. The never-block list of the server block applies.
2. Approve on `/admin/cloudflare-blocks` with a fresh 2FA code (the proposer may approve his own proposal).
   Proposals expire after `SENTINEL_ACTION_HOURS` (24).
3. The watcher applies it within a minute. When a timed block's time is up Sentinel lifts it, without approval.
   **Lift** by hand is a new proposal and needs approval too.

To renew the write token: **Remove**, then save the new one. Sentinel reads the write token's end date only when it
is saved.

## 6. Real visitor addresses (CF-Connecting-IP)

Behind Cloudflare the web server sees Cloudflare's addresses, not the visitor's, so CrowdSec and the access log
cannot tell attackers apart. When a server's access logs show 500 or more requests a day from Cloudflare, Sentinel
raises one medium event `real_ip_missing` ("Access log shows Cloudflare addresses, not visitors"; at most every
30 days). The fix, on that server (shared proxy: ask Alix first; paths of redwood-staging):

```sh
cp deploy/nginx-proxy-realip-cloudflare.conf /var/www/utils/nginxProxy/conf/realip.conf
docker exec proxy-nginx-proxy nginx -t && docker exec proxy-nginx-proxy nginx -s reload
```

nginx then takes the visitor's address from `CF-Connecting-IP`, only for requests that come from Cloudflare's
ranges. DNS-only visitors keep their own address.

## 7. Renew, stop, delete

- **Read token about to expire**: in Cloudflare, edit the token and move its TTL end date; then click **Read zones
  again**. Sentinel reads the new date. Or make a new token (section 1) and paste it under **Tokens** > **Replace
  read token** with a fresh 2FA code: Sentinel checks it like a new connection (active, same account) and keeps the
  zones, findings, events, blocks and webhook.
- **Stop for a while**: `SENTINEL_CLOUDFLARE=off` stops the background calls of every account (section 0).
- **Delete connection** (2FA code) removes everything Sentinel stored for the account: zones, events, counts,
  webhooks, insights, block rows. Its `cf-` findings close. It does not touch Cloudflare: **lift the blocks first**;
  Sentinel refuses the delete ("Lift its edge blocks first.") while a block is proposed, approved or live. Then in
  Cloudflare delete the webhook destination, the
  `sentinel_block` list and the Sentinel rule, and revoke both tokens.

## 8. Data kept (GDPR)

Sentinel stores, for the requests Cloudflare blocked or challenged: visitor IP address, country, host name, path,
action, Ray ID. It never stores query strings (it reads them only to spot a CVE exploit) nor an alert's raw body.
The daily round deletes what is older than:

| Data | Kept |
|---|---|
| Edge events (address, path, country) | 30 days |
| Hourly counts | 400 days |
| Webhooks | 90 days |
| Resolved Security Insights | 90 days |

The purge runs once a day from 04:00 UTC: with the daily round, or on its own when `SENTINEL_CLOUDFLARE` is off or
no connection is left.
