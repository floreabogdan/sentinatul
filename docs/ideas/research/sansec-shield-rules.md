# Sansec Shield rule file: what is in it and what Sentinel can take from it

Analysed 2026-11-24. File: `/home/alix/Documents/sansec rules` (JSON, 284 KB, saved 2025-11-18). It is **not** copied
into this repository (see "Licence" below).

## 1. What the file is

The rule set of **Sansec Shield**, Sansec's firewall that runs inside Magento as a module
(`sansec/magento2-module-shield`). The module is open source (MIT) and fetches this JSON from `shield.sansec.io`
every 5 minutes. Sources: <https://github.com/sansecio/magento2-module-shield>, <https://sansec.io/shield>.

- The module code is free, but syncing rules needs a **paid** Sansec key (Advanced plan or higher).
- The file is one year old. It ends at SessionReaper (2025). It does **not** have PolyShell (CVE-2026-48356, March
  2026), StyleSmuggler (CVE-2026-75650, September 2026) or the Amasty Order Attributes upload hole.

### Format

```json
{"rules": {"version": "1.0", "rules": [
  {"action": "block" | "report",
   "conditions": [ {"target": "...", "type": "...", "value": "...", "preprocess": ["..."]} ]}
]}}
```

- All conditions of a rule must match (AND). 1106 rules have one condition, 26 have two, 4 have three.
- `target`: `req.ip`, `req.uri`, `req.body`, `req.post`, `req.method`, `req.header.<name>`, `req.param.<name>`.
- `type`: `equals` (1068), `contains` (84), `network` (11, CIDR), `regex` (7).
- `preprocess` (18 conditions): `strtolower`, `urldecode`, `rawurldecode`, `decode_unicode`, `strip_non_alpha`,
  chained in order. They defeat tricks like `\u0073ourceData` or `s.o.u.r.c.e`.
- No rule has a name, an id, a CVE or a comment. The meaning below is my reading of each pattern.

### Numbers

| | block | report | total |
|---|---|---|---|
| Rules that only name an IP or a network | 152 | 908 | 1060 |
| Rules about the request itself | 60 | 16 | 76 |
| **Total** | 212 | 924 | 1136 |

## 2. The IP part (93% of the file)

- 1049 single addresses (17 are IPv6) + 11 networks. No duplicates, no private addresses.
- Spread thin: 819 different /24 networks. Biggest groups: `78.153.140.x` (12, the whole /24 is also blocked),
  `45.148.10.x` (11), `207.90.244.x` (10), `195.178.110.x` (9).
- Blocked networks: `82.202.160.0/22`, `82.202.165.0/24`, `82.202.166.0/23`, `82.202.168.0/21`, `78.153.140.0/24`.
  Report-only networks: `91.238.104.0/23`, `185.208.156.0/22` (as four /24), `185.177.72.0/24`.
- 87% are **report**, not block: Sansec itself only watches most of them.

**Value for Sentinel: low.** Attack addresses change in weeks; this list is a year old, and a fresh one needs the
paid key. One cheap use: a one-time test on redwood-staging, "how many of these addresses are in `cs_alerts`". If
almost none match, drop the idea; if many match, the list says these are long-lived Magento attackers and a tag
"known Magento attacker (Sansec 2025)" on the Threats page is worth one small table. Never auto-ban from it.

## 3. The 76 request rules, by attack

"Log" = the pattern is in the URL, method, host or user agent, so an access log shows it. "Body" = it needs the
POST body, which access logs do not have; only a module inside the application (Shield) or ModSecurity sees it.
22 rules are "Log", 3 use a request parameter (visible in the log only when sent in the URL), 51 need the body.

### Magento 2

| Attack | Pattern in the file | Sees it | What Sentinel can check from inside |
|---|---|---|---|
| **SessionReaper** CVE-2025-54236 | URL contains `addressfileupload` or `customerfileupload` after removing non-letters (= `/customer/address_file/upload`); `/rest/` + body with `sessionConfig`, `customerSession`, `customerRepository` | Log (upload URL), Body (rest) | patch level; files under `pub/media/customer_address/` (attackers left `s/e/sess_*` files with PHP inside); POST to that URL answered 200 |
| **CosmicSting** CVE-2024-34102 | `estimate-shipping-methods` + body `sourceData` (also written as `\u0073\u006F…`) | Body | patch level; was the encryption key changed after the patch (count of keys in `env.php`, number only) |
| CosmicSting follow-up: script put in CMS blocks through the API | `/rest/` + `cmsBlock/`; `cmsBlock/search?searchCriteria`; + body `<script>` | Log (URL), Body | CMS blocks with outside scripts (catalogue card M9); PUT/POST to `/rest/…/cmsBlock` from an unknown address answered 200 |
| **TrojanOrder** CVE-2022-24086 (template filter) | body `addafterfiltercallback` (after two URL-decodes) | Body | patch level; count of customer / order address fields that contain `{{` |
| Template / layout injection | body `nameinlayout` on `/cms` or `/graphql` | Body | patch level (meaning not confirmed) |
| Backdoored licence files in Tigren, Meetanshi, MGS modules (2025 supply chain) | parameter `licenseAction` = `loadlicense` / `savelicense`, any `licenseFile` parameter | Param | search `License.php` / `LicenseApi.php` of those vendors for `adminLoadLicense`; module versions against Sansec's list |
| GSocket backdoor key files | URL ends in `defunct.dat` | Log | files `defunct`, `defunct.dat`, `qfile` in `pub/`, `errors/`, web root; crontab line with `defunct-kernel` or `base64 -d\|bash`; process with a kernel-like name `[mm_percpu_wq]` owned by the web user |
| Async bulk API trick | `rest/async/bulk/V1` + body key ending in `_` | Body | not confirmed which hole |
| Order data read through GraphQL | `/graphql` POST + `getAllQuery`, `getOrderById(`, `getAllOrders` (report only) | Body | not confirmed which module |
| Path traversal in an attribute delete | parameter `delete_attribute_value` + POST with `/../` | Body | not confirmed |
| Script in a payment message | body `result[_msg]=<script` | Body | not confirmed |
| Card testing | body has test card `4111111111111111` (report only) | Body | existing scenario `redwood/magento-carding` counts payment calls instead |
| Any direct `.php` request | URL matches `^(?!index$).*\.php$` (report only) | Log | **nginx check**: does the site run any `.php` file, or only Magento's entry files |

### Magento 1 (only if an M1 / OpenMage store exists)

- `/checkout/onepage/savebilling`, `savepayment`, `/checkout/json/…` + body `%00`.
- Nine extension URLs + body `%40eval` (`@eval`): `/aheadmetrics/auth/index`, `/bssreorderproduct/list/add`,
  `/customgrid/blcg_column_renderer_index`, `/customgrid/index/index`, `/tabshome/index/ajax`,
  `/freegift/cart/gurlgift`, `/gwishlist/gwishlist/updategwishlist`, `/multidealpro/index/edit`,
  `/netgocust/gwishlist/updategwishlist`. These are the old object-injection holes in M1 extensions.

### Not Magento: useful for Laravel, WordPress and any PHP site

| Attack | Pattern | Sees it |
|---|---|---|
| PHPUnit left on the server, CVE-2017-9841 | URL `phpunit/src/Util/PHP/eval-stdin.php` | Log |
| Secrets in the web root | URL ends in `.env`; `.git/config`; `.git/HEAD` | Log |
| AndroxGh0st (steals Laravel `.env` through the debug page) | body `0x%5B%5D=androxgh0st`, `{"0x[]":"GNIX91"}` | Body |
| Laravel object injection after an `APP_KEY` leak | body `Illuminate\Broadcasting\PendingBroadcast`; body `:"%00*%00` (PHP serialised object) | Body |
| PHP-CGI argument injection, CVE-2024-4577 / CVE-2012-1823 | `auto_prepend_file=php://input` in URL or body | Log + Body |
| "Did my code run" probes | body `cHJpbnQobWQ1KDMxMzM3KSk7` (= `print(md5(31337));`), `/etc/passwd`, `wget`, `/bin/sh`, `%2500`, a zero byte | Body |
| Twig template injection | body `registerUndefinedFilterCallback("system")` | Body |
| Java attacks sent blindly | body `…commons.collections.functors.ChainedTransformer`, `com.tangosol.coherence…ShellSession` | Body |
| Blind XSS scanners | body `bxss.me`, `xss.me/t/xss.html` | Body |
| WordPress probes on a non-WordPress site | URL `wp-login.php`, `xmlrpc.php` | Log |
| Router exploit sent blindly | URL `/cgi-bin/luci/;stok=/locale` | Log |
| Scanners by user agent | `zgrab/0.`, `docs.getodin.com`, `Mozlila` (typo), `Shoprite/Security` | Log |
| DNS-over-HTTPS probes | URL `/dns-query`, content type `application/dns-message` (report) | Log |
| Site called by IP instead of name | `Host` header is a public IP (report) | Log |

## 4. What Sentinel can take from it

1. **Best: turn each attack into an inside check** (right column above). It needs no traffic and no firewall, and it
   answers the real question: "is this store open to it, or already hit". Catalogue cards M12–M15.
2. **Access-log check with the answer code.** The 22 "Log" patterns, written again by us, searched in each server's
   own access logs. An attack request answered `404` is noise; the same request answered `200` is an incident.
   Catalogue card H17.
3. **One CrowdSec scenario on redwood-staging** with the URL patterns that are not yet in
   `crowdsec/scenarios/magento-probing.yaml` (it has `app/etc/env.php`, `downloader/`, `setup/` …, but not
   `address_file/upload`, `defunct.dat`, `eval-stdin.php`, `cmsBlock`, `.git/HEAD`, `.env`). Check first which hub
   scenarios are installed (`crowdsecurity/http-sensitive-files`, `http-cve`) to avoid doubles.
4. **Report whether a store runs Shield** and whether its rules still sync (card M12).
5. **Do not** build a body-inspecting firewall in Sentinel. For body rules the choices are: the paid Shield, or
   ModSecurity where it exists (cPanel servers have it). Sentinel only reports which one is on.
6. **Keep the list alive without the paid feed:** Sansec publishes each new attack with its signs (paths, file
   names, addresses) in research posts, feed `https://sansec.io/atom.xml` (catalogue F14). Job for the local AI:
   read a new post, propose the new pattern and the new inside check as a draft; Alix approves; it ships with the
   next probe version.

## 5. Licence

The module is MIT; the **rule data** comes from a paid service and has no open licence in the file. Safe use: read
it to learn what to look for, then write our own patterns from Sansec's public research posts (each one lists its
signs). Do not copy the file or its IP list into the repository, and do not ship it inside a product.

## Sources

- <https://github.com/sansecio/magento2-module-shield> (README: licence, sync, log file, minimum version 1.0.16)
- <https://sansec.io/shield> (needs Advanced or Enterprise key; dates of PolyShell, StyleSmuggler, SessionReaper rules)
- <https://sansec.io/research/gsocket> (`defunct.dat`, `qfile`, crontab and process signs)
- <https://sansec.io/research/license-backdoor> (backdoor in `License.php` / `LicenseApi.php`)
- <https://sansec.io/research/sessionreaper> (CVE-2025-54236; upload URL and `sess_*` files)
