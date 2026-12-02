# Tools and data catalogue: what else Sentinel can collect

Written 2026-11-24 for Alix. A list of idea cards to pick from and to discuss, one card at a time, with the AI that
does the implementation. Not an approved design.

Every command, URL and "dead / paid" note below was checked on 2026-11-24. The details and the sources are in four
research files; read the right one before building a card:

- [research/magento-tools.md](research/magento-tools.md)
- [research/php-framework-tools.md](research/php-framework-tools.md) (Composer, Laravel, WordPress, Drupal, PHP)
- [research/feeds-and-js-tools.md](research/feeds-and-js-tools.md) (npm tools and every daily feed with its exact URL)
- [research/host-tools.md](research/host-tools.md)
- [research/sansec-shield-rules.md](research/sansec-shield-rules.md) (Alix's old Sansec Shield rule file, read rule
  by rule; cards M12–M15 and H17 come from it)

Where a research file says "NOT CONFIRMED", test before you rely on it.

## 0. How to use this file with an AI

Give the AI: the **rules** below + **one card** + the matching research file. Ask for a short design of that card
only (data shape, files touched, tests), then the code. One card = one small change.

### Rules to paste with every card

1. **No scanning from outside.** A tool runs on the server itself (through the probe), or it is a public feed that
   Sentinel downloads. Requests to `127.0.0.1` are allowed but a local WAF can react: keep them few.
2. **The probe never downloads or installs anything.** A tool that must be on a server is put there by hand by Alix
   (a custom setup per server is fine). The probe's **local** `config.json` lists each tool: path, expected sha256,
   on/off. The probe runs only what is listed, with **fixed arguments written in the probe source**.
3. **Never run a project's code as root.** `php bin/magento`, `php artisan`, `wp`, `n98` execute code from a project
   that may be hacked. Run them as the owner of the project files (`runuser -u <owner> --`), or inside the project's
   container (`docker exec -u <user>`), always with `timeout`, `nice`, and no terminal.
4. **Secrets never leave the server.** No `.env`, `env.php`, `auth.json`, keys, password hashes, DB dumps. For files
   that hold secrets the probe sends fixed yes/no facts only. Scanners run with their "redact" flag.
5. **Send raw tool output, parse it on Sentinel.** The data comes from servers we do not fully trust: a parser must
   never crash the import, never use a value as a path or a command, and every text shown in a page is escaped.
6. **Low load.** One tool at a time, time limit and file-count limit per tool; when a limit is reached the result
   says `truncated`.
7. **Free only.** A free account or key is acceptable and is marked **key**. Mind the licence notes: some data is
   free only while Sentinel is not sold.
8. The web app never runs commands. Feeds are fetched by a host job, like KEV and EPSS today.

Card fields: **Runs** = `probe` (on the server) or `central` (on redwood-staging, from uploaded data or a feed).
**Needs** = plain user / DB access / root. **Size** S = up to a day, M = 2–4 days, L = a week or more.

## 1. Build once: the plumbing (do these first)

**P1. Detect the kind of each project** · Runs: probe · Needs: plain user · S
- What: for every project folder say what it is, without running it.
- How: marker files. Magento: `bin/magento` + `app/etc/config.php`, and `magento/product-community-edition` or
  `mage-os/product-community-edition` in `composer.lock`. Laravel: `artisan` + `laravel/framework`. WordPress:
  `wp-config.php` + `wp-includes/version.php`. Symfony: `symfony/framework-bundle`. Drupal: `drupal/core`. Node:
  `package.json` without `composer.json`. Else "plain PHP" / "unknown".
- Sentinel gets: `projects/<id>/project.json` = kind, framework version (from the lockfile), web root, owner, is it
  a git checkout, does it run in a container.
- Done when: every project on redwood-staging and meridian has the right kind on the Inventory page.

**P2. Tool runner in the probe** · Runs: probe · M
- What: one small piece of code that runs an allowed tool for a project and puts its raw output in the bundle.
- How: table in the probe source: tool name → fixed argument list → project kinds it applies to → timeout. Rules 2,
  3 and 6 live here. Output goes to `tools/<tool>/<project>.json` (or `.txt`) plus exit code, seconds, tool version.
- Traps: a tool that prints secrets (see M4). A tool that updates itself (eComscan) breaks rule 2: Alix decides.
- Done when: `explain` lists every tool and argument; a missing tool is reported as `missing`, not as an error.

**P3. One table for "things a tool found"** · Runs: central · M
- What: today `findings` holds only CVEs in packages. Add a generic place for the rest.
- How (suggestion): `tool_runs(server_id, project, tool, tool_version, started, seconds, exit_code, state)` and
  `checks(server_id, project, tool, rule_id, severity, title, detail, path, first_seen, last_seen, resolved_at)`.
  Same life as `findings`: seen again → `last_seen`; gone → `resolved_at`. A new high check makes an event.
- One normaliser function per tool turns its raw output into rows. Pages: a "Checks" tab on the project page.
- Done when: two different tools show in the same list with one filter.

**P4. Feed fetcher** · Runs: central (host job) · S
- What: one module for every daily download.
- How: per feed: URL, parser, `ETag` / `If-Modified-Since`, a `User-Agent` with a contact address,
  `feed_state(name, fetched_at, ok, error, rows, etag)`. Keep the raw file in `data/feeds/` so it can be parsed again.
  A failed download keeps yesterday's data. Show all feeds on the Sentinel status page.
- Fix while here: EPSS file host moved (`epss.cyentia.com` → `epss.empiricalsecurity.com`); KEV has a new field
  `forensicTriage`; CVE ids now have up to 6 digits (`CVE-2026-133968`), so check every pattern that matches an id.

**P5. Version catalogue** · Runs: central · M
- What: one table that answers "what is the newest version of X, and until when is my branch supported".
- How: `product_versions(product, branch, latest, latest_date, security_until, eol, source)` filled by the feeds in
  §8. Compare with what the probe reports → checks "end of life", "N patch releases behind", "security release
  missed since <date>".
- Done when: the End of life page (roadmap) is filled for OS, PHP, MySQL/MariaDB, Redis, Node, Magento, Laravel.

**P6. Setup sheet per server** · Runs: central · S
- What: because tools are installed by hand, the Servers page shows per server which tools the probe found, their
  versions, and the copy-paste lines to install the missing ones (with the pinned sha256).

## 2. Any PHP project (Composer)

**C1. Advisories from `composer.lock`, centrally** · Runs: central · Needs: nothing on the server · S
- How: the probe already uploads `composer.lock`. Send package names to the Packagist API:
  `POST https://packagist.org/api/security-advisories/` with `packages[]=vendor/name`; daily changes with
  `?updatedSince=<unix time>`. Match `affectedVersions` against the locked version.
- Sentinel gets: advisory id, CVE, title, severity, link. Second opinion next to Trivy.
- Traps: weak for Magento itself (no core advisory after 2025-10-14) and for Magento modules (Amasty, Mageplaza
  return nothing). Good for libraries.

**C2. Abandoned and outdated packages** · Runs: central · S
- How: `GET https://repo.packagist.org/p2/<vendor>/<package>.json` for **direct** dependencies (the probe must also
  upload `composer.json` to know which are direct). Fields: newest version, date, `abandoned` (true or the
  replacement name).
- Sentinel gets: "3 abandoned packages, 12 a major version behind" per project.
- Traps: private repositories (Amasty, Hyvä) are not on Packagist: say "unknown", not "up to date".

**C3. Malicious packages** · Runs: central · S
- How: OSV `POST https://api.osv.dev/v1/querybatch` with every package + version from every lockfile (Composer, npm,
  PyPI). Ids that start with `MAL-` are known malware packages (the 2025 npm worms are in there).
- Rule: a `MAL-` hit is always P1. Trap: `querybatch` returns only ids; fetch details with `/v1/vulns/{id}`.
  Whether Trivy already reports `MAL-` ids is not confirmed: test with one known bad version.

**C4. PHP version and settings** · Runs: probe · Needs: plain user · S
- How: `php -r 'echo json_encode(ini_get_all(null,false));'` reduced to a fixed key list: `expose_php`,
  `display_errors`, `allow_url_include`, `allow_url_fopen`, `disable_functions`, `open_basedir`,
  `session.cookie_secure`, `session.cookie_httponly`. Version support from `https://www.php.net/releases/states.php`.
- Trap: on cPanel the command-line PHP and the website's PHP often differ. Get the per-site version from cPanel
  (card H1) and say which PHP was measured.

**C5. `composer audit` on the server (only where C1 is not enough)** · Runs: probe · S
- How: `composer audit --locked --format=json --no-interaction --no-plugins -d <project>`. Read the JSON, not the
  exit code (it changed between Composer versions). Old servers may have Composer 1 (no `audit`).

## 3. Magento / Mage-OS

Three facts change the plan (details in the research file):

1. **eComscan without a key gives no JSON.** Sansec's own guide says "You need a paid eComscan license to use
   `--format`"; a free run only shows whether malware was found, with the details hidden. Alix remembers a JSON
   file: test it once on a staging store (card M8) before planning around it.
2. **Since 2026 Adobe ships monthly "isolated" security patches** that are not new version numbers. The version
   alone no longer tells if a store is patched. Adobe's new `vendor/bin/patch-status` answers it in JSON (card M2).
3. **Adobe's bulletin page and RSS answer 403 to scripts.** The meridian scraper
   (`meridian/elmwood-admin/app/Services/MagentoSecurityBulletinScraper.php`) targets that page; for Sentinel take the
   same data from Adobe's docs repository on GitHub (card M1).

**M1. Version, patch level and end of support** · Runs: central · Needs: nothing new · S
- How: installed version from `composer.lock`. Official list of versions, dates and end-of-support from
  `https://raw.githubusercontent.com/AdobeDocs/commerce-operations.en/main/help/_includes/templated/release/core-releases.md`
  (Markdown with HTML tables). New-version trigger: `https://github.com/magento/magento2/tags.atom`. Mage-OS:
  `https://repo.mage-os.org/p2/mage-os/product-community-edition.json` + `https://github.com/mage-os/mageos-magento2/releases.atom`.
- Sentinel gets: "2.4.7-p3, 7 security patches behind, support ends on …"; for 2.2.2 the count of known CVEs from
  OSV (`POST https://api.osv.dev/v1/query`, ecosystem `Packagist`, package `magento/community-edition`: 296 today).
- Traps: the Markdown layout can change (keep the raw file, alert when the parser finds zero rows).
  `endoflife.date` has `magento` but no Mage-OS, and its "latest" ignores `-pN`.

**M2. Monthly security patches really applied** · Runs: probe · Needs: plain user · S
- How: when `vendor/bin/patch-status` exists: `php vendor/bin/patch-status --root=<store> --format=json`.
- Sentinel gets: `applied_patches[]`, `missing_patches[]`, and per CVE `PROTECTED / VULNERABLE / UNKNOWN`.
- Traps: exists only on stores that already applied one monthly patch; needs PHP 8.1+; fetches a patch registry from
  the network; may write under `var/`. Works on Mage-OS: not confirmed.

**M3. Modules with known holes** · Runs: central · S
- How: daily download of
  `https://raw.githubusercontent.com/sansecio/magevulndb/master/magento2-vulnerable-extensions.csv`
  (columns `Name,Fixed in,Relevant URI,Reference,Update URL`; `Name` is `Vendor_Module`). Match against the module
  list from M4a.
- Traps: licence: free "to assess their own stores", **not** inside a commercial product: fine while Sentinel is
  internal. Rows starting with `_` have no usable version.

**M4a. Module list without running Magento** · Runs: probe · Needs: plain user · S
- How: read `app/etc/config.php` (module name → on/off; no secrets in this file) and, for the version, each module's
  `composer.json` (`vendor/*/*/composer.json`, `app/code/*/*/composer.json`) or `etc/module.xml`.
- Sentinel gets: `Vendor_Module`, version, enabled, where it lives (`vendor` or `app/code`). Feeds M3 and M9.

**M4b. Inventory with n98-magerun2** · Runs: probe (P2) · Needs: site user + working DB · M
- How: `php n98-magerun2.phar --root-dir=<store> <command> --format=json` for: `sys:info`, `dev:module:list`,
  `admin:user:list`, `sys:cron:list`, `sys:setup:compare-versions`, `integration:list`, and
  `config:store:get <path>` for a fixed list of paths (M5).
- PHAR per Magento version: 2.1/2.2 → 3.2.0 (PHP 7.0+, fewer commands have `--format`); 2.3 → 5.2.0; 2.4.4 →
  7.5.0; 2.4.5–2.4.7 → 8.x; 2.4.8+ and Mage-OS → 9.x+ (v10 needs PHP 8.2).
- Traps: **never** run `db:info` or `config:env:show` (they print the DB password) or `admin:user:list --columns`
  with hash columns. Without n98 the built-in commands give text only: `bin/magento deploy:mode:show`,
  `maintenance:status`, `module:status`, `info:adminuri`, `setup:db:status`, `config:show <path>`.

**M5. Admin and config safety facts** · Runs: probe · Needs: as M4b · S
- Facts (yes/no or a number, never a secret): deploy mode is production; admin path is not the default; two-factor
  module enabled (`Magento_TwoFactorAuth`); `admin/security/use_form_key`; `admin/security/session_lifetime`;
  `admin/security/password_lifetime`; `admin/captcha/enable`; `web/secure/use_in_adminhtml`;
  `dev/debug/template_hints_storefront`; `admin/security/admin_account_sharing`.
- Events from the diff between two runs: **new admin user**, admin user re-enabled, new integration, admin path
  changed, maintenance flag left on.

**M6. Tampered core or vendor files: Corediff** · Runs: probe (P2) · Needs: plain user · M
- How: binary from Sansec (open source, AGPL, 14 MB), `corediff --suspect <store>`. No JSON: parse text.
- Sentinel side: the first run is the **baseline** (local patches look like "unknown lines"); alert only on lines
  that are new since the baseline.
- Traps: downloads its hash database on first run; names Magento 1 and 2 only.

**M7. Tampered Composer packages** · Runs: probe (P2) · Needs: plain user, PHP 8.1+ · S
- How: `php composer-integrity.phar --json --skip-match` in the project root (Sansec, MIT, 1 MB).
- Sentinel gets: per package `verdict` match / mismatch.
- Traps: it sends hashes of package names, versions and file contents to `api.sansec.io` (no file content): Alix
  decides if that is acceptable per client. Packages changed by `composer-patches` show as mismatch (baseline).

**M8. eComscan** · Runs: probe (P2) · test first · S
- Test (5 minutes, one staging store): `ecomscan --format=json --skip-dashboard <store>` without a key. If it gives
  JSON: write the normaliser (`check_results[].detections[]` with `class` malware / vulnerability, `source`,
  `confidence`). If not: keep only "malware: yes/no" from the text, and think about one paid key for the stores
  that matter most (one key = one store).
- Traps: it updates itself on each run (rule 2), reports to Sansec's dashboard unless `--skip-dashboard`, takes
  5–30 minutes and 400–500 MB of memory, reads the DB password from `env.php` to scan the database.

**M9. Skimmer places in the database** (own check, no tool) · Runs: probe · Needs: DB access · M
- What: card skimmers usually sit in the database, where file scanners do not look.
- How: fixed read-only queries on `core_config_data` paths `design/head/includes`, `design/footer/absolute_footer`
  and on CMS blocks/pages: does the value contain `<script`, `eval(`, `atob(`, `fromCharCode`. The probe extracts
  **only** the external domains of `src=` and a sha256 of the value.
- Sentinel gets: per store the list of external script domains; an event when a new domain appears. The AI can say
  if a domain looks like a known tool (analytics, chat) or not.
- Traps: how to query without exposing the DB password (n98 `db:query` with fixed SQL; check it exists in 3.2.0).

**M10. Module updates and vendor notices** · Runs: central · M
- Sources that work: Mage-OS and Packagist metadata (C2); Hyvä security changelogs
  (`https://docs.hyva.io/hyva-themes/upgrading/security-changelog.html`, also `/hyva-checkout/…`, HTML); Amasty
  "recommended versions" page (`https://amasty.com/blog/security-updates-available-for-amasty-extensions/`, HTML,
  needs a browser user agent, product names not module names → a hand-made name map).
- Reuse from meridian: `ModuleChangelogScraper.php`, `ModuleMetadataDiscoveryService.php` already know these sites.
- No usable page: Mageplaza, Mirasvit, Aheadworks (magevulndb covers their known holes). `repo.magento.com` needs keys.

**M11. Magento news for the AI** · Runs: central · S
- `https://sansec.io/atom.xml` (new attacks on Magento) and `https://mage-os.org/rss.xml`: titles matched against the
  inventory, two sentences from the local AI ("this is about module X, which project Y runs").

**M12. Does the store run Sansec Shield, and is it alive** · Runs: probe · Needs: plain user · S
- What: Shield is Sansec's firewall module. The code is free, the rules need a paid key. Sentinel only reports it.
- How: `sansec/magento2-module-shield` in `composer.lock` (version; below 1.0.16 does not apply all rules);
  `Sansec_Shield` on in `app/etc/config.php`; in `var/log/sansec_shield.log` the time of the last
  `Finished synchronization` line and the number of blocked requests per day.
- Sentinel gets: "Shield on, rules synced 3 minutes ago, 41 blocks today" or "Shield installed, rules frozen since
  …" (known cause: the crontab runs cron groups one by one and misses the `sansec` group).

**M13. Is the store open to the known attack families** · Runs: central · S
- What: one small table kept by hand in the repo: attack family → CVE → fixed in which patch → signs on disk.
  Start with SessionReaper (CVE-2025-54236), CosmicSting (CVE-2024-34102), TrojanOrder (CVE-2022-24086), PolyShell
  (CVE-2026-48356), StyleSmuggler (CVE-2026-75650).
- How: compare with the patch level from M1 / M2. One extra fact from the probe: the **number** of encryption keys
  in `env.php` (a store patched for CosmicSting without a key change is still open).
- Sentinel gets: a row per store, "SessionReaper: patched / open / unknown", in words a client understands.

**M14. Leftovers of known attacks on disk** (own check) · Runs: probe · Needs: plain user · S
- Signs (file names and fixed strings only, list kept in the probe source):
  - `defunct`, `defunct.dat`, `qfile` in the web root, `pub/`, `errors/` (GSocket backdoor); a crontab line with
    `defunct-kernel` or `base64 -d|bash`; a process with a kernel-like name in brackets owned by the web user.
  - any file under `pub/media/customer_address/` or `pub/media/customer/` that contains `<?php`, and files named
    `sess_*` there (SessionReaper).
  - `License.php` / `LicenseApi.php` in Tigren, Meetanshi, MGS modules containing `adminLoadLicense` (2025 backdoor).
  - `vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php` present while the web root is the project root.
- Sentinel gets: path + which sign. Any hit is P1 and makes an event.

**M15. nginx runs only Magento's own PHP entry files** (own check) · Runs: central, from the H13 upload · S
- What: Magento's sample config runs only `index`, `get`, `static`, `errors/report`, `errors/404`, `errors/503`,
  `health_check`. A site with a wide `location ~ \.php$` runs any uploaded file, so every upload hole becomes a
  webshell.
- How: in the uploaded `nginx -T`, per Magento vhost, read the PHP `location` pattern.
- Sentinel gets: "runs any .php file: yes / no" per site. Cheap, and it removes a whole class of attacks.

## 4. Laravel

There is **no** free scanner like Sansec's for Laravel. Enlightn, the one that existed, is archived (last release
2024, no JSON output, Laravel 11 at most). So Laravel = cards C1–C3 + the three below + the malware cards in §7.

**L1. Inventory through artisan** · Runs: probe (P2) · Needs: project owner · S
- How: `php artisan about --json` (Laravel 9.21+: version, environment, debug mode, cache and queue drivers),
  `php artisan route:list --json`, `php artisan schedule:list --json` (12.29+), `php artisan db:show --json` (9.24+).
- Sentinel gets: environment and debug facts; routes whose path starts with `telescope`, `horizon`, `_debugbar`,
  `_ignition`, `log-viewer`, `pulse` and their middleware (open or behind auth).
- Traps: guard each command by version; `migrate:status`, `config:show`, `env` have no JSON.

**L2. Misconfiguration facts read from files** (own check) · Runs: probe · Needs: read access to the project · S
- Facts: `APP_ENV` is not `production`; `APP_DEBUG=true`; `APP_KEY` empty (yes/no only); the web root is the
  project root instead of `public/` (so `.env` is inside the web root); `laravel/telescope`,
  `fruitcake/laravel-debugbar` (old name `barryvdh/laravel-debugbar`), `opcodesio/log-viewer` in the non-dev part of
  `composer.lock`; `facade/ignition` below 2.5.2 (CVE-2021-3129, remote code execution); size of `storage/logs`;
  `storage` or `bootstrap/cache` writable by everyone.
- Output: `{app_env, app_debug, app_key_empty, dev_tools_in_prod[], env_in_webroot, logs_bytes, world_writable[]}`.

**L3. Version support** · Runs: central · S
- `https://endoflife.date/api/v1/products/laravel` (Laravel has no official machine-readable feed);
  new releases from `https://github.com/laravel/framework/releases.atom`.

## 5. WordPress, Drupal, Symfony

**W1. WordPress inventory and integrity with WP-CLI** · Runs: probe (P2) · Needs: site user · S
- How (always add `--path=<dir> --skip-plugins --skip-themes`): `wp core verify-checksums --format=json`,
  `wp plugin verify-checksums --all --strict --format=json`, `wp core check-update --format=json`,
  `wp plugin list --format=json --fields=name,status,version,update,update_version,auto_update,wporg_status,wporg_last_updated`,
  `wp theme list --format=json`, `wp user list --role=administrator --format=json --fields=ID,user_login,user_registered`.
- Sentinel gets: changed core/plugin files (a strong hack signal), plugins closed on wordpress.org, new admin users.

**W2. WordPress vulnerability data** · Runs: central · S
- Wordfence Intelligence feed: `GET https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner`, header
  `Authorization: Bearer <key>` (**key**, free account; 1 request per 30 minutes; the full feed is 123 MB, use
  `scanner`). Fallback without key: `https://www.wpvulnerability.net/plugin/<slug>/`.
- Skip: WPScan API (non-commercial only), Wordfence CLI (free version ended 2026-10-14).

**W3. Drupal** · Runs: central · S
- `https://updates.drupal.org/release-history/<project>/current` (XML, marks releases "Insecure"). `composer audit`
  replaces `drush pm:security`, which is gone after Drush 11.

**W4. Symfony** · Runs: central · S
- `https://symfony.com/releases.json` and `https://symfony.com/releases/<x.y>.json` (end of maintenance, end of life).

## 6. npm / JavaScript

**N1. Advisories and malware for every lockfile** · Runs: central · S
- Same call as C3 (OSV `querybatch`), ecosystem `npm`. Covers `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`.
- Never use `npm audit --offline`: it returns an empty "all clear" without any error.

**N2. Outdated and deprecated packages** · Runs: central · S
- How: `https://registry.npmjs.org/<pkg>` → `dist-tags.latest`, `time`, and the `deprecated` text of the installed
  version. Only for direct dependencies (the probe uploads `package.json` too).

**N3. Old JavaScript libraries in web roots** · Runs: probe + central · M
- What: jQuery 1.x, old Bootstrap, old TinyMCE copied into `pub/static`, `public/js`, themes. No lockfile lists them.
- How: the probe sends, for `*.js` files with a library-like name under web roots: path, size, sha1 and the first
  300 bytes (the banner comment has the version). Sentinel matches them with the Retire.js rule file
  `jsrepository-v4.json` (URL in the research file).
- Traps: keep the file list short (budget); Magento's `pub/static` has thousands of files, sample one theme.

**N4. Lockfile hygiene** (own check) · Runs: central · S
- Packages that resolve to a git URL, plain `http://`, or a host that is not the npm registry; entries without
  `integrity`. These are how a changed package gets in.

**N5. Node itself** · Runs: probe + central · S
- `node -v` and running Node processes (`pm2 jlist` where pm2 exists); support dates from
  `https://raw.githubusercontent.com/nodejs/Release/main/schedule.json`.

**N6. osv-scanner as a second engine** · Runs: central · maybe · S
- One 58 MB binary on redwood-staging, reads all JS lockfiles and `composer.lock`, real offline mode. Only if the API
  calls in C3/N1 become too many.

## 7. Host: tools and own checks

### Works as a plain user

**H1. cPanel inventory through UAPI** · Runs: probe · S
- How: `uapi --output=json <Module> <function>`: `SSL installed_hosts`, `SSL get_autossl_problems`,
  `ModSecurity has_modsecurity_installed`, `ModSecurity list_domains`, `LangPHP php_get_vhost_versions`,
  `TwoFactorAuth get_user_configuration`, `Tokens list`, `EmailAuth validate_current_spfs` / `validate_current_dkims`
  / `validate_current_dmarcs`, `ResourceUsage get_usages`.
- Why: on fernhill and maplewood this is the widest view a plain user has: PHP version per site, certificates,
  is the WAF on, is two-factor on for the cPanel account, API tokens, mail records, resource limits.
- Traps: no cron and no SSH-key module: use `crontab -l` and read `authorized_keys`.

**H2. Is the deployed code still what was deployed** · Runs: probe · S
- How: in each project that is a git checkout: `git -C <dir> status --porcelain`, `git -C <dir> rev-parse HEAD`,
  `git -C <dir> log -1 --format=%cI`. Ignore the known writable folders (`var`, `generated`, `pub/media`,
  `pub/static`, `storage`, `node_modules`).
- Sentinel gets: changed or new **code** files on a production server = the strongest cheap sign of a break-in, and
  "commit deployed" per project for free.

**H3. Webshell scan with YARA-X** · Runs: probe (P2) · M
- How: compile the rules once on Sentinel (`yr compile -o rules.yarc <rules>`; YARA Forge set), copy the compiled
  file to the server by hand, then
  `yr scan --compiled-rules --output-format ndjson --recursive --cpu-limit 30 --threads 1 --skip-larger 2097152 --timeout 600 rules.yarc <web root>`.
- Sentinel gets: path + rule name per hit. Run nightly, and only on files changed since the last run when possible.
- Traps: rule files in plain text contain webshell strings and get flagged by Imunify: ship only the compiled file.
  Expect false positives: needs the "accept" feature from the roadmap.

**H4. Files that should not be in a web root** (own check) · Runs: probe · S
- PHP files in upload folders (`pub/media`, `wp-content/uploads`, `storage/app/public`); `.git`, `.env`, `*.sql`,
  `*.sql.gz`, `*.bak`, `*.zip` backups, `phpinfo.php`, `adminer.php`, old `phpMyAdmin` folders; files changed in the
  last 24 hours outside writable folders. Path, size, time only.

**H5. Signs of a foothold** (own check) · Runs: probe · M
- Processes whose program file was deleted or lives in `/tmp`, `/dev/shm`, `/var/tmp`; processes started by the web
  user that are not PHP or the web server; outgoing connections of web-user processes; crontab lines with `curl`,
  `wget`, `base64`, `/tmp/`; new lines in `authorized_keys`; changed `.bashrc` / `.profile`; systemd user units;
  `/etc/ld.so.preload` exists.
- Sentinel gets: a diff against the last run → events. This is what finds a miner or a reverse shell.

**H6. Ways up to root** (own check, replaces LinPEAS) · Runs: probe · S
- `find / -xdev -perm /6000 -type f`, world-writable folders without the sticky bit, `getcap -r /`, cron files and
  systemd units writable by the current user, `sudo -n -l`. Upload path + mode + owner; alert on **new** entries.
- Do not use LinPEAS or nuclei: they are attack tools and security products flag them.

**H7. Mail abuse and disk** (own check) · Runs: probe · S
- Mail queue length (`exim -bpc` or `postqueue -p | tail -1`): a jump means a hacked site is sending spam.
  Disk and inode use; age of the newest file in the backup folder named in the local config.

**H8. SSH and TLS quality** · Runs: probe · maybe · S
- `ssh-audit -j -p <port> 127.0.0.1` (needs Python 3.10+, so not birch). `testssl.sh --ip 127.0.0.1 --jsonfile …`
  is slow and its many handshakes can wake a local WAF: weekly at most, test on staging first.

**H9. Ubuntu Pro state on birch** · Runs: probe · S
- `pro status --format json`: does the 16.04 server still get security updates (ESM). Licence to check: the free
  tier is described as personal use, up to 5 machines.

### Needs root

**H10. Imunify findings on cPanel servers** · Runs: probe · S
- `imunify360-agent malware malicious list --limit 500 --json` (also `imunify-antivirus …`). The scanner already
  runs there; Sentinel only reads its list. Whether a plain cPanel user can read its own list: not confirmed, test
  on fernhill_staging.

**H11. Patch and restart state** · Runs: probe · S
- `needrestart -b` (kernel pending, services using old libraries), `debsums -c` / `rpm -Va` (package files changed
  on disk: another tamper signal), `dnf updateinfo list --security`, state of unattended upgrades.

**H12. Malware scan with maldet** · Runs: probe (P2) · on root servers without Imunify · M
- `maldet -r <web root> 2` (files changed in 2 days), then `maldet --json-report list`. Has CPU and IO limits.

**H13. Web server config review** · Runs: probe + central · M
- Upload `nginx -T` / `apachectl -S` and run **gixy-ng** on Sentinel (`gixy -f json`): alias traversal, missing
  dot-file rules, header problems. Trap: the dump can contain secrets (basic-auth lines, proxy tokens): redact a
  fixed list of directives on the server before upload.

**H14. Database and cache exposure** (own check) · Runs: probe · S
- MySQL: accounts without password or with host `%`, `bind-address`. Redis: `CONFIG GET requirepass`,
  `protected-mode`, `bind`. Elasticsearch/OpenSearch: is security on. Only yes/no facts.

**H15. Docker facts** · Runs: probe · S
- From `docker inspect` (own check): privileged containers, the Docker socket mounted inside a container, host
  network, ports published on `0.0.0.0`, containers running as root, images older than N months.
  `docker-bench-security` (`-l` gives JSON) once a week for the daemon itself.

**H16. Secrets left in project folders** · Runs: central on redwood-staging first · S
- `trivy fs --scanners secret,misconfig --format json <path>` (Trivy is already there). On other servers later with
  gitleaks (`gitleaks dir <path> --report-format json --redact`). Never trufflehog without `--no-verification`: by
  default it logs in to third-party services with the keys it finds.

### Access logs

**H17. Known attack requests in the access logs, with the answer** · Runs: probe · Needs: read access to the logs · M
- What: count requests that only an attacker sends, and look at what the server answered. Answered `404` or `403`
  = noise. Answered `200` = the hole is open or the backdoor file exists.
- How: a fixed pattern list in the probe source (URL, method, user agent only; access logs have no request body).
  First list, written by us from Sansec's public posts: POST `/customer/address_file/upload`, `defunct.dat`,
  `qfile`, `phpunit/src/Util/PHP/eval-stdin.php`, `/.env`, `/.git/HEAD`, `/.git/config`,
  `/rest/…/cmsBlock` with PUT or POST, `auto_prepend_file`, `wp-login.php` and `xmlrpc.php` on a non-WordPress
  site, any `.php` under `pub/media/`. Read only what was added since the last run (remember the file offset).
- Sentinel gets: per pattern: count, number of different addresses, top 5 addresses, counts per answer class
  (2xx / 3xx / 4xx / 5xx), first and last time. No full log lines.
- Traps: a `200` can be a custom "not found" page: also send the answer size. Logs behind a proxy show the proxy's
  address. On cPanel the user's logs are in `~/access-logs/`.
- Also on redwood-staging: the same URLs as one CrowdSec scenario next to `crowdsec/scenarios/magento-probing.yaml`.

## 8. Daily feeds (central, through P4)

Exact URLs, limits and field names are in [research/feeds-and-js-tools.md](research/feeds-and-js-tools.md).

| ID | Feed | Gives | Notes |
|---|---|---|---|
| F1 | endoflife.date API v1 (`/api/v1/products/full`, one 3 MB file) | end-of-life and latest version for 489 products: OS, PHP, MySQL, MariaDB, Redis, nginx, Node, Magento, Laravel, Symfony, WordPress, Drupal | API changed to v1; `varnish` is now `vinyl-cache`; no Mage-OS |
| F2 | php.net, nodejs.org, symfony.com, WordPress, Drupal, Packagist, npm registry | exact latest patch version per branch | official, small, no key |
| F3 | GitHub `releases.atom` / `tags.atom` per project | newest release of anything on GitHub (Magento, Mage-OS, Laravel, n98, tools we install) | Atom feeds do not use the API quota (the API allows only 60 calls/hour without a token) |
| F4 | Metasploit `modules_metadata_base.json`, Nuclei `cves.json`, Exploit-DB `files_exploits.csv` | "a public exploit exists" flag per CVE | store ids only (Exploit-DB is GPL) |
| F5 | CISA Vulnrichment | exploitation none / poc / active, automatable, impact, for CVEs not in KEV | one JSON file per CVE on GitHub |
| F6 | OSV API + bulk files | advisories and `MAL-` malware ids for npm, Packagist, PyPI, distros | no key, no stated limit |
| F7 | NVD API 2.0 | CVSS vector, CWE, links for the vulnerability page | **key** (free): 50 calls / 30 s instead of 5 |
| F8 | magevulndb, AdobeDocs release file, Mage-OS repo, Hyvä changelogs | Magento cards M1, M3, M10 | — |
| F9 | Wordfence Intelligence | WordPress card W2 | **key** |
| F10 | Docker registry `HEAD` on a tag | "a newer image exists for this tag" | `HEAD` does not use the pull quota |
| F11 | AlmaLinux errata JSON, Debian tracker JSON, Ubuntu USN `notices.json` | "why is there no fix yet" text | Trivy already uses the data; Ubuntu `cves.json` fails often |
| F12 | cPanel `TIERS.json` + EasyApache spec files on GitHub | current cPanel and `ea-*` versions (not covered by AlmaLinux advisories) | custom parsing |
| F13 | Shodan InternetDB, crt.sh / Cert Spotter | what a third party already saw on our IPs and domains; no request goes to our servers | crt.sh is unstable: retry |
| F14 | Sansec `atom.xml`, Mage-OS blog RSS, Drupal security RSS | news for the AI to match with the inventory | titles only |

Maybe later: ENISA EUVD, VulnCheck KEV (**key**), CVE List V5 hourly delta, Shadowserver (free, but only for IP
ranges we can prove we own).

## 9. What these give the local AI

The model still only writes; code does the matching.

- **One project summary** from all cards: "Magento 2.4.7-p3, 7 security patches behind, 2 modules with known holes,
  a new admin user since Tuesday, 14 code files changed outside git".
- **Tool output in plain words**: explain one Corediff / YARA / WP checksum hit and say what to look at first.
- **Is this script domain normal?** for M9; **is this cron line normal?** for H5.
- **Fix prompt** per project built from the checks (exact module, fixed version, command).
- **News vs inventory** from F14.

## 10. Order I would build in

| Step | Cards | Why this order |
|---|---|---|
| 1. Central only, nothing changes on servers | P4, P5, F1–F8, C1, C2, C3, N1, N2, M1, M13, M3 (with M4a) | all from lockfiles already uploaded; fastest gain |
| 2. Probe reads more files, runs nothing new | P1, M4a, M12, M14, L2, H2, H4, H5, H6, H7, H17, C4, N4 | plain user, no tool to install |
| 3. Generic checks table and tool runner | P3, P2, P6 | needed by everything below |
| 4. Framework tools | M2, M4b, M5, L1, W1, H1 | run as the project owner |
| 5. Tamper and malware | M6, M7, H3, H10 or H12, M9, N3 | need baselines and the "accept" feature |
| 6. Root extras | H11, H13 (+ M15), H14, H15, H16 | on meridian, birch, juniper |

## 11. Not worth it (checked, with the reason)

| Tool | Reason |
|---|---|
| Enlightn, `local-php-security-checker`, `symfony check:security`, `psecio/iniscan` | archived or dead; `composer audit` replaced them |
| Wordfence CLI | free version ended 2026-10-14 |
| mwscan, php-malware-finder, rkhunter | no updates for years |
| WPScan API, Patchstack | paid for company use |
| Semgrep rules, magevulndb inside a **paid** product | licence forbids offering them as a service |
| ClamAV | about 3 GB of memory recommended; no JSON results |
| LinPEAS, lse.sh, nuclei, linux-exploit-suggester on servers | attack tools; flagged by security products |
| trufflehog | AGPL, and it tests found keys against live services by default |
| Wazuh, Falco, Tetragon, osquery daemon, Velociraptor | a second heavy agent |
| GreyNoise community, AbuseIPDB | 50 lookups a week / 1000 a day; only useful if Sentinel reads access logs |
| Adobe `helpx` bulletin page and RSS | 403 for scripts |
| Sansec Shield's IP list (from the old rule file) | a year old, 87% "report only", a fresh list needs the paid key; test once against `cs_alerts`, then decide |
| A firewall in Sentinel that reads request bodies | that is Shield's or ModSecurity's job; Sentinel reports which one is on |
| Static code checks (PHPCS Magento2, Psalm taint, Larastan) on servers | belong in CI on the repository |

## 12. Five short tests before planning

1. eComscan without a key and with `--format=json` on one staging store (M8).
2. `uapi --output=json SSL installed_hosts` and `imunify360-agent malware malicious list --json` as the plain user
   on fernhill_staging (H1, H10).
3. Ten local requests for `/.env` on fernhill_staging: does Imunify or ModSecurity block `127.0.0.1` (rule 1).
4. `php vendor/bin/patch-status --format=json` on one patched Magento store and one Mage-OS store (M2).
5. One lockfile with a known `MAL-` package through Trivy and through OSV (C3).
