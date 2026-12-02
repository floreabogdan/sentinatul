# PHP framework tools for Sentinel (Laravel, WordPress, Symfony, Drupal, plain PHP)

Research date: 2026-11-24. Only primary sources (official docs, source code, live API calls). "NOT CONFIRMED" = I could not prove it from a primary source today.
Short answer to the owner: there is **no free, maintained "Sansec-style" scanner for Laravel**. The closest one (Enlightn) is archived. The good news: `composer audit --locked --format=json` covers CVEs + abandoned + malware packages for **every** Composer project, and Sentinel can do the same centrally from an uploaded `composer.lock` with the Packagist API. The rest is a small set of local checks the probe can do itself.

## A. Composer level (all PHP frameworks)
### composer audit
- What it finds: known security advisories, abandoned packages, packages flagged as malware (filter lists), for all locked packages.
- Free? limits / licence: free, MIT. No key.
- Maintained: yes. Composer 2.11.3 released 2026-11-24.
- Where it runs: on the server via probe (needs `composer` binary). Same result can be built centrally from the uploaded `composer.lock` (see Packagist API).
- Privilege needed: plain user who can read `composer.json` + `composer.lock`. Root works but warns (`COMPOSER_ALLOW_SUPERUSER=1`).
- Command or URL for machine-readable output: `composer audit --locked --format=json --no-interaction --no-plugins -d /path/to/project` (add `--no-dev`, `--abandoned=report`).
- Output shape: top keys `advisories` (package -> list with `advisoryId`, `cve`, `title`, `link`, `affectedVersions`, `severity`, `reportedAt`), `abandoned` (package -> replacement or null), `filter` (malware entries), `ignored-advisories`, `unreachable-repositories`.
- Gotchas: needs network (calls the Packagist API). Without `--locked` it reads `vendor/` and fails if nothing is installed. Command exists since Composer 2.4.0 (2022-08); `--abandoned` since 2.8.0; `--direct` since 2.11.0. Exit codes changed: 2.8.4-2.9 used 1/2/3, since 2.10.0 only 0 or 1, so read the JSON, not the exit code. JSON goes to stdout only since 2.10.2. Project config can hide results (`policy`/`audit.ignore`, `COMPOSER_POLICY=0`). Was `--locked` already in 2.4.0: NOT CONFIRMED.
- Source: https://getcomposer.org/doc/03-cli.md#audit , https://github.com/composer/composer/blob/main/CHANGELOG.md
### composer outdated / check-platform-reqs / licenses / validate
- What it finds: packages with newer versions (and abandoned flag), PHP version/extension mismatches, licences, broken or out-of-sync `composer.json`/`composer.lock`.
- Free? limits / licence: free, MIT.
- Maintained: yes (same as above).
- Where it runs: on the server via probe. `outdated` can also be computed centrally from the lockfile + Packagist metadata.
- Privilege needed: plain user.
- Command or URL for machine-readable output: `composer outdated --locked --direct --format=json` (`--major-only`, `--minor-only`, `--patch-only`, `--no-dev`); `composer check-platform-reqs --lock --format=json`; `composer licenses --locked --format=json`; `composer validate --no-check-publish` (text only).
- Output shape: outdated: `locked[]`/`installed[]` with `name`, `version`, `latest`, `latest-status`, `abandoned` (exact key list NOT CONFIRMED, not run here); platform reqs: one row per `php`/`ext-*` with status.
- Gotchas: `check-platform-reqs` uses `--lock`, **not** `--locked`. `validate` has **no JSON output**. `outdated` needs network. `check-platform-reqs` checks the PHP CLI, which on cPanel is often not the PHP version the website uses.
- Source: https://getcomposer.org/doc/03-cli.md
### Packagist security advisories API
- What it finds: all advisories for a list of Composer packages (same data `composer audit` uses; merges GitHub advisories and FriendsOfPHP).
- Free? limits / licence: free, no key. No numeric rate limit published. Rules: send a `User-Agent` with `mailto=...`, max 10 parallel requests, do not run at XX:00 or midnight, use HTTP/2.
- Maintained: yes (live answer today; newest laravel/framework advisory dated 2026-11-13).
- Where it runs: centrally on Sentinel from uploaded lockfiles (best option when the server has no `composer` binary).
- Privilege needed: none.
- Command or URL for machine-readable output: `POST https://packagist.org/api/security-advisories/` with form fields `packages[]=vendor/name` (GET query also works); daily delta: `GET https://packagist.org/api/security-advisories/?updatedSince=<unix ts>`.
- Output shape: `advisories.<package>[]` with `advisoryId`, `packageName`, `title`, `link`, `cve`, `affectedVersions` (Composer constraint), `severity`, `reportedAt`, `sources[]`.
- Gotchas: Sentinel must match `affectedVersions` against the locked version itself (Composer constraint syntax with `|` and `,`). Unknown packages are silently left out; private/paid packages (Magento marketplace, Amasty...) are not covered. Max packages per call: NOT CONFIRMED (not documented). Tested today: POST with 3 packages works.
- Source: https://packagist.org/apidoc#list-security-advisories
### Packagist package metadata (p2) - abandoned + latest version
- What it finds: latest tagged version, release date, `abandoned` flag (true or name of replacement), required PHP.
- Free? limits / licence: free, no key, static files (same etiquette, 20 parallel allowed).
- Maintained: yes.
- Where it runs: centrally on Sentinel.
- Privilege needed: none.
- Command or URL for machine-readable output: `GET https://repo.packagist.org/p2/<vendor>/<package>.json` (send `If-Modified-Since`).
- Output shape: `packages.<name>[]` with `version`, `time`, `abandoned`, `require`, `license`.
- Gotchas: format is "minified" (`"minified":"composer/2.0"`): only the first version entry is complete, later ones are diffs. Only tagged releases (`~dev.json` for branches).
- Source: https://packagist.org/apidoc#get-package-data
### Other advisory databases: FriendsOfPHP, GitHub Advisory DB, OSV.dev
- What it finds: PHP package advisories as raw data (YAML per CVE / OSV JSON). Useful as a second source or offline mirror.
- Free? limits / licence: FriendsOfPHP: Unlicense (public domain). GitHub Advisory DB: free, licence text NOT CONFIRMED (not read today). OSV.dev API: free, no key.
- Maintained: all three had commits on 2026-11-24.
- Where it runs: centrally on Sentinel.
- Privilege needed: none.
- Command or URL for machine-readable output: `https://github.com/FriendsOfPHP/security-advisories` (git clone/zip); `https://github.com/github/advisory-database` (OSV files); `POST https://api.osv.dev/v1/query` with `{"package":{"name":"facade/ignition","ecosystem":"Packagist"},"version":"2.5.1"}`.
- Output shape: FriendsOfPHP: `title`, `link`, `cve`, `branches.<b>.versions`, `reference`. OSV: `vulns[]` with `id`, `aliases` (CVE), `summary`, `affected`.
- Gotchas: OSV lets you send package + exact version and returns only matching advisories, so no constraint parser is needed. OSV has **no WordPress plugin ecosystem** (ecosystem list checked today). GitHub REST API without token is limited to 60 requests/hour (hit during this research).
- Source: https://github.com/FriendsOfPHP/security-advisories , https://github.com/github/advisory-database , https://google.github.io/osv.dev/api/
### Old lockfile checkers: local-php-security-checker, symfony check:security, enlightn/security-checker, roave/security-advisories
- What it finds: advisories for `composer.lock` (FriendsOfPHP data). Roave is different: a Composer "conflict" package that blocks installing vulnerable versions.
- Free? limits / licence: all free. local-php-security-checker AGPL-3.0; symfony-cli AGPL-3.0; enlightn/security-checker MIT; Roave MIT.
- Maintained: local-php-security-checker **archived** (last push 2024-08-02), README says "Use `composer audit` instead". enlightn/security-checker last release v2.0.0 (2023-12-10), its phar download host is dead. symfony-cli active (v5.23.0, 2026-11-24) and still ships the command, built on the archived library. Roave active (updated daily).
- Where it runs: on the server via probe.
- Privilege needed: plain user.
- Command or URL for machine-readable output: `symfony check:security --dir=/path --format=json --no-dev`; `local-php-security-checker --path=/path --format=json`.
- Output shape: NOT CONFIRMED (not run).
- Gotchas: nothing here that `composer audit` does not do better. Roave cannot report anything: it needs `composer require --dev roave/security-advisories:dev-latest` inside the customer project (a code change).
- Source: https://github.com/fabpot/local-php-security-checker , https://github.com/symfony-cli/symfony-cli/blob/main/commands/local_check_security.go , https://github.com/enlightn/security-checker , https://github.com/Roave/SecurityAdvisories

## B. Laravel
### Enlightn (enlightn/enlightn)
- What it finds: 66 free checks (21 security, plus performance/reliability): debug mode, app key, cookie/session flags, CSRF, mass assignment, file permissions, vulnerable dependencies. Pro version had 131 checks.
- Free? limits / licence: open source part LGPL-3.0-or-later. Pro was paid.
- Maintained: **NO. GitHub repo archived**, last release v2.10.0 (2024-04-05), marked `abandoned` on Packagist, website `www.laravel-enlightn.com` does not resolve in DNS today.
- Where it runs: inside the Laravel app (`composer require enlightn/enlightn`), so it changes the customer project.
- Privilege needed: the app user.
- Command or URL for machine-readable output: none. `php artisan enlightn --ci` prints text. There is **no `--json` option**; `--report` uploads the result to the (dead) Enlightn web service.
- Output shape: text only.
- Gotchas: supports Laravel 9-11 only (1.x: Laravel 6-9). Laravel 11 lost security support on 2026-03-12, so it cannot be installed on any supported Laravel.
- Source: https://github.com/enlightn/enlightn , https://repo.packagist.org/p2/enlightn/enlightn.json
### Built-in artisan commands (inventory)
- What it finds: Laravel/PHP version, environment, debug flag, cache state, drivers, routes, scheduled jobs, failed queue jobs, DB info.
- Free? limits / licence: part of Laravel (MIT).
- Maintained: yes (v13.43.0, 2026-11-17).
- Where it runs: on the server via probe.
- Privilege needed: the app user (must read `.env`, write `storage/`). Do not run as root: it can create root-owned cache/log files.
- Command or URL for machine-readable output: `php artisan about --json` (Laravel >= 9.21); `php artisan route:list --json` (>= 6); `php artisan schedule:list --json` (>= 12.29, also on the 11.x branch); `php artisan db:show --json` (>= 9.24); `php artisan queue:failed --json` (**13.x only**).
- Output shape: about: sections `environment` (`application_name`, `laravel_version`, `php_version`, `composer_version`, `environment`, `debug_mode`, `url`, `maintenance_mode`), `cache`, `drivers` (key names NOT CONFIRMED, not run here).
- Gotchas: **no JSON** for `migrate:status` (use `--pending`, exit code since 11.8), `config:show` (>= 10.17) and `env` in any version. Every artisan call boots the app and runs customer code: use a timeout. `route:list --json` can be large and shows internal URLs.
- Source: https://laravel.com/docs/13.x/configuration , https://github.com/laravel/framework (command signatures checked per branch 8.x-13.x)
### Laravel misconfiguration signals (probe reads files, sends only yes/no flags, never values)
- What it finds, with source:
  - `APP_DEBUG=true` in production: docs say it "should always be `false`", else it can expose config values. https://laravel.com/docs/13.x/deployment#debug-mode
  - `APP_ENV` not `production`: Telescope, Horizon and Pulse dashboards are open only in `local`; Telescope docs: otherwise it "will be publicly available". https://laravel.com/docs/13.x/telescope
  - `APP_KEY` empty (send only `empty: true/false`). https://laravel.com/docs/13.x/encryption
  - `facade/ignition` in `composer.lock` below 2.5.2 (or 2.4.2 / 1.16.14) = CVE-2021-3129 RCE; found automatically by `composer audit`. https://github.com/FriendsOfPHP/security-advisories/blob/master/facade/ignition/CVE-2021-3129.yaml
  - `laravel/telescope`, `fruitcake/laravel-debugbar` (old name `barryvdh/laravel-debugbar`), `opcodesio/log-viewer` in the non-dev part of `composer.lock`. Debugbar README: "Do not use Debugbar on publicly accessible websites". Log Viewer is closed in `production` by default. https://github.com/fruitcake/laravel-debugbar , https://log-viewer.opcodes.io/docs/3.x/configuration/access-to-log-viewer
  - Web root is the project root instead of `public/` (a `.env` file inside the web root): docs warn this "will expose many sensitive configuration files". https://laravel.com/docs/13.x/deployment
  - Size of `storage/logs` and of table `telescope_entries` (docs: prune daily). World-writable `storage` / `bootstrap/cache` (docs only say they must be writable; "777 is bad" is general practice, no Laravel doc line: NOT CONFIRMED).
- Free? limits / licence: own code.
- Maintained: n/a.
- Where it runs: on the server via probe (plain file reads + `stat`).
- Privilege needed: read access to the project (`.env` is often mode 600 of the app user).
- Command or URL for machine-readable output: own probe code; no ready tool.
- Output shape: suggestion `{app_env, app_debug, app_key_empty, dev_tools_in_prod[], env_in_webroot, logs_bytes, world_writable[]}`.
- Gotchas: with `php artisan config:cache` the live values come from `bootstrap/cache/config.php`, not `.env`. Finding the real web root needs the vhost config (root only) or a guess.
- Source: links above.
### Semgrep Community Edition / Opengrep (static code rules)
- What it finds: risky code patterns (SQL injection, unserialize, eval, weak crypto...). Rule folders exist for `php/lang`, `php/laravel`, `php/symfony`, `php/doctrine`, `php/wordpress-plugins`.
- Free? limits / licence: engines free, LGPL-2.1 (Semgrep CE and Opengrep). **Rules are the trap**: `semgrep/semgrep-rules` uses "Semgrep Rules License v1.0": "only for your own internal business purposes... does not allow you to distribute the rules, or to make them available to others as a service".
- Maintained: Semgrep v1.186.0 (2026-11-18); Opengrep 2.0.0 (2026-11-13). `opengrep/opengrep-rules` is **archived** (2025-11-28).
- Where it runs: on the server via probe (heavy), or better on the agency's own copy of the code (CI).
- Privilege needed: plain user with read access.
- Command or URL for machine-readable output: `semgrep scan --config <rules dir> --json <path>`; Opengrep: JSON/SARIF output per README, exact flags NOT CONFIRMED.
- Output shape: `results[]` with `check_id`, `path`, `start.line`, `extra.message`, `extra.severity` (NOT CONFIRMED, not run).
- Gotchas: needs a binary install per server; many false positives; finds code smells, not "this site is hacked". Using Semgrep rules in a dashboard for customers may break the rules licence: ask or write own rules.
- Source: https://github.com/semgrep/semgrep-rules , https://semgrep.dev/legal/rules-license , https://github.com/opengrep/opengrep
### Psalm taint analysis / Larastan
- What it finds: Psalm follows user input (`$_GET`...) to dangerous sinks (SQL, HTML, shell). Larastan/PHPStan find type bugs, **not** security issues.
- Free? limits / licence: free (MIT, NOT CONFIRMED today).
- Maintained: Psalm 7.17.0 (2026-11-23); Larastan 3.15.0 (2026-11-11).
- Where it runs: developer machine / CI. Not a server tool.
- Privilege needed: plain user; needs dev dependencies installed.
- Command or URL for machine-readable output: `vendor/bin/psalm --taint-analysis --report=results.sarif` (JSON report has a `taint_trace` field).
- Output shape: SARIF / JSON list of issues with file, line, type, trace.
- Gotchas: needs project setup (`psalm.xml`, plugins for Laravel) and lots of memory. Not for a cron probe.
- Source: https://psalm.dev/docs/security_analysis/ , https://github.com/larastan/larastan
### Release + end-of-life feeds (Laravel, Symfony, others)
- What it finds: latest version per branch and the dates when bug fixes / security fixes end.
- Free? limits / licence: free, no key.
- Maintained: yes (all had today's data).
- Where it runs: centrally on Sentinel, once a day.
- Privilege needed: none.
- Command or URL for machine-readable output: `https://endoflife.date/api/v1/products/laravel/` (also `symfony`, `drupal`, `wordpress`, `magento`, `php`, `composer`; old style `https://endoflife.date/api/laravel.json`); `https://symfony.com/releases.json` and `https://symfony.com/releases/6.4.json`; `https://github.com/laravel/framework/releases.atom`; `https://github.com/laravel/framework/security/advisories` (HTML).
- Output shape: endoflife v1: `result.releases[]` with `name`, `releaseDate`, `isEoas`, `eoasFrom`, `isEol`, `eolFrom`, `isMaintained`, `latest.name`. Symfony: `supported_versions`, `security_maintained_versions`, per version `latest_patch_version`, `eom`, `eol`, `is_eoled`.
- Gotchas: Laravel has **no official JSON**, only the docs table (https://laravel.com/docs/13.x/releases): Laravel <= 11 is out of security support, 12 gets security fixes until 2027-02-24, 13 until 2028-03-17. endoflife.date is a community project; it matched the official table today. Laravel advisories also arrive through the Packagist API (31 for `laravel/framework`).
- Source: https://endoflife.date/docs/api/v1/ , https://symfony.com/releases.json , https://laravel.com/docs/13.x/releases

## C. WordPress
### WP-CLI
- What it finds: core/plugin/theme versions and available updates, modified core or plugin files (checksums), admin users, config constants, closed plugins.
- Free? limits / licence: free, MIT (NOT CONFIRMED today).
- Maintained: latest release 2.12.0 (2025-05-07); repo release feed updated 2026-07-23.
- Where it runs: on the server via probe (needs `wp` phar and PHP CLI).
- Privilege needed: the site's own user. Handbook: running as root "is extremely dangerous" because plugin code then runs as root. The `--allow-root` flag text: NOT CONFIRMED in the page read today.
- Command or URL for machine-readable output: `wp core verify-checksums --format=json`; `wp plugin verify-checksums --all --format=json`; `wp core check-update --format=json`; `wp plugin list --format=json --fields=name,status,version,update,update_version,auto_update,wporg_status,wporg_last_updated`; `wp theme list --format=json`; `wp user list --role=administrator --format=json --fields=ID,user_login,user_registered`; `wp config get WP_DEBUG`. Add `--path=<dir> --skip-plugins --skip-themes` to every call.
- Output shape: plugin list: `name`, `status`, `version`, `update`, `update_version`, `auto_update`, `wporg_status`, `wporg_last_updated`. Checksums: one row per changed file.
- Gotchas: `--skip-plugins --skip-themes` stops plugin/theme code from loading, but `wp-config.php` and core still run. Checksums need network (wordpress.org) and only cover plugins hosted there; premium plugins give no result. Never upload `wp config list` output: it contains `DB_PASSWORD`, `AUTH_KEY` and the other salts. `user_email` is personal data: leave it out.
- Source: https://github.com/wp-cli/checksum-command , https://github.com/wp-cli/extension-command , https://github.com/wp-cli/handbook/blob/main/guides/common-issues.md
### wordpress.org APIs
- What it finds: latest core version and outdated branches, plugin latest version, last update date, closed/removed plugins, official file checksums.
- Free? limits / licence: free, no key. Rate limits: NOT CONFIRMED (none published in what I read).
- Maintained: yes (live today; core 7.1.5).
- Where it runs: centrally on Sentinel.
- Privilege needed: none.
- Command or URL for machine-readable output: `https://api.wordpress.org/core/version-check/1.7/`; `https://api.wordpress.org/core/stable-check/1.0/`; `https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=<slug>`; `https://api.wordpress.org/core/checksums/1.0/?version=<v>&locale=en_US`; `https://downloads.wordpress.org/plugin-checksums/<slug>/<version>.json`.
- Output shape: plugin info: `version`, `last_updated`, `requires`, `tested`, `requires_php`. Closed plugin: HTTP 404 with `{"error":"closed","closed":true,"closed_date":"2020-03-02","reason":"guideline-violation"}`. Unknown: `{"error":"Plugin not found."}`. stable-check: version -> `latest|outdated|insecure`.
- Gotchas: a closed plugin and a premium plugin both return 404; read the `error` field to tell them apart. With curl use `-g` (square brackets in the URL).
- Source: https://codex.wordpress.org/WordPress.org_API (official but old page, NOT CONFIRMED today; all URLs tested live)
### Wordfence Intelligence vulnerability feed
- What it finds: all known vulnerabilities for WordPress core, plugins and themes (33,000+).
- Free? limits / licence: free for personal and commercial use, but **needs a free wordfence.com account + API key** since 2026-03-09. Default limit: 1 request per 30 minutes. Attribution text + link required by the licence shown in each record.
- Maintained: yes.
- Where it runs: centrally on Sentinel, one download per day, match locally by slug + version.
- Privilege needed: none.
- Command or URL for machine-readable output: `GET https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner` (small) or `.../production` (full, about 123 MB), header `Authorization: Bearer <key>`.
- Output shape: per record `id`, `title`, `software[]` (`type`, `slug`, `affected_versions`, `patched`, `patched_versions`, `remediation`), `cve`, `cvss`, `informational`, `references`, `published`, `updated`.
- Gotchas: the old **v2 URL without key is gone** (tested: HTTP 410). No per-plugin query: it is always the whole file. Read the terms before showing the data to customers.
- Source: https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ , https://www.wordfence.com/blog/2026/02/important-notice-preserving-free-access-while-evolving-the-wordfence-intelligence-vulnerability-api/
### WPVulnerability.net API
- What it finds: vulnerabilities per plugin slug, theme slug or core version; also per version of PHP, Apache, nginx, MariaDB, MySQL, Redis.
- Free? limits / licence: "100% open and free", no key. "Please consider using it reasonably"; big users are asked to donate. Data licence and hard rate limit: NOT CONFIRMED.
- Maintained: yes (API news post 2026-11-23).
- Where it runs: centrally on Sentinel (cache answers; server sends `cache-control: max-age=3600`).
- Privilege needed: none.
- Command or URL for machine-readable output: `https://www.wpvulnerability.net/plugin/<slug>/`, `/theme/<slug>/`, `/core/<version>/`, `/php/<version>/`, `/apache/<version>/`, `/nginx/<version>/`.
- Output shape: `error`, `updated`, `data.vulnerability[]` with `uuid`, `name`, `operator` (`min_version`, `max_version`, `max_operator`, `unfixed`, `closed`), `source[]` (`id`, `name`, `link`, `date`), `impact`.
- Gotchas: community project run by few people (availability risk). One call per plugin: with many sites, cache per slug. Good fallback if no Wordfence key.
- Source: https://www.wpvulnerability.com/ , https://docs.wpvulnerability.com/
### WPScan API and Patchstack API
- What it finds: WordPress vulnerability data per plugin/theme/core.
- Free? limits / licence: WPScan: free only for **non-commercial** use, 25 API calls per day; "Companies using our data to create their own services... must use an Enterprise account" (paid). Patchstack Threat Intelligence API: needs a `PSKey`; a free plan: NOT CONFIRMED.
- Maintained: yes (both commercial products).
- Where it runs: centrally.
- Privilege needed: API token.
- Command or URL for machine-readable output: WPScan: token in `Authorization` header (endpoint paths NOT CONFIRMED today). Patchstack: NOT CONFIRMED.
- Output shape: NOT CONFIRMED.
- Gotchas: an agency dashboard is commercial use, so WPScan free tier is not allowed and 25 calls/day is too small anyway.
- Source: https://wpscan.com/api/ , https://wpscan.com/pricing/ , https://docs.patchstack.com/api-solutions/threat-intelligence-api/api-properties/
### Wordfence CLI
- What it finds: PHP malware by signatures (`malware-scan`), vulnerable WordPress software (`vuln-scan`), DB scan.
- Free? limits / licence: code is GPLv3 but it needs a Wordfence licence key. **Dead for us**: README says no new Free or Premium licences, and "The Free version of WF-CLI will reach end-of-life on October 14th, 2026. Existing Free licenses will cease to be valid on that date".
- Maintained: last release v5.0.6 (2026-09-14); product is being closed.
- Where it runs: on the server (Python >= 3.8).
- Privilege needed: any user.
- Command or URL for machine-readable output: `wordfence malware-scan --output-format csv --output-path out.csv /var/www` (formats: human, csv, tsv, null-delimited, line-delimited; **no JSON**).
- Output shape: `filename`, `signature_id`, `signature_name`, `signature_description`, `matched_text`.
- Gotchas: cannot get a licence any more. Do not plan on it.
- Source: https://github.com/wordfence/wordfence-cli (README, docs/FAQs.md)
### Linux Malware Detect (LMD) + ClamAV + php-malware-finder
- What it finds: web shells, PHP backdoors, known malware files (hashes, HEX patterns, YARA rules).
- Free? limits / licence: LMD GPLv2. ClamAV free (licence NOT CONFIRMED today). php-malware-finder: licence NOT CONFIRMED.
- Maintained: LMD v2.0.1 (2026-04-29). ClamAV 1.5.5 (2026-11-18). php-malware-finder: `jvoisin` repo **archived 2024-02-11**, `nbs-system` repo last commit 2022-02-22.
- Where it runs: on the server.
- Privilege needed: LMD install needs root; non-root users can scan only if root sets `scan_user_access=1`. `clamscan` runs as any user if the package is installed (install needs root).
- Command or URL for machine-readable output: `maldet -a /home/?/public_html` then `maldet --json-report latest` (or `--format json -e <SCANID>`); `clamscan -r --infected --no-summary <dir>` (text lines `path: Name FOUND`; exit 0 clean, 1 found, 2 error).
- Output shape: LMD JSON fields NOT CONFIRMED (not run). ClamAV: text only.
- Gotchas: neither works for a plain cPanel user without help from root. ClamAV alone is weak on PHP malware; LMD ships extra ClamAV signatures. Scans are heavy: run at night with `nice`. A JSON output for clamscan: NOT CONFIRMED.
- Source: https://github.com/rfxn/linux-malware-detect , https://github.com/Cisco-Talos/clamav , https://github.com/jvoisin/php-malware-finder
### ImunifyAV (free version)
- What it finds: PHP/web malware in hosting accounts.
- Free? limits / licence: ImunifyAV free, ImunifyAV+ (cleanup) paid with licence key; the exact free/paid split: NOT CONFIRMED from the page read. Closed source.
- Maintained: yes (docs list Ubuntu 26.04, Debian 13, AlmaLinux 10).
- Where it runs: on the server, as a root-installed service (cPanel, Plesk, DirectAdmin or stand-alone).
- Privilege needed: root.
- Command or URL for machine-readable output: `imunify-antivirus malware ... --json`: exact command NOT CONFIRMED.
- Output shape: NOT CONFIRMED.
- Gotchas: installs a vendor agent that talks to CloudLinux; not possible for a plain cPanel user. If the host already runs it, the probe could only read its results as root.
- Source: https://docs.imunify360.com/imunifyav/

## D. Drupal + PHP itself
### drush pm:security
- What it finds: Drupal packages in `composer.lock` with security updates (data: `drupal-composer/drupal-security-advisories`).
- Free? limits / licence: free.
- Maintained: **removed**. The command file exists in Drush 11.x only; it is not in the 12.x or 13.x source tree and the docs page returns 404. Latest Drush is 13.8.1 (2026-11-10).
- Where it runs: on the server (Drush 11 or older only).
- Privilege needed: plain user.
- Command or URL for machine-readable output: `drush pm:security --format=json` (Drush <= 11). Replacement: `composer audit --locked --format=json`.
- Output shape: rows with `name`, `version` (other fields NOT CONFIRMED).
- Gotchas: do not build on it. Packagist already has Drupal advisories (112 for `drupal/core` today).
- Source: https://github.com/drush-ops/drush/blob/11.x/src/Commands/pm/SecurityUpdateCommands.php , https://github.com/drush-ops/drush/tree/13.x/src/Commands/pm
### Drupal official feeds
- What it finds: supported branches, all releases with "Security update" / "Insecure" tags and security coverage; security advisories (SA-CORE, SA-CONTRIB).
- Free? limits / licence: free, no key. Limits NOT CONFIRMED.
- Maintained: yes (newest advisory SA-CORE-2026-018).
- Where it runs: centrally on Sentinel.
- Privilege needed: none.
- Command or URL for machine-readable output: `https://updates.drupal.org/release-history/<project>/current` (XML; `drupal` = core); `https://www.drupal.org/api-d7/node.json?type=sa&status=1&sort=created&direction=DESC`; RSS `https://www.drupal.org/security/rss.xml` and `https://www.drupal.org/security/contrib/rss.xml`; `https://raw.githubusercontent.com/drupal-composer/drupal-security-advisories/9.x/composer.json`.
- Output shape: XML `supported_branches`, `project_status`, `releases/release` (`version`, `date`, `terms` with `Release type` = `Security update|Insecure`, `security covered="1"`). SA JSON: `title`, `field_sa_criticality`, `field_sa_cve`, `field_affected_versions`, `url`.
- Gotchas: a release tagged `Insecure` is the simplest signal ("this exact version is known bad"). The feed is XML, not JSON. Drupal 7 modules use `8.x-1.`-style branch names.
- Source: https://updates.drupal.org/release-history/drupal/current , https://www.drupal.org/drupalorg/docs/apis/rest-and-other-apis
### PHP version support + php.ini settings
- What it finds: is the PHP branch still supported, is the patch version the latest; risky ini settings.
- Free? limits / licence: free, no key.
- Maintained: php.net feeds live today (8.6.0 released 2026-11-19; supported 8.2-8.6). `psecio/iniscan` is **dead** (last release 3.6.5 in 2017, last commit 2018): no maintained php.ini audit tool found.
- Where it runs: version feeds centrally; ini values on the server via probe.
- Privilege needed: plain user.
- Command or URL for machine-readable output: `https://www.php.net/releases/states.php` (support dates per branch); `https://www.php.net/releases/active.php` (latest patch per branch); `https://www.php.net/releases/index.php?json`; `https://endoflife.date/api/php.json`. On the server: `php -r 'echo json_encode(ini_get_all(null,false));'` (or only the keys below).
- Output shape: states.php: `<major>.<branch>` -> `state`, `initial_release`, `active_support_end`, `security_support_end`. active.php: `version`, `date`, `tags` (`security`).
- Gotchas: PHP CLI and PHP-FPM/Apache often use **different php.ini files and even different PHP versions** (cPanel MultiPHP), so CLI values can be wrong for the website; the true values need a web request or the pool config. Keys worth reporting: `expose_php`, `display_errors`, `allow_url_include`, `allow_url_fopen`, `disable_functions`, `open_basedir`, `session.cookie_secure`, `session.cookie_httponly`, `session.use_strict_mode`. `states.php` is not in the written API docs: NOT CONFIRMED as a stable contract (it answered JSON today).
- Source: https://www.php.net/releases/states.php , https://www.php.net/manual/en/ini.core.php , https://www.php.net/manual/en/session.security.ini.php , https://github.com/psecio/iniscan

## Verdict
| Tool / source | Verdict | One reason |
|---|---|---|
| `composer audit --locked --format=json` | use | One command for CVE + abandoned + malware on every Composer project |
| Packagist advisories API (central, from lockfile) | use | Works with no binary on the server; free, no key |
| Packagist p2 metadata | use | Latest version + abandoned flag for "out of date" reports |
| `composer outdated` / `check-platform-reqs` | maybe | Useful, but the same data can be computed centrally |
| OSV.dev API | maybe | Second source; takes exact version, no constraint parsing |
| FriendsOfPHP DB, GitHub Advisory DB | skip | Already merged into the Packagist API |
| local-php-security-checker, enlightn/security-checker, `symfony check:security`, Roave | skip | Archived or built on archived code; `composer audit` replaces them |
| Enlightn | skip | Archived, website gone, no JSON, max Laravel 11 |
| artisan `about --json`, `route:list --json`, `schedule:list --json` | use | Free inventory; guard by Laravel version |
| Own Laravel misconfig checks (.env flags, dev tools in prod, logs size) | use | No tool exists; small and cheap to write |
| Semgrep CE / Opengrep | maybe | Engine is free, but rules licence forbids "as a service" use; heavy |
| Psalm taint, Larastan | skip | CI tools for developers, not for a server probe |
| endoflife.date API + symfony.com/releases.json | use | Machine-readable EOL dates; Laravel has no official JSON |
| WP-CLI (checksums, plugin list, admins) | use | Best local WordPress source; run as site user with `--skip-plugins --skip-themes` |
| wordpress.org APIs | use | Free; shows closed plugins and latest versions |
| Wordfence Intelligence v3 feed | use | Best free WP vulnerability data; needs free key, 1 call / 30 min |
| WPVulnerability.net | maybe | No key at all; small community project, use as fallback |
| WPScan API, Patchstack API | skip | Paid for commercial use (WPScan free = 25 calls/day, non-commercial) |
| Wordfence CLI | skip | Free licence ended 2026-10-14, no new licences |
| LMD (+ ClamAV) | maybe | Maintained, has JSON reports, but needs root to install |
| php-malware-finder | skip | Archived in 2024 |
| ImunifyAV | maybe | Only where root already runs it; closed source agent |
| `drush pm:security` | skip | Removed after Drush 11; use `composer audit` |
| Drupal update XML + SA feeds | use | Official "Insecure" release tags and advisories |
| php.net `states.php` / `active.php` | use | Official PHP support dates and latest patches |
| psecio/iniscan | skip | Dead since 2018; read a few ini keys in the probe instead |
