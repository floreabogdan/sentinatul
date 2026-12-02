# Magento tools and data sources for Sentinel

Researched 2026-11-24 from primary sources (vendor docs, GitHub source, live HTTP checks). "NOT CONFIRMED" = I could not prove it from a primary source.
Rule used: a tool must run locally on the server (probe), or be a public feed that Sentinel downloads centrally. No outside scanning.

Three things to know first:
1. **eComscan without a licence gives no JSON.** `--format` needs a paid key; the free run only says "malware found: yes/no".
2. **Since 2026 Adobe ships monthly "isolated" security patches.** The Magento version number alone no longer tells if a store is patched. Adobe's new `vendor/bin/patch-status` tool answers this in JSON.
3. **GitHub / Packagist / OSV advisory feeds have no Magento core advisory newer than 2025-10-14**, although Adobe released security patches in March, May, Aug, Sep, Oct 2026. Do not use them alone for core.

## A. Sansec tools

### Sansec eComscan
- What it finds: malware in files, database, processes and cron; vulnerable modules by version; checks like "Exposed database managers", "Magento SQL injection flaw". Config-problem checks: NOT CONFIRMED.
- Free? limits / licence: Free run works with no key and no registration, but details are masked: "you see whether it found malware, but not the locations, code snippets or detection patterns". "You need a paid eComscan license to use --format." Closed source; one licence = one store; agencies get volume pricing (no public price).
- Maintained: yes, binary last modified 2026-11-17.
- Install + size / where it runs: server. `curl https://ecomscan.com/downloads/linux-amd64/ecomscan -o ~/bin/ecomscan` (21.7 MB; amd64, ARM). Self-updates on each run.
- Privilege needed: plain PHP user works (sees only its own processes); root is better. Reads DB credentials from `env.php`. Needs internet to api.sansec.io.
- Command for machine-readable output: `ecomscan --key=KEY --format=json --skip-dashboard /path/to/store` (PAID only). Free: `ecomscan /path/to/store` (text).
- Output shape: `check_results[]` {name, moreinfo, detections[]}; detection {name, class malware|vulnerability, source file:/path or db:table, snippet, confidence}; `ctx` {scan_date, scan_path, scan_issues, scan_version}.
- Gotchas: 5-30 min per run, 400-500 MB RAM. Sends scan results to the Sansec dashboard by default (`--skip-dashboard` turns it off). Licence check on every run. Exit codes: NOT CONFIRMED. Terms text for agencies: NOT CONFIRMED (not read).
- Source: https://sansec.io/guides/faq , https://sansec.io/guides/siem-integration , https://sansec.io/guides/how-ecomscan-works-behind-the-scenes

### Sansec Corediff
- What it finds: changed or added code lines in core / vendor files. Compares every line with 4.3M known-good line hashes. Good for backdoors in core files.
- Free? limits / licence: free, open source, AGPL-3.0. No key.
- Maintained: yes. Last commit 2026-09-23, binary 2026-02-17 (v3 CLI). Only GitHub tag is `release-2.0` (2023); binaries come from sansec.io.
- Install + size / where it runs: server. `curl https://sansec.io/downloads/linux-amd64/corediff -O` (14.3 MB, Linux/Mac, amd64/arm64). Downloads the hash database on first run (size NOT CONFIRMED).
- Privilege needed: plain user with read access to the code. No DB.
- Command for machine-readable output: none. No JSON/CSV flag in source. Use `corediff --suspect /path/to/store` and parse text.
- Output shape: coloured text: file path, then unknown lines. Exit codes: NOT CONFIRMED.
- Gotchas: default mode checks only official platform paths (`--ignore-paths` scans all). Local patches and custom code show as "unknown" lines = noise. README names Magento 1 and 2 only; WordPress support NOT CONFIRMED. Own hash DB possible: `corediff db index -d my.db <path>`.
- Source: https://github.com/sansecio/corediff

### Sansec composer-integrity-plugin
- What it finds: composer packages in `vendor/` whose files do not match the official package (malware hidden in vendor libraries).
- Free? limits / licence: free, MIT, no key.
- Maintained: last release 0.2.2 on 2025-12-02, last commit 2026-09-23.
- Install + size / where it runs: server. Standalone PHAR (1.09 MB) from GitHub releases, or `composer require sansec/composer-integrity-plugin`. Needs PHP >= 8.1 and Composer 2.
- Privilege needed: plain user, read access to project root. No DB.
- Command for machine-readable output: `php composer-integrity.phar --json --skip-match` (run in project root).
- Output shape: per package: name, version, checksum, id, percentage, verdict (`match` / `mismatch` / other). Exit code 1 when any `mismatch`.
- Gotchas: sends xxh64 hashes of package name, version and file contents to `https://api.sansec.io/v1/composer/integrity` (no file contents). Packages changed by composer-patches show as mismatch. PHP 8.1 = not for old 2.2/2.3 stores.
- Source: https://github.com/sansecio/composer-integrity-plugin

### Sansec magevulndb (vulnerable modules list)
- What it finds: third-party Magento modules with known security holes, with the first safe version.
- Free? limits / licence: free. README: "Merchants and development agencies are free to use this data to assess their own stores. It is not allowed to use or include this data in commercial products or offerings."
- Maintained: yes, very active. Last commit 2026-11-23.
- Install + size / where it runs: central. Download https://raw.githubusercontent.com/sansecio/magevulndb/master/magento2-vulnerable-extensions.csv (288 lines, 44 KB). Magento 1 file: `magento1-vulnerable-extensions.csv`.
- Privilege needed: none (central). Probe only needs the module list with versions.
- Command for machine-readable output: `curl -s <raw csv url>`; match in Sentinel against the probe's module list.
- Output shape: CSV `Name,Fixed in,Relevant URI,Reference,Update URL`. Name = `Vendor_Module` as in `bin/magento module:status`.
- Gotchas: only the newest fix per module is kept. Rows starting with `_` have no usable version. The n98 plugin `dev:module:security` has NO `--format` option (checked in source); exit codes 0 clean / 1 found / 2 data not loaded. Sentinel is free, so the licence fits, but it would block a paid Sentinel.
- Source: https://github.com/sansecio/magevulndb

### mwscan (gwillem/magento-malware-scanner) and its YARA rules
- What it finds: old Magento malware signatures (YARA / grep rules).
- Free? limits / licence: free, GPL-3.0.
- Maintained: NO. Last commit 2023-12-06, which removed the usage instructions. README now only says "eComscan is the mwscan successor".
- Install + size / where it runs: no supported install any more. `rules/` folder still in the repo.
- Privilege needed: plain user (read files).
- Command for machine-readable output: NOT CONFIRMED (instructions removed).
- Output shape: NOT CONFIRMED.
- Gotchas: signatures are years old; they miss current skimmers. "magento-malware-collection" as a separate project: NOT CONFIRMED.
- Source: https://github.com/gwillem/magento-malware-scanner

## B. Tools that run inside the Magento install

### n98-magerun2
- What it finds: version and edition, module list with versions, admin users, cron jobs, effective config values, setup/DB version mismatch, cache state, API integrations.
- Free? limits / licence: free, open source, MIT (composer.json).
- Maintained: yes, 10.1.0 released 2026-10-07.
- Install + size / where it runs: server. One PHAR, 7.6 MB: https://files.magerun.net/n98-magerun2.phar . Old stores need an old PHAR: Magento 2.2.x/2.1.x -> `n98-magerun2-3.2.0.phar` (5.5 MB, PHP 7.0+); 2.3.x -> 5.2.0; 2.4.4 -> 7.5.0; 2.4.5-2.4.7 -> 8.x+; 2.4.8+ and Mage-OS -> 9.x+. v10 needs PHP 8.2.
- Privilege needed: plain site user. Bootstraps Magento, so needs a working install and DB access.
- Command for machine-readable output: `php n98-magerun2.phar --root-dir=/path sys:info --format=json` ; same flag on `dev:module:list`, `admin:user:list`, `sys:check`, `sys:cron:list`, `sys:cron:history`, `config:store:get <path>`, `sys:setup:compare-versions`, `cache:list`, `integration:list`.
- Output shape: JSON array of rows. sys:info: version, edition, vendors, counts, composer package count. dev:module:list: module name + version. admin:user:list: user rows. Exact JSON key names: NOT CONFIRMED.
- Gotchas: v3.2.0 has only csv/json/xml and fewer commands with `--format` (confirmed there: sys:info, dev:module:list, admin:user:list). `db:info` and `config:env:show` print DB passwords; `admin:user:list --columns` can print password hashes. Never upload those. `sys:check` exit code does not show failures; read the JSON.
- Source: https://netz98.github.io/n98-magerun2/compatibility , https://github.com/netz98/n98-magerun2

### Built-in bin/magento commands
- What it finds: deploy mode, maintenance flag, module on/off list, admin URL, DB schema state, saved config values, indexer state.
- Free? limits / licence: part of Magento (OSL-3.0).
- Maintained: yes (Magento 2.4.9 released 2026-05-12).
- Install + size / where it runs: server, nothing to install.
- Privilege needed: plain site user; most commands need DB access.
- Command for machine-readable output: none of the checked commands has a JSON flag (text only). `bin/magento deploy:mode:show`, `maintenance:status`, `module:status`, `info:adminuri`, `setup:db:status`, `indexer:status`, `cache:status`, `config:show <path>` (for example `admin/security/session_lifetime`, `web/secure/use_in_adminhtml`, `dev/debug/template_hints_storefront`).
- Output shape: one text line or a text table. `setup:db:status` exit code 2 = upgrade needed. `config:show` prints `******` for encrypted values.
- Gotchas: checked in source by tag: all commands above exist in 2.2.2, 2.3.7, 2.4.0, 2.4.4, 2.4.7, 2.4.9. `app:config:status` and `queue:consumers:list`: not in 2.2.2, yes from 2.3.7. `encryption:key:change`: not in 2.4.7, yes in 2.4.9. `security:tfa:providers|reset|google:set-secret` and `security:recaptcha:disable-for-user-login` live in magento/security-package (which core version first ships it: NOT CONFIRMED). Core command to LIST admin users: NOT CONFIRMED (use n98 or SQL). `config:show` shows only saved values, not XML defaults (n98 `config:store:get` shows effective values).
- Source: https://github.com/magento/magento2 (files under `setup/src/Magento/Setup/Console/Command/` and `app/code/Magento/*/Console/`)

### Adobe Commerce Version Tool (`vendor/bin/patch-status`)
- What it finds: which monthly isolated security patches are applied or missing, and per-CVE status. This is the official answer to "is this store patched?".
- Free? limits / licence: free, ships inside each monthly security patch. Licence text: NOT CONFIRMED.
- Maintained: new in 2026. v1.0.0 June 2026, v1.0.2 August 2026.
- Install + size / where it runs: server. Present only after a monthly isolated patch was applied. Needs PHP 8.1+ and the `patch` binary. Does not bootstrap Magento.
- Privilege needed: plain user, read access; may write `var/patch_metadata/` and `var/log/`. No DB.
- Command for machine-readable output: `php vendor/bin/patch-status --root=/path/to/store --format=json`
- Output shape: base_version, installed_components, applied_patches[], missing_patches[] (ids like `247p9-2026-06-001-CE`), vulnerability_status{CVE: PROTECTED|VULNERABLE|UNKNOWN|NOT_APPLICABLE}, registry_source, warnings[].
- Gotchas: fetches a remote patch registry (uses a stale cache when offline). Not present on old stores (2.2/2.3) or on stores that never applied an isolated patch. Mage-OS support: NOT CONFIRMED. Exit code 1 if the base version is not detected.
- Source: https://experienceleague.adobe.com/en/docs/commerce-operations/tools/commerce-version-tool/intro

### Adobe Quality Patches Tool (`vendor/bin/magento-patches`)
- What it finds: which optional QUALITY (bug-fix) patches are applied / not applied / N/A on this install.
- Free? limits / licence: free. `magento/quality-patches` licence field is "proprietary"; engine `magento/magento-cloud-patches` is OSL-3.0.
- Maintained: yes, release 1.1.86 on 2026-11-13.
- Install + size / where it runs: server, only if already in the project: `composer require magento/quality-patches` (needs PHP ^8.1). The probe must not install it.
- Privilege needed: plain user, read access; needs `git` or `patch`. No DB.
- Command for machine-readable output: `vendor/bin/magento-patches status --format=json` (flag exists in source; Adobe docs only show the table).
- Output shape: JSON rows: Id, Title, Category, Origin, Status (Applied / Not applied / N/A), Details.
- Gotchas: it does NOT list security patches: `support-patches.json` (1195 patches) has no Security category and no CVE-2024-34102 or CVE-2025-54236. Table mode asks interactive questions, so always pass `--format=json`. Works offline: NOT CONFIRMED.
- Source: https://github.com/magento/quality-patches , https://github.com/magento/magento-cloud-patches

### composer audit (and the Packagist advisories API behind it)
- What it finds: installed composer packages with known security advisories; abandoned packages.
- Free? limits / licence: free, no key. Part of Composer 2 (first version with `audit`: NOT CONFIRMED).
- Maintained: yes (Composer main branch docs).
- Install + size / where it runs: server (`composer audit`), or central: probe uploads package names + versions and Sentinel calls `https://packagist.org/api/security-advisories/?packages[]=<vendor/package>`.
- Privilege needed: plain user. No DB.
- Command for machine-readable output: `composer audit --locked --format=json --no-dev` (exit 0 clean, 1 findings).
- Output shape: API: advisories{package: [{advisoryId, remoteId (GHSA), title, cve, affectedVersions, severity, reportedAt, link}]}. `composer audit` JSON keys: NOT CONFIRMED.
- Gotchas: `magento/community-edition` has 361 advisories, newest reportedAt 2025-10-14, none from 2026. `magento/framework`, `mage-os/*`, `amasty/base`, `mageplaza/module-core` return 0. Good for PHP libraries, weak for Magento modules. Old servers may have Composer 1 (no `audit`). Roave/SecurityAdvisories (last commit 2026-11-22) is the same data as a `conflict` list: no extra value.
- Source: https://getcomposer.org/doc/03-cli.md#audit , https://packagist.org/apidoc#list-security-advisories

### Static code checks (magento-coding-standard, Semgrep, Yireo ExtensionChecker)
- What it finds: risky code in custom modules: `Magento2.Security.XssTemplate`, `InsecureFunction`, `IncludeFile`, `LanguageConstruct` (PHPCS); generic PHP security rules (Semgrep `php/lang/security`).
- Free? limits / licence: free. magento-coding-standard OSL-3.0 / AFL-3.0; Yireo OSL-3.0; Semgrep rules licence NOT CONFIRMED.
- Maintained: magento-coding-standard v42 on 2026-11-18; Yireo ExtensionChecker 2.6.1 on 2026-10-19; semgrep-rules commit 2026-11-10.
- Install + size / where it runs: needs composer dev packages or the Semgrep binary. Better in CI or on a code copy, not on the customer server.
- Privilege needed: plain user, read access.
- Command for machine-readable output: `vendor/bin/phpcs --standard=Magento2 --sniffs=Magento2.Security.XssTemplate --report=json app/code`
- Output shape: NOT CONFIRMED (standard PHPCS JSON report).
- Gotchas: no Magento-specific Semgrep rule pack found (`php/magento` does not exist). Finds code smells, not hacks. Yireo tool "validates the code of other extensions" (needs Magento 2.4.6+, PHP 8.2+); it is not a security scanner. No maintained "magento2 security checker" project found.
- Source: https://github.com/magento/magento-coding-standard , https://github.com/semgrep/semgrep-rules , https://github.com/yireo/Yireo_ExtensionChecker

## C. Public feeds for Sentinel (central download)

### Adobe "Released versions" as raw Markdown (best official source)
- What it finds: every Magento patch version with release date, and the end-of-support date per release line. Security release notes map each `-pN` to its bulletin (APSB id).
- Free? limits / licence: free, public GitHub repo. Licence: NOT CONFIRMED.
- Maintained: yes, last commit 2026-11-23.
- Install + size / where it runs: central. https://raw.githubusercontent.com/AdobeDocs/commerce-operations.en/main/help/_includes/templated/release/core-releases.md (29 KB).
- Privilege needed: none.
- Command for machine-readable output: `curl -s <url above>`; parse `## 2.4.x` headings and the HTML table rows.
- Output shape: release line, patch version, release date, "Regular support ... ends on <date>".
- Gotchas: Markdown with HTML tables, not JSON; the layout can change. Other useful files in the same repo: `help/release/release-notes/security/2-4-8-patches.md` (also 2-4-7 ... 2-4-2), `help/release/lifecycle-policy.md`, `help/release/monthly-isolated-security-patches.md`. Latest seen: 2.4.9, 2.4.8-p5, 2.4.7-p10, 2.4.6-p15 (2026-05-12); last 2.2 is 2.2.11 (2020-01-28).
- Source: https://experienceleague.adobe.com/en/docs/commerce-operations/release/versions

### Adobe security bulletins (helpx.adobe.com)
- What it finds: official bulletins (APSB) with CVE lists.
- Free? limits / licence: free to read.
- Maintained: yes (bulletins APSB26-49, APSB26-92, APSB26-153 are named in other sources).
- Install + size / where it runs: central, but see Gotchas.
- Privilege needed: none.
- Command for machine-readable output: NOT CONFIRMED. `https://helpx.adobe.com/security/products/magento.html` and `https://helpx.adobe.com/security.rss` both returned HTTP 403 "Access Denied" to curl, even with browser headers.
- Output shape: NOT CONFIRMED (page could not be read).
- Gotchas: blocked for scripts, so not usable for a daily scraper. RSS feed existence: NOT CONFIRMED. Get the bulletin ids from the AdobeDocs Markdown or the Mage-OS release notes instead.
- Source: https://helpx.adobe.com/security/products/magento.html

### GitHub magento/magento2 tags and releases
- What it finds: new Magento versions the moment they are tagged.
- Free? limits / licence: free; Atom feeds need no key. REST API is 60 requests/hour without a token.
- Maintained: yes (last tags 2026-10-13 and 2026-05-12).
- Install + size / where it runs: central. https://github.com/magento/magento2/tags.atom , https://github.com/magento/magento2/releases.atom
- Privilege needed: none.
- Command for machine-readable output: `curl -s https://github.com/magento/magento2/tags.atom`
- Output shape: Atom: title ("Magento Release 2.4.8-p5"), updated, link.
- Gotchas: feed shows only the newest entries. Monthly isolated patches are NOT tags, so they do not show here.
- Source: https://github.com/magento/magento2/releases

### Mage-OS: composer repo, GitHub releases, blog RSS
- What it finds: Mage-OS versions, which Magento version each is based on, and which Adobe security patch it ports.
- Free? limits / licence: free, no key.
- Maintained: yes. Mage-OS 4.0.0 on 2026-11-03; 3.6.0 security release 2026-10-15.
- Install + size / where it runs: central. https://repo.mage-os.org/p2/mage-os/product-community-edition.json (433 KB); https://github.com/mage-os/mageos-magento2/releases.atom ; https://mage-os.org/rss.xml . Magento mirror: https://mirror.mage-os.org/p2/magento/product-community-edition.json (1.4 MB, 87 versions).
- Privilege needed: none.
- Command for machine-readable output: `curl -s https://repo.mage-os.org/p2/mage-os/product-community-edition.json`
- Output shape: composer v2 metadata: packages{name: [{version, require, ...}]}. Release notes text: "Upstream: Magento Open Source 2.4.9", patch id, APSB id, CVE.
- Gotchas: the composer JSON has no release date field; take dates from releases.atom. Security info is prose in release notes. Mage-OS has no advisories in Packagist/OSV. `repo.magento.com` returns 401 without Marketplace keys, so use the mirror.
- Source: https://github.com/mage-os/mageos-magento2/releases , https://repo.mage-os.org/packages.json

### GitHub Advisory Database / OSV.dev
- What it finds: same GHSA data, queryable by exact version.
- Free? limits / licence: free. OSV needs no key. GitHub REST works without a token (60 requests/hour).
- Maintained: yes as services.
- Install + size / where it runs: central.
- Privilege needed: none.
- Command for machine-readable output: `curl -s -X POST https://api.osv.dev/v1/query -d '{"package":{"name":"magento/community-edition","ecosystem":"Packagist"},"version":"2.2.2"}'`
- Output shape: vulns[] {id (GHSA), aliases (CVE), summary, published, affected, database_specific.severity}.
- Gotchas: 2.2.2 returns 296 vulns, 2.4.7-p3 returns 45: good for showing how bad an old store is. Same 2026 gap as Packagist. Some rows have wrong ranges (for example `magento/project-community-edition <= 2.0.2`). GitHub call: `https://api.github.com/advisories?ecosystem=composer&affects=magento/community-edition`.
- Source: https://google.github.io/osv.dev/post-v1-query/ , https://docs.github.com/en/rest/security-advisories/global-advisories

### endoflife.date
- What it finds: per release line: release date, end-of-life flag and date, supported PHP versions.
- Free? limits / licence: free API, no key.
- Maintained: yes.
- Install + size / where it runs: central. https://endoflife.date/api/v1/products/magento (10 KB).
- Privilege needed: none.
- Command for machine-readable output: `curl -s https://endoflife.date/api/v1/products/magento`
- Output shape: result.releases[] {name, releaseDate, isEol, eolFrom, eoesFrom, isMaintained, latest{name,date}, custom.supportedPhpVersions}.
- Gotchas: no Mage-OS product (`/products/mage-os` = 404). `latest` does not follow `-pN` security patches (2.4.8 shows latest "2.4.8"). Use only for EOL dates.
- Source: https://endoflife.date/magento

## D. Module vendor pages

### Amasty "Recommended Module Versions" page
- What it finds: the minimum Amasty module version that Amasty recommends for security (about 170 table rows).
- Free? limits / licence: free to read. Reuse terms: NOT CONFIRMED.
- Maintained: yes, "Last Updated: November 17, 2026".
- Install + size / where it runs: central. https://amasty.com/blog/security-updates-available-for-amasty-extensions/ (HTML, about 1 MB).
- Privilege needed: none.
- Command for machine-readable output: none; scrape the HTML table "Amasty Module | Recommended Version".
- Output shape: module marketing name, recommended version.
- Gotchas: names are product names ("Order Attributes"), not `Amasty_Orderattr` or composer names, so Sentinel needs a hand-made name map. No CVE, no severity. Needs a browser User-Agent (plain curl gets HTTP 403). magevulndb already has many Amasty rows with real module names.
- Source: https://amasty.com/blog/security-updates-available-for-amasty-extensions/

### Hyvä security changelogs
- What it finds: security fixes per Hyvä product with fixed versions and dates.
- Free? limits / licence: free to read (Hyvä itself is paid).
- Maintained: yes. Checkout fix 1.3.16 / 3.0.2 on 2026-11-17; "CMS Tailwind JIT 2.0.5 - 2026-11-10"; "Default Theme 1.5.3, 1.4.11, 1.3.23 - 2026-10-12".
- Install + size / where it runs: central. https://docs.hyva.io/hyva-themes/upgrading/security-changelog.html , https://docs.hyva.io/hyva-checkout/upgrading/security-changelog.html
- Privilege needed: none.
- Command for machine-readable output: none; scrape headings like `[1.3.12] - 2026-07-13`.
- Output shape: product, fixed version(s), date, short title.
- Gotchas: HTML only. Backport versions use a 4th number (for example 1.3.4.2). Heading format differs between the two pages.
- Source: https://docs.hyva.io/hyva-themes/upgrading/security-changelog.html

### Mageplaza, Mirasvit, Aheadworks
- What it finds: monthly release blog posts or per-module changelogs. No dedicated security advisory page found for any of the three.
- Free? limits / licence: free to read.
- Maintained: Mageplaza monthly posts (for example `/blog/releases-2026-10/`) and https://www.mageplaza.com/feed.xml ; Aheadworks "October Updates 2026" post (says 13 extensions got security improvements); Mirasvit per-module changelog pages under https://mirasvit.com/docs/ .
- Install + size / where it runs: central.
- Privilege needed: none.
- Command for machine-readable output: none (HTML prose). Mageplaza `feed.xml` is XML (800 KB).
- Output shape: free text.
- Gotchas: guessed URLs like `/security/` or `/security-advisories` return 404 on all three sites. Security fixes are not marked in a stable way. Real cases exist (Mirasvit Cache Warmer CVE-2026-45247; Mageplaza Blog CVE-2026-79322), and magevulndb already tracks Mirasvit and Aheadworks modules.
- Source: https://www.mageplaza.com/blog/releases-2026-10/ , https://aheadworks.com/blog/aheadworks-extension-october-updates-2026 , https://mirasvit.com/docs/

## Verdict

| Tool / source | Verdict | One reason |
|---|---|---|
| magevulndb CSV | use | Best free list of bad modules; real module names; last commit 2026-11-23 |
| n98-magerun2 | use | JSON for version, modules, admins, cron, config; old PHAR works on 2.2 |
| bin/magento built-ins | use | Always present; fallback when no n98 (text only) |
| Adobe `patch-status` (CVT) | use | Only tool that tells per-CVE patch state in JSON; run it when the file exists |
| AdobeDocs core-releases.md | use | Official versions + dates + end of support, fetchable |
| Mage-OS repo + releases.atom | use | Only source for Mage-OS versions and their security ports |
| magento2 tags.atom | use | Simple "new version" trigger, no key |
| OSV.dev / GitHub advisories | use | Count of known CVEs per exact version; warn about the 2026 gap |
| endoflife.date | use | Ready JSON for EOL dates and PHP versions |
| composer audit / Packagist advisories API | maybe | Good for PHP libraries; weak on Magento modules; no 2026 core data |
| composer-integrity-plugin | maybe | JSON list of tampered vendor packages; sends hashes to Sansec; PHP 8.1+ |
| Corediff | maybe | Strong tamper check but text output only and noisy on patched stores |
| Hyvä security changelogs | maybe | Clear data, but HTML scraping |
| Amasty recommended versions | maybe | Useful, but needs a manual name map |
| Sansec research feed (https://sansec.io/atom.xml, last entry 2026-11-17) | maybe | Atom news about new Magento attacks; titles only, no version data |
| Quality Patches Tool | maybe | JSON works, but only quality patches, not security |
| eComscan (free mode) | maybe | Only a yes/no malware signal; no JSON without a paid key |
| Static code checks | skip | For CI on code, not for a server probe |
| Roave/SecurityAdvisories | skip | Duplicate of Packagist data with less detail |
| Adobe helpx bulletins / RSS | skip | HTTP 403 for scripts |
| Mageplaza / Mirasvit / Aheadworks pages | skip | No advisory page; free text only |
| mwscan + YARA rules | skip | Dead since 2023, points to paid eComscan |
| repo.magento.com | skip | Needs Marketplace keys (401) |
