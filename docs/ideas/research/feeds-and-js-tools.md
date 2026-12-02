# Feeds and npm / JavaScript tools for Sentinel

Research date: 2026-11-24. Every URL below was called from this machine on that day unless a line says "docs only" or "NOT CONFIRMED". Nothing was installed. "Free key" means a free account is needed.

Rules that shaped the answers: no external scanning of customer servers; the probe uploads lockfiles; Sentinel does the matching centrally; everything must be free.

## Short answer

1. For npm projects Sentinel needs no new tool on the server. Take name + version from the uploaded lockfile and ask two free APIs: **OSV `/v1/querybatch`** (vulnerabilities and `MAL-` malware ids) and the **npm registry** (latest version, `deprecated` text, publish date).
2. Add **osv-scanner v2** on the Sentinel host as a second scanner next to Trivy. It reads `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `composer.lock`, has a real offline mode and reports malware ids.
3. For "is it exploited" keep CISA KEV + EPSS and add three small free files: **CISA Vulnrichment (SSVC)**, **Metasploit modules JSON**, **Nuclei `cves.json`**.
4. For "latest version / end of life" use **endoflife.date API v1** first, then the vendor JSON (php.net, nodejs.org, symfony.com, WordPress, Drupal, Packagist) for exact patch versions.

## A. npm / JavaScript tools

### npm audit (npm CLI)
- What it finds: known vulnerabilities in the dependency tree (data = GitHub Advisory Database).
- Free? limits / licence: free, no account. npm CLI licence Artistic-2.0. Registry terms: more than 5 million requests per month from one organisation is "not reasonable".
- Maintained: npm 12.2.3, 2026-11-18. Docs for v11 are already marked "Legacy".
- Runs: centrally from the uploaded lockfile. Tested here: works with **only** `package-lock.json` (no `node_modules`, no `package.json`).
- Command or endpoint for machine-readable output: `npm audit --json --package-lock-only --omit=dev`
- Output shape: `auditReportVersion` (2), `vulnerabilities{<pkg>:{severity,isDirect,via[{source,title,url,severity,cwe,cvss,range}],range,nodes,fixAvailable}}`, `metadata.vulnerabilities{info,low,moderate,high,critical,total}`.
- Gotchas: exit code is 1 when something is found (JSON is still valid). **`--offline` returns an empty clean report with no error** = false "all clear". Needs network and a writable `~/.npm`. No CVE id in the output, only the GHSA link in `url`. Malware shows up as a normal critical advisory titled "Malware in <pkg>" (tested with `@ctrl/tinycolor` 4.1.1).
- Source: https://docs.npmjs.com/cli/v11/commands/npm-audit , https://github.com/npm/cli/blob/latest/docs/lib/content/commands/npm-audit.md

### npm registry bulk advisory endpoint (no npm needed)
- What it finds: same data as `npm audit`, by plain HTTP.
- Free? limits / licence: free, no auth. Same registry terms as above.
- Maintained: used by npm 7+, pnpm and yarn berry today.
- Runs: centrally. Sentinel parses the lockfile and sends `{name: [versions]}`.
- Command or endpoint for machine-readable output: `POST https://registry.npmjs.org/-/npm/v1/security/advisories/bulk` with body `{"lodash":["4.17.15"],"minimist":["0.0.8"]}`
- Output shape: `{<pkg>:[{id,url,title,severity,vulnerable_versions,cwe[],cvss{score,vectorString}}]}`.
- Gotchas: no CVE id, no fixed version field. Malware **is** included (tested: `@ctrl/tinycolor` 4.1.1 → critical "Malware in @ctrl/tinycolor", GHSA link), but only as a title text, so detect it with `title.startswith("Malware in")`. The old endpoint `/-/npm/v1/security/audits` still answers 200 (yarn classic uses it) but is the legacy "Quick Audit" path.
- Source: https://github.com/npm/cli/blob/latest/docs/lib/content/commands/npm-audit.md (section "Audit Endpoints")

### npm outdated
- What it finds: direct dependencies with a newer version (`current`, `wanted`, `latest`).
- Free? limits / licence: free.
- Maintained: part of npm 12.2.3.
- Runs: on the server (it compares installed packages). Running it from a lockfile alone: NOT CONFIRMED (test here failed for another reason: read-only npm cache).
- Command or endpoint for machine-readable output: `npm outdated --json` (add `--all` for transitive)
- Output shape (docs only): `{<pkg>:{current,wanted,latest,dependent,location}}`.
- Gotchas: only direct dependencies by default; needs registry access. **Better for Sentinel:** read `dist-tags.latest` from the registry (next block) and compare with the lockfile version; no CLI needed.
- Source: https://docs.npmjs.com/cli/v11/commands/npm-outdated

### npm audit signatures
- What it finds: packages whose registry signature or provenance attestation is missing or invalid (tampered tarball).
- Free? limits / licence: free.
- Maintained: part of npm 12.2.3.
- Runs: on the server only. It needs installed `node_modules` and a writable `~/.npm/_tuf` cache (failed here without them).
- Command or endpoint for machine-readable output: `npm audit signatures --json` (`--include-attestations` adds a `verified` array). Keys: `https://registry.npmjs.org/-/npm/v1/keys`.
- Output shape: NOT CONFIRMED (could not run here).
- Gotchas: slow, needs network on the customer server. Low priority.
- Source: https://docs.npmjs.com/cli/v11/commands/npm-audit#audit-signatures

### pnpm audit
- What it finds: same advisories (it calls the same bulk endpoint).
- Free? limits / licence: free, MIT.
- Maintained: pnpm 12.23.0, 2026-11-22 (tested here with 11.28.5).
- Runs: centrally. Tested here with only `package.json` + `pnpm-lock.yaml`, no install.
- Command or endpoint for machine-readable output: `pnpm audit --json --prod`
- Output shape: `advisories{<id>:{module_name,severity,vulnerable_versions,patched_versions,github_advisory_id,url,cwe,findings[]}}`, `metadata{vulnerabilities{...},dependencies,totalDependencies}`.
- Gotchas: a different JSON shape from npm. `patched_versions` is `null` when no fix exists. The severity counters count advisories, not packages (one lodash gave "moderate 2, high 3"). No CVE ids.
- Source: https://pnpm.io/cli/audit

### yarn npm audit (berry, v2+) and yarn audit (classic, v1)
- What it finds: same advisories.
- Free? limits / licence: free, BSD-2-Clause.
- Maintained: berry 4.19.0, 2026-11-21. Classic 1.22.22, 2024-03-09 (frozen, no new releases).
- Runs: centrally in theory; not tested (yarn is not installed here).
- Command or endpoint for machine-readable output: berry `yarn npm audit --all --recursive --json`; classic `yarn audit --json --groups dependencies`
- Output shape: both print NDJSON (one JSON object per line), not one document. Berry calls the bulk endpoint; classic posts the whole tree to `/-/npm/v1/security/audits`.
- Gotchas: berry audits only direct dependencies unless `--recursive`. Two CLIs, two formats. **Skip both:** osv-scanner and Trivy read `yarn.lock` directly.
- Source: https://github.com/yarnpkg/berry/blob/master/packages/plugin-npm-cli/sources/commands/npm/audit.ts , https://github.com/yarnpkg/yarn/blob/master/src/cli/commands/audit.js

### npm registry package API (latest version, deprecation, age)
- What it finds: latest version, publish date of every version, deprecation message, weekly downloads.
- Free? limits / licence: free, no auth. Hard line in the terms: 5 million requests / month. Downloads API: bulk max 128 packages, max 365 days.
- Maintained: yes (core npm service).
- Runs: centrally.
- Command or endpoint for machine-readable output: `GET https://registry.npmjs.org/<pkg>` (full), `GET https://registry.npmjs.org/<pkg>/latest` (one version), `GET https://api.npmjs.org/downloads/point/last-week/<pkg>` or `<a>,<b>,<c>`
- Output shape: `dist-tags.latest`, `time{created,modified,<version>:ISO date}`, `versions[<v>].deprecated` (string), `versions[<v>].dist.signatures`; downloads `{downloads,start,end,package}`.
- Gotchas: `deprecated` is **per version**, not per package. The small "abbreviated" document (`Accept: application/vnd.npm.install-v1+json`) has **no `time`**. Full documents are large (MBs for big packages): cache with ETag. Scoped packages cannot be used in bulk download queries (docs only).
- Source: https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md , https://github.com/npm/registry/blob/main/docs/download-counts.md , https://docs.npmjs.com/policies/open-source-terms

### osv-scanner (Google)
- What it finds: vulnerabilities and `MAL-` malicious packages in lockfiles, SBOMs, directories and container images; licences; deprecated packages (experimental).
- Free? limits / licence: free, Apache-2.0, no account.
- Maintained: v2.7.1, 2026-11-09 (major version is **2**; v1 command lines differ).
- Runs: centrally on uploaded lockfiles. One static binary, about 58 MB (linux amd64).
- Command or endpoint for machine-readable output: `osv-scanner scan -L package-lock.json --format json` ; offline: `osv-scanner scan --offline-vulnerabilities --download-offline-databases -L <file>` then `--offline`
- Output shape: `results[].packages[].package{name,version,ecosystem}`, `.vulnerabilities[]` (full OSV records: `id`, `aliases`, `affected`, `severity`), `.groups[]`. Other formats: sarif, cyclonedx, spdx, html, markdown.
- Gotchas: JS lockfiles: `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`; PHP: `composer.lock`. Offline DB lives in `$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/<ecosystem>/all.zip` (npm zip is 222 MB). `--licenses` and transitive resolution call deps.dev (network). `osv-scanner fix` (guided remediation) is experimental and only for npm and Maven. Exit codes: 0 clean, 1 findings, 127 error, 128 no packages found.
- Source: https://google.github.io/osv-scanner/ , https://google.github.io/osv-scanner/usage/offline-mode/ , https://github.com/google/osv-scanner/releases

### Malicious-package data (OpenSSF malicious-packages, Datadog dataset, GHSA malware)
- What it finds: packages that are malware (typosquats, hijacked accounts, worms). Example: the "Shai-Hulud" npm worm, September 2025, over 500 packages (CISA alert). `@ctrl/tinycolor` 4.1.1 / 4.1.2 is `MAL-2025-47141`.
- Free? limits / licence: OpenSSF repo Apache-2.0; Datadog dataset Apache-2.0; GHSA CC-BY 4.0.
- Maintained: yes; OSV serves the OpenSSF records as ids starting with `MAL-`.
- Runs: centrally.
- Command or endpoint for machine-readable output: the same OSV call as for vulnerabilities, `POST https://api.osv.dev/v1/querybatch` with `{"queries":[{"package":{"name":"@ctrl/tinycolor","ecosystem":"npm"},"version":"4.1.1"}]}`. Raw file: `https://raw.githubusercontent.com/ossf/malicious-packages/main/osv/malicious/npm/<pkg>/MAL-....json`. Datadog: `samples/npm/manifest.json` and `samples/pypi/manifest.json` in `github.com/DataDog/malicious-software-packages-dataset` (29,847 samples). GitHub: `GET https://api.github.com/advisories?type=malware&ecosystem=npm`.
- Output shape: OSV record: `id`, `summary`, `affected[].package`, `affected[].versions[]`, `database_specific.malicious-packages-origins`.
- Gotchas: **show any id that starts with `MAL-` as critical "malware installed", never as a normal CVE**: the fix is "remove + rotate secrets", not "upgrade". Whether Trivy reports `MAL-` ids: NOT CONFIRMED (check before relying on it). GitHub REST hides malware unless `type=malware` is set. Datadog repo holds live malware zips (password `infected`): read only the manifest, never clone it to a server. Coverage of Packagist malware is thin (NOT CONFIRMED how thin).
- Source: https://github.com/ossf/malicious-packages , https://google.github.io/osv.dev/data/ , https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem , https://github.com/DataDog/malicious-software-packages-dataset

### Retire.js
- What it finds: old JavaScript libraries shipped as static files (old jQuery, Bootstrap, Angular, TinyMCE in a web root). Lockfiles never show these.
- Free? limits / licence: free, Apache-2.0.
- Maintained: retire 6.1.1, 2026-11-11.
- Runs: two ways. (a) CLI on the server (needs Node). (b) **Better:** Sentinel downloads the rule file and matches file names / first bytes that the probe uploads.
- Command or endpoint for machine-readable output: CLI `retire --path /var/www/site/pub --outputformat json --outputpath out.json` (also `cyclonedxJSON1_6`). Rule file: `https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json` (651 KB, 78 libraries).
- Output shape (rule file): per library `vulnerabilities[{below,atOrAbove,severity,cwe,identifiers{summary,CVE[],githubID},info[]}]` and `extractors{filename[],uri[],filecontent[],hashes{}}`.
- Gotchas: extractor regexes contain the placeholder `§§version§§`; replace it with a version pattern before use. `hashes` is empty for most libraries, so matching is by file name or banner comment, not by hash. CLI exit code is 13 when it finds something. Minified bundles (webpack) hide library versions.
- Source: https://github.com/RetireJS/retire.js , https://github.com/RetireJS/retire.js/blob/master/node/README.md

### lockfile-lint
- What it finds: lockfile lines that point to a wrong host or plain HTTP (lockfile injection in a pull request).
- Free? limits / licence: free, Apache-2.0.
- Maintained: 5.1.0, 2026-10-09.
- Runs: centrally on the uploaded lockfile (needs Node).
- Command or endpoint for machine-readable output: `npx lockfile-lint --path package-lock.json --type npm --allowed-hosts npm --validate-https` (exit code only; JSON output NOT CONFIRMED)
- Output shape: text lines + exit code.
- Gotchas: supports npm and yarn lockfiles only; pnpm is not supported (by design, see README). The same check is about 20 lines of Python inside Sentinel: every `resolved` URL must start with `https://registry.npmjs.org/` (or the customer's private registry).
- Source: https://github.com/lirantal/lockfile-lint

### Socket (socket.dev) and npq
- What it finds: Socket: malware and risky behaviour (install scripts, network access) per package. npq: checks before `npm install` (age, downloads, install scripts, known vulnerabilities).
- Free? limits / licence: Socket has a Free plan ($0); API needs a free account token; exact free quotas NOT CONFIRMED (pricing table says 1,000 for one quota row and "500 / hour" for another, row names not readable). `sfw` (Socket Firewall Free) needs no API key. CLI is MIT. npq is Apache-2.0, no account.
- Maintained: socket CLI 1.16.0, 2026-11-19; npq 3.27.4, 2026-11-07.
- Runs: both are made for developer machines / CI at install time, not for central scanning.
- Command or endpoint for machine-readable output: Socket API with token (NOT CONFIRMED which endpoints the free plan allows); npq has no JSON report.
- Output shape: NOT CONFIRMED.
- Gotchas: Socket is a company product with seat pricing: free today, can change. npq and sfw wrap `npm install`, which Sentinel never runs.
- Source: https://socket.dev/pricing , https://github.com/SocketDev/sfw-free , https://github.com/lirantal/npq

### deps.dev API v3 (Google Open Source Insights)
- What it finds: per package version: licences, advisory ids, deprecation, publish date, source repo, OpenSSF Scorecard of the repo.
- Free? limits / licence: free, no key. Rate limits are not written in the docs (NOT CONFIRMED). Caching is explicitly allowed. Generated data CC-BY 4.0; Google API Terms apply.
- Maintained: yes; `v3` is the stable API, `v3alpha` still answers (batch calls live there).
- Runs: centrally.
- Command or endpoint for machine-readable output: `GET https://api.deps.dev/v3/systems/npm/packages/<name>/versions/<ver>` ; `GET https://api.deps.dev/v3/projects/github.com%2F<owner>%2F<repo>` ; `GET https://api.deps.dev/v3/advisories/<GHSA-id>` ; batch `POST https://api.deps.dev/v3alpha/versionbatch`
- Output shape: `publishedAt`, `isDefault`, `isDeprecated`, `deprecatedReason`, `licenses[]`, `advisoryKeys[]`, `relatedProjects[]`; project: `scorecard{date,overallScore,checks[]}`.
- Gotchas: names must be URL-encoded (`@scope%2Fname`). Systems: npm, PyPI, Maven, Go, Cargo, NuGet, RubyGems; **no Packagist**. Good for a "licence" and "abandoned project" column, not as the main vulnerability source.
- Source: https://docs.deps.dev/api/v3/

## B. Vulnerability and exploitation feeds

| Source | Exact URL / endpoint | Format | Auth + limits | Updates | What Sentinel gets | Gotcha | Doc link |
|---|---|---|---|---|---|---|---|
| OSV.dev API | `POST https://api.osv.dev/v1/querybatch` , `POST /v1/query` , `GET /v1/vulns/{id}` | JSON | none; docs: "no limits"; 32 MiB response cap on HTTP/1.1 | continuous | vulnerabilities + `MAL-` ids for npm, Packagist, PyPI, Debian, Ubuntu, AlmaLinux, Rocky, Alpine | `querybatch` returns only `id` + `modified`; fetch details per id and cache them. Paging when one query has > 1000 results | https://google.github.io/osv.dev/api/ |
| OSV bulk export | `https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip` , `/<Ecosystem>/modified_id.csv` , `/ecosystems.txt` | zip of OSV JSON; CSV | none | several times a day | full offline copy. Sizes seen: npm 222 MB, Packagist 11 MB, PyPI 38 MB, Debian 85 MB, AlmaLinux 7.5 MB, Rocky 6 MB, Alpine 9 MB, Ubuntu 822 MB, all 3 GB | licence differs per source (GHSA CC-BY 4.0, Ubuntu CC-BY-SA 4.0); Chainguard/Wolfi data is CC-BY-NC-ND | https://google.github.io/osv.dev/data/ |
| GitHub Advisory DB (REST) | `GET https://api.github.com/advisories?ecosystem=npm&updated=>2026-11-23&per_page=100` | JSON | none: 60 requests/hour **per IP**; free token: 5000/hour | continuous | GHSA + CVE id, ranges, CVSS, EPSS, `type` reviewed / unreviewed / malware | the 60/hour quota was already used up on this IP during this research: use a free token. Malware is hidden unless `type=malware`. Max 100 per page | https://docs.github.com/en/rest/security-advisories/global-advisories |
| GitHub Advisory DB (git) | `https://github.com/github/advisory-database` (`advisories/github-reviewed/`) | git repo of OSV JSON | none | continuous | same data without API limits (`git pull`) | large repo; OSV zip above is easier | https://github.com/github/advisory-database |
| NVD API 2.0 | `https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=...&lastModEndDate=...` (also `hasKev`, `cveId`) | JSON | no key: 5 requests / 30 s; free key: 50 / 30 s (header `apiKey`) | continuous; NVD asks to poll at most every 2 hours | CVSS, CPE, CWE, references | both dates are required; max range 120 days; max 2000 per page; sleep 6 s between calls. Doc pages need JavaScript | https://nvd.nist.gov/developers/start-here |
| CVE List V5 | `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json` ; release zips `<date>_delta_CVEs_at_<HH>00Z.zip` and `<date>_all_CVEs_at_midnight.zip` ; `https://github.com/CVEProject/cvelistV5/releases.atom` | JSON, zip | none | hourly | new and changed CVE ids one hour after publish, before NVD analysis | records often have no CVSS yet. `deltaLog.json` keeps about 30 days | https://github.com/CVEProject/cvelistV5 |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (mirror: `raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json`) | JSON, 1.9 MB | none | workdays | 1792 exploited CVEs, `dueDate`, `knownRansomwareCampaignUse` | **new field `forensicTriage`** seen today; CVE ids can have 6 digits (`CVE-2026-133968`): use `CVE-\d{4}-\d{4,}` | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| CISA Vulnrichment | `https://raw.githubusercontent.com/cisagov/vulnrichment/develop/<year>/<N>xxx/CVE-....json` | CVE JSON 5 | none (raw files, no API quota) | daily | SSVC: `Exploitation` (none / poc / active), `Automatable`, `Technical Impact` | values sit deep: `containers.adp[].metrics[].other.content.options[]`. Not every CVE is covered. Clone the repo, do not fetch file by file | https://github.com/cisagov/vulnrichment |
| FIRST EPSS | `https://api.first.org/data/v1/epss?cve=CVE-...` ; daily file `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | JSON; CSV.gz 2.9 MB | none; API rate limit NOT CONFIRMED | daily | `epss`, `percentile` for every CVE | file host moved: `epss.cyentia.com` now redirects to `epss.empiricalsecurity.com`. Use the daily file, not one call per CVE | https://api.first.org/epss/ |
| ENISA EUVD | `https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities` , `/api/lastvulnerabilities` , `/api/search?fromScore=9&size=100&page=0` | JSON | none; limits NOT CONFIRMED | daily | EU view, `exploitedSince`, EPSS, EUVD id | dates are text like `Nov 22, 2026, 7:10:45 PM`; `aliases` is one string split by newlines | https://euvd.enisa.europa.eu/apidoc |
| CIRCL Vulnerability-Lookup | `https://vulnerability.circl.lu/api/vulnerability/<id>` , `/api/vulnerability/last/<n>` (old `https://cve.circl.lu/api/cve/<id>` also works) | JSON | none; limits NOT CONFIRMED | continuous | one lookup for CVE / GHSA / PYSEC ids, with sightings | mixed sources and dirty data (one record had a 2027 "modified" date) | https://www.vulnerability-lookup.org/documentation/ |
| VulnCheck KEV | `https://api.vulncheck.com/v3/index/vulncheck-kev` | JSON | **token required** (401 without); free community account; licence terms NOT CONFIRMED | daily | claims about 80% more exploited CVEs than CISA KEV | company product; read the terms before storing data for customers | https://docs.vulncheck.com/community/vulncheck-kev |
| Exploit-DB | `https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv` | CSV, 10.4 MB | none | NOT CONFIRMED (likely daily) | "public exploit exists": column `codes` = `CVE-...;OSVDB-...` | lives on GitLab, not GitHub. GPL-2.0 repo (store ids only) | https://gitlab.com/exploit-database/exploitdb |
| Metasploit modules | `https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json` | JSON, 11.4 MB, 7274 modules | none | daily | "ready-made exploit exists": `references[]` with `CVE-...`, `rank`, `disclosure_date` | references use `CVE-2013-4011` text inside a list of mixed ids | https://github.com/rapid7/metasploit-framework |
| Nuclei templates | `https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json` (+ `cves.json-checksum.txt`) | JSON Lines, 2.4 MB | none | daily | "scanners already test for it" flag per CVE: `ID`, `Info.Severity`, `file_path` | one JSON object per line, not one array. Use only the list; do not run nuclei against customers | https://github.com/projectdiscovery/nuclei-templates |
| inTheWild.io | `https://inthewild.io/api/exploited` | JSON | none | NOT CONFIRMED | exploited CVEs | **no answer today (3 timeouts)**: treat as dead | https://inthewild.io |
| Shadowserver | reports by e-mail or API | CSV / JSON | free, but only for the verified owner of the IP range / ASN / domain; API key on request | daily | what the internet sees on **your own** IPs (open services, compromised sites) | manual sign-up, checked by people, can take weeks; the agency cannot subscribe for customer IPs it does not own | https://www.shadowserver.org/what-we-do/network-reporting/get-reports/ |
| GreyNoise Community | `https://api.greynoise.io/v3/community/<ip>` | JSON | free account: **50 lookups per week**; API key only with a business e-mail | live | "is this IP a known scanner" | far too small for log enrichment | https://docs.greynoise.io/docs/using-the-greynoise-community-api |
| AbuseIPDB | `https://api.abuseipdb.com/api/v2/check` , `/blacklist` | JSON | free key: 1000 checks/day, blacklist up to 10,000 IPs | live | reputation of attacker IPs found in logs | only useful if Sentinel starts to read access logs | https://www.abuseipdb.com/pricing |
| Debian Security Tracker | `https://security-tracker.debian.org/tracker/data/json` | JSON, 92.5 MB | none | several times a day | per source package and release: status, fixed version, urgency | huge single file: download once a day with `If-Modified-Since` | https://security-team.debian.org/security_tracker.html |
| Ubuntu notices (USN) | `https://ubuntu.com/security/notices.json?limit=20&offset=0` | JSON | none | daily | USN id, title, packages, CVEs | works; small page sizes. API doc page NOT CONFIRMED (old `/security/api/docs` is 404) | https://ubuntu.com/security/notices |
| Ubuntu CVE API | `https://ubuntu.com/security/cves.json` , `/security/cves/<CVE>.json` | JSON | none | daily | per-release status | **504 Gateway Time-out four times today (50 s each)**: do not depend on it | https://ubuntu.com/security/cves |
| Ubuntu OVAL / OSV | `https://security-metadata.canonical.com/oval/com.ubuntu.<release>.usn.oval.xml.bz2` ; OSV `Ubuntu/all.zip` | XML.bz2 (1.7 MB for noble); zip | none | daily | reliable Ubuntu fix data | OVAL is XML; Trivy already uses Ubuntu data | https://ubuntu.com/security/oval |
| AlmaLinux errata | `https://errata.almalinux.org/<8,9,10>/errata.json` , `errata.full.json` | JSON | none | daily | `updateinfo_id` (ALSA-...), `severity`, `pkglist`, `references` | dates are `{"$date": milliseconds}` | https://errata.almalinux.org/ |
| Rocky Linux errata | `https://errata.rockylinux.org/api/v2/advisories?filters.product=Rocky%20Linux%209&page=0&limit=100` ; newer `https://apollo.build.resf.org/api/v3/advisories/` | JSON | none | daily | RLSA id, severity, CVEs, packages | two APIs live at the same time; which one stays is NOT CONFIRMED | https://errata.rockylinux.org/ |
| Red Hat Security Data | `https://access.redhat.com/hydra/rest/securitydata/cve.json?after=YYYY-MM-DD` ; CSAF/VEX `https://security.access.redhat.com/data/csaf/v2/vex/changes.csv` | JSON; CSV + CSAF JSON | none | minutes | Red Hat severity and "will not fix" state, useful for Alma / Rocky | VEX is one file per CVE: follow `changes.csv`. The doc site answers 403 to scripts | https://docs.redhat.com/en/documentation/red_hat_security_data_api/ |
| Alpine secdb | `https://secdb.alpinelinux.org/v3.22/main.json` (also `community.json`, `edge/`) | JSON, about 100 KB | none | daily | fixed version per package for container images | lists only fixed issues, not open ones | https://secdb.alpinelinux.org/ |
| cPanel / EasyApache 4 | `https://httpupdate.cpanel.net/cpanelsync/TIERS.json` ; `https://docs.cpanel.net/ea4/information/easyapache-4-change-log/` ; `https://raw.githubusercontent.com/CpanelInc/ea-apache24/master/SPECS/ea-apache24.spec` | JSON; HTML; RPM spec | none | per release | cPanel builds per tier; current `ea-apache24` / `ea-php*` version and changelog | no JSON changelog for EA4: read `Version:` and `%changelog` from the spec file | https://docs.cpanel.net/changelogs/ |
| CloudLinux errata | `https://errata.cloudlinux.com/` | web app | NOT CONFIRMED | NOT CONFIRMED | CLSA advisories | no public JSON endpoint found | https://errata.cloudlinux.com/ |

## C. Latest version and end-of-life data

| Source | Exact URL / endpoint | Format | Auth + limits | Updates | What Sentinel gets | Gotcha | Doc link |
|---|---|---|---|---|---|---|---|
| endoflife.date API **v1** | `https://endoflife.date/api/v1/products/<slug>` , `/api/v1/products/full` (3 MB, all 489 products) , `/api/v1/products/<slug>/releases/latest` | JSON | none; no written rate limit; ETag works | daily | per release: `releaseDate`, `isLts`, `isEol`, `eolFrom`, `isEoas`, `eoasFrom`, `isMaintained`, `latest{name,date,link}` | the API is now **v1** (schema 1.2.1) with new field names. Old `https://endoflife.date/api/<slug>.json` (`cycle`, `eol`, `latest`, `lts`) still answers. Some fields are missing on some products: read with defaults | https://endoflife.date/docs/api/v1/ |
| endoflife.date slugs | confirmed 200: `php nodejs mysql mariadb redis nginx apache-http-server ubuntu debian almalinux magento laravel symfony wordpress drupal elasticsearch opensearch rabbitmq composer docker-engine postgresql python` (also `rocky-linux valkey openssl exim dovecot postfix haproxy memcached phpmyadmin roundcube plesk jquery`) | | | | | **`varnish` is renamed to `vinyl-cache`** (301 redirect). **`mage-os` does not exist** (404). `magento` rows have empty EOL dates on the newest releases | https://endoflife.date/api/v1/products |
| GitHub releases (Atom) | `https://github.com/<owner>/<repo>/releases.atom` ; `/releases/latest` (redirects to the tag) | Atom XML | none, **not counted in the API quota**; ETag | live | newest tag and date for any project | pre-releases are mixed in; tag names are not clean versions (`v1.2.3`, `release-1.2`) | https://docs.github.com/en/rest/releases/releases |
| GitHub releases (REST) | `GET https://api.github.com/repos/<owner>/<repo>/releases/latest` | JSON | 60/hour per IP without token; 5000/hour with free token; `If-None-Match` answers 304 | live | `tag_name`, `published_at`, `prerelease` | docs: 304 answers are free only for **authenticated** requests | https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api |
| Anitya (release-monitoring.org) | `https://release-monitoring.org/api/v2/projects/?name=nginx` , `/api/v2/versions/?project_id=5413` | JSON | reading: none; token only for writing; limits NOT CONFIRMED | hours | `latest_version`, `stable_versions[]` for about any upstream project | `latest_version` for nginx is the **mainline** (1.31.10), not stable: use `stable_versions` | https://release-monitoring.org/static/docs/api.html |
| Repology | `https://repology.org/api/v1/project/<name>` | JSON | none; **max 1 request/second**; over 1000/day must send a custom `User-Agent` with a repo link or use the dumps | hours | version of a package in every distro, `status` newest / outdated, `vulnerable` flag | key is the Repology project name, not the distro package name | https://repology.org/api |
| Docker Hub tags | `https://hub.docker.com/v2/repositories/library/<image>/tags/<tag>` | JSON | none; limit NOT CONFIRMED | live | `digest`, `last_updated`, `tag_last_pushed` | Hub API, not the registry | https://docs.docker.com/reference/api/hub/latest/ |
| OCI registry digest | token: `https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/<image>:pull` ; then `HEAD https://registry-1.docker.io/v2/library/<image>/manifests/<tag>` with `Accept: application/vnd.oci.image.index.v1+json` | header `docker-content-digest` | anonymous token; pulls limited to 100 per 6 hours per IP (docs); **HEAD does not count** | live | "a newer image exists" when the digest differs from the running one | must send the Accept header or the digest is for another manifest type. Header seen today said `100;w=3600` (window differs from the docs) | https://docs.docker.com/docker-hub/usage/pulls/ |
| Docker Official Images | `https://raw.githubusercontent.com/docker-library/official-images/master/library/<image>` | text (RFC 2822 style) | none | per release | every supported tag and its git commit (`Tags:` lines) | not JSON | https://github.com/docker-library/official-images |
| PHP | `https://www.php.net/releases/active.php` , `https://www.php.net/releases/states.php` , `https://www.php.net/releases/index.php?json` | JSON | none | per release | latest patch per branch; `active_support_end`, `security_support_end` | three files, three shapes. PHP 8.6 came out 2026-11-19 | https://www.php.net/releases/ |
| Node.js | `https://nodejs.org/dist/index.json` ; `https://raw.githubusercontent.com/nodejs/Release/main/schedule.json` | JSON | none | per release | every version with `lts` name and `security` flag; branch `start`, `lts`, `maintenance`, `end` dates | `lts` is `false` or a codename string | https://github.com/nodejs/Release |
| Packagist | `https://repo.packagist.org/p2/<vendor>/<pkg>.json` ; `https://packagist.org/api/security-advisories/?packages[]=<vendor>/<pkg>` ; `https://packagist.org/metadata/changes.json?since=<ts>` | JSON | none; send `If-Modified-Since`; add a contact in `User-Agent` | live | all versions, `abandoned` (+ replacement), advisories (PKSA id, CVE, `affectedVersions`) | p2 files are "minified": each version holds only the fields that changed (`"minified":"composer/2.0"`) | https://packagist.org/apidoc |
| PyPI | `https://pypi.org/pypi/<pkg>/json` , `https://pypi.org/pypi/<pkg>/<ver>/json` | JSON | none | live | `info.version`, `info.yanked`, `requires_python`; per-version `vulnerabilities[]` | vulnerabilities only on the per-version URL | https://docs.pypi.org/api/json/ |
| Symfony | `https://symfony.com/releases.json` , `https://symfony.com/releases/<x.y>.json` | JSON | none | per release | `lts`, `stable`, maintained branches; `latest_patch_version`, `eom`, `eol` | dates are `MM/YYYY` text | https://symfony.com/releases |
| WordPress | `https://api.wordpress.org/core/version-check/1.7/` ; `https://api.wordpress.org/core/stable-check/1.0/` ; `https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=<slug>` | JSON | none | per release | latest core + PHP / MySQL needs; every version marked `latest` / `outdated` / `insecure`; plugin latest version | `stable-check` is the quickest "is this core insecure" test. Plugin vulnerabilities are not here | https://codex.wordpress.org/WordPress.org_API |
| Drupal | `https://updates.drupal.org/release-history/drupal/current` (same for modules: `/release-history/<module>/current`) | XML | none | per release | `supported_branches`, releases with "Security update" terms | XML, not JSON | https://www.drupal.org/drupalorg/docs/apis/update-status-xml |
| Mage-OS | `https://repo.mage-os.org/p2/mage-os/product-community-edition.json` (`packages.json` for the index) | JSON (Composer v2) | none | per release | latest Mage-OS version | no EOL data anywhere (not on endoflife.date) | https://mage-os.org/ |
| npm registry | `https://registry.npmjs.org/<pkg>/latest` | JSON | none | live | `version` of the latest tag | see section A | https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md |
| crt.sh | `https://crt.sh/?q=<domain>&output=json` | JSON | none; no promise of service | live | every certificate issued for a domain (new subdomains, unexpected issuers) | **unstable: 502 on the first try today, 200 on the second**. Retry with back-off, never more than a few calls per minute | https://crt.sh/ |
| Cert Spotter | `https://api.certspotter.com/v1/issuances?domain=<d>&include_subdomains=true&expand=dns_names&expand=issuer` | JSON | works without key; free plan: 100 single-host queries/hour, **10 full-domain queries/hour** | live | same as crt.sh, stable; page with `after=<id>` | 10 domains per hour is slow for many customers: spread the calls over the day | https://sslmate.com/ct_search_api/ |

## Notes for the implementation

- One daily job, in this order: OSV zips (or `querybatch`) → KEV → EPSS file → Vulnrichment → Metasploit + Nuclei + Exploit-DB lists → endoflife.date `products/full` → vendor JSON for the products in use.
- Store `ETag` / `Last-Modified` for every URL and send them back; most sources answer 304.
- Send one honest `User-Agent` (`Sentinel/<version> (+contact URL)`). Repology and Packagist ask for it.
- Get one free GitHub token and one free NVD key. Without them the limits are per IP and easy to hit.
- Exploit signals to show per CVE, strongest first: KEV → Vulnrichment `Exploitation: active` → Metasploit module → Nuclei template → Exploit-DB entry → EPSS percentile.
- Not checked here: licences of each source for showing data to paying customers. OSV lists them per source.

## Verdict

| Item | Verdict | One reason |
|---|---|---|
| OSV API + bulk zips | use | free, no limits, covers npm + Packagist + distros + malware ids |
| `MAL-` malware ids from OSV (OpenSSF) | use | free way to catch Shai-Hulud-type packages for npm and PyPI in one call; clear `MAL-` prefix |
| osv-scanner v2 | use | one binary, reads all JS lockfiles + composer.lock, real offline mode |
| npm registry bulk advisory endpoint | maybe | works by plain HTTP and also flags malware, but OSV gives the same plus CVE ids |
| `npm audit --json --package-lock-only` | maybe | works from the lockfile alone, but needs Node on the Sentinel host; never use `--offline` |
| npm registry `dist-tags` / `time` / `deprecated` | use | gives "outdated" and "deprecated" with no CLI |
| `npm outdated`, `npm audit signatures` | skip | need an installed tree on the customer server |
| pnpm audit, yarn audit | skip | same data as the bulk endpoint, three different JSON shapes |
| Retire.js rule file | use | only source for old jQuery-style files in web roots; match centrally |
| lockfile-lint | maybe | useful idea, easier to re-write as a small check inside Sentinel |
| Socket, npq | skip | made for install time on developer machines; Socket free tier unclear |
| deps.dev v3 | maybe | good for licences and Scorecard; no Packagist |
| GitHub Advisory REST | maybe | fine with a free token; 60/hour without it is not enough |
| NVD API 2.0 | use | CVSS + CPE; get the free key |
| CVE List V5 delta | maybe | fastest "new CVE" signal, but records are thin |
| CISA KEV | use | already in use; allow the new `forensicTriage` field and 6-digit ids |
| CISA Vulnrichment (SSVC) | use | free "exploitation: active / poc" for CVEs not in KEV |
| EPSS daily file | use | one 3 MB file per day; note the new host name |
| Metasploit JSON, Nuclei `cves.json`, Exploit-DB CSV | use | three small files = "public exploit exists" flag |
| ENISA EUVD | maybe | free and open, odd date format, adds little over KEV + NVD |
| CIRCL Vulnerability-Lookup | maybe | handy single lookup, data quality mixed |
| VulnCheck KEV | maybe | more exploited CVEs, but needs a token and a licence check |
| inTheWild.io | skip | did not answer today |
| Shadowserver | maybe | free and valuable, but only for IP ranges you can prove you own |
| GreyNoise, AbuseIPDB | skip | 50 lookups/week and 1000/day; only matter if Sentinel reads logs |
| Debian tracker JSON, AlmaLinux errata, Alpine secdb, Red Hat API | maybe | Trivy already uses them; add only to show "fixed in" text |
| Ubuntu `cves.json` | skip | 504 errors today; use USN `notices.json` or OSV |
| endoflife.date API v1 | use | one 3 MB file answers EOL + latest for 489 products |
| php.net, nodejs.org, symfony.com, WordPress, Drupal JSON | use | exact, official, tiny, no key |
| Packagist p2 + advisories API | use | latest version, `abandoned`, PHP advisories |
| GitHub `releases.atom` | use | latest release of any project with no API quota |
| Anitya, Repology | maybe | good fallback for server software not on endoflife.date; watch the 1 request/second rule |
| Docker registry HEAD digest | use | free "newer image exists" check; HEAD does not use pull quota |
| Cert Spotter | maybe | stable, but 10 full-domain queries per hour |
| crt.sh | maybe | free and complete, but unstable; needs retries |
| cPanel TIERS.json + EA4 spec files | maybe | only source for EasyApache versions; needs custom parsing |
| CloudLinux errata | skip | no public JSON found |
