# Probe 2.0 — Plan 07: Config Advisor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The probe reads the configuration of every running container (PHP, PHP-FPM, MySQL/MariaDB, Redis/Valkey,
nginx, OpenSearch, Node, Varnish) without running anything, Sentinel stores the allow-listed values, merges the live
values of the data-store reads, and the project hub shows a Config tab with current value, recommended value, why,
vendor source link and one copyable snippet per runtime.

**Architecture:** Probe part `configfacts` (`probe/sentinel_probe/configfacts.py`, inventory only, root only) walks
`/proc`, groups processes by docker id, opens `/proc/<pid>/root` and reads fixed config paths with the vhost reader's
container helpers (`_container_read`, `_container_glob`, budgets), parses them with linear-time parsers and sends only
allow-listed keys in `meta/configs.json`. Sentinel ingests it into `config_facts` (`sentinel/configfacts.py`), merges
`mysql.vars` / `redis.config` results of `datastore_results` at read time (origin `live`), and
`sentinel/configrules.py` evaluates a fixed rule table — every rule with an https vendor source — into findings that
the Config tab (`sentinel/configtab.py`, template `project/config.html`) renders and that plan 08's `cfgnote` receives.

**Tech Stack:** probe: Python 3.9 stdlib only. Server: Python 3.12, FastAPI, SQLite, Jinja2, pytest. No new dependency,
no JS library.

**Spec:** `docs/superpowers/specs/2026-11-27-probe-2.0-design.md` §3, §5.4, §8.1, §9.2, §10, §13, §14, §16, §17;
rulings `.superpowers/sdd/2026-11-27-probe2/check-decisions.md` A7, A12, A14 (THAT FILE WINS over the design);
`.superpowers/sdd/2026-11-27-probe2/check-ai.md` advisor URL table.

### Consumes from earlier plans

| Name | Defining plan | Design section |
|---|---|---|
| `kit.collector(name, *, kinds, budget, after, needs_root, reads, commands, config)`, `kit.Ctx` (`cfg, kind, mode, root, state, legacy, now, deadline, put, share`), `kit.left(ctx)`, `kit.run_collectors(ctx)`, `kit.registry()`, capability statuses `ok`/`empty`/`partial`/`needs-root` | 01 | §4.2 |
| legacy names reached through `ctx.legacy` (all in `probe/probe.py` at 3efb823 or the common module pasted before it): `read_nofollow(path: str, limit: int = 1 << 20, dir_fd: int \| None = None) -> str \| None`, `note(name, status, reason="")` (near line 828), `RE_DOCKER_ID` (near line 1114), `CONTAINER_CONF` (near line 1116), `_container_open(root: int, rel: str) -> tuple[int, str]` (near line 1363), `_budget(until: float \| None = None) -> dict` (near line 1397, key `"cut"` names the limit hit), `_container_read(root: int, rel: str, shown: str, budget: dict \| None = None) -> tuple[str, str] \| None` (near line 1449: refuses `proc`/`sys`/`dev`, untrusted links, files > 1 MB), `_container_glob(root: int, rel_dir: str, pattern: str, label: str, budget: dict \| None = None) -> list[tuple[str, tuple[str, str]]]` (near line 1478; flat directory, `fnmatch` pattern) | 1.x, kept by 01 | §13, recon-probe §3.4 |
| `probe/sentinel_probe/all.py` (one import line per part), `probe/build.py`, `tests/probeload.py` `load(payload=PROBE, name=None, hooks=True)` → legacy module with `.v2: dict[str, module]` | 01 | §4.1 |
| `tests/probe_part_fixture.py` `run_probe_part(probe, name, tmp_path, answers, *, euid=1000, mode="dry-run", kind="audit", cfg=None, share=None, monkeypatch) -> (Ctx, calls)` (ctx from `kit.make_ctx("audit", …, tmp_path / "staging", …)`; members land in `tmp_path / "staging"`) | 03 | §17 |
| `sentinel/meta.py` `Member(name, max_bytes, handler)`, `register(member)`, `load_json(path, max_bytes)`, `s(v, n)`, `i(v, lo, hi)`, `lst(v, n)`, `name(v)`, `receive(conn, settings, server, unpacked, manifest) -> dict[str, str]`; handler signature `handler(conn, settings, server, path, name, collected_at) -> None` (writes via `conn.execute` only, never commits); handler modules are imported by ONE line each in `sentinel/metaparts.py` | 01 | §8.2 |
| `sentinel/projecthub.py` `Tab(id, label, icon, order, perm="", build=None, template="", badge=None)` with `build(request, hub) -> dict` and `badge(hub) -> str \| None`, `register_tab(tab)`, `memo(hub, name, fn)`, `Hub(conn, settings, user, srv, snap, area, project=None, links=None, cache={})` (`area["key"]` = project key; `user` may be `None` for the server-wide view of plan 08); tabs registered in `sentinel/routes/project.py` under the comment `# ---- project tabs ----`; template `project/_base.html` block `tab`; macro `empty(icon, title, text)`; route `GET /project/{key}/{tab}` (tests use `/s/redwood-staging/project/{key}/{tab}`); order slot of `config` = 70 | 02 | §9.2 |
| `tests/seed_rich.py` `rich_app(tmp_path, **kw) -> (app, settings, conn)`, `ROLES = ("own", "mm", "dd", "vv")`; `tests/roles_fixture.py` `roles_app(tmp_path) -> (app, s, c)`, `as_user(app, name)`, `user(c, name)` (server 1 `redwood-staging`: projects `alpha` (container `alpha-php`), `beta` (`beta-php`); server 2 `meridian`: `gamma` (`gamma-php`); `dd` developer and `vv` viewer of alpha only, `v0` viewer of nothing) | 02, 1.x | §17 |
| `ctx.share["topology"]` = the `meta/topology.json` dict, `containers[]` with `name`, `id` (64 hex), `state`, `mem_limit` (int bytes, 0 = none), `cpus` (float, 0 = none); collector name `topology` | 03 | §5.2 |
| tables `projects(server_id, key, name, path, kind, facts, …, gone_at)` (`facts` JSON with `stores[]` = `{"store","role","target",…}`, role `db`/`cache`/`session`/…, `target` = container name) and `containers(server_id, name, project_key, …, gone_at)`; column `servers.env TEXT NOT NULL DEFAULT ''` (`production`\|`staging`\|`dev`\|`''`) | 03 | §5.3, §8.1 |
| table `datastore_results(server_id, project_key, store, check_id, at, status, data)`; check ids `mysql.version`, `mysql.vars`, `redis.config`; status `ok` OR `finding` (plan 05: `finding` = `ok` + findings; `error`/`denied` rows are skipped); `data` = `{"rows", "columns", "error", "findings", "target"}` (plan 05 "Produces"): `mysql.version` `rows = [["10.11.6-MariaDB-0+deb12u1"]]` (ONE value), `mysql.vars` up to 13 `[name, value]` pairs (lower-case, underscores), `redis.config` `[name, value]` pairs in `CONFIG_NAMES` order then `["auth_required", "yes"\|"no"]`, `save` = `off`\|`default`\|`on`, `denied` has `rows = []`; Task 7 `live_rows` also stays tolerant of `{"rows": [{"name"\|"Variable_name": …, "value"\|"Value": …}]}` and a flat `{name: value}` object | 05 | §8.1, §14, A7 |
| `project_links.env` — OPTIONAL later-plan dependency (plan 10 runs after this plan): read only when `_has_table(conn, "project_links")` and the value is in `ENVS`; fallback `servers.env` (plan 03), then `""` (Task 12 `env_of`); every test of this plan passes without the table | 10 (optional) | §8.1 |

### Produces for later plans

| Name | Used by | What |
|---|---|---|
| probe part / capability `configfacts`, member `meta/configs.json` (cap 2 MiB) | 08, 11 | §13 document, schema in Task 5 |
| table `config_facts` (exact §8.1 DDL, constant `CONFIG_TABLES` in `sentinel/db.py`) | 08, 10 | |
| `configfacts.load(conn, server_id, project_key, containers: list[str]) -> dict` (shape in Task 7), `configfacts.ALLOWED_KEYS`, `configfacts.RUNTIMES`, `configfacts.handle` | 08 | file + live values with origin |
| `configrules.Rule`, `configrules.RULES`, `configrules.SOURCES`, `configrules.DEFAULTS`, `configrules.size(v, redis=False) -> int \| None`, `configrules.flag(v) -> bool \| None` | 08 | rule table |
| `configrules.evaluate(hub) -> list[dict]`, `configrules.evaluate_facts(facts, stores, kind, env) -> list[dict]` | 08 (report `config` block) | findings |
| `configrules.report(hub) -> dict` (`facts`, `rows`, `env`, `kind`; memo `configrules`), `configrules.env_of(hub)`, `configrules.kind_of(hub)` | 08 | Task 12 |
| `configrules.counts(findings) -> dict[str, int]` keys `high`, `medium`, `low`, `unknown`, `env` | 08 (report, Overview tile) | |
| `configrules.snippet(findings, runtime) -> str` | 08 | |
| `configrules.facts_for_ai(hub) -> dict` — the exact `cfgnote` input (shape in Task 14) | 08 | |
| `configtab.TAB` (`Tab(id="config", …)`), template `sentinel/templates/project/config.html` | 02 crawler | |

## Global Constraints

- Probe code: Python 3.9 stdlib only, `from __future__ import annotations` at the top of every new probe module; no
  `match` statement.
- Probe rule 2: never follow a symlink out of the container tree; read container files ONLY through
  `ctx.legacy._container_read` / `ctx.legacy._container_glob` (they refuse `proc`, `sys`, `dev`, untrusted links and
  files over 1 MB); `/proc/<pid>/{comm,cmdline,environ,cgroup}` and `/proc/self/ns/mnt` only through
  `ctx.legacy.read_nofollow` / `os.readlink`.
- Nothing is executed by `configfacts`: its collector declares `commands=()`.
- Collector never raises; budget overrun → capability `partial` (kit). Plain user → capability `needs-root`, no
  error, nothing under `/proc/<pid>/root` opened and no member written (the collector is declared
  `needs_root=True`).
- Secrets never enter facts: `requirepass` → `"set"`/`"unset"`; `disable_functions` → `"set"`/`"unset"`; from
  `/proc/<pid>/environ` only the names in `ENV_ALLOW` are kept, every other name and value is dropped in memory; a
  `--requirepass x` command-line flag becomes `"set"`.
- Bundle is untrusted on Sentinel: every value read via `meta.s/i/lst/name`, keys only from `ALLOWED_KEYS`, values
  ≤ 200 chars, ≤ 20 files per runtime, paths ≤ 512.
- `PROBE_VERSION` stays `"1.9.0"`. After every probe change run `.venv/bin/python probe/build.py` and commit the
  rebuilt `probe/sentinel-probe.py`.
- Tables only `CREATE TABLE IF NOT EXISTS` in a new constant appended with `TABLES += CONFIG_TABLES` in
  `sentinel/db.py` (right after the `TABLES = (...)` assignment near line 387 at 3efb823, the way plan 05 adds
  `READS_TABLES`). No foreign keys. Shared files (`sentinel/db.py`, `sentinel/metaparts.py`,
  `sentinel/routes/project.py`, `probe/sentinel_probe/all.py`, `tests/seed_rich.py`): only ADD lines.
- Tables or columns of other plans that may be missing at run time (`project_links`, `datastore_results`,
  `servers.env`) are read only after a check (`_has_table(conn, name)`, `"env" in srv.keys()`); missing → `""` /
  no live values, never an exception.
- Web: CSP `script-src 'self'; style-src 'self'` — no inline script, no `style=""`, no `on*=` (tests/test_style.py);
  page works without JS; copy buttons use the existing `data-copy="#id"` pattern of `sentinel/static/v2/app.js`
  (see `sentinel/templates/area.html:116`); icon `sliders` (`i-sliders` exists in `sentinel/static/v2/icons.svg`).
- Every recommendation comes from a rule with an https `source` in `configrules.SOURCES`; the tab never shows more
  than the rule says (no free-text advice, no AI number). No events are raised by this plan.
- Memory values: container limit when the container has one (`mem_limit > 0`), else host `mem_total` from the same
  bundle.
- Suite: `.venv/bin/python -m pytest -q` green at the end of every task. One commit per task, message
  `feat(config): …`. Do not push.
- When a consumed name from plans 01/02/03/05 differs in the plan file that was really written, keep this plan's
  assertions and adapt the call to the real name; never weaken an assertion. When plan 03's `projects` or
  `containers` DDL has more `NOT NULL` columns without default than the test inserts here use, fill them with `''`
  (text) or `0` (integer) or `now()` (`*_at`, `*_seen`).

## Review Focus

- A container whose php.ini does not exist (official `php:*-fpm` image ships only `php.ini-production`): values
  must come from PHP's documented defaults (`display_errors` = `"1"`) and the finding must say origin `default`,
  not crash or show nothing. Test in Task 12 (`test_missing_phpini_uses_default`).
- CLI PHP ≠ website PHP: on Debian layouts the probe must read `etc/php/<v>/fpm/` when php-fpm runs, `apache2/` when
  apache2 runs, and `cli/` only as last resort, marked `flavour: "cli"`; the tab must say so. Tests in Task 3
  (`test_php_sapi_prefers_fpm`) and Task 15 (`test_tab_warns_cli_php`).
- Redis inside the official Docker image (compiled `protected-mode no`, no config file): no default may be used for
  protected-mode; the rule is `unknown` until a file or live value exists. Test in Task 11
  (`test_protected_mode_never_from_default`).
- Hostile container files (2 MB of `[[[[`, a 1 MB single line, NUL bytes, a symlink to `/etc/shadow`): parsers are
  linear, reading is capped, the link is refused. Tests in Task 1 (`test_parsers_linear_time`) and Task 3
  (`test_symlink_out_of_root_refused`).
- An old 1.9 probe (no `meta/configs.json`): the tab shows the empty state naming the probe part `configfacts`, never
  a 500, and the badge is absent. Test in Task 15 (`test_tab_empty_for_old_probe`).

## Decisions this plan makes (the design left them open or the vendor page disagrees)

| # | Decision | Why |
|---|---|---|
| D-a | PHP runtime entry carries `flavour` = `fpm` \| `apache2` \| `cli` \| `docker` (official image layout `usr/local/etc/php`, same ini for every SAPI) | design gives `flavour` only for redis/mysql; this carries the CLI ≠ FPM trap |
| D-b | MySQL keys are stored with underscores (`bind_address`, `skip_name_resolve`), dashes in files and flags are normalised | live `SHOW GLOBAL VARIABLES` names use underscores; file and live values must merge on one key |
| D-c | Live values are merged at read time (`configfacts.load`), not written into `config_facts` | plan 05 owns `datastore_results`; no write path into another plan's ingest |
| D-d | Container-level facts are rows with runtime `container` (keys `mem_limit`, `cpus`), host facts rows with container `""`, runtime `host` (keys `mem_total`, `cpus`); runtime meta in reserved keys `@version`, `@flavour`, `@files` (JSON list) | §8.1 has one table only |
| D-e | `Rule` gets one extra defaulted field `when: Callable = None` (`when(ctx) -> bool`, False = rule not listed) | role, flavour, kind-exclusion and version conditions of §13 need it |
| D-f | `ok` may return `None` = "unknown" (shown, not a failure) | §13 "unknown, not failures" |
| D-g | "php all kinds" rules `opcache.max_accelerated_files ≥ 20000` and `realpath_cache_size ≥ 4096K` apply to `laravel`/`symfony` only (Symfony page), recommended `32531` / `4096K` | the only vendor page for these values is Symfony's; it says `max_accelerated_files = 32531` (PHP rounds 20000 up to the prime 32531 anyway, opcache.configuration page) |
| D-h | Dropped: "pm not static under 1 GiB" | no vendor page gives this; php.net only defines `static` |
| D-i | Redis `maxmemory` ok when set and ≤ 90 % of memory, recommended 80 % | Redis admin page: "if you think you have 10 GB of free memory, set it to 8 or 9"; no vendor page says 75 % |
| D-j | OpenSearch `xmx ≤ 31 GiB` dropped, `xmx ≤ 50 %` kept | the OpenSearch install page says "half of the system RAM", nothing about 31/32 GB |
| D-k | `pm.max_requests` ok when > 0, recommended `500` | php.net: "useful to work around memory leaks"; the number 500 is the design's, shown as an example ("500 (any value > 0)") |
| D-l | `max_connections` memory rule uses the documented per-thread defaults: MySQL 8.0 `sort_buffer_size` 262144 + `join_buffer_size` 262144 + `read_buffer_size` 131072 + `read_rnd_buffer_size` 262144 + `thread_stack` 1048576 = 1966080 bytes; MariaDB `sort_buffer_size` 2097152 + `join_buffer_size` 262144 + `read_buffer_size` 131072 + `read_rnd_buffer_size` 262144 + `thread_stack` 299008 = 3051520 bytes | those variables are not in the §13 allow-list; values from the MySQL 8.0 and MariaDB system-variable pages (fetched 2026-11-28) |
| D-m | No rule on `innodb_redo_log_capacity` (the §13 list has none); `@version` is still collected so a later rule can use the 8.0.30 guard | |
| D-n | Overview tile = the Config tab's badge (failing high+medium count) plus `counts()` for plan 03/08 | plan 02/03 Overview tile API not written when this plan was made |
| D-o | OPcache counts as loaded when a read ini file has a `zend_extension` line containing `opcache`, or PHP `@version` ≥ 8.5 (built in); otherwise the probe sends `opcache.enable` = `"0"`. `xdebug` = `"yes"` when a `zend_extension` line contains `xdebug`, else `"no"` | official `php:*` images load OPcache only after `docker-php-ext-enable opcache`; php.net's default `opcache.enable 1` means nothing when the extension is absent |
| D-p | `ENV_ALLOW` also keeps `PHP_VERSION`, `REDIS_VERSION`, `VALKEY_VERSION` (version only, regex `^[0-9][0-9A-Za-z.+~:-]{0,39}$`) | design names no version source for PHP/Redis; official images set these |
| D-q | `include` lines of redis.conf, `!include`/`!includedir` of my.cnf and nginx `include` are NOT followed; the fixed directory lists of Task 3 are read instead | rule 2 (no path outside fixed lists); linear cost |
| D-r | Redis role comes from the project's `stores[]` whose `target` is the redis container: `cache`, `session`, both → `mixed`, none → `""`; role-bound redis rules are not listed when the role is `""` | §13 rules are per role; the design has no other role source |
| D-s | `fpm.max_children` and `php.memory_vs_container` cite `docker_res` (OOM killer) as source; the 256 MiB reserve and the 256 MiB worker cap are the design's arithmetic, shown in `why` | no vendor page gives a max_children formula; the vendor fact is "a container over its limit is killed" |
| D-t | Severity `info` exists (container CPU limit); `counts()` does not count `info` | §13 marks it "(info)"; counts keys are fixed by plan 08 |
| D-u | Host runtimes (container `""`, e.g. a host MySQL) are stored but not shown in a project tab; only the project's containers and its store targets are evaluated | the design scopes the tab to the project; a host service has no project link |

## Vendor sources (each fetched with HTTP 200 on 2026-11-27 and again on 2026-11-28; quote = text found on the page)

| Key in `SOURCES` | URL | Quote used |
|---|---|---|
| `php_errors` | https://www.php.net/manual/en/errorfunc.configuration.php | display_errors default "1"; "should never be used on production systems" |
| `php_hiding` | https://www.php.net/manual/en/security.hiding.php | "Setting expose_php to Off in php.ini prevents this" |
| `php_core` | https://www.php.net/manual/en/ini.core.php | defaults memory_limit "128M", realpath_cache_size "4M", realpath_cache_ttl "120", upload_max_filesize "2M" |
| `php_opcache` | https://www.php.net/manual/en/opcache.configuration.php | defaults enable 1, memory_consumption 128, interned_strings_buffer 8, max_accelerated_files 10000, validate_timestamps 1, save_comments 1; prime set {…16229, 32531…} |
| `php_fpm` | https://www.php.net/manual/en/install.fpm.configuration.php | pm.max_requests "useful to work around memory leaks"; default 0 |
| `adobe_php` | https://experienceleague.adobe.com/en/docs/commerce-operations/installation-guide/prerequisites/php-settings | memory_limit 1G / 2G debugging; realpath_cache_size=10M, realpath_cache_ttl=7200; "Enable opcache.save_comments, which is required" |
| `adobe_sw` | https://experienceleague.adobe.com/en/docs/commerce-operations/performance-best-practices/software | opcache.memory_consumption=512, max_accelerated_files=60000, validate_timestamps=0; "active xDebug module … up to 30%" |
| `symfony` | https://symfony.com/doc/current/performance.html | memory_consumption 256, max_accelerated_files 32531, interned_strings_buffer 32, realpath_cache_size 4096K, realpath_cache_ttl 600, validate_timestamps 0 + "After each deployment, you must empty and regenerate the cache of OPcache" |
| `docker_res` | https://docs.docker.com/engine/containers/resource_constraints/ | OOM killer; "If the -m flag isn't set, the host can run out of memory"; `--cpus` |
| `mysql_innodb` | https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/innodb-parameters.html | "On a dedicated database server, you might set the buffer pool size to 80%"; "The default setting of 1 is required for full ACID compliance" |
| `mysql_dedicated` | https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/innodb-dedicated-server.html | auto buffer pool: 1–4 GB → memory × 0.5, > 4 GB → × 0.75 |
| `mysql_memory` | https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/memory-use.html | "Each thread … requires some thread-specific space" |
| `mysql_vars` | https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/server-system-variables.html | defaults max_connections 151, sort_buffer_size 262144, join_buffer_size 262144, read_buffer_size 131072, read_rnd_buffer_size 262144, thread_stack 1048576, local_infile OFF, slow_query_log OFF, skip_name_resolve OFF |
| `mysql_slow` | https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/slow-query-log.html | "By default, the slow query log is disabled" |
| `mysql_dns` | https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/host-cache.html | "you might be able to improve performance … by enabling skip_name_resolve" |
| `mysql_local` | https://docs.oracle.com/cd/E17952_01/mysql-8.0-en/load-data-local-security.html | "By default, local_infile is disabled" |
| `mariadb_vars` | https://mariadb.com/docs/server/server-management/variables-and-modes/server-system-variables | local_infile default ON; sort_buffer_size 2M (2097152); thread_stack 299008; max_connections 151 |
| `redis_admin` | https://redis.io/docs/latest/operate/oss_and_stack/management/admin/ | "Set an explicit maxmemory … if you think you have 10 GB of free memory, set it to 8 or 9" |
| `redis_evict` | https://redis.io/docs/latest/develop/reference/eviction/ | allkeys-lru "very common case"; volatile-* "single Redis instance for both caching and … persistent keys"; noeviction |
| `redis_persist` | https://redis.io/docs/latest/operate/oss_and_stack/management/persistence/ | "No persistence … This is sometimes used when caching" |
| `redis_security` | https://redis.io/docs/latest/operate/oss_and_stack/management/security/ | protected mode; requirepass |
| `redis_conf` | https://raw.githubusercontent.com/redis/redis/7.2/redis.conf | `save ""` disables snapshots; default saves; default `maxmemory-policy noeviction` |
| `cm_redis` | https://github.com/colinmollenhour/Cm_Cache_Backend_Redis/blob/master/README.md | "The recommended maxmemory-policy is volatile-lru" |
| `nginx_http` | https://nginx.org/en/docs/http/ngx_http_core_module.html | server_tokens default on; client_max_body_size default 1m, 413 |
| `nginx_core` | https://nginx.org/en/docs/ngx_core_module.html | worker_processes default 1, "setting it to the number of available CPU cores would be a good start (the value auto …)" |
| `nginx_gzip` | https://docs.nginx.com/nginx/admin-guide/web-server/compression/ | "To enable compression, include the gzip directive with the on parameter" |
| `opensearch_heap` | https://docs.opensearch.org/latest/install-and-configure/install-opensearch/index/ | "-Xms1g -Xmx1g … half of the system RAM … Xms and Xmx to the same value" |
| `node_env` | https://nodejs.org/en/learn/getting-started/nodejs-the-difference-between-development-and-production | "Always run your Node.js with the NODE_ENV=production set" |
| `node_cli` | https://nodejs.org/api/cli.html | "On a machine with 2 GiB of memory, consider setting this to 1536" (75 %) |

`dev.mysql.com` answers 403 to scripts; the `docs.oracle.com/cd/E17952_01/mysql-8.0-en/` mirror of the same manual is
used (it is the URL in check-ai.md).

## File map

| File | Responsibility |
|---|---|
| `probe/sentinel_probe/configfacts.py` (create) | parsers, process scan, runtime readers, collector `configfacts` |
| `probe/sentinel_probe/all.py` (add 1 line) | import the part |
| `probe/sentinel-probe.py` (rebuilt) | generated zipapp |
| `sentinel/db.py` (add lines) | `CONFIG_TABLES`, `TABLES += CONFIG_TABLES` |
| `sentinel/configfacts.py` (create) | ingest handler, `load`, live merge |
| `sentinel/metaparts.py` (add 1 line) | `from . import configfacts  # noqa: F401  (meta/configs.json)` |
| `sentinel/configrules.py` (create) | `Rule`, helpers, `DEFAULTS`, `SOURCES`, `RULES`, `evaluate`, `counts`, `snippet`, `facts_for_ai` |
| `sentinel/configtab.py` (create) | tab build, badge, `TAB` |
| `sentinel/templates/project/config.html` (create) | the tab |
| `sentinel/routes/project.py` (add 2 lines) | import `configtab`; `projecthub.register_tab(configtab.TAB)` under `# ---- project tabs ----` |
| `tests/test_configfacts_probe.py` (create) | probe tests |
| `tests/test_configfacts_ingest.py` (create) | ingest + live merge tests |
| `tests/test_configrules.py` (create) | rule tests |
| `tests/test_configtab.py` (create) | page, roles, leaks |
| `tests/seed_rich.py` (add lines) | config facts for the crawler |

## Tasks

1. Probe parsers (ini, fpm pools, cnf, redis, nginx, JVM/Node/Varnish options, flags)
2. Probe process scan and environment allow-list
3. Probe PHP and PHP-FPM readers (SAPI choice, OPcache/xdebug, values filter)
4. Probe MySQL, Redis, nginx, OpenSearch, Node, Varnish readers
5. Probe collector `configfacts`, `meta/configs.json`, host memory
6. Server table `config_facts` and ingest handler
7. Server live merge and `configfacts.load`
8. `configrules` core: `Rule`, `size`, `flag`, `human`, `SOURCES`, `DEFAULTS`, registry checks
9. Rules: PHP
10. Rules: PHP-FPM and MySQL/MariaDB
11. Rules: Redis/Valkey, nginx, OpenSearch, Node, container
12. `evaluate_facts`, `evaluate(hub)`, environment and unknown handling, `counts`
13. `snippet(findings, runtime)`
14. `facts_for_ai(hub)` — the `cfgnote` input
15. Config tab, badge, empty state, role tests
16. Scope-leak test and rich seed
17. Final check: build, whole suite, 1.9 probe bundle

---

### Task 1: Probe parsers

**Files:**
- Create: `probe/sentinel_probe/configfacts.py`
- Modify: `probe/sentinel_probe/all.py` (add `from . import configfacts  # noqa: F401`)
- Test: `tests/test_configfacts_probe.py`

**Interfaces:**
- Consumes: nothing (pure functions).
- Produces (all in `probe/sentinel_probe/configfacts.py`):
  - `LINE_MAX = 4096` (a longer line is skipped), `VALUE_MAX = 200`
  - `parse_ini(text: str) -> tuple[dict[str, str], list[str]]` — PHP ini: `key = value`, `;`/`#` comments,
    `[section]` lines ignored, surrounding `"`/`'` stripped, last value wins; second item = every `zend_extension`
    value in file order (not in the dict).
  - `parse_fpm(text: str) -> dict[str, dict[str, str]]` — pool name → its `key = value` pairs; `[global]` dropped;
    lines before the first section dropped.
  - `parse_cnf(text: str) -> dict[str, str]` — only sections matching `^(mysqld|mariadbd?|server)(-[0-9.]+)?$`;
    key lower-cased, `loose-` prefix dropped, `-` → `_`; a bare key (no `=`) → `"ON"`; `!include*` lines ignored.
  - `parse_redis(text: str) -> dict[str, str]` — `key value…` lines, key lower-cased, value quotes stripped;
    `save`: processed in order, `save ""` → `"off"`, any other `save …` → `"on"`, absent when no save line;
    `requirepass` → `"set"` (non-empty) / `"unset"`; `include`, `rename-command`, `user`, `masterauth`,
    `masteruser` lines dropped (a secret never reaches the dict).
  - `parse_nginx(text: str) -> dict[str, str]` — directives `name args;` in main, `events` and `http` context only
    (block-name stack `[]`, `["events"]`, `["http"]`); `#` comments; nested `server`/`location` ignored; first
    occurrence wins (nginx rejects duplicates in one context); stack depth capped at 64 (deeper text ignored).
  - `parse_jvm(text: str) -> dict[str, str]` — lines of `jvm.options`; an optional `\d+(-\d*)?:` version prefix
    dropped; `-Xms<size>` → `"xms"`, `-Xmx<size>` → `"xmx"`; last wins.
  - `parse_java_opts(value: str) -> dict[str, str]` — same keys from a space-separated environment value.
  - `parse_node_opts(value: str) -> str | None` — the number of `--max-old-space-size=<n>` (last wins).
  - `parse_varnish(argv: list[str]) -> str | None` — the value of `-s <v>` or `-s<v>` (first one).
  - `parse_flags(argv: list[str], runtime: str) -> dict[str, str]` — `mysql`: `--key=value` / bare `--key` (→
    `"ON"`), normalised like `parse_cnf`; `redis`: `--key value` pairs; a `requirepass` value becomes `"set"`.

Every parser removes `\0` and makes one pass (ini, fpm, cnf, redis, jvm: line by line, skipping lines longer than
`LINE_MAX`; nginx: one character scan that splits on `;`, `{`, `}`, `#`…end of line, tokens longer than
`LINE_MAX` dropped); no regex with nested quantifiers.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_configfacts_probe.py
import json
import os
import time

from tests import probeload

P = probeload.load()
cf = P.v2["configfacts"]


def test_parse_ini_last_wins_and_extensions():
    vals, zext = cf.parse_ini('memory_limit = 128M\n; c\n[PHP]\nmemory_limit="1G"\n'
                              'zend_extension=opcache.so\nzend_extension = /usr/lib/xdebug.so\n#x=1\n')
    assert vals == {"memory_limit": "1G"}
    assert zext == ["opcache.so", "/usr/lib/xdebug.so"]


def test_parse_fpm_pools():
    pools = cf.parse_fpm("pm = x\n[global]\npid = /run/x\n[www]\npm = dynamic\npm.max_children = 5\n"
                         "php_admin_value[memory_limit] = 256M\n[api]\npm = static\n")
    assert pools == {"www": {"pm": "dynamic", "pm.max_children": "5", "php_admin_value[memory_limit]": "256M"},
                     "api": {"pm": "static"}}


def test_parse_cnf_sections_and_flags():
    v = cf.parse_cnf("[client]\nmax_connections=1\n[mysqld]\nmax-connections = 500\nskip-name-resolve\n"
                     "loose-local-infile=0\n!includedir /etc/mysql/conf.d/\n[mariadb]\ninnodb_buffer_pool_size=2G\n")
    assert v == {"max_connections": "500", "skip_name_resolve": "ON", "local_infile": "0",
                 "innodb_buffer_pool_size": "2G"}


def test_parse_redis_save_and_secret():
    v = cf.parse_redis('save 900 1\nsave ""\nrequirepass "s3cret"\nmasterauth m4ster\nmaxmemory 2gb\n'
                       'protected-mode no\n')
    assert (v["save"], v["requirepass"], v["maxmemory"], v["protected-mode"]) == ("off", "set", "2gb", "no")
    assert "s3cret" not in json.dumps(v) and "m4ster" not in json.dumps(v)
    assert cf.parse_redis('save ""\nsave 60 100\n')["save"] == "on"
    assert "save" not in cf.parse_redis("maxmemory 1mb\n")
    assert cf.parse_redis('requirepass ""\n')["requirepass"] == "unset"


def test_parse_nginx_main_events_http_only():
    t = ("worker_processes auto; # c\nevents { worker_connections 1024; }\nhttp {\n gzip on;\n"
         " server_tokens off;\n client_max_body_size 64m;\n server { client_max_body_size 1m; gzip off; }\n}\n")
    assert cf.parse_nginx(t) == {"worker_processes": "auto", "worker_connections": "1024", "gzip": "on",
                                 "server_tokens": "off", "client_max_body_size": "64m"}


def test_parse_jvm_node_varnish_flags():
    assert cf.parse_jvm("-Xms1g\n# -Xmx9g\n8-:-Xmx2g\n") == {"xms": "1g", "xmx": "2g"}
    assert cf.parse_java_opts("-Dx=1 -Xms512m -Xmx512m") == {"xms": "512m", "xmx": "512m"}
    assert cf.parse_node_opts("--enable-source-maps --max-old-space-size=1536") == "1536"
    assert cf.parse_node_opts("--inspect") is None
    assert cf.parse_varnish(["varnishd", "-a", ":80", "-s", "malloc,256m"]) == "malloc,256m"
    assert cf.parse_varnish(["varnishd", "-smalloc,1G"]) == "malloc,1G"
    assert cf.parse_flags(["mysqld", "--max-connections=300", "--skip-name-resolve", "x"], "mysql") == \
        {"max_connections": "300", "skip_name_resolve": "ON"}
    assert cf.parse_flags(["redis-server", "/etc/redis.conf", "--maxmemory", "1gb", "--requirepass", "pw"],
                          "redis") == {"maxmemory": "1gb", "requirepass": "set"}


def test_parsers_linear_time():
    bad = ["[" * (2 << 20), "x" * (1 << 20), "a=b\0\n" * 200000, "{" * 300000 + "}" * 300000,
           "k = v\n" * 400000, "save " + '"' * (1 << 20)]
    t0 = time.monotonic()
    for text in bad:
        cf.parse_ini(text), cf.parse_fpm(text), cf.parse_cnf(text), cf.parse_redis(text)
        cf.parse_nginx(text), cf.parse_jvm(text), cf.parse_java_opts(text), cf.parse_node_opts(text)
    assert time.monotonic() - t0 < 5.0
    assert cf.parse_nginx("{" * 300000) == {}
```

- [ ] **Step 2: Run** `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configfacts_probe.py`
  — Expected: FAIL with `KeyError: 'configfacts'`.

- [ ] **Step 3: Implement** the names above in `probe/sentinel_probe/configfacts.py` (header
  `from __future__ import annotations`, docstring "Config facts (design §13): allow-listed settings of the runtimes
  in every container, read from files, nothing executed."), add the `all.py` line.

- [ ] **Step 4: Run** the command of Step 2 — Expected: 7 passed.

- [ ] **Step 5: Commit** `git add probe/sentinel_probe/configfacts.py probe/sentinel_probe/all.py probe/sentinel-probe.py tests/test_configfacts_probe.py && git commit -m "feat(config): probe parsers for php, fpm, my.cnf, redis, nginx, jvm"`

### Task 2: Probe process scan and environment allow-list

**Files:**
- Modify: `probe/sentinel_probe/configfacts.py`
- Test: `tests/test_configfacts_probe.py` (append)

**Interfaces:**
- Consumes: `ctx.legacy.read_nofollow`, `ctx.legacy.RE_DOCKER_ID` (passed in as `legacy`).
- Produces:
  - `PROC = "/proc"`, `PROCS_MAX = 5000` (pid directories looked at), `ARGV_MAX = 64` (arguments kept, each cut to
    512 chars), `ENV_ALLOW = ("NODE_ENV", "NODE_OPTIONS", "OPENSEARCH_JAVA_OPTS", "ES_JAVA_OPTS", "MARIADB_VERSION",
    "MYSQL_VERSION", "MYSQL_MAJOR", "PHP_VERSION", "REDIS_VERSION", "VALKEY_VERSION")`
  - `COMM_RUNTIME: tuple[tuple[re.Pattern, str], ...]` in this order: `^php-fpm[0-9.]*$` → `php-fpm`,
    `^(apache2|httpd)$` → `apache2`, `^php[0-9.]*$` → `php-cli`, `^(mysqld|mariadbd)$` → `mysql`,
    `^(redis-server|valkey-server)$` → `redis`, `^nginx$` → `nginx`, `^node$` → `node`, `^varnishd$` → `varnish`;
    `java` → `opensearch` only when an argument equals `org.opensearch.bootstrap.OpenSearch` or
    `org.elasticsearch.bootstrap.Elasticsearch`.
  - `scan(legacy, proc: str = PROC) -> list[dict]` — one dict per `(cid, runtime)`, the lowest pid kept:
    `{"pid": int, "comm": str, "runtime": str, "argv": list[str], "cid": str, "env": dict[str, str]}`; `cid` = the
    first 12 hex of `RE_DOCKER_ID` in `<pid>/cgroup` when `<pid>/ns/mnt` differs from `<proc>/self/ns/mnt`, else
    `""` (host). Reads `comm` (64 B), `cmdline` (64 KiB), `cgroup` (64 KiB), `environ` (128 KiB) with
    `legacy.read_nofollow`; a process whose `comm` cannot be read is skipped; `env` keeps only `ENV_ALLOW` names,
    each value cut to `VALUE_MAX`; the whole environ text is dropped after the loop.

- [ ] **Step 1: Write the failing tests** (helpers at the top of the test file, used again by Tasks 3–5)

```python
A, B, C = "a" * 64, "b" * 64, "c" * 64


def fake_proc(tmp_path, procs):
    """procs: [(pid, comm, argv, cid or "", environ dict)] -> path of a fake /proc."""
    proc = tmp_path / "proc"
    (proc / "self" / "ns").mkdir(parents=True)
    os.symlink("mnt:[1]", proc / "self" / "ns" / "mnt")
    for pid, comm, argv, cid, env in procs:
        d = proc / str(pid)
        (d / "ns").mkdir(parents=True)
        (d / "root").mkdir()
        (d / "comm").write_text(comm + "\n")
        (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
        (d / "cgroup").write_text(f"0::/system.slice/docker-{cid}.scope\n" if cid else "0::/init.scope\n")
        (d / "environ").write_bytes(b"\0".join(f"{k}={v}".encode() for k, v in env.items()))
        os.symlink("mnt:[2]" if cid else "mnt:[1]", d / "ns" / "mnt")
    return str(proc)


def put(proc, pid, rel, text):
    p = os.path.join(proc, str(pid), "root", rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)


def test_scan_groups_by_container_and_filters_env(tmp_path):
    proc = fake_proc(tmp_path, [
        (10, "php-fpm8.2", ["php-fpm: master process (/etc/php/8.2/fpm/php-fpm.conf)"], A,
         {"PHP_VERSION": "8.2.1", "DB_PASSWORD": "pw1"}),
        (11, "php-fpm8.2", ["php-fpm: pool www"], A, {}),
        (20, "redis-server", ["redis-server", "*:6379"], B, {"REDIS_VERSION": "7.2.4", "REDIS_PASSWORD": "pw2"}),
        (30, "java", ["java", "-Xmx1g", "org.opensearch.bootstrap.OpenSearch"], C,
         {"OPENSEARCH_JAVA_OPTS": "-Xms512m -Xmx512m"}),
        (31, "java", ["java", "-jar", "app.jar"], C, {}),
        (40, "bash", ["bash"], A, {}),
        (50, "nginx", ["nginx: master process"], "", {}),
    ])
    got = {(p["cid"], p["runtime"]): p for p in cf.scan(P, proc)}
    assert set(got) == {(A[:12], "php-fpm"), (B[:12], "redis"), (C[:12], "opensearch"), ("", "nginx")}
    assert got[(A[:12], "php-fpm")]["pid"] == 10
    assert got[(A[:12], "php-fpm")]["env"] == {"PHP_VERSION": "8.2.1"}
    assert got[(C[:12], "opensearch")]["env"] == {"OPENSEARCH_JAVA_OPTS": "-Xms512m -Xmx512m"}
    assert "pw1" not in json.dumps(got) and "pw2" not in json.dumps(got)


def test_scan_skips_unreadable_and_caps_argv(tmp_path):
    proc = fake_proc(tmp_path, [(60, "node", ["node"] + ["x" * 900] * 100, A, {"NODE_ENV": "y" * 500})])
    os.makedirs(os.path.join(proc, "61"))                     # no comm file
    got = cf.scan(P, proc)
    assert len(got) == 1 and len(got[0]["argv"]) == cf.ARGV_MAX and len(got[0]["argv"][1]) == 512
    assert len(got[0]["env"]["NODE_ENV"]) == cf.VALUE_MAX
```

- [ ] **Step 2: Run** `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configfacts_probe.py -k scan`
  — Expected: FAIL with `AttributeError: … has no attribute 'scan'`.

- [ ] **Step 3: Implement `scan(legacy, proc=PROC) -> list[dict]`** and the constants above. Pid directories via
  `os.scandir(proc)` names that are all digits, sorted as integers, first `PROCS_MAX`; `os.readlink` for both
  `ns/mnt` links (`OSError` → `None`, which counts as "different from self" only when a docker id is present).

- [ ] **Step 4: Run** the command of Step 2 — Expected: 2 passed; the whole file passes.

- [ ] **Step 5: Commit** `git add probe/sentinel_probe/configfacts.py probe/sentinel-probe.py tests/test_configfacts_probe.py && git commit -m "feat(config): probe process scan with environment allow-list"`

### Task 3: Probe PHP and PHP-FPM readers

**Files:**
- Modify: `probe/sentinel_probe/configfacts.py`
- Test: `tests/test_configfacts_probe.py` (append)

**Interfaces:**
- Consumes: Task 1 parsers, Task 2 scan items; `legacy._container_open`, `legacy._container_read`,
  `legacy._container_glob`, `legacy._budget`.
- Produces:
  - `FILES_MAX = 20`; `RE_VERSION = re.compile(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?")` (first match is the version);
    `RE_PHP_DIR = re.compile(r"^[0-9]+\.[0-9]+$")`
  - `KEYS: dict[str, tuple[str, ...]]` — the probe allow-list, identical to the server's `ALLOWED_KEYS` (Task 6):
    - `php`: `memory_limit`, `max_execution_time`, `max_input_vars`, `upload_max_filesize`, `post_max_size`,
      `display_errors`, `expose_php`, `allow_url_fopen`, `date.timezone`, `realpath_cache_size`,
      `realpath_cache_ttl`, `session.save_handler`, `session.gc_maxlifetime`, `opcache.enable`,
      `opcache.memory_consumption`, `opcache.max_accelerated_files`, `opcache.validate_timestamps`,
      `opcache.revalidate_freq`, `opcache.interned_strings_buffer`, `opcache.save_comments`, `opcache.jit`,
      `opcache.jit_buffer_size`, `xdebug`, `disable_functions`
    - `php-fpm`: `pm`, `pm.max_children`, `pm.start_servers`, `pm.min_spare_servers`, `pm.max_spare_servers`,
      `pm.max_requests`, `request_terminate_timeout`, `php_admin_value[memory_limit]`
    - `mysql`: `innodb_buffer_pool_size`, `innodb_redo_log_capacity`, `innodb_log_file_size`,
      `innodb_flush_log_at_trx_commit`, `max_connections`, `tmp_table_size`, `max_heap_table_size`,
      `slow_query_log`, `long_query_time`, `bind_address`, `local_infile`, `skip_name_resolve`, `log_bin`
    - `redis`: `maxmemory`, `maxmemory-policy`, `save`, `appendonly`, `protected-mode`, `bind`, `requirepass`,
      `timeout`, `tcp-keepalive`
    - `nginx`: `worker_processes`, `worker_connections`, `keepalive_timeout`, `client_max_body_size`, `gzip`,
      `server_tokens`, `ssl_protocols`
    - `opensearch`: `xms`, `xmx`; `node`: `node_env`, `max_old_space_size`; `varnish`: `storage`
  - `entry(runtime: str, version: str, flavour: str, files: list[str], values: dict) -> dict` →
    `{"runtime", "version", "flavour", "files": files[:FILES_MAX], "values": {k: str(v)[:VALUE_MAX] for k in
    KEYS[runtime] if k in values}}`
  - `_dirs(legacy, root: int, rel: str, pattern: re.Pattern | None = None) -> list[str]` — names of the
    sub-directories of `rel` (opened with `legacy._container_open`, listed with `os.scandir` on the fd, symlinks
    not followed, at most 50 names, sorted); `[]` on `OSError`.
  - `_read_all(legacy, root, label, files: list[str], dirs: list[tuple[str, str]], budget) -> list[tuple[str, str]]`
    — `(shown "/" + real path, text)` of each file in `files` (via `_container_read`) then of each `(dir,
    pattern)` (via `_container_glob`), in that order, missing ones skipped.
  - `read_php(legacy, root: int, label: str, procs: dict[str, dict], budget: dict) -> list[dict]` — 0, 1 or 2
    entries (`php`, `php-fpm`); `procs` = runtime → scan item of this container.

Layout and SAPI choice (D-a, the CLI ≠ website PHP trap):
1. `usr/local/etc/php` opens → official image: files `usr/local/etc/php/php.ini` + `usr/local/etc/php/conf.d/*.ini`,
   flavour `docker`, pools `usr/local/etc/php-fpm.d/*.conf`; version = `RE_VERSION` match in `PHP_VERSION` of the
   first of `php-fpm`, `apache2`, `php-cli` in `procs`, else `""`.
2. else Debian: versions = `_dirs(legacy, root, "etc/php", RE_PHP_DIR)`; SAPI = `fpm` when `php-fpm` in `procs`,
   else `apache2` when `apache2` in `procs`, else `cli`; version = the `X.Y` in the `php-fpm` comm
   (`php-fpm8.2` → `8.2`) when that directory exists, else the highest version that has the SAPI directory, else
   SAPI falls back to `cli` with the highest version having `cli`; files `etc/php/<v>/<sapi>/php.ini` +
   `etc/php/<v>/<sapi>/conf.d/*.ini`, flavour = SAPI, pools `etc/php/<v>/fpm/pool.d/*.conf`.
3. Values: `parse_ini` of each text in order, later files win; `xdebug` = `"yes"` when any `zend_extension` value
   contains `xdebug`, else `"no"`; OPcache loaded per D-o, when not loaded `opcache.enable` = `"0"`;
   `disable_functions` → `"set"` when the merged value is non-empty, `"unset"` when present and empty.
4. `php` entry exists when at least one ini text was read or `php-fpm`/`php-cli` is in `procs`; `php-fpm` entry
   exists when `php-fpm` is in `procs` or a pool file was read: values of pool `www`, else of the first pool by name
   (pools of all pool files merged per name, later file wins), flavour `""`, version as for `php`.

- [ ] **Step 1: Write the failing tests**

```python
def rootfd(proc, pid):
    return os.open(os.path.join(proc, str(pid), "root"), os.O_RDONLY | os.O_DIRECTORY)


def by_rt(entries):
    return {e["runtime"]: e for e in entries}


def test_php_docker_layout(tmp_path):
    proc = fake_proc(tmp_path, [(10, "php-fpm", ["php-fpm: master process"], A, {"PHP_VERSION": "8.3.4"})])
    put(proc, 10, "usr/local/etc/php/php.ini-production", "display_errors = Off\n")
    put(proc, 10, "usr/local/etc/php/conf.d/docker-php-ext-opcache.ini", "zend_extension=opcache\n")
    put(proc, 10, "usr/local/etc/php/conf.d/zz.ini", "memory_limit=512M\ndisable_functions=exec,system\n")
    put(proc, 10, "usr/local/etc/php-fpm.d/docker.conf", "[global]\nerror_log = /proc/self/fd/2\n")
    put(proc, 10, "usr/local/etc/php-fpm.d/www.conf", "[www]\npm = dynamic\npm.max_children = 5\n")
    procs = {p["runtime"]: p for p in cf.scan(P, proc)}
    got = by_rt(cf.read_php(P, rootfd(proc, 10), "shop-php", procs, P._budget()))
    php = got["php"]
    assert (php["flavour"], php["version"]) == ("docker", "8.3.4")
    assert php["values"] == {"memory_limit": "512M", "disable_functions": "set", "xdebug": "no"}
    assert "/usr/local/etc/php/conf.d/zz.ini" in php["files"]
    assert got["php-fpm"]["values"] == {"pm": "dynamic", "pm.max_children": "5"}


def test_php_sapi_prefers_fpm(tmp_path):
    proc = fake_proc(tmp_path, [(10, "php-fpm8.2", ["php-fpm: master process"], A, {})])
    put(proc, 10, "etc/php/8.1/cli/php.ini", "display_errors = On\n")
    put(proc, 10, "etc/php/8.2/cli/php.ini", "display_errors = On\n")
    put(proc, 10, "etc/php/8.2/fpm/php.ini", "display_errors = Off\n")
    put(proc, 10, "etc/php/8.2/fpm/pool.d/www.conf", "[www]\npm = ondemand\n")
    procs = {p["runtime"]: p for p in cf.scan(P, proc)}
    fpm = by_rt(cf.read_php(P, rootfd(proc, 10), "x", procs, P._budget()))
    assert (fpm["php"]["flavour"], fpm["php"]["version"]) == ("fpm", "8.2")
    assert fpm["php"]["values"]["display_errors"] == "Off" and fpm["php-fpm"]["values"] == {"pm": "ondemand"}
    cli = by_rt(cf.read_php(P, rootfd(proc, 10), "x", {}, P._budget()))
    assert (cli["php"]["flavour"], cli["php"]["version"]) == ("cli", "8.2")
    assert cli["php"]["values"]["display_errors"] == "On" and "php-fpm" in cli   # pool file still read


def test_opcache_not_loaded_reports_zero(tmp_path):
    proc = fake_proc(tmp_path, [(10, "php-fpm", ["php-fpm"], A, {"PHP_VERSION": "8.3.0"}),
                                (20, "php-fpm", ["php-fpm"], B, {"PHP_VERSION": "8.5.0"})])
    for pid in (10, 20):
        put(proc, pid, "usr/local/etc/php/conf.d/a.ini", "zend_extension=xdebug.so\nopcache.enable=1\n")
    for pid, want in ((10, "0"), (20, "1")):
        procs = {p["runtime"]: p for p in cf.scan(P, proc) if p["pid"] == pid}
        php = by_rt(cf.read_php(P, rootfd(proc, pid), "x", procs, P._budget()))["php"]
        assert php["values"]["opcache.enable"] == want and php["values"]["xdebug"] == "yes"


def test_symlink_out_of_root_refused(tmp_path):
    proc = fake_proc(tmp_path, [(10, "php-fpm", ["php-fpm"], A, {})])
    secret = tmp_path / "shadow"
    secret.write_text("memory_limit = 9G\nroot:$6$hash\n")
    os.makedirs(os.path.join(proc, "10", "root", "usr/local/etc/php/conf.d"))
    os.symlink(str(secret), os.path.join(proc, "10", "root", "usr/local/etc/php/php.ini"))
    put(proc, 10, "usr/local/etc/php/conf.d/big.ini", "memory_limit = 8G\n" + "x" * (2 << 20))
    put(proc, 10, "usr/local/etc/php/conf.d/ok.ini", "expose_php = Off\n")
    procs = {p["runtime"]: p for p in cf.scan(P, proc)}
    php = by_rt(cf.read_php(P, rootfd(proc, 10), "x", procs, P._budget()))["php"]
    assert php["values"] == {"expose_php": "Off", "xdebug": "no", "opcache.enable": "0"}
    assert php["files"] == ["/usr/local/etc/php/conf.d/ok.ini"]
    assert "hash" not in json.dumps(php)
```

- [ ] **Step 2: Run** `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configfacts_probe.py -k "php or symlink or opcache"`
  — Expected: FAIL with `AttributeError: … has no attribute 'read_php'`.

- [ ] **Step 3: Implement** `KEYS`, `entry`, `_dirs`, `_read_all`, `read_php` as specified. The symlink made by the
  test user is not a `trusted_link`, so `_container_read` refuses it (records it in `VHOST_INFO["refused"]`, which
  is harmless); the 2 MB file is over the 1 MB read cap and returns `None`.

- [ ] **Step 4: Run** the command of Step 2 — Expected: 4 passed; whole file green.

- [ ] **Step 5: Commit** `git add probe/sentinel_probe/configfacts.py probe/sentinel-probe.py tests/test_configfacts_probe.py && git commit -m "feat(config): probe reads the website PHP and FPM pool settings"`

### Task 4: Probe MySQL, Redis, nginx, OpenSearch, Node, Varnish readers

**Files:**
- Modify: `probe/sentinel_probe/configfacts.py`
- Test: `tests/test_configfacts_probe.py` (append)

**Interfaces:**
- Consumes: Tasks 1–3 (`parse_*`, `entry`, `_read_all`, `RE_VERSION`), `legacy.CONTAINER_CONF["nginx"]`.
- Produces (each returns one `entry(...)` dict):
  - `MYSQL_FILES = ("etc/my.cnf", "etc/mysql/my.cnf", "etc/mysql/mariadb.cnf")`,
    `MYSQL_DIRS = (("etc/my.cnf.d", "*.cnf"), ("etc/mysql/conf.d", "*.cnf"), ("etc/mysql/mysql.conf.d", "*.cnf"),
    ("etc/mysql/mariadb.conf.d", "*.cnf"))`
  - `read_mysql(legacy, root: int, label: str, p: dict, budget: dict) -> dict` — files in that order, then
    `parse_flags(p["argv"], "mysql")` (flags win). Flavour (A12): `mariadb` when `p["comm"] == "mariadbd"` or
    `MARIADB_VERSION` in env; `mysql` when `MYSQL_VERSION` or `MYSQL_MAJOR` in env; else `""`. Version =
    `RE_VERSION` in the first of `MARIADB_VERSION`, `MYSQL_VERSION`, `MYSQL_MAJOR` (`MYSQL_MAJOR=8.0` → `"8.0"`;
    `MARIADB_VERSION=1:11.4.2+maria~ubu2204` → `"11.4.2"`), else `""`.
  - `REDIS_FILES = ("etc/redis/redis.conf", "usr/local/etc/redis/redis.conf", "etc/valkey/valkey.conf",
    "usr/local/etc/valkey/valkey.conf", "etc/redis.conf")`
  - `read_redis(legacy, root, label, p, budget) -> dict` — the config file named on the command line (first
    argument after `argv[0]` that does not start with `-` and ends with `.conf`, leading `/` dropped) else the
    first of `REDIS_FILES` that reads; then `parse_flags(p["argv"], "redis")` (redis rewrites its process title to
    `redis-server *:6379`, so flags are found only when the title was not rewritten — fine). Flavour `valkey` when
    `p["comm"] == "valkey-server"`, else `redis`; version from `VALKEY_VERSION` / `REDIS_VERSION`.
  - `read_nginx(legacy, root, label, budget) -> dict` — `etc/nginx/nginx.conf`, then each `(dir, suffix)` of
    `legacy.CONTAINER_CONF["nginx"]` with pattern `"*" + suffix`; a key keeps the value of the first file that sets
    it; flavour `""`, version `""`.
  - `read_opensearch(legacy, root, label, p, budget) -> dict` — base `usr/share/opensearch/config` (flavour
    `opensearch`) or `usr/share/elasticsearch/config` (flavour `elasticsearch`, chosen by the bootstrap class in
    argv); `jvm.options` then `jvm.options.d/*.options`; then `OPENSEARCH_JAVA_OPTS` / `ES_JAVA_OPTS`; then
    `parse_java_opts(" ".join(p["argv"]))` (what the JVM really got) — later wins.
  - `read_node(p) -> dict` — `node_env` = env `NODE_ENV`; `max_old_space_size` = `parse_node_opts` of
    `NODE_OPTIONS`, then of `" ".join(argv)` (later wins); files `[]`.
  - `read_varnish(p) -> dict` — `storage` = `parse_varnish(argv)`; files `[]`.

- [ ] **Step 1: Write the failing tests**

```python
def one(proc, pid, runtime):
    return [p for p in cf.scan(P, proc) if p["pid"] == pid and p["runtime"] == runtime][0]


def test_mysql_reader_flavour_files_and_flags(tmp_path):
    proc = fake_proc(tmp_path, [(10, "mariadbd", ["mariadbd", "--max-connections=300"], A,
                                 {"MARIADB_VERSION": "1:11.4.2+maria~ubu2204", "MARIADB_ROOT_PASSWORD": "pw"})])
    put(proc, 10, "etc/mysql/my.cnf", "[mysqld]\nmax_connections = 100\n")
    put(proc, 10, "etc/mysql/mariadb.conf.d/50-server.cnf", "[mariadbd]\ninnodb-buffer-pool-size = 1G\n"
                                                           "bind-address = 0.0.0.0\n")
    e = cf.read_mysql(P, rootfd(proc, 10), "db", one(proc, 10, "mysql"), P._budget())
    assert (e["runtime"], e["flavour"], e["version"]) == ("mysql", "mariadb", "11.4.2")
    assert e["values"] == {"max_connections": "300", "innodb_buffer_pool_size": "1G", "bind_address": "0.0.0.0"}
    assert "pw" not in json.dumps(e)


def test_mysql_reader_unknown_flavour(tmp_path):
    proc = fake_proc(tmp_path, [(10, "mysqld", ["mysqld"], A, {})])
    e = cf.read_mysql(P, rootfd(proc, 10), "db", one(proc, 10, "mysql"), P._budget())
    assert (e["flavour"], e["version"], e["values"]) == ("", "", {})


def test_redis_reader_conf_from_argv_valkey(tmp_path):
    proc = fake_proc(tmp_path, [(20, "valkey-server", ["valkey-server", "/data/my.conf", "--maxmemory", "1gb"], B,
                                 {"VALKEY_VERSION": "8.0.1"})])
    put(proc, 20, "data/my.conf", 'maxmemory 2gb\nmaxmemory-policy allkeys-lru\nrequirepass "x y"\nsave ""\n')
    put(proc, 20, "etc/redis/redis.conf", "maxmemory-policy noeviction\n")
    e = cf.read_redis(P, rootfd(proc, 20), "cache", one(proc, 20, "redis"), P._budget())
    assert (e["flavour"], e["version"]) == ("valkey", "8.0.1") and e["files"] == ["/data/my.conf"]
    assert e["values"] == {"maxmemory": "1gb", "maxmemory-policy": "allkeys-lru", "requirepass": "set",
                           "save": "off"}


def test_nginx_opensearch_node_varnish(tmp_path):
    proc = fake_proc(tmp_path, [
        (30, "nginx", ["nginx: master process nginx -g daemon off;"], A, {}),
        (40, "java", ["java", "-Xms2g", "-Xmx2g", "org.opensearch.bootstrap.OpenSearch"], B,
         {"OPENSEARCH_JAVA_OPTS": "-Xms1g -Xmx1g"}),
        (50, "node", ["node", "--max-old-space-size=3072", "server.js"], C,
         {"NODE_ENV": "production", "NODE_OPTIONS": "--max-old-space-size=1024"}),
        (60, "varnishd", ["varnishd", "-s", "malloc,256m"], "d" * 64, {})])
    put(proc, 30, "etc/nginx/nginx.conf", "worker_processes 2;\nhttp { server_tokens on; include conf.d/*.conf; }\n")
    put(proc, 30, "etc/nginx/conf.d/x.conf", "gzip on;\nserver_tokens off;\n")
    put(proc, 40, "usr/share/opensearch/config/jvm.options", "-Xms512m\n-Xmx512m\n")
    n = cf.read_nginx(P, rootfd(proc, 30), "web", P._budget())
    assert n["values"] == {"worker_processes": "2", "server_tokens": "on", "gzip": "on"}
    o = cf.read_opensearch(P, rootfd(proc, 40), "search", one(proc, 40, "opensearch"), P._budget())
    assert (o["flavour"], o["values"]) == ("opensearch", {"xms": "2g", "xmx": "2g"})
    assert cf.read_node(one(proc, 50, "node"))["values"] == {"node_env": "production", "max_old_space_size": "3072"}
    assert cf.read_varnish(one(proc, 60, "varnish"))["values"] == {"storage": "malloc,256m"}
```

- [ ] **Step 2: Run** `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configfacts_probe.py -k "mysql or redis or nginx"`
  — Expected: FAIL with `AttributeError: … has no attribute 'read_mysql'`.

- [ ] **Step 3: Implement** the readers above.

- [ ] **Step 4: Run** the command of Step 2 — Expected: 4 passed; whole file green.

- [ ] **Step 5: Commit** `git add probe/sentinel_probe/configfacts.py probe/sentinel-probe.py tests/test_configfacts_probe.py && git commit -m "feat(config): probe readers for mysql, redis, nginx, opensearch, node, varnish"`

### Task 5: Probe collector `configfacts` and `meta/configs.json`

**Files:**
- Modify: `probe/sentinel_probe/configfacts.py`
- Rebuild: `probe/sentinel-probe.py`
- Test: `tests/test_configfacts_probe.py` (append)

**Interfaces:**
- Consumes: Tasks 1–4; `kit.collector`, `kit.left`, `kit.make_ctx`, `kit.run_part`, `kit.registry`, `ctx.put`,
  `ctx.share["topology"]`, `ctx.legacy.note`, `ctx.legacy._budget`.
- Produces:
  - `CONTAINERS_MAX = 200`
  - `host_facts(proc: str = PROC) -> dict` → `{"mem_total": <MemTotal kB of <proc>/meminfo × 1024, 0 when
    unreadable>, "cpus": os.cpu_count() or 0}`
  - `collect(legacy, proc: str, topology: dict | None, until: float) -> dict` — the whole document (design §13
    shape, plus `cpus` per container):
    `{"schema": 1, "host": {"mem_total", "cpus"}, "containers": [{"name", "mem_limit", "cpus", "runtimes":
    [entry, …]}], "truncated": [str, …]}`
  - collector `@kit.collector("configfacts", kinds=("inventory",), budget=120.0, after=("topology",),
    needs_root=True, commands=())` `def run(ctx) -> None` — writes member `meta/configs.json` (compact JSON).

`collect`:
1. `scan(legacy, proc)`, grouped by `cid`. Container name and limits from `topology["containers"]` by
   `id.startswith(cid)`; a cid missing from topology is named by its 12 hex; the host group (`cid == ""`) has name
   `""`, `mem_limit` 0, `cpus` 0.
2. Every running topology container is listed even without a known runtime (`runtimes: []`, the container-level
   rules need its limits).
3. Per group with a runtime: `root = os.open(f"{proc}/{pid}/root", os.O_RDONLY | os.O_DIRECTORY)` of the group's
   lowest pid (closed in `finally`), one `budget = legacy._budget(until)`; `read_php` when any of `php-fpm`,
   `apache2`, `php-cli` is in the group; the other readers by runtime; an `OSError` opening the root skips the
   group (`truncated` gets `"<name>:unreadable"`).
4. `budget["cut"]` set after a group → `"<name>:budget"` in `truncated`.
5. Containers sorted by name; more than `CONTAINERS_MAX` → the first ones kept and `"containers"` in `truncated`.

`run(ctx)`: `until = time.monotonic() + kit.left(ctx)`; `doc = collect(ctx.legacy, PROC,
ctx.share.get("topology"), until)`; `ctx.put("meta/configs.json", json.dumps(doc, separators=(",", ":")).encode())`;
then `ctx.legacy.note("configfacts", "empty", "no known runtime found")` when no container has a runtime, or
`ctx.legacy.note("configfacts", "partial", "<first budget entry of truncated>")` when one was cut.

- [ ] **Step 1: Write the failing tests**

```python
kit = P.v2["kit"]

TOPO = {"containers": [
    {"name": "shop-php", "id": A, "state": "running", "mem_limit": 2 << 30, "cpus": 2.0},
    {"name": "shop-redis", "id": B, "state": "running", "mem_limit": 0, "cpus": 0},
    {"name": "shop-cron", "id": "e" * 64, "state": "running", "mem_limit": 0, "cpus": 0},
    {"name": "old", "id": "f" * 64, "state": "exited", "mem_limit": 0, "cpus": 0}]}


def shop_proc(tmp_path):
    proc = fake_proc(tmp_path, [
        (10, "php-fpm", ["php-fpm: master process"], A, {"PHP_VERSION": "8.3.4", "APP_KEY": "base64:k3y"}),
        (20, "redis-server", ["redis-server", "*:6379"], B, {"REDIS_VERSION": "7.2.4"}),
        (30, "nginx", ["nginx: master process"], "", {})])
    put(proc, 10, "usr/local/etc/php/conf.d/zz.ini", "memory_limit = 1G\n")
    put(proc, 20, "usr/local/etc/redis/redis.conf", "maxmemory 1gb\nrequirepass hunter2\n")
    with open(os.path.join(proc, "meminfo"), "w") as f:
        f.write("MemTotal:       16384000 kB\nMemFree: 1 kB\n")
    return proc


def test_collect_document_shape(tmp_path):
    doc = cf.collect(P, shop_proc(tmp_path), TOPO, time.monotonic() + 30)
    assert doc["schema"] == 1 and doc["truncated"] == []
    assert doc["host"]["mem_total"] == 16384000 * 1024
    assert [c["name"] for c in doc["containers"]] == ["", "shop-cron", "shop-php", "shop-redis"]
    php = {c["name"]: c for c in doc["containers"]}["shop-php"]
    assert (php["mem_limit"], php["cpus"]) == (2 << 30, 2.0)
    assert {r["runtime"] for r in php["runtimes"]} == {"php", "php-fpm"}
    assert {c["name"]: c for c in doc["containers"]}["shop-cron"]["runtimes"] == []
    text = json.dumps(doc)
    assert "hunter2" not in text and "k3y" not in text and len(text) < 2 << 20


def test_collect_caps_containers(tmp_path, monkeypatch):
    monkeypatch.setattr(cf, "CONTAINERS_MAX", 2)
    doc = cf.collect(P, shop_proc(tmp_path), TOPO, time.monotonic() + 30)
    assert len(doc["containers"]) == 2 and "containers" in doc["truncated"]


def test_configfacts_dry_run_non_root(tmp_path, monkeypatch):
    notes = []
    monkeypatch.setattr(P, "note", lambda n, st, r="": notes.append((n, st)))
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(cf, "scan", lambda *a, **k: (_ for _ in ()).throw(AssertionError("scanned")))
    ctx = kit.make_ctx("inventory", {"server": "t"}, tmp_path / "staging", tmp_path / "state", "dry-run", P)
    kit.run_part(ctx, kit.registry()["collectors"]["configfacts"])
    assert ("configfacts", "needs-root") in notes
    assert not (tmp_path / "staging" / "meta" / "configs.json").exists()


def test_configfacts_root_run_writes_member(tmp_path, monkeypatch):
    proc = shop_proc(tmp_path)
    monkeypatch.setattr(cf, "PROC", proc)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    ctx = kit.make_ctx("inventory", {"server": "t"}, tmp_path / "staging", tmp_path / "state", "run", P)
    ctx.share["topology"] = TOPO
    kit.run_part(ctx, kit.registry()["collectors"]["configfacts"])
    doc = json.loads((tmp_path / "staging" / "meta" / "configs.json").read_bytes())
    redis = {c["name"]: c for c in doc["containers"]}["shop-redis"]["runtimes"][0]
    assert redis["values"] == {"maxmemory": "1gb", "requirepass": "set"} and redis["version"] == "7.2.4"
    part = kit.registry()["collectors"]["configfacts"]
    assert part.commands == () and part.needs_root and part.kinds == ("inventory",)
```

(When plan 01's `make_ctx` names the normal mode differently from `"run"`, use `kit.probe_mode(P)` for it; the
assertions stay.)

- [ ] **Step 2: Run** `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configfacts_probe.py -k "collect or configfacts_"`
  — Expected: FAIL with `AttributeError: … has no attribute 'collect'`.

- [ ] **Step 3: Implement** `host_facts`, `collect`, the collector `run` as specified.

- [ ] **Step 4: Run** `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configfacts_probe.py tests/test_probe*.py`
  — Expected: all pass; `grep -c 'PROBE_VERSION = "1.9.0"' probe/sentinel-probe.py` prints `1`.

- [ ] **Step 5: Commit** `git add probe/sentinel_probe/configfacts.py probe/sentinel-probe.py tests/test_configfacts_probe.py && git commit -m "feat(config): probe part configfacts writes meta/configs.json"`

### Task 6: Server table `config_facts` and ingest handler

**Files:**
- Modify: `sentinel/db.py` (add `CONFIG_TABLES` after `PROBE18_TABLES`, and `TABLES += CONFIG_TABLES` directly after
  the `TABLES = (...)` assignment, near line 387 at 3efb823)
- Create: `sentinel/configfacts.py`
- Modify: `sentinel/metaparts.py` (add `from . import configfacts  # noqa: F401  meta/configs.json`)
- Test: `tests/test_configfacts_ingest.py`

**Interfaces:**
- Consumes: `meta.Member`, `meta.register`, `meta.load_json`, `meta.s`, `meta.i`, `meta.lst`, `meta.name`,
  `meta.cap_for` (plan 01).
- Produces:
  - `sentinel/db.py`: `CONFIG_TABLES` = exactly
    ```sql
    CREATE TABLE IF NOT EXISTS config_facts (
      server_id INTEGER NOT NULL, container TEXT NOT NULL, runtime TEXT NOT NULL, key TEXT NOT NULL,
      value TEXT NOT NULL, source TEXT NOT NULL DEFAULT '', at TEXT NOT NULL,
      PRIMARY KEY (server_id, container, runtime, key));
    ```
  - `sentinel/configfacts.py`: `MEMBER = "meta/configs.json"`, `CAP = 2 << 20`, `RUNTIMES = ("php", "php-fpm",
    "mysql", "redis", "nginx", "opensearch", "node", "varnish")`, `ALLOWED_KEYS: dict[str, frozenset[str]]` (the
    eight runtimes with exactly the probe's `KEYS` of Task 3, plus `"container": {"mem_limit", "cpus"}` and
    `"host": {"mem_total", "cpus"}`), `FLAVOURS = {"php": ("fpm", "apache2", "cli", "docker"), "mysql": ("mysql",
    "mariadb"), "redis": ("redis", "valkey"), "opensearch": ("opensearch", "elasticsearch")}`, `RE_VERSION =
    re.compile(r"^[0-9][0-9A-Za-z.+~:-]{0,39}$")`, `CONTAINERS_MAX = 500`, `RESERVED = ("@version", "@flavour",
    "@files")`
  - `handle(conn, settings, server, path, name, collected_at) -> None`, registered with
    `meta.register(meta.Member(MEMBER, CAP, handle))` at import.

`handle`: `doc = meta.load_json(path, CAP)`; not a dict or `doc.get("schema") != 1` → `raise ValueError("configs.json:
schema 1 expected")` (meta.receive records it, rolls back). Then `DELETE FROM config_facts WHERE server_id = ?` and
`INSERT OR REPLACE` rows `(server_id, container, runtime, key, value, "file", collected_at)`:
- host: `("", "host", "mem_total", str(meta.i(v, 0, 1 << 50) or 0))`, `("", "host", "cpus", <float 0–4096 as
  str, "0" when not a number>)`;
- each of the first `CONTAINERS_MAX` containers: `raw = c.get("name")`; `raw == ""` = host runtimes (no
  container-level rows); otherwise `n = meta.name(raw)`, skipped when `""`; rows `(n, "container", "mem_limit", …)`,
  `(n, "container", "cpus", …)` as for host;
- each runtime of `meta.lst(c.get("runtimes"), 16)` that is a dict with `runtime` in `RUNTIMES`, first one per
  `(container, runtime)`: `@version` (`RE_VERSION` match else `""`), `@flavour` (in `FLAVOURS[runtime]` else
  `""`), `@files` (`json.dumps([meta.s(f, 512) for f in meta.lst(files, 20) if isinstance(f, str)])`), and each
  value whose key is in `ALLOWED_KEYS[runtime]` and whose value is `str`, `int` or `float` (not `bool`):
  `meta.s(str(v), 200)`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_configfacts_ingest.py
import json

import pytest

from sentinel import configfacts, meta
from tests.roles_fixture import make_roles_db

AT = "2026-11-28T03:00:00Z"
DOC = {"schema": 1, "host": {"mem_total": 17179869184, "cpus": 8},
       "containers": [{"name": "alpha-php", "mem_limit": 2147483648, "cpus": 2.0, "runtimes": [
           {"runtime": "php", "version": "8.3.4", "flavour": "docker", "files": ["/usr/local/etc/php/conf.d/zz.ini"],
            "values": {"memory_limit": "1G", "display_errors": "On"}}]},
           {"name": "", "mem_limit": 0, "cpus": 0, "runtimes": [
               {"runtime": "nginx", "version": "", "flavour": "", "files": [], "values": {"gzip": "on"}}]}],
       "truncated": []}


def ingest(tmp_path, c, s, doc):
    p = tmp_path / "configs.json"
    p.write_text(json.dumps(doc))
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    configfacts.handle(c, s, srv, p, configfacts.MEMBER, AT)


def rows(c):
    return {(r["container"], r["runtime"], r["key"]): r["value"]
            for r in c.execute("SELECT * FROM config_facts WHERE server_id = 1")}


def test_ddl_exact(tmp_path):
    s, c = make_roles_db(tmp_path)
    cols = [r["name"] for r in c.execute("PRAGMA table_info(config_facts)")]
    assert cols == ["server_id", "container", "runtime", "key", "value", "source", "at"]
    sql = c.execute("SELECT sql FROM sqlite_master WHERE name = 'config_facts'").fetchone()[0]
    assert "PRIMARY KEY (server_id, container, runtime, key)" in sql


def test_ingest_rows(tmp_path):
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC)
    r = rows(c)
    assert r[("", "host", "mem_total")] == "17179869184" and r[("", "host", "cpus")] == "8"
    assert r[("alpha-php", "container", "mem_limit")] == "2147483648"
    assert r[("alpha-php", "php", "memory_limit")] == "1G" and r[("alpha-php", "php", "@flavour")] == "docker"
    assert json.loads(r[("alpha-php", "php", "@files")]) == ["/usr/local/etc/php/conf.d/zz.ini"]
    assert r[("", "nginx", "gzip")] == "on" and ("", "container", "mem_limit") not in r
    src = {x["source"] for x in c.execute("SELECT source FROM config_facts")}
    assert src == {"file"}


def test_ingest_hostile(tmp_path):
    s, c = make_roles_db(tmp_path)
    bad = {"schema": 1, "host": {"mem_total": "lots", "cpus": [1]}, "containers": [
        {"name": "../etc", "runtimes": [{"runtime": "php", "values": {"memory_limit": "1G"}}]},
        {"name": "alpha-php", "mem_limit": -5, "runtimes": [
            {"runtime": "perl", "values": {"x": "1"}},
            {"runtime": "php", "version": "<script>", "flavour": "evil", "files": ["/a"] * 50 + [7],
             "values": {"memory_limit": "9" * 5000, "DB_PASSWORD": "pw", "display_errors": True,
                        "expose_php": {"x": 1}}},
            {"runtime": "php", "values": {"memory_limit": "2G"}}]}] + [{"name": f"c{i}"} for i in range(900)]}
    ingest(tmp_path, c, s, bad)
    r = rows(c)
    assert not any(k[0] == "../etc" for k in r) and not any(k[1] == "perl" for k in r)
    assert len(r[("alpha-php", "php", "memory_limit")]) == 200
    assert ("alpha-php", "php", "DB_PASSWORD") not in r and ("alpha-php", "php", "display_errors") not in r
    assert ("alpha-php", "php", "expose_php") not in r
    assert r[("alpha-php", "php", "@version")] == "" and r[("alpha-php", "php", "@flavour")] == ""
    assert len(json.loads(r[("alpha-php", "php", "@files")])) == 20
    assert r[("", "host", "mem_total")] == "0"
    assert len({k[0] for k in r}) <= configfacts.CONTAINERS_MAX + 1
    with pytest.raises(ValueError):
        ingest(tmp_path, c, s, {"schema": 2})


def test_ingest_replaces_old_rows(tmp_path):
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC)
    ingest(tmp_path, c, s, dict(DOC, containers=[]))
    assert set(rows(c)) == {("", "host", "mem_total"), ("", "host", "cpus")}


def test_member_registered():
    import sentinel.metaparts  # noqa: F401
    assert meta.cap_for("meta/configs.json") == 2 << 20
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configfacts_ingest.py` —
  Expected: FAIL with `ImportError: cannot import name 'configfacts'`.

- [ ] **Step 3: Implement** `CONFIG_TABLES` + `TABLES += CONFIG_TABLES`, `sentinel/configfacts.py` (`handle` and the
  constants; docstring "meta/configs.json (design §13): allow-listed config values per container and runtime."),
  the `metaparts.py` line.

- [ ] **Step 4: Run** the command of Step 2 — Expected: 5 passed; `.venv/bin/python -m pytest -q` green.

- [ ] **Step 5: Commit** `git add sentinel/db.py sentinel/configfacts.py sentinel/metaparts.py tests/test_configfacts_ingest.py && git commit -m "feat(config): config_facts table and meta/configs.json handler"`

### Task 7: Server live merge and `configfacts.load`

**Files:**
- Modify: `sentinel/configfacts.py`
- Test: `tests/test_configfacts_ingest.py` (append)

**Interfaces:**
- Consumes: Task 6 rows; tables `datastore_results` (plan 05), `projects`, `containers` (plan 03).
- Produces:
  - `_has_table(conn, name: str) -> bool`
  - `live_rows(data: object) -> dict[str, str]` — tolerant reader of a `datastore_results.data` value (JSON text
    or already-parsed): `{"rows": [[name, value], …]}`, `{"rows": [{"name"|"Variable_name": n, "value"|"Value":
    v}, …]}`, or a flat `{name: value}` object (keys `id`, `status`, `error`, `rows` skipped); names lower-cased,
    values `str(v)[:200]`, at most 500 pairs; anything else → `{}`.
  - `stores_of(conn, server_id: int, project_key: str) -> list[dict]` — `stores` of the `projects.facts` JSON of
    that live project (`gone_at IS NULL`), each a dict with `store`, `role`, `target` as strings (`""` default);
    bad JSON → `[]`.
  - `project_containers(conn, server_id: int, project_key: str) -> list[str]` — names of the project's
    `containers` rows with `gone_at IS NULL`, plus each `stores_of(...)` `target` that has `config_facts` rows on
    this server, sorted, unique.
  - `load(conn, server_id: int, project_key: str, containers: list[str]) -> dict`:

```python
{"host": {"mem_total": int, "cpus": float},          # 0 / 0.0 when absent
 "at": str,                                          # newest config_facts.at of these containers, "" = no facts
 "containers": {name: {"mem_limit": int, "cpus": float,
                       "runtimes": {runtime: {"version": str, "flavour": str, "files": [str],
                                              "values": {key: {"value": str, "origin": "file" | "live"}}}}}}}
```

  Only names in `containers` appear (a requested name without facts appears with `mem_limit` 0, `cpus` 0.0,
  `runtimes` `{}`); host runtimes (container `""`) never appear (no host view in a project tab).

Live merge (D-c), when `_has_table(conn, "datastore_results")`: for `check_id` in `mysql.vars`, `mysql.version`,
`redis.config`, the newest row with `server_id`, `project_key`, `status IN ('ok', 'finding')` (plan 05: `finding` =
ok + findings, e.g. a `redis.config` whose `dir` hit the §14 rule). Target container: the `target` of
the first `stores_of` entry with that `store` (`mysql` / `redis`) when it is in `containers`, else the first name in
`containers` that has that runtime in the file facts, else nothing is merged. A missing runtime entry is created
(`version ""`, `flavour ""`, `files []`).
- `mysql.vars`: names with `-` → `_`, kept when in `ALLOWED_KEYS["mysql"]`, origin `live` (overwrites file).
- `mysql.version`: `data["rows"][0][0]` when `rows` is a non-empty list whose first item is a non-empty list
  (plan 05 shape: one row, one value), else the first value of `live_rows`, else `data["version"]`; `RE_VERSION`-style `[0-9]+\.[0-9]+(\.[0-9]+)?`
  fills `version` when the file version is `""`; flavour (A12) only when the file flavour is `""`: `mariadb` when
  the text contains `mariadb` (any case), else `mysql`.
- `redis.config`: names in `ALLOWED_KEYS["redis"]`; `auth_required` `yes` → `requirepass` `set`, `no` → `unset`;
  `save` other than `on`/`off`/`default`: `""` → `off`, anything else → `on`; origin `live`.

- [ ] **Step 1: Write the failing tests**

```python
NOW = "2026-11-28T04:00:00Z"
STORES = [{"store": "mysql", "role": "db", "target": "alpha-db"}, {"store": "redis", "role": "cache",
                                                                    "target": "alpha-redis"}]
DOC2 = {"schema": 1, "host": {"mem_total": 8589934592, "cpus": 4}, "containers": [
    {"name": "alpha-db", "mem_limit": 0, "cpus": 0, "runtimes": [
        {"runtime": "mysql", "version": "", "flavour": "", "files": [], "values": {"max_connections": "100",
                                                                                   "slow_query_log": "OFF"}}]},
    {"name": "alpha-redis", "mem_limit": 1073741824, "cpus": 1, "runtimes": [
        {"runtime": "redis", "version": "7.2.4", "flavour": "redis", "files": [], "values": {"maxmemory": "0"}}]},
    {"name": "beta-php", "mem_limit": 0, "cpus": 0, "runtimes": [
        {"runtime": "php", "version": "8.3.4", "flavour": "docker", "files": [], "values": {"memory_limit": "9G"}}]}]}


def project(c, key, kind="magento2", stores=()):
    c.execute("INSERT OR REPLACE INTO projects (server_id, key, name, kind, facts, first_seen, last_seen) "
              "VALUES (1, ?, ?, ?, ?, ?, ?)", (key, key, kind, json.dumps({"stores": list(stores)}), NOW, NOW))


def live(c, key, store, check, data, at=NOW, status="ok"):
    c.execute("INSERT INTO datastore_results (server_id, project_key, store, check_id, at, status, data) "
              "VALUES (1, ?, ?, ?, ?, ?, ?)", (key, store, check, at, status, json.dumps(data)))


def test_live_rows_shapes():
    assert configfacts.live_rows({"rows": [["max_connections", 300]]}) == {"max_connections": "300"}
    assert configfacts.live_rows(json.dumps({"rows": [{"Variable_name": "Local_Infile", "Value": "ON"}]})) == \
        {"local_infile": "ON"}
    assert configfacts.live_rows({"id": "x", "status": "ok", "maxmemory": "1gb"}) == {"maxmemory": "1gb"}
    assert configfacts.live_rows("not json") == {} and configfacts.live_rows([1, 2]) == {}


def test_load_merges_live_over_file(tmp_path):
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC2)
    project(c, "alpha", stores=STORES)
    live(c, "alpha", "mysql", "mysql.vars", {"rows": [["max_connections", "500"], ["innodb_buffer_pool_size",
                                                                                    "4294967296"], ["secret", "x"]]})
    live(c, "alpha", "mysql", "mysql.vars", {"rows": [["max_connections", "1"]]}, at="2026-11-01T00:00:00Z")
    live(c, "alpha", "mysql", "mysql.version", {"rows": [["10.11.6-MariaDB-0+deb12u1"]], "columns": ["version"],
                                                "error": "", "findings": [], "target": "alpha-db"})   # plan 05 shape
    live(c, "alpha", "redis", "redis.config", {"rows": [["protected-mode", "no"], ["save", "off"],
                                                        ["auth_required", "yes"]], "columns": ["name", "value"],
                                               "error": "", "findings": ["dir"], "target": "alpha-redis"},
         status="finding")                                                    # finding rows carry live values too
    live(c, "alpha", "redis", "redis.config", {"rows": [], "columns": ["name", "value"], "error": "NOPERM",
                                               "findings": [], "target": "alpha-redis"},
         at="2026-11-28T05:00:00Z", status="denied")                          # newer but denied: skipped
    live(c, "beta", "mysql", "mysql.vars", {"rows": [["max_connections", "7"]]})
    f = configfacts.load(c, 1, "alpha", ["alpha-db", "alpha-redis", "ghost"])
    assert set(f["containers"]) == {"alpha-db", "alpha-redis", "ghost"}
    assert f["host"] == {"mem_total": 8589934592, "cpus": 4.0} and f["at"] == AT
    db = f["containers"]["alpha-db"]["runtimes"]["mysql"]
    assert db["values"]["max_connections"] == {"value": "500", "origin": "live"}
    assert db["values"]["slow_query_log"] == {"value": "OFF", "origin": "file"}
    assert "secret" not in db["values"] and (db["version"], db["flavour"]) == ("10.11.6", "mariadb")
    rd = f["containers"]["alpha-redis"]["runtimes"]["redis"]["values"]
    assert rd["requirepass"]["value"] == "set" and rd["save"]["value"] == "off"
    assert rd["protected-mode"] == {"value": "no", "origin": "live"}
    assert f["containers"]["ghost"] == {"mem_limit": 0, "cpus": 0.0, "runtimes": {}}


def test_load_without_live_table_and_scope(tmp_path):
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC2)
    c.execute("DROP TABLE IF EXISTS datastore_results")
    f = configfacts.load(c, 1, "alpha", ["alpha-db"])
    assert list(f["containers"]) == ["alpha-db"]
    assert f["containers"]["alpha-db"]["runtimes"]["mysql"]["values"]["max_connections"]["origin"] == "file"
    assert configfacts.load(c, 1, "alpha", [])["containers"] == {}


def test_project_containers_adds_store_targets(tmp_path):
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC2)
    project(c, "alpha", stores=STORES + [{"store": "redis", "role": "session", "target": "nowhere"}])
    names = configfacts.project_containers(c, 1, "alpha")
    assert "alpha-db" in names and "alpha-redis" in names and "nowhere" not in names and "beta-php" not in names
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configfacts_ingest.py` —
  Expected: FAIL with `AttributeError: module 'sentinel.configfacts' has no attribute 'live_rows'`.

- [ ] **Step 3: Implement** `_has_table`, `live_rows`, `stores_of`, `project_containers`, `load` as specified.

- [ ] **Step 4: Run** the command of Step 2 — Expected: 9 passed.

- [ ] **Step 5: Commit** `git add sentinel/configfacts.py tests/test_configfacts_ingest.py && git commit -m "feat(config): merge live mysql/redis values into the config facts"`

### Task 8: `configrules` core

**Files:**
- Create: `sentinel/configrules.py`
- Test: `tests/test_configrules.py`

**Interfaces:**
- Consumes: `configfacts.ALLOWED_KEYS`, `configfacts.RUNTIMES` (Task 6).
- Produces (module `sentinel/configrules.py`):

```python
MIB, GIB = 1 << 20, 1 << 30
SEVERITIES = ("high", "medium", "low", "info")

@dataclass(frozen=True)
class Rule:
    id: str                 # "<group>.<name>", unique
    runtime: str            # one of configfacts.RUNTIMES or "container"
    key: str                # in configfacts.ALLOWED_KEYS[runtime]
    kinds: tuple            # project kinds the rule applies to; () = every kind
    envs: tuple             # environments; () = every environment
    ok: Callable            # ok(value: str | None, ctx: dict) -> bool | None (None = unknown)
    recommend: Callable     # recommend(ctx: dict) -> str (the value shown and put in the snippet)
    why: str                # one sentence, ≤ 200 chars, says what the vendor page says
    severity: str           # in SEVERITIES
    source: str             # key of SOURCES
    when: Callable = None   # when(ctx) -> bool; False = rule not listed (D-e)

def size(v: str | None, redis: bool = False) -> int | None
def flag(v: str | None) -> bool | None
def human(n: int) -> str
def num(v: str | None) -> int | None              # plain integer text, else None
def check_rules(rules: list[Rule]) -> list[str]   # problems; [] = valid
SOURCES: dict[str, str]                           # key -> https URL, exactly the Vendor sources table
DEFAULTS: dict[str, dict[str, str]]               # "php", "php-fpm", "mysql:mysql", "mysql:mariadb", "redis", "nginx", "opensearch"
NO_DEFAULT = frozenset({("redis", "protected-mode"), ("redis", "requirepass")})
PER_THREAD = {"mysql": 1966080, "mariadb": 3051520}                 # D-l
RULES: list[Rule] = []                                             # filled by Tasks 9-11
```

- `size`: `^\s*(-?[0-9]{1,15})\s*([kmgt]?)(b?)\s*$` (case-insensitive) → number × 1024^unit (`k`=1, `m`=2, `g`=3,
  `t`=4); `"-1"` → `-1`; with `redis=True` a unit without `b` is a power of 1000 and with `b` a power of 1024
  (redis.conf: "1k => 1000 bytes, 1kb => 1024 bytes"); anything else → `None`.
- `flag`: lower-cased stripped value in `("on", "1", "true", "yes", "stdout", "stderr")` → `True`; in `("off",
  "0", "false", "no", "none", "")` → `False`; `None` and anything else → `None`.
- `human`: multiple of `GIB` → `"<n>G"`, else `"<n // MIB>M"` (`human(3 * GIB) == "3G"`, `human(1536 * MIB) ==
  "1536M"`).
- `check_rules`: one string per problem — duplicate id, runtime not in `RUNTIMES + ("container",)`, key not
  allowed for the runtime, severity not in `SEVERITIES`, source not in `SOURCES`, `why` empty or longer than 200.
- `SOURCES`: the 29 rows of the Vendor sources table above, key → URL, verbatim.
- `DEFAULTS` (documented defaults, origin `default`; source pages in brackets):
  - `php` [php_core, php_errors, php_opcache]: `memory_limit` `128M`, `max_execution_time` `30`, `max_input_vars`
    `1000`, `upload_max_filesize` `2M`, `post_max_size` `8M`, `display_errors` `1`, `expose_php` `1`,
    `allow_url_fopen` `1`, `realpath_cache_size` `4M`, `realpath_cache_ttl` `120`, `session.save_handler` `files`,
    `session.gc_maxlifetime` `1440`, `opcache.enable` `1`, `opcache.memory_consumption` `128`,
    `opcache.interned_strings_buffer` `8`, `opcache.max_accelerated_files` `10000`, `opcache.validate_timestamps`
    `1`, `opcache.revalidate_freq` `2`, `opcache.save_comments` `1`, `opcache.jit` `disable`,
    `opcache.jit_buffer_size` `64M`, `disable_functions` `unset`, `xdebug` `no`
  - `php-fpm` [php_fpm]: `pm.max_requests` `0`
  - `mysql:mysql` [mysql_vars, mysql_innodb]: `innodb_buffer_pool_size` `134217728`, `max_connections` `151`,
    `innodb_flush_log_at_trx_commit` `1`, `slow_query_log` `OFF`, `long_query_time` `10`, `local_infile` `OFF`,
    `skip_name_resolve` `OFF`, `tmp_table_size` `16777216`, `max_heap_table_size` `16777216`
  - `mysql:mariadb` [mariadb_vars]: the same with `local_infile` `ON`
  - `redis` [redis_conf]: `maxmemory` `0`, `maxmemory-policy` `noeviction`, `save` `default`, `appendonly` `no`
  - `nginx` [nginx_http, nginx_core]: `server_tokens` `on`, `gzip` `off`, `client_max_body_size` `1m`,
    `worker_processes` `1`, `keepalive_timeout` `75s`
  - `opensearch` [opensearch_heap]: `xms` `1g`, `xmx` `1g`

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_configrules.py
import pytest

from sentinel import configfacts, configrules as cr


@pytest.mark.parametrize("v,redis,want", [
    ("128M", False, 128 << 20), ("2G", False, 2 << 30), ("512K", False, 512 << 10), ("134217728", False, 134217728),
    ("-1", False, -1), ("1g", False, 1 << 30), ("64m", False, 64 << 20), ("2gb", True, 2 << 30),
    ("1k", True, 1000), ("1kb", True, 1024), ("100mb", True, 100 << 20), ("lots", False, None), (None, False, None),
    ("9" * 40, False, None)])
def test_size(v, redis, want):
    assert cr.size(v, redis=redis) == want


def test_flag_human_num():
    assert [cr.flag(v) for v in ("On", "1", "TRUE", "yes", "stderr")] == [True] * 5
    assert [cr.flag(v) for v in ("Off", "0", "false", "no", "")] == [False] * 5
    assert cr.flag("maybe") is None and cr.flag(None) is None
    assert cr.human(3 << 30) == "3G" and cr.human(1536 << 20) == "1536M"
    assert cr.num("500") == 500 and cr.num("5x") is None and cr.num(None) is None


def test_sources_are_https_vendor_pages():
    assert len(cr.SOURCES) == 29 and all(u.startswith("https://") for u in cr.SOURCES.values())
    assert cr.SOURCES["cm_redis"] == "https://github.com/colinmollenhour/Cm_Cache_Backend_Redis/blob/master/README.md"


def test_defaults_documented():
    assert cr.DEFAULTS["php"]["display_errors"] == "1" and cr.DEFAULTS["php"]["memory_limit"] == "128M"
    assert cr.DEFAULTS["mysql:mysql"]["local_infile"] == "OFF" and cr.DEFAULTS["mysql:mariadb"]["local_infile"] == "ON"
    assert "protected-mode" not in cr.DEFAULTS["redis"] and ("redis", "protected-mode") in cr.NO_DEFAULT
    assert cr.PER_THREAD == {"mysql": 1966080, "mariadb": 3051520}
    for rt, vals in cr.DEFAULTS.items():
        assert set(vals) <= configfacts.ALLOWED_KEYS[rt.split(":")[0]]


def test_check_rules_catches_bad_rules():
    bad = cr.Rule("x.y", "php", "nope", (), (), lambda v, c: True, lambda c: "1", "", "loud", "nowhere")
    probs = cr.check_rules([bad, bad])
    assert len(probs) >= 5      # duplicate, key, severity, source, empty why
    assert cr.check_rules(cr.RULES) == []
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configrules.py` — Expected:
  FAIL with `ImportError: cannot import name 'configrules'`.

- [ ] **Step 3: Implement** the names above (docstring: "Config rules (design §13): fixed rule table, each rule
  cites a vendor page in SOURCES; values come from the rule, never from free text.").

- [ ] **Step 4: Run** the command of Step 2 — Expected: 18 passed.

- [ ] **Step 5: Commit** `git add sentinel/configrules.py tests/test_configrules.py && git commit -m "feat(config): config rule core, vendor sources and documented defaults"`

### Task 9: Rules — PHP

**Files:**
- Modify: `sentinel/configrules.py` (append after `RULES: list[Rule] = []`)
- Test: `tests/test_configrules.py` (append)

**Interfaces:**
- Consumes: Task 8 names.
- Produces: rule helpers and 17 PHP rules appended to `RULES`.

```python
FRAMEWORK = ("laravel", "symfony")
PROD = ("production",)

def at_least(n: int, parse=None, unlimited: bool = False):
    """ok() for "value >= n"; parse defaults to num; -1 counts as `unlimited`."""
    parse = parse or num
    def ok(v, ctx):
        x = parse(v)
        if x is None:
            return None
        return unlimited if x == -1 else x >= n
    return ok

def is_on(v, ctx):  return flag(v)
def is_off(v, ctx):
    f = flag(v)
    return None if f is None else not f
def equals(*want):
    return lambda v, ctx: None if v is None else v.strip().lower() in want
def fixed(text):
    return lambda ctx: text

def _php_mem_ok(v, ctx):
    m = size(v)
    if m is None or not ctx["mem"]:
        return None
    return m != -1 and m <= ctx["mem"]

RULES += [
    Rule("php.display_errors", "php", "display_errors", (), ("production", "staging"), is_off, fixed("Off"),
         "PHP: display_errors shows errors in the page and should never be used on production systems; log them.",
         "high", "php_errors"),
    Rule("php.expose_php", "php", "expose_php", (), (), is_off, fixed("Off"),
         "PHP: expose_php Off stops the X-Powered-By header that tells everyone the PHP version.", "low", "php_hiding"),
    Rule("php.xdebug", "php", "xdebug", (), PROD, equals("no"), fixed("no"),
         "Adobe: an active Xdebug module slows PHP by up to 30 %; do not load it in production.", "high", "adobe_sw"),
    Rule("php.opcache", "php", "opcache.enable", (), (), is_on, fixed("1"),
         "PHP: OPcache keeps compiled scripts in shared memory; without it every request compiles them again.",
         "high", "php_opcache"),
    Rule("php.memory_vs_container", "php", "memory_limit", (), (), _php_mem_ok,
         lambda c: human(c["mem"]) if c["mem"] else "",
         "Docker: a container over its memory limit is killed; one PHP request may not get more memory than the "
         "container has (-1 = unlimited fails).", "medium", "docker_res"),
    Rule("m2.validate_ts", "php", "opcache.validate_timestamps", ("magento2",), PROD, equals("0"), fixed("0"),
         "Adobe: set opcache.validate_timestamps=0 in production and reset OPcache after each deploy.", "medium",
         "adobe_sw"),
    Rule("m2.memory_limit", "php", "memory_limit", ("magento2",), (), at_least(GIB, size, unlimited=True),
         fixed("2G"), "Adobe: Commerce needs memory_limit of at least 1G; 2G when debugging.", "high", "adobe_php"),
    Rule("m2.opcache_memory", "php", "opcache.memory_consumption", ("magento2",), (), at_least(512), fixed("512"),
         "Adobe: opcache.memory_consumption=512 so the whole Commerce code base fits in OPcache.", "medium", "adobe_sw"),
    Rule("m2.opcache_files", "php", "opcache.max_accelerated_files", ("magento2",), (), at_least(60000),
         fixed("60000"), "Adobe: opcache.max_accelerated_files=60000 for the number of Commerce PHP files.", "medium",
         "adobe_sw"),
    Rule("m2.save_comments", "php", "opcache.save_comments", ("magento2",), (), is_on, fixed("1"),
         "Adobe: opcache.save_comments is required by Commerce (annotations live in doc comments).", "high",
         "adobe_php"),
    Rule("m2.realpath_size", "php", "realpath_cache_size", ("magento2",), (), at_least(10 * MIB, size), fixed("10M"),
         "Adobe: realpath_cache_size=10M for Commerce.", "low", "adobe_php"),
    Rule("m2.realpath_ttl", "php", "realpath_cache_ttl", ("magento2",), (), at_least(7200), fixed("7200"),
         "Adobe: realpath_cache_ttl=7200 for Commerce.", "low", "adobe_php"),
    Rule("sf.validate_ts", "php", "opcache.validate_timestamps", FRAMEWORK, PROD, equals("0"), fixed("0"),
         "Symfony: opcache.validate_timestamps=0 in production; after each deployment empty and regenerate OPcache.",
         "medium", "symfony"),
    Rule("sf.opcache_memory", "php", "opcache.memory_consumption", FRAMEWORK, (), at_least(256), fixed("256"),
         "Symfony: opcache.memory_consumption=256 in production.", "medium", "symfony"),
    Rule("sf.opcache_files", "php", "opcache.max_accelerated_files", FRAMEWORK, (), at_least(20000),
         fixed("32531"), "Symfony: opcache.max_accelerated_files=32531 (PHP rounds 20000 up to this prime).",
         "medium", "symfony"),
    Rule("sf.interned", "php", "opcache.interned_strings_buffer", FRAMEWORK, (), at_least(32), fixed("32"),
         "Symfony: raise opcache.interned_strings_buffer (32 MB) for large code bases.", "low", "symfony"),
    Rule("sf.realpath_size", "php", "realpath_cache_size", FRAMEWORK, (), at_least(4096 << 10, size),
         fixed("4096K"), "Symfony: realpath_cache_size=4096K.", "low", "symfony"),
    Rule("sf.realpath_ttl", "php", "realpath_cache_ttl", FRAMEWORK, (), at_least(600), fixed("600"),
         "Symfony: realpath_cache_ttl=600.", "low", "symfony"),
]
```

(18 entries: 5 general, 7 Magento, 6 Laravel/Symfony; the general `opcache.max_accelerated_files ≥ 20000` and
`realpath_cache_size ≥ 4096K` of §13 are `sf.*` per D-g.)

- [ ] **Step 1: Write the failing tests**

```python
def ctx(**kw):
    base = {"kind": "magento2", "env": "production", "role": "", "flavour": "", "version": "", "container_mem": 0,
            "host_mem": 0, "mem": 0, "cpus": 0.0, "values": {}, "other": {}, "php_upload": None}
    base.update(kw)
    return base


def rule(rid):
    return next(r for r in cr.RULES if r.id == rid)


def test_php_rules_registered():
    ids = {r.id for r in cr.RULES if r.runtime == "php"}
    assert {"php.display_errors", "php.xdebug", "php.opcache", "m2.memory_limit", "sf.interned"} <= ids
    assert len(ids) == 18 and cr.check_rules(cr.RULES) == []


@pytest.mark.parametrize("rid,value,want", [
    ("php.display_errors", "On", False), ("php.display_errors", "Off", True), ("php.display_errors", "stderr", False),
    ("php.xdebug", "yes", False), ("php.opcache", "0", False), ("m2.memory_limit", "756M", False),
    ("m2.memory_limit", "-1", True), ("m2.memory_limit", "2G", True), ("m2.opcache_files", "100000", True),
    ("m2.realpath_size", "4M", False), ("sf.opcache_files", "20000", True), ("sf.realpath_size", "4096K", True),
    ("m2.validate_ts", "1", False), ("php.expose_php", "garbage", None), ("m2.opcache_memory", None, None)])
def test_php_rule_ok(rid, value, want):
    assert rule(rid).ok(value, ctx()) is want


def test_php_memory_vs_container():
    r = rule("php.memory_vs_container")
    assert r.ok("4G", ctx(mem=2 * cr.GIB)) is False and r.ok("1G", ctx(mem=2 * cr.GIB)) is True
    assert r.ok("-1", ctx(mem=2 * cr.GIB)) is False and r.ok("1G", ctx()) is None
    assert r.recommend(ctx(mem=2 * cr.GIB)) == "2G" and r.recommend(ctx()) == ""


def test_php_rule_kinds_and_envs():
    assert rule("m2.memory_limit").kinds == ("magento2",) and rule("sf.validate_ts").kinds == ("laravel", "symfony")
    assert rule("php.display_errors").envs == ("production", "staging") and rule("php.xdebug").envs == ("production",)
    assert rule("m2.memory_limit").recommend(ctx()) == "2G" and rule("sf.opcache_files").recommend(ctx()) == "32531"
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configrules.py` — Expected:
  FAIL with `StopIteration` / `AssertionError` (no PHP rules yet).
- [ ] **Step 3: Implement** the helpers and rules above.
- [ ] **Step 4: Run** the command of Step 2 — Expected: 36 passed.
- [ ] **Step 5: Commit** `git add sentinel/configrules.py tests/test_configrules.py && git commit -m "feat(config): PHP config rules"`

### Task 10: Rules — PHP-FPM and MySQL/MariaDB

**Files:**
- Modify: `sentinel/configrules.py` (append)
- Test: `tests/test_configrules.py` (append)

**Interfaces:**
- Produces: `fpm_limit(ctx) -> int | None`, 8 rules.

`ctx["other"]["php"]` holds the resolved PHP values of the same container, `ctx["values"]` the runtime's own
resolved values (both `{key: str}`, Task 12).

```python
WORKER_CAP = 256 * MIB      # design arithmetic (D-s)
RESERVE = 256 * MIB

def fpm_limit(ctx):
    mem = ctx["mem"]
    if not mem:
        return None
    w = size(ctx["values"].get("php_admin_value[memory_limit]")) or size(ctx["other"].get("php", {}).get("memory_limit"))
    w = WORKER_CAP if w is None or w <= 0 else min(w, WORKER_CAP)
    return max(1, (mem - RESERVE) // w)

def _children_ok(v, ctx):
    n, lim = num(v), fpm_limit(ctx)
    return None if n is None or lim is None else n <= lim

def _pool_ok(v, ctx):
    b, mem = size(v), ctx["mem"]
    return None if b is None or not mem else mem * 0.5 <= b <= mem * 0.8

def _pool_rec(ctx):
    mem = ctx["mem"]
    return human(int(mem * (0.75 if mem > 4 * GIB else 0.5)) // MIB * MIB) if mem else ""

def _conn_parts(ctx):
    pt, mem = PER_THREAD.get(ctx["flavour"]), ctx["mem"]
    pool = size(ctx["values"].get("innodb_buffer_pool_size"))
    return (None, None, None) if pt is None or not mem or pool is None else (pt, mem, pool)

def _conn_ok(v, ctx):
    n, (pt, mem, pool) = num(v), _conn_parts(ctx)
    return None if n is None or pt is None else n * pt + pool <= mem

def _conn_rec(ctx):
    pt, mem, pool = _conn_parts(ctx)
    return "" if pt is None else str(max(1, (mem - pool) // pt))

def _known_flavour(ctx):
    return ctx["flavour"] in PER_THREAD

RULES += [
    Rule("fpm.max_children", "php-fpm", "pm.max_children", (), (), _children_ok,
         lambda c: str(fpm_limit(c)) if fpm_limit(c) else "",
         "Docker: a container over its memory limit is killed; workers × memory per worker (capped 256 MiB) plus "
         "256 MiB must fit.", "medium", "docker_res"),
    Rule("fpm.max_requests", "php-fpm", "pm.max_requests", (), (), lambda v, c: None if num(v) is None else num(v) > 0,
         fixed("500"), "PHP-FPM: pm.max_requests restarts a worker after N requests, useful to work around memory "
         "leaks; 0 never restarts (500 is an example, any value > 0).", "low", "php_fpm"),
    Rule("mysql.buffer_pool", "mysql", "innodb_buffer_pool_size", (), (), _pool_ok, _pool_rec,
         "MySQL: a dedicated database server may give the buffer pool up to 80 % of memory; auto-sizing uses 50 % "
         "(1-4 GB) or 75 % (over 4 GB).", "medium", "mysql_dedicated"),
    Rule("mysql.connections_memory", "mysql", "max_connections", (), (), _conn_ok, _conn_rec,
         "MySQL: each connection needs thread-specific buffers; max_connections × default per-thread buffers plus the "
         "buffer pool must fit in memory.", "medium", "mysql_memory"),
    Rule("mysql.flush_commit", "mysql", "innodb_flush_log_at_trx_commit", (), PROD, equals("1"), fixed("1"),
         "MySQL: the default setting of 1 is required for full ACID compliance.", "high", "mysql_innodb"),
    Rule("mysql.slow_log", "mysql", "slow_query_log", (), (), is_on, fixed("ON"),
         "MySQL: the slow query log is disabled by default; turn it on to find slow queries.", "low", "mysql_slow"),
    Rule("mysql.local_infile", "mysql", "local_infile", (), (), is_off, fixed("OFF"),
         "MySQL: LOAD DATA LOCAL lets a server read client files; local_infile is disabled by default in MySQL.",
         "medium", "mysql_local", when=_known_flavour),
    Rule("mysql.skip_dns", "mysql", "skip_name_resolve", (), (), is_on, fixed("ON"),
         "MySQL: enabling skip_name_resolve can improve performance when DNS is slow.", "low", "mysql_dns"),
]
```

- [ ] **Step 1: Write the failing tests**

```python
def test_fpm_max_children():
    r = rule("fpm.max_children")
    c = ctx(mem=2 * cr.GIB, other={"php": {"memory_limit": "128M"}})
    assert cr.fpm_limit(c) == 14 and r.ok("14", c) is True and r.ok("50", c) is False and r.recommend(c) == "14"
    c2 = ctx(mem=2 * cr.GIB, other={"php": {"memory_limit": "-1"}})
    assert cr.fpm_limit(c2) == 7
    c3 = ctx(mem=2 * cr.GIB, values={"php_admin_value[memory_limit]": "512M"}, other={"php": {"memory_limit": "64M"}})
    assert cr.fpm_limit(c3) == 7
    assert r.ok("10", ctx()) is None and r.recommend(ctx()) == ""
    assert rule("fpm.max_requests").ok("0", ctx()) is False and rule("fpm.max_requests").ok("500", ctx()) is True


def test_mysql_buffer_pool():
    r = rule("mysql.buffer_pool")
    assert r.ok("4294967296", ctx(mem=8 * cr.GIB)) is True and r.ok("134217728", ctx(mem=8 * cr.GIB)) is False
    assert r.ok("8G", ctx(mem=8 * cr.GIB)) is False and r.ok("1G", ctx()) is None
    assert r.recommend(ctx(mem=8 * cr.GIB)) == "6G" and r.recommend(ctx(mem=2 * cr.GIB)) == "1G"


def test_mysql_connections_memory():
    r = rule("mysql.connections_memory")
    c = ctx(mem=2 * cr.GIB, flavour="mysql", values={"innodb_buffer_pool_size": "1G"})
    assert r.ok("151", c) is True and r.ok("1000", c) is False
    assert r.recommend(c) == str((cr.GIB) // 1966080)
    assert r.ok("151", ctx(mem=2 * cr.GIB, values={"innodb_buffer_pool_size": "1G"})) is None   # flavour unknown
    m = ctx(mem=2 * cr.GIB, flavour="mariadb", values={"innodb_buffer_pool_size": "1G"})
    assert r.recommend(m) == str(cr.GIB // 3051520)


def test_mysql_local_infile_needs_flavour():
    r = rule("mysql.local_infile")
    assert r.when(ctx(flavour="")) is False and r.when(ctx(flavour="mariadb")) is True
    assert r.ok("ON", ctx()) is False and rule("mysql.flush_commit").envs == ("production",)
    assert rule("mysql.flush_commit").ok("2", ctx()) is False and rule("mysql.skip_dns").ok("ON", ctx()) is True
```

- [ ] **Step 2: Run** the test command of Task 9 — Expected: FAIL with `AttributeError: … 'fpm_limit'`.
- [ ] **Step 3: Implement** the code above.
- [ ] **Step 4: Run** the same command — Expected: 40 passed.
- [ ] **Step 5: Commit** `git add sentinel/configrules.py tests/test_configrules.py && git commit -m "feat(config): PHP-FPM and MySQL rules"`

### Task 11: Rules — Redis/Valkey, nginx, OpenSearch, Node, container

**Files:**
- Modify: `sentinel/configrules.py` (append)
- Test: `tests/test_configrules.py` (append)

**Interfaces:**
- Produces: `redis_size(n: int) -> str` (`"<n>gb"` for whole GiB, else `"<n // MIB>mb"`; redis units with `b` are
  powers of 1024), 16 rules. `ctx["role"]` per D-r; `ctx["php_upload"]` = bytes of the project's PHP
  `upload_max_filesize` or `None` (Task 12). Varnish `storage` is collected and shown, no rule (no vendor value).

```python
def redis_size(n):
    return f"{n // GIB}gb" if n % GIB == 0 else f"{n // MIB}mb"

def _maxmem_ok(v, ctx):
    m, mem = size(v, redis=True), ctx["mem"]
    return None if m is None or not mem else 0 < m <= mem * 0.9

def _protected_ok(v, ctx):
    if ctx["values"].get("requirepass") == "set":
        return True
    return flag(v)          # None (no file, no live value) stays unknown — NO_DEFAULT

def _role(*roles):
    return lambda ctx: ctx["role"] in roles

def _body_ok(v, ctx):
    b, up = size(v), ctx["php_upload"]
    return None if b is None or up is None else b == 0 or b >= up

def _body_rec(ctx):
    up = ctx["php_upload"]
    return "" if up is None else human(-(-max(up, MIB) // MIB) * MIB)

def _workers_ok(v, ctx):
    if v is not None and v.strip().lower() == "auto":
        return True
    n = num(v)
    return None if n is None or not ctx["cpus"] else n >= ctx["cpus"]

def _heap_equal(v, ctx):
    a, b = size(v), size(ctx["values"].get("xms"))
    return None if a is None or b is None else a == b

def _heap_half(v, ctx):
    x, mem = size(v), ctx["mem"]
    return None if x is None or not mem else x <= mem * 0.5

def _old_space_ok(v, ctx):
    n, mem = num(v), ctx["mem"]
    return None if n is None or not mem else n <= mem * 0.75 / MIB

def _positive(v, ctx):
    try:
        return float(v) > 0
    except (TypeError, ValueError):
        return None

RULES += [
    Rule("redis.maxmemory", "redis", "maxmemory", (), (), _maxmem_ok,
         lambda c: redis_size(int(c["mem"] * 0.8) // MIB * MIB) if c["mem"] else "",
         "Redis: set an explicit maxmemory below the free memory (10 GB free: 8 or 9 GB); 0 means no limit.",
         "medium", "redis_admin"),
    Rule("redis.policy_m2", "redis", "maxmemory-policy", ("magento2",), (), equals("volatile-lru"),
         fixed("volatile-lru"), "Cm_Cache_Backend_Redis: the recommended maxmemory-policy is volatile-lru; tag "
         "metadata is non-volatile and must not be evicted.", "medium", "cm_redis", when=_role("cache", "mixed")),
    Rule("redis.policy_cache", "redis", "maxmemory-policy", (), (), equals("allkeys-lru"), fixed("allkeys-lru"),
         "Redis: allkeys-lru is the common policy for a cache; with noeviction writes fail when memory is full.",
         "medium", "redis_evict", when=lambda c: c["role"] == "cache" and c["kind"] != "magento2"),
    Rule("redis.policy_session", "redis", "maxmemory-policy", (), (), equals("volatile-lru", "noeviction"),
         fixed("noeviction"), "Redis: allkeys-* may evict any key, sessions included; noeviction or volatile-* keeps "
         "keys without TTL.", "high", "redis_evict",
         when=lambda c: c["role"] == "session" or (c["role"] == "mixed" and c["kind"] != "magento2")),
    Rule("redis.protected", "redis", "protected-mode", (), (), _protected_ok, fixed("yes"),
         "Redis: without protected mode and without requirepass anyone who reaches the port can run commands.",
         "high", "redis_security"),
    Rule("redis.save_cache", "redis", "save", (), (), equals("off"), fixed("off"),
         "Redis: no persistence is sometimes used when caching; snapshots of a pure cache only cost disk I/O.",
         "low", "redis_persist", when=_role("cache")),
    Rule("nginx.server_tokens", "nginx", "server_tokens", (), (), is_off, fixed("off"),
         "nginx: server_tokens is on by default and prints the nginx version in error pages and headers.", "low",
         "nginx_http"),
    Rule("nginx.gzip", "nginx", "gzip", (), (), is_on, fixed("on"),
         "nginx: compression is enabled with the gzip directive and the on parameter (default off).", "low",
         "nginx_gzip"),
    Rule("nginx.body_size", "nginx", "client_max_body_size", (), (), _body_ok, _body_rec,
         "nginx: a request body over client_max_body_size (default 1m) gets 413; it must allow PHP's "
         "upload_max_filesize.", "medium", "nginx_http", when=lambda c: c["php_upload"] is not None),
    Rule("nginx.workers", "nginx", "worker_processes", (), (), _workers_ok, fixed("auto"),
         "nginx: the number of CPU cores is a good start for worker_processes (value auto).", "low", "nginx_core"),
    Rule("os.heap_equal", "opensearch", "xmx", (), (), _heap_equal, lambda c: c["values"].get("xms") or "",
         "OpenSearch: set Xms and Xmx to the same value.", "medium", "opensearch_heap"),
    Rule("os.heap_half", "opensearch", "xmx", (), (), _heap_half,
         lambda c: human(c["mem"] // 2 // MIB * MIB) if c["mem"] else "",
         "OpenSearch: give the JVM heap at most half of the system RAM.", "medium", "opensearch_heap"),
    Rule("node.env", "node", "node_env", (), PROD, lambda v, c: (v or "").strip() == "production",
         fixed("production"), "Node.js: always run with NODE_ENV=production set in production.", "medium",
         "node_env"),
    Rule("node.old_space", "node", "max_old_space_size", (), (), _old_space_ok,
         lambda c: str(int(c["mem"] * 0.75) // MIB) if c["mem"] else "",
         "Node.js: on a machine with 2 GiB consider --max-old-space-size=1536 (75 % of memory).", "low", "node_cli",
         when=lambda c: "max_old_space_size" in c["values"]),
    Rule("container.mem_limit", "container", "mem_limit", (), (), _positive, fixed("set"),
         "Docker: without a memory limit (-m) the host can run out of memory.", "medium", "docker_res"),
    Rule("container.cpus", "container", "cpus", (), (), _positive, fixed("set"),
         "Docker: --cpus limits how much CPU one container may take from the others.", "info", "docker_res"),
]
```

- [ ] **Step 1: Write the failing tests**

```python
def test_protected_mode_never_from_default():
    r = rule("redis.protected")
    assert ("redis", "protected-mode") in cr.NO_DEFAULT and "protected-mode" not in cr.DEFAULTS["redis"]
    assert r.ok(None, ctx()) is None
    assert r.ok("no", ctx(values={"requirepass": "unset"})) is False
    assert r.ok("no", ctx(values={"requirepass": "set"})) is True and r.ok("yes", ctx()) is True


def test_redis_maxmemory_units_and_roles():
    r = rule("redis.maxmemory")
    assert r.ok("0", ctx(mem=cr.GIB)) is False and r.ok("800mb", ctx(mem=cr.GIB)) is True
    assert r.ok("1gb", ctx(mem=cr.GIB)) is False and r.recommend(ctx(mem=10 * cr.GIB)) == "8gb"
    assert cr.redis_size(819 * cr.MIB) == "819mb"
    assert rule("redis.policy_m2").when(ctx(role="cache")) and not rule("redis.policy_m2").when(ctx(role=""))
    assert not rule("redis.policy_cache").when(ctx(role="cache"))            # magento2 uses policy_m2
    assert rule("redis.policy_cache").when(ctx(role="cache", kind="laravel"))
    assert rule("redis.policy_session").ok("allkeys-lru", ctx()) is False
    assert rule("redis.save_cache").ok("default", ctx()) is False and rule("redis.save_cache").ok("off", ctx())


def test_nginx_rules():
    b = rule("nginx.body_size")
    assert b.ok("1m", ctx(php_upload=64 * cr.MIB)) is False and b.ok("0", ctx(php_upload=64 * cr.MIB)) is True
    assert b.recommend(ctx(php_upload=64 * cr.MIB)) == "64M" and b.recommend(ctx(php_upload=512 << 10)) == "1M"
    assert b.when(ctx()) is False
    w = rule("nginx.workers")
    assert w.ok("auto", ctx()) is True and w.ok("1", ctx(cpus=4.0)) is False and w.ok("4", ctx()) is None


def test_opensearch_node_container_rules():
    assert rule("os.heap_equal").ok("2g", ctx(values={"xms": "1g"})) is False
    assert rule("os.heap_half").ok("6g", ctx(mem=8 * cr.GIB)) is False
    assert rule("os.heap_half").recommend(ctx(mem=8 * cr.GIB)) == "4G"
    assert rule("node.env").ok(None, ctx()) is False and rule("node.env").ok("production", ctx()) is True
    assert rule("node.old_space").recommend(ctx(mem=2 * cr.GIB)) == "1536"
    assert rule("container.mem_limit").ok("0", ctx()) is False and rule("container.cpus").ok("1.5", ctx()) is True
    assert rule("container.cpus").severity == "info"
    assert len(cr.RULES) == 42 and cr.check_rules(cr.RULES) == []
```

- [ ] **Step 2: Run** the test command of Task 9 — Expected: FAIL with `StopIteration` (rule `redis.protected`
  missing).
- [ ] **Step 3: Implement** the code above.
- [ ] **Step 4: Run** the same command — Expected: 44 passed.
- [ ] **Step 5: Commit** `git add sentinel/configrules.py tests/test_configrules.py && git commit -m "feat(config): Redis, nginx, OpenSearch, Node and container rules"`

### Task 12: `evaluate_facts`, `evaluate(hub)`, environment and unknown handling, `counts`

**Files:**
- Modify: `sentinel/configrules.py` (append)
- Test: `tests/test_configrules.py` (append)

**Interfaces:**
- Consumes: `configfacts.load`, `configfacts.stores_of`, `configfacts.project_containers`, `configfacts._has_table`
  (Task 7); `projecthub.memo`, `Hub` (plan 02).
- Produces:

```python
SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
ENVS = ("production", "staging", "dev")

def resolve(runtime: str, entry: dict) -> dict[str, tuple[str, str]]   # key -> (value, origin)
def role_of(stores: list[dict], container: str) -> str                 # D-r: cache | session | mixed | ""
def evaluate_facts(facts: dict, stores: list[dict], kind: str, env: str) -> list[dict]
def env_of(hub) -> str
def kind_of(hub) -> str
def report(hub) -> dict          # {"facts": configfacts.load(...), "rows": evaluate_facts(...), "env": str, "kind": str}
def evaluate(hub) -> list[dict]  # report(hub)["rows"]
def counts(findings: list[dict]) -> dict[str, int]   # {"high", "medium", "low", "unknown", "env"}
```

- `resolve`: every `entry["values"][k]` → `(value, origin)`; then for each `(k, v)` of
  `DEFAULTS.get("mysql:" + entry["flavour"] if runtime == "mysql" else runtime, {})` not yet present and
  `(runtime, k)` not in `NO_DEFAULT` → `(v, "default")`. An unknown MySQL flavour has no defaults (A12).
- `role_of`: the `role` values of `stores` whose `target == container` and `role in ("cache", "session")`; both →
  `mixed`, one → that, none → `""`.
- `evaluate_facts`: `php_upload` = `size()` of the resolved `upload_max_filesize` of the first container (sorted by
  name) that has a `php` runtime, else `None`. Containers whose `runtimes` is `{}` (no config facts) get no rows.
  For each other container name (sorted) the runtimes are its `runtimes` plus
  `"container"` = `{"version": "", "flavour": "", "files": [], "values": {"mem_limit": {"value":
  str(mem_limit), "origin": "file"}, "cpus": {"value": str(cpus), "origin": "file"}}}`; `mem = mem_limit if
  mem_limit > 0 else host mem_total`. For each rule in `RULES` order whose runtime is present:
  1. skip when `rule.kinds` and `kind not in rule.kinds`;
  2. skip when `rule.envs` and `env` and `env not in rule.envs`;
  3. build `ctx = {"kind", "env", "role": role_of(...), "flavour", "version", "container_mem": mem_limit,
     "host_mem": mem_total, "mem", "cpus": cpus or host cpus, "values": {k: v for k, (v, _) in resolved},
     "other": {rt: resolved values of every runtime of the container}, "php_upload"}`;
  4. skip when `rule.when` and not `rule.when(ctx)`;
  5. `value, origin = resolved.get(rule.key, (None, "unset"))`; `env_dep = bool(rule.envs) and env == ""`;
     `ok = None if env_dep else rule.ok(value, ctx)`;
  6. append `{"rule": rule.id, "container": name, "runtime": rule.runtime, "key": rule.key, "current": value or "",
     "recommended": rule.recommend(ctx), "ok": ok, "why": rule.why, "severity": rule.severity, "source":
     SOURCES[rule.source], "origin": origin, "env": env_dep, "flavour": entry["flavour"], "version":
     entry["version"]}`.
  `ok` / `recommend` raising (bad data) → that row gets `ok None`, `recommended ""` (caught `Exception`, never
  propagated).
- `env_of(hub)`: `project_links.env` of `(srv["id"], area key)` when `_has_table(conn, "project_links")` and the
  value is in `ENVS`; else `srv["env"]` when `"env" in srv.keys()` and in `ENVS`; else `""`.
- `kind_of(hub)`: `hub.project["kind"]` when `hub.project` is not `None`, has key `kind` and is non-empty, else
  `hub.area.get("kind") or "unknown"`.
- `report(hub)`: `memo(hub, "configrules", …)`; containers `project_containers(conn, srv["id"], area["key"])`.
- `counts`: `high`/`medium`/`low` = rows with `ok is False` of that severity (`info` not counted, D-t);
  `unknown` = rows with `ok is None and not env`; `env` = rows with `env`.

- [ ] **Step 1: Write the failing tests**

```python
def facts(runtimes, mem_limit=2 * cr.GIB, cpus=2.0, name="alpha-php", host=8 * cr.GIB):
    return {"host": {"mem_total": host, "cpus": 4.0}, "at": "2026-11-28T03:00:00Z",
            "containers": {name: {"mem_limit": mem_limit, "cpus": cpus, "runtimes": runtimes}}}


def php(values, flavour="docker"):
    return {"php": {"version": "8.3.4", "flavour": flavour, "files": [],
                    "values": {k: {"value": v, "origin": "file"} for k, v in values.items()}}}


def row(rows, rid, container="alpha-php"):
    return next(r for r in rows if r["rule"] == rid and r["container"] == container)


def test_missing_phpini_uses_default():
    rows = cr.evaluate_facts(facts(php({})), [], "magento2", "production")
    d = row(rows, "php.display_errors")
    assert (d["current"], d["origin"], d["ok"]) == ("1", "default", False)
    assert d["source"] == "https://www.php.net/manual/en/errorfunc.configuration.php"
    m = row(rows, "m2.memory_limit")
    assert (m["current"], m["recommended"], m["ok"]) == ("128M", "2G", False)
    assert not any(r["rule"].startswith("sf.") for r in rows)


def test_env_unknown_marks_rows():
    rows = cr.evaluate_facts(facts(php({"display_errors": "On"})), [], "magento2", "")
    d = row(rows, "php.display_errors")
    assert d["ok"] is None and d["env"] is True
    rows = cr.evaluate_facts(facts(php({"display_errors": "On"})), [], "magento2", "dev")
    assert not any(r["rule"] == "php.display_errors" for r in rows)


def test_unknown_mysql_flavour_is_unknown():
    db = {"mysql": {"version": "", "flavour": "", "files": [], "values": {}}}
    rows = cr.evaluate_facts(facts(db, name="alpha-db"), [], "magento2", "production")
    s = row(rows, "mysql.slow_log", "alpha-db")
    assert (s["current"], s["origin"], s["ok"]) == ("", "unset", None)
    assert not any(r["rule"] == "mysql.local_infile" for r in rows)


def test_host_memory_when_no_limit_and_container_rows():
    rows = cr.evaluate_facts(facts(php({"memory_limit": "4G"}), mem_limit=0, cpus=0), [], "laravel", "production")
    assert row(rows, "php.memory_vs_container")["ok"] is True          # 4G <= host 8G
    assert row(rows, "container.mem_limit")["ok"] is False and row(rows, "container.cpus")["severity"] == "info"


def test_redis_role_from_stores():
    rd = {"redis": {"version": "7.2.4", "flavour": "redis", "files": [], "values": {}}}
    st = [{"store": "redis", "role": "cache", "target": "alpha-redis"}]
    rows = cr.evaluate_facts(facts(rd, name="alpha-redis"), st, "magento2", "production")
    assert row(rows, "redis.policy_m2", "alpha-redis")["current"] == "noeviction"
    p = row(rows, "redis.protected", "alpha-redis")
    assert (p["origin"], p["ok"]) == ("unset", None)
    assert cr.role_of(st + [{"store": "redis", "role": "session", "target": "alpha-redis"}], "alpha-redis") == "mixed"
    rows = cr.evaluate_facts(facts(rd, name="alpha-redis"), [], "magento2", "production")
    assert not any(r["rule"].startswith("redis.policy") for r in rows)


def test_counts():
    rows = [{"ok": False, "severity": "high", "env": False}, {"ok": False, "severity": "info", "env": False},
            {"ok": None, "severity": "low", "env": False}, {"ok": None, "severity": "high", "env": True},
            {"ok": True, "severity": "medium", "env": False}]
    assert cr.counts(rows) == {"high": 1, "medium": 0, "low": 0, "unknown": 1, "env": 1}


def test_evaluate_hub(tmp_path):
    from sentinel import projecthub
    from tests.roles_fixture import make_roles_db
    from tests.test_configfacts_ingest import DOC2, STORES, ingest, project
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC2)
    project(c, "alpha", kind="magento2", stores=STORES)
    c.execute("UPDATE servers SET env = 'production' WHERE id = 1")
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    hub = projecthub.Hub(c, s, None, srv, None, {"key": "alpha", "kind": "unknown"}, cache={})
    rows = cr.evaluate(hub)
    assert rows is cr.evaluate(hub) and cr.env_of(hub) == "production"
    assert {r["container"] for r in rows} == {"alpha-db", "alpha-redis"}          # beta-php not in project alpha
    assert row(rows, "mysql.flush_commit", "alpha-db")["origin"] == "unset"         # flavour "" → no defaults
```

- [ ] **Step 2: Run** the test command of Task 9 — Expected: FAIL with `AttributeError: … 'evaluate_facts'`.
- [ ] **Step 3: Implement** the names above.
- [ ] **Step 4: Run** the same command — Expected: 51 passed. Then `.venv/bin/python -m pytest -q` — green.
- [ ] **Step 5: Commit** `git add sentinel/configrules.py tests/test_configrules.py && git commit -m "feat(config): evaluate config facts against the rules"`

### Task 13: `snippet(findings, runtime)`

**Files:**
- Modify: `sentinel/configrules.py` (append)
- Test: `tests/test_configrules.py` (append)

**Interfaces:**
- Produces: `snippet(findings: list[dict], runtime: str) -> str` and `COMMENT = {"php": ";", "php-fpm": ";"}`
  (every other runtime `#`).

Rules of the text (only rows with `runtime == runtime`, `ok is False`, `recommended != ""`; first row per `key`
wins; `""` when none):
- line 1: `<c> Sentinel config advisor: <runtime> (rules <id>, <id>…)`;
- `php`, `php-fpm`: `key = value`; when a `*.validate_ts` rule is in the snippet, after its line
  `; reset OPcache after each deploy`;
- `mysql`: `[mysqld]` then `key = value`;
- `redis`: `key value`, except `save` `off` → `save ""`;
- `nginx`: `key value;`;
- `opensearch`: `-Xmx<value>` / `-Xms<value>` (key `xmx` / `xms`);
- `node`: `node_env` → `NODE_ENV=<value>`, `max_old_space_size` → `NODE_OPTIONS=--max-old-space-size=<value>`;
- `container`: `mem_limit` → `# set a memory limit (compose: mem_limit, docker run: --memory)`, `cpus` →
  `# set a CPU limit (compose: cpus, docker run: --cpus)`.
Only rule output (`key`, `recommended`) enters the text — never `current`, file paths or container names.

- [ ] **Step 1: Write the failing tests**

```python
def test_snippet_php_and_redis():
    rows = cr.evaluate_facts(facts(php({"display_errors": "On", "opcache.validate_timestamps": "1"})), [],
                             "magento2", "production")
    text = cr.snippet(rows, "php")
    lines = text.splitlines()
    assert lines[0].startswith("; Sentinel config advisor: php (rules php.display_errors")
    assert "display_errors = Off" in lines and "opcache.validate_timestamps = 0" in lines
    assert lines[lines.index("opcache.validate_timestamps = 0") + 1] == "; reset OPcache after each deploy"
    assert "alpha-php" not in text and all(" = On" not in ln for ln in lines)
    rd = {"redis": {"version": "", "flavour": "redis", "files": [], "values": {"save": {"value": "default",
                                                                                       "origin": "file"}}}}
    rows = cr.evaluate_facts(facts(rd, name="r"), [{"store": "redis", "role": "cache", "target": "r"}], "laravel",
                             "production")
    assert 'save ""' in cr.snippet(rows, "redis").splitlines() and cr.snippet(rows, "nginx") == ""


def test_snippet_formats():
    def f(runtime, key, rec):
        return {"rule": f"{runtime}.x", "runtime": runtime, "key": key, "ok": False, "recommended": rec}
    assert cr.snippet([f("mysql", "slow_query_log", "ON")], "mysql").splitlines()[1:] == ["[mysqld]",
                                                                                         "slow_query_log = ON"]
    assert cr.snippet([f("nginx", "gzip", "on")], "nginx").splitlines()[1] == "gzip on;"
    assert cr.snippet([f("opensearch", "xmx", "4G")], "opensearch").splitlines()[1] == "-Xmx4G"
    assert cr.snippet([f("node", "max_old_space_size", "1536")], "node").splitlines()[1] == \
        "NODE_OPTIONS=--max-old-space-size=1536"
    assert cr.snippet([f("nginx", "gzip", "")], "nginx") == ""
```

- [ ] **Step 2: Run** the test command of Task 9 — Expected: FAIL with `AttributeError: … 'snippet'`.
- [ ] **Step 3: Implement** `snippet` as specified.
- [ ] **Step 4: Run** the same command — Expected: 53 passed.
- [ ] **Step 5: Commit** `git add sentinel/configrules.py tests/test_configrules.py && git commit -m "feat(config): copyable config snippets per runtime"`

### Task 14: `facts_for_ai(hub)` — the `cfgnote` input

**Files:**
- Modify: `sentinel/configrules.py` (append)
- Test: `tests/test_configrules.py` (append)

**Interfaces:**
- Produces: `facts_for_ai(hub) -> dict`, `AI_ROWS_MAX = 40`, `AI_VALUE_MAX = 80`:

```python
{"kind": str, "env": str,                                    # "" = unknown
 "counts": {"high": int, "medium": int, "low": int, "unknown": int, "env": int},
 "failing": [{"rule": str, "container": str, "runtime": str, "key": str, "current": str, "recommended": str,
              "severity": str, "why": str}],                 # ok is False; sorted by SEV_ORDER, rule, container; ≤ 40
 "unknown": [str]}                                           # sorted unique rule ids with ok None (env included)
```

  No `at`, no `source`, no file paths, no origin (§11.1: nothing volatile); `current`/`recommended` cut to 80 chars.
  Plan 08's `cfgnote` may name only rule ids found in `failing` or `unknown`.

- [ ] **Step 1: Write the failing test**

```python
def test_facts_for_ai_shape(tmp_path):
    from sentinel import projecthub
    from tests.roles_fixture import make_roles_db
    from tests.test_configfacts_ingest import DOC2, STORES, ingest, project
    s, c = make_roles_db(tmp_path)
    ingest(tmp_path, c, s, DOC2)
    project(c, "alpha", kind="magento2", stores=STORES)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    hub = projecthub.Hub(c, s, None, srv, None, {"key": "alpha", "kind": "magento2"}, cache={})
    f = cr.facts_for_ai(hub)
    assert set(f) == {"kind", "env", "counts", "failing", "unknown"} and f["kind"] == "magento2"
    keys = {"rule", "container", "runtime", "key", "current", "recommended", "severity", "why"}
    assert f["failing"] and all(set(r) == keys for r in f["failing"])
    order = [cr.SEV_ORDER[r["severity"]] for r in f["failing"]]
    assert order == sorted(order) and f["unknown"] == sorted(set(f["unknown"]))
    text = json.dumps(f)
    assert "2026-11-28" not in text and "https://" not in text and "/etc/" not in text
    assert json.dumps(cr.facts_for_ai(hub)) == text
```

  (add `import json` at the top of `tests/test_configrules.py`.)

- [ ] **Step 2: Run** the test command of Task 9 — Expected: FAIL with `AttributeError: … 'facts_for_ai'`.
- [ ] **Step 3: Implement** `facts_for_ai` from `report(hub)`.
- [ ] **Step 4: Run** the same command — Expected: 54 passed.
- [ ] **Step 5: Commit** `git add sentinel/configrules.py tests/test_configrules.py && git commit -m "feat(config): config facts for the AI note"`

### Task 15: Config tab, badge, empty state, role tests

**Files:**
- Create: `sentinel/configtab.py`, `sentinel/templates/project/config.html`, `tests/test_configtab.py`
- Modify: `sentinel/routes/project.py` (ADD 2 lines under `# ---- project tabs ----`:
  `from .. import configtab` and `projecthub.register_tab(configtab.TAB)`)

**Interfaces:**
- Consumes: `configrules.report`, `configrules.counts`, `configrules.snippet` (Tasks 12–13); plan 02 `Tab`,
  `register_tab`, `_base.html` block `tab`, macro `empty` from `_m2.html`.
- Produces:

```python
# sentinel/configtab.py
def groups(rows: list[dict]) -> list[dict]
    # one dict per (container, runtime) in row order: {"container", "runtime", "flavour", "version", "rows",
    # "snippet": configrules.snippet(rows_of_group, runtime), "id": "cfg-snip-<n>"} (n = 1, 2, … in order)
def build(request, hub) -> dict
    # {"cfg": {"at": facts["at"], "env": rep["env"], "kind": rep["kind"], "groups": groups(rows),
    #          "counts": configrules.counts(rows)}}
def badge(hub) -> str | None    # str(high + medium) when > 0, else None; never raises (exception → None)
TAB = projecthub.Tab(id="config", label="Config", icon="sliders", order=70, perm="", build=build,
                     template="project/config.html", badge=badge)
```

`perm=""`: whoever may open the project may open the tab (§10).

```jinja
{# sentinel/templates/project/config.html #}
{% extends "project/_base.html" %}
{% from "_m2.html" import empty %}
{% block tab %}
{% if not cfg.groups %}
{{ empty('sliders', 'No config facts', 'No config facts for this project yet. They come from the probe part configfacts (Sentinel probe 2.0, run as root); an older probe or a plain-user run sends none.') }}
{% else %}
<p class="small muted">Config facts of {{ cfg.at }}.{% if not cfg.env %} The environment of this project is not set: rules that need it say "depends on the environment".{% endif %}</p>
{% for g in cfg.groups %}
<section class="card">
  <h3 class="mono">{{ g.container }} · {{ g.runtime }}{% if g.version %} {{ g.version }}{% endif %}</h3>
  {% if g.runtime == 'php' and g.flavour == 'cli' %}<p class="small warn">These values come from the CLI php.ini; the website's PHP (FPM or Apache) was not found and may use other values.</p>{% endif %}
  <table class="tbl">
    <thead><tr><th>Setting</th><th>Current</th><th>Origin</th><th>Recommended</th><th>Why</th><th>Status</th></tr></thead>
    <tbody>
    {% for r in g.rows %}
      <tr>
        <td class="mono">{{ r.key }}</td>
        <td class="mono">{{ r.current or '—' }}</td>
        <td>{{ r.origin }}</td>
        <td class="mono">{{ r.recommended or '—' }}</td>
        <td>{{ r.why }} <a href="{{ r.source }}" rel="noopener noreferrer" target="_blank">source</a></td>
        <td>{% if r.env %}depends on the environment{% elif r.ok is none %}unknown{% elif r.ok %}ok{% else %}{{ r.severity }}{% endif %}</td>
      </tr>
    {% endfor %}
    </tbody>
  </table>
  {% if g.snippet %}
  <pre id="{{ g.id }}" class="mono">{{ g.snippet }}</pre>
  <button type="button" class="btn" data-copy="#{{ g.id }}">Copy snippet</button>
  {% endif %}
</section>
{% endfor %}
{% endif %}
{% endblock %}
```

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_configtab.py
import copy

import pytest

from sentinel import configrules, configtab, projecthub
from tests.roles_fixture import as_user, roles_app
from tests.test_configfacts_ingest import DOC, ingest

BASE = "/s/redwood-staging/project"


def seeded(tmp_path, doc=DOC):
    app, s, c = roles_app(tmp_path)
    ingest(tmp_path, c, s, doc)
    c.commit()
    return app, s, c


def test_tab_registered():
    t = projecthub.get("config")
    assert (t.label, t.icon, t.order, t.template) == ("Config", "sliders", 70, "project/config.html")


def test_tab_shows_rules_and_sources(tmp_path):
    doc = copy.deepcopy(DOC)
    doc["containers"][0]["runtimes"][0]["values"].update({"display_errors": "<b>x</b>", "expose_php": "On"})
    app, s, c = seeded(tmp_path, doc)
    r = as_user(app, "own").get(f"{BASE}/alpha/config")
    assert r.status_code == 200
    body = r.text
    assert "display_errors" in body and "expose_php = Off" in body and "https://www.php.net/manual/en/errorfunc.configuration.php" in body
    assert "depends on the environment" in body and "Copy snippet" in body and 'data-copy="#cfg-snip-1"' in body
    assert "&lt;b&gt;x&lt;/b&gt;" in body and "<b>x</b>" not in body


def test_tab_empty_for_old_probe(tmp_path):
    app, s, c = roles_app(tmp_path)
    r = as_user(app, "own").get(f"{BASE}/alpha/config")
    assert r.status_code == 200 and "No config facts" in r.text and "configfacts" in r.text
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    hub = projecthub.Hub(c, s, None, srv, None, {"key": "alpha", "kind": "unknown"}, cache={})
    assert configtab.badge(hub) is None


def test_tab_warns_cli_php(tmp_path):
    doc = copy.deepcopy(DOC)
    doc["containers"][0]["runtimes"][0]["flavour"] = "cli"
    app, s, c = seeded(tmp_path, doc)
    assert "CLI php.ini" in as_user(app, "own").get(f"{BASE}/alpha/config").text


def test_badge_counts_high_and_medium(tmp_path):
    app, s, c = seeded(tmp_path)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    hub = projecthub.Hub(c, s, None, srv, None, {"key": "alpha", "kind": "unknown"}, cache={})
    rows = configrules.evaluate(hub)
    n = sum(1 for r in rows if r["ok"] is False and r["severity"] in ("high", "medium"))
    assert configtab.badge(hub) == (str(n) if n else None)


@pytest.mark.parametrize("who,key,code", [
    ("own", "alpha", 200), ("mm", "alpha", 200), ("dd", "alpha", 200), ("vv", "alpha", 200),
    ("vv", "beta", 404), ("v0", "alpha", 404)])
def test_config_tab_roles(tmp_path, who, key, code):
    app, s, c = seeded(tmp_path)
    assert as_user(app, who).get(f"{BASE}/{key}/config").status_code == code
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configtab.py` — Expected: FAIL
  with `ImportError: cannot import name 'configtab'`.
- [ ] **Step 3: Implement** `configtab.py`, the template and the 2 lines in `sentinel/routes/project.py`.
- [ ] **Step 4: Run** the command of Step 2 — Expected: 11 passed. Then `.venv/bin/python -m pytest -q
  tests/test_style.py tests/test_links_crawl.py` — Expected: passed (no inline style/script, every link resolves).
- [ ] **Step 5: Commit** `git add sentinel/configtab.py sentinel/templates/project/config.html sentinel/routes/project.py tests/test_configtab.py && git commit -m "feat(config): Config tab with current vs recommended values"`

### Task 16: Scope-leak test and rich seed

**Files:**
- Test: `tests/test_configtab.py` (append)
- Modify: `tests/seed_rich.py` (ADD a function `_seed_config(c)` and ONE call `_seed_config(c)` as the last
  statement before `return` in `seed_rich`)

**Interfaces:**
- Consumes: `config_facts` (Task 6), plan 02 `seed_rich`.
- Produces: rich seed with config facts for the first two live containers of server 1.

```python
def _seed_config(c):
    at = "2026-11-28T03:00:00Z"
    names = [r["name"] for r in c.execute(
        "SELECT name FROM containers WHERE server_id = 1 AND gone_at IS NULL ORDER BY name LIMIT 2")]
    for n in names:
        for rt, key, val in (("container", "mem_limit", "2147483648"), ("container", "cpus", "0"),
                             ("php", "@flavour", "fpm"), ("php", "@version", "8.3.4"), ("php", "@files", "[]"),
                             ("php", "memory_limit", "512M"), ("php", "display_errors", "On")):
            c.execute("INSERT OR REPLACE INTO config_facts (server_id, container, runtime, key, value, source, at) "
                      "VALUES (1, ?, ?, ?, ?, 'file', ?)", (n, rt, key, val, at))
```

- [ ] **Step 1: Write the failing test**

```python
def test_config_tab_scope_leak(tmp_path):
    doc = copy.deepcopy(DOC)
    doc["containers"].append({"name": "beta-php", "mem_limit": 0, "cpus": 0, "runtimes": [
        {"runtime": "php", "version": "8.2.1", "flavour": "fpm", "files": [], "values": {"memory_limit": "7731M"}}]})
    app, s, c = seeded(tmp_path, doc)
    c.execute("INSERT INTO config_facts (server_id, container, runtime, key, value, source, at) "
              "VALUES (2, 'alpha-php', 'php', 'memory_limit', '9931M', 'file', '2026-11-28T03:00:00Z')")
    c.commit()
    for who in ("own", "dd", "vv"):
        body = as_user(app, who).get(f"{BASE}/alpha/config").text
        assert "1G" in body and "7731M" not in body and "9931M" not in body and "8.2.1" not in body


def test_rich_seed_has_config(tmp_path):
    from tests.seed_rich import rich_app
    app, s, c = rich_app(tmp_path)
    assert c.execute("SELECT COUNT(*) FROM config_facts").fetchone()[0] >= 7
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configtab.py` — Expected: the
  leak test passes already (Tasks 7/12 scope by project and server — keep it as the guard) and
  `test_rich_seed_has_config` FAILS with `assert 0 >= 7`.
- [ ] **Step 3: Implement** `_seed_config` and its call.
- [ ] **Step 4: Run** the command of Step 2 — Expected: 13 passed. Then `.venv/bin/python -m pytest -q
  tests/test_links_crawl.py` — Expected: passed (the crawler now opens Config tabs with rows).
- [ ] **Step 5: Commit** `git add tests/seed_rich.py tests/test_configtab.py && git commit -m "feat(config): scope-leak guard and rich seed config facts"`

### Task 17: Final check — build, whole suite, 1.9 probe bundle

**Files:**
- Test: `tests/test_configtab.py` (append)

- [ ] **Step 1: Write the test** (an old 1.9 bundle without `meta/configs.json` goes through `meta.receive`
  without error and leaves the tab empty)

```python
def test_old_bundle_without_configs_member(tmp_path):
    from sentinel import meta
    app, s, c = roles_app(tmp_path)
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    unpacked = tmp_path / "bundle"
    (unpacked / "meta").mkdir(parents=True)
    status = meta.receive(c, s, srv, unpacked, {"probe_version": "1.9.0", "files": []})
    assert "meta/configs.json" not in status or status["meta/configs.json"] in ("missing", "")
    assert c.execute("SELECT COUNT(*) FROM config_facts").fetchone()[0] == 0
    assert "No config facts" in as_user(app, "own").get(f"{BASE}/alpha/config").text
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_configtab.py` — Expected: 14
  passed.
- [ ] **Step 3: Build** `.venv/bin/python probe/build.py` — Expected: exit 0; `git status --short probe/` shows
  only `probe/sentinel-probe.py` changed (or nothing when Task 5's rebuild is current);
  `grep -n 'PROBE_VERSION = "1.9.0"' probe/probe.py` — Expected: one hit.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q` — Expected: all passed, 0 failed.
- [ ] **Step 5: Run** `git diff 3efb823 --stat -- sentinel/db.py sentinel/metaparts.py sentinel/routes/project.py probe/sentinel_probe/all.py tests/seed_rich.py`
  and `git diff 3efb823 -- <those files> | grep '^-[^-]'` — Expected: no removed lines from this plan (shared
  files only ADD).
- [ ] **Step 6: Commit** `git add tests/test_configtab.py probe/sentinel-probe.py && git commit -m "feat(config): old 1.9 bundle leaves config facts empty"`

## Self-review checklist

| Spec / brief item | Task |
|---|---|
| probe part `configfacts`, files via `/proc/<pid>/root`, nothing executed, root only | 2, 3, 4, 5 |
| allow-listed keys per runtime php, php-fpm, mysql, redis, nginx, opensearch, node, varnish | 1, 3, 4, 6 (`ALLOWED_KEYS`) |
| `flavour` (mysql/mariadb, redis/valkey, php SAPI) | 3, 4, 7 (A12 live version) |
| CLI PHP ≠ FPM PHP | 3 (`test_php_sapi_prefers_fpm`), 15 (`test_tab_warns_cli_php`) |
| `meta/configs.json`, cap 2 MiB, schema 1, truncated | 5, 6 |
| table `config_facts`, exact §8.1 DDL | 6 (`test_ddl_exact`) |
| hostile ingest | 6 (`test_ingest_hostile`), 15 (escaping) |
| linear parsers, symlink refused | 1, 3 |
| non-root dry-run | 5 (`test_configfacts_dry_run_non_root`) |
| secrets never in facts (`requirepass`, `disable_functions`, environ) | 1, 2, 4, 7 |
| live values `mysql.vars`, `mysql.version`, `redis.config` merged with origin | 7 |
| `Rule(id, runtime, key, kinds, envs, ok, recommend, why, severity, source)`, every initial rule written | 8, 9, 10, 11 |
| every source an https vendor page confirmed by fetching | Vendor sources table, 8 (`test_sources_are_https_vendor_pages`) |
| A14 / check-ai values (volatile-lru Magento, allkeys-lru others, 1G/2G, buffer pool 50–80 %, local_infile known flavour only, validate_timestamps prod only, interned 32) | 9, 10, 11 |
| RAM from host when no container limit | 12 (`test_host_memory_when_no_limit_and_container_rows`) |
| documented defaults, missing php.ini | 8, 12 (`test_missing_phpini_uses_default`) |
| redis protected-mode never from default | 11, 12 |
| env unknown → "depends on the environment" | 12, 15 |
| snippet per runtime, "reset OPcache after each deploy" | 13, 15 |
| `cfgnote` facts shape for plan 08 | 14 |
| Config tab: current, recommended, why, source link; never more than the rule says | 15 |
| role test per visible change | 15 (`test_config_tab_roles`) |
| scope leak | 16 |
| deployable vs 1.9 probe, empty state names `configfacts` | 15, 17 |
| `PROBE_VERSION` stays 1.9.0, `probe/build.py` after probe edits | 1–5, 17 |
| shared files only ADD lines | Global Constraints, 17 Step 5 |
