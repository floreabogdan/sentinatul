# Probe 2.0 — Plan 03: Project Model Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The probe tells Sentinel what a project is (path, kind, components, containers, sites, git state,
manifests, data stores, README) and how its containers connect; Sentinel stores it in five tables, merges it into
the areas, and shows it on the project hub (Overview facts, Map, Containers, Git) and on a new Discovery page.

**Architecture:** Four new probe parts (`topology`, `discovery`, `gitfacts`, `projectfacts`) plus one writer part
(`discovery.save`) run through the plan-01 kit and write `meta/topology.json`, `meta/projects.json` and
`meta/docs/<project>/<file>`. On Sentinel, `sentinel/projectmeta.py` registers three `meta.Member`s whose handlers
validate every value and fill `projects`, `project_docs`, `project_git`, `containers`, `edges`.
`insights.Snapshot` reads `projects` to keep keys stable (S1), adds meta-only areas (S11) and re-homes pseudo-area
containers (S12). `sentinel/projectview.py` builds the tabs and the Discovery page, `sentinel/projectmap.py` the
project diagram. A 1.9 probe sends no `meta/`: every page keeps today's data and shows an empty state.

**Tech Stack:** probe: Python 3.9 stdlib only. Server: Python 3.12+, FastAPI, SQLite, Jinja2, pytest. No new
dependency, no JS library.

**Spec:** `docs/superpowers/specs/2026-11-27-probe-2.0-design.md` (§3, §5.2, §5.3, §8.1, §8.2, §8.3, §9.2, §9.3,
§10, §16, §17) and the rulings `.superpowers/sdd/2026-11-27-probe2/check-decisions.md` (S1, S10, S11, S12, S14, P8),
which win over the design where they differ.

## Consumes from earlier plans

Names as written in plans 01 (`docs/superpowers/plans/2026-11-27-probe2-01-probe-foundation.md`, header) and 02
(`docs/superpowers/plans/2026-11-27-probe2-02-ui-foundation.md`, header). Where a later revision of those plans
renames one, use the new name and keep every assertion of this plan.

| Name | Plan | Design § |
|---|---|---|
| `kit.collector(name, *, kinds=("audit","inventory"), budget=30.0, after=(), needs_root=False, reads=(), commands=(), config=None)` (decorates `fn(ctx) -> None`), `kit.sh(argv, *, timeout, limit=4 << 20, stdin=None, env=None, user=None, cwd=None) -> tuple[int, bytes, str]` (AssertionError on an undeclared argv prefix), `kit.left(ctx) -> float`, `kit.run_collectors(ctx)`, `kit.registry()` (`["collectors"][name] -> Part`), `kit.make_ctx(kind, cfg, staging, state, mode, legacy) -> Ctx`, `kit.is_on(ctx, key) -> bool`, `kit.CMD_TRIAL = 5.0` | 01 | §4.2 |
| `kit.Ctx(cfg, kind, mode, root, state, legacy, now, deadline, put, share)`; `ctx.put(name: str, data: bytes)`; `ctx.legacy` = the 1.x module (`note`, `open_dir`, `read_at`, `safe_read`, `mask_userinfo`, `redact`, `redact_lines`, `parse_env_php`, `PRUNE`, `_sockets`, `_netns_sockets`) | 01 | §4.2 |
| `probe/sentinel_probe/all.py` (one `from . import <module>` line per module), 2.0 modules import only relatively and start with `from __future__ import annotations` | 01 | §4.1 |
| Legacy hook `collect(kind, cfg, staging, state, mode)` called by `build_bundle`; `legacy.PREFIXES` includes `"meta/"`; `CAP_STATUSES` includes `"partial"` | 01 | §4.3 |
| `config2.value(cfg, key, root) -> object` with keys `project_depth` (default 3, max 4), `docs` (default true), `git` (default true) | 01 | §4.4 |
| `tests/probeload.py`: `load(payload=PROBE, name=None, hooks=True)` -> legacy module with `.v2: dict[str, module]` | 01 | §4.1 |
| `sentinel/meta.py`: `Member(name, max_bytes, handler)` frozen, handler `(conn, settings, server, path: Path, name: str, collected_at: str) -> None`; `register(member)`, `cap_for(name)`, `receive(conn, settings, server, unpacked, manifest) -> dict[str, str]`, `load_json(path, max_bytes) -> object`, `s(v, n) -> str`, `i(v, lo, hi) -> int | None`, `lst(v, n) -> list`, `name(v) -> str`; kv `meta_errors:<slug>`; `sentinel/metaparts.py` (one import line per handler module) | 01 | §8.2 |
| `L` Jinja global (`sentinel/links.py`): `L.project(slug, key, tab="")`, `L.container(slug, key, name)`, `L.site(slug, site)`, `L.ip(slug, addr)`, `L.image(slug, image)`, `L.user(viewer, who)`; `viewer(conn, user) -> Viewer` (`.staff`) | 02 | §9.1 |
| `sentinel/projecthub.py`: `Tab(id, label, icon, order, perm="", build=None, template="", badge=None)`, `register_tab(tab)`, `get(tab_id)`, `visible(hub)`, `Hub(conn, settings, user, srv, snap, area, project=None, links=None)`; registration block `# ---- project tabs ----` in `sentinel/routes/project.py`; plan 02 registers `""` (Overview), `containers`, `fix`, `vulns` | 02 | §9.2 |
| Templates `project/_base.html` (blocks `title, crumbs, head, notes, tabbar, tab`), `project/container.html` (blocks `facts, live, logs, cactions`); tab context `hub, a, key, tab, tabs, slug, ind, exp` plus `Tab.build(request, hub)` | 02 | §9.2 |
| `tests/seed_rich.py`: `rich_app(tmp_path, **kw) -> (app, settings, conn)`, `seed_rich(c, s) -> dict`, `ROLES = ("own","mm","dd","vv")`; `tests/test_links_crawl.py`: `crawl(tc, start=("/",), cap=CAP) -> dict[str, Page]`, `KNOWN` | 02 | §9.1 |

## Produces for later plans

| Name | Used by |
|---|---|
| Tables `projects`, `project_docs`, `project_git`, `containers`, `edges` (DDL of §8.1, verbatim) | 04, 05, 06, 08, 10 |
| Column `servers.env TEXT NOT NULL DEFAULT ''` (`_add_column`, idempotent: a later plan adding it again is a no-op) | 08, 10 |
| `insights.area_key(name, path, taken) -> str`, `insights.forget(server_id) -> None` | 04–10 |
| Area dict keys `kind`, `git`, `facts`, `links` (None until plan 10), `found_by`, `meta_only`, `project` | 04, 06, 08, 10 |
| `projectmeta.link_containers(conn, server_id)`, `projectmeta.RE_PKEY` | 04, 06 |
| `projectview.containers_of(hub) -> list[dict]`, `projectview.container_context(hub, name) -> dict` | 04 (sparklines, live strip), 06 (actions) |
| `projectmap.build(hub) -> dict` and partial `sentinel/templates/_svgmap.html` (macro `box(n)`) | 04 |
| Probe `ctx.share["topology"]` (the `meta/topology.json` dict) and `ctx.share["discovery"]` (the `meta/projects.json` dict) | 04, 05, 06 |
| Container key `rollback: []`, `protected: false` placeholders | 06 |
| Legacy globals `SHARE` (`docker`, `projects`, `vhosts`, `roots`, filled in `build_bundle`) and `NGINX_TEXTS` (`(file, text)` pairs of the last `vhosts()`) in `probe/probe.py` | 04, 05, 07 |
| `tests/probe_part_fixture.py` `run_probe_part(probe, name, tmp_path, answers, *, euid=1000, mode="dry-run", kind="audit", cfg=None, share=None, monkeypatch) -> (Ctx, calls)` (Task 4) | 07, 09 |

## Global Constraints

- Probe code: Python 3.9 syntax and stdlib only; root and plain-user mode; plain-user behaviour of each part is
  stated in its task; default capability `needs-root`, never an error.
- The probe never downloads or installs, never follows a symlink out of a tree (`open_dir` / `read_at` /
  `safe_read`, `probe/probe.py` near line 275), never runs project code as root.
- Every new command is a fixed argv declared in its collector's `commands=` and run through `kit.sh`; no shell.
- A collector never raises: it records `note(name, status, reason)` and respects its budget (overrun = `partial`).
  Dry-run and selftest cap every `sh` timeout at 5 s.
- Every 1.x view stays byte-identical: `docker_facts`, `posture_containers`, `health_containers`, the
  `host/facts.json` vhost dicts (tests compare whole dicts), `walk_projects` names and the `-2` rule, `PRUNE`,
  `MAX_DEPTH`.
- `meta/` members are UTF-8 JSON with `"schema": 1`; names ≤ 128, paths ≤ 512, free text ≤ 300 chars; a cut list is
  named in top-level `"truncated"`. Caps: `meta/topology.json` 4 MiB, `meta/projects.json` 4 MiB,
  `meta/docs/<project>/<file>` 64 KiB each, 300 files (docs are cut to 48 KiB on the probe).
- After any probe source edit run `.venv/bin/python probe/build.py`; `PROBE_VERSION` stays `1.9.0`.
- The bundle is untrusted: handlers read values only through `meta.s`, `meta.i`, `meta.lst`, `meta.name`, never
  commit, write only through `conn.execute`, `db.kv_set`, `hostaudit.add_event`, `deploys.record`.
- Tables: `CREATE TABLE IF NOT EXISTS`, with `server_id`, no foreign keys; new columns only via `db._add_column`.
  Archived servers keep their rows.
- Web: CSP `script-src 'self'; style-src 'self'`: no inline script, no `style=""`, no `on*=`; pages work without JS;
  icons only from `sentinel/static/v2/icons.svg` (`git`, `box`, `map`, `search`, `layers`, `database`, `globe`,
  `folder`, `file-text`, `proxy`, `port` exist); charts are server-side SVG.
- Container-controlled text (README, compose, Dockerfile, nginx config, commit subjects, author names) is shown
  escaped (Jinja autoescape, never `|safe`, never `render_md`) and passes `projfix._clean` before any AI prompt.
- Secrets never leave the server: no `.env` value outside the allow-list, no password, no `.Config.Env`, no label
  other than the four compose labels, no `Healthcheck.Test`.
- Non-staff users never see a person's name (S14): commit hash, date, subject, "N authors".
- Shared files get added lines only: `sentinel/db.py`, `sentinel/web.py`, `sentinel/nav.py`, `sentinel/menu.py`,
  `sentinel/insights.py` (except the one `new_area` body change of Task 11 and the `_areas` / `restrict` changes of Task 14),
  `sentinel/projecthub.py`, `probe/probe.py`, `probe/sentinel_probe/all.py`, `tests/seed_rich.py`,
  `sentinel/routes/project.py`, `sentinel/static/v2/server.css`, and plan 02's `project/overview.html`, `fix.html`,
  `vulns.html`, `containers.html` (one include line each).
- Suite: `.venv/bin/python -m pytest -q -p no:cacheprovider` green at the end of every task. One commit per task,
  message `feat(project-model): <what>`; do not push.
- Commands of the steps run from `/home/alix/web/sentinel`.

## Review Focus

- A container user writes an nginx config, compose file, Dockerfile or README built to make a regex backtrack or to
  be huge: every parser is one pass with a size cap and finishes in < 1 s on 1 MB of hostile text (Tasks 2, 9, 10:
  `test_nginx_extra_is_linear`, `test_compose_reader_is_linear`, `test_env_php_and_wp_are_linear`).
- A bundle carries wrong types, oversized strings, a project named `..` or a doc member `meta/docs/../x`: the item is
  skipped and noted in kv `meta_errors:<slug>`, the rest is stored, nothing raises (Tasks 12, 13:
  `test_topology_hostile`, `test_projects_hostile`, `test_docs_path_tricks`).
- A 1.9 probe (no `meta/` at all): areas, keys and pages equal today's, every new view shows an empty state naming
  the part it waits for (Task 14 `test_snapshot_unchanged_without_rows`, Tasks 15–20 `*_empty_with_19_probe`).
- A project directory is renamed, or two projects share a basename across roots: an existing row keeps its key, a
  key taken by another path is skipped, never reassigned (Task 13 `test_key_is_stable_and_never_stolen`).
- A viewer of `alpha` and a non-staff client: no beta container, edge, doc, site or author name reaches them on any
  new page (Task 21 `test_project_model_leaks`, Task 20 `test_git_tab_hides_names_from_clients`).

## File Structure

| File | Responsibility |
|---|---|
| `probe/sentinel_probe/topology.py` (new) | docker inspect → container records, networks, volumes, seen pairs, vhost enrichment, nginx extras |
| `probe/sentinel_probe/discovery.py` (new) | marker walk, kind detection, project list, unassigned, `discovery.save` writer |
| `probe/sentinel_probe/gitfacts.py` (new) | git file facts, account choice, binary facts |
| `probe/sentinel_probe/projectfacts.py` (new) | composer/package, Dockerfile, compose, .env, stores, docs |
| `probe/probe.py` (add lines) | `NGINX_TEXTS` capture in `nginx_vhosts`, `SHARE` filled in `build_bundle` |
| `sentinel/db.py` (add lines) | `PROJECT_TABLES`, `migrate_project_model` |
| `sentinel/insights.py` | `area_key`, `forget`, row merge in `_areas`, `restrict` |
| `sentinel/projectmeta.py` (new) | meta members and their handlers |
| `sentinel/projectview.py` (new) | tab builders, container context, Discovery page data |
| `sentinel/projectmap.py` (new) | project diagram layout |
| `sentinel/routes/discovery.py` (new) | GET `/discovery` |
| templates (new) | `project/_facts.html`, `project/_meta_only.html`, `project/map.html`, `project/_containers_model.html`, `project/_container_facts.html`, `project/git.html`, `discovery.html`, `_svgmap.html` |
| `tests/project_model_fixture.py` (new) | `TOPO`, `PROJECTS`, `seed_model(c, s, server_id=1)` |
| `tests/probe_part_fixture.py` (new) | `run_probe_part(...)`: one 2.0 part with a fake `kit.sh`, chosen euid and mode |

## Tasks

1. Probe topology: container records from one `docker inspect`
2. Probe topology: nginx extras (fastcgi_pass, upstreams, location roots) and text capture
3. Probe topology: vhost enrichment and observed connections
4. Probe topology: the `topology` collector
5. Probe discovery: marker walk and kind detection
6. Probe discovery: project list, unassigned, `discovery` collector
7. Probe gitfacts: file facts and account choice
8. Probe gitfacts: binary facts and the `gitfacts` collector
9. Probe projectfacts: composer, package, Dockerfile, compose reader
10. Probe projectfacts: .env, stores, docs, `projectfacts` and `discovery.save` collectors
11. Server: tables, `servers.env`, `insights.area_key`, `insights.forget`
12. Server: `meta/topology.json` handler (containers, edges)
13. Server: `meta/projects.json` handler (keys, git rows, docs and the `meta/docs/` member, events)
14. Server: areas merge (S1, S11, S12) and `restrict`
15. UI: Overview facts and the meta-only empty state of Fix / Vulns
16. UI: Discovery page
17. Server: `projectmap.build`
18. UI: Map tab and the `_svgmap.html` partial
19. UI: Containers tab and container page facts
20. UI: Git tab
21. Seed, links crawl, scope leaks, final check

---

### Task 1: Probe topology — container records from one `docker inspect`

**Files:**
- Create: `probe/sentinel_probe/topology.py`
- Test: `tests/test_probe_topology.py`

**Interfaces:**
- Consumes: nothing from this plan; `tests.probeload.load()` (plan 01).
- Produces (all pure, in `topology.py`):
  - `COMPOSE_LABELS = ("com.docker.compose.project", "com.docker.compose.service", "com.docker.compose.project.working_dir", "com.docker.compose.project.config_files")`, `DEPENDS_LABEL = "com.docker.compose.depends_on"`, `CONTAINERS_MAX = 300`, `NETWORKS_MAX = 100`, `VOLUMES_MAX = 300`, `PER_CONTAINER_MAX = 50`, `RE_SVC = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")`
  - `parse_depends(label: str) -> list[str]` — `"db:service_started:false,redis:service_healthy:true"` → `["db", "redis"]`; names failing `RE_SVC` dropped; at most `PER_CONTAINER_MAX`.
  - `classify(objs: list) -> tuple[list[dict], list[dict], list[dict]]` — (containers, networks, volumes) of a mixed `docker inspect` answer: container has key `"State"`, network has `"IPAM"`, volume has `"Mountpoint"`; anything else dropped.
  - `container_record(insp: dict) -> dict` — the §5.2 container shape:
    `{"name","id","image","image_id","state","health","exit","oom_killed","restarts","started","finished","restart_policy","compose":{"project","service","workdir","files"},"depends_on","networks":[{"name","ip","aliases"}],"ports":[{"host_ip","host_port","port","proto"}],"mounts":[{"type","source","dest","rw"}],"healthcheck","user","mem_limit","cpus","rollback":[],"isolated":False,"protected":False}`
  - `network_record(obj: dict) -> dict` → `{"name","driver","subnet","internal"}`; `volume_record(obj: dict) -> dict` → `{"name","driver"}`
  - `pid_of(insp: dict) -> int` (State.Pid, 0 when absent; used for `seen`, never shipped)

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_probe_topology.py
import json
from tests.probeload import load

probe = load()
topo = probe.v2["topology"]

INSPECT = {
    "Id": "0123456789abcdef" * 4, "Name": "/shop-php", "Image": "sha256:" + "a" * 64, "RestartCount": 2,
    "State": {"Status": "running", "ExitCode": 0, "OOMKilled": False, "Pid": 4242,
              "StartedAt": "2026-11-27T08:00:00.123Z", "FinishedAt": "0001-01-01T00:00:00Z",
              "Health": {"Status": "healthy"}},
    "Config": {"Image": "shop-php:latest", "User": "www-data", "Env": ["DB_PASSWORD=hunter2"],
               "Healthcheck": {"Test": ["CMD", "curl", "-u", "admin:hunter2", "http://x"]},
               "Labels": {"com.docker.compose.project": "shop", "com.docker.compose.service": "php",
                          "com.docker.compose.project.working_dir": "/var/www/shop",
                          "com.docker.compose.project.config_files": "/var/www/shop/docker-compose.yml",
                          "com.docker.compose.depends_on": "db:service_started:false,redis:service_healthy:true",
                          "traefik.http.middlewares.auth.basicauth.users": "admin:$apr1$hunter2"}},
    "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}, "Memory": 2147483648, "NanoCpus": 2000000000},
    "NetworkSettings": {"Networks": {"shop_default": {"IPAddress": "172.20.0.3", "Aliases": ["php", "shop-php"]}},
                        "Ports": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}], "9000/tcp": None}},
    "Mounts": [{"Type": "bind", "Source": "/var/www/shop/src", "Destination": "/var/www/html", "RW": True},
               {"Type": "volume", "Name": "shop_dbdata", "Source": "/var/lib/docker/volumes/shop_dbdata/_data",
                "Destination": "/data", "RW": False}],
}


def test_container_record_shape():
    r = topo.container_record(INSPECT)
    assert r["name"] == "shop-php" and r["id"] == "0123456789ab" and r["image"] == "shop-php:latest"
    assert (r["state"], r["health"], r["restarts"], r["exit"], r["oom_killed"]) == ("running", "healthy", 2, 0, False)
    assert r["started"] == "2026-11-27T08:00:00.123Z" and r["finished"] == ""
    assert r["compose"] == {"project": "shop", "service": "php", "workdir": "/var/www/shop",
                            "files": ["/var/www/shop/docker-compose.yml"]}
    assert r["depends_on"] == ["db", "redis"]
    assert r["networks"] == [{"name": "shop_default", "ip": "172.20.0.3", "aliases": ["php", "shop-php"]}]
    assert {"host_ip": "0.0.0.0", "host_port": 8080, "port": 80, "proto": "tcp"} in r["ports"]
    assert {"host_ip": "", "host_port": None, "port": 9000, "proto": "tcp"} in r["ports"]
    assert r["mounts"][1] == {"type": "volume", "source": "shop_dbdata", "dest": "/data", "rw": False}
    assert (r["healthcheck"], r["user"], r["mem_limit"], r["cpus"]) == (True, "www-data", 2147483648, 2.0)
    assert (r["rollback"], r["isolated"], r["protected"]) == ([], False, False)


def test_container_record_never_ships_secrets():
    text = json.dumps(topo.container_record(INSPECT))
    for bad in ("hunter2", "Env", "traefik", "4242", "curl"):
        assert bad not in text


def test_container_record_hostile_types():
    r = topo.container_record({"Name": 7, "State": "x", "Config": [], "NetworkSettings": {"Ports": {"x/y": 5}},
                               "Mounts": "nope", "Id": None})
    assert r["name"] == "" and r["networks"] == [] and r["ports"] == [] and r["mounts"] == []


def test_classify_and_small_records():
    net = {"Name": "shop_default", "Driver": "bridge", "Internal": False, "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]}}
    vol = {"Name": "shop_dbdata", "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/shop_dbdata/_data"}
    c, n, v = topo.classify([INSPECT, net, vol, "junk", {"Other": 1}])
    assert (len(c), len(n), len(v)) == (1, 1, 1)
    assert topo.network_record(net) == {"name": "shop_default", "driver": "bridge", "subnet": "172.20.0.0/16",
                                        "internal": False}
    assert topo.volume_record(vol) == {"name": "shop_dbdata", "driver": "local"}
    assert topo.parse_depends("a:x:y,../evil:x:y,b") == ["a", "b"]
    assert topo.pid_of(INSPECT) == 4242 and topo.pid_of({}) == 0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_topology.py`
Expected: FAIL with `KeyError: 'topology'`

- [ ] **Step 3: Implement the five functions in `probe/sentinel_probe/topology.py`**

Start with `from __future__ import annotations`, import only `re` and relative modules; add
`from . import topology` to `probe/sentinel_probe/all.py`. Every read goes through a local
`_get(d, *keys)` that returns `None` unless each step is a dict; strings cut to 128 (names) / 512 (paths) chars;
`started`/`finished` equal to `"0001-01-01T00:00:00Z"` become `""`; a port key `"<n>/<proto>"` whose `n` is not an
int in 1..65535 is dropped; `host_port` is `int(HostPort)` or `None`; a volume mount's `source` is its `Name`;
`healthcheck` is true when `Config.Healthcheck.Test` is a non-empty list whose first item is not `"NONE"`;
`cpus = NanoCpus / 1e9`. Only the four `COMPOSE_LABELS` and `DEPENDS_LABEL` are read from `Config.Labels`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_topology.py`
Expected: 4 passed

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/topology.py probe/sentinel_probe/all.py probe/sentinel-probe.py tests/test_probe_topology.py
git commit -m "feat(project-model): topology container records from docker inspect"
```

### Task 2: Probe topology — nginx extras and text capture

**Files:**
- Modify: `probe/probe.py` (add lines: `NGINX_TEXTS` next to `VHOST_INFO` near line 1123 at commit 3efb823; one line in `nginx_vhosts`; one line in `vhosts`)
- Modify: `probe/sentinel_probe/topology.py`
- Test: `tests/test_probe_topology.py`, `tests/test_probe_redos.py` (add one test)

**Interfaces:**
- Consumes: `legacy._blocks(text, opener) -> list[str]`, `legacy.mask_userinfo(url) -> str`.
- Produces:
  - `probe.NGINX_TEXTS: list[tuple[str, str]]` (cleared at the start of `vhosts()`, appended by every `nginx_vhosts(path, text)` call while `len(NGINX_TEXTS) < NGINX_TEXTS_MAX`), `NGINX_TEXTS_MAX = 200`.
  - `topology.nginx_extra(legacy, path: str, text: str) -> list[dict]` — one dict per `server {}` block, in the same order `nginx_vhosts(path, text)` returns them: `{"fastcgi_pass": str, "roots": [str], "upstreams": {name: [server, ...]}}`; `upstreams` holds the file's `upstream NAME { server X; }` blocks (≤ 50 names, ≤ 20 servers each, name matching `RE_SVC`) and is the same dict in every entry of the file.
  - `UPSTREAMS_MAX = 50`, `ROOTS_MAX = 20`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_probe_topology.py (append)
NGINX = """
upstream fastcgi_backend { server php:9000; server php2:9000 weight=2; }
# upstream fake { server evil:1; }
server { listen 443 ssl; server_name shop.example.ro; root /var/www/html/pub;
  location /static/ { root /var/www/html/pub/static; }
  location ~ \\.php$ { fastcgi_pass fastcgi_backend; }
}
server { listen 80; server_name api.example.ro; proxy_pass http://u:pw@api:3000; }
"""


def test_nginx_extra():
    ex = topo.nginx_extra(probe, "/etc/nginx/conf.d/shop.conf", NGINX)
    assert len(ex) == len(probe.nginx_vhosts("/etc/nginx/conf.d/shop.conf", NGINX)) == 2
    assert ex[0]["fastcgi_pass"] == "fastcgi_backend"
    assert ex[0]["roots"] == ["/var/www/html/pub/static"]
    assert ex[0]["upstreams"] == {"fastcgi_backend": ["php:9000", "php2:9000"]}
    assert ex[1]["fastcgi_pass"] == "" and ex[1]["roots"] == []


def test_nginx_texts_captured_and_vhost_dicts_unchanged(tmp_path):
    conf = tmp_path / "shop.conf"
    conf.write_text(NGINX)
    out = probe.vhosts(nginx=[str(conf)], apache=[])
    assert probe.NGINX_TEXTS == [(str(conf), NGINX)]
    assert set(out[0]) == {"server", "file", "names", "listen", "root", "proxy_pass"}
    probe.vhosts(nginx=[], apache=[])
    assert probe.NGINX_TEXTS == []
```

```python
# tests/test_probe_redos.py (append; reuse the file's timing style)
def test_nginx_extra_is_linear():
    import time
    from tests.probeload import load
    p = load()
    hostile = "upstream a {" + " server x;" * 50000 + "location {" * 20000 + "fastcgi_pass " + "a" * 200000
    t = time.monotonic()
    p.v2["topology"].nginx_extra(p, "/x", "server {" + hostile)
    assert time.monotonic() - t < 1.0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_topology.py tests/test_probe_redos.py::test_nginx_extra_is_linear`
Expected: FAIL with `AttributeError: ... 'nginx_extra'` and `'NGINX_TEXTS'`

- [ ] **Step 3: Add the three probe.py lines**

Next to `VHOST_INFO: dict = {}`: `NGINX_TEXTS: list = []` and `NGINX_TEXTS_MAX = 200`. First line of
`nginx_vhosts`: `if len(NGINX_TEXTS) < NGINX_TEXTS_MAX: NGINX_TEXTS.append((path, text))` (written as a two-line
`if`). In `vhosts()` after `VHOST_INFO.clear()`: `NGINX_TEXTS.clear()`. Nothing else in `probe/probe.py` changes.

- [ ] **Step 4: Implement `nginx_extra(legacy, path, text)`**

Strip comments exactly as `nginx_vhosts` does (`re.sub(r"#[^\n]*", "", text)`), cut the text to 4 MiB, take
server bodies with `legacy._blocks(text, "server")` (so the order matches). Upstreams: one
`re.finditer(r"(?:^|[;{}\s])upstream\s+([A-Za-z0-9_.-]{1,128})\s*\{([^{}]{0,65536})\}", text)` pass; servers are
the first word of each `server` statement in the body. Per server body: one `re.split(r"([;{}])", body)` pass with
a depth counter and a stack of "is this block a location" flags; `root` statements inside a location go to
`roots` (≤ `ROOTS_MAX`), the first `fastcgi_pass` at any depth (through `legacy.mask_userinfo`, cut to 512) is
`fastcgi_pass`. No regex with nested quantifiers.

- [ ] **Step 5: Run tests to verify they pass**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_topology.py tests/test_probe_redos.py tests/test_probe.py tests/test_probe_120_fixes.py tests/test_probe_bitnami.py`
Expected: all passed (the 1.x vhost-dict tests unchanged)

- [ ] **Step 6: Commit**

```bash
git add probe/probe.py probe/sentinel_probe/topology.py probe/sentinel-probe.py tests/test_probe_topology.py tests/test_probe_redos.py
git commit -m "feat(project-model): nginx fastcgi_pass, upstreams and location roots for topology"
```

### Task 3: Probe topology — vhost enrichment and observed connections

**Files:**
- Modify: `probe/sentinel_probe/topology.py`
- Test: `tests/test_probe_topology.py`

**Interfaces:**
- Consumes: `container_record`, `nginx_extra` (Tasks 1, 2).
- Produces:
  - `gateway_of(obj: dict) -> str` — `IPAM.Config[0].Gateway` of a network inspect object, `""` when absent.
  - `enrich_vhosts(vhosts: list[dict], extras: dict[str, list[dict]], records: list[dict]) -> list[dict]` — NEW dicts (the 1.x list is never mutated): every 1.x key kept as is (`proxy_pass` stays a list of str) plus `fastcgi_pass: str`, `upstreams: dict`, `container: str`, `target: str`, `host_root: str`. `extras[file]` is the `nginx_extra` list of that file, matched by position among the `server == "nginx"` vhosts of the same `file`; apache vhosts get `""`/`{}`.
  - `seen_pairs(socks: list[tuple[str, list[dict]]], ip_owner: dict[str, str], gateways: set[str]) -> tuple[list[dict], bool]` — rows `{"src","dst","port","n"}`, sorted by `(-n, src, dst, port)`, at most `SEEN_MAX = 2000`; the bool says rows were cut. `EPHEMERAL = 32768`.

Resolution rules (pin them in code comments):
- `container`: a `file` of the form `container <id12>:/...` names the record whose `id == id12`; else `""`.
- target host: each `proxy_pass` URL and `fastcgi_pass` reduced to its host and port (`unix:` → no target); a host
  that is a key of `upstreams` expands to the hosts of its servers. A host matches, in order: a record `name`; an
  alias of a network the vhost's `container` is on (any network when `container == ""`); a network `ip`; for
  `127.0.0.1`, `localhost`, `0.0.0.0` with a port: the record publishing that `host_port`. First match by sorted
  record name; no match → `""`.
- `host_root`: `container == ""` → `root or ""`; else the bind mount of that container with the longest `dest`
  prefix of `root` gives `source + root[len(dest):]`; no bind mount → `""`.
- `seen`: only sockets with `state == "01"` (established). A row counts when the remote IP is a container IP of
  another record and the remote port is a listening port (`state == "0A"`) of that record, or when the remote IP
  is in `gateways` and the remote port is `< EPHEMERAL` (`dst = "host"`).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_probe_topology.py (append)
import ipaddress


def _rec(name, ip, aliases=(), host_port=None, mounts=(), cid="0" * 12):
    r = topo.container_record({"Name": "/" + name, "Id": cid + "f" * 52, "State": {"Status": "running"},
                               "NetworkSettings": {"Networks": {"shop_default": {"IPAddress": ip, "Aliases": list(aliases)}},
                                                   "Ports": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(host_port)}]} if host_port else {}},
                               "Mounts": [dict(m) for m in mounts]})
    return r


RECS = [_rec("shop-nginx", "172.20.0.2", ["nginx"], 8080, cid="aaaaaaaaaaaa",
             mounts=[{"Type": "bind", "Source": "/var/www/shop/src", "Destination": "/var/www/html", "RW": True},
                     {"Type": "bind", "Source": "/srv/x", "Destination": "/var/www", "RW": True}]),
        _rec("shop-php", "172.20.0.3", ["php"]), _rec("shop-db", "172.20.0.4", ["db"])]


def test_enrich_container_vhost():
    v = {"server": "nginx", "file": "container aaaaaaaaaaaa:/etc/nginx/conf.d/shop.conf", "names": ["shop.example.ro"],
         "listen": ["443 ssl"], "root": "/var/www/html/pub", "proxy_pass": []}
    ex = {v["file"]: [{"fastcgi_pass": "fastcgi_backend", "roots": [], "upstreams": {"fastcgi_backend": ["php:9000"]}}]}
    out = topo.enrich_vhosts([v], ex, RECS)
    assert set(v) == {"server", "file", "names", "listen", "root", "proxy_pass"}      # input untouched
    e = out[0]
    assert (e["container"], e["target"], e["host_root"]) == ("shop-nginx", "shop-php", "/var/www/shop/src/pub")
    assert e["proxy_pass"] == [] and e["upstreams"] == {"fastcgi_backend": ["php:9000"]}


def test_enrich_host_vhost_by_published_port():
    v = {"server": "nginx", "file": "/etc/nginx/sites-enabled/shop", "names": ["shop.example.ro"], "listen": ["443"],
         "root": None, "proxy_pass": ["http://127.0.0.1:8080"]}
    e = topo.enrich_vhosts([v], {}, RECS)[0]
    assert (e["container"], e["target"], e["host_root"], e["fastcgi_pass"]) == ("", "shop-nginx", "", "")


def test_seen_pairs():
    ip = ipaddress.ip_address
    socks = [("shop-php", [{"local": (ip("172.20.0.3"), 51000), "remote": (ip("172.20.0.4"), 3306), "state": "01"},
                           {"local": (ip("172.20.0.3"), 51001), "remote": (ip("172.20.0.4"), 3306), "state": "01"},
                           {"local": (ip("172.20.0.3"), 51002), "remote": (ip("172.20.0.1"), 22), "state": "01"},
                           {"local": (ip("172.20.0.3"), 9000), "remote": (ip("172.20.0.2"), 40000), "state": "01"}]),
             ("shop-db", [{"local": (ip("0.0.0.0"), 3306), "remote": (ip("0.0.0.0"), 0), "state": "0A"},
                          {"local": (ip("172.20.0.4"), 3306), "remote": (ip("172.20.0.3"), 51000), "state": "01"}])]
    owner = {"172.20.0.2": "shop-nginx", "172.20.0.3": "shop-php", "172.20.0.4": "shop-db"}
    rows, cut = topo.seen_pairs(socks, owner, {"172.20.0.1"})
    assert rows == [{"src": "shop-php", "dst": "shop-db", "port": 3306, "n": 2},
                    {"src": "shop-php", "dst": "host", "port": 22, "n": 1}]
    assert cut is False
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_topology.py`
Expected: FAIL with `AttributeError: module ... has no attribute 'enrich_vhosts'`

- [ ] **Step 3: Implement `gateway_of`, `enrich_vhosts`, `seen_pairs` in `topology.py`**

Host/port split with `urllib.parse.urlsplit` for URLs and `rpartition(":")` for bare `host:port`; IPs compared as
`str(ipaddress.ip_address(x))`; every string cut to 512.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_topology.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/topology.py probe/sentinel-probe.py tests/test_probe_topology.py
git commit -m "feat(project-model): vhost targets, host roots and observed container connections"
```

### Task 4: Probe topology — the `topology` collector and `SHARE`

**Files:**
- Modify: `probe/probe.py` (add lines: `SHARE: dict = {}` next to `NGINX_TEXTS`; two lines in `build_bundle` right after the `facts = {...}` statement, near line 2611 at commit 3efb823, before the plan-01 `collect(...)` call)
- Modify: `probe/sentinel_probe/topology.py`
- Create: `tests/probe_part_fixture.py`
- Test: `tests/test_probe_topology.py`

**Interfaces:**
- Consumes: Tasks 1–3; `kit.collector`, `kit.sh`, `kit.left`, `kit.make_ctx`, `kit.registry`, `kit.CMD_TRIAL`, `ctx.put`, `ctx.share`, `ctx.legacy.note`, `ctx.legacy._sockets` (plan 01 / 1.x).
- Produces:
  - `probe.SHARE` = `{"docker": dock, "projects": projects, "vhosts": host["vhosts"], "roots": roots}` of the current `build_bundle` (cleared first). 2.0 parts read it only through `topology.legacy_facts(ctx) -> dict` (returns `{}` when absent, so a stubbed run works).
  - `topology.build(legacy, objs: list, socks: list, vhosts: list, texts: list[tuple[str, str]]) -> dict` — the complete `meta/topology.json` dict `{"schema": 1, "containers", "networks", "volumes", "seen", "vhosts", "truncated"}`.
  - Collector `topology`: `@kit.collector("topology", budget=60.0, commands=(("docker", "ps", "-a", "-q", "--no-trunc"), ("docker", "network", "ls", "-q", "--no-trunc"), ("docker", "volume", "ls", "-q"), ("docker", "inspect")))`; writes `ctx.share["topology"]` and member `meta/topology.json` (compact JSON) on every audit and inventory.
  - `tests/probe_part_fixture.py`: `run_probe_part(probe, name: str, tmp_path, answers: dict[tuple, tuple[int, bytes, str]], *, euid: int = 1000, mode: str = "dry-run", kind: str = "audit", cfg: dict | None = None, share: dict | None = None, monkeypatch) -> tuple[Ctx, list[tuple[tuple, float]]]` — builds a ctx with `kit.make_ctx(kind, cfg or {"server": "t"}, tmp_path / "staging", tmp_path / "state", mode, probe)`, pre-fills `ctx.share` with `share`, replaces `kit.sh` with a fake that asserts the argv starts with one of the part's `commands`, records `(tuple(argv), timeout)` and answers by longest matching prefix in `answers` (default `(127, b"", "not found")`), patches `os.geteuid` to `euid`, then runs `kit.run_part(ctx, kit.registry()["collectors"][name])`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_probe_topology.py (append)
from tests.probe_part_fixture import run_probe_part

ID = "0123456789abcdef" * 4


def test_build_shape_and_truncation():
    data = topo.build(probe, [INSPECT] * 2, [], [], [])
    assert data["schema"] == 1 and set(data) == {"schema", "containers", "networks", "volumes", "seen", "vhosts", "truncated"}
    assert len(data["containers"]) == 2 and data["truncated"] == []
    many = topo.build(probe, [dict(INSPECT, Name=f"/c{i}") for i in range(topo.CONTAINERS_MAX + 5)], [], [], [])
    assert len(many["containers"]) == topo.CONTAINERS_MAX and "containers" in many["truncated"]


def test_topology_dry_run_non_root(tmp_path, monkeypatch):
    answers = {("docker", "ps", "-a", "-q", "--no-trunc"): (0, (ID + "\n").encode(), ""),
               ("docker", "network", "ls", "-q", "--no-trunc"): (0, b"", ""),
               ("docker", "volume", "ls", "-q"): (0, b"", ""),
               ("docker", "inspect"): (0, json.dumps([INSPECT]).encode(), "")}
    ctx, calls = run_probe_part(probe, "topology", tmp_path, answers, monkeypatch=monkeypatch)
    data = json.loads((tmp_path / "staging" / "meta" / "topology.json").read_bytes())
    assert data["containers"][0]["name"] == "shop-php" and data["seen"] == []
    assert ctx.share["topology"] == data
    assert [c[0][:2] for c in calls].count(("docker", "inspect")) == 1
    assert all(timeout <= 5.0 for _, timeout in calls)


def test_topology_without_docker(tmp_path, monkeypatch):
    run_probe_part(probe, "topology", tmp_path, {}, monkeypatch=monkeypatch)
    data = json.loads((tmp_path / "staging" / "meta" / "topology.json").read_bytes())
    assert data["containers"] == [] and data["schema"] == 1


def test_share_filled_by_build_bundle():
    import inspect as _i
    body = _i.getsource(probe.build_bundle)
    assert "SHARE.update(" in body and body.index("SHARE.update(") < body.index("collect(")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_topology.py`
Expected: FAIL with `ModuleNotFoundError: No module named 'tests.probe_part_fixture'`

- [ ] **Step 3: Write `tests/probe_part_fixture.py` with `run_probe_part` as specified above**

- [ ] **Step 4: Add `SHARE` to `probe/probe.py` and implement `legacy_facts`, `build` and the collector**

`build_bundle` gets exactly `SHARE.clear()` and
`SHARE.update(docker=dock, projects=projects, vhosts=host["vhosts"], roots=roots)`.
`build`: classify, keep the first `CONTAINERS_MAX` containers sorted by name (`"containers"` in `truncated` when
cut), `NETWORKS_MAX` networks, `VOLUMES_MAX` volumes, `ip_owner` from record networks, gateways from
`gateway_of`, `seen_pairs` (`"seen"` in `truncated` when cut), `enrich_vhosts(vhosts, {f: nginx_extra(legacy, f, t)
for f, t in texts}, records)`.
Collector: call `kit.sh` with `timeout=min(20.0, kit.left(ctx))` (and `kit.CMD_TRIAL` in dry-run/selftest, as the
kit already enforces). Ids accepted only when matching `^[0-9a-f]{12,64}$` (containers, networks) or
`^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$` (volumes); one `docker inspect` with all of them; its stdout is parsed even
when the exit code is non-zero (an object removed meanwhile); unparseable → empty lists. `docker` missing (127)
→ `note("topology", "empty", "docker not installed")`; other failure as non-root →
`note("topology", "needs-root", "docker: permission denied")`. `seen` is read only when `os.geteuid() == 0`:
for each running record `pid_of(insp) > 0`, `(name, legacy._sockets(f"/proc/{pid}"))`, at most 200 containers.
Vhosts and texts come from `legacy_facts(ctx).get("vhosts", [])` and `ctx.legacy.NGINX_TEXTS`. Always
`ctx.share["topology"] = data` and `ctx.put("meta/topology.json", json.dumps(data, separators=(",", ":")).encode())`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_topology.py tests/test_probe.py`
Expected: all passed

- [ ] **Step 6: Commit**

```bash
git add probe/probe.py probe/sentinel_probe/topology.py probe/sentinel-probe.py tests/probe_part_fixture.py tests/test_probe_topology.py
git commit -m "feat(project-model): topology collector writes meta/topology.json"
```

### Task 5: Probe discovery — marker walk and kind detection

**Files:**
- Create: `probe/sentinel_probe/discovery.py` (+ one line `from . import discovery` in `all.py`)
- Test: `tests/test_probe_discovery.py`

**Interfaces:**
- Consumes: `legacy.open_dir(path) -> int`, `legacy.safe_read(root, rel, limit) -> bytes | None`, `legacy.PRUNE`.
- Produces (pure or read-only, in `discovery.py`):
  - `MARKERS = (".git", "composer.json", "package.json", "artisan", "bin/magento", "app/etc/env.php", "wp-config.php", "manage.py", "pyproject.toml", "requirements.txt", "go.mod", "Gemfile", "Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")`, `COMPONENTS_MAX = 30`, `KIND_ORDER = ("magento2", "laravel", "symfony", "wordpress", "drupal", "node", "python", "go", "ruby", "static")`, `MAGENTO_PKGS = ("magento/product-community-edition", "magento/product-enterprise-edition", "mage-os/product-community-edition")`, `NODE_REFINE = ("next", "nuxt", "express", "@nestjs/core")`.
  - `read_json(legacy, root: str, rel: str, limit: int = 1 << 20) -> dict` — `{}` unless the file is a JSON object.
  - `markers_at(dir_fd: int) -> list[str]` — markers present directly in that directory (`os.stat(..., dir_fd=, follow_symlinks=False)`; `.git` may be a dir or a regular file, the rest regular files), in `MARKERS` order; `extras_at(dir_fd) -> set[str]` ⊆ `{"wp-includes/version.php", "index.html"}`.
  - `walk_markers(legacy, path: str, depth: int) -> tuple[list[str], list[dict], set[str]]` — (markers of `path`, components `[{"rel", "markers"}]` sorted by `rel`, ≤ `COMPONENTS_MAX`, extras of `path`); `os.fwalk(".", dir_fd=legacy.open_dir(path), follow_symlinks=False)`, prunes `legacy.PRUNE` and directories deeper than `depth`; fd closed in `finally`; unopenable path → `([], [], set())`.
  - `kinds_of(markers: set[str], require: set[str], deps: set[str], extras: set[str]) -> list[str]` — every matching kind in `KIND_ORDER` order (rules of design §5.3 step 4: magento2 = `bin/magento` or a `MAGENTO_PKGS` requirement; laravel = `artisan` + `laravel/framework`; symfony = `symfony/framework-bundle`; wordpress = `wp-config.php` or `wp-includes/version.php`; drupal = a requirement starting `drupal/core`; node = `package.json`, followed by `node:<x>` for each `NODE_REFINE` dependency (`@nestjs/core` → `node:nestjs`); python = `manage.py`/`pyproject.toml`/`requirements.txt`; go = `go.mod`; ruby = `Gemfile`; static = `index.html` in extras and nothing else matched). `kind_of(kinds) -> str` = first entry without `:` or `"unknown"`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_probe_discovery.py
import json, os
from tests.probeload import load

probe = load()
disc = probe.v2["discovery"]


def _tree(tmp_path):
    shop = tmp_path / "shop"
    (shop / "bin").mkdir(parents=True)
    (shop / "bin" / "magento").write_text("#!php")
    (shop / "composer.json").write_text(json.dumps({"require": {"magento/product-community-edition": "2.4.7"}}))
    (shop / "vendor" / "x").mkdir(parents=True)
    (shop / "vendor" / "x" / "package.json").write_text("{}")
    (shop / "front").mkdir()
    (shop / "front" / "package.json").write_text(json.dumps({"dependencies": {"next": "14"}}))
    (shop / "a" / "b" / "c" / "d").mkdir(parents=True)
    (shop / "a" / "b" / "c" / "d" / "go.mod").write_text("module x")
    os.symlink("/etc", shop / "etc-link")
    return shop


def test_walk_markers(tmp_path):
    shop = _tree(tmp_path)
    top, comps, extras = disc.walk_markers(probe, str(shop), 3)
    assert top == ["composer.json", "bin/magento"]                           # MARKERS order
    assert comps == [{"rel": "front", "markers": ["package.json"]}]          # vendor pruned, depth 4 not reached
    assert disc.walk_markers(probe, str(tmp_path / "missing"), 3) == ([], [], set())


def test_kinds():
    assert disc.kinds_of({"bin/magento", "composer.json"}, set(), set(), set())[0] == "magento2"
    k = disc.kinds_of({"package.json"}, set(), {"next", "express"}, set())
    assert k == ["node", "node:next", "node:express"] and disc.kind_of(k) == "node"
    assert disc.kinds_of({"artisan"}, {"laravel/framework"}, set(), set()) == ["laravel"]
    assert disc.kinds_of(set(), {"drupal/core-recommended"}, set(), set()) == ["drupal"]
    assert disc.kinds_of(set(), set(), set(), {"index.html"}) == ["static"]
    assert disc.kind_of([]) == "unknown"


def test_read_json_hostile(tmp_path):
    (tmp_path / "composer.json").write_text("[1,2]")
    (tmp_path / "big.json").write_text("{" + " " * (2 << 20) + "}")
    assert disc.read_json(probe, str(tmp_path), "composer.json") == {}
    assert disc.read_json(probe, str(tmp_path), "big.json") == {}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_discovery.py`
Expected: FAIL with `KeyError: 'discovery'`

- [ ] **Step 3: Implement the functions above in `probe/sentinel_probe/discovery.py`**

Markers below the top are found by `os.stat(rel, dir_fd=dirfd, follow_symlinks=False)` inside the `fwalk` loop
(`bin/magento`, `app/etc/env.php` are two-level names checked from the directory that holds them).

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_discovery.py`
Expected: 3 passed

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/discovery.py probe/sentinel_probe/all.py probe/sentinel-probe.py tests/test_probe_discovery.py
git commit -m "feat(project-model): discovery marker walk and kind detection"
```

### Task 6: Probe discovery — project list, unassigned, the `discovery` collector

**Files:**
- Modify: `probe/sentinel_probe/discovery.py`
- Test: `tests/test_probe_discovery.py`

**Interfaces:**
- Consumes: Task 5; `topology.legacy_facts(ctx) -> dict` (keys `projects`, `roots`), `ctx.share["topology"]` (Task 4); `config2.value(cfg, "project_depth", root)` (plan 01).
- Produces:
  - `under(child: str, parent: str) -> bool` — `child == parent` or `child` starts with `parent.rstrip("/") + "/"`.
  - `unique_name(name: str, taken: set[str]) -> str` — the 1.x rule: `name`, then `name-2`, `name-3`, ...
  - `SYSTEM_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/var/run", "/etc", "/var/lib/docker", "/usr", "/boot")`, `UNASSIGNED_MAX = 100`.
  - `build(legacy, legacy_projects: list[dict], topo: dict, roots: list[str], depth: int) -> dict` → `{"schema": 1, "projects": [...], "unassigned": {"containers": [], "sites": [], "marker_dirs": [{"path", "markers"}]}, "truncated": []}`; each project: `{"name", "path", "owner", "found_by", "kind", "kinds", "components": [{"rel", "kind", "markers"}], "containers", "sites", "web_roots"}` (keys `git`, `manifests`, `docker`, `env`, `stores`, `docs` are added by Tasks 8 and 10).
  - Collector `discovery`: `@kit.collector("discovery", budget=120.0, after=("topology",))`; sets `ctx.share["discovery"]`; writes no member (Task 10's `discovery.save` does).

Rules of `build` (design §5.3):
1. Projects start as the 1.x list, same order, names and paths untouched; `found_by` starts `["root"]` when the
   parent of `path` is one of `roots`, else `["compose"]`.
2. Candidates: every vhost `host_root` and every bind `source` of a record with `compose.project != ""`, sorted;
   a candidate is added when it is not `under` any project path (existing or just added), not under a
   `SYSTEM_PREFIXES` entry, not `/`, and opens with `legacy.open_dir`; `name = unique_name(basename, names)`,
   `found_by = ["vhost"]` or `["mount"]`, `owner` from `os.stat(path).st_uid` via `pwd` (`""` on error).
3. `walk_markers(path, depth)`: each top marker adds `"git"` (for `.git`) or `"marker:<m>"` to `found_by`;
   components get `kind = kind_of(kinds_of(...))` from their own markers and `composer.json`/`package.json`.
4. `kinds` = project kinds then component kinds (deduplicated, order kept); `kind = kind_of(kinds)`.
5. `containers` = sorted record names whose `compose.workdir` or a bind `source` is `under` the path; `web_roots` =
   sorted host_roots under the path; `sites` = sorted vhost names whose `host_root` is under the path or whose
   `target` is in `containers`.
6. `unassigned`: running record names in no project; vhost names in no project's sites; directories at depth 1–2
   below each root and each parent of a compose workdir, with markers, under no project path; each list cut to
   `UNASSIGNED_MAX` (`"unassigned.<list>"` in `truncated`).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_probe_discovery.py (append)
from tests.probe_part_fixture import run_probe_part


def _topo(shop, extra):
    return {"containers": [{"name": "shop-php", "state": "running", "compose": {"project": "shop", "workdir": str(shop)},
                            "mounts": [{"type": "bind", "source": str(extra), "dest": "/data", "rw": True},
                                       {"type": "bind", "source": "/etc/nginx", "dest": "/etc/nginx", "rw": False}]},
                           {"name": "lonely", "state": "running", "compose": {"project": ""}, "mounts": []}],
            "vhosts": [{"names": ["shop.example.ro"], "host_root": str(shop / "pub"), "target": ""},
                       {"names": ["old.example.ro"], "host_root": "", "target": ""}]}


def test_build_projects(tmp_path):
    shop = _tree(tmp_path / "roots")
    extra = tmp_path / "srv" / "media"
    extra.mkdir(parents=True)
    (tmp_path / "roots" / "loose" / "app").mkdir(parents=True)
    (tmp_path / "roots" / "loose" / "app" / "composer.json").write_text("{}")
    legacy = [{"name": "shop", "path": str(shop), "owner": "web"}]
    d = disc.build(probe, legacy, _topo(shop, extra), [str(tmp_path / "roots")], 3)
    p = d["projects"][0]
    assert (p["name"], p["kind"], p["found_by"][:1]) == ("shop", "magento2", ["root"])
    assert "marker:bin/magento" in p["found_by"] and "node" in p["kinds"]
    assert p["components"] == [{"rel": "front", "kind": "node", "markers": ["package.json"]}]
    assert p["containers"] == ["shop-php"] and p["sites"] == ["shop.example.ro"]
    media = d["projects"][1]
    assert (media["name"], media["found_by"]) == ("media", ["mount"])
    assert all(not x["path"].startswith("/etc") for x in d["projects"])
    assert d["unassigned"]["containers"] == ["lonely"] and d["unassigned"]["sites"] == ["old.example.ro"]
    assert d["unassigned"]["marker_dirs"] == [{"path": str(tmp_path / "roots" / "loose" / "app"), "markers": ["composer.json"]}]
    assert disc.unique_name("shop", {"shop", "shop-2"}) == "shop-3"


def test_discovery_dry_run_non_root(tmp_path, monkeypatch):
    shop = _tree(tmp_path / "roots")
    share = {"topology": {"containers": [], "vhosts": []}}
    monkeypatch.setattr(probe, "SHARE", {"projects": [{"name": "shop", "path": str(shop), "owner": "web"}],
                                         "roots": [str(tmp_path / "roots")]}, raising=False)
    ctx, calls = run_probe_part(probe, "discovery", tmp_path, {}, share=share, monkeypatch=monkeypatch)
    assert ctx.share["discovery"]["projects"][0]["name"] == "shop" and calls == []
    assert not (tmp_path / "staging" / "meta" / "projects.json").exists()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_discovery.py`
Expected: FAIL with `AttributeError: ... 'build'`

- [ ] **Step 3: Implement `under`, `unique_name`, `build` and the collector**

The collector reads `depth = config2.value(ctx.cfg, "project_depth", ctx.root)` (clamped 1..4), the 1.x list and
roots from `topology.legacy_facts(ctx)`, and `ctx.share.get("topology") or {"containers": [], "vhosts": []}`; it
stops adding candidates and components when `kit.left(ctx) < 2` and puts `"projects"` in `truncated`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_discovery.py tests/test_probe.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/discovery.py probe/sentinel-probe.py tests/test_probe_discovery.py
git commit -m "feat(project-model): discovery collector builds the project list"
```

### Task 7: Probe gitfacts — file facts and account choice (ruling P8)

**Files:**
- Create: `probe/sentinel_probe/gitfacts.py` (+ `from . import gitfacts` in `all.py`)
- Test: `tests/test_probe_gitfacts.py`

**Interfaces:**
- Consumes: `legacy.safe_read(root, rel, limit)`, `legacy.mask_userinfo(url)`; a Task 6 project dict.
- Produces:
  - `RE_HEAD = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")`, `RE_REF = re.compile(r"^refs/heads/[A-Za-z0-9._/-]{1,200}$")` (and no `..` in it).
  - `repo_of(project: dict) -> tuple[str, str] | None` — `(repo_path, rel)`: the project dir when `"git"` is in `found_by`, else the first component whose markers hold `.git`, else `None`.
  - `empty_git(state: str, rel: str) -> dict` → `{"state", "rel", "branch": "", "head": "", "head_at": "", "remote": "", "fetched_at": "", "dirty": None, "dirty_files": [], "behind": None, "ahead": None, "log": [], "authors": []}`.
  - `file_facts(legacy, repo: str, rel: str) -> dict` — `empty_git` filled from files only: `state` is `"ok"`, `"file-only"` (`.git` is a regular file with `gitdir:`) or `"unreadable"` (HEAD not readable through `safe_read`); `branch` from `ref: refs/heads/<b>` when `RE_REF` matches; `head` from the loose ref, else the `packed-refs` line, else a detached HEAD, kept only when `RE_HEAD` matches; `remote` = `url` of `[remote "origin"]` in `.git/config` (line scan, ≤ 64 KiB) through `mask_userinfo`, cut to 512; `head_at` = mtime of the loose ref file, else of `logs/HEAD`; `fetched_at` = mtime of `FETCH_HEAD`; times as `YYYY-MM-DDTHH:MM:SSZ`.
  - `choose_account(euid: int, owner_uid: int, git_mode: int, config_mode: int) -> tuple[int | None, str]` — `(uid to run git as, refusal reason)`: non-root runs only in its own repositories (`(euid, "")` when `owner_uid == euid`, else `(None, "not the probe user's repository")`); root runs as a non-root owner (`(owner_uid, "")`); a root-owned repo runs as root only when neither mode has `0o022` bits, else `(None, "repository is writable by others")`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_probe_gitfacts.py
import os, stat
from tests.probeload import load

probe = load()
gf = probe.v2["gitfacts"]
H = "a" * 40


def _repo(tmp_path, head=f"ref: refs/heads/main\n"):
    g = tmp_path / "shop" / ".git"
    (g / "refs" / "heads").mkdir(parents=True)
    (g / "HEAD").write_text(head)
    (g / "refs" / "heads" / "main").write_text(H + "\n")
    (g / "config").write_text('[core]\n\tbare = false\n[remote "origin"]\n\turl = https://bot:s3cret@git.example.com/shop.git\n')
    (g / "FETCH_HEAD").write_text("")
    return tmp_path / "shop"


def test_file_facts(tmp_path):
    f = gf.file_facts(probe, str(_repo(tmp_path)), "")
    assert (f["state"], f["branch"], f["head"]) == ("ok", "main", H)
    assert f["remote"] == "https://***@git.example.com/shop.git" and "s3cret" not in str(f)
    assert f["head_at"].endswith("Z") and f["fetched_at"].endswith("Z")
    assert f["dirty"] is None and f["log"] == [] and f["authors"] == []


def test_file_facts_hostile(tmp_path):
    shop = _repo(tmp_path, head="ref: refs/heads/../../../../etc/passwd\n")
    assert gf.file_facts(probe, str(shop), "")["branch"] == ""
    (shop / ".git" / "HEAD").write_text("not-a-sha")
    assert gf.file_facts(probe, str(shop), "")["head"] == ""
    other = tmp_path / "wt"
    other.mkdir()
    (other / ".git").write_text("gitdir: /elsewhere/.git/worktrees/x\n")
    assert gf.file_facts(probe, str(other), "")["state"] == "file-only"
    link = tmp_path / "ln"
    link.mkdir()
    os.symlink("/etc", link / ".git")
    assert gf.file_facts(probe, str(link), "")["state"] == "unreadable"


def test_choose_account():
    assert gf.choose_account(1000, 1000, 0o755, 0o644) == (1000, "")
    assert gf.choose_account(1000, 33, 0o755, 0o644) == (None, "not the probe user's repository")
    assert gf.choose_account(0, 33, 0o777, 0o666) == (33, "")
    assert gf.choose_account(0, 0, 0o755, 0o644) == (0, "")
    assert gf.choose_account(0, 0, 0o775, 0o644) == (None, "repository is writable by others")
    assert gf.choose_account(0, 0, 0o755, 0o646) == (None, "repository is writable by others")


def test_repo_of():
    assert gf.repo_of({"path": "/p", "found_by": ["root", "git"], "components": []}) == ("/p", "")
    assert gf.repo_of({"path": "/p", "found_by": ["root"], "components": [{"rel": "src", "markers": [".git"]}]}) == ("/p/src", "src")
    assert gf.repo_of({"path": "/p", "found_by": ["root"], "components": []}) is None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_gitfacts.py`
Expected: FAIL with `KeyError: 'gitfacts'`

- [ ] **Step 3: Implement `repo_of`, `empty_git`, `file_facts`, `choose_account` in `gitfacts.py`**

Every read goes through `legacy.safe_read(repo, ".git/<rel>", 64 << 10)`; mtimes through `os.stat` on an fd
from `legacy.open_dir(repo + "/.git")` with `follow_symlinks=False`. No `git` binary in this task.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_gitfacts.py`
Expected: 4 passed

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/gitfacts.py probe/sentinel_probe/all.py probe/sentinel-probe.py tests/test_probe_gitfacts.py
git commit -m "feat(project-model): git facts from files and the account rule"
```

### Task 8: Probe gitfacts — binary facts and the `gitfacts` collector

**Files:**
- Modify: `probe/sentinel_probe/gitfacts.py`
- Test: `tests/test_probe_gitfacts.py`

**Interfaces:**
- Consumes: Task 7; `ctx.share["discovery"]` (Task 6); `kit.sh(..., env=, user=)`, `kit.collector`, `legacy.note`.
- Produces:
  - `GIT = ("git", "-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null")`, `GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "HOME": "/nonexistent", "PATH": "/usr/local/bin:/usr/bin:/bin"}`, `GIT_MIN = (2, 15)`, `LOG_FORMAT = "--format=%H%x1f%an%x1f%aI%x1f%s"`.
  - Parsers: `parse_version(out: bytes) -> tuple[int, int]` (`(0, 0)` when unreadable); `parse_status(out: bytes) -> tuple[int, list[str]]` (count, first 20 paths cut to 512); `parse_counts(out: bytes) -> tuple[int | None, int | None]` → `(ahead, behind)` of `rev-list --left-right --count HEAD...@{upstream}`; `parse_log(out: bytes) -> list[dict]` → `[{"h", "an", "at", "s"}]` ≤ 20 (`h` must match `RE_HEAD`, `an` ≤ 128, `s` ≤ 300); `parse_shortlog(out: bytes, log: list[dict]) -> list[dict]` → `[{"name", "commits", "last"}]` ≤ 20, `last` = date part of the newest `at` of that name in `log`, else `""`.
  - Collector `gitfacts`: `@kit.collector("gitfacts", budget=120.0, after=("discovery",), config="git", commands=(("git", "--version"), GIT))`. Sets `project["git"]` on every project of `ctx.share["discovery"]` that has a repo (`file_facts`, then binary facts when allowed).

Binary runs (all with `env=GIT_ENV`, `user=<pwd name of the chosen uid>` unless it equals the euid, `timeout=min(10.0, kit.left(ctx))`):
`GIT + ("-C", repo, "status", "--porcelain=v1", "--untracked-files=no")`,
`GIT + ("-C", repo, "rev-list", "--left-right", "--count", "HEAD...@{upstream}")`,
`GIT + ("-C", repo, "log", "-n", "20", LOG_FORMAT)`,
`GIT + ("-C", repo, "shortlog", "-sn", "--since=90.days", "HEAD")`. Never `fetch`, never any other subcommand.
`git --version` runs once per run; below `GIT_MIN` → `note("git", "missing-tool", "git 2.15 or newer needed")`,
missing binary → the same note; a refusal from `choose_account` with reason `"repository is writable by others"`
→ `note("git", "denied", "repository is writable by others")` (other refusals: no note). A failing command leaves
its fields `None`/`[]`; `state` stays `"ok"`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_probe_gitfacts.py (append)
from tests.probe_part_fixture import run_probe_part


def test_parsers():
    assert gf.parse_version(b"git version 2.39.5\n") == (2, 39) and gf.parse_version(b"junk") == (0, 0)
    assert gf.parse_status(b" M a.php\n M b.php\n") == (2, ["a.php", "b.php"])
    assert gf.parse_counts(b"0\t3\n") == (0, 3) and gf.parse_counts(b"x") == (None, None)
    log = gf.parse_log(f"{H}\x1fAna\x1f2026-11-20T10:00:00+02:00\x1ffix cart\nbad\x1fx\n".encode())
    assert log == [{"h": H, "an": "Ana", "at": "2026-11-20T10:00:00+02:00", "s": "fix cart"}]
    assert gf.parse_shortlog(b"    12\tAna\n     1\tBob\n", log) == [
        {"name": "Ana", "commits": 12, "last": "2026-11-20"}, {"name": "Bob", "commits": 1, "last": ""}]


def test_gitfacts_dry_run_non_root(tmp_path, monkeypatch):
    shop = _repo(tmp_path)
    me = os.stat(shop).st_uid
    share = {"discovery": {"projects": [{"name": "shop", "path": str(shop), "found_by": ["root", "git"], "components": []}]}}
    answers = {("git", "--version"): (0, b"git version 2.39.5\n", ""),
               gf.GIT + ("-C", str(shop), "status"): (0, b" M a.php\n", ""),
               gf.GIT + ("-C", str(shop), "rev-list"): (0, b"0\t3\n", "")}
    ctx, calls = run_probe_part(probe, "gitfacts", tmp_path, answers, euid=me, share=share, monkeypatch=monkeypatch)
    g = ctx.share["discovery"]["projects"][0]["git"]
    assert (g["dirty"], g["dirty_files"], g["behind"], g["ahead"]) == (1, ["a.php"], 3, 0)
    assert all("fetch" not in argv for argv, _ in calls) and all(t <= 5.0 for _, t in calls)
    assert sum(1 for argv, _ in calls if argv == ("git", "--version")) == 1


def test_gitfacts_old_git(tmp_path, monkeypatch):
    shop = _repo(tmp_path)
    share = {"discovery": {"projects": [{"name": "shop", "path": str(shop), "found_by": ["git"], "components": []}]}}
    ctx, calls = run_probe_part(probe, "gitfacts", tmp_path, {("git", "--version"): (0, b"git version 2.11.0\n", "")},
                                euid=os.stat(shop).st_uid, share=share, monkeypatch=monkeypatch)
    g = ctx.share["discovery"]["projects"][0]["git"]
    assert g["head"] == H and g["dirty"] is None and len(calls) == 1
    assert probe.CAPS["git"]["status"] == "missing-tool"
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_gitfacts.py`
Expected: FAIL with `AttributeError: ... 'parse_version'`

- [ ] **Step 3: Implement the constants, parsers and the collector in `gitfacts.py`**

Notes go through `ctx.legacy.note(name, status, reason)`, which stores `CAPS[name] = {"status", "reason"}`
(`probe/probe.py` near line 828). Owner name from `pwd.getpwuid(uid).pw_name`; unknown uid → skip the binary.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_gitfacts.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/gitfacts.py probe/sentinel-probe.py tests/test_probe_gitfacts.py
git commit -m "feat(project-model): gitfacts collector with the git binary"
```

### Task 9: Probe projectfacts — composer, package, Dockerfile, compose reader

**Files:**
- Create: `probe/sentinel_probe/projectfacts.py` (+ `from . import projectfacts` in `all.py`)
- Test: `tests/test_probe_projectfacts.py`, `tests/test_probe_redos.py` (add one test)

**Interfaces:**
- Consumes: `discovery.read_json(legacy, root, rel, limit=1 << 20) -> dict` (Task 5); `legacy.redact(text) -> str`.
- Produces (pure):
  - `DEPS_MAX = 200`, `ITEMS_MAX = 50`, `SERVICES_MAX = 100`, `COMPOSE_MAX = 256 << 10`.
  - `composer_facts(data: dict) -> dict` → `{"name", "description", "type", "require": {pkg: constraint} (≤ 200), "scripts": [names]}`; `repositories`, `config`, `extra` never read.
  - `package_facts(legacy, data: dict) -> dict` → `{"name", "description", "scripts": {name: redact(value)[:200]}, "deps": {...} (dependencies + devDependencies, ≤ 200), "engines": {...}}`.
  - `dockerfile_facts(text: str) -> dict` → `{"from": [...], "expose": [...], "user": ""}` — line scan with `\` continuation, ≤ 20 each, values cut to 256, text cut to 256 KiB; `FROM x AS y` keeps `x`.
  - `compose_services(text: str) -> list[dict] | None` — the two-space-indented subset of design §5.3; each service `{"name", "image", "build", "depends_on", "ports", "networks", "volumes", "healthcheck": bool, "env_keys"}`; `None` when the text uses tabs, another indent unit, flow style (`{`, `[` after `services:`) or exceeds `COMPOSE_MAX`. Environment values are never kept (`- KEY=value` and `KEY: value` both give `KEY`).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_probe_projectfacts.py
from tests.probeload import load

probe = load()
pf = probe.v2["projectfacts"]

COMPOSE = """services:
  php:
    image: shop-php:latest
    build:
      context: ./docker/php
    depends_on:
      - db
    ports:
      - "8080:80"
    environment:
      - DB_PASSWORD=hunter2
      APP_ENV: production
    healthcheck:
      test: ["CMD", "true"]
  db:
    image: mariadb:10.6
    volumes:
      - dbdata:/var/lib/mysql
volumes:
  dbdata: {}
"""


def test_compose_services():
    s = pf.compose_services(COMPOSE)
    assert [x["name"] for x in s] == ["php", "db"]
    php = s[0]
    assert (php["image"], php["build"], php["depends_on"], php["ports"]) == ("shop-php:latest", "./docker/php", ["db"], ["8080:80"])
    assert php["env_keys"] == ["DB_PASSWORD", "APP_ENV"] and php["healthcheck"] is True
    assert "hunter2" not in str(s) and s[1]["volumes"] == ["dbdata:/var/lib/mysql"]
    assert pf.compose_services("services:\n\tphp:\n") is None
    assert pf.compose_services("services: {php: {image: x}}\n") is None


def test_manifests():
    c = pf.composer_facts({"name": "acme/shop", "require": {"php": "^8.2"}, "scripts": {"post-install-cmd": "x"},
                           "repositories": [{"url": "https://u:p@repo"}], "config": {"http-basic": {"a": "b"}}})
    assert c == {"name": "acme/shop", "description": "", "type": "", "require": {"php": "^8.2"}, "scripts": ["post-install-cmd"]}
    p = pf.package_facts(probe, {"name": "front", "scripts": {"deploy": "curl -H 'Authorization: Bearer abcdef0123456789abcdef' x"},
                                 "dependencies": {"next": "14"}, "devDependencies": {"jest": "29"}})
    assert p["deps"] == {"next": "14", "jest": "29"} and "abcdef0123456789abcdef" not in p["scripts"]["deploy"]
    assert pf.dockerfile_facts("FROM php:8.2-fpm AS base\nEXPOSE 9000 \\\n  9001\nUSER www-data\n") == {
        "from": ["php:8.2-fpm"], "expose": ["9000", "9001"], "user": "www-data"}
```

```python
# tests/test_probe_redos.py (append)
def test_compose_reader_is_linear():
    import time
    from tests.probeload import load
    pf = load().v2["projectfacts"]
    hostile = "services:\n" + "  a:\n    environment:\n" + "      - " + "A" * 200000 + "=\n" + ("    ports:\n" + "      - x\n" * 20000)
    t = time.monotonic()
    pf.compose_services(hostile[:pf.COMPOSE_MAX])
    pf.dockerfile_facts("FROM " + "\\\n" * 100000)
    assert time.monotonic() - t < 1.0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_projectfacts.py tests/test_probe_redos.py::test_compose_reader_is_linear`
Expected: FAIL with `KeyError: 'projectfacts'`

- [ ] **Step 3: Implement the four functions in `probe/sentinel_probe/projectfacts.py`**

Compose reader: one pass over `text.splitlines()`; state = (in `services`, current service, current key); a line's
indent is `len(line) - len(line.lstrip(" "))` and must be a multiple of 2; list items (`- x`) and mapping keys
(`x:`) at indent 6 feed the current key; `build: ./x` or `build:` + `context: ./x`; quotes stripped from scalars.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_projectfacts.py tests/test_probe_redos.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add probe/sentinel_probe/projectfacts.py probe/sentinel_probe/all.py probe/sentinel-probe.py tests/test_probe_projectfacts.py tests/test_probe_redos.py
git commit -m "feat(project-model): manifest, Dockerfile and compose facts"
```

### Task 10: Probe projectfacts — .env, stores, docs; `projectfacts` and `discovery.save` collectors

**Files:**
- Modify: `probe/sentinel_probe/projectfacts.py`, `probe/sentinel_probe/discovery.py`
- Test: `tests/test_probe_projectfacts.py`, `tests/test_probe_redos.py` (add one test)

**Interfaces:**
- Consumes: Task 9; `legacy.parse_env_php(text) -> dict | None`, `legacy._php_tokens(text) -> list | None`, `legacy._php_value(toks, i) -> (value, i)`, `legacy.redact_lines(text) -> str`, `legacy.safe_read`; `ctx.share["discovery"]`, `ctx.share["topology"]`.
- Produces:
  - `ENV_FILES = (".env", ".env.local", ".env.production")`, `ENV_ALLOW = ("APP_ENV", "APP_DEBUG", "APP_URL", "NODE_ENV", "MAGE_MODE", "DB_CONNECTION", "DB_HOST", "DB_PORT", "DB_DATABASE", "REDIS_HOST", "REDIS_PORT", "CACHE_DRIVER", "CACHE_STORE", "SESSION_DRIVER", "QUEUE_CONNECTION", "MAIL_MAILER", "MAIL_HOST", "LOG_LEVEL", "WP_ENV", "WP_DEBUG")`, `RE_ENV_VALUE = re.compile(r"^[A-Za-z0-9_.:/@-]{0,200}$")`, `RE_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")`, `KEYS_MAX = 300`.
  - `env_pairs(text: str) -> dict[str, str]` (internal; never shipped) and `env_facts(name: str, pairs: dict) -> dict` → `{"file", "keys" (≤ 300, sorted), "values"}`; a value is kept only for an `ENV_ALLOW` key, matching `RE_ENV_VALUE` and with no `@` followed by a letter or digit.
  - `stores_from_env(pairs: dict) -> list[dict]`, `stores_from_env_php(legacy, text: str) -> list[dict]`, `stores_from_wp(text: str) -> list[dict]` → rows `{"store", "role", "from", "host", "port", "name", "user_set", "password_set", "target": ""}`. env.php: db from `parse_env_php`; cache = `cache.frontend.*.backend_options.server`/`port` (`redis`, `cache`); session = `session.redis.host`/`port` (`redis`, `session`); queue = `queue.amqp.host`/`port` (`rabbitmq`, `queue`); search = `system.default.catalog.search.<engine>_server_hostname`/`_server_port` (`opensearch` or `elasticsearch`, `search`). wp-config: `RE_WP = re.compile(r"define\(\s*['\"](DB_HOST|DB_NAME|DB_USER|DB_PASSWORD)['\"]\s*,\s*['\"]([^'\"\n]{0,256})['\"]\s*\)")`.
  - `store_target(store: dict, records: list[dict], containers: list[str]) -> str` — record whose name or alias equals `host`, preferring the project's own containers.
  - `DOC_FIRST = ("README.md", "README", "readme.md", "README.rst")`, `DOC_MORE = ("INSTALL.md", "DEPLOY.md", "DEPLOYMENT.md", "docs/README.md")`, `DOC_MAX = 48 << 10`, `DOCS_MAX = 300`; `doc_names(legacy, path) -> list[str]` (first existing of `DOC_FIRST` + up to two of `DOC_MORE`).
  - Collector `projectfacts`: `@kit.collector("projectfacts", budget=120.0, after=("discovery",), config="docs")` — adds `manifests`, `docker`, `env`, `stores`, `docs: [{"name", "bytes", "sha256"}]` to each project; on `ctx.kind == "inventory"` puts `meta/docs/<project name>/<doc name>` = `redact_lines(text[:DOC_MAX])` UTF-8 (≤ `DOCS_MAX` members, `"docs"` in `truncated` beyond). `sha256`/`bytes` describe the redacted text.
  - Collector `discovery.save` (in `discovery.py`): `@kit.collector("discovery.save", budget=10.0, after=("discovery", "gitfacts", "projectfacts"))` — puts `meta/projects.json` (compact JSON of `ctx.share["discovery"]`, `"schema": 1`); over 4 MiB it drops, in order, `docs`, `git.log`, `git.dirty_files`, `manifests` from every project until it fits and adds `"size"` to `truncated`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_probe_projectfacts.py (append)
import hashlib, json
from tests.probe_part_fixture import run_probe_part

ENV = "APP_ENV=production\nAPP_KEY=base64:s3cr3t\nDB_HOST=db\nDB_PASSWORD=hunter2\nMAIL_HOST=user@smtp.x\nexport REDIS_HOST=redis\n"
ENV_PHP = """<?php return ['db' => ['connection' => ['default' => ['host' => 'db', 'dbname' => 'shop',
 'username' => 'shop', 'password' => 'hunter2']]], 'session' => ['save' => 'redis', 'redis' => ['host' => 'redis', 'port' => '6379']],
 'queue' => ['amqp' => ['host' => 'rabbit', 'port' => '5672', 'password' => 'p']]];"""


def test_env_and_stores():
    pairs = pf.env_pairs(ENV)
    e = pf.env_facts(".env", pairs)
    assert e["keys"] == ["APP_ENV", "APP_KEY", "DB_HOST", "DB_PASSWORD", "MAIL_HOST", "REDIS_HOST"]
    assert e["values"] == {"APP_ENV": "production", "DB_HOST": "db", "REDIS_HOST": "redis"}
    s = pf.stores_from_env_php(probe, ENV_PHP)
    assert {"store": "mysql", "role": "db", "from": "env.php", "host": "db", "port": "", "name": "shop",
            "user_set": True, "password_set": True, "target": ""} in s
    assert {(x["store"], x["role"], x["host"]) for x in s} >= {("redis", "session", "redis"), ("rabbitmq", "queue", "rabbit")}
    wp = pf.stores_from_wp("define( 'DB_HOST', 'mysql:3306' ); define('DB_PASSWORD','x');")
    assert wp[0]["host"] == "mysql" and wp[0]["port"] == "3306" and wp[0]["password_set"] is True
    assert "hunter2" not in json.dumps(s + wp + [e])


def test_projectfacts_inventory_docs(tmp_path, monkeypatch):
    shop = tmp_path / "shop"
    shop.mkdir()
    (shop / "README.md").write_text("# Shop\npassword=hunter2\n<script>alert(1)</script>\n" + "x" * (60 << 10))
    (shop / ".env").write_text(ENV)
    share = {"discovery": {"projects": [{"name": "shop", "path": str(shop), "found_by": ["root"], "components": [],
                                         "containers": []}], "truncated": []},
             "topology": {"containers": []}}
    ctx, calls = run_probe_part(probe, "projectfacts", tmp_path, {}, share=share, monkeypatch=monkeypatch,
                                mode="dry-run")
    p = ctx.share["discovery"]["projects"][0]
    assert p["env"]["values"]["APP_ENV"] == "production" and calls == []
    assert not (tmp_path / "staging" / "meta" / "docs").exists()          # audit kind: no doc members
    ctx, _ = run_probe_part(probe, "projectfacts", tmp_path / "inv", {}, share=json.loads(json.dumps(share)),
                            monkeypatch=monkeypatch, kind="inventory")
    doc = (tmp_path / "inv" / "staging" / "meta" / "docs" / "shop" / "README.md").read_bytes()
    assert len(doc) <= 48 << 10 and b"hunter2" not in doc
    d = ctx.share["discovery"]["projects"][0]["docs"][0]
    assert d == {"name": "README.md", "bytes": len(doc), "sha256": hashlib.sha256(doc).hexdigest()}


def test_save_writes_projects_json(tmp_path, monkeypatch):
    share = {"discovery": {"schema": 1, "projects": [{"name": "a", "docs": [], "git": {"log": [], "dirty_files": []}}],
                           "unassigned": {"containers": [], "sites": [], "marker_dirs": []}, "truncated": []}}
    run_probe_part(probe, "discovery.save", tmp_path, {}, share=share, monkeypatch=monkeypatch)
    data = json.loads((tmp_path / "staging" / "meta" / "projects.json").read_bytes())
    assert data["schema"] == 1 and data["projects"][0]["name"] == "a"
```

```python
# tests/test_probe_redos.py (append)
def test_env_php_and_wp_are_linear():
    import time
    from tests.probeload import load
    p = load()
    pf = p.v2["projectfacts"]
    t = time.monotonic()
    pf.stores_from_wp("define('DB_HOST', '" + "a" * 500000)
    pf.stores_from_env_php(p, "<?php return [" + "'a' => [" * 50000)
    pf.env_pairs("A=" + "=" * 1000000)
    assert time.monotonic() - t < 1.0
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_projectfacts.py tests/test_probe_redos.py::test_env_php_and_wp_are_linear`
Expected: FAIL with `AttributeError: ... 'env_pairs'`

- [ ] **Step 3: Implement the functions and both collectors**

`.env` is the first existing of `ENV_FILES` (read ≤ 256 KiB through `safe_read`); `export ` prefix and quotes are
stripped. `stores_from_env`: `DB_CONNECTION` (`mysql` default) + `DB_HOST`/`DB_PORT`/`DB_DATABASE`, `REDIS_HOST`/
`REDIS_PORT` (`redis`, `cache`), `DATABASE_URL` host/port/path only. Composer and package facts come from
`discovery.read_json`; Dockerfiles from the project dir and every component holding `Dockerfile`; compose files
from those holding a compose marker (`services: []` + `"compose:<rel>"` in `truncated` when the reader returns
`None`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe_projectfacts.py tests/test_probe_redos.py tests/test_probe.py`
Expected: all passed

- [ ] **Step 5: Run a full bundle as non-root and check the members**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_probe.py -k bundle`
Expected: passed; then add to `tests/test_probe_projectfacts.py`:

```python
def test_bundle_has_meta_members(tmp_path, monkeypatch):
    from tests.test_probe import _stub_collection
    _stub_collection(probe, monkeypatch, tmp_path)
    import tarfile
    out = probe.build_bundle("audit", {"server": "t", "project_roots": []}, tmp_path / "out", state=tmp_path / "st")
    names = tarfile.open(out).getnames()
    assert "meta/topology.json" in names and "meta/projects.json" in names
```

- [ ] **Step 6: Commit**

```bash
git add probe/sentinel_probe/projectfacts.py probe/sentinel_probe/discovery.py probe/sentinel-probe.py tests/test_probe_projectfacts.py tests/test_probe_redos.py
git commit -m "feat(project-model): env, stores and docs facts; meta/projects.json"
```

### Task 11: Server — tables, `servers.env`, `insights.area_key`, `insights.forget`

**Files:**
- Modify: `sentinel/db.py` (add lines: `PROJECT_TABLES` and `TABLES += PROJECT_TABLES` right after the `TABLES = ...` statement near line 387 at commit 3efb823; `migrate_project_model` next to the other `migrate_*`; one call line at the end of the `migrate_*` calls in `_setup`)
- Modify: `sentinel/insights.py` (add `area_key`, `forget`; the body of `new_area` in `Snapshot._areas` calls `area_key`)
- Test: `tests/test_project_model_db.py`

**Interfaces:**
- Produces:
  - `db.PROJECT_TABLES` — exactly the five statements of design §8.1:

```sql
CREATE TABLE IF NOT EXISTS projects (server_id INTEGER NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT 'unknown', facts TEXT NOT NULL DEFAULT '{}', facts_hash TEXT NOT NULL DEFAULT '', docs_hash TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, gone_at TEXT, PRIMARY KEY (server_id, key), UNIQUE (server_id, path));
CREATE TABLE IF NOT EXISTS project_docs (server_id INTEGER NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL, text TEXT NOT NULL, sha256 TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY (server_id, key, name));
CREATE TABLE IF NOT EXISTS project_git (server_id INTEGER NOT NULL, key TEXT NOT NULL, at TEXT NOT NULL, branch TEXT NOT NULL DEFAULT '', head TEXT NOT NULL DEFAULT '', remote TEXT NOT NULL DEFAULT '', dirty INTEGER, behind INTEGER, PRIMARY KEY (server_id, key, at));
CREATE TABLE IF NOT EXISTS containers (server_id INTEGER NOT NULL, name TEXT NOT NULL, project_key TEXT NOT NULL DEFAULT '', facts TEXT NOT NULL, state TEXT NOT NULL DEFAULT '', health TEXT NOT NULL DEFAULT '', image TEXT NOT NULL DEFAULT '', image_id TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, gone_at TEXT, PRIMARY KEY (server_id, name));
CREATE TABLE IF NOT EXISTS edges (server_id INTEGER NOT NULL, kind TEXT NOT NULL, src TEXT NOT NULL, dst TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY (server_id, kind, src, dst, detail));
```

  - `db.migrate_project_model(conn) -> None` — `_add_column(conn, "servers", "env", "TEXT NOT NULL DEFAULT ''")`; idempotent.
  - `insights.area_key(name: str, path: str | None, taken: set[str]) -> str` — today's rule, moved verbatim: `key = _slug(name)`; when taken, `parent = path.rstrip("/").split("/")[-2] if path and path.count("/") > 1 else "x"` and `key = _slug(f"{parent}-{name}")`. It does not add to `taken` (the caller does).
  - `insights.forget(server_id: int) -> None` — removes the server from `insights._cache` under `insights._lock`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_project_model_db.py
from sentinel import db, insights
from tests.roles_fixture import make_roles_db

COLS = {"projects": ["server_id", "key", "name", "path", "kind", "facts", "facts_hash", "docs_hash", "first_seen", "last_seen", "gone_at"],
        "project_docs": ["server_id", "key", "name", "text", "sha256", "at"],
        "project_git": ["server_id", "key", "at", "branch", "head", "remote", "dirty", "behind"],
        "containers": ["server_id", "name", "project_key", "facts", "state", "health", "image", "image_id", "first_seen", "last_seen", "gone_at"],
        "edges": ["server_id", "kind", "src", "dst", "detail", "first_seen", "last_seen"]}


def test_tables_and_env_column(tmp_path):
    s, c = make_roles_db(tmp_path)
    for table, cols in COLS.items():
        assert [r[1] for r in c.execute(f"PRAGMA table_info({table})")] == cols
    assert "env" in [r[1] for r in c.execute("PRAGMA table_info(servers)")]
    db.migrate_project_model(c)                                   # idempotent
    assert c.execute("SELECT env FROM servers WHERE id = 1").fetchone()[0] == ""


def test_area_key_is_todays_rule():
    assert insights.area_key("Shop", "/var/www/shop", set()) == "shop"
    assert insights.area_key("shop", "/srv/a/shop", {"shop"}) == "a-shop"
    assert insights.area_key("shop", None, {"shop"}) == "x-shop"
    taken = {"shop"}
    insights.area_key("x", "/x", taken)
    assert taken == {"shop"}


def test_forget(tmp_path):
    s, c = make_roles_db(tmp_path)
    insights.snapshot(c, 1)
    assert 1 in insights._cache
    insights.forget(1)
    insights.forget(99)
    assert 1 not in insights._cache
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_db.py`
Expected: FAIL (`no such table: projects` / `AttributeError: ... 'area_key'`)

- [ ] **Step 3: Add `PROJECT_TABLES`, `migrate_project_model`, `area_key`, `forget`; `new_area` calls `area_key(name, path, keys)` then `keys.add(key)`**

- [ ] **Step 4: Run the new tests and the area tests**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_db.py tests/test_scope_leaks.py tests/test_roles_pages.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/db.py sentinel/insights.py tests/test_project_model_db.py
git commit -m "feat(project-model): project tables, servers.env, area_key and forget"
```

### Task 12: Server — `meta/topology.json` handler (containers, edges)

**Files:**
- Create: `sentinel/projectmeta.py`; Modify: `sentinel/metaparts.py` (add `from . import projectmeta  # noqa: F401`)
- Create: `tests/project_model_fixture.py`
- Test: `tests/test_projectmeta.py`

**Interfaces:**
- Consumes: `meta.Member`, `meta.register`, `meta.load_json`, `meta.s`, `meta.i`, `meta.lst`, `meta.name` (plan 01); `insights.forget` (Task 11); `db.kv_get`, `db.kv_set`.
- Produces (in `projectmeta.py`):
  - `RE_PKEY = re.compile(r"^[a-z0-9._-]{1,80}$")`, `TOPOLOGY_MAX = 4 << 20`, `PROJECTS_MAX = 4 << 20`, `DOC_MAX = 64 << 10`, `EDGE_KINDS = ("proxy", "net", "dep", "vol", "seen", "pub")`.
  - `note(conn, server, member: str, msg: str) -> None` — appends `{"member", "msg"}` to the JSON list in kv `meta_errors:<slug>` (last 50 kept), the same kv plan 01's `meta.receive` writes.
  - `clean_container(v) -> dict | None` — the Task 1 shape rebuilt from scratch with `meta.*` helpers (unknown keys dropped; `None` when `meta.name(v["name"]) == ""`).
  - `edges_of(topo: dict) -> set[tuple[str, str, str, str]]` — `(kind, src, dst, detail)`: `pub` (`f"{host_ip}:{host_port}"` → container, detail `f"{port}/{proto}"`), `proxy` (each vhost name → `target`, detail vhost `container`), `dep` (container → the container of the same compose project whose `compose.service` is in `depends_on`), `net` (each pair of containers sharing a network, src < dst, detail network name), `vol` (container → `volume:<name>` for each volume mount, detail `dest`), `seen` (`src` → `dst`, detail `str(port)`).
  - `on_topology(conn, settings, server, path, name, collected_at) -> None` — upserts `containers` (keeps `first_seen`, sets `last_seen = collected_at`, `gone_at = NULL`; absent rows of the server get `gone_at = collected_at`), replaces the server's edges (`first_seen` kept for an edge seen before, edges absent from this upload deleted), then `link_containers(conn, server["id"])` and `insights.forget(server["id"])`.
  - `link_containers(conn, server_id: int) -> None` — `containers.project_key` = key of the area of `insights.Snapshot(conn, server_id)` holding that container name (fresh object, not the cache), else `""`.
  - Registered: `meta.register(meta.Member("meta/topology.json", TOPOLOGY_MAX, on_topology))`.
  - `tests/project_model_fixture.py`: `TOPO` (server 1: containers `alpha-php` (image `alpha-php:1`, running), `alpha-nginx` (image `nginx:1.25`, running, port `{"host_ip": "0.0.0.0", "host_port": 443, "port": 443, "proto": "tcp"}`), `alpha-db` (image `mariadb:10.6`, state `exited`), all three with `compose = {"project": "alpha", "service": "php"|"nginx"|"db", "workdir": "/var/www/docker/alpha", "files": []}` and `alpha-php.depends_on = ["db"]`, and `beta-php` (image `beta-php:1`, running, compose project `beta`, workdir `/var/www/docker/beta`); network `alpha_default` (alpha-php, alpha-nginx, alpha-db); `seen` `alpha-php → alpha-db:3306` and `alpha-php → beta-php:9000`; vhosts `alpha.example.com` (target `alpha-php`) and `beta.example.com` (target `beta-php`)), `PROJECTS` (Task 13), `seed_model(c, s, server_id: int = 1) -> None` (writes both dicts to a temp dir and calls `on_topology` then `on_projects` with `servers.get(c, server_id)` and `collected_at = db.now()`, commits).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_projectmeta.py
import json
from sentinel import db, insights, meta, projectmeta, servers
from tests.project_model_fixture import TOPO
from tests.roles_fixture import make_roles_db


def _put(tmp_path, data, name="topology.json"):
    p = tmp_path / name
    p.write_text(json.dumps(data))
    return p


def test_topology_rows_and_edges(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = servers.get(c, 1)
    projectmeta.on_topology(c, s, srv, _put(tmp_path, TOPO), "meta/topology.json", "2026-11-27T08:00:00Z")
    rows = {r["name"]: r for r in c.execute("SELECT * FROM containers WHERE server_id = 1")}
    assert set(rows) == {"alpha-php", "alpha-nginx", "alpha-db", "beta-php"}
    assert rows["alpha-php"]["project_key"] == "alpha" and rows["beta-php"]["project_key"] == "beta"
    edges = {tuple(r) for r in c.execute("SELECT kind, src, dst, detail FROM edges WHERE server_id = 1")}
    assert ("seen", "alpha-php", "alpha-db", "3306") in edges and ("proxy", "alpha.example.com", "alpha-php", "alpha-nginx") in edges
    gone = dict(TOPO, containers=[x for x in TOPO["containers"] if x["name"] != "alpha-db"], seen=[])
    projectmeta.on_topology(c, s, srv, _put(tmp_path, gone), "meta/topology.json", "2026-11-28T08:00:00Z")
    r = c.execute("SELECT gone_at, first_seen FROM containers WHERE name = 'alpha-db'").fetchone()
    assert r["gone_at"] == "2026-11-28T08:00:00Z" and r["first_seen"] == "2026-11-27T08:00:00Z"
    assert not c.execute("SELECT 1 FROM edges WHERE kind = 'seen' AND dst = 'alpha-db'").fetchone()
    assert 1 not in insights._cache
    assert meta.cap_for("meta/topology.json") == 4 << 20


def test_topology_hostile(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = servers.get(c, 1)
    bad = {"schema": 1, "containers": [{"name": "../x"}, {"name": "ok-1", "ports": "x", "mounts": [{"source": 5}],
                                        "networks": [{"name": "n" * 5000}], "restarts": "lots"}, "junk", {"name": "z" * 999}],
           "seen": [{"src": "ok-1", "dst": "<script>", "port": "x"}], "vhosts": {"x": 1}}
    projectmeta.on_topology(c, s, srv, _put(tmp_path, bad), "meta/topology.json", db.now())
    assert [r[0] for r in c.execute("SELECT name FROM containers WHERE server_id = 1")] == ["ok-1"]
    facts = json.loads(c.execute("SELECT facts FROM containers WHERE name = 'ok-1'").fetchone()[0])
    assert facts["restarts"] is None and facts["ports"] == [] and all(len(n["name"]) <= 128 for n in facts["networks"])
    projectmeta.on_topology(c, s, srv, _put(tmp_path, {"schema": 2}), "meta/topology.json", db.now())
    projectmeta.on_topology(c, s, srv, _put(tmp_path, [1, 2]), "meta/topology.json", db.now())
    assert "meta/topology.json" in (db.kv_get(c, "meta_errors:" + srv["slug"]) or "")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_projectmeta.py`
Expected: FAIL with `ImportError: cannot import name 'projectmeta'`

- [ ] **Step 3: Write `tests/project_model_fixture.py` (`TOPO` now; `PROJECTS` and `seed_model` in Task 13) and implement `projectmeta.py` as specified**

A non-dict top level or `schema != 1` → `note(...)` and return without touching rows. `seen` rows whose `dst`
is neither a container of the upload nor `"host"` are dropped.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_projectmeta.py`
Expected: 2 passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/projectmeta.py sentinel/metaparts.py tests/project_model_fixture.py tests/test_projectmeta.py
git commit -m "feat(project-model): ingest meta/topology.json into containers and edges"
```

### Task 13: Server — `meta/projects.json` handler (keys, git rows, docs, events)

**Files:**
- Modify: `sentinel/projectmeta.py`, `tests/project_model_fixture.py`
- Test: `tests/test_projectmeta.py`

**Interfaces:**
- Consumes: Task 12; `insights.area_key` (Task 11); `hostaudit.add_event(conn, source, kind, severity, title, detail="", ref="", ts=None, scope="server", server_id=...)`; `deploys.record(conn, server_id, items)`.
- Produces:
  - `KINDS = ("magento2", "laravel", "symfony", "wordpress", "drupal", "node", "python", "go", "ruby", "static", "unknown")`, `DOC_NAMES = ("README.md", "README", "readme.md", "README.rst", "INSTALL.md", "DEPLOY.md", "DEPLOYMENT.md", "docs/README.md")`.
  - `clean_project(v) -> dict | None` — `name` via `meta.name`; `path` absolute, ≤ 512, no `..` segment, else `None`; `kind` in `KINDS` else `"unknown"`; `facts` = every §5.3 project key re-built with `meta.*` (git `head` only when 40/64 hex, `dirty`/`behind`/`ahead` via `meta.i(v, 0, 10**6)`, `log` ≤ 20, `authors` ≤ 20, lists ≤ 200).
  - `assign_keys(conn, server_id: int, projects: list[dict], order: list[str]) -> dict[str, str]` — path → key. A path with a row keeps its key; then new paths in `order` (paths of `runs.meta.projects`), then the rest in upload order; `key = insights.area_key(name, path, taken)` with `taken` = every key of the server's rows (gone ones included) plus keys assigned in this call; a key failing `RE_PKEY` or already taken is skipped and noted.
  - `on_projects(conn, settings, server, path, name, collected_at) -> None` — upserts `projects` (`facts_hash` = sha256 of the facts JSON, `docs_hash` = sha256 of the `docs` list JSON; absent rows get `gone_at = collected_at`), adds a `project_git` row when `(branch, head, dirty, behind)` differs from the key's newest row, ingests docs, raises events, then `link_containers` and `insights.forget`. Registered: `Member("meta/projects.json", PROJECTS_MAX, on_projects)`.
  - Docs: for each project and each `docs[].name` in `DOC_NAMES`, the file `path.parent / "docs" / <project name> / <doc name>` (a regular file, ≤ `DOC_MAX`, read with `os.open(..., O_NOFOLLOW)`) is decoded UTF-8 (`errors="replace"`), NULs removed, and upserted into `project_docs` with its sha256; doc rows whose name left the list are deleted. This makes docs independent of member order.
  - Events (scope = project key, `ref = f"/project/{key}/git"`, source `"project"`): `git_moved` low — previous head non-empty and different: title `f"{name}: head moved to {head[:12]}"`, plus `deploys.record(conn, sid, [{"project": name, "version": head[:12], "at": head_at or collected_at}])`; `git_dirty` low — `server["env"] == "production"` and `dirty > 0` while the previous row had `dirty` 0 or NULL: title `f"{name}: {dirty} tracked files changed on the server"`.
  - Fixture `PROJECTS` (server 1): `alpha` (`/var/www/docker/alpha`, magento2, `containers: ["alpha-php", "alpha-nginx", "alpha-db", "alpha-worker"]`, git `{"state": "ok", "rel": "", "branch": "main", "head": "a" * 40, "head_at": "2026-11-26T10:00:00Z", "remote": "git@example.com:alpha.git", "fetched_at": "", "dirty": 0, "dirty_files": [], "behind": 0, "ahead": 0, "log": [{"h": "a" * 40, "an": "Ana Secret-Author", "at": "2026-11-26T10:00:00Z", "s": "Release 1"}], "authors": [{"name": "Ana Secret-Author", "commits": 3, "last": "2026-11-26"}]}`, docs `[{"name": "README.md"}]`, `kinds: ["magento2"]`, `found_by: ["root", "compose"]`), `beta` (`/var/www/docker/beta`, laravel, git as alpha's with head `"b" * 40` and author `"Bob Beta-Author"`, docs `[{"name": "README.md"}]`, `env.values.APP_URL = "https://beta-secret.example"`), `media` (`/srv/media`, `found_by: ["mount"]`, meta-only); `unassigned.containers = ["lonely"]`, `unassigned.sites = ["old.example.ro"]`; `seed_model` also writes `docs/alpha/README.md` = `"# Alpha\n<script>alert(1)</script>\nAlpha-doc-text\n"` and `docs/beta/README.md` = `"Beta-doc-secret"`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_projectmeta.py (append)
from tests.project_model_fixture import PROJECTS, seed_model


def _projects(c, s, tmp_path, data, at):
    projectmeta.on_projects(c, s, servers.get(c, 1), _put(tmp_path, data, "projects.json"), "meta/projects.json", at)


def test_projects_rows_docs_git(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    keys = {r["path"]: r["key"] for r in c.execute("SELECT * FROM projects WHERE server_id = 1")}
    assert keys == {"/var/www/docker/alpha": "alpha", "/var/www/docker/beta": "beta", "/srv/media": "media"}
    doc = c.execute("SELECT text FROM project_docs WHERE key = 'alpha' AND name = 'README.md'").fetchone()[0]
    assert "Alpha-doc-text" in doc
    assert c.execute("SELECT COUNT(*) FROM project_git WHERE key = 'alpha'").fetchone()[0] == 1


def test_key_is_stable_and_never_stolen(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    moved = json.loads(json.dumps(PROJECTS))
    moved["projects"][0]["path"] = "/srv/new/alpha"                 # alpha renamed on disk: new path, same name
    moved["projects"].append(dict(moved["projects"][1], path="/opt/x/beta"))   # a second "beta"
    _projects(c, s, tmp_path, moved, "2026-11-29T00:00:00Z")
    rows = {r["path"]: (r["key"], r["gone_at"]) for r in c.execute("SELECT * FROM projects WHERE server_id = 1")}
    assert rows["/var/www/docker/alpha"] == ("alpha", "2026-11-29T00:00:00Z")          # old row kept, key never reused
    assert rows["/srv/new/alpha"][0] == "new-alpha" and rows["/opt/x/beta"][0] == "x-beta"
    assert rows["/var/www/docker/beta"][0] == "beta"


def test_projects_hostile(tmp_path):
    s, c = make_roles_db(tmp_path)
    bad = {"schema": 1, "projects": [{"name": "..", "path": "/x"}, {"name": "ok", "path": "relative"},
                                     {"name": "fine", "path": "/srv/fine/../../etc"}, {"name": "good", "path": "/srv/good",
                                      "kind": "<b>", "git": {"head": "zz", "dirty": -5, "log": "x"}, "docs": [{"name": "../../x"}]}]}
    _projects(c, s, tmp_path, bad, db.now())
    rows = c.execute("SELECT key, kind, facts FROM projects WHERE server_id = 1").fetchall()
    assert [(r[0], r[1]) for r in rows] == [("good", "unknown")]
    git = json.loads(rows[0][2])["git"]
    assert git["head"] == "" and git["dirty"] is None and git["log"] == []
    assert c.execute("SELECT COUNT(*) FROM project_docs").fetchone()[0] == 0


def test_docs_path_tricks(tmp_path):
    s, c = make_roles_db(tmp_path)
    (tmp_path / "docs" / "good").mkdir(parents=True)
    (tmp_path / "secret").write_text("root-secret")
    import os
    os.symlink(tmp_path / "secret", tmp_path / "docs" / "good" / "README.md")
    _projects(c, s, tmp_path, {"schema": 1, "projects": [{"name": "good", "path": "/srv/good",
                                                          "docs": [{"name": "README.md"}, {"name": "../../secret"}]}]}, db.now())
    assert c.execute("SELECT COUNT(*) FROM project_docs").fetchone()[0] == 0


def test_git_events(tmp_path):
    s, c = make_roles_db(tmp_path)
    c.execute("UPDATE servers SET env = 'production' WHERE id = 1")
    seed_model(c, s)
    nxt = json.loads(json.dumps(PROJECTS))
    nxt["projects"][0]["git"].update(head="b" * 40, dirty=3)
    _projects(c, s, tmp_path, nxt, "2026-11-29T00:00:00Z")
    kinds = {r["kind"]: r["scope"] for r in c.execute("SELECT kind, scope FROM events WHERE source = 'project'")}
    assert kinds == {"git_moved": "alpha", "git_dirty": "alpha"}
    assert c.execute("SELECT version FROM deploys WHERE server_id = 1 AND project = 'alpha'").fetchone()[0] == "b" * 12
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_projectmeta.py`
Expected: FAIL with `ImportError: cannot import name 'PROJECTS'`

- [ ] **Step 3: Complete the fixture and implement `clean_project`, `assign_keys`, `on_projects`**

`order` comes from `json.loads(run["meta"]).get("projects")` of the server's newest run (same query as
`Snapshot.__init__`), paths only. Also register `meta.Member("meta/docs/", DOC_MAX, on_doc_member)` with
`on_doc_member(...) -> None` doing nothing (the member is accepted and capped; `on_projects` reads the files); when
`meta.cap_for` has no prefix rule, add one line to it: a registered name ending in `/` matches by prefix.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_projectmeta.py`
Expected: all passed

- [ ] **Step 5: Run an end-to-end upload through the probe API**

Add and run:

```python
def test_bundle_upload_fills_tables(tmp_path):
    from tests.test_probe_api import bundle
    from sentinel import probeapi
    s, c = make_roles_db(tmp_path)
    body = tmp_path / "upload.tar.gz"           # probeapi.receive(conn, settings, server, body: Path)
    body.write_bytes(bundle(server="meridian", files={"meta/topology.json": json.dumps(TOPO).encode(),
                                                  "meta/projects.json": json.dumps(PROJECTS).encode()}))
    probeapi.receive(c, s, servers.by_slug(c, "meridian"), body)
    n = c.execute("SELECT COUNT(*) FROM containers WHERE server_id = 2").fetchone()[0]
    assert n == len(TOPO["containers"])
    assert c.execute("SELECT COUNT(*) FROM projects WHERE server_id = 2").fetchone()[0] == len(PROJECTS["projects"])
```

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_projectmeta.py tests/test_probe_api.py`
Expected: all passed (`bundle(server, kind, files, extra, tamper, hostname)` in `tests/test_probe_api.py` near line 40
takes `files` as a dict of member name → bytes and returns the gzip tar bytes)

- [ ] **Step 6: Commit**

```bash
git add sentinel/projectmeta.py sentinel/meta.py tests/project_model_fixture.py tests/test_projectmeta.py
git commit -m "feat(project-model): ingest meta/projects.json, docs, git rows and git events"
```

### Task 14: Server — areas merge (S1, S11, S12) and `restrict`

**Files:**
- Modify: `sentinel/insights.py` (`Snapshot.__init__` adds lines; `_areas` and `restrict` change as stated), `sentinel/projectmeta.py` (`link_containers`)
- Test: `tests/test_project_areas.py`

**Interfaces:**
- Consumes: `projects` rows (Task 13), `insights.area_key` (Task 11), `access.view_scope(conn, user, srv, show_all=False) -> Scope`.
- Produces:
  - `Snapshot.rows: dict[str, dict]` — path → `projects` row (as dict, `facts` parsed with `json.loads`) of the server, `gone_at IS NULL`; `{}` when the table is missing (the pre-multi-server branch, `arg == ()`) or empty. Read in `__init__` just before `self.areas = self._areas()`.
  - `_areas()` changes, in this order:
    1. `new_area(name, path, magento=None)`: `row = self.rows.get(path)`; `key = row["key"] if row and row["key"] not in keys else area_key(name, path, keys)`; the dict gains `kind` (`row["kind"]` or `""`), `git` (`row["facts"].get("git")` or `None`), `facts` (`row["facts"]` or `{}`), `links` (`None`; plan 10 fills it), `found_by` (`row["facts"].get("found_by") or []`), `meta_only` (`False`), `project` (`row` or `None`).
    2. After the `for p in projects:` loop: every row whose path is not the path of an area yet, in path order, becomes `new_area(row["name"], row["path"])` with `meta_only = True` (ruling S11: no targets, no findings, not in `host/facts.json`).
    3. `listed: dict[str, dict]` — container name → area of the row whose `facts["containers"]` lists it (first row in path order wins). In the container loop, when `find_area(...)` returns `None` and `c["name"]` is in `listed`, the container goes to that area instead of a pseudo-area (ruling S12; a container today's rule already places is never moved).
    4. `self._find = find_area` and `self._listed = listed` are kept for `area_for`.
  - `Snapshot.area_for(c: dict) -> str` — key of the area a container dict `{"name", "workdir", "project"}` belongs to: an area whose `containers` holds that name; else `find_area(workdir, project)`; else `listed`; else the pseudo-area key `_slug(label)` when that area exists; else `""`.
  - `restrict(scope)`: `new.rows = {p: r for p, r in self.rows.items() if r["key"] in new.areas_by_key}` (added after `new.areas_by_key`).
  - `projectmeta.link_containers(conn, server_id)` now sets `project_key = snap.area_for({"name": name, "workdir": facts["compose"]["workdir"], "project": facts["compose"]["project"]})` for every row of the server (stopped containers included), with `snap = insights.Snapshot(conn, server_id)`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_project_areas.py
import json

from sentinel import access, insights, servers
from tests.project_model_fixture import PROJECTS, seed_model
from tests.roles_fixture import make_roles_db, user


def _areas(c, sid=1):
    insights.forget(sid)
    return {a["key"]: a for a in insights.snapshot(c, sid).areas}


def _add_run_containers(c, *items):
    run = c.execute("SELECT id, meta FROM runs WHERE server_id = 1 ORDER BY id DESC LIMIT 1").fetchone()
    m = json.loads(run["meta"])
    m["containers"] = (m.get("containers") or []) + list(items)
    c.execute("UPDATE runs SET meta = ? WHERE id = ?", (json.dumps(m), run["id"]))
    c.commit()


def test_snapshot_unchanged_without_rows(tmp_path):
    s, c = make_roles_db(tmp_path)
    areas = _areas(c)
    assert set(areas) == {"alpha", "beta"}
    assert {k: sorted(x["name"] for x in a["containers"]) for k, a in areas.items()} == \
        {"alpha": ["alpha-php"], "beta": ["beta-php"]}
    for a in areas.values():
        assert (a["kind"], a["git"], a["facts"], a["links"], a["found_by"], a["meta_only"], a["project"]) == \
            ("", None, {}, None, [], False, None)


def test_rows_merge_into_areas(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    areas = _areas(c)
    assert areas["alpha"]["kind"] == "magento2" and areas["alpha"]["project"]["key"] == "alpha"
    assert areas["alpha"]["git"]["head"] == PROJECTS["projects"][0]["git"]["head"]
    media = areas["media"]
    assert media["meta_only"] is True and media["tids"] == [] and media["found_by"] == ["mount"]
    assert media["path"] == "/srv/media" and areas["alpha"]["meta_only"] is False


def test_listed_container_leaves_pseudo_area(tmp_path):
    s, c = make_roles_db(tmp_path)
    _add_run_containers(c, {"name": "alpha-worker", "image": "worker:1", "workdir": "/opt/worker", "project": "worker"},
                        {"name": "loose", "image": "loose:1", "workdir": "/opt/loose", "project": "loose"})
    assert "worker" in _areas(c)                                   # today's rule: a pseudo-area
    seed_model(c, s)
    after = _areas(c)
    assert "worker" not in after
    assert "alpha-worker" in [x["name"] for x in after["alpha"]["containers"]]
    assert "loose" in after                                        # listed nowhere: stays a pseudo-area
    assert c.execute("SELECT project_key FROM containers WHERE name = 'alpha-db'").fetchone()[0] == "alpha"


def test_restrict_drops_rows(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    snap = insights.snapshot(c, 1)
    r = snap.restrict(access.view_scope(c, user(c, "vv"), servers.get(c, 1)))
    assert set(r.areas_by_key) == {"alpha"} and set(r.rows) == {"/var/www/docker/alpha"}
    assert "media" in snap.areas_by_key and "/srv/media" in snap.rows
```

`alpha-db` is `exited` in `TOPO` with `compose.workdir = "/var/www/docker/alpha"` and is not in
`runs.meta.containers`: `area_for` places it by workdir.

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_areas.py`
Expected: FAIL with `KeyError: 'kind'`

- [ ] **Step 3: Implement the `Snapshot` changes and the new `link_containers` rule as specified**

- [ ] **Step 4: Run the new tests and every area consumer**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_areas.py tests/test_projectmeta.py tests/test_area_domains.py tests/test_scope_leaks.py tests/test_insights.py`
Expected: all passed (a file that does not exist in the checkout is left out of the command)

- [ ] **Step 5: Commit**

```bash
git add sentinel/insights.py sentinel/projectmeta.py tests/test_project_areas.py
git commit -m "feat(project-model): projects rows feed areas, meta-only projects, listed containers"
```

### Task 15: UI — Overview facts and the meta-only empty state of Fix / Vulns

**Files:**
- Create: `sentinel/projectview.py`, `sentinel/templates/project/_facts.html`, `sentinel/templates/project/_meta_only.html`
- Modify: `sentinel/routes/project.py` (one added line in `hub_for`), `sentinel/templates/project/overview.html`, `project/fix.html`, `project/vulns.html` (one added include line each)
- Test: `tests/test_project_model_ui.py`

**Interfaces:**
- Consumes: `projecthub.Hub` (`project` field), `hub_for` (plan 02 Task 7), `_m2.html` macros `ic`, `empty`, `L` (plan 02).
- Produces (in `sentinel/projectview.py`):
  - `project_of(hub) -> dict | None` — `hub.area.get("project")` (the `projects` row from Task 14, `facts` already parsed) or `None` for a pseudo-area; `hub_for` gets the line `hub.project = projectview.project_of(hub)` right after the `Hub(...)` is built.
  - `facts_view(hub) -> dict | None` — `None` without a row; else `{"kind", "path", "found_by", "kinds", "components" (≤ 30 `{rel, kind}`), "git" (None or `{"state", "branch", "head12", "head_at", "dirty", "behind", "ahead"}`), "manifest" (`{"name", "description"}` from composer, else package, else None), "stores" (`{store, role, host, port, target}`), "env_keys" (count), "env_values" (the allow-listed dict), "docs" (`[{"name", "text"}]` of `project_docs` for the key, name order, text cut to 20000 chars)}`.
  - `_facts.html` (included as the first line of the Overview tab body: `{% include "project/_facts.html" %}`): card `data-test="facts"` "About this project" with kind, path, found by, stack (kinds), git line, stores (target linked with `L.container(slug, key, target)`), env keys; each doc as `<details><summary>{{ d.name }}</summary><pre class="readme">{{ d.text }}</pre></details>`. Without a row: `{{ empty('layers', 'No project facts yet', "Kind, git and stack come from probe 2.0 part discovery; this server's probe has not sent them.") }}`.
  - `_meta_only.html` (included first in `fix.html` and `vulns.html` as `{% if a.meta_only %}{% include "project/_meta_only.html" %}{% endif %}`): `data-test="meta-only"`, text "This directory is outside the probe's project roots, so nothing in it is scanned." and "Add its parent to project_roots in the probe's config.json:" `<code>"{{ a.path.rsplit('/', 1)[0] or '/' }}"</code>`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_project_model_ui.py
from tests.project_model_fixture import seed_model
from tests.roles_fixture import as_user, roles_app

BASE = "/s/redwood-staging/project"


def _app(tmp_path, seeded=True):
    app, s, c = roles_app(tmp_path)
    if seeded:
        seed_model(c, s)
    return app, s, c


def test_overview_facts_roles(tmp_path):
    app, _, _ = _app(tmp_path)
    for who in ("own", "mm", "dd", "vv"):
        html = as_user(app, who).get(f"{BASE}/alpha").text
        assert 'data-test="facts"' in html and "magento2" in html, who
        assert "Alpha-doc-text" in html and "<script>alert(1)</script>" not in html, who
        assert "&lt;script&gt;" in html, who
    assert as_user(app, "vv").get(f"{BASE}/beta").status_code == 404


def test_overview_empty_with_19_probe(tmp_path):
    app, _, _ = _app(tmp_path, seeded=False)
    html = as_user(app, "own").get(f"{BASE}/alpha").text
    assert "No project facts yet" in html and "part discovery" in html


def test_meta_only_fix_and_vulns(tmp_path):
    app, _, _ = _app(tmp_path)
    own = as_user(app, "own")
    for tab in ("fix", "vulns"):
        html = own.get(f"{BASE}/media/{tab}").text
        assert 'data-test="meta-only"' in html and "project_roots" in html and '"/srv"' in html, tab
    assert 'data-test="meta-only"' not in own.get(f"{BASE}/alpha/fix").text
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_ui.py`
Expected: FAIL (`'data-test="facts"'` not in the page)

- [ ] **Step 3: Implement `projectview.project_of`, `facts_view`, the two partials and the four added lines**

The Overview tab's build (plan 02) does not change: `_facts.html` calls `projectview.facts_view(hub)` through a
Jinja global `PV = projectview` registered in `sentinel/web.py` next to `L` (one added line:
`templates.env.globals["PV"] = projectview`), so every tab template can reach it.

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_ui.py tests/test_project_routes.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/projectview.py sentinel/routes/project.py sentinel/web.py sentinel/templates/project tests/test_project_model_ui.py
git commit -m "feat(project-model): overview facts and the meta-only empty state"
```

### Task 16: UI — Discovery page

**Files:**
- Create: `sentinel/routes/discovery.py`, `sentinel/templates/discovery.html`
- Modify: `sentinel/projectmeta.py` (`on_projects` keeps `unassigned`), `sentinel/projectview.py` (`discovery`), `sentinel/nav.py`, `sentinel/menu.py`, `sentinel/web.py` (added lines only)
- Test: `tests/test_project_model_ui.py`

**Interfaces:**
- Consumes: `access.view_scope(conn, user, srv) -> Scope` (`.host`), `access.member_role(conn, user, sid) -> str | None`, `access.SUPERUSER`, `servers.kv_key(name, server) -> str`, route pattern of `sentinel/routes/exposure.py` (`register(app, h)`, `h.current_user`, `h.db`, `h.current_server`, `h.render`).
- Produces:
  - `on_projects` also stores the cleaned `unassigned` (`containers`, `sites` via `meta.lst(v, 100)` of `meta.name` / `meta.s(v, 253)`; `marker_dirs` ≤ 100 `{"path": meta.s(p, 512), "markers": meta.lst(m, 20)}`) as JSON in kv `servers.kv_key("project_unassigned", server)`.
  - `projectview.discovery(conn, user, srv) -> dict` — `scope = access.view_scope(conn, user, srv)`; `snap = insights.snapshot(conn, srv["id"]).restrict(scope)`; returns `{"projects": [{"key", "name", "path", "kind", "found_by", "meta_only"}] (areas with a row, name order), "pseudo": [{"key", "name", "containers"}] (areas without a row), "unassigned": dict | None (None unless scope.host), "stale": list[{"user", "item"}] | None (None unless member_role is SUPERUSER), "has_model": bool (any projects row of the server)}`. `stale` = `user_projects` rows of the server whose `item` is not `'*'`, not `'server'` and not a key of the unrestricted snapshot (`users.username` as `user`).
  - `PAGE = "/discovery"`; `register(app, h)` with `GET /discovery` → `discovery.html`, 404 `"Not found."` when `access.member_role(...)` is None.
  - `nav.py`: the added line `SERVER_PAGES = SERVER_PAGES | {"discovery"}` after the literal. `menu.py`: in the `Explore` group after the Map item, `Item("discovery", "Discovery", p("/discovery"), "search")`. `web.py`: `from .routes import discovery as discovery_routes` and `discovery_routes.register(app, h)` next to `exposure_routes.register(app, h)`.
  - `discovery.html` (extends `base.html`, `{% set css = ['server'] %}`): cards "How each project was found" (`data-test="found"`, rows link `L.project(slug, key)`), "Not in any project" (`data-test="unassigned"`: containers, sites linked with `L.site(slug, site)`, marker dirs), "Assignments to projects that no longer exist" (`data-test="stale"`, owner only). Without `has_model`: `{{ empty('search', 'Nothing discovered yet', 'This page fills when the probe sends part discovery (probe 2.0).') }}`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_project_model_ui.py (append)
from tests.roles_fixture import user

DISC = "/s/redwood-staging/discovery"


def test_discovery_roles(tmp_path):
    app, s, c = _app(tmp_path)
    c.execute("INSERT INTO user_projects(user_id, server_id, item) VALUES (?, 1, 'gone-shop')", (user(c, "vv")["id"],))
    c.commit()
    own = as_user(app, "own").get(DISC).text
    assert all(w in own for w in ("lonely", "old.example.ro", "/srv/media", "gone-shop", 'data-test="stale"'))
    mm = as_user(app, "mm").get(DISC).text
    assert "lonely" in mm and "gone-shop" not in mm
    vv = as_user(app, "vv").get(DISC)
    assert vv.status_code == 200 and "lonely" not in vv.text and "/project/beta" not in vv.text
    assert "/project/alpha" in vv.text


def test_discovery_empty_with_19_probe(tmp_path):
    app, _, _ = _app(tmp_path, seeded=False)
    html = as_user(app, "own").get(DISC).text
    assert "Nothing discovered yet" in html and "part discovery" in html
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_ui.py -k discovery`
Expected: FAIL (404 on `/s/redwood-staging/discovery`)

- [ ] **Step 3: Implement as specified**

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_ui.py tests/test_projectmeta.py tests/test_menu.py`
Expected: all passed (`tests/test_menu.py` left out when absent)

- [ ] **Step 5: Commit**

```bash
git add sentinel/routes/discovery.py sentinel/templates/discovery.html sentinel/projectmeta.py sentinel/projectview.py sentinel/nav.py sentinel/menu.py sentinel/web.py tests/test_project_model_ui.py
git commit -m "feat(project-model): discovery page"
```

### Task 17: Server — `projectmap.build`

**Files:**
- Create: `sentinel/projectmap.py`
- Test: `tests/test_projectmap.py`

**Interfaces:**
- Consumes: `mapview._node(id_, col, y, h, title, sub="", level="none", score=None, href=None, cls="", lines=(), w=None, x=None)` (a `col` not in `mapview.COL` uses `x` and `w`), `mapview._curve(x1, y1, x2, y2, cls) -> {"d", "cls"}`, `indicators.outbound_peers(conn, server_id) -> list[{"server_id", "container", "ip", "port", "first_seen", "last_seen"}]`, `intel.lookup(conn, ip) -> list` (non-empty = listed), `L` functions as Python (`sentinel.links`: `project`, `container`, `site`, `ip`).
- Produces (in `sentinel/projectmap.py`):
  - `W = 1220`, `NW = 180`, `NH = 46`, `GAP = 14`, `TOP = 72`, `OUT_MAX = 12`,
    `COLS = (("internet", "INTERNET"), ("sites", "SITES"), ("entry", "ENTRY"), ("app", "APP"), ("data", "DATA"), ("out", "OUTSIDE"))`, `X = {name: 20 + i * 200 for i, (name, _) in enumerate(COLS)}`,
    `STORE_PORTS = frozenset({3306, 5432, 6379, 11211, 9200, 5672, 27017})`,
    `RE_STORE = re.compile(r"(mysql|mariadb|postgres|redis|valkey|memcached|elasticsearch|opensearch|rabbitmq|mongo)", re.I)`.
  - `classify(names, edges, images) -> dict[str, str]` — container → `"entry"` (a `proxy` edge detail or a `pub` destination), `"data"` (image matches `RE_STORE` or `dst` of a `seen` edge with port in `STORE_PORTS`), else `"app"`; entry wins over data.
  - `build(hub) -> dict` — `{"w", "h", "nodes", "edges", "cols", "labels"}`; `cols` = `[(X[name], title, "")]`; `labels` = `[{"x", "y", "text"}]` (port of each `seen` edge, at the curve midpoint). Inputs: rows of `containers` with `project_key = key` and `gone_at IS NULL`; edges of the server touching those names; `hub.area["vhosts"]`; outbound peers of those containers (≤ `OUT_MAX` distinct ips, name order).
    - Nodes (`cls` `"pm <col>"`; ids `c:<name>`, `s:<site>`, `o:<ip>`, `i:net`): one Internet node when any `pub` edge or site exists; sites; containers by `classify`; other-project containers reached by `seen` or `proxy` → column of their class with `cls` `"pm nb"` (grey neighbour), href `L.container(slug, their_key, name)` or none when `their_key` is not in `hub.snap.areas_by_key` (restricted snapshot: a neighbour the user may not see is drawn as `"another project"` with id `nb:<n>` (n = its index in name order), no href and no name).
    - Edges (`cls` `"edge <kind>"`): `pub` Internet → container, `proxy` site → entry container (detail) and entry → target, `dep`, `seen`, `vol` (to a `"volume"` node in the data column, id `v:<name>`), `net` only for a pair joined by no other edge, `out` container → outside ip (`"edge out bad"` when `intel.lookup` is non-empty).
    - Layout: each column sorted by name, `y = TOP + i * (NH + GAP)`; `h = max column bottom + 30`; deterministic.
    - Every node with an href goes through `L`: containers `L.container(slug, key, name)`, sites `L.site(slug, site)`, ips `L.ip(slug, ip)`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_projectmap.py
from sentinel import access, insights, projecthub, projectmap, servers
from tests.project_model_fixture import seed_model
from tests.roles_fixture import make_roles_db, user


def _hub(c, s, who, key="alpha"):
    srv = servers.get(c, 1)
    u = user(c, who)
    snap = insights.snapshot(c, 1).restrict(access.view_scope(c, u, srv))
    return projecthub.Hub(c, s, u, srv, snap, snap.areas_by_key[key])


def test_map_nodes_edges(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    m = projectmap.build(_hub(c, s, "own"))
    ids = {n["id"]: n for n in m["nodes"]}
    assert {"c:alpha-php", "c:alpha-nginx", "c:alpha-db", "s:alpha.example.com"} <= set(ids)
    assert ids["c:alpha-nginx"]["x"] == projectmap.X["entry"] and ids["c:alpha-db"]["x"] == projectmap.X["data"]
    assert ids["c:beta-php"]["cls"] == "pm nb" and "/project/beta/container/beta-php" in ids["c:beta-php"]["href"]
    assert {e["cls"] for e in m["edges"]} >= {"edge proxy", "edge seen"}
    assert any(l["text"] == "3306" for l in m["labels"])
    assert projectmap.build(_hub(c, s, "own")) == m                 # deterministic


def test_map_hides_neighbour_from_viewer(tmp_path):
    s, c = make_roles_db(tmp_path)
    seed_model(c, s)
    m = projectmap.build(_hub(c, s, "vv"))
    nb = [n for n in m["nodes"] if n["cls"] == "pm nb"]
    assert nb and all(n["href"] is None and n["full"] == "another project" for n in nb)
    assert "beta" not in repr(m)


def test_map_empty_without_rows(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert projectmap.build(_hub(c, s, "own"))["nodes"] == []
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_projectmap.py`
Expected: FAIL with `ImportError: cannot import name 'projectmap'`

- [ ] **Step 3: Implement `projectmap.py` as specified**

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_projectmap.py`
Expected: 3 passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/projectmap.py tests/test_projectmap.py
git commit -m "feat(project-model): project diagram layout"
```

### Task 18: UI — Map tab and the `_svgmap.html` partial

**Files:**
- Create: `sentinel/templates/_svgmap.html`, `sentinel/templates/project/map.html`
- Modify: `sentinel/projectview.py` (`map_tab`), `sentinel/routes/project.py` (one line under `# ---- project tabs ----`), `sentinel/static/v2/server.css` (added rules)
- Test: `tests/test_project_model_ui.py`

**Interfaces:**
- Consumes: `projectmap.build(hub)` (Task 17), `projecthub.Tab`, `projecthub.register_tab` (plan 02; order slot `map` = 10).
- Produces:
  - `projectview.map_tab(request, hub) -> dict` — `{"m": m if m["nodes"] else None}` with `m = projecthub.memo(hub, "map", lambda: projectmap.build(hub))`.
  - Registration line: `projecthub.register_tab(projecthub.Tab("map", "Map", "map", 10, build=projectview.map_tab, template="project/map.html"))`.
  - `_svgmap.html`: macro `box(n)` (a copy of the `box` macro of `sentinel/templates/map.html` near lines 5-26 at commit 3efb823, so plan 02's edits to `map.html` do not reach it) and macro `svgmap(m, label)`: `<svg class="map pmap" viewBox="0 0 {{ m.w }} {{ m.h }}" role="img" aria-label="{{ label }}">`, column heads from `m.cols` (`x, h, s` as in `map.html`), `{% for e in m.edges %}<path class="{{ e.cls }}" d="{{ e.d }}"/>{% endfor %}`, `{% for l in m.labels %}<text class="plabel" x="{{ l.x }}" y="{{ l.y }}">{{ l.text }}</text>{% endfor %}`, `{% for n in m.nodes %}{{ box(n) }}{% endfor %}`.
  - `project/map.html` (extends `project/_base.html`, block `tab`): a legend (`pub`, `proxy`, `dep` dashed, `net`, `seen` with port, `vol` dotted, `out`, red = listed address, grey = another project) and `{{ svgmap(m, a.name ~ " diagram") }}`; without `m`: `{{ empty('map', 'No diagram yet', 'The project diagram is drawn from probe 2.0 part topology.') }}`.
  - `server.css` rules: `svg.map .edge.proxy {stroke: #4f7cff;}`, `svg.map .edge.dep {stroke-dasharray: 5 4;}`, `svg.map .edge.net {stroke: #27324d;}`, `svg.map .edge.seen {stroke: #3fb68b;}`, `svg.map .edge.vol {stroke-dasharray: 1 4;}`, `svg.map .edge.out {stroke: #8a94ad;}`, `svg.map .edge.out.bad {stroke: rgba(237,65,66,.8);}`, `svg.map .pm.nb rect.box {opacity: .45;}`, `svg.map .plabel {fill: var(--dim); font-size: 10px;}`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_project_model_ui.py (append)
def test_map_tab_roles(tmp_path):
    app, _, _ = _app(tmp_path)
    for who in ("own", "mm", "dd", "vv"):
        r = as_user(app, who).get(f"{BASE}/alpha/map")
        assert r.status_code == 200 and '<svg class="map pmap"' in r.text, who
        assert f'href="{BASE}/alpha/container/alpha-db"' in r.text, who
        assert ' style="' not in r.text.split('<svg class="map pmap"')[1].split("</svg>")[0], who
    assert as_user(app, "vv").get(f"{BASE}/beta/map").status_code == 404
    assert f'href="{BASE}/alpha/map"' in as_user(app, "own").get(f"{BASE}/alpha").text   # tab bar


def test_map_tab_empty_with_19_probe(tmp_path):
    app, _, _ = _app(tmp_path, seeded=False)
    html = as_user(app, "own").get(f"{BASE}/alpha/map").text
    assert "No diagram yet" in html and "part topology" in html
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_ui.py -k map_tab`
Expected: FAIL (404 on `/s/redwood-staging/project/alpha/map`)

- [ ] **Step 3: Implement as specified**

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_ui.py tests/test_projecthub.py tests/test_project_routes.py tests/test_style.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/templates/_svgmap.html sentinel/templates/project/map.html sentinel/projectview.py sentinel/routes/project.py sentinel/static/v2/server.css tests/test_project_model_ui.py
git commit -m "feat(project-model): project map tab"
```

### Task 19: UI — Containers tab and container page facts

**Files:**
- Create: `sentinel/templates/project/_containers_model.html`, `sentinel/templates/project/_container_facts.html`
- Modify: `sentinel/projectview.py`, `sentinel/routes/project.py` (added lines: fallback in `container_of`, one `register_part` line), `sentinel/templates/project/containers.html` (one added include line at the end)
- Test: `tests/test_project_model_ui.py`

**Interfaces:**
- Consumes: plan 02 `projecthub.Part(id, label, order, template, build, perm=None)`, `projecthub.register_part(part)`, `container_of(hub, name) -> dict | None`, the `containers` tab (plan 02, order 20), `Snapshot.node([])`.
- Produces (in `sentinel/projectview.py`):
  - `containers_of(hub) -> list[dict]` — rows of `containers` with `server_id = hub.srv["id"]`, `project_key = hub.area["key"]`, `gone_at IS NULL`, name order; each `{"name", "state", "health", "image", "image_id12", "restarts", "exit", "oom_killed", "started", "finished", "service", "ports": ["0.0.0.0:8080→80/tcp"], "networks": [names], "in_snapshot": bool}` (`in_snapshot` = the name is in `hub.area["containers"]`). Memo `"containers_of"`.
  - `container_context(hub, name) -> dict` — `{"row"` (the cleaned facts dict or None), `"edges"`: `[{"kind", "dir" ("in"|"out"), "other", "detail", "href"}]` of the server's edges touching `name`, where `other` is replaced by `"another project"` and `href` by `None` when `other` is a container whose `project_key` is not in `hub.snap.areas_by_key`}`.
  - `container_part(request, hub, c) -> dict` = `container_context(hub, c["name"])`; registered with `projecthub.register_part(projecthub.Part("facts", "Facts", 10, "project/_container_facts.html", container_part))`.
  - `container_of` fallback (added after its existing lookup): when the name is not in `hub.area["containers"]`, the `containers` row with that name, `project_key = key`, `gone_at IS NULL` gives `{"name": name, "image": row["image"], "status": row["state"], "tid": None, "published": [], **hub.snap.node([])}`; else `None` as before.
  - `_containers_model.html` (card `data-test="containers-model"` "State and health"): one row per `containers_of(hub)` entry (name linked with `L.container(slug, key, name)`, state, health, restarts, image, ports); stopped ones get the class `muted` and `"stopped"`; with no rows: `{{ empty('box', 'No container details yet', 'State, health, restarts and stopped containers come from probe 2.0 part topology.') }}`.
  - `_container_facts.html` (uses `x` = the part context): restart policy, user, memory limit, CPUs, health check yes/no, networks with IP and aliases, ports, mounts (`type`, `source` → `dest`, `rw`), compose project/service, `depends_on`, then the edges list; `x.row` None → `"No facts yet: they come from probe 2.0 part topology."`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_project_model_ui.py (append)
def test_containers_tab_and_stopped_container_page(tmp_path):
    app, _, _ = _app(tmp_path)
    for who in ("own", "mm", "dd", "vv"):
        tc = as_user(app, who)
        tab = tc.get(f"{BASE}/alpha/containers").text
        assert 'data-test="containers-model"' in tab and f'href="{BASE}/alpha/container/alpha-db"' in tab, who
        page = tc.get(f"{BASE}/alpha/container/alpha-db")
        assert page.status_code == 200 and 'id="facts"' in page.text and "3306" in page.text, who
    vv = as_user(app, "vv").get(f"{BASE}/alpha/container/alpha-php").text
    assert "another project" in vv and "beta-php" not in vv
    assert "beta-php" in as_user(app, "own").get(f"{BASE}/alpha/container/alpha-php").text
    assert as_user(app, "own").get(f"{BASE}/alpha/container/beta-php").status_code == 404


def test_containers_empty_with_19_probe(tmp_path):
    app, _, _ = _app(tmp_path, seeded=False)
    html = as_user(app, "own").get(f"{BASE}/alpha/containers").text
    assert "No container details yet" in html and "part topology" in html
    assert as_user(app, "own").get(f"{BASE}/alpha/container/alpha-db").status_code == 404
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_ui.py -k containers`
Expected: FAIL (`'data-test="containers-model"'` not in the tab)

- [ ] **Step 3: Implement as specified**

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_ui.py tests/test_container_page.py tests/test_project_routes.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/projectview.py sentinel/routes/project.py sentinel/templates/project tests/test_project_model_ui.py
git commit -m "feat(project-model): container state, stopped containers and container facts"
```

### Task 20: UI — Git tab

**Files:**
- Create: `sentinel/templates/project/git.html`
- Modify: `sentinel/projectview.py` (`git_tab`, `git_badge`), `sentinel/routes/project.py` (one line under `# ---- project tabs ----`)
- Test: `tests/test_project_model_ui.py`

**Interfaces:**
- Consumes: `links.viewer(conn, user) -> Viewer` (`.staff`, plan 02), `project_git` rows (Task 13), `tests/roles_fixture.make_client(c, name)`.
- Produces:
  - `projectview.git_tab(request, hub) -> dict` — `{"g": git dict or None, "staff": bool, "history": list[dict]}`; `g` = `hub.area["git"]`; `history` = newest 20 `project_git` rows of the key (`at`, `branch`, `head12`, `dirty`, `behind`); for a non-staff viewer `g` is a copy with `authors` replaced by `[]` and `n_authors = len(authors)`, and every `log` item without `an` (ruling S14).
  - `projectview.git_badge(hub) -> str | None` — `str(g["dirty"])` when `g` and `g["dirty"]`, else `None`.
  - Registration line: `projecthub.register_tab(projecthub.Tab("git", "Git", "git", 90, build=projectview.git_tab, template="project/git.html", badge=projectview.git_badge))`.
  - `project/git.html` (block `tab`): card "Branch" (`branch`, head as `<code>{{ g.head[:12] }}</code>`, `head_at`, remote, last fetch `fetched_at`, behind / ahead); card "Changed on the server" (`data-test="dirty"`, count and `dirty_files`); card "Last commits" (table hash 12, date, subject; an Author column only when `staff`); card "Authors, last 90 days" (staff: name and commits; non-staff: `"{{ g.n_authors }} authors"`); card "History" (`history` rows). `state == "file-only"`: `"The .git here is a file (worktree or submodule); only branch and head are read."`; `state == "unreadable"`: `"The probe could not read this repository."`. Without `g`: `{{ empty('git', 'No git facts yet', 'Branch, commits and changed files come from probe 2.0 part gitfacts.') }}`. The deploy form is plan 06's.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_project_model_ui.py (append)
from tests.project_model_fixture import PROJECTS
from tests.roles_fixture import make_client


def test_git_tab_roles(tmp_path):
    app, _, _ = _app(tmp_path)
    for who in ("own", "mm", "dd", "vv"):
        html = as_user(app, who).get(f"{BASE}/alpha/git").text
        assert 'data-test="dirty"' in html and "Ana Secret-Author" in html, who
        assert "Bob Beta-Author" not in html, who
    assert as_user(app, "vv").get(f"{BASE}/beta/git").status_code == 404


def test_git_tab_hides_names_from_clients(tmp_path):
    app, _, c = _app(tmp_path)
    make_client(c, "vv")
    html = as_user(app, "vv").get(f"{BASE}/alpha/git").text
    assert "Ana Secret-Author" not in html and " authors" in html
    assert f'<code>{PROJECTS["projects"][0]["git"]["head"][:12]}</code>' in html          # hash still shown


def test_git_tab_empty_with_19_probe(tmp_path):
    app, _, _ = _app(tmp_path, seeded=False)
    html = as_user(app, "own").get(f"{BASE}/alpha/git").text
    assert "No git facts yet" in html and "part gitfacts" in html
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_ui.py -k git_tab`
Expected: FAIL (404 on `/s/redwood-staging/project/alpha/git`)

- [ ] **Step 3: Implement as specified**

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_ui.py tests/test_projecthub.py`
Expected: all passed

- [ ] **Step 5: Commit**

```bash
git add sentinel/templates/project/git.html sentinel/projectview.py sentinel/routes/project.py tests/test_project_model_ui.py
git commit -m "feat(project-model): git tab"
```

### Task 21: Seed, links crawl, scope leaks, final check

**Files:**
- Modify: `tests/seed_rich.py` (added lines), `tests/test_links_crawl.py` (start pages only, if the crawl does not reach the new pages from `/`)
- Create: `tests/test_project_model_leaks.py`

**Interfaces:**
- Consumes: `seed_rich(c, s) -> dict`, `rich_app(tmp_path, **kw)`, `crawl(tc, start=("/",), cap=CAP) -> dict[str, Page]`, `KNOWN` (plan 02), `seed_model(c, s, server_id=1)`, `make_client`, `hostaudit.add_event`.
- Produces: `seed_rich` calls `seed_model(c, s)` as its last seeding step (one import line, one call line) and returns `"model": True` in its dict.

- [ ] **Step 1: Write the failing leak test**

```python
# tests/test_project_model_leaks.py
import json

from sentinel import projectmeta, servers
from tests.project_model_fixture import PROJECTS, seed_model
from tests.roles_fixture import as_user, make_client, roles_app

P = "/s/redwood-staging"
PAGES = [f"{P}/project/alpha", f"{P}/project/alpha/map", f"{P}/project/alpha/containers", f"{P}/project/alpha/git",
         f"{P}/project/alpha/fix", f"{P}/project/alpha/vulns", f"{P}/project/alpha/container/alpha-php",
         f"{P}/project/alpha/container/alpha-db", f"{P}/discovery", f"{P}/timeline", f"{P}/projects", f"{P}/"]
B_MARKS = ["beta-php", "beta.example.com", "Beta-doc-secret", "Bob Beta-Author", "beta-secret.example",
           "/project/beta", "lonely", "old.example.ro", "/srv/media"]


def _seed(tmp_path):
    app, s, c = roles_app(tmp_path)
    seed_model(c, s)
    nxt = json.loads(json.dumps(PROJECTS))
    nxt["projects"][1]["git"]["head"] = "c" * 40                           # a beta git_moved event
    p = tmp_path / "next.json"
    p.write_text(json.dumps(nxt))
    projectmeta.on_projects(c, s, servers.get(c, 1), p, "meta/projects.json", "2026-11-29T00:00:00Z")
    c.commit()
    return app, c


def test_project_model_leaks(tmp_path):
    app, c = _seed(tmp_path)
    vv = as_user(app, "vv")
    for page in PAGES:
        r = vv.get(page)
        assert r.status_code in (200, 404), page
        for mark in B_MARKS:
            assert mark not in r.text, (page, mark)
    make_client(c, "vv")
    vv = as_user(app, "vv")
    for page in PAGES:
        assert "Ana Secret-Author" not in vv.get(page).text, page


def test_owner_sees_everything(tmp_path):
    app, _ = _seed(tmp_path)
    own = as_user(app, "own")
    seen = "".join(own.get(p).text for p in PAGES)
    for mark in ("beta-php", "lonely", "old.example.ro", "/srv/media", "Ana Secret-Author"):
        assert mark in seen, mark
```

`/srv/media` is a meta-only project the viewer is not assigned to, so it is a `B_MARK` for `vv`.

- [ ] **Step 2: Run it**

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_project_model_leaks.py`
Expected: 2 passed. A failure names `(page, mark)`: fix the leaking builder (filter through the restricted
snapshot, `sees_event`, or the `"another project"` rule) — never the test.

- [ ] **Step 3: Seed the rich fixture and crawl**

Add to `tests/seed_rich.py`: `from tests.project_model_fixture import seed_model` and, as the last seeding step of
`seed_rich`, `seed_model(c, s)`; add `"model": True` to the returned dict.

Run: `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_links_crawl.py`
Expected: all passed and `KNOWN` unchanged (still empty). The crawl reaches `/project/alpha/map`,
`/project/alpha/git`, `/project/alpha/container/alpha-db` and `/discovery` through the tab bar and the menu; if
`crawl` reports one of them unreached, add it to the crawl's start pages, not to `KNOWN`.

- [ ] **Step 4: Final check**

Run: `.venv/bin/python probe/build.py && .venv/bin/python -m pytest -q -p no:cacheprovider`
Expected: build prints the payload size, every test passes (including `tests/test_probe.py`, `tests/test_probe_redos.py`
and the 1.9 payload tests on `probe/releases/8/`).

Run: `grep -n 'PROBE_VERSION = "1.9.0"' probe/probe.py`
Expected: one match (the version is not bumped).

Run: `git status --short`
Expected: only the files named in Tasks 1–21.

- [ ] **Step 5: Commit**

```bash
git add tests/seed_rich.py tests/test_links_crawl.py tests/test_project_model_leaks.py
git commit -m "feat(project-model): rich seed, crawl and scope-leak test for the project model"
```

---

## Self-review

| Design / ruling | Tasks |
|---|---|
| §3 rules 1–5 (stdlib, root/plain user, no symlink out, fixed argv, never raise) | 1–10 (dry-run non-root test in 4, 6, 8, 10) |
| §3 rules 6–10 (untrusted bundle, CSP, scope, AI text, tables) | 11–21 |
| §4.2 `Ctx.share` (topology, projects, vhosts) | 4 (`SHARE`, `share["topology"]`), 6 (`share["discovery"]`) |
| §4.4 `project_depth`, `docs`, `git` | 6, 8, 10 |
| §5 members and caps | 4, 10, 12, 13 |
| §5.2 topology (one inspect, records, depends_on, networks, ports, mounts, rollback/protected placeholders, seen, vhost enrichment, nginx extras, linear parser) | 1, 2, 3, 4 |
| §5.3 discovery algorithm steps 1–6 | 5, 6 |
| §5.3 git facts, ruling P8 | 7, 8 |
| §5.3 project facts (composer, package, Dockerfile, compose, .env, stores, docs) | 9, 10 |
| §8.1 DDL, `servers.env` | 11 |
| §8.2 handlers, `forget`, `area_key`, key rule S1 | 11, 12, 13 |
| §8.2 areas merge, S11, S12, `restrict` | 14 |
| §8.3 `git_dirty`, `git_moved` | 13, 21 (scope) |
| §9.2 Overview facts, Fix/Vulns meta-only state | 15 |
| §9.2 Discovery page, menu, `SERVER_PAGES` | 16 |
| §9.3 `projectmap.build`, edge classes, neighbours | 17, 18 |
| §9.2 Containers tab, container page | 19 |
| §9.2 Git tab, S14 | 20 |
| §10 roles (S10) | 15–20 (role test each), 21 |
| §17 tests (hostile, leak, page per role, dry-run, linear-time, 1.9 payload) | 2, 9, 10, 12, 13, 15–21 |

- [x] Every task has Files, Interfaces, failing test, run, implement, run, commit.
- [x] No placeholder words; every name used in a later task is defined in an earlier one or in "Consumes".
- [x] Shared files get added lines only, except the two `insights.py` changes named in Global Constraints.
- [x] A 1.9 bundle (no `meta/`) keeps today's areas (Task 14) and every new view has an empty state naming its part.
