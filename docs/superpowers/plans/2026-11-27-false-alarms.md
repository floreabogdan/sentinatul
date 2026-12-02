# False Alarms Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stop Sentinel from raising (and mailing) events that are wrong or that nobody has to act on, so that the
events left are true and worth a look.

**Architecture:** Every fix is at the place where the event is born (the producer), not in the mailer: a wrong
event is also wrong on the Activity page, in the reminders and in the AI digest. Seven producers change on the
server; they all keep working with probe 1.8.0. The two probe changes are collected in one last task because a
probe release needs Alix's signature.

**Tech Stack:** Python 3.12, FastAPI, SQLite (views in `sentinel/db.py`), Jinja2, pytest 9. No new dependency.

**Spec:** `docs/audits/2026-11-27-mail-ui-ai-audit.md` (section 2.2, causes 1 to 7). Measured on production on
2026-11-27: 240 mails in 7 days on a plan of 1,000 a month; the `triage` and `mutes` tables are empty.

**Companion plan:** `docs/superpowers/plans/2026-11-27-mail-policy.md` (how true events are mailed). Do this plan
first: it removes most of the volume and the mail plan's tests assume its severities.

## Global Constraints

- Run the suite with `python -m pytest -q -x -p no:cacheprovider`. It must be green before every commit.
- One commit per task, message `fix(<area>): <what>` in English. Do not push, do not deploy.
- Never touch a server. Nothing here needs SSH. The production database is not yours to change: the false findings
  and events already stored go away by themselves (each task says how).
- Code, comments, UI text and docs are in English, in plain words, the way the neighbouring code is written.
  Lines up to 120 characters.
- No new dependency, no new table. State goes where the producer already keeps it (`kv`, the stored JSON state).
- Tasks 1 to 7 must work with the probe that is installed today (1.8.0): read new fields with `.get()` and a default.
- The probe (`probe/`, `collector/sentinel-audit.py`) runs on Python 3.5 on one server: no f-strings, no walrus,
  no `dict | None` annotations there. Look at the neighbouring lines.
- When a test helper in this plan does not match the file (a helper was renamed, a fixture returns something else),
  keep the assertions and adapt the call. Do not weaken an assertion to make it pass.
- An existing test that fails because the behaviour changed on purpose is updated in the same commit, and the
  commit message says so. An existing test that fails for another reason means the change is wrong.

## Review Focus

- Severity is the only thing that decides a mail (`critical`, `high`, `medium` are mailed, `low` never is). Every
  severity change in this plan is listed in the table below: check that no other one slipped in.
- A lowered event must still be recorded. Nothing in this plan drops an event that describes something real;
  it drops only events that describe something that is not there (a package that is not installed, a scanner
  that is Cloudflare, a site without HTTPS that has HTTPS).
- The priority view (`v_findings_all`) feeds the dashboard, the digest and the fix plan. Task 2 changes it.

| Event | Before | After |
|---|---|---|
| `malicious_package` for a scoped npm package read from an image | critical | not raised (the name was wrong) |
| `vuln_escalated` for a "probable" Magento match | high | not raised, finding is P3 at most |
| `agent_scan` from a Cloudflare address | high | not raised; one `real_ip_missing` (medium) per server per 30 days |
| `exposure_found` "No HTTPS" while another address answers | medium | not raised |
| `exposure_found` old TLS at the CDN | medium, one per site | low, one per run |
| `port_opened` UDP in the ephemeral range | high, every time | medium, only if still open at the next audit |
| `container_restarting` | medium, every audit | medium, once per 24 h per container |
| `root_login` from a trusted network | high | low |
| `root_login` with a known person's key from elsewhere | high | medium |
| `root_login` with a password or an unknown key from elsewhere | high | high |

---

### Task 1: npm scope lost for image libraries, and npm's security placeholder

Trivy reads the probe's CycloneDX file of an image and returns `"Name": "compat-data"` for `@babel/compat-data`.
The package URL next to it still has the scope. Sentinel then matches the unscoped name against the list of
malicious packages: 10 critical events in 7 days, none of them true. Seen on production in
`/data/inbox/meridian/20261127T060344Z/image-libs--hotel-import-pb-api.json`:

```json
{"ID": "compat-data@7.29.7", "Name": "compat-data", "Version": "7.29.7",
 "Identifier": {"PURL": "pkg:npm/%40babel/compat-data@7.29.7"}}
```

The second false match: `fs 0.0.1-security`. That version is the empty placeholder npm publishes after it removes
a malicious package; the advisory says "every version", the placeholder is harmless.

**Files:**
- Modify: `sentinel/malpkg.py:96-100` (`affected`), `sentinel/malpkg.py:166-176` (`packages_of`)
- Test: `tests/test_malpkg.py`

**Interfaces:**
- Consumes: Trivy report dict (`Results[].Type`, `Results[].Packages[].Name/Version/Identifier.PURL`).
- Produces: `packages_of(report) -> set[tuple[str, str, str]]` unchanged in shape; npm names carry their scope.
  `affected(ranges, version) -> bool` unchanged in shape.

- [ ] **Step 1: Write the failing tests** (append to `tests/test_malpkg.py`)

```python
def test_scoped_npm_name_is_rebuilt_from_the_package_url():
    report = {"Results": [{"Type": "node-pkg", "Packages": [
        {"Name": "compat-data", "Version": "7.29.7", "Identifier": {"PURL": "pkg:npm/%40babel/compat-data@7.29.7"}},
        {"Name": "gen-mapping", "Version": "0.3.13", "Identifier": {"PURL": "pkg:npm/@jridgewell/gen-mapping@0.3.13"}},
        {"Name": "chalk", "Version": "5.6.1", "Identifier": {"PURL": "pkg:npm/chalk@5.6.1"}},
        {"Name": "@scope/kept", "Version": "1.0.0", "Identifier": {"PURL": "pkg:npm/%40scope/kept@1.0.0"}},
        {"Name": "odd", "Version": "2.0.0", "Identifier": {"PURL": "pkg:npm/%40other/different@2.0.0"}},
        {"Name": "bare", "Version": "3.0.0"}]}]}
    assert malpkg.packages_of(report) == {
        ("npm", "@babel/compat-data", "7.29.7"), ("npm", "@jridgewell/gen-mapping", "0.3.13"),
        ("npm", "chalk", "5.6.1"), ("npm", "@scope/kept", "1.0.0"), ("npm", "odd", "2.0.0"), ("npm", "bare", "3.0.0")}


def test_composer_names_are_left_alone():
    report = {"Results": [{"Type": "composer", "Packages": [
        {"Name": "a/b", "Version": "1.0", "Identifier": {"PURL": "pkg:composer/a/b@1.0"}}]}]}
    assert malpkg.packages_of(report) == {("Packagist", "a/b", "1.0")}


def test_npm_security_placeholder_is_not_malicious():
    every = [["0", None, None]]
    assert malpkg.affected(every, "1.2.3")
    assert not malpkg.affected(every, "0.0.1-security")
    assert not malpkg.affected(every, "0.0.1-security.0")
```

- [ ] **Step 2: Run them, they must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_malpkg.py -k "scoped or composer_names or placeholder"`
Expected: 2 failed, 1 passed (`composer_names` passes already; it guards the change).

- [ ] **Step 3: Implement**

In `sentinel/malpkg.py`, add `import re` and `from urllib.parse import unquote` to the imports if they are not
there, then next to `ECO_OF`:

```python
# Trivy drops the npm scope of packages it reads from a CycloneDX file (the probe's image libraries): the package
# URL still has it. '@babel/compat-data' and the unscoped 'compat-data' are two different packages.
RE_NPM_PURL = re.compile(r"^pkg:npm/((?:%40|@)[^/@]+)/([^@?#]+)@")
# what npm publishes in place of a package it removed: empty, harmless, and matched by "every version"
PLACEHOLDER = "0.0.1-security"


def _name(eco: str, p: dict) -> str:
    name = str(p["Name"])
    if eco == "npm" and not name.startswith("@"):
        m = RE_NPM_PURL.match(str((p.get("Identifier") or {}).get("PURL") or ""))
        if m and unquote(m.group(2)) == name:
            return f"{unquote(m.group(1))}/{name}"
    return name
```

In `packages_of`, replace `out.add((eco, str(p["Name"]), str(p["Version"])))` with:

```python
                out.add((eco, _name(eco, p), str(p["Version"])))
```

In `affected`, first line of the body after the import:

```python
    if version.startswith(PLACEHOLDER):
        return False                    # npm's empty placeholder for a removed package
```

- [ ] **Step 4: Run the tests**

Run: `python -m pytest -q -p no:cacheprovider tests/test_malpkg.py`
Expected: all pass.

- [ ] **Step 5: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/malpkg.py tests/test_malpkg.py
git commit -m "fix(malpkg): keep the npm scope of image libraries, skip npm's security placeholder"
```

**What happens on production:** the next import of each server stores the right names; `malpkg.rematch` then
resolves the findings that no longer match (it already does that). Nothing to clean by hand.

---

### Task 2: A "probable" match never becomes urgent

`sentinel/magentoadv.py` already knows when an advisory matches only through a bare single version (GHSA lists
`2.4.9` for SessionReaper, Adobe's bulletin says "2.4.9-alpha2 and earlier"). It writes
`probable: the advisory lists Magento 2.4.9 only as a single version, without a range (check Adobe's bulletin)`
into `findings.status`, and then nothing reads it: CVE-2025-54236 became P1 on four Mage-OS shops that are not
affected, with an event, a reminder and a digest each.

**Files:**
- Modify: `sentinel/db.py:239-271` (the comment and the `CASE` of `v_findings_all`), `sentinel/escalate.py:33-37`
- Test: create `tests/test_probable_matches.py`

**Interfaces:**
- Consumes: `findings.status` containing the text `probable:` (written by `magentoadv.matches`).
- Produces: `v_findings_all.priority` is 3 at best for such a finding; `escalate.current(conn)` has no entry for a
  server whose only findings of a CVE are probable.

- [ ] **Step 1: Write the failing test**

```python
"""A match the advisory only half supports ("probable") is shown, but it is never P1/P2 and never escalates."""
from sentinel import escalate
from sentinel.db import connect

NOW = "2026-11-27T06:00:00+00:00"
CVE = "CVE-2025-54236"
PROBABLE = ("GHSA-x; probable: the advisory lists Magento 2.4.9 only as a single version, without a range "
            "(check Adobe's bulletin)")


def _finding(c, target, pkg, installed, status):
    tid = c.execute("INSERT INTO targets(server_id, kind, name, active) VALUES(1, 'lockfile', ?, 1)",
                    (target,)).lastrowid
    c.execute("INSERT INTO findings(target_id, vuln_id, pkg, installed, fixed, status, severity, first_seen, last_seen)"
              " VALUES(?, ?, ?, ?, '', ?, 'CRITICAL', ?, ?)", (tid, CVE, pkg, installed, status, NOW, NOW))


def test_probable_match_is_p3_and_does_not_escalate(tmp_path):
    c = connect(tmp_path / "t.db")
    c.execute("INSERT INTO vuln_meta(vuln_id, kev, ssvc_exploitation) VALUES(?, 1, 'active')", (CVE,))
    _finding(c, "/var/www/juniper/composer.lock", "mage-os/product-community-edition", "3.6.0", PROBABLE)
    c.commit()
    assert [r["priority"] for r in c.execute("SELECT priority FROM v_findings_due")] == [3]
    assert escalate.current(c) == {}

    _finding(c, "/var/www/demo/composer.lock", "magento/product-community-edition", "2.4.8-p1", "GHSA-x")
    c.commit()
    got = {r["installed"]: r["priority"] for r in c.execute("SELECT installed, priority FROM v_findings_due")}
    assert got == {"3.6.0": 3, "2.4.8-p1": 1}
    assert escalate.current(c)[(1, CVE)]["priority"] == 1
```

- [ ] **Step 2: Run it, it must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_probable_matches.py`
Expected: FAIL, `assert [1] == [3]`.

- [ ] **Step 3: Implement**

`sentinel/db.py`, in the comment above the views, after the line that ends "These only raise a priority, never
lower one." add:

```
--   A "probable" match (findings.status says so: the advisory names the version only loosely) is P3 at best,
--      whatever the CVE: it is shown, it is not an alarm.
```

and make it the first branch of the `CASE`:

```sql
       CASE
         WHEN COALESCE(f.status, '') LIKE '%probable:%' THEN
           CASE WHEN f.severity IN ('CRITICAL', 'HIGH') THEN 3 ELSE 4 END
         WHEN COALESCE(m.kev, 0) = 1 OR m.ssvc_exploitation = 'active' THEN 1
```

`ensure_views` replaces the views of an existing database when this text changes; nothing else to migrate.

`sentinel/escalate.py`, `STATE_SQL`: change the last line to

```python
    " MAX(attacked) attacked FROM v_findings_due WHERE vuln_id LIKE 'CVE-%'"
    " AND COALESCE(status, '') NOT LIKE '%probable:%' GROUP BY server_id, vuln_id")
```

- [ ] **Step 4: Run the tests**

Run: `python -m pytest -q -p no:cacheprovider tests/test_probable_matches.py tests/test_magentoadv.py`
Expected: all pass.

- [ ] **Step 5: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/db.py sentinel/escalate.py tests/test_probable_matches.py
git commit -m "fix(vulns): a probable advisory match is P3 at best and never escalates"
```

**What happens on production:** the view is replaced at the next start. The four Mage-OS findings drop to P3, leave
the digest (`priority <= 2`) and the urgent counts. The three real ones on elmwood (2.4.8-p1, 2.4.7-p3, 2.3.3) stay
P1. The CVE page keeps showing the "probable: ..." text (`sentinel/templates/vuln.html:72`).

---

### Task 3: Cloudflare addresses are not scanners

Behind Cloudflare, an nginx without `real_ip` logs Cloudflare's address for every visitor. `agentscan` then sees
thousands of requests from `172.71.131.170` and calls it an automated scan: 23 "high" events in 7 days on elmwood,
all 23 addresses are Cloudflare's. The real fix is on the server (install `deploy/nginx-proxy-realip-cloudflare.conf`);
Sentinel must stop accusing Cloudflare and say once what is wrong.

**Files:**
- Modify: `sentinel/intel.py` (`LISTS` :42, sources :305-341), `sentinel/agentscan.py` (`ingest` :386, `run` :496)
- Test: `tests/test_agentscan.py`

**Interfaces:**
- Produces: `intel.CDN: list[Source]`, `intel.CDN_SRCS: tuple[str, ...]`, `intel.cdn(conn, ip) -> Hit | None`.
  `agentscan.Cdn(conn)` callable `(ip, server_id) -> bool` with `.lines: dict[int, int]`.
  `agentscan.ingest(conn, server, lines, states, exempt, runs, now, cdn=None) -> int`.
  New event kind `real_ip_missing` (source `host`, severity `medium`, ref `/host`).
- Consumed by: Task 4 (`intel.cdn`).

- [ ] **Step 1: Write the failing tests** (append to `tests/test_agentscan.py`)

```python
CLOUDFLARE = "172.71.131.170"


def _cloudflare(c):
    intel.store(c, "intel-cloudflare-v4", "cdn", [("172.64.0.0/13", 0, "")])
    c.commit()


def test_cdn_list_is_separate_from_the_blocklists(db):
    s, c = db
    _cloudflare(c)
    assert intel.cdn(c, CLOUDFLARE).list == "cdn" and intel.cdn(c, SCANNER) is None
    assert intel.lookup(c, CLOUDFLARE) == []            # never shown as a listed address, never "alarming"
    assert "intel-cloudflare-v4" in intel.CDN_SRCS and "intel-cloudflare-v6" in intel.CDN_SRCS


def test_a_cloudflare_address_is_not_a_scanner(db):
    s, c = db
    _cloudflare(c)
    end_quiet(c)
    ship(s, "redwood-staging", burst(ip=CLOUDFLARE) + burst())
    out = agentscan.run(s, c)
    assert out["flagged"] == 1 and [SCANNER in e["title"] for e in events(c)] == [True]
    assert events(c, "real_ip_missing") == []           # 65 lines: below the threshold


def test_many_cloudflare_lines_say_once_that_real_ip_is_missing(db):
    s, c = db
    _cloudflare(c)
    end_quiet(c)
    t = NOW - dt.timedelta(minutes=30)
    visitors = [line(CLOUDFLARE, t + dt.timedelta(seconds=i), f"/product-{i}.html") for i in range(agentscan.CDN_LINES)]
    ship(s, "redwood-staging", visitors)
    agentscan.run(s, c)
    got = events(c, "real_ip_missing")
    assert len(got) == 1 and got[0]["severity"] == "medium" and got[0]["ref"] == "/host"
    assert "Cloudflare" in got[0]["title"] and "real_ip" in got[0]["detail"]
    ship(s, "redwood-staging", visitors)
    agentscan.run(s, c)
    assert len(events(c, "real_ip_missing")) == 1       # once per 30 days per server
```

- [ ] **Step 2: Run them, they must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_agentscan.py -k "cdn or cloudflare"`
Expected: 3 failed (`AttributeError: module 'sentinel.intel' has no attribute 'cdn'`).

- [ ] **Step 3: Implement the list** (`sentinel/intel.py`)

Add to `LISTS` (after the last entry; the order is used for sorting):

```python
    "cdn": ListInfo("Cloudflare", "cdn", "in", "a Cloudflare edge address: the visitor is behind it"),
```

`ListInfo.kind` gains the value `cdn`; update the comment that lists the kinds. After the `SSLBL` definition:

```python
# CDN edges (Cloudflare publishes its ranges). Not in SOURCES on purpose: an address here is neither bad nor good,
# it is nobody. It is never looked up for the "listed as ..." labels; cdn() is asked where a source address is
# judged (agent scans, the outside check).
CDN = [Source("intel-cloudflare-v4", "cdn", "https://www.cloudflare.com/ips-v4", "cloudflare-v4.txt", parse_plain),
       Source("intel-cloudflare-v6", "cdn", "https://www.cloudflare.com/ips-v6", "cloudflare-v6.txt", parse_plain)]
CDN_SRCS = tuple(s.feed for s in CDN)
```

In `feeds()`, change `for s in SOURCES]` to `for s in SOURCES + CDN]`. After `good()`:

```python
def cdn(conn: sqlite3.Connection, ip) -> Hit | None:
    """The CDN range holding ip: the address is the CDN's edge, the real client is unknown."""
    hits = lookup(conn, ip, CDN_SRCS)
    return hits[0] if hits else None
```

- [ ] **Step 4: Implement the scan side** (`sentinel/agentscan.py`)

Next to the other constants:

```python
CDN_LINES = 500                          # lines a day from CDN edges before we say that real_ip is missing
CDN_NOTICE = dt.timedelta(days=30)       # ...and how often we say it
```

After `class Exempt`:

```python
class Cdn:
    """Is this address a CDN edge? Such a line says nothing about its client, so it is not scored; the lines are
    counted per server, because many of them mean the web server logs the CDN instead of the visitor."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn, self.cache, self.lines = conn, {}, {}

    def __call__(self, ip: str, server_id: int) -> bool:
        hit = self.cache.get(ip)
        if hit is None:
            from . import intel
            hit = self.cache[ip] = intel.cdn(self.conn, ip) is not None
        if hit:
            self.lines[server_id] = self.lines.get(server_id, 0) + 1
        return hit


def real_ip_notice(conn: sqlite3.Connection, server, lines: int, now: dt.datetime) -> bool:
    """Count today's CDN lines of one server; over CDN_LINES raise one event, at most every CDN_NOTICE."""
    from . import hostaudit
    from .db import kv_get, kv_set
    key = f"real_ip_notice:{server['id']}"
    st = json.loads(kv_get(conn, key) or "{}")
    day = now.date().isoformat()
    n = (st.get("lines", 0) if st.get("day") == day else 0) + lines
    last = st.get("at")
    due = n >= CDN_LINES and (not last or now - dt.datetime.fromisoformat(last) >= CDN_NOTICE)
    if due:
        hostaudit.add_event(
            conn, "host", "real_ip_missing", "medium", "Access log shows Cloudflare addresses, not visitors",
            f"{n} requests today came from Cloudflare's own addresses. The web server does not restore the "
            "visitor's address (nginx real_ip is not configured for Cloudflare), so attackers cannot be told "
            "apart or blocked. Fix: deploy/nginx-proxy-realip-cloudflare.conf.", "/host", server_id=server["id"])
        last = now.isoformat(timespec="seconds")
    kv_set(conn, key, json.dumps({"day": day, "lines": n, "at": last}))
    return due
```

`ingest`: add the parameter `cdn=None` at the end of the signature, and before `if exempt(rec["ip"], server):`

```python
        if cdn is not None and cdn(rec["ip"], server["id"]):
            continue                     # a CDN edge, not a client
```

`run`: after `exempt = Exempt(settings, conn)` add `cdn = Cdn(conn)`, pass `cdn` as the last argument of the
`ingest(...)` call, and before the `DELETE FROM agent_state` line:

```python
    for sid, n in cdn.lines.items():
        out["events"] += real_ip_notice(conn, by_id[sid], n, now)
```

- [ ] **Step 5: Run the tests**

Run: `python -m pytest -q -p no:cacheprovider tests/test_agentscan.py`
Expected: all pass. If `test_many_cloudflare_lines...` gets 0 events, check that the visitor lines are not dropped
before the CDN test (they use the Chrome UA and plain paths, so neither the "ours" nor the monitor rule applies).

- [ ] **Step 6: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/intel.py sentinel/agentscan.py tests/test_agentscan.py
git commit -m "fix(agentscan): Cloudflare edges are not scanners; say once that real_ip is missing"
```

**What happens on production:** the two Cloudflare lists download with the other feeds at the next feed run. Until
then `intel.cdn` returns `None` and nothing changes. Old `agent_scan` events stay in the history.

---

### Task 4: The outside check judges the CDN, not the site

Two wrong results on sites behind Cloudflare, 91 medium events in 7 days (one mail had 39):

- "No HTTPS on this site" although the site has HTTPS: one of the site's addresses did not answer on 443 (often
  the IPv6 one, from a container without IPv6) while another did.
- "Old TLS versions accepted" once per site: TLS 1.0/1.1 is a setting of the Cloudflare zone, the same for every
  site in it, and nothing on the server changes it.

**Files:**
- Modify: `sentinel/exposure.py` (`check_site` :705-738, `sync` :812-839, `run_server` :976 and :1075)
- Test: `tests/test_exposure.py`

**Interfaces:**
- Consumes: `intel.cdn(conn, ip)` from Task 3.
- Produces: `check_site(site, ip, client, tls=None, wait=None, info=None, paths=CHECKS, cdn=None)` where `cdn` is
  a callable `ip -> bool`. `sync(...)` unchanged in signature; several fresh findings of the same check in one run
  give one event.

- [ ] **Step 1: Write the failing tests** (append to `tests/test_exposure.py`)

```python
def _check_addrs(by_addr, cdn=None, site="shop.example.com"):
    with exposure.make_client(transport({})) as c:
        return exposure.check_site(site, list(by_addr), c, tls=lambda host, a, wait=None: by_addr[a],
                                   wait=no_wait, cdn=cdn)


def test_no_https_only_when_no_address_answers():
    got, err = _check_addrs({"93.184.216.34": GOOD_TLS, "2606:2800:220:1::1": {**GOOD_TLS, "connect": False}})
    assert err == "" and "https-missing" not in {f["check_key"] for f in got}
    got, _ = _check_addrs({"93.184.216.34": {**GOOD_TLS, "connect": False},
                           "2606:2800:220:1::1": {**GOOD_TLS, "connect": False}})
    assert "https-missing" in {f["check_key"] for f in got}


def test_old_tls_at_the_cdn_is_low():
    old = {**GOOD_TLS, "legacy": ["TLS 1.0", "TLS 1.1"]}
    edge = {"104.21.15.11", "172.67.160.253"}
    got, _ = _check_addrs({"104.21.15.11": old, "172.67.160.253": old}, cdn=lambda a: a in edge)
    f = [x for x in got if x["check_key"] == "tls-legacy"][0]
    assert f["severity"] == "low" and "at the CDN" in f["title"] and "Minimum TLS Version" in f["detail"]
    assert f["evidence"]["cdn"] is True
    # our own address accepts it too: that one is ours to fix
    got, _ = _check_addrs({"104.21.15.11": old, "93.184.216.34": old}, cdn=lambda a: a in edge)
    assert [x["severity"] for x in got if x["check_key"] == "tls-legacy"] == ["medium"]
    # no cdn callable (old callers): as before
    got, _ = _check_addrs({"104.21.15.11": old})
    assert [x["severity"] for x in got if x["check_key"] == "tls-legacy"] == ["medium"]


def test_the_same_fresh_finding_on_many_sites_is_one_event(tmp_path):
    s, c = make_roles_db(tmp_path)
    srv = _server(c, domains="a.example.com\nb.example.com\nc.example.com")
    old = {**GOOD_TLS, "legacy": ["TLS 1.0"]}
    exposure.run_server(c, s, srv, transport=transport({}), resolver=lambda h: ["93.184.216.34"],
                        opener=lambda a, p: False, **{**SEAMS, "tls": lambda *a, **k: old})
    ev = c.execute("SELECT * FROM events WHERE kind = 'exposure_found' AND server_id = 2").fetchall()
    assert len(ev) == 1 and ev[0]["title"].startswith("3 sites: Old TLS versions accepted")
    assert ev[0]["ref"] == "/host/exposure" and "a.example.com" in ev[0]["detail"]
    assert len(exposure.open_findings(c, 2)) == 3       # the findings themselves stay one per site
```

- [ ] **Step 2: Run them, they must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_exposure.py -k "no_https_only or at_the_cdn or one_event"`
Expected: 3 failed (the first two with `TypeError: check_site() got an unexpected keyword argument 'cdn'`).

- [ ] **Step 3: Implement `check_site`**

Add `cdn=None` as the last parameter and one sentence to the docstring ("cdn: tells whether an address is a CDN
edge; what only the CDN does is the CDN's setting, not the server's."). Replace the loop
`for f in merged.values():` (three lines) with:

```python
    for f in merged.values():
        addrs = f["evidence"]["addresses"]
        if f["check_key"] == "https-missing" and good:
            continue                     # another address of the site answers on 443 (often: no IPv6 route from here)
        if f["check_key"] == "tls-legacy" and cdn is not None and all(cdn(a) for a in addrs):
            f.update(severity="low", title=f["title"].replace("accepted", "accepted at the CDN"),
                     detail="TLS 1.0 and 1.1 are retired. The CDN answers here, not the server: raise the minimum "
                            "in the CDN (Cloudflare: SSL/TLS > Edge Certificates > Minimum TLS Version).")
            f["evidence"]["cdn"] = True
        if len(ips) > 1 and len(addrs) < len(ips):
            f["detail"] += f" (on {', '.join(addrs)}, not on every address of the site)"
        out.append(f)
```

- [ ] **Step 4: Pass the CDN test from `run_server`**

Add `intel` to the `from . import ...` line of `sentinel/exposure.py`. In `run_server`, after the line
`tls = c2_checked(conn, tls or tls_info)`:

```python
    edge: dict[str, bool] = {}

    def cdn(addr: str) -> bool:
        if addr not in edge:
            edge[addr] = intel.cdn(conn, addr) is not None
        return edge[addr]
```

and add `cdn=cdn` to the `check_site(...)` call at :976. Read the second caller at :1075 (`paths=()`): it has a
`conn` in reach too, give it the same `cdn=` (build the closure the same way; if the two get long, move the closure
into a small module function `_cdn_test(conn)` and use it in both).

- [ ] **Step 5: Implement the grouping in `sync`**

In the first loop, replace the block `if fresh:` (three lines) with:

```python
        if fresh:
            new += 1
            fresh_found.append((f, fid))
```

declare `fresh_found: list[tuple[dict, int]] = []` next to `seen, new, resolved`, and after that loop:

```python
    # one event per fresh finding; the same finding on several sites at once (a CDN zone setting, a shared vhost
    # rule) is one event that names the sites
    groups: dict[tuple, list[tuple[dict, int]]] = {}
    for f, fid in fresh_found:
        groups.setdefault((f["check_key"], f["severity"], f["title"], areas.get(f["site"], "server")),
                          []).append((f, fid))
    for (_, sev, title, scope), items in groups.items():
        f, fid = items[0]
        if len(items) == 1:
            hostaudit.add_event(conn, "exposure", "exposure_found", sev, f"{f['site']}: {title}", f["detail"],
                                f"{PAGE}/{fid}", now, scope, sid)
        else:
            sites_ = ", ".join(x["site"] for x, _ in items)
            hostaudit.add_event(conn, "exposure", "exposure_found", sev, f"{len(items)} sites: {title}",
                                f"{sites_}. {f['detail']}", PAGE, now, scope, sid)
```

- [ ] **Step 6: Run the tests**

Run: `python -m pytest -q -p no:cacheprovider tests/test_exposure.py tests/test_exposure_more.py`
Expected: all pass, including the old `test_no_https_falls_back_to_http` (one address, it does not connect:
still "No HTTPS") and `test_run_server_stores_findings_events_and_resolves` (two different checks: two events).

- [ ] **Step 7: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/exposure.py tests/test_exposure.py
git commit -m "fix(exposure): no 'No HTTPS' while an address answers, CDN TLS settings are low, one event per check"
```

**What happens on production:** at the next nightly run the wrong "No HTTPS" findings are not found again and
`sync` resolves them; the TLS findings of the Cloudflare sites turn low (an update of an open finding raises no
event).

---

### Task 5: A new port says who listens, and a short-lived UDP socket is not a new service

On Redwood Birch one root-owned UDP socket moves to another random high port about every 4 hours: 13 "high" events
"New public listener udp/53998" in 7 days. A program that sends UDP gets such a port from the kernel's ephemeral
range; a service listens on a fixed port. And the title never says which process it is, although the audit has it.

**Files:**
- Modify: `sentinel/hostaudit.py:603-610` (ports), `:637-640` (stored state)
- Test: `tests/test_phase23.py`

**Interfaces:**
- Consumes: `data["listeners"][]` (`proto`, `port`, `public`, `process`); optional `data["ephemeral"]`
  (`[low, high]`, sent by probe 1.9.0, Task 8).
- Produces: `host_state["pending_ports"]: list[str]`. Titles `New public listener tcp/8080 (node)`.
- As implemented after review (commit 9d7e490): a UDP port in the ephemeral range that is not expected is keyed
  by its process (`udp/ephemeral (<process>)`); `host_state["ephemeral_udp"]` holds this audit's keys and
  `pending_ports` holds keys, not ports. A socket of a known process that moves port raises nothing; a new process
  raises one medium event ("New UDP socket on a random high port (<process>)") if still there one audit later.
  Reason: the probe audits hourly and Birch's socket lives about 4 hours, so "wait one audit" per port was not enough.

- [ ] **Step 1: Write the failing test** (append to `tests/test_phase23.py`)

```python
def test_new_port_names_the_process_and_ephemeral_udp_waits(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    t0 = dt.datetime(2026, 11, 27, 6, 0, tzinfo=dt.timezone.utc)

    def port(proto, n, process=""):
        return {"proto": proto, "addr": "0.0.0.0", "port": n, "public": True, "process": process}

    def run(hours, *listeners, **over):
        hostaudit.ingest(c, audit(collected_at=iso(t0 + dt.timedelta(hours=hours)), listeners=list(listeners),
                                  **over), s)
        return [(r["severity"], r["title"]) for r in
                c.execute("SELECT severity, title FROM events WHERE kind = 'port_opened' ORDER BY id")]

    web = port("tcp", 443)
    assert run(0, web) == []                                              # baseline
    got = run(1, web, port("tcp", 8080, "node"), port("udp", 53998))
    assert got == [("high", "New public listener tcp/8080 (node)")]       # the UDP one waits
    got = run(2, web, port("tcp", 8080, "node"), port("udp", 41000))      # it moved: a client socket
    assert len(got) == 1
    got = run(3, web, port("tcp", 8080, "node"), port("udp", 41000, "openvpn"))   # this one stayed
    assert got[1] == ("medium", "New public listener udp/41000 (openvpn)") and len(got) == 2
    assert len(run(4, web, port("tcp", 8080, "node"), port("udp", 41000, "openvpn"))) == 2    # said once
    # a UDP port below the range is a service: at once
    assert run(5, web, port("tcp", 8080, "node"), port("udp", 41000, "openvpn"), port("udp", 1194))[2] == \
        ("high", "New public listener udp/1194")
    # the probe may send the kernel's real range
    got = run(6, web, port("tcp", 8080, "node"), port("udp", 41000, "openvpn"), port("udp", 1194),
              port("udp", 20000), ephemeral=[10000, 65535])
    assert len(got) == 3
```

`audit(**over)`, `iso`, `settings_for` and `connect` are the helpers at the top of that file. If `audit()` names the
timestamp differently, use its name.

- [ ] **Step 2: Run it, it must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_phase23.py -k ephemeral`
Expected: FAIL at the second assertion (two events, titles without the process).

- [ ] **Step 3: Implement**

Next to the other module constants of `sentinel/hostaudit.py`:

```python
EPHEMERAL = (32768, 60999)      # Linux default of net.ipv4.ip_local_port_range; the probe sends the real one


def _ephemeral(data: dict) -> tuple[int, int]:
    e = data.get("ephemeral")
    if isinstance(e, (list, tuple)) and len(e) == 2 and all(isinstance(x, int) for x in e) and e[0] <= e[1]:
        return e[0], e[1]
    return EPHEMERAL
```

Replace the block from `public = sorted({...})` to the end of the `for p in ...` loop with:

```python
    lst = [l for l in data.get("listeners") or [] if l["public"]]
    public = sorted({f"{l['proto']}/{l['port']}" for l in lst})
    procs = {f"{l['proto']}/{l['port']}": str(l.get("process") or "") for l in lst}
    expected = servers.expected_ports(settings, server)
    lo, hi = _ephemeral(data)
    new_bad = False
    pending: list[str] = []

    def opened(p: str, severity: str, detail: str = "") -> None:
        ev("port_opened", severity, f"New public listener {p}" + (f" ({procs[p]})" if procs.get(p) else ""),
           detail, "/host")

    for p in sorted(set(public) - set(prev.get("public") or public)):
        proto, port = p.split("/")[0], int(p.split("/")[1])
        if proto == "udp" and lo <= port <= hi and port not in expected:
            pending.append(p)            # a program that sends UDP gets such a port for a while: wait one audit
            continue
        new_bad = new_bad or port not in expected
        opened(p, "medium" if port in expected else "high")
    for p in sorted(set(prev.get("pending_ports") or []) & set(public)):
        new_bad = True
        opened(p, "medium", f"UDP port in the ephemeral range ({lo}-{hi}), still open one audit later")
```

In the `kv_set(conn, _kv("host_state", server), json.dumps({...}))` at the end of `ingest`, add
`"pending_ports": pending` to the dict.

- [ ] **Step 4: Run the tests**

Run: `python -m pytest -q -p no:cacheprovider tests/test_phase23.py tests/test_servers_host.py`
Expected: all pass. `test_host_checks_and_change_events` still gets `"port_opened": "high"` (its listeners have an
empty `process`, so the title is unchanged).

- [ ] **Step 5: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/hostaudit.py tests/test_phase23.py
git commit -m "fix(host): name the process of a new port; an ephemeral UDP port must last one audit"
```

---

### Task 6: A container that keeps restarting is said once a day

`sentinel/health.py:243` raises `container_restarting` whenever the restart count grew since the last audit. A
container in a restart loop (`unopim-unopim-q-1`: 163, 164, ... restarts) therefore mails every hour.

**Files:**
- Modify: `sentinel/health.py:226-247`
- Test: `tests/test_health.py`

**Interfaces:**
- Produces: two more keys in the stored state of a container: `flap_alert` (ISO time of the last
  `container_restarting` event) and `flap_from` (the restart count then).

- [ ] **Step 1: Write the failing test** (append to `tests/test_health.py`)

```python
def test_restart_loop_is_one_event_a_day(env):
    s, c, srv = env

    def at(hours, restarts):
        t = T0 + dt.timedelta(hours=hours)
        h = hlth(t, containers=[{"name": "queue", "state": "running", "health": "", "restarts": restarts,
                                 "project": "shop"}])
        hostaudit.ingest(c, full(t, h=h), s, srv)
        return [e["title"] for e in host_events(c, srv["id"]) if e["kind"] == "container_restarting"]

    assert at(0, 160) == []                                   # baseline
    assert at(1, 163) == ["Container queue is restarting"]
    assert len(at(2, 164)) == 1 and len(at(3, 170)) == 1      # same loop: not again
    assert len(at(26, 240)) == 2                              # a day later it still restarts: once more
    detail = c.execute("SELECT detail FROM events WHERE kind = 'container_restarting' ORDER BY id DESC").fetchone()[0]
    assert detail == "240 restart(s), 77 since the last notice"
```

- [ ] **Step 2: Run it, it must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_health.py -k restart_loop`
Expected: FAIL, `assert 2 == 1` at hour 2.

- [ ] **Step 3: Implement**

Next to `MAX_CONTAINER_EVENTS`:

```python
RESTART_REMIND = dt.timedelta(hours=24)      # a container in a restart loop: said when it starts, then once a day
```

In the container loop, right after `if not isinstance(old, dict): ... continue` add:

```python
        for k in ("flap_alert", "flap_from"):         # carried from audit to audit
            if old.get(k) is not None:
                cur[k] = old[k]
```

and replace the `elif cur["state"] == "restarting" or ...:` branch (three lines) with:

```python
            elif cur["state"] == "restarting" or cur["restarts"] > _int(old.get("restarts")):
                last = _ts(cur.get("flap_alert"))
                if last is None or now_dt - last >= RESTART_REMIND:
                    more = f", {cur['restarts'] - _int(cur.get('flap_from'))} since the last notice" if last else ""
                    cev.append(("container_restarting", "medium", f"Container {name} is restarting",
                                f"{cur['restarts']} restart(s){more}"))
                    cur["flap_alert"], cur["flap_from"] = now_dt.isoformat(timespec="seconds"), cur["restarts"]
```

`cur` is the dict already stored in `cnow[name]`, so the two keys are saved with the state. Check that `_ts` accepts
`None` and returns `None` (it is used that way for `at`); if it does not, guard with `if cur.get("flap_alert")`.

- [ ] **Step 4: Run the tests**

Run: `python -m pytest -q -p no:cacheprovider tests/test_health.py`
Expected: all pass (`test_container_events` still sees one `container_restarting`).

- [ ] **Step 5: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/health.py tests/test_health.py
git commit -m "fix(health): a restart loop raises one event a day, not one per audit"
```

---

### Task 7: A root login is graded by who and from where, and access events link to their object

Every root login is "high" today, also the one a colleague makes from the office VPN with his own key: 6 events in
7 days, all from `66.77.77.30 (Redwood VPN)`. Alix's rule: from the VPN it is not good practice, but it is not an
alarm; it stays on the Activity page and is not mailed. The hardening check for `PermitRootLogin` already says
that root login should be off; that is the right place for it.

Second defect in the same lines: these events link to `/access`, a page with every key and login of the server,
so the reader has to search for the one that the event is about.

**Files:**
- Modify: `sentinel/hostaudit.py:15` (import), `:545-547` (`ssh_key_added`), `:571-578` (logins)
- Test: `tests/test_phase23.py`

**Interfaces:**
- Consumes: `config.trusted_name(settings, ip) -> str | None`, `keyowners.owners(conn) -> dict[str, str]`
  (fingerprint -> username), login records `{"ts", "user", "ip", "method", "fingerprint"}`.
- Produces: `root_login` severity `low` / `medium` / `high`; refs `/ip/<ip>` for `root_login` and `login_new_ip`,
  `/access/key?fp=<fingerprint>` for `ssh_key_added`.

- [ ] **Step 1: Write the failing test** (append to `tests/test_phase23.py`)

```python
def test_root_login_is_graded(tmp_path):
    from sentinel import keyowners
    from sentinel.config import trusted_name
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    assert trusted_name(s, "66.77.77.30") == "Redwood VPN"          # the default trusted network
    uid = c.execute("INSERT INTO users(username, pw_hash, role) VALUES('alix', 'x', 'viewer')").lastrowid
    keyowners.assign(c, "SHA256:alix", uid, "test")
    t0 = dt.datetime(2026, 11, 27, 6, 0, tzinfo=dt.timezone.utc)

    def login(minutes, ip, method, fp=""):
        return {"ts": iso(t0 + dt.timedelta(minutes=minutes)), "user": "root", "ip": ip, "method": method,
                "fingerprint": fp}

    hostaudit.ingest(c, audit(collected_at=iso(t0), logins={"accepted": [], "by_key": {}, "failed": {}}), s)
    hostaudit.ingest(c, audit(collected_at=iso(t0 + dt.timedelta(hours=1)), logins={"by_key": {}, "failed": {}, "accepted": [
        login(10, "66.77.77.30", "password"),
        login(20, "66.77.77.30", "publickey", "SHA256:unknown"),
        login(30, "203.0.113.9", "publickey", "SHA256:alix"),
        login(40, "198.51.100.1", "publickey", "SHA256:unknown"),
        login(50, "198.51.100.1", "password")]}), s)
    got = [(r["severity"], r["title"], r["ref"]) for r in
           c.execute("SELECT severity, title, ref FROM events WHERE kind = 'root_login' ORDER BY id")]
    assert got == [
        ("low", "Root logged in over SSH from 66.77.77.30 (Redwood VPN) with a password", "/ip/66.77.77.30"),
        ("low", "Root logged in over SSH from 66.77.77.30 (Redwood VPN)", "/ip/66.77.77.30"),
        ("medium", "Root logged in over SSH from 203.0.113.9 with alix's key", "/ip/203.0.113.9"),
        ("high", "Root logged in over SSH from 198.51.100.1 with an unknown key", "/ip/198.51.100.1"),
        ("high", "Root logged in over SSH from 198.51.100.1 with a password", "/ip/198.51.100.1")]


def test_access_events_link_to_their_object(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    t0 = dt.datetime(2026, 11, 27, 6, 0, tzinfo=dt.timezone.utc)
    first = audit(collected_at=iso(t0))
    hostaudit.ingest(c, first, s)
    key = {**first["ssh_keys"][0], "fingerprint": "SHA256:new+key/x"}
    second = audit(collected_at=iso(t0 + dt.timedelta(hours=1)), ssh_keys=first["ssh_keys"] + [key],
                   logins={"by_key": {}, "failed": {}, "accepted": [
                       {"ts": iso(t0 + dt.timedelta(minutes=30)), "user": first["ssh_keys"][0]["user"],
                        "ip": "203.0.113.77", "method": "publickey", "fingerprint": "SHA256:aaa"}]})
    hostaudit.ingest(c, second, s)
    refs = {r["kind"]: r["ref"] for r in c.execute("SELECT kind, ref FROM events")}
    assert refs["ssh_key_added"] == "/access/key?fp=SHA256%3Anew%2Bkey%2Fx"
    assert refs.get("login_new_ip", "/ip/203.0.113.77") == "/ip/203.0.113.77"
```

If the user of the first key in `audit()` is `root`, the login in the second test raises `root_login` instead of
`login_new_ip`; the last assertion allows that.

- [ ] **Step 2: Run them, they must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_phase23.py -k "graded or link_to_their"`
Expected: 2 failed (every root login is `high`, refs are `/access`).

- [ ] **Step 3: Implement**

Imports of `sentinel/hostaudit.py`: `from urllib.parse import quote`, and add `trusted_name` to the
`from .config import ...` line. Above `ingest`:

```python
def root_login(conn: sqlite3.Connection, settings: Settings, a: dict, owners: dict[str, str]) -> tuple[str, str]:
    """(severity, title) of an accepted root login. From a trusted network it is recorded, not an alarm (the SSH
    hardening check says that root login should be off). From anywhere else it depends on the key: a known
    person's key is worth a look, a password or a key nobody owns is urgent."""
    where = f"Root logged in over SSH from {ip_label(settings, a['ip'])}"
    password = a.get("method") != "publickey"
    if trusted_name(settings, a["ip"]):
        return "low", where + (" with a password" if password else "")
    if password:
        return "high", where + " with a password"
    who = owners.get(a.get("fingerprint") or "")
    return ("medium", f"{where} with {who}'s key") if who else ("high", where + " with an unknown key")
```

In `ingest`, before the login loop (`for a in (data.get("logins") or {}).get("accepted") or []:`):

```python
    from . import keyowners            # local: keyowners reads tables hostaudit fills
    owners = keyowners.owners(conn)
```

and replace the two event lines inside the loop:

```python
            if a["user"] == "root":
                sev, title = root_login(conn, settings, a, owners)
                ev("root_login", sev, title, f"{a['method']} {a.get('fingerprint') or ''} at {a['ts']}".strip(),
                   f"/ip/{a['ip']}")
            elif a["ip"] not in ips:
                ev("login_new_ip", "medium", f"{a['user']} logged in from a new IP {ip_label(settings, a['ip'])}",
                   f"{a['method']} {a.get('fingerprint') or ''} at {a['ts']}", f"/ip/{a['ip']}")
```

In the `ssh_key_added` event, replace the ref `"/access"` with `f"/access/key?fp={quote(fp, safe='')}"`.

Check before you commit that `/access/key` reads `fp` from the query string and that `/ip/<ip>` and `/access/key`
get the `/s/<slug>` prefix like `/access` does (`sentinel/nav.py`, `SERVER_PAGES`): open the pages in a test client
the way `tests/test_keys.py` does, with the ref of an event of server 2. If `/access/key` is missing from
`SERVER_PAGES`, add it there; do not special-case the ref.

- [ ] **Step 4: Run the tests**

Run: `python -m pytest -q -p no:cacheprovider tests/test_phase23.py tests/test_keys.py tests/test_servers_host.py`
Expected: all pass. `test_host_checks_and_change_events` keeps `"root_login": "high"` (unknown key from
198.51.100.1). Tests that asserted `ref == "/access"` for these three kinds are updated to the new refs.

- [ ] **Step 5: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/hostaudit.py tests/
git commit -m "fix(access): grade root logins by network and key; access events link to the IP or the key"
```

---

### Task 8: Probe 1.9.0 (scoped npm names, the ephemeral port range)

Two small probe changes that make Tasks 1 and 5 exact instead of inferred:

- The probe writes `"name": "compat-data"` for `@babel/compat-data` into the CycloneDX file of an image. Task 1
  repairs the name for the malicious-package match, but Trivy itself also looks up CVEs by that wrong name. The
  probe should write the full name, as it already does for Composer.
- The server assumes the Linux default ephemeral range. The probe can read the real one.

**Files:**
- Modify: `probe/imagelibs.py:201-209` (`parse_npm`), `collector/sentinel-audit.py` (new function + the audit dict
  near :1477), `probe/probe.py:62` (`PROBE_VERSION`), `probe/CHANGELOG.md`
- Rebuild: `probe/sentinel-probe.py` with `python3 probe/build.py`
- Test: `tests/test_probe_image_libs.py`, `tests/test_probe_120_fixes.py`

**Interfaces:**
- Produces: CycloneDX component `{"name": "@babel/compat-data", "purl": "pkg:npm/%40babel/compat-data@7.29.7"}`;
  `audit.json` key `ephemeral: [low, high]` (absent when the file cannot be read).
- Consumed by: Task 1 (`_name` returns a name that already starts with `@` unchanged), Task 5 (`_ephemeral`).

- [ ] **Step 1: Write the failing tests**

In `tests/test_probe_image_libs.py`, next to the existing npm test (near line 235, it asserts the purl), add an
assertion on the same parsed component:

```python
    assert comp["name"] == "@babel/core" and comp["purl"] == "pkg:npm/%40babel/core@7.24.0"
```

(use the scoped package and the variable names of that test; if it has no scoped package, add one to its input).

In `tests/test_probe_120_fixes.py`, next to the `parse_ss` tests, using the same way that file loads the collector
module (call it `audit_mod` here):

```python
def test_ephemeral_range_is_read(tmp_path):
    f = tmp_path / "ip_local_port_range"
    f.write_text("32768\t60999\n")
    assert audit_mod.ephemeral_range(str(f)) == [32768, 60999]
    f.write_text("garbage\n")
    assert audit_mod.ephemeral_range(str(f)) is None
    assert audit_mod.ephemeral_range(str(tmp_path / "missing")) is None
```

- [ ] **Step 2: Run them, they must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_probe_image_libs.py tests/test_probe_120_fixes.py`
Expected: 2 failed.

- [ ] **Step 3: Implement** (Python 3.5 syntax in both files)

`probe/imagelibs.py`, `parse_npm`: keep the full name before the split and put it back on the component:

```python
    full, ns = name, None
    if name.startswith("@") and "/" in name:
        ns, name = name.split("/", 1)
    c = _component("npm", name, version, ns, stats)
    if c and ns:
        c["name"] = full                 # like composer: the scope is part of the name ("@babel/core" is not "core")
    return [c] if c else []
```

`collector/sentinel-audit.py`, next to `listeners()`:

```python
def ephemeral_range(path="/proc/sys/net/ipv4/ip_local_port_range"):
    """[low, high] of the ports the kernel hands to outgoing sockets, or None."""
    try:
        with open(path) as f:
            lo, hi = f.read().split()[:2]
        return [int(lo), int(hi)]
    except (OSError, ValueError):
        return None
```

and in the dict that becomes `audit.json` (near :1477, where `"listeners": listeners()` is), add
`"ephemeral": ephemeral_range(),`. Then:

```bash
python3 probe/build.py
git diff --stat probe/sentinel-probe.py     # the built file must contain both changes
```

- [ ] **Step 4: Version and changelog**

`probe/probe.py:62`: `PROBE_VERSION = "1.9.0"`. New first section in `probe/CHANGELOG.md`:

```markdown
## 1.9.0

- Libraries inside images: a scoped npm package keeps its full name (`@babel/core`, not `core`). The short name
  made the server match it against another package with the same last part.
- The audit sends the kernel's range of ephemeral ports, so the server can tell a short-lived UDP socket from a
  new service.
```

- [ ] **Step 5: Full suite, commit, prepare the release**

```bash
python -m pytest -q -x -p no:cacheprovider
git add probe/ collector/ tests/
git commit -m "feat(probe): 1.9.0 - scoped npm names in image libraries, ephemeral port range"
python3 tools/probe_release.py prepare 1.9.0
```

`prepare` runs the tests, writes the manifest and makes its own commit. **Stop here.** Signing
(`python3 tools/probe_release.py sign 1.9.0`) needs Alix's key and passphrase: tell him the release is prepared
and waits for his signature. Do not look for the key.

---

## After the last task

- [ ] Run the whole suite once more and read `git log --oneline` : eight commits plus the release commit.
- [ ] Report to Alix, in this order: what changed (the severity table at the top, one line each), what he has to do
  (sign probe 1.9.0, deploy), and the checks below.

**Checks on production after the deploy** (read-only, Alix or an agent he allows; see `docs/runbooks/`):

```sql
-- 1. false malicious-package findings resolved after the next import of each server
SELECT COUNT(*) FROM v_findings WHERE status = 'malicious package';
-- 2. the Mage-OS matches are P3, the elmwood ones P1
SELECT server_id, installed, priority, status FROM v_findings_due WHERE vuln_id = 'CVE-2025-54236';
-- 3. events of the last 24 h by kind and severity: no agent_scan from 104.x / 162.158.x / 172.6x-7x,
--    at most one container_restarting per container, root_login from the VPN is low
SELECT kind, severity, COUNT(*) FROM events WHERE ts > datetime('now', '-1 day') GROUP BY 1, 2 ORDER BY 3 DESC;
```

**Not in this plan** (decided, with the reason):

- A table "this CVE is mitigated by that Composer package". The juniper case was a wrong match, not an ignored
  mitigation, and `redwood/module-disable-custom-option-file-upload` is not installed there. When a real mitigation
  exists, "Accept risk" on the CVE page already records it with a reason and an expiry date.
- Process id and systemd unit per listener, and the upload of nginx `set_real_ip_from`: nothing reads them yet.
- "Two nightly runs in a row" before an exposure event: the three fixes of Task 4 remove the noise that was measured.
- The server side of the same problems (nginx `real_ip` on elmwood, the restart policy of `unopim-unopim-q-1`, the
  Cloudflare minimum TLS version, `PermitRootLogin`): a checklist for Alix in section 3.1 of the audit. Sentinel
  must not need them to be quiet, and an agent must not change servers.
