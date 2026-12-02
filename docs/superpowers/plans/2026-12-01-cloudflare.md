# Cloudflare integration — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Connect Sentinel to Cloudflare *accounts* (not servers): daily zone posture (DNS, settings, certificates,
Security Insights, audit log) as exposure findings and timeline events, 15-minute edge security events on the site
and IP pages and in the "attacked now" escalation, Cloudflare notification webhooks, and an approval-gated "block IP
at Cloudflare" action.

**Architecture:** Five new modules around one HTTP seam. `sentinel/secretbox.py` encrypts tokens at rest (stdlib).
`sentinel/cfapi.py` is the only code that talks to `api.cloudflare.com` (httpx, injectable `transport`).
`sentinel/cloudflare.py` owns connections, the zone→site map and the daily round; `sentinel/cfedge.py` the 15-minute
event poll and the read models (site card, IP lines, CVE hits); `sentinel/cfhooks.py` the webhook intake;
`sentinel/cfblock.py` the edge block proposals and their execution. Web glue lives in `sentinel/routes/cfadmin.py`.
The watcher (`sentinel/watch.py`) starts the two rounds and runs queued blocks.

**Tech stack:** Python 3.13, FastAPI, Jinja2, SQLite, httpx 0.28 (already a dependency). No new dependency.

**Spec:** `docs/superpowers/specs/2026-12-01-cloudflare-design.md` (requirements R1–R18). Research:
`docs/ideas/research/cloudflare-api.md`.

## Consumes / produces

| Consumes (existing) | Where |
|---|---|
| `exposure.sync`, `exposure.tls_info`, `exposure.LIMITER`, `exposure.public_ip`, `exposure.PAGE`, `exposure.WHAT` | `sentinel/exposure.py` |
| `ctwatch.targets(conn)` → `[(server_id, site)]` (enabled, not paused/archived) | `sentinel/ctwatch.py:166` |
| `routes.exposure.allowed_sites(conn, user, srv)` (None = all) | `sentinel/routes/exposure.py:33` |
| `actions._network`, `actions.protected`, `actions.BAN_HOURS`; `auth.step_up`, `auth.STEP_UP_TEXT` | `sentinel/actions.py`, `sentinel/auth.py` |
| `cshub.refresh_attacks` → `cve_attacks` → `v_findings_all.attacked` → `escalate.run` | `sentinel/cshub.py:96` |
| `agentscan.exploit_of(target)` → `(cve, label)` | `sentinel/agentscan.py:151` |
| `hostaudit.add_event`, `hostaudit.vhost_scope`, `db.audit`, `db.kv_get/kv_set`, `db.now` | |

| Produces | Used by |
|---|---|
| `secretbox.seal/unseal/ready/hint` | `cloudflare.py`, `cfblock.py` |
| `cfapi.Client`, `cfapi.CfError`, `cfapi.verify` | all `cf*` modules |
| `cloudflare.zone_for(conn, server_id, site)`, `cloudflare.conns_for(conn, user)` | `cfedge`, `cfblock`, routes |
| `cfedge.site_card(conn, server_id, site)`, `cfedge.ip_lines(conn, user, ip)`, `cfedge.cve_hits(conn, since)` | site page, IP page, MCP, `cshub` |
| tables `cf_conns cf_zones cf_sites cf_certs cf_insights cf_events cf_counts cf_hooks cf_blocks` | |

## Global Constraints (every task)

- No new dependency. Outbound HTTP only through `sentinel/cfapi.py` (Cloudflare API) or `exposure.tls_info` (the
  origin probe). Every function that reaches the network takes `transport=` (or `tls=`) so tests inject fakes. No
  test touches the network (`tests/conftest.py` makes it fail); tests use `tests/cf_fake.py` (Task 3).
- A token (read or write), a webhook secret or a decrypted value never appears in: an audit row, an event, a log
  line, an exception text shown to a user, a page after the POST that received it, an MCP answer. Tests grep for
  them (`TOKEN`, `WRITE`, `SECRET` constants of `tests/cf_fake.py`).
- Shared files (`sentinel/db.py`, `sentinel/web.py`, `sentinel/watch.py`, `sentinel/menu.py`, `sentinel/auth.py`,
  `sentinel/config.py`, `sentinel/exposure.py`, `sentinel/cshub.py`, `sentinel/ai.py`, `sentinel/mcptools.py`,
  `sentinel/routes/site.py`, `sentinel/escalate.py`, `tests/conftest.py`, `tests/test_mcp_sweep.py`,
  `docs/runbooks/mcp-agent.md`, `README.md`): **add lines only**, never reformat or move existing ones. The three
  exceptions are quoted in their tasks: the manager menu line (Task 5), the escalation reason text (Task 12) and the
  tool count in the MCP runbook (Task 16).
- Tables: `CREATE TABLE IF NOT EXISTS`, no FK, UTC ISO timestamps (`db.now()`), no `ALTER` except through
  `db._add_column`.
- Every POST: `h.check_csrf(request, csrf)` then exactly one `db.audit(...)` for a state change. Token and block
  approval POSTs need a fresh authenticator code through `auth.step_up`.
- Templates: no inline `<script>`, `style=`, `on*=` (`tests/test_style.py`); icons only from
  `sentinel/static/v2/icons.svg` (`globe`, `shield`, `ban`, `cert`, `lock`, `bell`, `key`, `trash`, `refresh`
  exist); pages work without JavaScript. English, short, the tone of `admin_teams.html`.
- Feature switch `settings.cloudflare` (`SENTINEL_CLOUDFLARE`, default on; tests default off). With the switch off,
  nothing runs in the watcher; the pages stay (empty state).
- Test command per task (the full suite once at the end of each task is not required; Task 18 runs it):
  `.venv/bin/python -m pytest tests/test_cf_<x>.py -q -x --no-header -p no:cacheprovider > /tmp/t.log 2>&1; tail -n 15 /tmp/t.log`
- Full suite (Task 18, and before any commit that touches a shared file):
  `.venv/bin/python -m pytest -q -p no:cacheprovider -n 8 --dist worksteal > /tmp/full.log 2>&1; tail -n 20 /tmp/full.log`
  (about 5 minutes). Expected: `N passed` and no `failed`/`error`.
- One commit per task, message given in the task, `git add` only the files listed.
- Line numbers are hints taken on `6bf7f52`; anchor on the quoted line. Adapt helper calls if a name moved; never
  weaken an assertion.

## Review focus

1. **Token never leaks** — `tests/test_cf_admin.py::test_tokens_never_shown_logged_or_audited` and
   `tests/test_cf_api.py::test_error_text_never_holds_the_token`.
2. **Scoping** — `tests/test_cf_scope.py::test_viewer_sees_cloudflare_only_for_his_sites` (site card, IP lines,
   MCP tool, admin page 403) and `tests/test_mcp_sweep.py` (new tool joins the sweep).
3. **Webhook is secret-authenticated and bounded** — `tests/test_cf_hooks.py::test_rejects_bad_secret_big_body_and_bad_json`.
4. **Edge block goes through the same gates as the server block** — `tests/test_cf_block.py::test_protected_and_wide_nets_refused`,
   `::test_approval_needs_fresh_code_and_a_manager_of_every_mapped_server`.
5. **Cloudflare findings survive the nightly exposure run** — `tests/test_cf_daily.py::test_nightly_exposure_run_keeps_cf_findings`.

## Task list

1. Secret box, settings, AI redaction
2. Schema
3. Cloudflare API client and the fake
4. Connections and the zone→site map
5. Admin pages and menu
6. Daily round: DNS, settings, certificates → findings
7. Daily round: Security Insights, audit log, token expiry
8. Origin bypass probe
9. Daily scheduling, watcher hook, retention
10. Edge events poll (GraphQL)
11. Site card and IP page lines
12. Attacked now (CVE paths hit at the edge)
13. Webhooks
14. Edge block: model and execution
15. Edge block: pages
16. MCP tool `list_cloudflare`
17. Runbook, README, retention note
18. Full suite, crawl, final review
MANUAL (Alix, not for implementers)

## What the design says and what the source has

- There is **no encryption-at-rest mechanism** today: TOTP secrets and Teams links are stored plain, API keys are
  env vars. Task 1 adds one (stdlib only); its key is an env var so a copy of the database alone reveals nothing.
- The "attacked right now" mechanism is `cve_attacks`, rebuilt wholesale by `cshub.refresh_attacks` every watch
  turn from CrowdSec alerts of 7 days. Task 12 adds Cloudflare hits to the same `want` dict, so `escalate.run` and
  `v_findings_all.attacked` need no change.
- Path → CVE knowledge exists only as `agentscan.EXPLOITS` (regexes over request targets). Edge events are tagged at
  ingest with `agentscan.exploit_of(path)`; a hit counts only when that CVE is a finding of the server (the view does
  the join).
- `exposure.sync` resolves every open finding of a *checked* site that was not found again. The nightly exposure run
  would therefore close Cloudflare findings: Task 6 adds a two-line skip for `cf-` keys there and a refusal in
  `exposure.recheck`.
- `sentinel sync` runs no web feed (CT and exposure are watch-only); the Cloudflare rounds follow that.
- Real client IP (brief item 9) is already handled (`deploy/nginx-proxy-realip-cloudflare.conf`,
  `agentscan.real_ip_notice`); Task 17 documents it in the runbook — no code.

---

## Task 1: Secret box, settings, AI redaction

**Files:**
- Create: `sentinel/secretbox.py`, `tests/test_cf_secretbox.py`
- Modify (add lines): `sentinel/config.py` (after line 85 `ct: bool = ...`), `tests/conftest.py` (after line 14),
  `sentinel/ai.py` (inside `SECRETS`, after line 104)

**Interfaces:**
- `secretbox.seal(master: str, plain: str) -> str`, `secretbox.unseal(master: str, sealed: str) -> str`,
  `secretbox.ready(master: str) -> bool`, `secretbox.hint(token: str) -> str`, `secretbox.SecretError`.
- `Settings.secrets_key: str` (`SENTINEL_SECRETS_KEY`, `repr=False`), `Settings.cloudflare: bool`.

- [ ] **Step 1: failing test** — `tests/test_cf_secretbox.py`:

```python
"""Cloudflare plan Task 1: secrets at rest, the settings, the AI redaction of Cloudflare token shapes."""
import pytest

from sentinel import ai, secretbox
from sentinel.config import Settings

KEY = "k" * 64
TOKEN = "cfat_" + "R" * 40


def test_round_trip_and_fresh_nonce():
    a, b = secretbox.seal(KEY, TOKEN), secretbox.seal(KEY, TOKEN)
    assert a.startswith("v1:") and a != b and TOKEN not in a
    assert secretbox.unseal(KEY, a) == secretbox.unseal(KEY, b) == TOKEN
    assert secretbox.unseal(KEY, secretbox.seal(KEY, "ăîș")) == "ăîș"


@pytest.mark.parametrize("mangle", [
    lambda s: s[:-2] + ("A" if s[-2] != "A" else "B") + s[-1],     # changed tag
    lambda s: s[:10] + ("A" if s[10] != "A" else "B") + s[11:],    # changed nonce/ciphertext
    lambda s: "v2:" + s[3:], lambda s: "v1:%%%", lambda s: "v1:" + "A" * 8])
def test_tampered_values_refused(mangle):
    with pytest.raises(secretbox.SecretError):
        secretbox.unseal(KEY, mangle(secretbox.seal(KEY, TOKEN)))


def test_wrong_or_missing_key():
    s = secretbox.seal(KEY, TOKEN)
    with pytest.raises(secretbox.SecretError, match="cannot decrypt"):
        secretbox.unseal("x" * 64, s)
    for bad in ("", "short"):
        assert not secretbox.ready(bad)
        with pytest.raises(secretbox.SecretError, match="SENTINEL_SECRETS_KEY"):
            secretbox.seal(bad, TOKEN)
    assert secretbox.ready(KEY)


def test_hint_shows_kind_and_last_four_only():
    assert secretbox.hint(TOKEN) == "cfat_…RRRR"
    assert secretbox.hint("x" * 40 + "abcd") == "…abcd"
    assert secretbox.hint("short") == "…"


def test_settings_and_repr(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_SECRETS_KEY", KEY)
    s = Settings(db_path=tmp_path / "w.db", secret_key="k" * 40)
    assert s.secrets_key == KEY and KEY not in repr(s)
    assert s.cloudflare is False                     # tests/conftest.py: off unless a test asks
    monkeypatch.setenv("SENTINEL_CLOUDFLARE", "on")
    assert Settings(db_path=tmp_path / "w.db", secret_key="k" * 40).cloudflare is True


def test_ai_redacts_cloudflare_tokens():
    out = ai.redact(f"token {TOKEN} and cfut_{'u' * 40}") if hasattr(ai, "redact") else None
    text = out if out is not None else _apply(f"token {TOKEN} and cfut_{'u' * 40}")
    assert TOKEN not in text and "cfut_uuuu" not in text and "[cloudflare token redacted]" in text


def _apply(text):
    for rx, repl in ai.SECRETS:
        text = rx.sub(repl, text)
    return text
```

(If `sentinel/ai.py` exposes the function that applies `SECRETS` under another name, call it instead of `_apply`;
keep the assertions.)

- [ ] **Step 2: run, expect failure** (`ModuleNotFoundError: sentinel.secretbox`).

- [ ] **Step 3: implement** — `sentinel/secretbox.py`:

```python
"""Secrets Sentinel must use again later (Cloudflare tokens), stored encrypted with a key that is not in the
database: SENTINEL_SECRETS_KEY (env, at least 32 characters). Standard library only: HMAC-SHA256 in counter mode as
key stream, then HMAC-SHA256 over nonce and ciphertext (encrypt-then-MAC). Stored form:
"v1:" + urlsafe base64(nonce 16 bytes | ciphertext | tag 32 bytes). Losing the key loses the tokens, nothing else."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets

PREFIX = "v1:"
MIN_KEY = 32
NONCE, TAG = 16, 32


class SecretError(Exception):
    """No usable key, or a value that was changed, is not ours or was sealed with another key."""


def ready(master: str | None) -> bool:
    return len(master or "") >= MIN_KEY


def _keys(master: str | None) -> tuple[bytes, bytes]:
    if not ready(master):
        raise SecretError("SENTINEL_SECRETS_KEY is not set (at least 32 characters)")
    root = hashlib.sha256(master.encode()).digest()
    return (hmac.new(root, b"sentinel secretbox enc", hashlib.sha256).digest(),
            hmac.new(root, b"sentinel secretbox mac", hashlib.sha256).digest())


def _stream(key: bytes, nonce: bytes, n: int) -> bytes:
    out = bytearray()
    block = 0
    while len(out) < n:
        out += hmac.new(key, nonce + block.to_bytes(8, "big"), hashlib.sha256).digest()
        block += 1
    return bytes(out[:n])


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream))


def seal(master: str | None, plain: str) -> str:
    enc, mac = _keys(master)
    nonce = secrets.token_bytes(NONCE)
    data = plain.encode()
    ct = _xor(data, _stream(enc, nonce, len(data)))
    tag = hmac.new(mac, nonce + ct, hashlib.sha256).digest()
    return PREFIX + base64.urlsafe_b64encode(nonce + ct + tag).decode()


def unseal(master: str | None, sealed: str) -> str:
    enc, mac = _keys(master)
    if not (sealed or "").startswith(PREFIX):
        raise SecretError("not a sealed value")
    try:
        raw = base64.urlsafe_b64decode(sealed[len(PREFIX):].encode())
    except (ValueError, binascii.Error):
        raise SecretError("not a sealed value") from None
    if len(raw) < NONCE + TAG:
        raise SecretError("not a sealed value")
    nonce, ct, tag = raw[:NONCE], raw[NONCE:-TAG], raw[-TAG:]
    if not hmac.compare_digest(tag, hmac.new(mac, nonce + ct, hashlib.sha256).digest()):
        raise SecretError("cannot decrypt: wrong SENTINEL_SECRETS_KEY or a changed value")
    return _xor(ct, _stream(enc, nonce, len(ct))).decode()


def hint(token: str) -> str:
    """What a page shows of a token: its Cloudflare kind and its last 4 characters."""
    t = (token or "").strip()
    if len(t) < 12:
        return "…"
    kind = t[:5] if t[:5] in ("cfat_", "cfut_") else ""
    return f"{kind}…{t[-4:]}"
```

`sentinel/config.py`, after line 85 (`ct: bool = ...`), add:

```python
    # Cloudflare plan: tokens are sealed with this key (sentinel/secretbox.py); never stored in the database
    secrets_key: str = field(default_factory=lambda: _env("SENTINEL_SECRETS_KEY"), repr=False)
    cloudflare: bool = field(default_factory=lambda: _env("SENTINEL_CLOUDFLARE", "on").lower() != "off")
```

`tests/conftest.py`, after line 14 (`os.environ.setdefault("SENTINEL_CT", "off")`), add:

```python
os.environ.setdefault("SENTINEL_CLOUDFLARE", "off")     # Cloudflare plan: tests pass cloudflare=True themselves
```

`sentinel/ai.py`, inside `SECRETS` after the AWS line (104), add:

```python
    (re.compile(r"\bcf[au]t_[A-Za-z0-9_-]{16,}"), "[cloudflare token redacted]"),   # Cloudflare plan
```

Also add `SENTINEL_SECRETS_KEY` and `SENTINEL_CLOUDFLARE` wherever `SENTINEL_CT` is documented (grep
`SENTINEL_CT` in `README.md` and `deploy/`; add one line each next to it; the key line says "generate with
`python -c 'import secrets; print(secrets.token_hex(32))'`; keep a copy in the password manager").

- [ ] **Step 4: run** — `tests/test_cf_secretbox.py` passes; also run `tests/test_ai_foundation.py`.
- [ ] **Step 5: commit** — `git add sentinel/secretbox.py sentinel/config.py sentinel/ai.py tests/conftest.py tests/test_cf_secretbox.py README.md deploy/`
  `git commit -m "feat(cloudflare): secret box for tokens at rest, settings, AI redaction"`

---

## Task 2: Schema

**Files:** Modify (add lines) `sentinel/db.py` (append at end; call in `_setup` after `migrate_jobs(conn)`, line ~623).
Create `tests/test_cf_schema.py`.

- [ ] **Step 1: failing test** — `tests/test_cf_schema.py`:

```python
"""Cloudflare plan Task 2: the tables (spec §3)."""
from sentinel import db
from tests.roles_fixture import make_roles_db

COLS = {
    "cf_conns": {"id", "name", "account_id", "token_enc", "token_hint", "token_expires", "write_enc", "write_hint",
                 "write_expires", "hook_id", "hook_hash", "list_id", "created_by", "created_at", "enabled",
                 "last_ok", "last_error", "expiry_warned"},
    "cf_zones": {"zone_id", "conn_id", "name", "status", "plan", "groups", "settings", "rule_state", "seen_at"},
    "cf_sites": {"zone_id", "server_id", "site", "proxied", "origin"},
    "cf_certs": {"zone_id", "pack_id", "status", "hosts", "expires", "seen_at"},
    "cf_insights": {"conn_id", "issue_id", "zone_id", "subject", "issue_type", "severity", "text", "first_seen",
                    "last_seen", "resolved_at"},
    "cf_events": {"id", "zone_id", "server_id", "site", "ts", "action", "source", "ip", "country", "path", "cve",
                  "ray", "weight"},
    "cf_counts": {"zone_id", "server_id", "site", "hour", "action", "source", "country", "n", "exact"},
    "cf_hooks": {"id", "conn_id", "received_at", "alert_type", "alert_event", "correlation", "name", "text", "zone",
                 "target", "mapped"},
    "cf_blocks": {"id", "conn_id", "kind", "net", "hours", "reason", "status", "proposed_by", "proposed_at",
                  "decided_by", "decided_at", "done_at", "expires_at", "item_id", "result"},
}


def test_tables_and_columns(tmp_path):
    s, c = make_roles_db(tmp_path)
    for table, cols in COLS.items():
        assert {r[1] for r in c.execute(f"PRAGMA table_info({table})")} == cols, table
    db.migrate_cloudflare(c)                          # idempotent
    c.execute("INSERT INTO cf_hooks(conn_id, received_at, correlation, alert_event) VALUES(1, 'x', 'c1', 'START')")
    c.execute("INSERT OR IGNORE INTO cf_hooks(conn_id, received_at, correlation, alert_event)"
              " VALUES(1, 'y', 'c1', 'START')")
    c.execute("INSERT INTO cf_hooks(conn_id, received_at, correlation, alert_event) VALUES(1, 'z', '', 'START')")
    c.execute("INSERT INTO cf_hooks(conn_id, received_at, correlation, alert_event) VALUES(1, 'w', '', 'START')")
    assert c.execute("SELECT COUNT(*) FROM cf_hooks").fetchone()[0] == 3
```

- [ ] **Step 2: run, expect failure** (`no such table` / `AttributeError: migrate_cloudflare`).

- [ ] **Step 3: implement** — append to `sentinel/db.py` the SQL block of spec §3 verbatim as `CF_TABLES = """..."""`
  and:

```python
def migrate_cloudflare(conn: sqlite3.Connection) -> None:
    """Cloudflare plan: accounts, zones, the zone→site map, findings' inputs, edge events, webhooks, edge blocks."""
    conn.executescript(CF_TABLES)
    conn.commit()
```

and in `_setup`, after `migrate_jobs(conn)`, add `    migrate_cloudflare(conn)          # Cloudflare plan`.

- [ ] **Step 4: run** — passes. Run `tests/test_db*.py` too (schema tests).
- [ ] **Step 5: commit** — `git add sentinel/db.py tests/test_cf_schema.py` ·
  `git commit -m "feat(cloudflare): tables for accounts, zones, edge events, webhooks and blocks"`

---

## Task 3: Cloudflare API client and the fake

**Files:** Create `sentinel/cfapi.py`, `tests/cf_fake.py`, `tests/test_cf_api.py`.

**Interfaces:**
- `cfapi.Client(token, transport=None, sleep=time.sleep)`; `.call(method, path, params=None, body=None) -> dict`,
  `.get(path, params=None) -> dict`, `.pages(path, params=None, per_page=50) -> list`,
  `.graphql(query, variables) -> dict`; `cfapi.CfError(status, text)`; `cfapi.verify(client, account_id) -> dict`;
  `cfapi.ID` (regex for 32-hex IDs); `cfapi.check_id(value) -> str` raises `CfError(0, "bad id")`.

- [ ] **Step 1: the fake** — `tests/cf_fake.py`:

```python
"""A fake Cloudflare API (httpx.MockTransport) for the Cloudflare plan tests. Routes are (method, path regex) →
answer (dict, (status, dict) or callable(request, body)); later routes win. Every request is kept in .calls as
(method, path, params, json body, Authorization header)."""
import json
import re

import httpx

ACC = "a" * 32
Z1, Z2 = "1" * 32, "2" * 32
TOKEN = "cfat_" + "R" * 40            # the read token
WRITE = "cfat_" + "W" * 40            # the write token
KEY = "k" * 64                         # SENTINEL_SECRETS_KEY of the tests


def ok(result, pages: int = 1):
    return {"success": True, "errors": [], "messages": [], "result": result,
            "result_info": {"page": 1, "total_pages": pages}}


def err(code: int, message: str):
    return {"success": False, "errors": [{"code": code, "message": message}], "messages": [], "result": None}


class FakeCF:
    def __init__(self):
        self.routes: list = []
        self.calls: list = []

    def on(self, method: str, pattern: str, answer, status: int = 200) -> "FakeCF":
        self.routes.insert(0, (method, re.compile(pattern + r"$"), answer, status))
        return self

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/client/v4")
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, path, dict(request.url.params), body,
                           request.headers.get("authorization", "")))
        for method, rx, answer, status in self.routes:
            if method == request.method and rx.match(path):
                a = answer(request, body) if callable(answer) else answer
                if isinstance(a, tuple):
                    status, a = a
                return httpx.Response(status, json=a)
        return httpx.Response(404, json=err(7003, "No route for that URI"))

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def paths(self, method: str = "GET") -> list[str]:
        return [c[1] for c in self.calls if c[0] == method]


ZONES = [{"id": Z1, "name": "example.com", "status": "active", "paused": False,
          "plan": {"name": "Free Website", "legacy_id": "free"}},
         {"id": Z2, "name": "other.org", "status": "active", "paused": False,
          "plan": {"name": "Pro Website", "legacy_id": "pro"}}]
DNS1 = [{"id": "r1", "name": "alpha.example.com", "type": "A", "content": "203.0.113.10", "proxied": True},
        {"id": "r2", "name": "beta.example.com", "type": "CNAME", "content": "alpha.example.com", "proxied": True},
        {"id": "r3", "name": "host.example.com", "type": "A", "content": "203.0.113.10", "proxied": False},
        {"id": "r4", "name": "mail.example.com", "type": "A", "content": "203.0.113.10", "proxied": False},
        {"id": "r5", "name": "gamma.example.com", "type": "A", "content": "198.51.100.7", "proxied": True}]
SETTINGS_GOOD = {"ssl": "strict", "min_tls_version": "1.2", "always_use_https": "on",
                 "security_header": {"strict_transport_security": {"enabled": True, "max_age": 31536000}},
                 "security_level": "medium"}


def standard(plan_groups: bool = False, settings: dict | None = None) -> FakeCF:
    """Account ACC with example.com (Z1, Free) and other.org (Z2, Pro); read token valid until 2027-06-19."""
    f = FakeCF()
    f.on("GET", f"/accounts/{ACC}/tokens/verify",
         ok({"id": "t1", "status": "active", "expires_on": "2027-06-19T00:00:00Z"}))
    f.on("GET", "/zones", ok(ZONES))
    f.on("GET", f"/zones/{Z1}/dns_records", ok(DNS1))
    f.on("GET", f"/zones/{Z2}/dns_records", ok([]))
    for z in (Z1, Z2):
        for k, v in (settings or SETTINGS_GOOD).items():
            f.on("GET", f"/zones/{z}/settings/{k}", ok({"id": k, "value": v, "editable": True}))
        f.on("GET", f"/zones/{z}/ssl/certificate_packs", ok([
            {"id": f"p{z[0]}", "status": "active", "hosts": ["example.com", "*.example.com"],
             "certificates": [{"expires_on": "2027-02-01T00:00:00Z"}]}]))
    f.on("GET", f"/accounts/{ACC}/security-center/insights", ok({"count": 0, "issues": []}))
    f.on("GET", f"/accounts/{ACC}/logs/audit", ok([]))
    f.on("POST", "/graphql", lambda req, body: {"data": {"viewer": {"zones": [
        {"settings": {"firewallEventsAdaptiveGroups": {"enabled": plan_groups}},
         "firewallEventsAdaptive": [], "firewallEventsAdaptiveGroups": []}]}}, "errors": None})
    return f
```

- [ ] **Step 2: failing tests** — `tests/test_cf_api.py`:

```python
"""Cloudflare plan Task 3: the API client (sentinel/cfapi.py)."""
import httpx
import pytest

from sentinel import cfapi
from tests.cf_fake import ACC, TOKEN, FakeCF, err, ok, standard


def client(fake):
    return cfapi.Client(TOKEN, transport=fake.transport)


def test_bearer_header_base_and_pages():
    f = FakeCF()
    pages = {"1": ok([{"id": 1}], pages=2), "2": ok([{"id": 2}], pages=2)}
    f.on("GET", "/zones", lambda req, body: pages[req.url.params["page"]])
    assert [z["id"] for z in client(f).pages("/zones", {"account.id": ACC})] == [1, 2]
    assert all(c[4] == f"Bearer {TOKEN}" for c in f.calls)
    assert f.calls[0][2] == {"account.id": ACC, "per_page": "50", "page": "1"}


def test_pages_stop_at_the_cap(monkeypatch):
    f = FakeCF().on("GET", "/zones", ok([{"id": 1}], pages=999))
    monkeypatch.setattr(cfapi, "MAX_PAGES", 3)
    assert len(client(f).pages("/zones")) == 3


def test_errors_become_cferror_without_the_token():
    f = FakeCF().on("GET", "/zones", (403, err(9109, f"Invalid access token {TOKEN}")))
    with pytest.raises(cfapi.CfError) as e:
        client(f).get("/zones")
    assert e.value.status == 403 and "9109" in str(e.value) and TOKEN not in str(e.value)


def test_error_text_never_holds_the_token():
    def boom(req, body):
        raise httpx.ConnectError(f"failed {TOKEN}")
    f = FakeCF().on("GET", "/zones", boom)
    with pytest.raises(cfapi.CfError) as e:
        client(f).get("/zones")
    assert TOKEN not in str(e.value) and "ConnectError" in str(e.value)
    assert TOKEN not in repr(client(f)) and TOKEN not in str(vars(client(f)).get("token", ""))


def test_no_redirect_and_body_cap(monkeypatch):
    f = FakeCF().on("GET", "/zones", (302, {"success": True}))
    with pytest.raises(cfapi.CfError):
        client(f).get("/zones")
    monkeypatch.setattr(cfapi, "MAX_BODY", 100)
    f = FakeCF().on("GET", "/zones", ok(["x" * 500]))
    with pytest.raises(cfapi.CfError, match="too big"):
        client(f).get("/zones")


def test_graphql_errors_raise():
    f = FakeCF().on("POST", "/graphql", {"data": None, "errors": [{"message": "does not have access to the path"}]})
    with pytest.raises(cfapi.CfError, match="does not have access"):
        client(f).graphql("{ viewer { zones { x } } }", {})


def test_verify_account_token_then_user_fallback():
    f = standard()
    assert cfapi.verify(client(f), ACC)["status"] == "active"
    g = FakeCF().on("GET", f"/accounts/{ACC}/tokens/verify", (404, err(7003, "no")))
    g.on("GET", "/user/tokens/verify", ok({"id": "u", "status": "active", "expires_on": None}))
    assert cfapi.verify(client(g), ACC)["id"] == "u"


def test_ids_are_checked_before_they_reach_a_path():
    assert cfapi.check_id(ACC) == ACC
    for bad in ("../zones", "A" * 32, "a" * 31, "a" * 32 + "/x"):
        with pytest.raises(cfapi.CfError):
            cfapi.check_id(bad)
```

- [ ] **Step 3: run, expect failure.**

- [ ] **Step 4: implement** — `sentinel/cfapi.py`:

```python
"""The only code that talks to the Cloudflare API (Cloudflare plan). One request at a time per process, GAP seconds
apart (REST allows 1,200 / 5 min per token, GraphQL 300 / 5 min); no redirects; answers capped at MAX_BODY; the
token stays inside the Client and is scrubbed from every error text."""
from __future__ import annotations

import json
import re
import threading
import time

import httpx

BASE = "https://api.cloudflare.com/client/v4"
UA = "Sentinel security monitor (Redwood)"
TIMEOUT, MAX_BODY, GAP, MAX_PAGES = 20.0, 5_000_000, 0.3, 20
ID = re.compile(r"^[0-9a-f]{32}$")
_lock = threading.Lock()
_last = [0.0]


class CfError(Exception):
    def __init__(self, status: int, text: str):
        self.status = status
        super().__init__(text[:300])


def check_id(value: str) -> str:
    if not ID.match(value or ""):
        raise CfError(0, "bad id")
    return value


def _errors(data) -> str:
    errs = data.get("errors") if isinstance(data, dict) else None
    if not errs:
        return ""
    return "; ".join(f"{e.get('code', '')}: {e.get('message', '')}".strip(": ") for e in errs[:3]
                     if isinstance(e, dict))


class Client:
    def __init__(self, token: str, transport: httpx.BaseTransport | None = None, sleep=time.sleep):
        self.__token = token                     # name-mangled: not in vars()["token"], never in repr
        self.transport, self.sleep = transport, sleep

    def __repr__(self) -> str:
        return "<cfapi.Client>"

    def _scrub(self, text: str) -> str:
        return text.replace(self.__token, "[token]") if self.__token else text

    def _wait(self) -> None:
        if self.transport is not None:          # tests: no pause
            return
        with _lock:
            left = GAP - (time.monotonic() - _last[0])
            if left > 0:
                self.sleep(left)
            _last[0] = time.monotonic()

    def call(self, method: str, path: str, params: dict | None = None, body: dict | None = None) -> dict:
        self._wait()
        try:
            with httpx.Client(base_url=BASE, timeout=TIMEOUT, follow_redirects=False, transport=self.transport,
                              headers={"Authorization": f"Bearer {self.__token}", "User-Agent": UA}) as c:
                with c.stream(method, path, params=params, json=body) as r:
                    raw = b""
                    for chunk in r.iter_bytes():
                        raw += chunk
                        if len(raw) > MAX_BODY:
                            raise CfError(r.status_code, "answer too big")
                    status = r.status_code
        except httpx.HTTPError as e:
            raise CfError(0, self._scrub(f"network: {type(e).__name__}")) from None
        if 300 <= status < 400:
            raise CfError(status, f"HTTP {status} (redirect not followed)")
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            raise CfError(status, f"HTTP {status}, not JSON") from None
        if status >= 400 or (isinstance(data, dict) and data.get("success") is False):
            raise CfError(status, self._scrub(_errors(data) or f"HTTP {status}"))
        return data if isinstance(data, dict) else {}

    def get(self, path: str, params: dict | None = None) -> dict:
        return self.call("GET", path, params=params)

    def pages(self, path: str, params: dict | None = None, per_page: int = 50) -> list:
        out: list = []
        for page in range(1, MAX_PAGES + 1):
            d = self.get(path, {**(params or {}), "per_page": per_page, "page": page})
            res = d.get("result") or []
            out += res if isinstance(res, list) else []
            if page >= int((d.get("result_info") or {}).get("total_pages") or 1):
                break
        return out

    def graphql(self, query: str, variables: dict) -> dict:
        d = self.call("POST", "/graphql", body={"query": query, "variables": variables})
        if d.get("errors"):
            raise CfError(200, self._scrub(_errors(d)))
        return d.get("data") or {}


def verify(client: Client, account_id: str) -> dict:
    """The token's {"id", "status", "expires_on"}: account tokens answer on the account path, user tokens on
    /user/tokens/verify (tried when the first says 400/401/403/404)."""
    try:
        return client.get(f"/accounts/{check_id(account_id)}/tokens/verify").get("result") or {}
    except CfError as e:
        if e.status not in (400, 401, 403, 404):
            raise
    return client.get("/user/tokens/verify").get("result") or {}
```

(Graphql `errors` entries carry `message` only; `_errors` prints them without a code. The fake's 302 answer has no
`Location`; httpx does not follow either way because `follow_redirects=False`.)

- [ ] **Step 5: run** — passes.
- [ ] **Step 6: commit** — `git add sentinel/cfapi.py tests/cf_fake.py tests/test_cf_api.py` ·
  `git commit -m "feat(cloudflare): API client with token scrubbing, paging, GraphQL, verify; fake API for tests"`

---

## Task 4: Connections and the zone→site map

**Files:** Create `sentinel/cloudflare.py`, `tests/test_cf_conns.py`.

**Interfaces:**
- `cloudflare.add(conn, settings, *, name, account_id, token, by, transport=None) -> int` (verifies, lists zones,
  maps sites, stores sealed token; raises `cloudflare.CfUserError(text)` with a user-facing text).
- `cloudflare.set_write(conn, settings, cid, token, transport=None) -> None` / `clear_write(conn, cid)`.
- `cloudflare.new_hook_secret(conn, cid) -> str` (returns the secret once; stores SHA-256).
- `cloudflare.delete(conn, cid) -> str` (name; deletes every `cf_*` row of the connection).
- `cloudflare.token(conn, settings, cid, write=False) -> str` (decrypt; raises `secretbox.SecretError`).
- `cloudflare.refresh_zones(conn, cid, client) -> int`, `cloudflare.map_sites(conn) -> int`.
- `cloudflare.zone_for(conn, server_id, site) -> sqlite3.Row | None` (cf_sites ⋈ cf_zones ⋈ cf_conns enabled).
- `cloudflare.conns_for(conn, user) -> list[Row]` (owner: all; manager: `created_by = username`).
- `cloudflare.servers_of(conn, cid) -> set[int]` (servers with a mapped site).
- `cloudflare.public_row(r) -> dict` (the columns a page may show — never `*_enc`, never `hook_hash`).

- [ ] **Step 1: failing tests** — `tests/test_cf_conns.py`:

```python
"""Cloudflare plan Task 4: connections, sealed tokens, the zone→site map across servers."""
import hashlib

import pytest

from sentinel import cloudflare, exposure, hostaudit, secretbox
from tests.cf_fake import ACC, KEY, TOKEN, WRITE, Z1, Z2, err, ok, standard
from tests.roles_fixture import make_roles_db

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
SITES2 = {"gamma.example.com": "gamma"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope",
                        lambda conn, sid=1: dict(SITES1) if sid == 1 else dict(SITES2) if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1 if srv["id"] == 1 else SITES2))
    s, c = make_roles_db(tmp_path, cloudflare=True, secrets_key=KEY)
    return s, c


def add(s, c, fake=None, **kw):
    fake = fake or standard()
    return cloudflare.add(c, s, name=kw.get("name", "Redwood"), account_id=kw.get("account_id", ACC),
                          token=kw.get("token", TOKEN), by="own", transport=fake.transport), fake


def test_add_stores_sealed_token_zones_and_map_across_servers(env):
    s, c = env
    cid, fake = add(s, c)
    r = c.execute("SELECT * FROM cf_conns WHERE id = ?", (cid,)).fetchone()
    assert TOKEN not in r["token_enc"] and secretbox.unseal(KEY, r["token_enc"]) == TOKEN
    assert r["token_hint"] == "cfat_…RRRR" and r["token_expires"] == "2027-06-19T00:00:00Z"
    assert {z["name"]: z["plan"] for z in c.execute("SELECT name, plan FROM cf_zones")} == \
        {"example.com": "free", "other.org": "pro"}
    got = {(x["server_id"], x["site"]) for x in c.execute("SELECT * FROM cf_sites")}
    assert got == {(1, "alpha.example.com"), (1, "beta.example.com"), (1, "host.example.com"),
                   (2, "gamma.example.com")}                          # one zone, two servers
    assert cloudflare.zone_for(c, 2, "gamma.example.com")["zone_id"] == Z1
    assert cloudflare.zone_for(c, 1, "nope.example.net") is None
    assert cloudflare.servers_of(c, cid) == {1, 2}


def test_longest_suffix_wins(env, monkeypatch):
    s, c = env
    fake = standard()
    zones = [*__import__("tests.cf_fake", fromlist=["ZONES"]).ZONES,
             {"id": "3" * 32, "name": "alpha.example.com", "status": "active", "plan": {"legacy_id": "free"}}]
    fake.on("GET", "/zones", ok(zones))
    add(s, c, fake)
    assert cloudflare.zone_for(c, 1, "alpha.example.com")["zone_id"] == "3" * 32
    assert cloudflare.zone_for(c, 1, "beta.example.com")["zone_id"] == Z1


@pytest.mark.parametrize("answer, text", [
    ((401, err(1000, "Invalid API Token")), "Cloudflare refused the token"),
    (ok({"id": "t", "status": "disabled"}), "The token is not active"),
])
def test_bad_token_refused_and_nothing_stored(env, answer, text):
    s, c = env
    fake = standard().on("GET", f"/accounts/{ACC}/tokens/verify", answer)
    fake.on("GET", "/user/tokens/verify", answer)
    with pytest.raises(cloudflare.CfUserError, match=text):
        add(s, c, fake)
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 0


def test_no_secrets_key_refuses(tmp_path, monkeypatch):
    s, c = make_roles_db(tmp_path, cloudflare=True, secrets_key="")
    with pytest.raises(cloudflare.CfUserError, match="SENTINEL_SECRETS_KEY"):
        cloudflare.add(c, s, name="x", account_id=ACC, token=TOKEN, by="own", transport=standard().transport)


def test_bad_input_refused(env):
    s, c = env
    for kw, text in (({"account_id": "nope"}, "account ID"), ({"name": ""}, "name"),
                     ({"token": "short"}, "token")):
        with pytest.raises(cloudflare.CfUserError, match=text):
            add(s, c, **kw)
    add(s, c)
    with pytest.raises(cloudflare.CfUserError, match="already"):
        add(s, c)


def test_write_token_hook_secret_and_delete(env):
    s, c = env
    cid, fake = add(s, c)
    cloudflare.set_write(c, s, cid, WRITE, transport=fake.transport)
    assert cloudflare.token(c, s, cid, write=True) == WRITE
    assert c.execute("SELECT write_hint FROM cf_conns").fetchone()[0] == "cfat_…WWWW"
    secret = cloudflare.new_hook_secret(c, cid)
    assert len(secret) >= 40
    assert c.execute("SELECT hook_hash FROM cf_conns").fetchone()[0] == hashlib.sha256(secret.encode()).hexdigest()
    cloudflare.clear_write(c, cid)
    assert c.execute("SELECT write_enc, write_hint FROM cf_conns").fetchone() == (None, None)
    c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts) VALUES(?, 1, 'alpha.example.com', 'x')", (Z1,))
    assert cloudflare.delete(c, cid) == "Redwood"
    for t in ("cf_conns", "cf_zones", "cf_sites", "cf_events", "cf_certs", "cf_insights", "cf_counts", "cf_hooks"):
        assert c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] == 0, t


def test_public_row_has_no_secret_columns(env):
    s, c = env
    cid, _ = add(s, c)
    row = cloudflare.public_row(c.execute("SELECT * FROM cf_conns").fetchone())
    assert not {"token_enc", "write_enc", "hook_hash"} & set(row)
    assert TOKEN not in repr(row)


def test_conns_for_owner_and_manager(env):
    s, c = env
    cid, _ = add(s, c)
    from tests.roles_fixture import user
    assert [r["id"] for r in cloudflare.conns_for(c, user(c, "own"))] == [cid]
    assert cloudflare.conns_for(c, user(c, "mm")) == []
    c.execute("UPDATE cf_conns SET created_by = 'mm'")
    assert [r["id"] for r in cloudflare.conns_for(c, user(c, "mm"))] == [cid]
```

- [ ] **Step 2: run, expect failure.**

- [ ] **Step 3: implement** — `sentinel/cloudflare.py` (first part; Tasks 6–9 add to it):

```python
"""Cloudflare accounts (Cloudflare plan, spec R1–R5): connections with sealed tokens, the zone→site map across every
server, and (Tasks 6–9) the daily round. Account-level: no server_id on a connection."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re
import secrets
import sqlite3
import threading

from . import access, auth, cfapi, ctwatch, secretbox
from .db import now as db_now

log = logging.getLogger(__name__)
NAME_MAX = 60
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,200}$")
PUBLIC = ("id", "name", "account_id", "token_hint", "token_expires", "write_hint", "write_expires", "hook_id",
          "list_id", "created_by", "created_at", "enabled", "last_ok", "last_error")


class CfUserError(Exception):
    """A refusal the admin page shows as it is."""


def public_row(r) -> dict:
    return {k: r[k] for k in PUBLIC}


def _client(token: str, transport=None) -> cfapi.Client:
    return cfapi.Client(token, transport=transport)


def _checked_token(settings, token: str, account_id: str, transport) -> tuple[str, dict]:
    token = (token or "").strip()
    if not TOKEN_RE.match(token):
        raise CfUserError("That does not look like a Cloudflare API token.")
    if not secretbox.ready(settings.secrets_key):
        raise CfUserError("Set SENTINEL_SECRETS_KEY on the Sentinel host first: tokens are stored encrypted.")
    try:
        info = cfapi.verify(_client(token, transport), account_id)
    except cfapi.CfError as e:
        raise CfUserError(f"Cloudflare refused the token ({e}).") from None
    if info.get("status") != "active":
        raise CfUserError(f"The token is not active (status: {str(info.get('status'))[:20]}).")
    return token, info


def add(conn, settings, *, name: str, account_id: str, token: str, by: str, transport=None) -> int:
    name, account_id = (name or "").strip()[:NAME_MAX], (account_id or "").strip().lower()
    if not name:
        raise CfUserError("Give the connection a name.")
    if not cfapi.ID.match(account_id):
        raise CfUserError("The account ID is 32 hexadecimal characters (Cloudflare dashboard, account home, right column).")
    if conn.execute("SELECT 1 FROM cf_conns WHERE account_id = ?", (account_id,)).fetchone():
        raise CfUserError("This Cloudflare account is already connected.")
    token, info = _checked_token(settings, token, account_id, transport)
    cid = conn.execute(
        "INSERT INTO cf_conns(name, account_id, token_enc, token_hint, token_expires, hook_id, created_by,"
        " created_at, last_ok) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (name, account_id, secretbox.seal(settings.secrets_key, token), secretbox.hint(token),
         info.get("expires_on"), secrets.token_hex(16), by, db_now(), db_now())).lastrowid
    try:
        refresh_zones(conn, cid, _client(token, transport))
    except cfapi.CfError as e:
        raise CfUserError(f"The token works but cannot list zones ({e}). Check Zone Read.") from None
    map_sites(conn)
    return cid


def set_write(conn, settings, cid: int, token: str, transport=None) -> None:
    acc = conn.execute("SELECT account_id FROM cf_conns WHERE id = ?", (cid,)).fetchone()
    if acc is None:
        raise CfUserError("No such connection.")
    token, info = _checked_token(settings, token, acc[0], transport)
    conn.execute("UPDATE cf_conns SET write_enc = ?, write_hint = ?, write_expires = ? WHERE id = ?",
                 (secretbox.seal(settings.secrets_key, token), secretbox.hint(token), info.get("expires_on"), cid))


def clear_write(conn, cid: int) -> None:
    conn.execute("UPDATE cf_conns SET write_enc = NULL, write_hint = NULL, write_expires = NULL WHERE id = ?", (cid,))


def new_hook_secret(conn, cid: int) -> str:
    secret = secrets.token_urlsafe(32)
    conn.execute("UPDATE cf_conns SET hook_hash = ? WHERE id = ?", (hashlib.sha256(secret.encode()).hexdigest(), cid))
    return secret


def token(conn, settings, cid: int, write: bool = False) -> str:
    r = conn.execute(f"SELECT {'write_enc' if write else 'token_enc'} FROM cf_conns WHERE id = ?", (cid,)).fetchone()
    if r is None or not r[0]:
        raise secretbox.SecretError("no token")
    return secretbox.unseal(settings.secrets_key, r[0])


def delete(conn, cid: int) -> str:
    r = conn.execute("SELECT name FROM cf_conns WHERE id = ?", (cid,)).fetchone()
    if r is None:
        raise CfUserError("No such connection.")
    zones = [z[0] for z in conn.execute("SELECT zone_id FROM cf_zones WHERE conn_id = ?", (cid,))]
    for table in ("cf_sites", "cf_certs", "cf_events", "cf_counts"):
        conn.executemany(f"DELETE FROM {table} WHERE zone_id = ?", [(z,) for z in zones])
    for table in ("cf_zones", "cf_insights", "cf_hooks"):
        conn.execute(f"DELETE FROM {table} WHERE conn_id = ?", (cid,))
    conn.execute("DELETE FROM cf_conns WHERE id = ?", (cid,))
    return r[0]


def refresh_zones(conn, cid: int, client: cfapi.Client) -> int:
    acc = conn.execute("SELECT account_id FROM cf_conns WHERE id = ?", (cid,)).fetchone()[0]
    zones = client.pages("/zones", {"account.id": acc})
    now, keep = db_now(), []
    for z in zones:
        if not cfapi.ID.match(str(z.get("id", ""))):
            continue
        plan = str(((z.get("plan") or {}).get("legacy_id")) or "")[:20]
        conn.execute("INSERT INTO cf_zones(zone_id, conn_id, name, status, plan, seen_at) VALUES(?, ?, ?, ?, ?, ?)"
                     " ON CONFLICT(zone_id) DO UPDATE SET conn_id = excluded.conn_id, name = excluded.name,"
                     " status = excluded.status, plan = excluded.plan, seen_at = excluded.seen_at",
                     (z["id"], cid, str(z.get("name", ""))[:253].lower(), str(z.get("status", ""))[:20], plan, now))
        keep.append(z["id"])
    gone = [r[0] for r in conn.execute("SELECT zone_id FROM cf_zones WHERE conn_id = ?", (cid,)) if r[0] not in keep]
    for z in gone:
        conn.execute("DELETE FROM cf_zones WHERE zone_id = ?", (z,))
        conn.execute("DELETE FROM cf_sites WHERE zone_id = ?", (z,))
    return len(keep)


def _zone_of(site: str, zones: dict[str, str]) -> str | None:
    labels = site.lower().split(".")
    for i in range(len(labels) - 1):                  # longest suffix first
        z = zones.get(".".join(labels[i:]))
        if z:
            return z
    return None


def map_sites(conn) -> int:
    """Rebuild cf_sites (keeps proxied/origin of rows that stay) from every enabled server's sites."""
    zones = {r["name"]: r["zone_id"] for r in conn.execute(
        "SELECT z.name, z.zone_id FROM cf_zones z JOIN cf_conns c ON c.id = z.conn_id WHERE c.enabled = 1")}
    want = {(z, sid, site) for sid, site in ctwatch.targets(conn) if (z := _zone_of(site, zones))}
    have = {(r[0], r[1], r[2]) for r in conn.execute("SELECT zone_id, server_id, site FROM cf_sites")}
    conn.executemany("DELETE FROM cf_sites WHERE zone_id = ? AND server_id = ? AND site = ?", list(have - want))
    conn.executemany("INSERT INTO cf_sites(zone_id, server_id, site) VALUES(?, ?, ?)", list(want - have))
    return len(want)


def zone_for(conn, server_id: int, site: str):
    return conn.execute(
        "SELECT z.*, s.proxied, s.origin, c.name AS conn_name FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
        " JOIN cf_conns c ON c.id = z.conn_id WHERE c.enabled = 1 AND s.server_id = ? AND s.site = ?",
        (server_id, site)).fetchone()


def servers_of(conn, cid: int) -> set[int]:
    return {r[0] for r in conn.execute("SELECT DISTINCT s.server_id FROM cf_sites s JOIN cf_zones z"
                                       " ON z.zone_id = s.zone_id WHERE z.conn_id = ?", (cid,))}


def conns_for(conn, user) -> list:
    if auth.is_superadmin(user):
        return conn.execute("SELECT * FROM cf_conns ORDER BY name").fetchall()
    if not access.is_manager_anywhere(conn, user):
        return []
    return conn.execute("SELECT * FROM cf_conns WHERE created_by = ? ORDER BY name", (user["username"],)).fetchall()
```

Open `cf-` findings of a deleted connection's sites are closed by `cloudflare.resolve_orphans` (Task 6), which the
delete route (Task 5 adds the call once Task 6 exists; until then nothing produces `cf-` findings) and every daily
round call.

- [ ] **Step 4: run** — passes.
- [ ] **Step 5: commit** — `git add sentinel/cloudflare.py tests/test_cf_conns.py` ·
  `git commit -m "feat(cloudflare): account connections with sealed tokens and the zone-to-site map"`

---

## Task 5: Admin pages and menu

**Files:**
- Create: `sentinel/routes/cfadmin.py`, `sentinel/templates/admin_cloudflare.html`,
  `sentinel/templates/admin_cloudflare_conn.html`, `tests/test_cf_admin.py`
- Modify (add lines): `sentinel/web.py` (import next to line 75 `teamsadmin` import; register next to line 2031),
  `sentinel/menu.py` (lines 41, 59, 186–187, 200), `sentinel/auth.py` (after line 159)

**Interfaces:** routes (all need `h.user_admin`, i.e. owner or a manager somewhere; a manager acts only on the
connections he created, otherwise 404):

| Method | Path | Form | Effect / audit action |
|---|---|---|---|
| GET | `/admin/cloudflare` | – | list (`cloudflare.conns_for`) + "New connection" form |
| POST | `/admin/cloudflare` | name, account_id, token, code, csrf | `cloudflare.add` → `cloudflare connection added` |
| GET | `/admin/cloudflare/{cid}` | – | detail: zones, plan, mapped sites, token hints/expiry, webhook URL, write token |
| POST | `/admin/cloudflare/{cid}/write` | token, code, csrf | `set_write` → `cloudflare write token set` |
| POST | `/admin/cloudflare/{cid}/write/clear` | code, csrf | `clear_write` → `cloudflare write token removed` |
| POST | `/admin/cloudflare/{cid}/hook` | code, csrf | `new_hook_secret` → `cloudflare webhook secret made`; page shows the secret ONCE |
| POST | `/admin/cloudflare/{cid}/refresh` | csrf | zones + map again (no code) → `cloudflare zones refreshed` |
| POST | `/admin/cloudflare/{cid}/delete` | code, csrf | `delete` (+ `resolve_orphans` once Task 6 exists) → `cloudflare connection deleted` |

Audit detail is `#{cid} {name}` (plus `account …{last 4 of account id}` on add) — never a token, hint or secret.
Step-up refusal text: `"cloudflare token refused"` (added to `auth.STEP_UP_REFUSED`).

- [ ] **Step 1: failing tests** — `tests/test_cf_admin.py`:

```python
"""Cloudflare plan Task 5: /admin/cloudflare (owner: every connection; manager: his own; others 403)."""
import logging

import pyotp
import pytest

from sentinel import cloudflare, exposure, hostaudit
from tests.cf_fake import ACC, KEY, TOKEN, WRITE, standard
from tests.roles_fixture import as_user, roles_app

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES1) if sid == 1 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1) if srv["id"] == 1 else [])
    fake = standard()
    monkeypatch.setattr(cloudflare, "TRANSPORT", fake.transport)       # the routes pass it to cfapi
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key=KEY)
    return a, s, c, fake


def form(tc, **kw):
    return {"csrf": tc.get("/admin/cloudflare").text.split('name="csrf" value="')[1].split('"')[0],
            "code": pyotp.TOTP(tc.secret).now(), **kw}


def add(tc):
    return tc.post("/admin/cloudflare", data=form(tc, name="Redwood", account_id=ACC, token=TOKEN),
                   follow_redirects=False)


def test_access(env):
    a, s, c, _ = env
    for name, status in (("own", 200), ("mm", 200), ("dd", 403), ("vv", 403), ("out", 403)):
        assert as_user(a, name).get("/admin/cloudflare").status_code == status, name


def test_add_then_detail_then_manager_does_not_see_it(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    r = add(tc)
    assert r.status_code == 303
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    page = tc.get(f"/admin/cloudflare/{cid}").text
    assert "example.com" in page and "alpha.example.com" in page and "cfat_…RRRR" in page
    assert "Free" in page and "Pro" in page
    mm = as_user(a, "mm")
    assert "Redwood" not in mm.get("/admin/cloudflare").text
    assert mm.get(f"/admin/cloudflare/{cid}").status_code == 404
    assert mm.post(f"/admin/cloudflare/{cid}/delete", data=form(mm)).status_code == 404


def test_add_needs_fresh_code(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    r = tc.post("/admin/cloudflare", data={**form(tc, name="R", account_id=ACC, token=TOKEN), "code": "000000"})
    assert r.status_code == 200 and "code" in r.text.lower()
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 0


def test_tokens_never_shown_logged_or_audited(env, caplog):
    a, s, c, fake = env
    caplog.set_level(logging.DEBUG)
    tc = as_user(a, "own")
    add(tc)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    tc.post(f"/admin/cloudflare/{cid}/write", data=form(tc, token=WRITE))
    r = tc.post(f"/admin/cloudflare/{cid}/hook", data=form(tc))
    secret = r.text.split('data-test="cf-hook-secret">')[1].split("<")[0]
    assert len(secret) >= 40                                         # shown once, on this answer
    again = tc.get(f"/admin/cloudflare/{cid}").text
    assert secret not in again
    pages = again + tc.get("/admin/cloudflare").text + tc.get("/s/redwood-staging/audit").text
    dumps = " ".join(str(tuple(r)) for t in ("audit", "events") for r in c.execute(f"SELECT * FROM {t}"))
    for needle in (TOKEN, WRITE, secret):
        assert needle not in pages and needle not in dumps and needle not in caplog.text
    acts = {r[0] for r in c.execute("SELECT action FROM audit")}
    assert {"cloudflare connection added", "cloudflare write token set", "cloudflare webhook secret made"} <= acts


def test_delete_and_refresh(env):
    a, s, c, _ = env
    tc = as_user(a, "own")
    add(tc)
    cid = c.execute("SELECT id FROM cf_conns").fetchone()[0]
    assert tc.post(f"/admin/cloudflare/{cid}/refresh", data={"csrf": form(tc)["csrf"]},
                   follow_redirects=False).status_code == 303
    assert tc.post(f"/admin/cloudflare/{cid}/delete", data=form(tc), follow_redirects=False).status_code == 303
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 0


def test_no_key_shows_empty_state(tmp_path, monkeypatch):
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key="")
    page = as_user(a, "own").get("/admin/cloudflare").text
    assert "SENTINEL_SECRETS_KEY" in page


def test_menu_entry(env):
    a, s, c, _ = env
    assert 'href="/admin/cloudflare"' in as_user(a, "own").get("/admin/cloudflare").text
    assert 'href="/admin/cloudflare"' in as_user(a, "mm").get("/admin/cloudflare").text
```

(If the audit page path differs, use the path `tests/test_audit*.py` use. If `roles_app` does not forward settings
kwargs, extend the call the way `make_roles_db` does — see `tests/roles_fixture.py`.)

- [ ] **Step 2: run, expect failure** (404 on `/admin/cloudflare`).

- [ ] **Step 3: implement.**

In `sentinel/cloudflare.py` add near the top: `TRANSPORT = None   # tests put a fake here; the routes pass it on`.

`sentinel/auth.py`, after line 159:

```python
STEP_UP_REFUSED += ("cloudflare token refused", "cloudflare action refused")   # Cloudflare plan
```

`sentinel/routes/cfadmin.py`:

```python
"""/admin/cloudflare (Cloudflare plan Task 5): Cloudflare account connections. Owner: all; a manager: the ones he
added. Tokens and the webhook secret are shown never again after the POST that set them."""
from __future__ import annotations

from fastapi import Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from .. import auth, cfapi, cloudflare, secretbox
from ..db import audit

PAGE = "/admin/cloudflare"
REFUSED = "cloudflare token refused"


def code_ok(conn, user, ip: str, code: str, what: str) -> str:
    result = auth.step_up(conn, user, ip, code, REFUSED, what, session=None)
    return "" if result == "ok" else auth.STEP_UP_TEXT.get(result, "Wrong or already used authenticator code.")


def _own(conn, user, cid: int):
    for r in cloudflare.conns_for(conn, user):
        if r["id"] == cid:
            return r
    raise HTTPException(404)


def _detail(conn, settings, row) -> dict:
    zones = conn.execute("SELECT * FROM cf_zones WHERE conn_id = ? ORDER BY name", (row["id"],)).fetchall()
    sites = conn.execute(
        "SELECT s.*, z.name AS zone, v.slug, v.name AS server FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
        " JOIN servers v ON v.id = s.server_id WHERE z.conn_id = ? ORDER BY s.site", (row["id"],)).fetchall()
    base = (settings.base_url or "").rstrip("/")
    return {"c": cloudflare.public_row(row), "zones": zones, "sites": sites,
            "hook_url": f"{base}/hooks/cloudflare/{row['hook_id']}", "has_hook": bool(row["hook_hash"]),
            "expiring": cloudflare.expiring(row)}


def register(app, h) -> None:
    def page(request, user, conn, status=200, error="", **kw):
        return h.render(request, "admin_cloudflare.html", user, status_code=status, conn=conn, error=error,
                        conns=[{**cloudflare.public_row(r), "zones": conn.execute(
                            "SELECT COUNT(*) FROM cf_zones WHERE conn_id = ?", (r["id"],)).fetchone()[0],
                                "expiring": cloudflare.expiring(r)} for r in cloudflare.conns_for(conn, user)],
                        key_ready=secretbox.ready(h.settings.secrets_key), on=h.settings.cloudflare, **kw)

    def conn_page(request, user, conn, row, status=200, error="", secret=""):
        return h.render(request, "admin_cloudflare_conn.html", user, status_code=status, conn=conn, error=error,
                        secret=secret, **_detail(conn, h.settings, row))

    @app.get(PAGE)
    def cf_admin(request: Request, user=Depends(h.user_admin), conn=Depends(h.db)):
        return page(request, user, conn)

    @app.post(PAGE)
    def cf_admin_add(request: Request, name: str = Form(""), account_id: str = Form(""), token: str = Form(""),
                     code: str = Form(""), csrf: str = Form(""), user=Depends(h.user_admin), conn=Depends(h.db)):
        h.check_csrf(request, csrf)
        ip = h.client_ip(request)
        if err := code_ok(conn, user, ip, code, "cloudflare connection"):
            return page(request, user, conn, 200, err)
        try:
            cid = cloudflare.add(conn, h.settings, name=name, account_id=account_id, token=token,
                                 by=user["username"], transport=cloudflare.TRANSPORT)
        except cloudflare.CfUserError as e:
            conn.rollback()
            return page(request, user, conn, 200, str(e))
        audit(conn, user["username"], ip, "cloudflare connection added",
              f"#{cid} {name.strip()[:60]} account …{account_id.strip()[-4:]}")
        conn.commit()
        h.flash(request, "Connected. Sentinel reads this account from now on.")
        return RedirectResponse(f"{PAGE}/{cid}", status_code=303)

    @app.get(PAGE + "/{cid}")
    def cf_admin_conn(request: Request, cid: int, user=Depends(h.user_admin), conn=Depends(h.db)):
        return conn_page(request, user, conn, _own(conn, user, cid))

    def _act(request, cid, user, conn, csrf, code, action, fn, need_code=True, flash=""):
        h.check_csrf(request, csrf)
        row, ip = _own(conn, user, cid), h.client_ip(request)
        if need_code and (err := code_ok(conn, user, ip, code, f"cloudflare #{cid}")):
            return conn_page(request, user, conn, row, 200, err)
        try:
            out = fn(row)
        except (cloudflare.CfUserError, cfapi.CfError, secretbox.SecretError) as e:
            conn.rollback()
            return conn_page(request, user, conn, row, 200, str(e))
        audit(conn, user["username"], ip, action, f"#{cid} {row['name']}")
        conn.commit()
        return out

    def _back(cid, text):
        def done(request):
            h.flash(request, text)
            return RedirectResponse(f"{PAGE}/{cid}", status_code=303)
        return done

    @app.post(PAGE + "/{cid}/write")
    def cf_admin_write(request: Request, cid: int, token: str = Form(""), code: str = Form(""), csrf: str = Form(""),
                       user=Depends(h.user_admin), conn=Depends(h.db)):
        out = _act(request, cid, user, conn, csrf, code, "cloudflare write token set",
                   lambda row: cloudflare.set_write(conn, h.settings, cid, token, transport=cloudflare.TRANSPORT))
        return out if out is not None else _back(cid, "Write token saved.")(request)

    @app.post(PAGE + "/{cid}/write/clear")
    def cf_admin_write_clear(request: Request, cid: int, code: str = Form(""), csrf: str = Form(""),
                             user=Depends(h.user_admin), conn=Depends(h.db)):
        out = _act(request, cid, user, conn, csrf, code, "cloudflare write token removed",
                   lambda row: cloudflare.clear_write(conn, cid))
        return out if out is not None else _back(cid, "Write token removed.")(request)

    @app.post(PAGE + "/{cid}/hook")
    def cf_admin_hook(request: Request, cid: int, code: str = Form(""), csrf: str = Form(""),
                      user=Depends(h.user_admin), conn=Depends(h.db)):
        got: list[str] = []
        out = _act(request, cid, user, conn, csrf, code, "cloudflare webhook secret made",
                   lambda row: got.append(cloudflare.new_hook_secret(conn, cid)))
        if out is not None:
            return out
        return conn_page(request, user, conn, _own(conn, user, cid), secret=got[0])   # shown on this answer only

    @app.post(PAGE + "/{cid}/refresh")
    def cf_admin_refresh(request: Request, cid: int, csrf: str = Form(""), user=Depends(h.user_admin),
                         conn=Depends(h.db)):
        def go(row):
            client = cfapi.Client(cloudflare.token(conn, h.settings, cid), transport=cloudflare.TRANSPORT)
            cloudflare.refresh_zones(conn, cid, client)
            cloudflare.map_sites(conn)
        out = _act(request, cid, user, conn, csrf, "", "cloudflare zones refreshed", go, need_code=False)
        return out if out is not None else _back(cid, "Zones read again.")(request)

    @app.post(PAGE + "/{cid}/delete")
    def cf_admin_delete(request: Request, cid: int, code: str = Form(""), csrf: str = Form(""),
                        user=Depends(h.user_admin), conn=Depends(h.db)):
        out = _act(request, cid, user, conn, csrf, code, "cloudflare connection deleted",
                   lambda row: cloudflare.delete(conn, cid))
        if out is not None and not isinstance(out, str):
            return out
        h.flash(request, "Connection deleted. Its data is gone from Sentinel; revoke the token in Cloudflare too.")
        return RedirectResponse(PAGE, status_code=303)
```

Add to `sentinel/cloudflare.py`:

```python
EXPIRY_WARN_DAYS = 30


def expiring(row, now: dt.datetime | None = None) -> list[str]:
    """Which tokens of a connection expire within EXPIRY_WARN_DAYS ("read", "write"), for the pages."""
    now = now or dt.datetime.now(dt.timezone.utc)
    out = []
    for kind, col in (("read", "token_expires"), ("write", "write_expires")):
        v = row[col]
        if v:
            try:
                when = dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
            except ValueError:
                continue
            if when - now <= dt.timedelta(days=EXPIRY_WARN_DAYS):
                out.append(kind)
    return out
```

Templates (copy the frame of `admin_teams.html`: `extends "base.html"`, `css = ['server', 'admin']`, `ic`, `empty`,
`otp`, head `sv adm`, flash/error notes):

`admin_cloudflare.html` — lead: "Sentinel reads your Cloudflare accounts with a read-only token: zone settings, DNS,
certificates, Security Insights and the requests Cloudflare blocked. One account can serve sites on several
servers." Card "Connections" (`tbl stack`: Name → link `/admin/cloudflare/{{ c.id }}`, Account `…{{ c.account_id[-4:] }}`,
Zones, Token `{{ c.token_hint }}` + `<span class="tag kev">expires soon</span>` when `'read' in c.expiring`,
Edge blocking `on`/`off` from `c.write_hint`, State `last_error` or `ok`). Empty state
`empty('globe', 'No Cloudflare account yet', 'Create a read-only account API token in Cloudflare and add it below. Every step is in docs/runbooks/cloudflare.md.')`.
When `not key_ready`: a `note bad` "Set SENTINEL_SECRETS_KEY on the Sentinel host first: tokens are stored
encrypted with it." and no form. When `not on`: `note` "SENTINEL_CLOUDFLARE is off: nothing is read until it is on."
Form "New connection" (`adm-newtok`, `frow c2`): Name (`cf-name`, maxlength 60, placeholder "Redwood"), Account ID
(`cf-acc`, maxlength 32, `pattern="[0-9a-fA-F]{32}"`, hint "Cloudflare dashboard: account home, right column."),
Token (`cf-token`, `type="password"`, `autocomplete="off"`, hint "A read-only account API token. Sentinel stores it
encrypted and never shows it again."), `{{ otp('cf-new-code') }}` + `<button class="btn primary">{{ ic('plus','s') }} Connect</button>`.

`admin_cloudflare_conn.html` — h1 `{{ c.name }}`; cards:
1. "Zones" table: Name, Plan (`free`→"Free", `pro`→"Pro", `business`→"Business", `enterprise`→"Enterprise", other as
   is), Status, Security events ("exact" when `groups` is 1, else "estimate (sampled)"; `groups` is set by the first
   events poll, Task 10).
2. "Sites" table: Site → `/s/{{ s.slug }}/site/{{ s.site }}`, Server, Zone, Proxied (`yes`/`DNS only`/`–`).
3. "Tokens": read `token_hint`, expires (`token_expires` or "never"), warning chip when expiring; "Edge blocking":
   `write_hint` + expiry + a form `…/write/clear` (otp, `btn ghost sm` "Remove") or a form `…/write` (password input
   + otp + "Save write token"; hint "Optional. Needed only for 'Block at Cloudflare'. Permissions in the runbook.").
4. "Webhook": URL `<code class="mono">{{ hook_url }}</code>`; when `secret`: `note ok` with
   `<code class="mono" data-test="cf-hook-secret">{{ secret }}</code>` and "Copy it into Cloudflare now (Notifications >
   Destinations > Webhooks > Secret). Sentinel shows it this once."; form `…/hook` (otp, button "Make a new secret"
   or "Make the secret" when not `has_hook`).
5. "Danger" form `…/refresh` (`btn ghost sm` "Read zones again", no otp) and `…/delete` (otp, `btn danger sm`
   "Delete connection", hint "Deletes what Sentinel stored for this account. Revoke the token in Cloudflare too.").

`sentinel/web.py`: next to line 75 add `from .routes import cfadmin as cfadmin_routes   # Cloudflare plan`; after line
2031 add `cfadmin_routes.register(app, h)       # /admin/cloudflare (Cloudflare plan)`.

`sentinel/menu.py`:
- after line 41: `READY.add("cloudflare")                # Cloudflare plan: /admin/cloudflare`
- after line 59: `_ADMIN_ACTIVE["/admin/cloudflare"] = "cloudflare"                               # Cloudflare plan`
  (and if `_ADMIN_ACTIVE` is matched by exact path, also make `/admin/cloudflare/{id}` pages active: check how
  `/admin/teams/{id}` is handled and do the same).
- lines 186–187 (manager menu): replace nothing; add the item by changing only the Servers group list in a new line:
  the manager branch returns `Group("Servers", [Item("servers", ...)])`; add
  `Item("cloudflare", "Cloudflare", "/admin/cloudflare", "globe")` as a second item of that list (this is the one
  edit of an existing line in this task — keep the rest of the line byte-identical).
- after line 200 (owner System group): `            Item("cloudflare", "Cloudflare", "/admin/cloudflare", "globe"),   # Cloudflare plan`

- [ ] **Step 4: run** — `tests/test_cf_admin.py`, then `tests/test_links_crawl.py tests/test_menu*.py tests/test_style.py`
  (the crawl must reach `/admin/cloudflare`; the style test checks the new templates).
- [ ] **Step 5: commit** — `git add sentinel/routes/cfadmin.py sentinel/templates/admin_cloudflare.html sentinel/templates/admin_cloudflare_conn.html sentinel/cloudflare.py sentinel/web.py sentinel/menu.py sentinel/auth.py tests/test_cf_admin.py` ·
  `git commit -m "feat(cloudflare): admin pages for account connections, write token and webhook secret"`

---

## Task 6: Daily round — DNS, settings, certificates → findings

**Files:**
- Modify: `sentinel/cloudflare.py` (append), `sentinel/exposure.py` (add lines: resolve loop at line ~868,
  `recheck` at line ~1100, `WHAT` texts)
- Create: `tests/test_cf_daily.py`

**Interfaces:**
- `cloudflare.read_zone(client, zone_id) -> dict` → `{"dns": [...], "settings": {key: value}, "certs": [...]}`.
- `cloudflare.zone_findings(conn, zone, data) -> tuple[dict[int, list[dict]], dict[int, set[str]]]` →
  (found per server, checked sites per server); also writes `cf_sites.proxied/origin`, `cf_zones.settings`,
  `cf_certs`.
- `cloudflare.store(conn, found, checked) -> dict` → `{"new": n, "resolved": n}`: `exposure.sync(conn, {"id": sid},
  found[sid], set(), areas)` for inserts/reopens (events as usual), then resolves open `cf-` findings of the checked
  sites that were not found again (event `exposure_resolved`, same text as `exposure.sync`).
- `cloudflare.resolve_orphans(conn) -> int` closes open `cf-` findings whose (server, site) is no longer in `cf_sites`.
- `cloudflare.round_conn(conn, settings, cid, transport=None, now=None) -> dict` (Tasks 7–8 extend it).

Findings (`check_key`, severity, title; detail names the Cloudflare setting — spec §5):

| key | when | sev | title | detail |
|---|---|---|---|---|
| `cf-ssl-flexible` | `ssl == "flexible"` | high | Cloudflare reaches the origin over plain HTTP (SSL mode Flexible) | Cloudflare: SSL/TLS > Overview > Full (strict). Install a certificate on the origin first. |
| `cf-ssl-full` | `ssl == "full"` | medium | Cloudflare does not check the origin certificate (SSL mode Full) | Cloudflare: SSL/TLS > Overview > Full (strict). |
| `cf-min-tls` | `min_tls_version` < 1.2 and no open `tls-legacy` finding on the site | medium | Cloudflare accepts TLS {v} | Cloudflare: SSL/TLS > Edge Certificates > Minimum TLS Version: 1.2. |
| `cf-always-https` | `always_use_https == "off"` | medium | Cloudflare does not redirect HTTP to HTTPS | Cloudflare: SSL/TLS > Edge Certificates > Always Use HTTPS: on. |
| `cf-hsts` | HSTS off at Cloudflare and the origin's last headers lack `strict-transport-security` | low | No HSTS, neither at Cloudflare nor at the origin | Cloudflare: SSL/TLS > Edge Certificates > HTTP Strict Transport Security (HSTS): enable, max-age 6 months or more. |
| `cf-security-level` | `security_level in ("off", "essentially_off")` | low | Cloudflare security level is off | Cloudflare: Security > Settings > Security level: Medium or higher. |
| `cf-cert` | a pack covering the site is not `active` (high) or expires within 14 days (medium) | high/medium | Cloudflare edge certificate {status} / expires in {n} days | Cloudflare: SSL/TLS > Edge Certificates. |
| `cf-dns-only` | the site's own record is DNS-only (`proxied` false) | low | The site is not proxied by Cloudflare (DNS only) | Cloudflare: DNS > Records > {name}: Proxy status Proxied — unless this is on purpose. |
| `cf-origin-leak` | the site is proxied and a DNS-only A/AAAA record of the zone points to its origin address | high | The origin address is public in DNS ({records}) | Anyone who reads {records} reaches the server without Cloudflare. Proxy those records or move them to another address; block non-Cloudflare traffic at the origin firewall. |

Setting findings are per zone and land on every mapped site of the zone (the sync groups them into one event);
certificate, DNS and leak findings per site. Evidence: `{"zone": name, "setting": key, "value": value}` etc.

- [ ] **Step 1: failing tests** — `tests/test_cf_daily.py`:

```python
"""Cloudflare plan Tasks 6–9: the daily round."""
import dataclasses
import datetime as dt

import pytest

from sentinel import cloudflare, exposure, hostaudit
from tests.cf_fake import ACC, KEY, TOKEN, Z1, ok, standard, SETTINGS_GOOD
from tests.roles_fixture import make_roles_db

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
SITES2 = {"gamma.example.com": "gamma"}
NOW = dt.datetime(2026, 12, 1, 5, 0, tzinfo=dt.timezone.utc)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope",
                        lambda conn, sid=1: dict(SITES1) if sid == 1 else dict(SITES2) if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1 if srv["id"] == 1 else SITES2))
    s, c = make_roles_db(tmp_path, cloudflare=True, secrets_key=KEY)
    return s, c


def connect(s, c, fake):
    cid = cloudflare.add(c, s, name="Redwood", account_id=ACC, token=TOKEN, by="own", transport=fake.transport)
    c.commit()
    return cid


def open_keys(c):
    return {(r["server_id"], r["site"], r["check_key"]) for r in c.execute(
        "SELECT server_id, site, check_key FROM exposure_findings WHERE resolved_at IS NULL")}


def test_good_zone_gives_only_dns_findings(env):
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    got = open_keys(c)
    assert (1, "host.example.com", "cf-dns-only") in got
    assert (1, "alpha.example.com", "cf-origin-leak") in got          # host + mail are DNS-only on its address
    assert (1, "beta.example.com", "cf-origin-leak") in got           # CNAME to alpha: same origin
    assert not any(k[2] == "cf-origin-leak" for k in got if k[1] == "gamma.example.com")
    assert not any(k[2].startswith(("cf-ssl", "cf-min-tls", "cf-always", "cf-security")) for k in got)
    leak = c.execute("SELECT detail FROM exposure_findings WHERE check_key = 'cf-origin-leak'"
                     " AND site = 'alpha.example.com'").fetchone()[0]
    assert "host.example.com" in leak and "mail.example.com" in leak
    row = c.execute("SELECT proxied, origin FROM cf_sites WHERE site = 'alpha.example.com'").fetchone()
    assert tuple(row) == (1, "203.0.113.10")


def test_bad_settings_name_the_setting_on_every_site_of_both_servers(env):
    s, c = env
    bad = {**SETTINGS_GOOD, "ssl": "flexible", "min_tls_version": "1.0", "always_use_https": "off",
           "security_level": "essentially_off"}
    fake = standard(settings=bad)
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    got = open_keys(c)
    for sid, site in ((1, "alpha.example.com"), (2, "gamma.example.com")):
        for key in ("cf-ssl-flexible", "cf-min-tls", "cf-always-https", "cf-security-level"):
            assert (sid, site, key) in got, (site, key)
    d = c.execute("SELECT detail, severity FROM exposure_findings WHERE check_key = 'cf-ssl-flexible'").fetchone()
    assert "SSL/TLS > Overview" in d[0] and d[1] == "high"
    ev = c.execute("SELECT title, scope, server_id FROM events WHERE kind = 'exposure_found'"
                   " AND title LIKE '%Flexible%'").fetchall()
    assert {r["server_id"] for r in ev} == {1, 2}                     # one grouped event per server and project


def test_findings_resolve_when_fixed_and_when_unmapped(env):
    s, c = env
    fake = standard(settings={**SETTINGS_GOOD, "ssl": "flexible"})
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    fake2 = standard()
    cloudflare.round_conn(c, s, cid, transport=fake2.transport, now=NOW)
    assert not any(k[2] == "cf-ssl-flexible" for k in open_keys(c))
    cloudflare.delete(c, cid)
    assert cloudflare.resolve_orphans(c) >= 1
    assert not any(k[2].startswith("cf-") for k in open_keys(c))


def test_expiring_or_bad_certificate(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/zones/{Z1}/ssl/certificate_packs", ok([
        {"id": "p", "status": "pending_validation", "hosts": ["example.com", "*.example.com"],
         "certificates": [{"expires_on": "2026-12-08T00:00:00Z"}]}]))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    sev = {r[0]: r[1] for r in c.execute("SELECT site, severity FROM exposure_findings WHERE check_key = 'cf-cert'")}
    assert sev.get("alpha.example.com") == "high"


def test_nightly_exposure_run_keeps_cf_findings(env):
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    before = open_keys(c)
    exposure.sync(c, {"id": 1}, [], set(SITES1), SITES1)               # a nightly run that found nothing
    assert {k for k in before if k[0] == 1} <= open_keys(c)
    fid = c.execute("SELECT id FROM exposure_findings WHERE check_key = 'cf-dns-only'").fetchone()[0]
    srv = dict(c.execute("SELECT * FROM servers WHERE id = 1").fetchone())
    result, text = exposure.recheck(c, s, srv, fid, "own")
    assert result == "" and "Cloudflare" in text


def test_one_failing_zone_does_not_end_the_round(env):
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    fake.on("GET", f"/zones/{Z1}/dns_records", (500, {"success": False, "errors": [{"code": 1, "message": "x"}]}))
    out = cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert out["failed"] == 1 and out["zones"] == 2
    assert "x" in c.execute("SELECT last_error FROM cf_conns").fetchone()[0]
```

- [ ] **Step 2: run, expect failure.**

- [ ] **Step 3: implement.**

`sentinel/exposure.py` (add lines only):
- in `sync`, right after the lines

```python
        if (r["site"], r["check_key"]) in seen or r["site"] not in checked:
            continue
```

  add

```python
        if r["check_key"].startswith("cf-"):        # Cloudflare plan: owned by sentinel/cloudflare.py's round
            continue
```

- in `recheck`, right after `return "", "This finding is already closed."` add

```python
    if f["check_key"].startswith("cf-"):            # Cloudflare plan
        return "", "Cloudflare findings are checked again by the next Cloudflare round (daily), or with Read zones again."
```

- in the `WHAT` dict (line ~383–436) add one entry per key prefix if `what()` matches by prefix; otherwise add
  the keys `cf-ssl-flexible … cf-origin-open` with one-sentence texts from the table above ("Cloudflare sits between
  visitors and the server; this setting decides …"). Check `what()`'s lookup first (`grep -n "def what" sentinel/exposure.py`).

Append to `sentinel/cloudflare.py`:

```python
SETTINGS = ("ssl", "min_tls_version", "always_use_https", "security_header", "security_level")
CERT_DAYS = 14
TLS_ORDER = {"1.0": 0, "1.1": 1, "1.2": 2, "1.3": 3}


def read_zone(client: cfapi.Client, zone_id: str) -> dict:
    z = cfapi.check_id(zone_id)
    settings = {}
    for key in SETTINGS:
        try:
            settings[key] = (client.get(f"/zones/{z}/settings/{key}").get("result") or {}).get("value")
        except cfapi.CfError as e:
            if e.status not in (403, 404):        # a setting the plan or token does not show: skip it
                raise
    return {"dns": client.pages(f"/zones/{z}/dns_records", per_page=500),
            "settings": settings,
            "certs": client.pages(f"/zones/{z}/ssl/certificate_packs", {"status": "all"})}


def _origins(dns: list[dict]) -> dict[str, tuple[bool, set[str]]]:
    """name → (proxied, origin addresses), CNAMEs inside the zone followed once."""
    by = {}
    for r in dns:
        if r.get("type") in ("A", "AAAA", "CNAME"):
            by.setdefault(str(r.get("name", "")).lower(), []).append(r)
    out = {}
    for name, recs in by.items():
        addrs = set()
        for r in recs:
            if r["type"] == "CNAME":
                for t in by.get(str(r.get("content", "")).lower(), []):
                    if t["type"] != "CNAME":
                        addrs.add(str(t.get("content")))
            else:
                addrs.add(str(r.get("content")))
        out[name] = (any(bool(r.get("proxied")) for r in recs), addrs)
    return out


def _covers(hosts: list[str], site: str) -> bool:
    parent = site.split(".", 1)[1] if "." in site else ""
    return site in hosts or f"*.{parent}" in hosts


def _f(site, key, sev, title, detail, **evidence) -> dict:
    return {"site": site, "check_key": key, "severity": sev, "title": title, "detail": detail, "evidence": evidence}


def zone_findings(conn, zone, data: dict, now: dt.datetime) -> tuple[dict, dict]:
    st, zname, zid = data["settings"], zone["name"], zone["zone_id"]
    conn.execute("UPDATE cf_zones SET settings = ? WHERE zone_id = ?", (json.dumps(st, sort_keys=True), zid))
    conn.execute("DELETE FROM cf_certs WHERE zone_id = ?", (zid,))
    for p in data["certs"]:
        exp = min((c.get("expires_on") or "" for c in p.get("certificates") or []), default="") or None
        conn.execute("INSERT INTO cf_certs(zone_id, pack_id, status, hosts, expires, seen_at) VALUES(?, ?, ?, ?, ?, ?)",
                     (zid, str(p.get("id"))[:64], str(p.get("status"))[:40], json.dumps(p.get("hosts") or []), exp,
                      db_now()))
    origins = _origins(data["dns"])
    dns_only = {n: a for n, (prox, a) in origins.items() if not prox}
    found: dict[int, list[dict]] = {}
    checked: dict[int, set[str]] = {}
    for r in conn.execute("SELECT server_id, site FROM cf_sites WHERE zone_id = ?", (zid,)).fetchall():
        sid, site = r["server_id"], r["site"]
        checked.setdefault(sid, set()).add(site)
        out = found.setdefault(sid, [])
        prox, addrs = origins.get(site, (None, set()))
        conn.execute("UPDATE cf_sites SET proxied = ?, origin = ? WHERE zone_id = ? AND server_id = ? AND site = ?",
                     (None if prox is None else int(prox), ",".join(sorted(addrs))[:200] or None, zid, sid, site))
        ssl = st.get("ssl")
        if ssl == "flexible":
            out.append(_f(site, "cf-ssl-flexible", "high", "Cloudflare reaches the origin over plain HTTP (SSL mode Flexible)",
                          "Cloudflare: SSL/TLS > Overview > Full (strict). Install a certificate on the origin first.",
                          zone=zname, setting="ssl", value=ssl))
        elif ssl == "full":
            out.append(_f(site, "cf-ssl-full", "medium", "Cloudflare does not check the origin certificate (SSL mode Full)",
                          "Cloudflare: SSL/TLS > Overview > Full (strict).", zone=zname, setting="ssl", value=ssl))
        v = str(st.get("min_tls_version") or "")
        legacy_open = conn.execute("SELECT 1 FROM exposure_findings WHERE server_id = ? AND site = ? AND check_key"
                                   " LIKE 'tls-legacy%' AND resolved_at IS NULL", (sid, site)).fetchone()
        if v in TLS_ORDER and TLS_ORDER[v] < 2 and not legacy_open:
            out.append(_f(site, "cf-min-tls", "medium", f"Cloudflare accepts TLS {v}",
                          "Cloudflare: SSL/TLS > Edge Certificates > Minimum TLS Version: 1.2.",
                          zone=zname, setting="min_tls_version", value=v))
        if st.get("always_use_https") == "off":
            out.append(_f(site, "cf-always-https", "medium", "Cloudflare does not redirect HTTP to HTTPS",
                          "Cloudflare: SSL/TLS > Edge Certificates > Always Use HTTPS: on.",
                          zone=zname, setting="always_use_https", value="off"))
        hsts = ((st.get("security_header") or {}).get("strict_transport_security") or {}).get("enabled")
        origin_hsts = "strict-transport-security" in ((exposure.site_row(conn, sid, site) or {}).get("headers") or {})
        if "security_header" in st and not hsts and not origin_hsts:
            out.append(_f(site, "cf-hsts", "low", "No HSTS, neither at Cloudflare nor at the origin",
                          "Cloudflare: SSL/TLS > Edge Certificates > HTTP Strict Transport Security (HSTS): enable,"
                          " max-age 6 months or more.", zone=zname, setting="security_header", value=False))
        if st.get("security_level") in ("off", "essentially_off"):
            out.append(_f(site, "cf-security-level", "low", "Cloudflare security level is off",
                          "Cloudflare: Security > Settings > Security level: Medium or higher.",
                          zone=zname, setting="security_level", value=st.get("security_level")))
        for p in data["certs"]:
            if not _covers(p.get("hosts") or [], site):
                continue
            exp = min((c.get("expires_on") or "" for c in p.get("certificates") or []), default="")
            days = None
            if exp:
                days = (dt.datetime.fromisoformat(exp.replace("Z", "+00:00")) - now).days
            if p.get("status") != "active":
                out.append(_f(site, "cf-cert", "high", f"Cloudflare edge certificate is {p.get('status')}",
                              "Cloudflare: SSL/TLS > Edge Certificates.", zone=zname, pack=p.get("id")))
                break
            if days is not None and days <= CERT_DAYS:
                out.append(_f(site, "cf-cert", "medium", f"Cloudflare edge certificate expires in {max(days, 0)} days",
                              "Cloudflare: SSL/TLS > Edge Certificates.", zone=zname, pack=p.get("id")))
                break
        if prox is False:
            out.append(_f(site, "cf-dns-only", "low", "The site is not proxied by Cloudflare (DNS only)",
                          f"Cloudflare: DNS > Records > {site}: Proxy status Proxied — unless this is on purpose.",
                          zone=zname))
        elif prox:
            leaks = sorted(n for n, a in dns_only.items() if n != site and a & addrs)
            if leaks:
                names = ", ".join(leaks[:5])
                out.append(_f(site, "cf-origin-leak", "high", f"The origin address is public in DNS ({names})",
                              f"Anyone who reads {names} reaches the server without Cloudflare. Proxy those records or"
                              " move them to another address; block non-Cloudflare traffic at the origin firewall.",
                              zone=zname, records=leaks[:20]))
    return found, checked


def store(conn, found: dict, checked: dict) -> dict:
    out = {"new": 0, "resolved": 0}
    now = db_now()
    for sid in sorted(set(found) | set(checked)):
        areas = hostaudit.vhost_scope(conn, sid)
        out["new"] += exposure.sync(conn, {"id": sid}, found.get(sid, []), set(), areas)["new"]
        seen = {(f["site"], f["check_key"]) for f in found.get(sid, [])}
        for r in conn.execute("SELECT * FROM exposure_findings WHERE server_id = ? AND resolved_at IS NULL"
                              " AND check_key LIKE 'cf-%'", (sid,)).fetchall():
            if r["site"] not in checked.get(sid, set()) or (r["site"], r["check_key"]) in seen:
                continue
            if r["check_key"] == "cf-origin-open":          # Task 8 owns it
                continue
            _resolve(conn, r, areas, now)
            out["resolved"] += 1
    return out


def _resolve(conn, r, areas, now) -> None:
    conn.execute("UPDATE exposure_findings SET resolved_at = ? WHERE id = ?", (now, r["id"]))
    hostaudit.add_event(conn, "exposure", "exposure_resolved", "low", f"{r['site']}: fixed — {r['title']}", "",
                        f"{exposure.PAGE}/{r['id']}", now, areas.get(r["site"], "server"), r["server_id"])


def resolve_orphans(conn) -> int:
    mapped = {(r[0], r[1]) for r in conn.execute("SELECT server_id, site FROM cf_sites")}
    n, now = 0, db_now()
    for r in conn.execute("SELECT * FROM exposure_findings WHERE resolved_at IS NULL AND check_key LIKE 'cf-%'"
                          ).fetchall():
        if (r["server_id"], r["site"]) not in mapped:
            _resolve(conn, r, hostaudit.vhost_scope(conn, r["server_id"]), now)
            n += 1
    return n


def round_conn(conn, settings, cid: int, transport=None, now: dt.datetime | None = None) -> dict:
    """Everything daily for one account. Each zone commits on its own; one failing zone does not end the round."""
    now = now or dt.datetime.now(dt.timezone.utc)
    out = {"zones": 0, "failed": 0, "new": 0, "resolved": 0}
    client = cfapi.Client(token(conn, settings, cid), transport=transport)
    errors = []
    try:
        refresh_zones(conn, cid, client)
        map_sites(conn)
        conn.commit()
    except cfapi.CfError as e:
        conn.rollback()
        conn.execute("UPDATE cf_conns SET last_error = ? WHERE id = ?", (f"zones: {e}"[:300], cid))
        conn.commit()
        out["failed"] += 1
        return out
    for zone in conn.execute("SELECT * FROM cf_zones WHERE conn_id = ? ORDER BY name", (cid,)).fetchall():
        out["zones"] += 1
        if not conn.execute("SELECT 1 FROM cf_sites WHERE zone_id = ?", (zone["zone_id"],)).fetchone():
            continue                                  # no Sentinel site in this zone: nothing to judge
        try:
            found, checked = zone_findings(conn, zone, read_zone(client, zone["zone_id"]), now)
            got = store(conn, found, checked)
            out["new"] += got["new"]
            out["resolved"] += got["resolved"]
            conn.commit()
        except cfapi.CfError as e:
            conn.rollback()
            out["failed"] += 1
            errors.append(f"{zone['name']}: {e}")
    resolve_orphans(conn)
    conn.execute("UPDATE cf_conns SET last_ok = ?, last_error = ? WHERE id = ?",
                 (db_now(), "; ".join(errors)[:300] or None, cid))
    conn.commit()
    return out
```

Add `exposure, hostaudit` to the imports of `sentinel/cloudflare.py` (`from . import access, auth, cfapi, ctwatch,
exposure, hostaudit, secretbox`). In `sentinel/routes/cfadmin.py`, inside `cf_admin_delete`'s lambda, call
`cloudflare.resolve_orphans(conn)` after `cloudflare.delete(conn, cid)` (return the name):
`lambda row: (cloudflare.delete(conn, cid), cloudflare.resolve_orphans(conn))[0]`.

- [ ] **Step 4: run** — `tests/test_cf_daily.py` (Task 6 tests), `tests/test_exposure*.py`, `tests/test_cf_admin.py`.
- [ ] **Step 5: commit** — `git add sentinel/cloudflare.py sentinel/exposure.py sentinel/routes/cfadmin.py tests/test_cf_daily.py` ·
  `git commit -m "feat(cloudflare): daily zone settings, DNS and certificates become exposure findings"`

---

## Task 7: Daily round — Security Insights, audit log, token expiry

**Files:** Modify `sentinel/cloudflare.py` (append; `round_conn` calls the new parts), `tests/test_cf_daily.py`
(append), `sentinel/templates/admin_cloudflare_conn.html` (an "Insights" card).

**Rules:**
- Insights: `GET /accounts/{acc}/security-center/insights?dismissed=false&per_page=100` (read `result.issues`).
  Upsert `cf_insights` by `(conn_id, issue_id)`; issues no longer listed get `resolved_at`. An issue whose `subject`
  is a mapped site, or a zone name with mapped sites, becomes a finding `cf-insight-{issue_type}` (Critical → high,
  Moderate → medium, Low → low; title = Cloudflare's `issue_type` humanised, detail = `resolve_text` +
  " (Cloudflare: Security Center > Security Insights)") on those sites; others (account level: users without
  2FA, …) appear only on the admin connection page. A 403 (token without Security Center Insights Read) is not an
  error: `last_error` notes "Security Insights: no permission" once and the round goes on.
- Audit log: `GET /accounts/{acc}/logs/audit?since=<cursor>&before=<now>&limit=100` (v2; cursor kv
  `cf_audit:<conn_id>`, first run = now − 1 day; at most 3 pages). An entry with a zone that has mapped sites becomes
  ONE grouped event per (server, project scope) per round: source `cloudflare`, kind `cf_change`, severity `low`,
  title `Cloudflare: {n} change(s) on {zone}`, detail = up to 10 lines `HH:MM {action.type} {resource.product or
  type} ({actor.type})` — the actor's e-mail is **not** copied (personal data of the client's staff; the Cloudflare
  audit log has it). Link `/admin/cloudflare/{cid}` for staff; the event appears on the project timeline through the
  `events` table (`timeline._events`) with the project scope of the zone's sites on that server.
- Token expiry: when `expiring(row)` is not empty and `expiry_warned` is older than 7 days (or NULL): one event per
  server of `servers_of(cid)` (server 1 when none), source `cloudflare`, kind `cf_token_expiring`, severity
  `medium`, scope `server`, title `Cloudflare token of {name} expires on {date}`, detail "Make a new token
  (docs/runbooks/cloudflare.md) and replace it on /admin/cloudflare." Set `expiry_warned = now`.

- [ ] **Step 1: failing tests** (append to `tests/test_cf_daily.py`):

```python
INSIGHTS = {"count": 3, "issues": [
    {"id": "i1", "issue_type": "always_use_https_not_enabled", "issue_class": "always_use_https_not_enabled",
     "severity": "Moderate", "subject": "alpha.example.com", "dismissed": False,
     "resolve_text": "Turn on Always Use HTTPS.", "timestamp": "2026-11-30T10:00:00Z"},
    {"id": "i2", "issue_type": "user_without_mfa", "severity": "Critical", "subject": "someone@example.com",
     "dismissed": False, "resolve_text": "Require 2FA.", "timestamp": "2026-11-30T10:00:00Z"},
    {"id": "i3", "issue_type": "exposed_infrastructure", "severity": "Low", "subject": "example.com",
     "dismissed": False, "resolve_text": "Check.", "timestamp": "2026-11-30T10:00:00Z"}]}
AUDIT = [{"id": "a1", "action": {"type": "update", "result": "success", "time": "2026-12-01T03:10:00Z"},
          "actor": {"type": "user", "email": "staff@client.example"},
          "resource": {"type": "zone_setting", "product": "ssl"}, "zone": {"id": Z1, "name": "example.com"}},
         {"id": "a2", "action": {"type": "create", "time": "2026-12-01T03:20:00Z"}, "actor": {"type": "token"},
          "resource": {"product": "dns_records"}, "zone": {"id": Z1, "name": "example.com"}}]


def test_insights_become_findings_or_stay_on_the_admin_page(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", ok(INSIGHTS))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    got = open_keys(c)
    assert (1, "alpha.example.com", "cf-insight-always_use_https_not_enabled") in got
    assert (2, "gamma.example.com", "cf-insight-exposed_infrastructure") in got      # zone-wide: every site
    assert not any("user_without_mfa" in k[2] for k in got)
    assert c.execute("SELECT COUNT(*) FROM cf_insights WHERE resolved_at IS NULL").fetchone()[0] == 3
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", ok({"count": 0, "issues": []}))
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert c.execute("SELECT COUNT(*) FROM cf_insights WHERE resolved_at IS NULL").fetchone()[0] == 0
    assert not any(k[2].startswith("cf-insight") for k in open_keys(c))


def test_insights_without_permission_do_not_fail_the_round(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/security-center/insights", (403, {"success": False, "errors": [
        {"code": 10000, "message": "Authentication error"}]}))
    cid = connect(s, c, fake)
    out = cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    assert out["failed"] == 0
    assert "Security Insights" in (c.execute("SELECT last_error FROM cf_conns").fetchone()[0] or "")


def test_audit_log_becomes_grouped_events_without_emails(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/logs/audit", ok(AUDIT))
    cid = connect(s, c, fake)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW)
    ev = c.execute("SELECT * FROM events WHERE kind = 'cf_change'").fetchall()
    assert {(r["server_id"], r["scope"]) for r in ev} >= {(1, "alpha"), (2, "gamma")}
    assert all("2 changes" in r["title"] for r in ev)
    assert not any("staff@client.example" in (r["detail"] + r["title"]) for r in ev)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW + dt.timedelta(minutes=1))
    params = [x[2] for x in fake.calls if x[1].endswith("/logs/audit")]
    assert params[-1]["since"] > params[0]["since"]                  # the cursor moved


def test_token_expiry_warns_once_a_week(env):
    s, c = env
    fake = standard()
    fake.on("GET", f"/accounts/{ACC}/tokens/verify",
            ok({"id": "t1", "status": "active", "expires_on": "2026-12-20T00:00:00Z"}))
    cid = connect(s, c, fake)
    for days in (0, 1, 8):
        cloudflare.round_conn(c, s, cid, transport=fake.transport, now=NOW + dt.timedelta(days=days))
    ev = c.execute("SELECT * FROM events WHERE kind = 'cf_token_expiring'").fetchall()
    assert len({r["ts"][:10] for r in ev}) == 2 and {r["scope"] for r in ev} == {"server"}
```

(`round_conn(..., now=)` passes `now` to the expiry check and the audit cursor, so the tests stay deterministic.
Group the audit entries per zone, then fan out per server and per project scope: alpha and beta sites are
different projects on server 1 → two events there, plus one on server 2.)

- [ ] **Step 2: run, expect failure.**

- [ ] **Step 3: implement** — append to `sentinel/cloudflare.py`:

```python
INSIGHT_SEV = {"critical": "high", "moderate": "medium", "low": "low"}
AUDIT_PAGES, AUDIT_LINES = 3, 10


def _sites_of_subject(conn, cid: int, subject: str) -> list:
    subject = (subject or "").lower().strip()
    return conn.execute(
        "SELECT s.server_id, s.site, z.name AS zone FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
        " WHERE z.conn_id = ? AND (s.site = ? OR z.name = ?)", (cid, subject, subject)).fetchall()


def insights(conn, cid: int, client: cfapi.Client, acc: str, now: str) -> tuple[dict, dict, str]:
    """(found per server, checked per server, note): upsert cf_insights, findings for the mapped subjects."""
    try:
        d = client.get(f"/accounts/{acc}/security-center/insights", {"dismissed": "false", "per_page": 100})
    except cfapi.CfError as e:
        if e.status in (401, 403):
            return {}, {}, "Security Insights: no permission"
        raise
    issues = [i for i in ((d.get("result") or {}).get("issues") or []) if isinstance(i, dict) and i.get("id")]
    ids = set()
    found: dict[int, list] = {}
    for i in issues:
        ids.add(str(i["id"])[:64])
        sev = INSIGHT_SEV.get(str(i.get("severity", "")).lower(), "low")
        itype = re.sub(r"[^a-z0-9_]", "", str(i.get("issue_type", "")).lower())[:60] or "other"
        conn.execute(
            "INSERT INTO cf_insights(conn_id, issue_id, subject, issue_type, severity, text, first_seen, last_seen)"
            " VALUES(?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(conn_id, issue_id) DO UPDATE SET last_seen = excluded.last_seen,"
            " severity = excluded.severity, text = excluded.text, resolved_at = NULL",
            (cid, str(i["id"])[:64], str(i.get("subject", ""))[:253], itype, sev,
             str(i.get("resolve_text", ""))[:500], now, now))
        for r in _sites_of_subject(conn, cid, str(i.get("subject", ""))):
            found.setdefault(r["server_id"], []).append(_f(
                r["site"], f"cf-insight-{itype}", sev, f"Cloudflare Security Insights: {itype.replace('_', ' ')}",
                f"{str(i.get('resolve_text', ''))[:400]} (Cloudflare: Security Center > Security Insights)",
                zone=r["zone"], issue=str(i["id"])[:64]))
    for r in conn.execute("SELECT issue_id FROM cf_insights WHERE conn_id = ? AND resolved_at IS NULL",
                          (cid,)).fetchall():
        if r[0] not in ids:
            conn.execute("UPDATE cf_insights SET resolved_at = ? WHERE conn_id = ? AND issue_id = ?", (now, cid, r[0]))
    checked: dict[int, set] = {}
    for r in conn.execute("SELECT s.server_id, s.site FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
                          " WHERE z.conn_id = ?", (cid,)):
        checked.setdefault(r[0], set()).add(r[1])
    return found, checked, ""
```

`store()` must only resolve the `cf-insight-` findings from the insights call and only the non-insight `cf-` findings
from the zone calls: give `store` a `prefix` parameter (`store(conn, found, checked, insight=False)`), and filter the
resolve query with `check_key LIKE 'cf-insight-%'` when `insight` else `check_key LIKE 'cf-%' AND check_key NOT LIKE
'cf-insight-%'`. Update the Task 6 call sites accordingly (the Task 6 tests stay green).

```python
def audit_log(conn, cid: int, client: cfapi.Client, acc: str, now: dt.datetime) -> int:
    key = f"cf_audit:{cid}"
    since = kv_get(conn, key) or (now - dt.timedelta(days=1)).isoformat(timespec="seconds")
    before = now.isoformat(timespec="seconds")
    rows: list = []
    cursor = None
    for _ in range(AUDIT_PAGES):
        params = {"since": since, "before": before, "limit": 100, **({"cursor": cursor} if cursor else {})}
        d = client.get(f"/accounts/{acc}/logs/audit", params)
        rows += [r for r in d.get("result") or [] if isinstance(r, dict)]
        cursor = (d.get("result_info") or {}).get("cursor")
        if not cursor:
            break
    by_zone: dict[str, list] = {}
    for r in rows:
        z = (r.get("zone") or {}).get("id")
        if z:
            by_zone.setdefault(str(z), []).append(r)
    n = 0
    for zid, items in by_zone.items():
        sites = conn.execute("SELECT s.server_id, s.site, z.name FROM cf_sites s JOIN cf_zones z ON"
                             " z.zone_id = s.zone_id WHERE s.zone_id = ? AND z.conn_id = ?", (zid, cid)).fetchall()
        if not sites:
            continue
        lines = []
        for r in sorted(items, key=lambda r: str((r.get("action") or {}).get("time", "")))[:AUDIT_LINES]:
            a, res = r.get("action") or {}, r.get("resource") or {}
            lines.append(f"{str(a.get('time', ''))[11:16]} {str(a.get('type', ''))[:30]} "
                         f"{str(res.get('product') or res.get('type') or '')[:40]} ({str((r.get('actor') or {}).get('type', ''))[:12]})")
        title = f"Cloudflare: {len(items)} change{'s' if len(items) != 1 else ''} on {sites[0]['name']}"
        targets: dict[tuple[int, str], None] = {}
        for s in sites:
            targets[(s["server_id"], hostaudit.vhost_scope(conn, s["server_id"]).get(s["site"]) or "server")] = None
        for sid, scope in targets:
            hostaudit.add_event(conn, "cloudflare", "cf_change", "low", title, "\n".join(lines),
                                f"/admin/cloudflare/{cid}", db_now(), scope, sid)
            n += 1
    kv_set(conn, key, before)
    return n


def expiry_warning(conn, row, now: dt.datetime) -> int:
    kinds = expiring(row, now)
    if not kinds:
        return 0
    last = row["expiry_warned"]
    if last and now - dt.datetime.fromisoformat(last) < dt.timedelta(days=7):
        return 0
    when = row["token_expires" if "read" in kinds else "write_expires"][:10]
    sids = servers_of(conn, row["id"]) or {1}
    for sid in sorted(sids):
        hostaudit.add_event(conn, "cloudflare", "cf_token_expiring", "medium",
                            f"Cloudflare token of {row['name']} expires on {when}",
                            "Make a new token (docs/runbooks/cloudflare.md) and replace it on /admin/cloudflare.",
                            f"/admin/cloudflare/{row['id']}", now.isoformat(timespec="seconds"), "server", sid)
    conn.execute("UPDATE cf_conns SET expiry_warned = ? WHERE id = ?", (now.isoformat(timespec="seconds"), row["id"]))
    return len(sids)
```

Imports: `from .db import kv_get, kv_set`. In `round_conn`, after the zone loop and before `resolve_orphans`:

```python
    acc = conn.execute("SELECT account_id FROM cf_conns WHERE id = ?", (cid,)).fetchone()[0]
    stamp = now.isoformat(timespec="seconds")
    for name, step in (("Security Insights", lambda: _insights_step(conn, cid, client, acc, stamp, errors)),
                       ("audit log", lambda: audit_log(conn, cid, client, acc, now))):
        try:
            step()
            conn.commit()
        except cfapi.CfError as e:
            conn.rollback()
            errors.append(f"{name}: {e}")
    expiry_warning(conn, conn.execute("SELECT * FROM cf_conns WHERE id = ?", (cid,)).fetchone(), now)
```

with

```python
def _insights_step(conn, cid, client, acc, stamp, errors) -> None:
    found, checked, note = insights(conn, cid, client, acc, stamp)
    if note:
        errors.append(note)
        return
    store(conn, found, checked, insight=True)
```

A 403 on the audit log is reported the same way ("audit log: no permission") and does not count as a failed zone.
Note: `errors` feeds `last_error` only; `out["failed"]` counts zones.

Admin connection page: card "Security Insights" — open `cf_insights` rows of the connection (Severity chip,
Type, Subject, Text), empty text "Cloudflare reports nothing." Add the query to `cfadmin._detail` (`insights=`).

- [ ] **Step 4: run** — `tests/test_cf_daily.py`, `tests/test_cf_admin.py`.
- [ ] **Step 5: commit** — `git add sentinel/cloudflare.py sentinel/routes/cfadmin.py sentinel/templates/admin_cloudflare_conn.html tests/test_cf_daily.py` ·
  `git commit -m "feat(cloudflare): Security Insights, account audit log and token expiry warnings"`

---

## Task 8: Origin bypass probe

**Files:** Modify `sentinel/cloudflare.py`, `tests/test_cf_daily.py` (append).

**Rule:** for at most `ORIGIN_PROBES = 30` proxied sites per round (stable order, cursor kv `cf_origin_cursor`),
whose `cf_sites.origin` holds a public address (`exposure.public_ip`): `exposure.tls_info(site, addr,
wait=exposure.LIMITER.wait)`. If the TLS handshake with the site's name succeeds directly at the origin
(`info["connect"] and not info["error"]`) → finding `cf-origin-open` (medium): title "The origin answers HTTPS
directly at {addr}", detail "Visitors and attackers can skip Cloudflare (and its WAF and blocks). Allow only
Cloudflare's addresses on ports 80 and 443 at the origin, or turn on Authenticated Origin Pulls." If it does not
connect → the finding resolves. This is the same kind of probe the exposure check already makes (TLS handshake
to the site's own address); nothing else is sent. Probe only when `cf_sites.proxied = 1`.

- [ ] **Step 1: failing test** (append):

```python
def test_origin_probe(env, monkeypatch):
    s, c = env
    monkeypatch.setattr(cloudflare, "public_ip", lambda ip: True)    # the fake DNS uses documentation addresses
    fake = standard()
    cid = connect(s, c, fake)
    asked = []

    def tls(host, ip, wait=None, timeout=None):
        asked.append((host, ip))
        return {"connect": host == "alpha.example.com", "error": "", "days_left": 50}
    cloudflare.round_conn(c, s, cid, transport=fake.transport, tls=tls, now=NOW)
    assert ("alpha.example.com", "203.0.113.10") in asked
    assert ("host.example.com", "203.0.113.10") not in asked          # DNS-only: nothing to bypass
    assert (1, "alpha.example.com", "cf-origin-open") in open_keys(c)
    cloudflare.round_conn(c, s, cid, transport=fake.transport, tls=lambda *a, **k: {"connect": False,
                                                                                   "error": "refused"}, now=NOW)
    assert (1, "alpha.example.com", "cf-origin-open") not in open_keys(c)
```

(`exposure.public_ip("203.0.113.10")` is false — TEST-NET-3 is not global — so every other test never probes; the
fake DNS uses documentation addresses on purpose so nothing real is ever named.)

- [ ] **Step 2: run, expect failure.**
- [ ] **Step 3: implement** — `round_conn(conn, settings, cid, transport=None, now=None, tls=None)`; after the zone
  loop: `origin_probe(conn, cid, tls or exposure.tls_info)`:

```python
ORIGIN_PROBES = 30
public_ip = exposure.public_ip


def origin_probe(conn, cid: int, tls) -> int:
    rows = conn.execute(
        "SELECT s.server_id, s.site, s.origin, z.name AS zone FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
        " WHERE z.conn_id = ? AND s.proxied = 1 AND s.origin IS NOT NULL ORDER BY s.server_id, s.site", (cid,)).fetchall()
    key = f"cf_origin_cursor:{cid}"
    start = int(kv_get(conn, key) or 0) % max(len(rows), 1)
    todo = (rows[start:] + rows[:start])[:ORIGIN_PROBES]
    kv_set(conn, key, str((start + len(todo)) % max(len(rows), 1)))
    found: dict[int, list] = {}
    checked: dict[int, set] = {}
    for r in todo:
        addr = next((a for a in r["origin"].split(",") if public_ip(a)), None)
        if addr is None:
            continue
        info = tls(r["site"], addr, wait=exposure.LIMITER.wait)
        checked.setdefault(r["server_id"], set()).add(r["site"])
        if info.get("connect") and not info.get("error"):
            found.setdefault(r["server_id"], []).append(_f(
                r["site"], "cf-origin-open", "medium", f"The origin answers HTTPS directly at {addr}",
                "Visitors and attackers can skip Cloudflare (and its WAF and blocks). Allow only Cloudflare's addresses"
                " on ports 80 and 443 at the origin, or turn on Authenticated Origin Pulls.", zone=r["zone"], addr=addr))
    store(conn, found, checked, only="cf-origin-open")
    return sum(len(v) for v in found.values())
```

Generalise `store`'s resolve filter into `only: str | None` (exact key) / `insight: bool` / default (all other
`cf-` keys except `cf-origin-open` and `cf-insight-%`). Keep the earlier tests green.

- [ ] **Step 4: run** — `tests/test_cf_daily.py`.
- [ ] **Step 5: commit** — `git add sentinel/cloudflare.py tests/test_cf_daily.py` ·
  `git commit -m "feat(cloudflare): prove an origin bypass with one TLS handshake per proxied site"`

---

## Task 9: Daily scheduling, watcher hook, retention

**Files:** Modify `sentinel/cloudflare.py`, `sentinel/watch.py` (add lines), `tests/test_cf_daily.py` (append).

**Interfaces:** `cloudflare.HOUR = 4`; `cloudflare.due(conn, now)`; `cloudflare.start_if_due(settings, now=None,
spawn=None) -> bool`; `cloudflare.run_round(settings, transport=None, tls=None, now=None) -> dict`;
`cloudflare.purge(conn, now) -> dict`; `cloudflare.running()`.

- [ ] **Step 1: failing tests** (append):

```python
def test_due_once_a_day_after_four(env):
    s, c = env
    spawned = []
    assert not cloudflare.start_if_due(s, now=NOW, spawn=spawned.append)      # no connection yet
    connect(s, c, standard())
    early = NOW.replace(hour=3)
    assert not cloudflare.due(c, early) and cloudflare.due(c, NOW)
    assert cloudflare.start_if_due(s, now=NOW, spawn=spawned.append) and spawned
    assert not cloudflare.start_if_due(s, now=NOW, spawn=spawned.append)
    off = dataclasses.replace(s, cloudflare=False)                             # Settings is frozen
    assert not cloudflare.start_if_due(off, now=NOW + dt.timedelta(days=1), spawn=spawned.append)


def test_run_round_every_connection_and_bad_key_is_one_error(env, monkeypatch):
    s, c = env
    fake = standard()
    cid = connect(s, c, fake)
    out = cloudflare.run_round(s, transport=fake.transport, tls=lambda *a, **k: {"connect": False}, now=NOW)
    assert out["conns"] == 1 and out["failed"] == 0
    other = dataclasses.replace(s, secrets_key="x" * 64)                # the key changed: cannot decrypt
    out = cloudflare.run_round(other, transport=fake.transport, now=NOW)
    assert out["failed"] == 1
    assert "SENTINEL_SECRETS_KEY" in c.execute("SELECT last_error FROM cf_conns").fetchone()[0]


def test_purge(env):
    s, c = env
    old, new = "2026-10-01T00:00:00+00:00", "2026-11-30T00:00:00+00:00"
    for ts in (old, new):
        c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts) VALUES('z', 1, 'a', ?)", (ts,))
        c.execute("INSERT INTO cf_hooks(conn_id, received_at) VALUES(1, ?)", (ts,))
    c.execute("INSERT INTO cf_counts(zone_id, server_id, site, hour, action, source, country, n, exact)"
              " VALUES('z', 1, 'a', '2025-09-01T00', 'block', 'waf', 'RO', 1, 0)")
    got = cloudflare.purge(c, NOW)
    assert got == {"events": 1, "counts": 1, "hooks": 0, "insights": 0}
    assert c.execute("SELECT COUNT(*) FROM cf_events").fetchone()[0] == 1
```

- [ ] **Step 2: run, expect failure.**
- [ ] **Step 3: implement** — copy `ctwatch`'s shape (lines 176–248):

```python
HOUR = 4
EVENTS_DAYS, COUNTS_DAYS, HOOKS_DAYS, INSIGHTS_DAYS = 30, 400, 90, 90
_lock = threading.Lock()


def running() -> bool:
    return _lock.locked()


def purge(conn, now: dt.datetime) -> dict:
    def before(days):
        return (now - dt.timedelta(days=days)).isoformat(timespec="seconds")
    out = {"events": conn.execute("DELETE FROM cf_events WHERE ts < ?", (before(EVENTS_DAYS),)).rowcount,
           "counts": conn.execute("DELETE FROM cf_counts WHERE hour < ?", (before(COUNTS_DAYS)[:13],)).rowcount,
           "hooks": conn.execute("DELETE FROM cf_hooks WHERE received_at < ?", (before(HOOKS_DAYS),)).rowcount,
           "insights": conn.execute("DELETE FROM cf_insights WHERE resolved_at IS NOT NULL AND resolved_at < ?",
                                    (before(INSIGHTS_DAYS),)).rowcount}
    return out


def run_round(settings, transport=None, tls=None, now: dt.datetime | None = None) -> dict:
    if not _lock.acquire(blocking=False):
        return {}
    now = now or dt.datetime.now(dt.timezone.utc)
    out = {"conns": 0, "failed": 0}
    conn = connect(settings.db_path)
    try:
        for row in conn.execute("SELECT * FROM cf_conns WHERE enabled = 1 ORDER BY id").fetchall():
            out["conns"] += 1
            try:
                round_conn(conn, settings, row["id"], transport=transport, now=now, tls=tls)
            except secretbox.SecretError:
                conn.rollback()
                out["failed"] += 1
                conn.execute("UPDATE cf_conns SET last_error = ? WHERE id = ?",
                             ("cannot decrypt the token: was SENTINEL_SECRETS_KEY changed?", row["id"]))
                conn.commit()
            except Exception:  # noqa: BLE001  one account must not end the round
                conn.rollback()
                out["failed"] += 1
                log.warning("cloudflare: the round of connection %s failed", row["id"], exc_info=True)
        purge(conn, now)
        conn.commit()
        log.info("cloudflare: daily round done: %(conns)d accounts, %(failed)d failed", out)
        return out
    finally:
        conn.close()
        _lock.release()


def due(conn, now: dt.datetime | None = None) -> bool:
    now = now or dt.datetime.now(dt.timezone.utc)
    return now.hour >= HOUR and kv_get(conn, "cf_daily_last") != now.date().isoformat()


def start_if_due(settings, now: dt.datetime | None = None, spawn=None) -> bool:
    if not settings.cloudflare:
        return False
    now = now or dt.datetime.now(dt.timezone.utc)
    conn = connect(settings.db_path)
    try:
        if not conn.execute("SELECT 1 FROM cf_conns WHERE enabled = 1").fetchone():
            return False
        if not due(conn, now) or running():
            return False
        kv_set(conn, "cf_daily_last", now.date().isoformat())
        conn.commit()
    finally:
        conn.close()
    (spawn or _spawn)(settings)
    return True


def _spawn(settings) -> None:
    threading.Thread(target=run_round, args=(settings,), name="sentinel-cloudflare", daemon=True).start()
```

Imports: `from .db import connect, kv_get, kv_set`. The `log.warning(..., exc_info=True)` traceback cannot hold a
token: `cfapi` scrubs its texts and tokens are never arguments of functions that raise (they live in `Client`).

`sentinel/watch.py`: imports, after line 15 add `from . import cloudflare   # Cloudflare plan`; in `start()`, after the
`ctwatch.start_if_due` block (lines ~239–243), add:

```python
            try:   # Cloudflare plan: the daily account round runs in its own thread (sentinel/cloudflare.py)
                if cloudflare.start_if_due(settings):
                    log.info("watch: daily Cloudflare round started")
            except Exception:  # noqa: BLE001
                log.exception("starting the Cloudflare round failed")
```

- [ ] **Step 4: run** — `tests/test_cf_daily.py tests/test_watch*.py`.
- [ ] **Step 5: commit** — `git add sentinel/cloudflare.py sentinel/watch.py tests/test_cf_daily.py` ·
  `git commit -m "feat(cloudflare): daily round in the watcher, retention of raw events and webhooks"`

---

## Task 10: Edge events poll (GraphQL)

**Files:** Create `sentinel/cfedge.py`, `tests/test_cf_edge.py`. Modify `sentinel/watch.py` (add lines).

**Rules (spec R8–R9):**
- Every `EVERY = 15` minutes (kv `cf_poll_last`), in its own thread `sentinel-cf-edge`, for every enabled connection
  and every zone of it that has at least one mapped site.
- Window per zone: from kv `cf_ev:<zone_id>` (first time: now − 1 h) to now − 1 min; never longer than 6 h (older
  gaps are skipped, not back-filled: Free keeps few rows and the daily numbers stay "estimates").
- Query A (all plans): the zone's `settings { firewallEventsAdaptiveGroups { enabled } }` and
  `firewallEventsAdaptive(limit: 1000, filter: {datetime_geq, datetime_lt, action_in}, orderBy: [datetime_DESC])
  { action source clientIP clientCountryName clientRequestHTTPHost clientRequestPath datetime rayName sampleInterval }`.
  Each row → `cf_events` (weight = `sampleInterval` or 1; `cve` = `agentscan.exploit_of(path)[0]` when it names a
  CVE; `server_id`/`site` from `cf_sites` by exact host, else `server_id = 0`, `site = host`).
- `cf_zones.groups` = the `enabled` flag. When 0: `cf_counts` gets the weighted rows (exact 0). When 1: query B
  `firewallEventsAdaptiveGroups(limit: 5000, filter: {...}) { count dimensions { action source clientCountryName
  clientRequestHTTPHost datetimeHour } }` → `cf_counts` (exact 1), and the sampled rows feed only `cf_events`.
- `cf_counts` upsert adds (`n = n + excluded.n`): windows never overlap.
- Actions kept: `BLOCKED = ("block", "connection_close", "drop")`, `CHALLENGED = ("challenge", "jschallenge",
  "managed_challenge")` (the `action_in` filter; names as in the GraphQL schema's `action` enum — verify the list
  against the dataset docs once and keep the tuple in one place).
- Text fields are cut (path 300, host 253, country 2, source/action 40, ray 40); IPs pass `ipaddress.ip_address`
  or the row is dropped.

- [ ] **Step 1: failing tests** — `tests/test_cf_edge.py`:

```python
"""Cloudflare plan Tasks 10–12: the edge events poll, the site card and IP lines, attacked now."""
import datetime as dt

import pytest

from sentinel import cfedge, cloudflare, exposure, hostaudit
from tests.cf_fake import ACC, KEY, TOKEN, Z1, standard
from tests.roles_fixture import make_roles_db

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
SITES2 = {"gamma.example.com": "gamma"}
NOW = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.timezone.utc)
EVAL = "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"


def ev(host, path="/", ip="198.51.100.20", action="block", source="waf", country="RO", minute=30, every=1):
    return {"action": action, "source": source, "clientIP": ip, "clientCountryName": country,
            "clientRequestHTTPHost": host, "clientRequestPath": path, "datetime": f"2026-12-01T11:{minute:02d}:00Z",
            "rayName": "8f00aa", "sampleInterval": every}


def gql(rows, groups=None, enabled=False):
    def answer(req, body):
        if "firewallEventsAdaptiveGroups(" in body["query"]:
            return {"data": {"viewer": {"zones": [{"firewallEventsAdaptiveGroups": groups or []}]}}, "errors": None}
        return {"data": {"viewer": {"zones": [{"settings": {"firewallEventsAdaptiveGroups": {"enabled": enabled}},
                                                "firewallEventsAdaptive": rows}]}}, "errors": None}
    return answer


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope",
                        lambda conn, sid=1: dict(SITES1) if sid == 1 else dict(SITES2) if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1 if srv["id"] == 1 else SITES2))
    s, c = make_roles_db(tmp_path, cloudflare=True, secrets_key=KEY)
    fake = standard()
    cloudflare.add(c, s, name="Redwood", account_id=ACC, token=TOKEN, by="own", transport=fake.transport)
    c.commit()
    return s, c, fake


def test_free_zone_rows_weighted_mapped_and_tagged(env):
    s, c, fake = env
    fake.on("POST", "/graphql", gql([ev("alpha.example.com", EVAL, every=10), ev("gamma.example.com"),
                                     ev("unknown.example.com"), ev("alpha.example.com", ip="not-an-ip")]))
    out = cfedge.run_poll(s, transport=fake.transport, now=NOW)
    assert out["rows"] == 3
    rows = {(r["server_id"], r["site"]): r for r in c.execute("SELECT * FROM cf_events")}
    assert rows[(1, "alpha.example.com")]["cve"] == "CVE-2017-9841" and rows[(1, "alpha.example.com")]["weight"] == 10
    assert (2, "gamma.example.com") in rows and (0, "unknown.example.com") in rows
    n = c.execute("SELECT n, exact FROM cf_counts WHERE site = 'alpha.example.com'").fetchone()
    assert tuple(n) == (10, 0)
    window = [b["variables"] for m, p, _, b, _ in fake.calls if p == "/graphql"][0]
    assert window["since"] == "2026-12-01T10:59:00Z" and window["until"] == "2026-12-01T11:59:00Z"


def test_pro_zone_uses_groups_for_counts(env):
    s, c, fake = env
    groups = [{"count": 1234, "dimensions": {"action": "block", "source": "waf", "clientCountryName": "CN",
                                             "clientRequestHTTPHost": "alpha.example.com",
                                             "datetimeHour": "2026-12-01T11:00:00Z"}}]
    fake.on("POST", "/graphql", gql([ev("alpha.example.com")], groups, enabled=True))
    cfedge.run_poll(s, transport=fake.transport, now=NOW)
    assert tuple(c.execute("SELECT n, exact FROM cf_counts WHERE site = 'alpha.example.com'").fetchone()) == (1234, 1)
    assert c.execute("SELECT groups FROM cf_zones WHERE zone_id = ?", (Z1,)).fetchone()[0] == 1


def test_window_moves_and_is_capped(env):
    s, c, fake = env
    fake.on("POST", "/graphql", gql([]))
    cfedge.run_poll(s, transport=fake.transport, now=NOW)
    cfedge.run_poll(s, transport=fake.transport, now=NOW + dt.timedelta(days=2))
    w = [b["variables"] for m, p, _, b, _ in fake.calls if p == "/graphql"]
    assert w[-1]["since"] == "2026-12-03T05:59:00Z"                    # 6 h at most


def test_due_every_fifteen_minutes(env):
    s, c, fake = env
    spawned = []
    assert cfedge.start_if_due(s, now=NOW, spawn=spawned.append)
    assert not cfedge.start_if_due(s, now=NOW + dt.timedelta(minutes=10), spawn=spawned.append)
    assert cfedge.start_if_due(s, now=NOW + dt.timedelta(minutes=16), spawn=spawned.append)
```

- [ ] **Step 2: run, expect failure.**
- [ ] **Step 3: implement** — `sentinel/cfedge.py`:

```python
"""Edge security events from Cloudflare (Cloudflare plan Tasks 10–12): a 15-minute GraphQL poll into cf_events
(sampled rows, ≤30 days) and cf_counts (hourly counts, exact on Pro+), and the read models for the site page, the
IP page, the MCP tool and the "attacked now" escalation."""
from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import threading

from . import access, agentscan, cfapi, cloudflare, secretbox
from .db import connect, kv_get, kv_set

log = logging.getLogger(__name__)
EVERY = dt.timedelta(minutes=15)
FIRST, MAX_WINDOW, LAG = dt.timedelta(hours=1), dt.timedelta(hours=6), dt.timedelta(minutes=1)
LIMIT, GROUP_LIMIT = 1000, 5000
BLOCKED = ("block", "connection_close", "drop")
CHALLENGED = ("challenge", "jschallenge", "managed_challenge")
_lock = threading.Lock()

Q_EVENTS = """query($zone: string!, $since: Time!, $until: Time!, $actions: [string!], $limit: uint64!) {
  viewer { zones(filter: {zoneTag: $zone}) {
    settings { firewallEventsAdaptiveGroups { enabled } }
    firewallEventsAdaptive(limit: $limit, orderBy: [datetime_DESC],
      filter: {datetime_geq: $since, datetime_lt: $until, action_in: $actions}) {
      action source clientIP clientCountryName clientRequestHTTPHost clientRequestPath datetime rayName sampleInterval
    } } } }"""
Q_GROUPS = """query($zone: string!, $since: Time!, $until: Time!, $actions: [string!], $limit: uint64!) {
  viewer { zones(filter: {zoneTag: $zone}) {
    firewallEventsAdaptiveGroups(limit: $limit,
      filter: {datetime_geq: $since, datetime_lt: $until, action_in: $actions}) {
      count dimensions { action source clientCountryName clientRequestHTTPHost datetimeHour }
    } } } }"""


def _z(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso(cf_time: str) -> str:
    return dt.datetime.fromisoformat(str(cf_time).replace("Z", "+00:00")).isoformat(timespec="seconds")


def _count(conn, zid, sid, site, hour, action, source, country, n, exact) -> None:
    conn.execute("INSERT INTO cf_counts(zone_id, server_id, site, hour, action, source, country, n, exact)"
                 " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(zone_id, server_id, site, hour, action, source, country)"
                 " DO UPDATE SET n = n + excluded.n, exact = excluded.exact",
                 (zid, sid, site, hour, action, source, country, n, exact))


def poll_zone(conn, client: cfapi.Client, zone, now: dt.datetime) -> int:
    zid = zone["zone_id"]
    key = f"cf_ev:{zid}"
    until = now - LAG
    last = kv_get(conn, key)
    since = dt.datetime.fromisoformat(last) if last else until - FIRST
    since = max(since, until - MAX_WINDOW)
    if since >= until:
        return 0
    var = {"zone": zid, "since": _z(since), "until": _z(until), "actions": [*BLOCKED, *CHALLENGED], "limit": LIMIT}
    z = ((client.graphql(Q_EVENTS, var).get("viewer") or {}).get("zones") or [{}])[0]
    groups = int(bool((((z.get("settings") or {}).get("firewallEventsAdaptiveGroups")) or {}).get("enabled")))
    conn.execute("UPDATE cf_zones SET groups = ? WHERE zone_id = ?", (groups, zid))
    hosts: dict[str, list[tuple[int, str]]] = {}
    for r in conn.execute("SELECT server_id, site FROM cf_sites WHERE zone_id = ?", (zid,)):
        hosts.setdefault(r[1], []).append((r[0], r[1]))
    n = 0
    for e in z.get("firewallEventsAdaptive") or []:
        try:
            ip = str(ipaddress.ip_address(str(e.get("clientIP", ""))))
            ts = _iso(e["datetime"])
        except (ValueError, KeyError):
            continue
        host = str(e.get("clientRequestHTTPHost") or "").lower()[:253]
        path = str(e.get("clientRequestPath") or "")[:300]
        hit = agentscan.exploit_of(path)
        cve = hit[0] if hit and hit[0].upper().startswith("CVE-") else None
        weight = max(int(e.get("sampleInterval") or 1), 1)
        action, source = str(e.get("action", ""))[:40], str(e.get("source", ""))[:40]
        country = str(e.get("clientCountryName") or "")[:2]
        for sid, site in hosts.get(host) or [(0, host)]:
            conn.execute("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, cve,"
                         " ray, weight) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (zid, sid, site, ts, action, source, ip, country, path, cve,
                          str(e.get("rayName") or "")[:40], weight))
            if not groups:
                _count(conn, zid, sid, site, ts[:13], action, source, country, weight, 0)
        n += 1
    if groups:
        var["limit"] = GROUP_LIMIT
        zg = ((client.graphql(Q_GROUPS, var).get("viewer") or {}).get("zones") or [{}])[0]
        for g in zg.get("firewallEventsAdaptiveGroups") or []:
            d = g.get("dimensions") or {}
            host = str(d.get("clientRequestHTTPHost") or "").lower()[:253]
            try:
                hour = _iso(d["datetimeHour"])[:13]
            except (ValueError, KeyError):
                continue
            for sid, site in hosts.get(host) or [(0, host)]:
                _count(conn, zid, sid, site, hour, str(d.get("action", ""))[:40], str(d.get("source", ""))[:40],
                       str(d.get("clientCountryName") or "")[:2], int(g.get("count") or 0), 1)
    kv_set(conn, key, until.isoformat(timespec="seconds"))
    return n


def run_poll(settings, transport=None, now: dt.datetime | None = None) -> dict:
    if not _lock.acquire(blocking=False):
        return {}
    now = now or dt.datetime.now(dt.timezone.utc)
    out = {"zones": 0, "rows": 0, "failed": 0}
    conn = connect(settings.db_path)
    try:
        for row in conn.execute("SELECT * FROM cf_conns WHERE enabled = 1 ORDER BY id").fetchall():
            try:
                client = cfapi.Client(cloudflare.token(conn, settings, row["id"]), transport=transport)
            except secretbox.SecretError:
                out["failed"] += 1
                continue                       # the daily round reports it on the admin page
            for zone in conn.execute("SELECT * FROM cf_zones WHERE conn_id = ? AND zone_id IN"
                                     " (SELECT zone_id FROM cf_sites) ORDER BY name", (row["id"],)).fetchall():
                out["zones"] += 1
                try:
                    out["rows"] += poll_zone(conn, client, zone, now)
                    conn.commit()
                except cfapi.CfError as e:
                    conn.rollback()
                    out["failed"] += 1
                    log.warning("cloudflare: events of zone %s: %s", zone["name"], e)
        return out
    finally:
        conn.close()
        _lock.release()


def due(conn, now: dt.datetime) -> bool:
    last = kv_get(conn, "cf_poll_last")
    return not last or now - dt.datetime.fromisoformat(last) >= EVERY


def start_if_due(settings, now: dt.datetime | None = None, spawn=None) -> bool:
    if not settings.cloudflare:
        return False
    now = now or dt.datetime.now(dt.timezone.utc)
    conn = connect(settings.db_path)
    try:
        if not conn.execute("SELECT 1 FROM cf_conns WHERE enabled = 1").fetchone():
            return False
        if not due(conn, now) or _lock.locked():
            return False
        kv_set(conn, "cf_poll_last", now.isoformat(timespec="seconds"))
        conn.commit()
    finally:
        conn.close()
    (spawn or _spawn)(settings)
    return True


def _spawn(settings) -> None:
    threading.Thread(target=run_poll, args=(settings,), name="sentinel-cf-edge", daemon=True).start()
```

`sentinel/watch.py`: add the import `from . import cfedge   # Cloudflare plan` and, after the Task 9 block in `start()`:

```python
            try:   # Cloudflare plan: edge security events every 15 minutes (sentinel/cfedge.py)
                cfedge.start_if_due(settings)
            except Exception:  # noqa: BLE001
                log.exception("starting the Cloudflare events poll failed")
```

- [ ] **Step 4: run** — `tests/test_cf_edge.py`.
- [ ] **Step 5: commit** — `git add sentinel/cfedge.py sentinel/watch.py tests/test_cf_edge.py` ·
  `git commit -m "feat(cloudflare): 15-minute poll of edge security events (sampled rows, exact counts on Pro+)"`

---

## Task 11: Site card and IP page lines

**Files:**
- Modify: `sentinel/cfedge.py` (append), `sentinel/routes/site.py` (add one kwarg line), `sentinel/web.py` (add one
  kwarg line in `ip_page`), `sentinel/templates/site.html` (add a card after line 85), `sentinel/templates/ip.html`
  (add a card before `{% if spread %}`, line ~41)
- Create: `tests/test_cf_scope.py`; append to `tests/test_cf_edge.py`

**Interfaces:**
- `cfedge.site_card(conn, server_id, site, now=None) -> dict | None` → `None` when the site is in no connected zone;
  else `{"zone", "plan", "exact", "proxied", "blocked", "challenged", "sources": [(source, n)], "countries":
  [(cc, n)], "paths": [(path, n, cve)], "ips": [(ip, n)]}` over the last 24 h, top 5 each. Counts from `cf_counts`,
  paths and IPs from `cf_events` (weighted).
- `cfedge.ip_lines(conn, user, ip, now=None) -> list[dict]` → `{"slug", "site", "n", "last", "about"}` for the last 30
  days, only sites the user may see (`access.visible_servers` + `routes.exposure.allowed_sites`), `server_id = 0`
  rows never.

- [ ] **Step 1: failing tests.** Append to `tests/test_cf_edge.py`:

```python
def seed_events(c):
    rows = [(Z1, 1, "alpha.example.com", "2026-12-01T11:30:00+00:00", "block", "waf", "198.51.100.20", "RO", EVAL,
             "CVE-2017-9841", 10),
            (Z1, 1, "alpha.example.com", "2026-12-01T11:31:00+00:00", "managed_challenge", "securitylevel",
             "198.51.100.21", "CN", "/", None, 10),
            (Z1, 2, "gamma.example.com", "2026-12-01T11:32:00+00:00", "block", "firewallCustom", "198.51.100.20",
             "RO", "/x", None, 1),
            (Z1, 1, "alpha.example.com", "2026-10-01T11:30:00+00:00", "block", "waf", "198.51.100.20", "RO", "/",
             None, 1)]
    c.executemany("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, cve, weight)"
                  " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    for zid, sid, site, ts, action, source, ip, cc, path, cve, w in rows:
        c.execute("INSERT INTO cf_counts VALUES(?, ?, ?, ?, ?, ?, ?, ?, 0) ON CONFLICT DO UPDATE SET n = n + excluded.n",
                  (zid, sid, site, ts[:13], action, source, cc, w))
    c.commit()


def test_site_card(env):
    s, c, fake = env
    seed_events(c)
    card = cfedge.site_card(c, 1, "alpha.example.com", now=NOW)
    assert card["blocked"] == 10 and card["challenged"] == 10 and card["exact"] is False
    assert (EVAL, 10, "CVE-2017-9841") in card["paths"]
    assert card["plan"] == "free" and ("RO", 10) in card["countries"]
    assert cfedge.site_card(c, 1, "nowhere.example.net", now=NOW) is None


def test_ip_lines(env):
    s, c, fake = env
    seed_events(c)
    from tests.roles_fixture import user
    lines = cfedge.ip_lines(c, user(c, "own"), "198.51.100.20", now=NOW)
    assert {(x["slug"], x["site"], x["n"]) for x in lines} == {("redwood-staging", "alpha.example.com", 10),
                                                               ("meridian", "gamma.example.com", 1)}
    assert all(x["about"] for x in lines)                              # Free zone: weighted sample
    mm = cfedge.ip_lines(c, user(c, "mm"), "198.51.100.20", now=NOW)
    assert {x["slug"] for x in mm} == {"redwood-staging"}                # mm manages server 1 only
```

`tests/test_cf_scope.py`:

```python
"""Cloudflare plan: who sees Cloudflare data (spec R14). Extended by Task 16 (MCP)."""
import pytest

from sentinel import cloudflare, exposure, hostaudit
from tests.cf_fake import ACC, KEY, TOKEN, standard
from tests.roles_fixture import as_user, roles_app
from tests.test_cf_edge import seed_events
from tests.test_exposure_web import finding

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
S = "/s/redwood-staging"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES1) if sid == 1 else
                        {"gamma.example.com": "gamma"} if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1) if srv["id"] == 1 else
                        ["gamma.example.com"])
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key=KEY)
    srv = dict(c.execute("SELECT * FROM servers WHERE id = 1").fetchone())
    exposure.sync(c, srv, [finding("alpha.example.com", "git-head"), finding("beta.example.com", "git-head")],
                  set(SITES1), SITES1)
    for site in SITES1:
        exposure.save_site(c, 1, site)
    cloudflare.add(c, s, name="Redwood", account_id=ACC, token=TOKEN, by="own", transport=standard().transport)
    seed_events(c)
    return a, s, c


def test_viewer_sees_cloudflare_only_for_his_sites(env):
    a, s, c = env
    vv = as_user(a, "vv")                                              # viewer of project alpha
    page = vv.get(f"{S}/site/alpha.example.com").text
    assert 'data-test="site-cloudflare"' in page and "estimate (sampled)" in page
    card = page.split('data-test="site-cloudflare"')[1].split("</section>")[0]
    assert "198.51.100.20" in card and "/ip/" not in card              # a viewer gets no IP page link
    assert vv.get(f"{S}/site/beta.example.com").status_code == 404
    assert vv.get("/admin/cloudflare").status_code == 403
    own = as_user(a, "own")
    assert f"{S}/ip/198.51.100.20" in own.get(f"{S}/site/alpha.example.com").text
    ip = own.get(f"{S}/ip/198.51.100.20").text
    assert 'data-test="ip-cloudflare"' in ip and "alpha.example.com" in ip and "gamma.example.com" in ip
    mm_ip = as_user(a, "mm").get(f"{S}/ip/198.51.100.20").text
    assert "alpha.example.com" in mm_ip and "gamma.example.com" not in mm_ip


def test_no_card_without_a_zone(env):
    a, s, c = env
    c.execute("DELETE FROM cf_sites")
    c.commit()
    assert 'data-test="site-cloudflare"' not in as_user(a, "own").get(f"{S}/site/alpha.example.com").text
```

(`finding` and the `save_site` calls copy `tests/test_sitepage.py`'s fixture; adapt if `site_or_404` needs more
for a site to exist.)

- [ ] **Step 2: run, expect failure.**
- [ ] **Step 3: implement** — append to `sentinel/cfedge.py`:

```python
TOP = 5
IP_DAYS = 30


def site_card(conn, server_id: int, site: str, now: dt.datetime | None = None) -> dict | None:
    zone = cloudflare.zone_for(conn, server_id, site)
    if zone is None:
        return None
    now = now or dt.datetime.now(dt.timezone.utc)
    since = (now - dt.timedelta(hours=24)).isoformat(timespec="seconds")
    args = (server_id, site, since[:13])
    counts = conn.execute("SELECT action, source, country, n, exact FROM cf_counts WHERE server_id = ? AND site = ?"
                          " AND hour >= ?", args).fetchall()

    def top(pairs) -> list:
        agg: dict = {}
        for k, n in pairs:
            agg[k] = agg.get(k, 0) + n
        return sorted(agg.items(), key=lambda kv: (-kv[1], str(kv[0])))[:TOP]
    ev = (server_id, site, since)
    paths = conn.execute("SELECT path, SUM(weight) n, MAX(cve) cve FROM cf_events WHERE server_id = ? AND site = ?"
                         " AND ts >= ? GROUP BY path ORDER BY n DESC, path LIMIT ?", (*ev, TOP)).fetchall()
    ips = conn.execute("SELECT ip, SUM(weight) n FROM cf_events WHERE server_id = ? AND site = ? AND ts >= ?"
                       " GROUP BY ip ORDER BY n DESC, ip LIMIT ?", (*ev, TOP)).fetchall()
    return {"zone": zone["name"], "plan": zone["plan"] or "", "exact": bool(zone["groups"]),
            "proxied": zone["proxied"],
            "blocked": sum(r["n"] for r in counts if r["action"] in BLOCKED),
            "challenged": sum(r["n"] for r in counts if r["action"] in CHALLENGED),
            "sources": top((r["source"], r["n"]) for r in counts),
            "countries": top((r["country"] or "–", r["n"]) for r in counts),
            "paths": [(r["path"], r["n"], r["cve"]) for r in paths], "ips": [(r["ip"], r["n"]) for r in ips]}


def ip_lines(conn, user, ip: str, now: dt.datetime | None = None) -> list[dict]:
    from .routes import exposure as exposure_page
    now = now or dt.datetime.now(dt.timezone.utc)
    since = (now - dt.timedelta(days=IP_DAYS)).isoformat(timespec="seconds")
    out = []
    for srv in access.visible_servers(conn, user):
        allowed = exposure_page.allowed_sites(conn, user, srv)
        for r in conn.execute(
                "SELECT e.site, SUM(e.weight) n, MAX(e.ts) last, MIN(z.groups) g FROM cf_events e"
                " JOIN cf_zones z ON z.zone_id = e.zone_id WHERE e.ip = ? AND e.server_id = ? AND e.ts >= ?"
                " GROUP BY e.site ORDER BY n DESC", (ip, srv["id"], since)):
            if allowed is None or r["site"] in allowed:
                out.append({"slug": srv["slug"], "site": r["site"], "n": r["n"], "last": r["last"],
                            "about": not r["g"]})
    return out
```

(`ip_lines` reads `cf_events` only, so "about" is true for every line: rows are samples even on Pro. The template
says "about N times" always; keep the key for the MCP answer.)

`sentinel/routes/site.py`: inside the `h.render(...)` call, add one line after `ct_on=h.settings.ct,` (or after
the last kwarg): `cf=cfedge.site_card(conn, srv["id"], site),   # Cloudflare plan`; import
`from .. import cfedge` at the top (new line).

`sentinel/web.py` `ip_page` (line ~1596–1620): after `verdict=vline,` add
`cf=cfedge.ip_lines(conn, user, d["ip"]),   # Cloudflare plan` and the import `from . import cfedge` next to the
other module imports (new line).

`sentinel/templates/site.html`, after line 85 (`{% endif %}` closing the traffic card):

```jinja
{% if cf %}
<section class="card sec" data-test="site-cloudflare">
  <div class="card-h"><span class="tile sm">{{ ic('shield', 's') }}</span><h2>Blocked at Cloudflare</h2><span class="sub">last 24 hours · zone {{ cf.zone }}{% if not cf.exact %} · <span class="chip">estimate (sampled)</span>{% endif %}</span></div>
  {% if cf.proxied == 0 %}<div class="note sec-s">{{ ic('alert') }}<div>This site is not proxied by Cloudflare (DNS only): Cloudflare sees none of its traffic.</div></div>{% endif %}
  {% if cf.blocked or cf.challenged %}
  <dl class="kv">
    <dt>Blocked</dt><dd class="num">{{ '{:,}'.format(cf.blocked) }}</dd>
    <dt>Challenged</dt><dd class="num">{{ '{:,}'.format(cf.challenged) }}</dd>
    <dt>By</dt><dd>{% for k, n in cf.sources %}{{ k }} {{ '{:,}'.format(n) }}{% if not loop.last %} · {% endif %}{% endfor %}</dd>
    <dt>Countries</dt><dd>{% for k, n in cf.countries %}{{ k }} {{ '{:,}'.format(n) }}{% if not loop.last %} · {% endif %}{% endfor %}</dd>
  </dl>
  <div class="scroll-x"><table class="t stack">
    <thead><tr><th class="main">Path</th><th class="r">Requests</th></tr></thead>
    <tbody>{% for p, n, cve in cf.paths %}<tr><td class="main wrap mono small">{{ p }}{% if cve %} <span class="chip bad">{{ cve }}</span>{% endif %}</td><td class="r num" data-l="Requests">{{ '{:,}'.format(n) }}</td></tr>{% endfor %}</tbody>
  </table></div>
  <p class="small">Top addresses: {% for ip, n in cf.ips %}{% if host %}<a class="mono" href="{{ u('/ip/' ~ ip) }}">{{ ip }}</a>{% else %}<span class="mono">{{ ip }}</span>{% endif %} ({{ '{:,}'.format(n) }}){% if not loop.last %}, {% endif %}{% endfor %}</p>
  {% else %}
  <p class="small muted">Nothing blocked or challenged in the last 24 hours.</p>
  {% endif %}
</section>
{% endif %}
```

(Use the URL helper the template already uses for server-prefixed links — `u()` in `ip.html`/`site.html`; check
`site.html` line 9 `u(back)`.)

`sentinel/templates/ip.html`, before `{% if spread %}`:

```jinja
{% if cf %}
<section class="card sec" data-test="ip-cloudflare">
  <div class="card-h"><span class="tile sm">{{ ic('shield', 's') }}</span><h2>Cloudflare</h2><span class="sub">last 30 days</span></div>
  <ul class="plain">{% for x in cf %}<li>Cloudflare blocked or challenged this address about {{ '{:,}'.format(x.n) }} time{{ 's' if x.n != 1 }} on <a href="/s/{{ x.slug }}/site/{{ x.site }}">{{ x.site }}</a> · last {{ x.last[:16]|replace('T', ' ') }}</li>{% endfor %}</ul>
</section>
{% endif %}
```

(If `ul.plain` is not a class of the v2 CSS, use the list markup `ip.html` already uses.)

- [ ] **Step 4: run** — `tests/test_cf_edge.py tests/test_cf_scope.py tests/test_sitepage.py tests/test_style.py
  tests/test_ip*.py`.
- [ ] **Step 5: commit** — `git add sentinel/cfedge.py sentinel/routes/site.py sentinel/web.py sentinel/templates/site.html sentinel/templates/ip.html tests/test_cf_edge.py tests/test_cf_scope.py` ·
  `git commit -m "feat(cloudflare): Blocked at Cloudflare card on the site page, Cloudflare lines on the IP page"`

---

## Task 12: Attacked now (CVE paths hit at the edge)

**Files:** Modify `sentinel/cfedge.py` (append), `sentinel/cshub.py` (`refresh_attacks`, add lines),
`sentinel/escalate.py` (one text), `tests/test_cf_edge.py` (append).

**Rule:** an edge event whose path matches a known exploit (`agentscan.EXPLOITS`, tagged at ingest as `cf_events.cve`)
on a mapped site counts like a CrowdSec alert of that CVE on that server: it enters `cve_attacks` with scenario
`cloudflare: <site> <path>` (cut to 200). `v_findings_all.attacked` and `escalate.run` then do the rest — a finding
of that CVE on that server goes to priority 1 and raises the `vuln_escalated` event exactly as for CrowdSec. A CVE
hit on a server without that finding stays in `cve_attacks` (shown as "probed, not vulnerable" on Threats, like
CrowdSec's). Blocked at the edge still counts: the attacker is targeting the CVE now, and Cloudflare blocks only
what its rules know.

- [ ] **Step 1: failing test** (append to `tests/test_cf_edge.py`):

```python
def test_cve_hits_feed_cve_attacks(env):
    s, c, fake = env
    seed_events(c)
    from sentinel import cshub
    hits = cfedge.cve_hits(c, "2026-11-24T12:00:00+00:00")
    assert [(r["server_id"], r["cve"], r["n"]) for r in hits] == [(1, "CVE-2017-9841", 10)]
    assert cshub.refresh_attacks(c, at=NOW)
    row = c.execute("SELECT * FROM cve_attacks WHERE server_id = 1 AND vuln_id = 'CVE-2017-9841'").fetchone()
    assert row["scenario"].startswith("cloudflare: alpha.example.com /vendor/phpunit") and row["n"] == 10
    assert not cshub.refresh_attacks(c, at=NOW)                        # nothing changed: no write
```

- [ ] **Step 2: run, expect failure.**
- [ ] **Step 3: implement** — `sentinel/cfedge.py`:

```python
def cve_hits(conn, since: str) -> list[dict]:
    """(server_id, cve, f, l, n, scenario) of edge events on mapped sites that aimed at a known CVE since `since`."""
    out = []
    for r in conn.execute("SELECT server_id, cve, MIN(ts) f, MAX(ts) l, SUM(weight) n FROM cf_events"
                          " WHERE cve IS NOT NULL AND server_id != 0 AND ts >= ? GROUP BY server_id, cve"
                          " ORDER BY server_id, cve", (since,)):
        last = conn.execute("SELECT site, path FROM cf_events WHERE server_id = ? AND cve = ? AND ts >= ?"
                            " ORDER BY ts DESC LIMIT 1", (r["server_id"], r["cve"], since)).fetchone()
        out.append({"server_id": r["server_id"], "cve": r["cve"], "f": r["f"], "l": r["l"], "n": r["n"],
                    "scenario": f"cloudflare: {last['site']} {last['path']}"[:200]})
    return out
```

`sentinel/cshub.py`, in `refresh_attacks`, after line 108 (`                w[3] = r["scenario"]`, the end of the
CrowdSec loop) and before `have = {...}`, add:

```python
    from . import cfedge      # Cloudflare plan: CVE paths hit at the edge count too (late import: no cycle)
    for r in cfedge.cve_hits(conn, since):
        w = want.setdefault((r["server_id"], r["cve"]), [r["f"], r["l"], 0, r["scenario"]])
        w[0], w[1], w[2] = min(w[0], r["f"]), max(w[1], r["l"]), w[2] + r["n"]
        if r["l"] >= w[1]:
            w[3] = r["scenario"]
```

`sentinel/escalate.py` line 62 — the one changed line of this plan outside `cshub` (no test asserts the old text):

```diff
-        out.append(("attacked", "being attacked now (CrowdSec)"))
+        out.append(("attacked", "being attacked now (CrowdSec or Cloudflare)"))
```

- [ ] **Step 4: run** — `tests/test_cf_edge.py tests/test_cshub*.py tests/test_escalat*.py` (the existing
  CrowdSec tests must stay green; timestamps: `cs_alerts.created_at` and `cf_events.ts` are both
  `YYYY-MM-DDTHH:MM:SS+00:00`, so `min`/`max` compare correctly — verify one `created_at` value in a cshub test).
- [ ] **Step 5: commit** — `git add sentinel/cfedge.py sentinel/cshub.py sentinel/escalate.py tests/test_cf_edge.py` ·
  `git commit -m "feat(cloudflare): exploit paths hit at the edge mark the CVE as attacked now"`

---

## Task 13: Webhooks

**Files:** Create `sentinel/cfhooks.py`, `sentinel/routes/cfhooks.py`, `tests/test_cf_hooks.py`. Modify (add lines)
`sentinel/web.py` (import + register next to the Task 5 lines), `sentinel/templates/admin_cloudflare_conn.html`
("Last webhooks" list, 10 rows of `cf_hooks`).

**Endpoint (spec R12):** `POST /hooks/cloudflare/{hook_id}` — no login, no CSRF; authenticated by the header
`cf-webhook-auth`, whose SHA-256 must equal `cf_conns.hook_hash` (`hmac.compare_digest`). Order of checks and answers:

1. `request.scope.get("root_path")` (a `/s/<slug>/` prefix) → 404; `hook_id` not 32 hex, unknown, connection
   disabled or no secret made yet → 404.
2. More than `RATE = 60` requests in the last minute for this connection (all answers count) → 429.
3. Header missing or wrong → 401, and one audit row `cloudflare webhook refused` (`#cid`, client address) at most
   once a minute per connection.
4. `Content-Length` over `MAX_BODY = 65536`, or the streamed body grows past it → 413.
5. Not JSON, or not an object, or `data` present and not an object → 400.
6. Store `cf_hooks` (`INSERT OR IGNORE`; a repeat of `(correlation, alert_event)` is ignored and makes no event).
   Without `alert_type` (Cloudflare's "test" message when a destination is saved) → stored with `alert_type =
   'test'`, no event. Otherwise one event per (server, project scope) of the target: source `cloudflare`, kind
   `cf_alert`, severity by `alert_type` (`*ddos*` → high; `*security_insights*`, `*security_events*`, `*ssl*`,
   `*certificate*` → medium; else low; an `ALERT_STATE_EVENT_END` → low, title suffix " — ended"); title
   `Cloudflare: {name or alert_type}{ on target}`, detail `text` (≤500 chars), link the site page when the target is
   a mapped site else `/admin/cloudflare/{cid}`. Target = `data.target_hostname` or first of `data.hostnames` or
   `data.zone_name`; mapped by exact site, else every mapped site of that zone of this connection; nothing mapped →
   every server of the connection with scope `server` (staff only); no server at all → stored with `mapped = 0`.
7. Answer 204, empty body.

Strings stored from the payload are cut (name 120, text 500, alert_type 80, correlation 80, target 253) and the raw
body is never stored or logged.

- [ ] **Step 1: failing tests** — `tests/test_cf_hooks.py`:

```python
"""Cloudflare plan Task 13: POST /hooks/cloudflare/<id>."""
import json

import pytest
from fastapi.testclient import TestClient

from sentinel import cfhooks, cloudflare, exposure, hostaudit
from tests.cf_fake import ACC, KEY, TOKEN, standard
from tests.roles_fixture import roles_app

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
DDOS = {"name": "HTTP DDoS Attack Alert", "text": "We detected a DDoS attack on alpha.example.com",
        "data": {"attack_id": "x1", "target_hostname": "alpha.example.com", "zone_name": "example.com",
                 "requests_per_second": 12000},
        "ts": 1764590400, "account_id": ACC, "alert_type": "advanced_ddos_attack_l7_alert",
        "alert_correlation_id": "corr-1", "alert_event": "ALERT_STATE_EVENT_START"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES1) if sid == 1 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1) if srv["id"] == 1 else [])
    cfhooks.SEEN.clear()
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key=KEY)
    cid = cloudflare.add(c, s, name="Redwood", account_id=ACC, token=TOKEN, by="own", transport=standard().transport)
    secret = cloudflare.new_hook_secret(c, cid)
    c.commit()
    hook = c.execute("SELECT hook_id FROM cf_conns").fetchone()[0]
    return TestClient(a), c, f"/hooks/cloudflare/{hook}", secret


def post(tc, url, secret, body, **headers):
    raw = body if isinstance(body, (bytes, str)) else json.dumps(body)
    return tc.post(url, content=raw, headers={"cf-webhook-auth": secret, "content-type": "application/json",
                                              **headers})


def test_ddos_alert_becomes_a_scoped_event_once(env):
    tc, c, url, secret = env
    assert post(tc, url, secret, DDOS).status_code == 204
    assert post(tc, url, secret, DDOS).status_code == 204              # Cloudflare retried: no second event
    ev = c.execute("SELECT * FROM events WHERE kind = 'cf_alert'").fetchall()
    assert len(ev) == 1 and ev[0]["severity"] == "high" and ev[0]["scope"] == "alpha" and ev[0]["server_id"] == 1
    assert "alpha.example.com" in ev[0]["title"] and ev[0]["ref"].endswith("/site/alpha.example.com")
    end = {**DDOS, "alert_event": "ALERT_STATE_EVENT_END"}
    post(tc, url, secret, end)
    assert c.execute("SELECT severity, title FROM events WHERE kind = 'cf_alert' ORDER BY id DESC").fetchone()[0] == "low"


def test_test_message_is_stored_without_event(env):
    tc, c, url, secret = env
    assert post(tc, url, secret, {"text": "Hello World! This is a test message"}).status_code == 204
    assert c.execute("SELECT alert_type FROM cf_hooks").fetchone()[0] == "test"
    assert c.execute("SELECT COUNT(*) FROM events WHERE kind = 'cf_alert'").fetchone()[0] == 0


def test_rejects_bad_secret_big_body_and_bad_json(env):
    tc, c, url, secret = env
    assert post(tc, url, "wrong", DDOS).status_code == 401
    assert tc.post(url, content=json.dumps(DDOS)).status_code == 401
    assert post(tc, url[:-1] + ("0" if url[-1] != "0" else "1"), secret, DDOS).status_code == 404
    assert post(tc, "/hooks/cloudflare/nothex", secret, DDOS).status_code == 404
    assert post(tc, url, secret, b"{" + b" " * 70000 + b"}").status_code == 413
    assert post(tc, url, secret, "not json").status_code == 400
    assert post(tc, url, secret, "[1, 2]").status_code == 400
    assert post(tc, url, secret, {**DDOS, "data": "x"}).status_code == 400
    assert tc.post("/s/redwood-staging" + url, content=json.dumps(DDOS),
                   headers={"cf-webhook-auth": secret}).status_code == 404
    assert c.execute("SELECT COUNT(*) FROM events WHERE kind = 'cf_alert'").fetchone()[0] == 0
    audits = [r[0] for r in c.execute("SELECT detail FROM audit WHERE action = 'cloudflare webhook refused'")]
    assert len(audits) == 1 and secret not in " ".join(audits)


def test_rate_limit(env, monkeypatch):
    tc, c, url, secret = env
    monkeypatch.setattr(cfhooks, "RATE", 3)
    codes = [post(tc, url, secret, {"text": f"t{i}"}).status_code for i in range(5)]
    assert codes == [204, 204, 204, 429, 429]


def test_unmapped_target_goes_to_staff_of_the_account_servers(env):
    tc, c, url, secret = env
    body = {**DDOS, "alert_correlation_id": "corr-2",
            "data": {"target_hostname": "shop.unknown.example", "zone_name": "unknown.example"}}
    post(tc, url, secret, body)
    ev = c.execute("SELECT scope, server_id FROM events WHERE kind = 'cf_alert'").fetchall()
    assert [tuple(r) for r in ev] == [("server", 1)]
```

- [ ] **Step 2: run, expect failure.**
- [ ] **Step 3: implement** — `sentinel/cfhooks.py`:

```python
"""Cloudflare notification webhooks (Cloudflare plan Task 13): validate, store, turn into events."""
from __future__ import annotations

import collections
import hashlib
import hmac
import json
import time

from . import cloudflare, hostaudit
from .db import now as db_now

RATE, MAX_BODY = 60, 65536
SEEN: dict[int, collections.deque] = {}          # connection id → request times of the last minute
REFUSED_AT: dict[int, float] = {}


class HookError(Exception):
    def __init__(self, status: int):
        self.status = status
        super().__init__(str(status))


def throttle(cid: int, clock=time.monotonic) -> bool:
    q = SEEN.setdefault(cid, collections.deque())
    t = clock()
    while q and t - q[0] > 60:
        q.popleft()
    q.append(t)
    return len(q) > RATE


def secret_ok(row, header: str) -> bool:
    if not header or not row["hook_hash"]:
        return False
    return hmac.compare_digest(hashlib.sha256(header.encode()).hexdigest(), row["hook_hash"])


def parse(raw: bytes) -> dict:
    try:
        body = json.loads(raw)
    except ValueError:
        raise HookError(400) from None
    if not isinstance(body, dict) or not isinstance(body.get("data", {}), dict):
        raise HookError(400)
    return body


def _cut(v, n: int) -> str:
    return str(v if v is not None else "")[:n]


def severity(alert_type: str, alert_event: str) -> str:
    t = alert_type.lower()
    if alert_event.endswith("_END"):
        return "low"
    if "ddos" in t:
        return "high"
    if any(k in t for k in ("security_insights", "security_events", "ssl", "certificate")):
        return "medium"
    return "low"


def _targets(conn, cid: int, target: str, zone: str) -> list:
    rows = conn.execute("SELECT s.server_id, s.site, v.slug FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
                        " JOIN servers v ON v.id = s.server_id WHERE z.conn_id = ? AND s.site = ?",
                        (cid, target)).fetchall()
    if rows or not zone:
        return rows
    return conn.execute("SELECT s.server_id, s.site, v.slug FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
                        " JOIN servers v ON v.id = s.server_id WHERE z.conn_id = ? AND z.name = ?",
                        (cid, zone)).fetchall()


def receive(conn, row, body: dict) -> int:
    """Store one notification; returns the number of events made."""
    data = body.get("data") or {}
    hosts = data.get("hostnames") if isinstance(data.get("hostnames"), list) else []
    target = _cut(data.get("target_hostname") or (hosts[0] if hosts else "") or data.get("zone_name"), 253).lower()
    zone = _cut(data.get("zone_name"), 253).lower()
    alert_type = _cut(body.get("alert_type"), 80) or "test"
    alert_event = _cut(body.get("alert_event"), 40)
    name, text = _cut(body.get("name"), 120), _cut(body.get("text"), 500)
    cur = conn.execute("INSERT OR IGNORE INTO cf_hooks(conn_id, received_at, alert_type, alert_event, correlation,"
                       " name, text, zone, target, mapped) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
                       (row["id"], db_now(), alert_type, alert_event, _cut(body.get("alert_correlation_id"), 80),
                        name, text, zone, target))
    if not cur.rowcount or alert_type == "test":
        return 0
    sev = severity(alert_type, alert_event)
    title = f"Cloudflare: {name or alert_type}{' on ' + target if target else ''}"
    title += " — ended" if alert_event.endswith("_END") else ""
    sites = _targets(conn, row["id"], target, zone)
    made: dict[tuple[int, str], str] = {}
    for s in sites:
        scope = hostaudit.vhost_scope(conn, s["server_id"]).get(s["site"]) or "server"
        made.setdefault((s["server_id"], scope), f"/s/{s['slug']}/site/{s['site']}")
    if not made:
        for sid in sorted(cloudflare.servers_of(conn, row["id"])):
            made[(sid, "server")] = f"/admin/cloudflare/{row['id']}"
    for (sid, scope), ref in made.items():
        hostaudit.add_event(conn, "cloudflare", "cf_alert", sev, title, text, ref, db_now(), scope, sid)
    conn.execute("UPDATE cf_hooks SET mapped = ? WHERE id = ?", (int(bool(sites)), cur.lastrowid))
    return len(made)
```

(Check how existing event links are stored — `exposure.PAGE` links are server-relative without `/s/<slug>`; if
`ref` must be relative to the server prefix, store `/site/<site>` and let the link helper add the prefix. Match
what `ctwatch` does: `ref=f"{exposure.PAGE}/site/{site}"`. Adjust the test's `endswith` accordingly.)

`sentinel/routes/cfhooks.py`:

```python
"""POST /hooks/cloudflare/<hook_id> (Cloudflare plan Task 13): Cloudflare notification webhooks. No session; the
secret header authenticates. See sentinel/cfhooks.py for the checks."""
from __future__ import annotations

import time
from contextlib import closing

from fastapi import Request, Response
from starlette.concurrency import run_in_threadpool

from .. import cfapi, cfhooks, db

PATH = "/hooks/cloudflare/{hook_id}"


async def read_body(request: Request) -> bytes:
    if int(request.headers.get("content-length") or 0) > cfhooks.MAX_BODY:
        raise cfhooks.HookError(413)
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > cfhooks.MAX_BODY:
            raise cfhooks.HookError(413)
    return raw


def register(app, h) -> None:
    @app.post(PATH)
    async def cf_hook(request: Request, hook_id: str):
        if request.scope.get("root_path") or not cfapi.ID.match(hook_id or ""):
            return Response(status_code=404)
        ip = h.client_ip(request)
        header = request.headers.get("cf-webhook-auth", "")

        def check():
            with closing(db.connect(h.settings.db_path)) as conn:
                row = conn.execute("SELECT * FROM cf_conns WHERE hook_id = ? AND enabled = 1", (hook_id,)).fetchone()
                if row is None or not row["hook_hash"]:
                    return None, 404
                if cfhooks.throttle(row["id"]):
                    return None, 429
                if not cfhooks.secret_ok(row, header):
                    last = cfhooks.REFUSED_AT.get(row["id"], -1e9)
                    if time.monotonic() - last > 60:
                        cfhooks.REFUSED_AT[row["id"]] = time.monotonic()
                        db.audit(conn, None, ip, "cloudflare webhook refused", f"#{row['id']}")
                        conn.commit()
                    return None, 401
                return dict(row), 0
        row, status = await run_in_threadpool(check)
        if status:
            return Response(status_code=status)
        try:
            body = cfhooks.parse(await read_body(request))
        except cfhooks.HookError as e:
            return Response(status_code=e.status)

        def store():
            with closing(db.connect(h.settings.db_path)) as conn:
                cfhooks.receive(conn, row, body)
                conn.commit()
        await run_in_threadpool(store)
        return Response(status_code=204)
```

`receive` reads `row["id"]`, `row["hook_hash"]` only, so a dict works. `sentinel/web.py`: import
`from .routes import cfhooks as cfhooks_routes   # Cloudflare plan` and register
`cfhooks_routes.register(app, h)       # POST /hooks/cloudflare/<id> (Cloudflare plan)` next to the Task 5 lines.

Check once that no middleware of `web.py` redirects unauthenticated POSTs to the login page or demands a CSRF
token for every POST (grep `@app.middleware`); the MCP endpoint (`sentinel/routes/mcp.py`) proves session-less POSTs
work — follow it.

- [ ] **Step 4: run** — `tests/test_cf_hooks.py`, `tests/test_links_crawl.py` (POST routes are not crawled).
- [ ] **Step 5: commit** — `git add sentinel/cfhooks.py sentinel/routes/cfhooks.py sentinel/web.py sentinel/templates/admin_cloudflare_conn.html tests/test_cf_hooks.py` ·
  `git commit -m "feat(cloudflare): notification webhooks with secret header, size and rate limits"`

---

## Task 14: Edge block: model and execution

**Files:**
- Create: `sentinel/cfblock.py`, `tests/test_cf_block.py`
- Modify: `sentinel/cfapi.py` (`Client.call` body may be a list), `sentinel/watch.py` (add lines), `tests/cf_fake.py`
  (add `writable(fake)`)

**Interfaces:**
- `cfblock.may(conn, user, cid) -> bool` — owner, or `manager` (`access.member_role`) on **every** server of
  `cloudflare.servers_of(conn, cid)`; a connection with no mapped site → only the owner.
- `cfblock.propose(conn, settings, cid, kind, raw, hours, user, reason="", ip="") -> str` (block id; one audit
  "cloudflare block proposed"; an open duplicate returns its id without a new row or audit).
- `cfblock.approve(conn, settings, bid, user, code, ip="", session=None) -> None` (fresh code; audit
  "cloudflare block approved"); `cfblock.reject(conn, bid, user, ip="")` (audit "cloudflare block rejected");
  `cfblock.expire(conn, settings, now=None) -> int`.
- `cfblock.run_queued(settings, transport=None, now=None, pause=time.sleep) -> int` — executes queued rows and
  lifts expired timed blocks; returns how many rows changed state.
- `cfblock.active(conn, cid, net) -> sqlite3.Row | None`, `cfblock.BlockError`.

Rulings in this task (spec R12): the proposer may approve his own proposal only if `actions.approve` allows it
(read it; mirror whatever it does). The rule is appended after the zone's existing custom rules (no `position`):
Sentinel never overrides a client's own skip/allow rules. `429` (Cloudflare: one pending bulk operation per
account) leaves the row `queued` for the next turn; any other API error makes it `failed` with the scrubbed text.

- [ ] **Step 1: extend the fake.** Append to `tests/cf_fake.py`:

```python
LIST_ID, RULESET = "b" * 32, "c" * 32


def writable(fake: FakeCF, rules: list | None = None, list_exists: bool = False) -> FakeCF:
    """Write-token routes: verify, lists, items (bulk op completes at once), zone entrypoints (404 = none yet)."""
    items: list = []
    fake.items = items
    fake.on("GET", f"/accounts/{ACC}/rules/lists",
            ok([{"id": LIST_ID, "name": "sentinel_block", "kind": "ip"}] if list_exists else []))
    fake.on("POST", f"/accounts/{ACC}/rules/lists", ok({"id": LIST_ID, "name": "sentinel_block", "kind": "ip"}))

    def add(req, body):
        for b in body:
            items.append({"id": f"i{len(items)}", "ip": b["ip"], "comment": b.get("comment", "")})
        return ok({"operation_id": "op1"})

    def search(req, body):
        q = req.url.params.get("search", "")
        return ok([i for i in items if i["ip"] == q])

    def delete(req, body):
        gone = {x["id"] for x in body["items"]}
        items[:] = [i for i in items if i["id"] not in gone]
        return ok({"operation_id": "op2"})
    fake.on("POST", f"/accounts/{ACC}/rules/lists/{LIST_ID}/items", add)
    fake.on("GET", f"/accounts/{ACC}/rules/lists/{LIST_ID}/items", search)
    fake.on("DELETE", f"/accounts/{ACC}/rules/lists/{LIST_ID}/items", delete)
    fake.on("GET", f"/accounts/{ACC}/rules/lists/bulk_operations/op[12]", ok({"id": "op1", "status": "completed"}))
    for z in (Z1, Z2):
        if rules is None:
            fake.on("GET", f"/zones/{z}/rulesets/phases/http_request_firewall_custom/entrypoint",
                    (404, err(10003, "not found")))
        else:
            fake.on("GET", f"/zones/{z}/rulesets/phases/http_request_firewall_custom/entrypoint",
                    ok({"id": RULESET, "rules": rules}))
        fake.on("PUT", f"/zones/{z}/rulesets/phases/http_request_firewall_custom/entrypoint", ok({"id": RULESET}))
        fake.on("POST", f"/zones/{z}/rulesets/{RULESET}/rules", ok({"id": RULESET}))
    return fake
```

- [ ] **Step 2: failing tests** — `tests/test_cf_block.py`:

```python
"""Cloudflare plan Task 14: approval-gated edge blocks (sentinel/cfblock.py, spec R12)."""
import datetime as dt
import pyotp
import pytest

from sentinel import access, cfblock, cloudflare, exposure, hostaudit
from tests.cf_fake import ACC, KEY, LIST_ID, TOKEN, WRITE, Z1, standard, writable
from tests.roles_fixture import as_user, roles_app, user

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
IP = "198.51.100.20"
NOW = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.timezone.utc)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope", lambda conn, sid=1: dict(SITES1) if sid == 1 else
                        {"gamma.example.com": "gamma"} if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1) if srv["id"] == 1 else
                        ["gamma.example.com"])
    fake = writable(standard())
    a, s, c = roles_app(tmp_path, cloudflare=True, secrets_key=KEY)
    cid = cloudflare.add(c, s, name="Redwood", account_id=ACC, token=TOKEN, by="own", transport=fake.transport)
    cloudflare.set_write(c, s, cid, WRITE, transport=fake.transport)
    c.commit()
    return a, s, c, cid, fake


def code(a, name):
    tc = as_user(a, name)                              # gives the user a TOTP secret
    return pyotp.TOTP(tc.secret).now()


def test_protected_and_wide_nets_refused(env):
    a, s, c, cid, fake = env
    own = user(c, "own")
    for raw, text in (("10.0.0.1", "private"), ("198.51.0.0/16", "too wide"), ("nonsense", "not an IP"),
                      ("11.22.33.44", "cannot be blocked")):
        with pytest.raises(cfblock.BlockError, match=text):
            cfblock.propose(c, s, cid, "block", raw, 24, own)
    with pytest.raises(cfblock.BlockError, match="duration"):
        cfblock.propose(c, s, cid, "block", IP, 5, own)
    with pytest.raises(cfblock.BlockError, match="not blocked"):
        cfblock.propose(c, s, cid, "unblock", IP, 0, own)
    assert c.execute("SELECT COUNT(*) FROM cf_blocks").fetchone()[0] == 0


def test_no_write_token_no_proposal(env):
    a, s, c, cid, fake = env
    cloudflare.clear_write(c, cid)
    with pytest.raises(cfblock.BlockError, match="write token"):
        cfblock.propose(c, s, cid, "block", IP, 24, user(c, "own"))


def test_approval_needs_fresh_code_and_a_manager_of_every_mapped_server(env):
    a, s, c, cid, fake = env
    # the zone maps sites of server 1 (redwood-staging) and server 2 (meridian): mm manages only server 1
    assert cloudflare.servers_of(c, cid) == {1, 2}
    mm, own = user(c, "mm"), user(c, "own")
    with pytest.raises(cfblock.BlockError, match="manager of every server"):
        cfblock.propose(c, s, cid, "block", IP, 24, mm)
    bid = cfblock.propose(c, s, cid, "block", IP, 24, own, reason="scanner")
    assert cfblock.propose(c, s, cid, "block", IP, 24, own) == bid          # open duplicate: same id
    mm_code = code(a, "mm")
    with pytest.raises(cfblock.BlockError, match="manager of every server"):
        cfblock.approve(c, s, bid, user(c, "mm"), mm_code)
    access.set_member(c, mm["id"], 2, "manager", "test")
    c.commit()
    with pytest.raises(cfblock.BlockError, match="code"):
        cfblock.approve(c, s, bid, user(c, "mm"), "000000")
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare action refused'").fetchone()[0] == 1
    cfblock.approve(c, s, bid, user(c, "mm"), code(a, "mm"))
    row = c.execute("SELECT * FROM cf_blocks WHERE id = ?", (bid,)).fetchone()
    assert row["status"] == "queued" and row["decided_by"] == "mm"
    acts = [r[0] for r in c.execute("SELECT action FROM audit WHERE action LIKE 'cloudflare block%' ORDER BY id")]
    assert acts == ["cloudflare block proposed", "cloudflare block approved"]


def test_run_queued_creates_list_and_rule_then_adds_and_lifts(env):
    a, s, c, cid, fake = env
    bid = cfblock.propose(c, s, cid, "block", IP, 24, user(c, "own"))
    cfblock.approve(c, s, bid, user(c, "own"), code(a, "own"))
    c.commit()
    assert cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None) == 1
    row = c.execute("SELECT * FROM cf_blocks WHERE id = ?", (bid,)).fetchone()
    assert row["status"] == "done" and row["expires_at"].startswith("2026-12-02T12:00")
    assert [i["ip"] for i in fake.items] == [IP]
    assert c.execute("SELECT list_id FROM cf_conns").fetchone()[0] == LIST_ID
    puts = [x for x in fake.calls if x[0] == "PUT"]
    assert puts and puts[0][3]["rules"][0]["expression"] == "ip.src in $sentinel_block"
    assert all(x[4] == f"Bearer {WRITE}" for x in fake.calls if x[0] in ("PUT", "POST", "DELETE"))
    assert cfblock.active(c, cid, IP)["id"] == bid
    # a day later the watcher lifts it on its own (no approval), audited
    assert cfblock.run_queued(s, transport=fake.transport, now=NOW + dt.timedelta(hours=25),
                              pause=lambda x: None) >= 1
    assert fake.items == []
    assert c.execute("SELECT status FROM cf_blocks WHERE id = ?", (bid,)).fetchone()[0] == "lifted"
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare block lifted'").fetchone()[0] == 1


def test_existing_rule_is_reused_and_busy_account_waits(env):
    a, s, c, cid, fake = env
    writable(fake, rules=[{"id": "r1", "ref": "sentinel_block", "expression": "ip.src in $sentinel_block"}],
             list_exists=True)
    fake.on("POST", f"/accounts/{ACC}/rules/lists/{LIST_ID}/items", (429, {"success": False, "errors": [
        {"code": 10000, "message": "pending bulk operation"}]}))
    bid = cfblock.propose(c, s, cid, "block", IP, 0, user(c, "own"))
    cfblock.approve(c, s, bid, user(c, "own"), code(a, "own"))
    c.commit()
    cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None)
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "queued"          # tried again next turn
    assert not [x for x in fake.calls if x[0] == "PUT"]                                    # entrypoint exists
    assert f"/zones/{Z1}/rulesets/{'c' * 32}/rules" not in fake.paths("POST")              # rule already there
    assert f"/accounts/{ACC}/rules/lists" not in fake.paths("POST")                        # list found by name


def test_protected_at_execution_time_fails_the_row(env, monkeypatch):
    a, s, c, cid, fake = env
    bid = cfblock.propose(c, s, cid, "block", IP, 24, user(c, "own"))
    cfblock.approve(c, s, bid, user(c, "own"), code(a, "own"))
    c.commit()
    monkeypatch.setattr(cfblock.actions, "protected", lambda *a, **k: "now on the never-block list")
    cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None)
    row = c.execute("SELECT status, result FROM cf_blocks").fetchone()
    assert row["status"] == "failed" and "never-block" in row["result"] and fake.items == []


def test_proposals_expire(env):
    a, s, c, cid, fake = env
    cfblock.propose(c, s, cid, "block", IP, 24, user(c, "own"))
    c.execute("UPDATE cf_blocks SET proposed_at = '2026-01-01T00:00:00+00:00'")
    assert cfblock.expire(c, s) == 1
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "expired"
```

(If one user cannot spend two codes in one 30 s window, as `check_totp` may refuse a reused code with `"used"`,
reset the user's last-code column between calls the way other step-up tests do — grep `totp_last` in `tests/`.
`11.22.33.44` is in `servers.PROTECTED_IPS`; if not, use any address of `PROTECTED_IPS`.)

- [ ] **Step 3: run, expect failure** (`ModuleNotFoundError: sentinel.cfblock`).

- [ ] **Step 4: implement.** In `sentinel/cfapi.py` change the annotation of `Client.call` to
  `body: dict | list | None = None` (its own file, no behaviour change). `sentinel/cfblock.py`:

```python
"""Cloudflare plan: edge blocks at Cloudflare — proposal, fresh-code approval, execution with the write token
(spec R12). Rows live in cf_blocks, never in `actions` (those are server-bound and delivered to probes)."""
import datetime as dt
import ipaddress
import logging
import time

from . import access, actions, auth, cfapi, cloudflare, secretbox
from .db import audit, connect
from .db import now as db_now
from .hostaudit import new_request_id

log = logging.getLogger(__name__)
LIST = "sentinel_block"
PHASE = "http_request_firewall_custom"
EXPR = f"ip.src in ${LIST}"
RULE = {"action": "block", "expression": EXPR, "description": "Sentinel: approved blocks (managed by Sentinel)",
        "ref": LIST, "enabled": True}
REFUSED = "cloudflare action refused"
OPEN = ("proposed", "queued")
BULK_POLLS = 10
WHO = "Only the owner or a manager of every server of this Cloudflare account may do this."


class BlockError(Exception):
    pass


def may(conn, user, cid: int) -> bool:
    if auth.is_superadmin(user):
        return True
    sids = cloudflare.servers_of(conn, cid)
    return bool(sids) and all(access.member_role(conn, user, sid) == "manager" for sid in sids)


def _cf_ip(net) -> str:
    """How Cloudflare lists show an item: a bare address for /32 and /128, CIDR otherwise."""
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def active(conn, cid: int, net: str):
    return conn.execute("SELECT * FROM cf_blocks WHERE conn_id = ? AND net = ? AND kind = 'block'"
                        " AND status = 'done' ORDER BY done_at DESC", (cid, net)).fetchone()


def propose(conn, settings, cid: int, kind: str, raw: str, hours, user, reason: str = "", ip: str = "") -> str:
    if kind not in ("block", "unblock"):
        raise BlockError("Unknown kind.")
    row = conn.execute("SELECT * FROM cf_conns WHERE id = ? AND enabled = 1", (cid,)).fetchone()
    if row is None:
        raise BlockError("No such Cloudflare connection.")
    if not row["write_enc"]:
        raise BlockError("This connection has no write token: add one on its Cloudflare page first.")
    if not may(conn, user, cid):
        raise BlockError(WHO)
    try:
        net = actions._network(raw)
    except actions.ActionError as e:
        raise BlockError(str(e)) from None
    text = _cf_ip(net)
    if kind == "block":
        try:
            hours = int(hours)
        except (TypeError, ValueError):
            hours = -1
        if hours not in actions.BAN_HOURS:
            raise BlockError("Pick a duration from the list.")
        if why := actions.protected(settings, net, conn=conn):
            raise BlockError(f"{text} cannot be blocked: {why}")
    else:
        hours = 0
        if active(conn, cid, text) is None:
            raise BlockError(f"{text} is not blocked at Cloudflare by Sentinel.")
    dup = conn.execute("SELECT id FROM cf_blocks WHERE conn_id = ? AND net = ? AND kind = ? AND status IN (?, ?)",
                       (cid, text, kind, *OPEN)).fetchone()
    if dup:
        return dup[0]
    bid = new_request_id()
    conn.execute("INSERT INTO cf_blocks(id, conn_id, kind, net, hours, reason, status, proposed_by, proposed_at)"
                 " VALUES(?, ?, ?, ?, ?, ?, 'proposed', ?, ?)",
                 (bid, cid, kind, text, hours, (reason or "").strip()[:300], user["username"], db_now()))
    audit(conn, user["username"], ip, "cloudflare block proposed", f"{bid} {kind} {text} #{cid}")
    return bid


def _open(conn, bid: str, user):
    b = conn.execute("SELECT * FROM cf_blocks WHERE id = ?", (bid,)).fetchone()
    if b is None or b["status"] != "proposed":
        raise BlockError("This proposal is no longer open.")
    if not may(conn, user, b["conn_id"]):
        raise BlockError(WHO)
    return b


def approve(conn, settings, bid: str, user, code: str, ip: str = "", session=None) -> None:
    expire(conn, settings)
    b = _open(conn, bid, user)
    checked = auth.step_up(conn, user, ip, code, REFUSED, f"{bid} {b['kind']} {b['net']}", session=session)
    if checked == "locked":
        raise BlockError(auth.STEP_UP_TEXT["locked"])
    if checked != "ok":
        raise BlockError("Wrong or already used authenticator code.")
    if b["kind"] == "block" and (why := actions.protected(settings, ipaddress.ip_network(b["net"]), conn=conn)):
        raise BlockError(f"{b['net']} cannot be blocked: {why}")
    conn.execute("UPDATE cf_blocks SET status = 'queued', decided_by = ?, decided_at = ? WHERE id = ?",
                 (user["username"], db_now(), bid))
    audit(conn, user["username"], ip, "cloudflare block approved", f"{bid} {b['kind']} {b['net']} #{b['conn_id']}")


def reject(conn, bid: str, user, ip: str = "") -> None:
    b = _open(conn, bid, user)
    conn.execute("UPDATE cf_blocks SET status = 'rejected', decided_by = ?, decided_at = ? WHERE id = ?",
                 (user["username"], db_now(), bid))
    audit(conn, user["username"], ip, "cloudflare block rejected", f"{bid} {b['kind']} {b['net']} #{b['conn_id']}")


def expire(conn, settings, now: dt.datetime | None = None) -> int:
    now = now or dt.datetime.now(dt.timezone.utc)
    cut = (now - dt.timedelta(hours=settings.action_hours)).isoformat(timespec="seconds")
    return conn.execute("UPDATE cf_blocks SET status = 'expired' WHERE status = 'proposed' AND proposed_at < ?",
                        (cut,)).rowcount


# ---- execution (watcher) -------------------------------------------------------------------------------------

def _wait_bulk(client, acc: str, result: dict, pause) -> None:
    op = str((result.get("result") or {}).get("operation_id") or "")
    if not op:
        return
    for _ in range(BULK_POLLS):
        st = (client.get(f"/accounts/{acc}/rules/lists/bulk_operations/{op}").get("result") or {}).get("status")
        if st == "completed":
            return
        if st == "failed":
            raise cfapi.CfError(200, "Cloudflare refused the list change")
        pause(1)
    # still pending: the item lands later; Cloudflare refuses the next change with 429 until then


def _ensure_list(conn, client, row) -> str:
    if row["list_id"]:
        return cfapi.check_id(row["list_id"])
    acc = row["account_id"]
    lid = next((x["id"] for x in client.get(f"/accounts/{acc}/rules/lists").get("result") or []
                if x.get("name") == LIST and x.get("kind") == "ip"), None)
    if lid is None:
        lid = client.call("POST", f"/accounts/{acc}/rules/lists", body={
            "name": LIST, "kind": "ip", "description": "Sentinel: approved edge blocks. Managed by Sentinel."}
        )["result"]["id"]
    cfapi.check_id(lid)
    conn.execute("UPDATE cf_conns SET list_id = ? WHERE id = ?", (lid, row["id"]))
    return lid


def _ensure_rule(client, zone_id: str) -> str:
    base = f"/zones/{cfapi.check_id(zone_id)}/rulesets/phases/{PHASE}/entrypoint"
    try:
        rs = client.get(base).get("result") or {}
    except cfapi.CfError as e:
        if e.status != 404:
            raise
        client.call("PUT", base, body={"rules": [RULE]})
        return "created"
    if any(r.get("ref") == LIST or r.get("expression") == EXPR for r in rs.get("rules") or []):
        return "ok"
    try:
        client.call("POST", f"/zones/{zone_id}/rulesets/{cfapi.check_id(rs.get('id', ''))}/rules", body=RULE)
    except cfapi.CfError as e:
        if e.status == 429:
            raise
        return f"no room: {e}"[:200]                     # e.g. Free zone with 5 custom rules already
    return "added"


def _zones(conn, cid: int) -> list[str]:
    return [r[0] for r in conn.execute("SELECT DISTINCT s.zone_id FROM cf_sites s JOIN cf_zones z"
                                       " ON z.zone_id = s.zone_id WHERE z.conn_id = ?", (cid,))]


def _finish(conn, b, status: str, text: str, now: dt.datetime, **cols) -> None:
    sets = ", ".join(f"{k} = ?" for k in cols)
    conn.execute(f"UPDATE cf_blocks SET status = ?, result = ?{', ' + sets if sets else ''} WHERE id = ?",
                 (status, text[:300], *cols.values(), b["id"]))
    audit(conn, None, "", f"cloudflare block {status}", f"{b['id']} {b['kind']} {b['net']} #{b['conn_id']}")


def _execute(conn, settings, client, row, b, now, pause) -> None:
    acc = cfapi.check_id(row["account_id"])
    net = ipaddress.ip_network(b["net"])
    if b["kind"] == "block":
        if why := actions.protected(settings, net, conn=conn):
            _finish(conn, b, "failed", f"{b['net']} cannot be blocked: {why}", now)
            return
        lid = _ensure_list(conn, client, row)
        notes = []
        for z in _zones(conn, row["id"]):
            state = _ensure_rule(client, z)
            conn.execute("UPDATE cf_zones SET rule_state = ? WHERE zone_id = ?", (state, z))
            if state.startswith("no room"):
                notes.append(f"{z[:6]}…: {state}")
        r = client.call("POST", f"/accounts/{acc}/rules/lists/{lid}/items",
                        body=[{"ip": b["net"], "comment": f"Sentinel {b['id']}"}])
        _wait_bulk(client, acc, r, pause)
        until = (now + dt.timedelta(hours=b["hours"])).isoformat(timespec="seconds") if b["hours"] else None
        _finish(conn, b, "done", "; ".join(notes) or "blocked", now,
                done_at=now.isoformat(timespec="seconds"), expires_at=until)
        return
    lid = _ensure_list(conn, client, row)
    found = [i for i in client.get(f"/accounts/{acc}/rules/lists/{lid}/items", {"search": b["net"]})
             .get("result") or [] if i.get("ip") == b["net"]]
    if found:
        r = client.call("DELETE", f"/accounts/{acc}/rules/lists/{lid}/items",
                        body={"items": [{"id": i["id"]} for i in found]})
        _wait_bulk(client, acc, r, pause)
    conn.execute("UPDATE cf_blocks SET status = 'lifted' WHERE conn_id = ? AND net = ? AND kind = 'block'"
                 " AND status = 'done'", (b["conn_id"], b["net"]))
    _finish(conn, b, "done", "lifted" if found else "was not in the list", now,
            done_at=now.isoformat(timespec="seconds"))


def _lift_expired(conn, now: dt.datetime) -> int:
    n = 0
    for b in conn.execute("SELECT * FROM cf_blocks WHERE kind = 'block' AND status = 'done' AND expires_at IS NOT NULL"
                          " AND expires_at <= ?", (now.isoformat(timespec="seconds"),)).fetchall():
        if conn.execute("SELECT 1 FROM cf_blocks WHERE conn_id = ? AND net = ? AND kind = 'unblock' AND status"
                        " IN ('proposed', 'queued')", (b["conn_id"], b["net"])).fetchone():
            continue
        conn.execute("INSERT INTO cf_blocks(id, conn_id, kind, net, hours, reason, status, proposed_by, proposed_at,"
                     " decided_by, decided_at) VALUES(?, ?, 'unblock', ?, 0, 'time is up', 'queued', 'sentinel', ?,"
                     " 'sentinel', ?)", (new_request_id(), b["conn_id"], b["net"], db_now(), db_now()))
        n += 1
    return n


def run_queued(settings, transport=None, now: dt.datetime | None = None, pause=time.sleep) -> int:
    """Watcher turn: queue unblocks of expired timed blocks, then run every queued row with its account's write
    token. One account at a time; a 429 keeps the rest of that account for the next turn."""
    now = now or dt.datetime.now(dt.timezone.utc)
    conn = connect(settings.db_path)
    changed = 0
    try:
        expire(conn, settings, now)
        _lift_expired(conn, now)
        conn.commit()
        queued = conn.execute("SELECT * FROM cf_blocks WHERE status = 'queued' ORDER BY decided_at").fetchall()
        for cid in dict.fromkeys(b["conn_id"] for b in queued):
            row = conn.execute("SELECT * FROM cf_conns WHERE id = ?", (cid,)).fetchone()
            mine = [b for b in queued if b["conn_id"] == cid]
            try:
                client = cfapi.Client(cloudflare.token(conn, settings, cid, write=True),
                                      transport=transport or cloudflare.TRANSPORT)
            except (secretbox.SecretError, TypeError):
                for b in mine:
                    _finish(conn, b, "failed", "write token unavailable", now)
                    changed += 1
                conn.commit()
                continue
            for b in mine:
                try:
                    _execute(conn, settings, client, row, b, now, pause)
                    row = conn.execute("SELECT * FROM cf_conns WHERE id = ?", (cid,)).fetchone()   # list_id
                except cfapi.CfError as e:
                    conn.rollback()
                    if e.status == 429:
                        break                                 # account busy: next turn
                    _finish(conn, b, "failed", str(e), now)
                conn.commit()
                changed += 1
    finally:
        conn.close()
    return changed
```

(`cloudflare.token` raises `SecretError` when the write token is gone or the key changed; `row is None`
(connection deleted) raises `TypeError` in `_execute` — `delete` in Task 4 should also mark open `cf_blocks`
rows of the connection `rejected`; add that line to `cloudflare.delete`:
`conn.execute("UPDATE cf_blocks SET status = 'rejected', result = 'connection deleted' WHERE conn_id = ? AND status IN ('proposed', 'queued')", (cid,))`.)

`sentinel/watch.py`, in `run_once`, after the jobs-sweep block (anchor: `log.warning("jobs sweep failed: %s", e)`):

```python
        try:     # Cloudflare plan: approved edge blocks and expired timed ones (sentinel/cfblock.py)
            if settings.cloudflare:
                from . import cfblock
                if n := cfblock.run_queued(settings):
                    out["cf_blocks"] = n
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("cloudflare blocks failed: %s", e)
```

`run_queued` opens its own connection (it may wait up to `BULK_POLLS` seconds on Cloudflare; the watcher's
connection holds no write lock meanwhile because the blocks before it commit). With no `cf_blocks` row it costs
three cheap statements.

- [ ] **Step 5: run** — `tests/test_cf_block.py tests/test_cf_conns.py tests/test_cf_api.py tests/test_watch*.py`
  → all pass.
- [ ] **Step 6: commit** — `git add sentinel/cfblock.py sentinel/cfapi.py sentinel/cloudflare.py sentinel/watch.py tests/cf_fake.py tests/test_cf_block.py` ·
  `git commit -m "feat(cloudflare): approval-gated edge blocks executed with the write token"`

---

## Task 15: Edge block: pages

**Files:**
- Modify: `sentinel/routes/cfadmin.py`, `sentinel/cfblock.py` (add `for_ip`, `listing`), `sentinel/web.py` (one
  kwarg in `ip_page`), `sentinel/menu.py` (add one line), `sentinel/templates/ip.html`,
  `sentinel/templates/admin_cloudflare.html` (link)
- Create: `sentinel/templates/admin_cloudflare_blocks.html`, `tests/test_cf_block_pages.py`

**Interfaces:**
- Page `GET /admin/cloudflare-blocks` (`h.user_admin`): proposals waiting (Approve with authenticator code /
  Reject), active blocks (Lift = propose an unblock), last 50 finished rows — only connections where
  `cfblock.may(conn, user, cid)`.
- `POST /admin/cloudflare-blocks` (propose: `conn_id`, `ip`, `kind`, `hours`, `reason`, `csrf`) → 303 to the page.
- `POST /admin/cloudflare-blocks/{bid}/approve` (`code`, `csrf`), `POST /admin/cloudflare-blocks/{bid}/reject`.
- `cfblock.for_ip(conn, user, ip) -> dict | None` → `{"choices": [(cid, name)], "active": [rows]}`; `None` when the
  user may block on no connection with a write token and nothing is active for this IP on his connections.
- `cfblock.listing(conn, user) -> dict` → `{"open", "active", "history", "choices"}`.

Path ruling: `/admin/cloudflare-blocks`, not `/admin/cloudflare/blocks` — Task 5 registered
`/admin/cloudflare/{cid}` with `cid: int`, which would catch `blocks` and answer 422.

- [ ] **Step 1: failing tests** — `tests/test_cf_block_pages.py`:

```python
"""Cloudflare plan Task 15: edge block pages (IP page form, /admin/cloudflare-blocks)."""
import pyotp
import pytest

from sentinel import access, cloudflare
from tests.roles_fixture import as_user, user
from tests.test_cf_block import IP, env  # noqa: F401 - the fixture

PAGE = "/admin/cloudflare-blocks"
S = "/s/redwood-staging"


def csrf(tc):
    return tc.get(PAGE).text.split('name="csrf" value="')[1].split('"')[0]


def test_ip_page_offers_the_form_only_to_who_may(env):
    a, s, c, cid, fake = env
    page = as_user(a, "own").get(f"{S}/ip/{IP}").text
    assert 'data-test="ip-cf-block"' in page and f'action="{PAGE}"' in page
    assert 'data-test="ip-cf-block"' not in as_user(a, "mm").get(f"{S}/ip/{IP}").text  # manager of srv 1 only
    access.set_member(c, user(c, "mm")["id"], 2, "manager", "test")
    c.commit()
    assert 'data-test="ip-cf-block"' in as_user(a, "mm").get(f"{S}/ip/{IP}").text


def test_propose_approve_reject_through_the_pages(env):
    a, s, c, cid, fake = env
    own = as_user(a, "own")
    r = own.post(PAGE, data={"csrf": csrf(own), "conn_id": cid, "ip": IP, "kind": "block", "hours": 24,
                             "reason": "scanner"}, follow_redirects=False)
    assert r.status_code == 303
    bid = c.execute("SELECT id FROM cf_blocks").fetchone()[0]
    page = own.get(PAGE).text
    assert IP in page and "scanner" in page and f"{PAGE}/{bid}/approve" in page
    r = own.post(f"{PAGE}/{bid}/approve", data={"csrf": csrf(own), "code": "000000"}, follow_redirects=True)
    assert "code" in r.text.lower()
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "proposed"
    own.post(f"{PAGE}/{bid}/approve", data={"csrf": csrf(own), "code": pyotp.TOTP(own.secret).now()})
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "queued"
    bad = own.post(PAGE, data={"csrf": csrf(own), "conn_id": cid, "ip": "10.0.0.1", "kind": "block", "hours": 24},
                   follow_redirects=True)
    assert "cannot be blocked" in bad.text
    r2 = own.post(PAGE, data={"csrf": csrf(own), "conn_id": cid, "ip": "198.51.100.99", "kind": "block",
                              "hours": 24}, follow_redirects=False)
    bid2 = c.execute("SELECT id FROM cf_blocks WHERE net = '198.51.100.99'").fetchone()[0]
    own.post(f"{PAGE}/{bid2}/reject", data={"csrf": csrf(own)})
    assert c.execute("SELECT status FROM cf_blocks WHERE id = ?", (bid2,)).fetchone()[0] == "rejected"


def test_access_and_csrf(env):
    a, s, c, cid, fake = env
    for name, status in (("own", 200), ("mm", 200), ("dd", 403), ("vv", 403)):
        assert as_user(a, name).get(PAGE).status_code == status, name
    assert "No Cloudflare connection you may block on" in as_user(a, "mm").get(PAGE).text   # mm: srv 1 only
    own = as_user(a, "own")
    r = own.post(PAGE, data={"conn_id": cid, "ip": IP, "kind": "block", "hours": 24}, follow_redirects=False)
    assert r.status_code in (400, 403)
    assert c.execute("SELECT COUNT(*) FROM cf_blocks").fetchone()[0] == 0
    mm = as_user(a, "mm")
    r = mm.post(PAGE, data={"csrf": csrf(mm), "conn_id": cid, "ip": IP, "kind": "block", "hours": 24},
                follow_redirects=True)
    assert "manager of every server" in r.text
    assert c.execute("SELECT COUNT(*) FROM cf_blocks").fetchone()[0] == 0


def test_cloudflare_page_links_the_blocks_page(env):
    a, s, c, cid, fake = env
    assert f'href="{PAGE}"' in as_user(a, "own").get("/admin/cloudflare").text
```

(`check_csrf` answers 400 or 403 — read it in
`sentinel/web.py:329` and keep the exact code. If the IP page is not served for `IP` without data, seed a
`cf_events` row with `tests.test_cf_edge.seed_events(c)`.)

- [ ] **Step 2: run, expect failure** (404 on `/admin/cloudflare-blocks`).

- [ ] **Step 3: implement.** Append to `sentinel/cfblock.py`:

```python
def _mine(conn, user) -> list:
    return [r for r in conn.execute("SELECT id, name, write_enc FROM cf_conns WHERE enabled = 1 ORDER BY name")
            if may(conn, user, r["id"])]


def for_ip(conn, user, ip: str) -> dict | None:
    mine = _mine(conn, user)
    choices = [(r["id"], r["name"]) for r in mine if r["write_enc"]]
    ids = [r["id"] for r in mine]
    act = [b for b in conn.execute("SELECT b.*, c.name AS conn_name FROM cf_blocks b JOIN cf_conns c ON c.id ="
                                   " b.conn_id WHERE b.net = ? AND b.kind = 'block' AND b.status IN"
                                   " ('proposed', 'queued', 'done')", (ip,)) if b["conn_id"] in ids]
    return {"choices": choices, "active": act} if choices or act else None


def listing(conn, user) -> dict:
    ids = [r["id"] for r in _mine(conn, user)]
    rows = [r for r in conn.execute("SELECT b.*, c.name AS conn_name FROM cf_blocks b JOIN cf_conns c"
                                    " ON c.id = b.conn_id ORDER BY b.proposed_at DESC LIMIT 500")
            if r["conn_id"] in ids]
    return {"open": [r for r in rows if r["status"] in OPEN],
            "active": [r for r in rows if r["kind"] == "block" and r["status"] == "done"],
            "history": [r for r in rows if r["status"] not in OPEN][:50],
            "choices": [(r["id"], r["name"]) for r in _mine(conn, user) if r["write_enc"]]}
```

Append inside `register(app, h)` of `sentinel/routes/cfadmin.py` (add `cfblock` and `actions` to the imports):

```python
    BLOCKS = "/admin/cloudflare-blocks"

    @app.get(BLOCKS)
    def cf_blocks_page(request: Request, user=Depends(h.user_admin), conn=Depends(h.db)):
        cfblock.expire(conn, h.settings)
        conn.commit()
        return h.render(request, "admin_cloudflare_blocks.html", user, conn=conn, ban_hours=actions.BAN_HOURS,
                        **cfblock.listing(conn, user))

    def _blocks_back(request, text="", bad=False):
        if text:
            h.flash(request, text, kind="bad") if bad else h.flash(request, text)
        return RedirectResponse(BLOCKS, status_code=303)

    @app.post(BLOCKS)
    def cf_blocks_propose(request: Request, conn_id: int = Form(0), ip: str = Form(""), kind: str = Form("block"),
                          hours: str = Form("24"), reason: str = Form(""), csrf: str = Form(""),
                          user=Depends(h.user_admin), conn=Depends(h.db)):
        h.check_csrf(request, csrf)
        try:
            cfblock.propose(conn, h.settings, conn_id, kind, ip, hours, user, reason=reason, ip=h.client_ip(request))
        except cfblock.BlockError as e:
            conn.rollback()
            return _blocks_back(request, str(e), bad=True)
        conn.commit()
        return _blocks_back(request, "Proposed. A second look with an authenticator code puts it live.")

    @app.post(BLOCKS + "/{bid}/approve")
    def cf_blocks_approve(request: Request, bid: str, code: str = Form(""), csrf: str = Form(""),
                          user=Depends(h.user_admin), conn=Depends(h.db)):
        h.check_csrf(request, csrf)
        try:
            cfblock.approve(conn, h.settings, bid, user, code, ip=h.client_ip(request))
        except cfblock.BlockError as e:
            conn.commit()                       # keep the refusal audit row written by step_up
            return _blocks_back(request, str(e), bad=True)
        conn.commit()
        return _blocks_back(request, "Approved. Sentinel applies it at Cloudflare within a minute.")

    @app.post(BLOCKS + "/{bid}/reject")
    def cf_blocks_reject(request: Request, bid: str, csrf: str = Form(""), user=Depends(h.user_admin),
                         conn=Depends(h.db)):
        h.check_csrf(request, csrf)
        try:
            cfblock.reject(conn, bid, user, ip=h.client_ip(request))
        except cfblock.BlockError as e:
            conn.rollback()
            return _blocks_back(request, str(e), bad=True)
        conn.commit()
        return _blocks_back(request, "Rejected.")
```

(`cfblock.approve` raises after `step_up` already committed its refusal row inside `_one_at_a_time`; the
`conn.commit()` in the error branch is harmless and keeps it explicit.)

`sentinel/templates/admin_cloudflare_blocks.html` (copy the head, notes and table markup of
`admin_teams.html`):

```jinja
{% extends "base.html" %}
{% set css = ['server', 'admin'] %}
{% from "_m2.html" import ic, empty with context %}
{% from "_otp.html" import otp with context %}
{% block title %}Cloudflare blocks · admin{% endblock %}
{% block content %}
<div class="sv adm">
  <div class="head"><div><div class="eyebrow">Admin · Cloudflare</div><h1>Edge blocks</h1>
    <p class="sub">Addresses Sentinel blocks at Cloudflare, in the list <span class="mono">sentinel_block</span>. Every block needs a second look with an authenticator code.</p></div></div>
  {% if not choices and not open and not active and not history %}
  {{ empty('ban', 'No Cloudflare connection you may block on', 'Blocking at Cloudflare needs a connection with a write token, and the owner or a manager of every server of that account.') }}
  {% endif %}
  {% if open %}
  <section class="card flush sec-s" data-test="cf-blocks-open"><div class="card-h"><h2>Waiting for approval</h2></div>
    <table class="tbl stack"><thead><tr><th>Address</th><th>Account</th><th>What</th><th>Proposed</th><th></th></tr></thead><tbody>
    {% for b in open %}<tr>
      <td class="mono" data-l="Address">{{ b.net }}</td><td data-l="Account">{{ b.conn_name }}</td>
      <td data-l="What">{{ 'Block' if b.kind == 'block' else 'Lift' }}{% if b.kind == 'block' %} · {{ ban_hours.get(b.hours, b.hours ~ ' h') }}{% endif %}{% if b.reason %} · {{ b.reason }}{% endif %}</td>
      <td data-l="Proposed">{{ b.proposed_by }} · {{ b.proposed_at[:16]|replace('T', ' ') }}{% if b.status == 'queued' %} · <span class="chip">approved, applying</span>{% endif %}</td>
      <td class="adm-acts">{% if b.status == 'proposed' %}
        <form method="post" action="/admin/cloudflare-blocks/{{ b.id }}/approve" class="act-otp"><input type="hidden" name="csrf" value="{{ csrf }}">{{ otp('cfb-' ~ b.id) }}<button class="btn primary sm">Approve</button></form>
        <form method="post" action="/admin/cloudflare-blocks/{{ b.id }}/reject"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="btn ghost sm">Reject</button></form>
      {% endif %}</td></tr>{% endfor %}
    </tbody></table></section>
  {% endif %}
  {% if active %}
  <section class="card flush sec-s" data-test="cf-blocks-active"><div class="card-h"><h2>Blocked now</h2></div>
    <table class="tbl stack"><thead><tr><th>Address</th><th>Account</th><th>Until</th><th></th></tr></thead><tbody>
    {% for b in active %}<tr><td class="mono" data-l="Address">{{ b.net }}</td><td data-l="Account">{{ b.conn_name }}</td>
      <td data-l="Until">{{ (b.expires_at or 'no end')[:16]|replace('T', ' ') }}{% if b.result and b.result != 'blocked' %} · <span class="chip warn">{{ b.result }}</span>{% endif %}</td>
      <td class="adm-acts"><form method="post" action="/admin/cloudflare-blocks"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="conn_id" value="{{ b.conn_id }}"><input type="hidden" name="ip" value="{{ b.net }}"><input type="hidden" name="kind" value="unblock"><button class="btn ghost sm">Lift</button></form></td></tr>{% endfor %}
    </tbody></table></section>
  {% endif %}
  {% if choices %}
  <form method="post" action="/admin/cloudflare-blocks" class="adm-newtok" data-test="cf-block-new">
    <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="kind" value="block">
    <div class="frow c2">
      <label class="field">Address or range<input class="inp mono" name="ip" required maxlength="50" placeholder="198.51.100.20"></label>
      <label class="field">Account<select class="inp" name="conn_id">{% for id, name in choices %}<option value="{{ id }}">{{ name }}</option>{% endfor %}</select></label>
      <label class="field">For<select class="inp" name="hours">{% for h, t in ban_hours.items() %}<option value="{{ h }}">{{ t }}</option>{% endfor %}</select></label>
      <label class="field">Why<input class="inp" name="reason" maxlength="300"></label>
    </div>
    <div class="adm-newtok-f"><span class="hint">At most a /24 (IPv4) or /48 (IPv6). The never-block list applies.</span><button class="btn primary">Propose</button></div>
  </form>
  {% endif %}
  {% if history %}
  <section class="card flush sec-s"><div class="card-h"><h2>History</h2></div>
    <table class="tbl stack"><tbody>{% for b in history %}<tr><td class="mono">{{ b.net }}</td><td>{{ b.kind }} · {{ b.status }}</td><td>{{ b.conn_name }}</td><td>{{ b.decided_by or b.proposed_by }} · {{ (b.done_at or b.decided_at or b.proposed_at)[:16]|replace('T', ' ') }}</td><td class="small">{{ b.result or '' }}</td></tr>{% endfor %}</tbody></table></section>
  {% endif %}
</div>
{% endblock %}
```

(Use the class names `admin_teams.html` and the IP page's spread form actually use — `act-otp`, `chip warn` may
differ; `tests/test_style.py` forbids `style=`/inline JS. `csrf` is the template global the other admin pages
use; check `admin_teams.html`.)

`sentinel/templates/admin_cloudflare.html`: in the head block, add
`<a class="btn ghost sm" href="/admin/cloudflare-blocks">{{ ic('ban', 's') }} Edge blocks</a>` (always rendered,
so the link crawl reaches the page).

`sentinel/menu.py`: add after the Task 5 `_ADMIN_ACTIVE` line:
`_ADMIN_ACTIVE["/admin/cloudflare-blocks"] = "cloudflare"                                  # Cloudflare plan`.

`sentinel/web.py` `ip_page`: after the Task 11 `cf=` line add
`cfb=cfblock.for_ip(conn, user, d["ip"]),   # Cloudflare plan` and the import `from . import cfblock` (new line).

`sentinel/templates/ip.html`, right after the Task 11 `{% endif %}` of the Cloudflare card:

```jinja
{% if cfb %}
<section class="card sec" data-test="ip-cf-block">
  <div class="card-h"><span class="tile sm red">{{ ic('ban', 's') }}</span><h2>Block at Cloudflare</h2><span class="sub">needs a second look with an authenticator code</span></div>
  {% for b in cfb.active %}<p class="small">{{ b.conn_name }}: {{ {'proposed': 'proposed', 'queued': 'approved, applying', 'done': 'blocked'}[b.status] }}{% if b.expires_at %} until {{ b.expires_at[:16]|replace('T', ' ') }}{% endif %} · <a href="/admin/cloudflare-blocks">Edge blocks</a></p>{% endfor %}
  {% if cfb.choices %}
  <form method="post" action="/admin/cloudflare-blocks" class="frow c2">
    <input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="kind" value="block"><input type="hidden" name="ip" value="{{ d.ip }}">
    <label class="field">Account<select class="inp" name="conn_id">{% for id, name in cfb.choices %}<option value="{{ id }}">{{ name }}</option>{% endfor %}</select></label>
    <label class="field">For<select class="inp" name="hours">{% for h, t in ban_hours.items() %}<option value="{{ h }}">{{ t }}</option>{% endfor %}</select></label>
    <label class="field">Why<input class="inp" name="reason" maxlength="300"></label>
    <button class="btn primary">Propose a block at Cloudflare</button>
  </form>
  {% endif %}
</section>
{% endif %}
```

(The form posts to the unprefixed admin path on purpose: the block is per Cloudflare account, not per server.)

- [ ] **Step 4: run** — `tests/test_cf_block_pages.py tests/test_cf_block.py tests/test_cf_admin.py tests/test_style.py
  tests/test_links_crawl.py tests/test_menu*.py` → all pass. The crawl now reaches `/admin/cloudflare-blocks`
  through the link on `/admin/cloudflare`.
- [ ] **Step 5: full suite** (shared files touched) — expected: no `failed`.
- [ ] **Step 6: commit** — `git add sentinel/cfblock.py sentinel/routes/cfadmin.py sentinel/web.py sentinel/menu.py sentinel/templates/ip.html sentinel/templates/admin_cloudflare.html sentinel/templates/admin_cloudflare_blocks.html tests/test_cf_block_pages.py` ·
  `git commit -m "feat(cloudflare): edge block pages: propose from the IP page, approve with a fresh code"`

---

## Task 16: MCP tool `list_cloudflare`

**Files:**
- Modify: `sentinel/mcptools.py` (add lines), `tests/test_mcp_sweep.py` (add lines), `docs/runbooks/mcp-agent.md`
  (one table row; the tool count is the quoted exception), `tests/test_cf_scope.py` (append)

**Interfaces:**
- MCP tool `list_cloudflare` — arguments `server` (required), `site` (optional, ≤ 253 chars). Answer
  `{"window": "last 24 hours", "items": [{"site", "zone", "plan", "estimate", "proxied", "blocked", "challenged",
  "by_source": [{"source", "n"}], "countries": [{"country", "n"}], "paths": [{"path", "n", "cve"}],
  "addresses": [{"ip", "n"}], "link"}]}`. Only sites of `routes.exposure.allowed_sites` (the site page rule);
  `site` unknown or not allowed → `"Not found."`; a visible site outside every connected zone → `items: []`.
  Never: account ID, token, hint, webhook data, connection name.

Ruling: the spec first named it `get_cloudflare_site(server, site)`; `tests/test_mcp_sweep.py::
test_every_tool_answers_on_the_rich_seed` demands a non-error answer from every tool for every role on a seed with no
Cloudflare data, so the tool is a list shaped like `list_exposure` (spec R15 updated).

- [ ] **Step 1: failing tests.** Append to `tests/test_cf_scope.py`:

```python
def test_mcp_list_cloudflare_follows_the_site_page_rule(env):
    from fastapi.testclient import TestClient
    from tests.mcp_fixture import call, token_for
    a, s, c = env
    tc = TestClient(a)
    vv = token_for(c, "vv")
    err, data = call(tc, vv, "list_cloudflare", {"server": "redwood-staging"})
    assert err is False and [i["site"] for i in data["items"]] == ["alpha.example.com"]
    item = data["items"][0]
    assert item["estimate"] is True and item["blocked"] == 10 and item["link"].endswith("/site/alpha.example.com")
    text = str(data)
    for secret in (TOKEN, ACC, "cfat_", "Redwood"):                   # no token, account or connection name
        assert secret not in text
    assert call(tc, vv, "list_cloudflare", {"server": "redwood-staging", "site": "beta.example.com"}) == \
        (True, "Not found.")
    assert call(tc, vv, "list_cloudflare", {"server": "meridian"}) == (True, "Not found.")
    own = token_for(c, "own")
    assert call(tc, own, "list_cloudflare", {"server": "meridian"})[1]["items"][0]["site"] == "gamma.example.com"
```

(If `tests/mcp_fixture.token_for` needs the MCP switch or an API-token setting, copy the setup of
`tests/test_mcp_tools_exposure_actions.py`.)

`tests/test_mcp_sweep.py` — add lines only:

1. In the `env` fixture, after `c.commit()` that follows the `save_site` loop (before `seed(c)`):

```python
    # Cloudflare plan Task 16: alpha and beta sit in a connected zone with blocked requests
    c.execute("INSERT INTO cf_conns(id, name, account_id, token_enc, token_hint, hook_id, created_by, created_at)"
              " VALUES(1, 'cf-conn-secret', ?, 'x', 'cfat_…XXXX', 'h1', 'own', ?)", ("a" * 32, db.now()))
    c.execute("INSERT INTO cf_zones(zone_id, conn_id, name, plan) VALUES(?, 1, 'example.com', 'free')", ("1" * 32,))
    for site, path in (("alpha.example.com", "/alpha-cf"), ("beta.example.com", "/beta-cf-secret")):
        c.execute("INSERT INTO cf_sites(zone_id, server_id, site, proxied) VALUES(?, 1, ?, 1)", ("1" * 32, site))
        c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts, action, source, ip, country, path, weight)"
                  " VALUES(?, 1, ?, ?, 'block', 'waf', '198.51.100.5', 'RO', ?, 1)", ("1" * 32, site, db.now(), path))
        c.execute("INSERT INTO cf_counts VALUES(?, 1, ?, ?, 'block', 'waf', 'RO', 1, 0)",
                  ("1" * 32, site, db.now()[:13]))
    c.commit()
```

2. In `cases(ids)`, before the closing `]`:

```python
        ("list_cloudflare", {"server": STAGING}, True),
        ("list_cloudflare", {"server": STAGING, "site": "beta.example.com"}, False),
        ("list_cloudflare", {"server": "meridian"}, False),
```

3. In `dd_also(ids)` the developer sees every site of the exposure pages: add the line
   `("list_cloudflare", {"server": STAGING, "site": "beta.example.com"}),` inside the returned list (add it as a
   new line before `("list_exposure", {"server": STAGING, "site": "beta.example.com"}),`).
4. `EXTRA` already holds `"beta.example.com"`; add a new line after the `EXTRA = [...]` statement:
   `EXTRA += ["/beta-cf-secret", "cf-conn-secret", "a" * 32]                # Cloudflare plan Task 16`.
5. `test_no_staff_keys_anywhere_for_a_client`: add `("list_cloudflare", {"server": "meridian"}),` as a new line inside
   `on_meridian` (before `("list_pending_actions", {})]` — put it on its own line so the existing line stays as is;
   if that is impossible without touching the line, add `on_meridian.append(("list_cloudflare", {"server": "meridian"}))`
   after the statement).
6. `test_every_tool_answers_on_the_rich_seed`: after the `todo = [...]` statement add
   `todo.append(("list_cloudflare", {"server": STAGING}))       # Cloudflare plan Task 16`.

`docs/runbooks/mcp-agent.md`: add the table row after `list_pending_actions`:
`| \`list_cloudflare\` | \`server\`, \`site\` | what Cloudflare blocked or challenged in the last 24 hours on the sites you see (sampled on Free zones) |`
and change the two quoted texts "the eight tools" → "the nine tools" (lines 32 and 42; the only edited lines).

- [ ] **Step 2: run, expect failure** — `tests/test_cf_scope.py tests/test_mcp_sweep.py tests/test_mcp_docs.py`
  (`unknown tool` / the tool set differs).

- [ ] **Step 3: implement** — in `sentinel/mcptools.py`, after `list_exposure` (add lines):

```python
def list_cloudflare(conn, settings, user, args):      # Cloudflare plan Task 16
    from . import cfedge
    from .routes import exposure as exposure_page
    srv = server_for(conn, user, args["server"])
    allowed = exposure_page.allowed_sites(conn, user, srv)
    sites = [r[0] for r in conn.execute("SELECT DISTINCT site FROM cf_sites WHERE server_id = ? ORDER BY site",
                                        (srv["id"],))]
    if args.get("site") is not None:
        want = str(args["site"]).strip().lower()
        if exposure.site_row(conn, srv["id"], want) is None or (allowed is not None and want not in allowed):
            raise NotFound()
        sites = [want] if want in sites else []
    items = []
    for site in sites:
        if allowed is not None and site not in allowed:
            continue
        card = cfedge.site_card(conn, srv["id"], site)
        if card is None:
            continue
        items.append({"site": site, "zone": card["zone"], "plan": card["plan"], "estimate": not card["exact"],
                      "proxied": None if card["proxied"] is None else bool(card["proxied"]),
                      "blocked": card["blocked"], "challenged": card["challenged"],
                      "by_source": [{"source": k, "n": n} for k, n in card["sources"]],
                      "countries": [{"country": k, "n": n} for k, n in card["countries"]],
                      "paths": [{"path": p, "n": n, "cve": cve} for p, n, cve in card["paths"]],
                      "addresses": [{"ip": ip, "n": n} for ip, n in card["ips"]],
                      "link": absolute(settings, links.site(srv["slug"], site))})
    return {"window": "last 24 hours", "items": items}
```

and next to the other registrations:

```python
mcp.register(Tool("list_cloudflare", "What Cloudflare blocked or challenged in the last 24 hours on the sites you "
                  "see: counts by source and country, top paths (with the CVE a path exploits), top addresses. "
                  "Free zones are estimates from samples.",
                  schema(("server",), server=SERVER,
                         site={"type": "string", "maxLength": 253, "description": "Only this site (host name)."}),
                  list_cloudflare))
```

(`exposure`, `links`, `absolute`, `server_for` are already imported/defined in `mcptools.py` — check, and add an
import line if `exposure` is not.)

- [ ] **Step 4: run** — `tests/test_cf_scope.py tests/test_mcp_sweep.py tests/test_mcp_docs.py tests/test_mcp*.py`
  → all pass.
- [ ] **Step 5: full suite** (shared files) — no `failed`.
- [ ] **Step 6: commit** — `git add sentinel/mcptools.py tests/test_mcp_sweep.py tests/test_cf_scope.py docs/runbooks/mcp-agent.md` ·
  `git commit -m "feat(cloudflare): list_cloudflare MCP tool with the site page's scoping"`

---

## Task 17: Runbook, README, retention note

**Files:**
- Create: `docs/runbooks/cloudflare.md`, `tests/test_cf_docs.py`
- Modify: `README.md` (add lines), `sentinel/templates/admin_cloudflare.html` (empty state links the runbook — only
  if Task 5's empty state does not already name it)

- [ ] **Step 1: failing test** — `tests/test_cf_docs.py`:

```python
"""Cloudflare plan Task 17: the runbook says what the code does."""
from pathlib import Path

from sentinel import cfblock, cfedge, cfhooks, cloudflare

ROOT = Path(__file__).resolve().parents[1]
RUNBOOK = (ROOT / "docs/runbooks/cloudflare.md").read_text()


def test_runbook_names_every_permission_and_the_moving_parts():
    for text in ("Zone Read", "DNS Read", "Zone Settings Read", "SSL and Certificates Read", "Analytics Read",
                 "Zone WAF Read", "Security Center Insights Read", "Account Settings Read",
                 "Account Filter Lists Edit", "Zone WAF Edit", "Client IP Address Filtering", "cf-webhook-auth",
                 "SENTINEL_SECRETS_KEY", "SENTINEL_CLOUDFLARE", "CF-Connecting-IP", "estimate (sampled)",
                 cfblock.LIST, cfblock.EXPR, "/hooks/cloudflare/"):
        assert text in RUNBOOK, text


def test_runbook_retention_matches_the_code():
    assert f"{cloudflare.EVENTS_DAYS} days" in RUNBOOK and f"{cloudflare.COUNTS_DAYS} days" in RUNBOOK
    assert f"{cloudflare.HOOKS_DAYS} days" in RUNBOOK and f"{cloudflare.INSIGHTS_DAYS} days" in RUNBOOK
    assert f"every {cfedge.EVERY.seconds // 60} minutes" in RUNBOOK and f"{cfhooks.MAX_BODY // 1024} KiB" in RUNBOOK


def test_readme_points_to_the_runbook():
    assert "docs/runbooks/cloudflare.md" in (ROOT / "README.md").read_text()
```

(`cloudflare.EVENTS_DAYS/COUNTS_DAYS/HOOKS_DAYS/INSIGHTS_DAYS` are the retention constants of Task 9's `purge`;
`cfedge.EVERY` is the 15-minute `timedelta` of Task 10. Adapt attribute names if they moved, never the numbers.)

- [ ] **Step 2: run, expect failure** (`FileNotFoundError`).

- [ ] **Step 3: write `docs/runbooks/cloudflare.md`:**

````markdown
# Cloudflare in Sentinel

Sentinel reads Cloudflare accounts (zones, DNS, settings, certificates, Security Insights, audit log, security
events) and, with a separate write token, blocks addresses at Cloudflare after an approval. One connection per
Cloudflare **account**; one account can serve sites on several Sentinel servers.

## 0. Once per Sentinel install

1. Generate the key that encrypts tokens at rest and put it in the environment of the web app **and** the watcher
   (`.env`), then restart both:
   `python3 -c "import secrets; print(secrets.token_hex(32))"` → `SENTINEL_SECRETS_KEY=<that value>`.
   Keep a copy outside the server (password manager). Losing it means re-entering every token; a database copy
   without it reveals nothing.
2. `SENTINEL_CLOUDFLARE` is `on` by default; `off` stops every Cloudflare call (pages stay).
3. Note Sentinel's outgoing IP address (`curl -4 https://ifconfig.me` on the Sentinel host): the tokens accept
   requests only from it.

## 1. The read-only token (required)

In the Cloudflare dashboard of the account (Alix for Redwood, the client for a client account; needs Super
Administrator or the "API Token Provisioning" role): **Manage account → Account API tokens → Create token →
Custom token**. Account API tokens (`cfat_…`) survive staff changes; do not use a personal user token or the
Global API Key.

- Name: `Sentinel read-only (<sentinel host>)`
- Permissions:
  - Account · Account Settings Read (audit log)
  - Account · Account Analytics Read
  - Account · Security Center Insights Read
  - Zone · Zone Read
  - Zone · DNS Read
  - Zone · Zone Settings Read
  - Zone · SSL and Certificates Read
  - Zone · Analytics Read
  - Zone · Zone WAF Read (named "Firewall Services Read" on older dashboards)
  - Zone · Security Center Insights Read
  - optional: Account · Notifications Read
- Zone resources: Include → All zones from the account (new zones are picked up the next day).
- Client IP Address Filtering: Is in → Sentinel's outgoing address (step 0.3).
- TTL: end date one year ahead. Sentinel warns 30 days before (admin page and a weekly event).

Do **not** add Logs Read, any Edit permission or Bot Management to this token.

Copy the token (Cloudflare shows it once). In Sentinel: **Admin → Cloudflare → New connection**: a name, the
account ID (dashboard → account home → right column "Account ID", 32 hex characters), the token, an authenticator
code. Sentinel verifies it, lists the zones and maps each zone to the Sentinel sites under it, on every server.
The page shows only `cfat_…` and the last four characters from then on.

## 2. What Sentinel does with it

- Once a day after 04:00 UTC: DNS (proxied or DNS only, origin address leaks), SSL mode, minimum TLS, Always Use
  HTTPS, HSTS, security level, edge certificates, Security Insights, the account audit log. Findings appear on the
  site's exposure list with keys `cf-…` and name the exact Cloudflare setting; the daily round closes them when
  fixed (the "Check again" button does not apply to them). A proxied site whose origin answers TLS directly gets
  `cf-origin-open`: Cloudflare can be bypassed.
- every 15 minutes: security events of the last window (GraphQL). Free zones give samples; Sentinel weights them and
  labels the numbers "estimate (sampled)". Pro and above give exact counts. Shown on the site page ("Blocked at
  Cloudflare"), the IP page and the MCP tool `list_cloudflare`. A blocked request to a path that exploits a CVE
  open on that site marks the vulnerability "being attacked now", the same as a CrowdSec alert.
- Who sees what: the same people who see the site page; the connection pages are for the owner and the manager who
  made the connection.

Retention: raw events (address, country, path) 30 days; hourly counts 400 days; webhook alerts 90 days; solved
Security Insights 90 days. No user agent, query string, request body or e-mail address is stored.

## 3. The write token (optional, for blocking at Cloudflare)

A second Account API token, only if you want "Block at Cloudflare":

- Permissions: Account · Account Filter Lists Edit, Zone · Zone WAF Edit (plus the same Client IP Address Filtering
  and TTL as above).
- Sentinel → Admin → Cloudflare → the connection → **Write token**.

On the first approved block Sentinel creates the IP list `sentinel_block` (Free allows 1 list) and, in every zone
with a Sentinel site, one custom rule `ip.src in $sentinel_block` → Block, described "Sentinel: approved blocks"
(Free allows 5 custom rules; a zone with no room is reported on Admin → Cloudflare → Edge blocks). Do not edit the
list by hand and never give it to the CrowdSec Cloudflare bouncer. Every block is proposed, then approved with an
authenticator code by the owner or by a manager of **every** server of that account; the never-block list applies.
Timed blocks are lifted by Sentinel. A block at Cloudflare does nothing for an origin reachable directly
(`cf-origin-open` finding): close that first.

## 4. Webhooks (alerts pushed by Cloudflare)

1. Sentinel → Admin → Cloudflare → the connection → **New webhook secret** (authenticator code). Copy the URL
   (`https://<sentinel>/hooks/cloudflare/<id>`) and the secret; the secret is shown once.
2. Cloudflare dashboard → **Notifications → Destinations → Webhooks → Create**: name `Sentinel`, URL as above,
   Secret = the secret (Cloudflare sends it in the header `cf-webhook-auth`). Save; Cloudflare sends a test message,
   which Sentinel stores without raising an event.
3. **Notifications → Add**: HTTP DDoS Attack Alert, Security Insights, Universal SSL alert (all plans), Security
   Events Alert (Business and above) — destination `Sentinel`.

Sentinel accepts at most 64 KiB per message and 60 messages a minute per connection; a wrong secret is refused
(401) and audited at most once a minute. A DDoS start is a high event on the site's project, its end a low one.

## 5. Real visitor addresses (CF-Connecting-IP)

Behind Cloudflare, nginx sees Cloudflare's addresses unless it trusts the `CF-Connecting-IP` header from
Cloudflare's ranges. Install `deploy/nginx-proxy-realip-cloudflare.conf` as the nginx-proxy `realip.conf` (see
README); CrowdSec reads that log, so it then sees visitors too. Sentinel raises "Access log shows Cloudflare
addresses, not visitors" on servers that still need it.

## 6. Revoke

Admin → Cloudflare → the connection → Delete removes the tokens and every Cloudflare row from Sentinel. Then delete
the token(s) and the webhook destination in Cloudflare; remove the `sentinel_block` rule and list if you used them.
````

`README.md` — add lines (next to the `SENTINEL_CT` line that Task 1 extended):

```markdown
- Cloudflare (accounts, edge events, webhooks, blocks at Cloudflare): see `docs/runbooks/cloudflare.md`. Raw
  Cloudflare events are kept 30 days, hourly counts 400 days.
```

- [ ] **Step 4: run** — `tests/test_cf_docs.py tests/test_runbooks*.py` → pass.
- [ ] **Step 5: commit** — `git add docs/runbooks/cloudflare.md README.md tests/test_cf_docs.py` ·
  `git commit -m "docs(cloudflare): runbook for tokens, webhooks, retention and real client IP"`

---

## Task 18: Full suite, crawl, final review

**Files:** none new (fixes only, in the files of the task that caused them).

- [ ] **Step 1: full suite** —
  `.venv/bin/python -m pytest -q -p no:cacheprovider -n 8 --dist worksteal > /tmp/full.log 2>&1; tail -n 20 /tmp/full.log`
  Expected: `N passed`, no `failed`, no `error`. A failure in a test this plan did not write means a shared-file
  edit changed behaviour: fix the Cloudflare code, never the old test (the quoted exceptions aside).
- [ ] **Step 2: secrets grep** — no token shape outside tests and docs:
  `git grep -nE "cf[au]t_[A-Za-z0-9]{8,}" -- sentinel/ ; echo "exit $?"` → `exit 1` (nothing found).
  `git grep -n "token_enc\|write_enc" -- sentinel/templates/ ; echo "exit $?"` → `exit 1`.
- [ ] **Step 3: CSP and crawl** — `tests/test_style.py tests/test_links_crawl.py` pass (they ran in Step 1; read
  their output for the three new templates).
- [ ] **Step 4: manual smoke without Cloudflare** — start the app on a copy of the dev database with
  `SENTINEL_CLOUDFLARE=on` and no `SENTINEL_SECRETS_KEY`: `/admin/cloudflare` shows "Set SENTINEL_SECRETS_KEY
  first"; the site page and the IP page look as before (no Cloudflare card); the watcher log shows no Cloudflare
  line. With the key set and no connection: the empty state links the runbook.
- [ ] **Step 5: spec coverage** — tick each line:

| Spec | Task |
|---|---|
| R1 global per-account connections, manager scoping of the admin page | 4, 5 |
| R2 token verify, expiry stored, 30-day warning | 3, 4, 5, 7 |
| R3 zone→site map across servers | 4 |
| R4 daily DNS / settings / certificates → findings naming the setting | 6 |
| R5 Security Insights, audit log → timeline | 7 |
| R6 origin bypass probe | 8 |
| R7 schedules (daily 04:00 UTC, 15 min poll, blocks each turn) | 9, 10, 14 |
| R8 site card, IP lines, sampled label | 11 |
| R9 attacked now via `cve_attacks` | 12 |
| R10 webhooks (secret header, size/rate limits) | 13 |
| R11 encryption at rest | 1 |
| R12 edge block (approval, fresh code, never-block, one list, one rule) | 14, 15 |
| R13 scoping | 5, 11, 15, 16 |
| R14 retention | 9, 17 |
| R15 MCP | 16 |
| R16 AI redaction | 1 |
| R17 no new dependency, no network in tests | all (`requirements.txt` unchanged: `git diff main -- requirements.txt` empty) |
| R18 feature switch | 1, 9, 10, 14 |
| §9 real client IP (documented, no code) | 17 |

- [ ] **Step 6: commit** (only if Steps 1–4 needed fixes) — `git commit -m "fix(cloudflare): final review"`.
  Then hand over with `finishing-a-development-branch`.

---

## MANUAL (Alix — not for implementers)

Done by Alix after the branch is merged and deployed to staging; implementers stop at Task 18.

1. **Key.** On redwood-staging: generate `python3 -c "import secrets; print(secrets.token_hex(32))"`, add
   `SENTINEL_SECRETS_KEY=…` to Sentinel's `.env` (web and watcher read the same file), store a copy in the password
   manager, restart web and watcher. Check `/admin/cloudflare` no longer says "Set SENTINEL_SECRETS_KEY first".
2. **Egress IP.** `curl -4 https://ifconfig.me` on redwood-staging (expected `11.22.33.44`).
3. **Redwood read token.** Cloudflare → Redwood account → Manage account → Account API tokens → Create → Custom token,
   exactly the permission list of `docs/runbooks/cloudflare.md` §1, all zones of the account, Client IP Address
   Filtering = the address of step 2, TTL one year. Copy it once.
4. **Connect.** Sentinel staging → Admin → Cloudflare → New connection: name `Redwood`, account ID, token, code.
   Expected: the detail page lists the zones with their plans and the mapped sites of every server; zones without a
   Sentinel site say "no Sentinel site".
5. **First rounds.** Wait for 04:00 UTC (or run `cloudflare.run_round(settings)` once from a shell on the server)
   and check: `cf-` findings on the exposure page name the setting; no finding for a site that is fine. After 15
   minutes the site page of a proxied site shows "Blocked at Cloudflare" (Free: "estimate (sampled)").
6. **Webhook.** Connection page → New webhook secret (code) → copy URL and secret → Cloudflare → Notifications →
   Destinations → Webhooks → Create (URL, secret) → Cloudflare's test message answers 204 (connection page lists it
   under the last alerts) → Notifications → add HTTP DDoS Attack Alert, Security Insights, Universal SSL alert with
   destination Sentinel.
7. **Write token (optional).** Second token: Account Filter Lists Edit + Zone WAF Edit, same IP filter and TTL →
   connection page → Write token. Test with a harmless documentation address you own nothing at (e.g. a TEST-NET
   address is refused as special — use a known bad scanner from the threats page): propose on its IP page, approve
   with a code, wait one minute, check Cloudflare → Security → WAF → Custom rules has "Sentinel: approved blocks" and
   Manage account → Configurations → Lists → `sentinel_block` holds the address; then Lift it.
8. **Client accounts.** Send the client `docs/runbooks/cloudflare.md` §1 (and §3/§4 if agreed); they create the
   token in their account and send it through a channel that is not e-mail; add it as a new connection.
9. **Real IP on elmwood.** Still pending in `docs/NEXT.md`: install `deploy/nginx-proxy-realip-cloudflare.conf` there.
