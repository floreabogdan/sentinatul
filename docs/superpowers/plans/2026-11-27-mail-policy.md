# Mail Policy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task by task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Sentinel sends a mail only when someone has to do something now, never the same thing twice, can show how
many mails it sent, and every mail leads to the place where the reader can close the matter.

**Architecture:** One function (`mailer.post`) sends a mail to one address and writes it to the existing `mail_log`
table, so mails can be counted. A daily and a monthly limit hold back the only kind that can flood (event mails
without a critical event). Medium events ride along with the next urgent mail or go out once a day. Reminders stay
only for critical events. Each event in a mail links to its own triage page, and the triage queue lists what nobody
looked at, with one form to give many events a status.

**Tech Stack:** Python 3.12, FastAPI, SQLite, Jinja2 (mail templates in `sentinel/templates/mail/`), pytest 9.
No new dependency.

**Spec:** `docs/audits/2026-11-27-mail-ui-ai-audit.md`, sections 2 (mail) and 4.2 (triage and mute).
Numbers of 2026-11-27 on production: about 240 mails in 7 days, SMTP2GO free plan 1,000 a month and 200 a day;
only reminders and approval mails are in `mail_log` (102 rows), event mails and digests are counted nowhere;
`triage` and `mutes` have 0 rows: nobody found the triage page from a mail.

**Do first:** `docs/superpowers/plans/2026-11-27-false-alarms.md`. It removes the wrong events; this plan decides
how the true ones are mailed. The tests here assume its severities (a root login from the VPN is `low`).

## Global Constraints

- Run the suite with `python -m pytest -q -x -p no:cacheprovider`. Green before every commit.
- One commit per task, English message. Do not push, do not deploy, do not touch a server or the production database.
- Code, comments, UI and mail text in English, in plain words. Lines up to 120 characters.
- No new dependency, no new table. One new column (`mail_log.msg`), two new settings.
- Mail HTML is table based with inline styles (mail clients). Copy the style of the neighbouring cells; no
  `<style>` blocks, no JavaScript. Pages of the app: no inline JavaScript either (the app has a CSP).
- A link in a mail never changes anything by being opened (mail scanners open links). It opens a page; the change
  is a button on that page, behind the login.
- Tests replace `mailer.send`; `mailer.post` must call it by its module name so that keeps working.
- When a test helper in this plan does not match the file, keep the assertions and adapt the call.

## Review Focus

- Nothing critical may be held back: the limits apply to event mails without a critical event, nothing else.
- Events held by a limit stay un-notified and go out later in one mail; they are never marked as mailed.
- Read `_send_events_of` after the change as a whole: throttle, limit, recipients, refusals, the `notified_at` stamp.
- The triage queue shows only what the viewer may see (`triage.can_see` for every row), and the bulk form sets a
  status only through `triage.set_state` (it checks the rights again).

## What changes for the reader

| Mail | Today | After |
|---|---|---|
| Event mail, critical | at once | at once (no limit) |
| Event mail, high | at most one per 5 min per server | the same, inside the daily / monthly limit |
| Event mail, only medium events | at most one per 15 min per server | at most one per 24 h per server; medium events join the next high mail |
| Reminder "Still not looked at" | every high and critical event after 30 min | critical events only, links to the event's triage page |
| Digest, approvals, monthly report | as chosen | unchanged, now counted |
| Limit reached | does not exist | event mails wait; the owner gets one notice a day; Status shows the count |

---

### Task 1: Every mail is written to the ledger

**Files:**
- Modify: `sentinel/db.py:353-355` (table text) and `_setup` (column), `sentinel/mailer.py` (new functions after
  `send`; `send_digest` :278; `_send_events_of` :536; `_send_event_mail` :581-595), `sentinel/nudges.py:55-67`,
  `sentinel/report.py:422`
- Test: create `tests/test_mail_ledger.py`

**Interfaces:**
- Produces:
  - column `mail_log.msg INTEGER NOT NULL DEFAULT 0`: 1 = this row is one message (sent or failed); 0 = a marker
    row of the nudges ("event 17 was reminded"), as today.
  - `mailer.record(conn, kind, addr, server_id, subject, ok=True) -> None`
  - `mailer.post(conn, settings, kind, addr, subject, text, html=None, server_id=None) -> None` (raises what
    `send` raises)
  - `mailer.used(conn, at=None) -> dict` with keys `day`, `month` (ints) and `kinds` (`{kind: n}` this month)
  - ledger kinds: `event`, `digest`, `reminder`, `approvals`, `approvals-owner`, `report`
- Consumed by: Task 2 (`used`), Task 4 (`_send_event_mail` signature).

- [ ] **Step 1: Write the failing tests**

```python
"""Every mail Sentinel sends on its own is one row of mail_log with msg = 1, so mails can be counted."""
import pytest

from sentinel import hostaudit, mailer
from sentinel.db import connect
from tests.test_phase23 import settings_for


@pytest.fixture
def env(tmp_path):
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",))
    c = connect(s.db_path)
    yield s, c
    c.close()


def ledger(c):
    return [dict(r) for r in c.execute("SELECT kind, addr, subject, ok, msg FROM mail_log ORDER BY id")]


def test_event_mail_is_written_to_the_ledger(env, monkeypatch):
    s, c = env
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: None)
    hostaudit.add_event(c, "host", "port_opened", "high", "New public listener tcp/8080", "", "/host")
    c.commit()
    mailer.send_events(c, s, "test")
    assert ledger(c) == [{"kind": "event", "addr": "x@y.z", "ok": 1, "msg": 1,
                          "subject": "[redwood-staging] New public listener tcp/8080"}]
    assert mailer.used(c) == {"day": 1, "month": 1, "kinds": {"event": 1}}


def test_failed_mail_is_written_but_not_counted(env, monkeypatch):
    s, c = env

    def boom(*a, **k):
        raise OSError("smtp down")
    monkeypatch.setattr(mailer, "send", boom)
    with pytest.raises(OSError):
        mailer.post(c, s, "digest", "x@y.z", "subject", "text")
    assert [(r["kind"], r["ok"], r["msg"]) for r in ledger(c)] == [("digest", 0, 1)]
    assert mailer.used(c) == {"day": 0, "month": 0, "kinds": {}}


def test_marker_rows_of_the_nudges_are_not_messages(env):
    s, c = env
    from sentinel import nudges
    nudges.log_mail(c, "reminder", "x@y.z", 1, "17", "Still not looked at", True)
    assert mailer.used(c)["day"] == 0
```

- [ ] **Step 2: Run them, they must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_mail_ledger.py`
Expected: 3 failed (`no such column: msg`, `module 'sentinel.mailer' has no attribute 'used'`).

- [ ] **Step 3: The column**

`sentinel/db.py`: in the `CREATE TABLE IF NOT EXISTS mail_log(` text add `, msg INTEGER NOT NULL DEFAULT 0` after
`ok INTEGER NOT NULL DEFAULT 1`, with the comment line above the table:

```sql
-- mail_log: msg = 1 is one message that left (ok = 1) or failed (ok = 0); msg = 0 is a marker of the nudges
-- ("this event was reminded"), kept so a reminder is sent once.
```

and in `_setup`, next to the other `_add_column` calls (after the automation tables exist):

```python
    _add_column(conn, "mail_log", "msg", "INTEGER NOT NULL DEFAULT 0")
```

- [ ] **Step 4: The three functions** (`sentinel/mailer.py`, right after `send`)

```python
def record(conn: sqlite3.Connection, kind: str, addr: str, server_id: int | None, subject: str,
           ok: bool = True) -> None:
    """One row of the mail ledger: a message that left, or failed to (mail_log.msg = 1)."""
    conn.execute("INSERT INTO mail_log(ts, kind, addr, server_id, ref, subject, ok, msg) VALUES(?, ?, ?, ?, '', ?, ?, 1)",
                 (now(), kind, addr, server_id, (subject or "")[:200], int(ok)))


def post(conn: sqlite3.Connection, settings: Settings, kind: str, addr: str, subject: str, text: str,
         html: str | None = None, server_id: int | None = None) -> None:
    """send() to one address, written to the ledger whether it left or not. Raises what send() raises.
    Account mails (invite, sign-in from a new address, access request) are not sent through here: they are
    a handful a month and answer something a person just did."""
    try:
        send(settings, subject, text, html, to=[addr])
    except Exception:
        record(conn, kind, addr, server_id, subject, ok=False)
        raise
    record(conn, kind, addr, server_id, subject)


def used(conn: sqlite3.Connection, at: dt.datetime | None = None) -> dict:
    """Messages that left today and this month (UTC), and this month's count per kind."""
    at = at or dt.datetime.now(dt.timezone.utc)
    day, month = at.date().isoformat(), at.strftime("%Y-%m")
    kinds = {r[0]: r[1] for r in conn.execute(
        "SELECT kind, COUNT(*) FROM mail_log WHERE msg = 1 AND ok = 1 AND substr(ts, 1, 7) = ? GROUP BY kind"
        " ORDER BY kind", (month,))}
    n_day = conn.execute("SELECT COUNT(*) FROM mail_log WHERE msg = 1 AND ok = 1 AND substr(ts, 1, 10) = ?",
                         (day,)).fetchone()[0]
    return {"day": n_day, "month": sum(kinds.values()), "kinds": kinds}
```

- [ ] **Step 5: Send through `post`**

- `_send_event_mail`: new first parameter `conn`; its last lines become
  `post(conn, settings, "event", addr, subject, text, html, server["id"])`. Update its one caller in
  `_send_events_of` (`_send_event_mail(conn, settings, addr, mine, hostname, server)`). Grep the tests for
  `_send_event_mail(` and update direct calls.
- `send_digest`: `send(settings, *digest, to=[addr])` becomes
  `post(conn, settings, "digest", addr, digest[0], digest[1], digest[2], server["id"])`.
  The "test" mail at the end of that function (`force` with nothing to send) stays a plain `send`.
- `sentinel/nudges.py`, `_send`: `mailer.send(settings, subject, f"{body}\n\n{link}\n", html, to=[addr])` becomes
  `mailer.post(conn, settings, kind, addr, subject, f"{body}\n\n{link}\n", html, server_id)`. The loop that writes
  one `log_mail` row per ref stays as it is: those are the markers.
- `sentinel/report.py`, `send_monthly`: it takes an injectable `send`. Keep that; right after the successful
  `send(settings, subject, text, html, to=[rc["address"]])` add
  `mailer.record(conn, "report", rc["address"], <the server id in scope there>, subject)`.

- [ ] **Step 6: Run the tests**

Run: `python -m pytest -q -p no:cacheprovider tests/test_mail_ledger.py tests/test_automations_nudges.py tests/test_phase23.py tests/test_fleet_mail.py`
Expected: all pass. A test that counted `mail_log` rows of kind `reminder` now sees one more row per mail
(`msg = 1`): add `AND msg = 0` to its query, or count per `ref`.

- [ ] **Step 7: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/db.py sentinel/mailer.py sentinel/nudges.py sentinel/report.py tests/
git commit -m "feat(mail): every event, digest, reminder and report mail is written to mail_log"
```

---

### Task 2: A daily and a monthly limit, and the count on the Status page

The free SMTP2GO plan allows 1,000 mails a month. Digests, approvals and reports are bounded by nature (one per
person per server per day at most). Event mails are not: one noisy producer can spend the month in a week, and
then the critical mail does not leave either. So event mails without a critical event stop at a limit, the owner
is told once a day, and the events go out in one mail when there is room again.

**Files:**
- Modify: `sentinel/config.py` (two settings next to `smtp_port` :33), `sentinel/mailer.py` (`_send_events_of`
  :517), `sentinel/web.py:1927-1934` (`status_page`), `sentinel/templates/status.html` (new card after "Feeds and
  queues", :51-58), `README.md` (the table of settings)
- Test: `tests/test_mail_ledger.py`

**Interfaces:**
- Consumes: `mailer.used`, `mailer.record` (Task 1), `mailer.send_owner_alert(settings, subject, body, link)`.
- Produces: `Settings.mail_day_max: int` (`SENTINEL_MAIL_DAY_MAX`, default 30), `Settings.mail_month_max: int`
  (`SENTINEL_MAIL_MONTH_MAX`, default 900); 0 switches a limit off. `mailer.capped(conn, settings) -> str`
  ('' or the reason). `_send_events_of` returns `held: <reason>` and leaves the events un-notified.

- [ ] **Step 1: Write the failing tests** (append to `tests/test_mail_ledger.py`)

```python
def _event(c, severity, title):
    hostaudit.add_event(c, "host", "port_opened", severity, title, "", "/host")
    c.commit()


def test_limit_holds_event_mails_but_never_a_critical_one(tmp_path, monkeypatch):
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",), mail_day_max=2)
    c = connect(s.db_path)
    sent, owner = [], []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: sent.append(subject))
    monkeypatch.setattr(mailer, "send_owner_alert", lambda st, subject, body, link: owner.append(subject))
    for i in range(2):
        mailer.record(c, "digest", "x@y.z", 1, f"digest {i}")
    c.commit()
    assert mailer.capped(c, s) == "daily mail limit reached (2 of 2)"

    _event(c, "high", "New public listener tcp/8080")
    assert mailer.send_events(c, s, "test") == "held: daily mail limit reached (2 of 2)"
    assert sent == [] and len(owner) == 1 and "held" in owner[0]
    assert c.execute("SELECT COUNT(*) FROM events WHERE notified_at IS NULL").fetchone()[0] == 1
    mailer.send_events(c, s, "test")
    assert len(owner) == 1                                   # the owner is told once a day

    _event(c, "critical", "Malicious package x 1.0 in shop")
    out = mailer.send_events(c, s, "test")
    assert len(sent) == 1 and "2 security events" in out      # the critical one leaves, the held one with it
    assert c.execute("SELECT COUNT(*) FROM events WHERE notified_at IS NULL").fetchone()[0] == 0


def test_limits_can_be_switched_off(tmp_path):
    s = settings_for(tmp_path, mail_day_max=0, mail_month_max=0)
    c = connect(s.db_path)
    for i in range(50):
        mailer.record(c, "event", "x@y.z", 1, f"mail {i}")
    assert mailer.capped(c, s) == ""
```

- [ ] **Step 2: Run them, they must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_mail_ledger.py -k limit`
Expected: 2 failed (`Settings.__init__() got an unexpected keyword argument 'mail_day_max'`).

- [ ] **Step 3: Settings** (`sentinel/config.py`, after `smtp_port`)

```python
    # how many mails may leave in a day / a month (UTC) before event mails without a critical event wait; 0 = no
    # limit. The defaults fit SMTP2GO's free plan (1,000 a month, 200 a day) with room for digests.
    mail_day_max: int = field(default_factory=lambda: int(_env("SENTINEL_MAIL_DAY_MAX", "30")))
    mail_month_max: int = field(default_factory=lambda: int(_env("SENTINEL_MAIL_MONTH_MAX", "900")))
```

Add both to the settings table in `README.md`, one line each.

- [ ] **Step 4: The limit** (`sentinel/mailer.py`, above `_send_events_of`)

```python
CAP_NOTICE = "mail_cap_notice"          # kv: the day the owner was last told that event mails are held


def capped(conn: sqlite3.Connection, settings: Settings) -> str:
    """'' or why event mails without a critical event wait now. Critical events, digests, approvals and reports
    are never held: they are few by nature."""
    u = used(conn)
    if settings.mail_month_max and u["month"] >= settings.mail_month_max:
        return f"monthly mail limit reached ({u['month']} of {settings.mail_month_max})"
    if settings.mail_day_max and u["day"] >= settings.mail_day_max:
        return f"daily mail limit reached ({u['day']} of {settings.mail_day_max})"
    return ""


def _cap_notice(conn: sqlite3.Connection, settings: Settings, why: str) -> None:
    """Tell the owner, once a day, that event mails are waiting."""
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    if kv_get(conn, CAP_NOTICE) == today:
        return
    kv_set(conn, CAP_NOTICE, today)
    conn.commit()
    subject = f"[Sentinel] Event mails are held: {why}"
    try:
        send_owner_alert(settings, subject, "Events without a critical one are not mailed until there is room again; "
                         "they go out then in one mail. Critical events are still mailed at once. The Status page "
                         "shows what used the mails.", f"{settings.base_url}/admin/status#mail")
        record(conn, "owner", SUPERADMIN_EMAIL, None, subject)
        conn.commit()
    except Exception as e:  # noqa: BLE001 - the notice is a courtesy; the events are safe in the database
        log.warning("mail limit notice failed: %s", e)
```

First lines of `_send_events_of`, before the throttle:

```python
    if not any(r["severity"] == "critical" for r in rows) and (why := capped(conn, settings)):
        _cap_notice(conn, settings, why)
        return f"held: {why}"            # not marked as mailed: they leave together when there is room
```

- [ ] **Step 5: The Status card**

`sentinel/web.py`, `status_page`: add to the `render(...)` call

```python
                      mail={**mailer.used(conn), "day_max": settings.mail_day_max, "month_max": settings.mail_month_max,
                            "held": mailer.capped(conn, settings),
                            "last": [dict(r) for r in conn.execute(
                                "SELECT ts, kind, addr, subject, ok FROM mail_log WHERE msg = 1 ORDER BY id DESC LIMIT 15")]},
```

(import `mailer` in `web.py` if it is not imported). `sentinel/templates/status.html`, a new section after the
"Feeds and queues" card, in the classes that card uses:

```html
    <section class="card flush sec-s" id="mail">
      <div class="card-h"><h2>Mail</h2><span class="sub">{{ mail.day }}{% if mail.day_max %} of {{ mail.day_max }}{% endif %} today · {{ mail.month }}{% if mail.month_max %} of {{ mail.month_max }}{% endif %} this month{% for k, n in mail.kinds.items() %} · {{ k }} {{ n }}{% endfor %}</span></div>
      {% if mail.held %}<p class="small" style="padding:0 16px"><span class="tag kev">held</span> Event mails without a critical event wait: {{ mail.held }}.</p>{% endif %}
      <div class="scroll-x"><table class="t">
        <thead><tr><th>When (UTC)</th><th>Kind</th><th>To</th><th>Subject</th><th></th></tr></thead>
        <tbody>{% for m in mail.last %}<tr><td class="small mono nowrap">{{ m.ts[:16]|replace('T', ' ') }}</td><td class="small">{{ m.kind }}</td><td class="small">{{ m.addr }}</td><td class="small">{{ m.subject }}</td><td>{% if not m.ok %}<span class="tag kev">failed</span>{% endif %}</td></tr>
        {% else %}<tr><td colspan="5" class="small muted">No mail sent yet.</td></tr>{% endfor %}</tbody>
      </table></div>
    </section>
```

If the template has a rule against inline `style`, use the padding class its neighbours use instead.

Add a test next to the existing status-page tests (grep `"/admin/status"` in `tests/`): after one
`mailer.record(c, "event", "x@y.z", 1, "hello mail")`, the owner's page contains `id="mail"`, `hello mail` and
`1 of 30 today`.

- [ ] **Step 6: Run the tests**

Run: `python -m pytest -q -p no:cacheprovider tests/test_mail_ledger.py tests/test_phase23.py`
Expected: all pass.

- [ ] **Step 7: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/ tests/ README.md
git commit -m "feat(mail): daily and monthly limit for event mails, mail count on the Status page"
```

---

### Task 3: Medium events once a day, reminders only for critical events

**Files:**
- Modify: `sentinel/mailer.py:456-463` (`THROTTLE_MIN`, docstring), `sentinel/nudges.py:150-195`,
  `sentinel/mailkinds.py` (the text of the `medium` kind), `sentinel/templates/me.html` (near :55, if the text is
  written there)
- Test: `tests/test_phase23.py` (`test_event_mail_throttle`), `tests/test_automations_nudges.py`

**Interfaces:**
- Produces: `THROTTLE_MIN = {"critical": 0, "high": 5, "medium": 24 * 60}`. Reminder link
  `/s/<slug>/triage/event/<id>` (one event) or `/s/<slug>/triage?triage=new` (several).

- [ ] **Step 1: Write the failing tests**

In `tests/test_phase23.py`, after `test_event_mail_throttle` (same settings and `mailer.send` replacement as that
test; `rewind` moves the "last mail" stamp back):

```python
def test_medium_only_mail_at_most_once_a_day(tmp_path, monkeypatch):
    from sentinel.db import kv_get, kv_set
    s = settings_for(tmp_path, smtp_host="smtp", smtp_from="a@b.c", mail_to=("x@y.z",))
    c = connect(s.db_path)
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: None)

    def rewind(hours):
        k = [r["k"] for r in c.execute("SELECT k FROM kv WHERE k LIKE 'events_mailed%'")][0]
        kv_set(c, k, (dt.datetime.fromisoformat(kv_get(c, k)) - dt.timedelta(hours=hours)).isoformat())
        c.commit()

    def event(sev, title):
        hostaudit.add_event(c, "host", "port_opened", sev, title, "", "/host")
        c.commit()

    event("medium", "first")
    assert mailer.send_events(c, s, "test") == "[redwood-staging] first"     # nothing was mailed before: at once
    event("medium", "second")
    rewind(2)
    assert mailer.send_events(c, s, "test") == "throttled"                 # 2 h later: still waits
    event("high", "third")
    assert mailer.send_events(c, s, "test") == "[redwood-staging] 2 security events, 1 high"   # rides along
    event("medium", "fourth")
    rewind(25)
    assert mailer.send_events(c, s, "test") == "[redwood-staging] fourth"    # a day later
```

(`rewind` assumes the stamp is the ISO time `now()` writes, as `_send_events_of` does today at `stamp = now()`.)

In `tests/test_automations_nudges.py`, next to the reminder tests, with the fixtures of that file:

```python
def test_reminder_only_for_critical_and_links_to_triage(env, sent, monkeypatch):
    c, s = env["c"], env["s"]
    bodies = []
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None: bodies.append((subject, text)))
    old = (NOW - dt.timedelta(minutes=45)).isoformat(timespec="seconds")
    for sev, title in (("high", "Root logged in"), ("critical", "Malicious package x")):
        hostaudit.add_event(c, "host", "k", sev, title, "", "/host", ts=old, server_id=env["meridian"])
    c.execute("UPDATE events SET notified_at = ?", (old,))
    c.commit()
    crit = c.execute("SELECT id FROM events WHERE severity = 'critical'").fetchone()[0]
    assert nudges.reminders(c, s, NOW) >= 1
    assert all("Malicious package x" in subj and "Root logged in" not in text for subj, text in bodies)
    assert all(f"/triage/event/{crit}" in text for _, text in bodies)
```

The recipients of server `meridian` in that fixture decide how many mails leave; the assertions hold for any number
above zero. If the fixture has no recipient who wants `high` mails there, give one user the default mail kinds the
way the neighbouring tests do (`mailkinds.put`).

- [ ] **Step 2: Run them, they must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_phase23.py tests/test_automations_nudges.py -k "once_a_day or only_for_critical"`
Expected: 2 failed.

- [ ] **Step 3: Implement the throttle**

`sentinel/mailer.py`:

```python
# minutes since the server's last event mail before the next one may leave, by the worst event waiting.
# Medium events are not urgent: they join the next high or critical mail, or leave alone once a day.
THROTTLE_MIN = {"critical": 0, "high": 5, "medium": 24 * 60}
```

and the docstring of `send_events`: "... at most one per 5 minutes when something high is waiting; a mail with
only medium events at most once a day (per server) ...".

Text for the people who choose: in `sentinel/mailkinds.py` (and `sentinel/templates/me.html` if the sentence is
there), the description of the `medium` kind ("Other alerts") gets "at most one mail a day per server; they also
come with the next urgent alert".

- [ ] **Step 4: Implement the reminders** (`sentinel/nudges.py`)

`_unacknowledged`: `e.severity IN ('critical', 'high')` becomes `e.severity = 'critical'`. Update the module
docstring / the comment above `REMIND_MIN` where it says "high".

`reminders`: replace subject, body, link and button:

```python
            n = len(mine)
            subject = (f"{mailer.subject_prefix(srv)} Still not looked at: {mine[0]['title']}" if n == 1
                       else f"{mailer.subject_prefix(srv)} Still not looked at: {n} critical events")
            body = (f"Nobody set a status on {'this critical event' if n == 1 else 'these critical events'} in "
                    f"{REMIND_MIN} minutes: " + "; ".join(f"{r['title']} ({r['ts'][11:16]} UTC)" for r in mine[:10])
                    + ". Open it and choose Investigating, Resolved or False positive. There is no second reminder.")
            path = f"/triage/event/{mine[0]['id']}" if n == 1 else "/triage?triage=new"
            link = settings.base_url + nav.server_path(srv["slug"], path)
            sent += _send(conn, settings, "reminder", addr, sid, [str(r["id"]) for r in mine], subject, body, link,
                          "Open the event" if n == 1 else "Open the triage queue")
```

Check what `nav.server_path` does with a query string (read it); if it mangles `?triage=new`, append the query
after the call.

- [ ] **Step 5: Run the tests, update the ones whose behaviour changed on purpose**

Run: `python -m pytest -q -p no:cacheprovider tests/test_phase23.py tests/test_automations_nudges.py tests/test_mailkinds.py`
Expected: the two new tests pass. Existing reminder tests that create `high` events and expect a reminder are
changed to `critical`; `test_event_mail_throttle` keeps its assertions (rewind further if it rewinds 15 minutes
for a medium-only mail).

- [ ] **Step 6: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/ tests/
git commit -m "feat(mail): medium events at most once a day, reminders only for critical events with a triage link"
```

---

### Task 4: The event mail leads to the event

Today every event in the mail links to a list page, the intro says "attacks detected by CrowdSec" for any event,
every source that is not `host` or `intel` is labelled "CrowdSec", the two buttons are always "Open threats" and
"Server access", a critical event is counted as "high" in the subject, and nothing says how to stop getting the
mail.

**Files:**
- Modify: `sentinel/mailer.py:581-595` (`_send_event_mail`), `sentinel/templates/mail/events.html`,
  `sentinel/templates/mail/_layout.html:33` (footer)
- Test: `tests/test_mail_ledger.py`

**Interfaces:**
- Consumes: `_send_event_mail(conn, settings, addr, rows, hostname, server)` (Task 1), `nav.server_path`.
- Produces: per event `e.triage` (absolute URL of `/s/<slug>/triage/event/<id>`); template variables `queue`
  and `timeline` (absolute URLs). The variable `threats` is gone.

- [ ] **Step 1: Write the failing test** (append to `tests/test_mail_ledger.py`)

```python
def test_event_mail_links_to_triage_and_names_things_right(env, monkeypatch):
    s, c = env
    got = {}
    monkeypatch.setattr(mailer, "send", lambda st, subject, text, html=None, to=None:
                        got.update(subject=subject, text=text, html=html))
    hostaudit.add_event(c, "exposure", "exposure_found", "critical", "shop.example.com: .git exposed", "", "/host/exposure/3")
    hostaudit.add_event(c, "host", "port_opened", "high", "New public listener tcp/8080 (node)", "", "/host")
    c.commit()
    ids = [r[0] for r in c.execute("SELECT id FROM events ORDER BY id")]
    mailer.send_events(c, s, "test")
    assert got["subject"] == "[redwood-staging] 2 security events, 1 critical, 1 high"
    for eid in ids:
        assert f"/s/redwood-staging/triage/event/{eid}" in got["html"]
        assert f"/s/redwood-staging/triage/event/{eid}" in got["text"]
    assert "CrowdSec" not in got["html"] and "Outside check" in got["html"]
    assert "/s/redwood-staging/triage" in got["html"] and "/me#mail" in got["html"]
    assert "Open threats" not in got["html"]
```

- [ ] **Step 2: Run it, it must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_mail_ledger.py -k links_to_triage`
Expected: FAIL on the subject (`2 security events, 2 high`).

- [ ] **Step 3: Implement `_send_event_mail`**

```python
def _send_event_mail(conn: sqlite3.Connection, settings: Settings, addr: str, rows: list[dict], hostname: str,
                     server) -> str:
    counts = [f"{n} {sev}" for sev in ("critical", "high") if (n := sum(r["severity"] == sev for r in rows))]
    title = rows[0]["title"] if len(rows) == 1 else ", ".join([f"{len(rows)} security events", *counts])
    subject = f"{subject_prefix(server)} {title}"[:150]
    link = server_link(settings.base_url, server)

    def page(path: str) -> str:
        return f"{settings.base_url}{nav.server_path(server['slug'], path)}"

    shown = [{**r, "triage": page(f"/triage/event/{r['id']}")} for r in rows[:25]]
    text = "\n".join(f"[{r['severity'].upper()}] {r['ts'][:16]} {r['title']}{' (' + r['deploy'] + ')' if r.get('deploy') else ''}\n    {r['detail'][:400].replace(chr(10), chr(10) + '    ')}\n"
                     f"    {link(r['ref'] or '/')}\n    set a status: {r['triage']}" for r in shown)
    text = f"{title}\n\n{text}\n" + (f"\n... and {len(rows) - 25} more\n" if len(rows) > 25 else "")
    html = render("events.html", title=title, events=shown, more=max(0, len(rows) - 25), sev_colors=SEV,
                  base_url=settings.base_url, link=link, hostname=hostname, queue=page("/triage"),
                  timeline=page("/timeline"))
    post(conn, settings, "event", addr, subject, text, html, server["id"])
    return subject
```

`test_event_mail_throttle` expects `2 security events, 1 high` for a medium and a high event: unchanged.

- [ ] **Step 4: Implement the template** (`sentinel/templates/mail/events.html`)

- Line 8, the intro: `What changed on the server and what was detected since the last alert. Nothing was blocked
  automatically. When you have looked at an event, set its status: that is how the others know it is handled.`
- Line 22, the source label. List the sources first: `grep -rhoE 'add_event\(\s*conn,\s*"[a-z_]+"' sentinel/ | sort | uniq -c`
  and read `sentinel/threats.py` for the source name of CrowdSec events. Then:

```html
      {{ {'host': 'Server', 'intel': 'Threat intel', 'exposure': 'Outside check', 'crowdsec': 'CrowdSec'}.get(e.source, e.source|capitalize) }}<br>{{ e.ts[5:16]|replace('T', ' ') }} UTC
```

  (use the real source name of CrowdSec events as the key).
- Under the detail `<div>` of each event (line 19), one more line:

```html
      <div style="font-size:12px;margin-top:6px;"><a href="{{ e.triage }}" style="color:#7fb2ff;text-decoration:none;font-weight:700;">Set a status →</a></div>
```

- Lines 29-33, the buttons: remove the `{% if threats %}` pair; the red button becomes
  `<a href="{{ queue }}" ...>Open the triage queue →</a>`, the outlined one `<a href="{{ timeline }}" ...>Activity</a>`
  (keep the styles of the two existing buttons).

`sentinel/templates/mail/_layout.html:33`, the default footer:

```html
{% block footer %}Automated message from Sentinel.{% if base_url %} <a href="{{ base_url }}/me#mail" style="color:#8d97ad;">Choose which mails you get</a>.{% endif %}{% endblock %}
```

Templates that override `footer` keep their text. Check that `render(...)` callers pass `base_url` (they do for
events, digest and message mails); where one does not, the link is simply absent.

- [ ] **Step 5: Run the tests**

Run: `python -m pytest -q -p no:cacheprovider tests/test_mail_ledger.py tests/test_phase23.py tests/test_fleet_mail.py tests/test_followups_mail.py`
Expected: all pass. A test that asserted the old footer sentence or "Open threats" is updated.

- [ ] **Step 6: Look at it**

Render one mail to a file and open it in a browser (no SMTP needed):

```bash
python - <<'EOF'
from sentinel import mailer
rows = [{"id": 7, "severity": "critical", "ts": "2026-11-27T06:09:41+00:00", "title": "Malicious package x 1.0 in shop",
         "detail": "MAL-2026-1. Remove it and rotate secrets.", "ref": "/vuln/MAL-2026-1", "source": "intel", "triage": "https://sentinel.example/s/demo/triage/event/7"}]
open("/tmp/events.html", "w").write(mailer.render("events.html", title=rows[0]["title"], events=rows, more=0,
     sev_colors=mailer.SEV, base_url="https://sentinel.example", hostname="demo",
     queue="https://sentinel.example/s/demo/triage", timeline="https://sentinel.example/s/demo/timeline"))
EOF
```

Check: the "Set a status" link is visible under the event, two buttons, the footer link.

- [ ] **Step 7: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/ tests/
git commit -m "feat(mail): event mails link each event to its triage page, name sources right, link to mail settings"
```

---

### Task 5: The triage queue lists what nobody looked at, and many events get a status at once

`/s/<slug>/triage` lists only objects that already have a triage row. Nobody ever created one, so the page is
empty and the "New" counter is 0 while hundreds of events are untouched. And a status can be set on one event at a
time, which nobody will do for forty exposure events.

**Files:**
- Modify: `sentinel/routes/triage.py` (`_visible_items` :71-88, `triage_list` :101-109, new route),
  `sentinel/templates/triage_list.html`
- Test: `tests/test_triage_web.py`

**Interfaces:**
- Consumes: `triage.can_see`, `triage.can_set`, `triage.set_state(conn, user, srv, kind, ref, status, owner_id, ip)`,
  `triage.get(conn, kind, ref)`.
- Produces: `/triage` also lists events of the last 14 days with severity critical, high or medium and no triage
  row, as `new`. `POST /triage/bulk` with form fields `status`, `ids` (repeated, `event:<id>` or `alert:<id>`),
  `listed` (repeated, same shape), `all` (`1` = use `listed`), `csrf`, `server_id`.

- [ ] **Step 1: Write the failing test** (append to `tests/test_triage_web.py`; it already has `add_event`, `triage`, `roles_app`,
  `as_user`, `S1 = "/s/redwood-staging"` and the `post(tc, path, **data)` helper that adds the CSRF token; if `post`
  does not pass a list as a repeated form field, send `data={"listed": [...]}` the way httpx expects)

```python
def test_queue_lists_untouched_events_and_bulk_sets_a_status(tmp_path):
    app, s, c = roles_app(tmp_path)
    mm, vh = as_user(app, "mm"), as_user(app, "vh")
    for sev, title in (("high", "New public listener tcp/8080"), ("medium", "Container q is restarting"),
                       ("low", "Root logged in from the VPN")):
        add_event(c, "host", "k", sev, title, "", "/host", server_id=1)
    c.commit()
    ids = [r[0] for r in c.execute("SELECT id FROM events ORDER BY id")]
    page = mm.get(f"{S1}/triage").text
    assert "New public listener tcp/8080" in page and "Container q is restarting" in page
    assert "Root logged in from the VPN" not in page          # low events were never mailed: not in the queue
    assert f"{S1}/triage/event/{ids[0]}" in page

    assert post(vh, f"{S1}/triage/bulk", status="resolved", ids=f"event:{ids[0]}").status_code == 403
    r = post(mm, f"{S1}/triage/bulk", status="false_positive", all="1",
             listed=[f"event:{ids[0]}", f"event:{ids[1]}"])
    assert r.status_code == 303
    assert {triage.get(c, "event", i)["status"] for i in ids[:2]} == {"false_positive"}
    assert triage.get(c, "event", ids[2])["status"] == "new"
    assert post(mm, f"{S1}/triage/bulk", status="nonsense", ids=f"event:{ids[0]}").status_code == 303   # flash, no change
    assert triage.get(c, "event", ids[0])["status"] == "false_positive"
```

- [ ] **Step 2: Run it, it must fail**

Run: `python -m pytest -q -p no:cacheprovider tests/test_triage_web.py -k queue_lists`
Expected: FAIL (`New public listener tcp/8080` not in the page).

- [ ] **Step 3: Implement the queue** (`sentinel/routes/triage.py`; add `import datetime as dt` if missing)

```python
QUEUE_DAYS = 14         # how far back the queue looks for events nobody gave a status
QUEUE_MAX = 200


def _untouched(conn: sqlite3.Connection, user, srv) -> list[dict]:
    """Events worth a mail (medium and up) of the last QUEUE_DAYS without a triage row: they are New."""
    since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=QUEUE_DAYS)).isoformat(timespec="seconds")
    out = []
    for row in conn.execute(
            "SELECT e.* FROM events e LEFT JOIN triage t ON t.object_kind = 'event' AND t.object_ref = CAST(e.id AS TEXT)"
            " WHERE e.server_id = ? AND e.ts >= ? AND e.severity IN ('critical', 'high', 'medium')"
            " AND t.object_ref IS NULL ORDER BY CASE e.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,"
            " e.ts DESC LIMIT ?", (srv["id"], since, QUEUE_MAX)):
        if triage.can_see(conn, user, srv, "event", row):
            out.append({"object_kind": "event", "object_ref": str(row["id"]), "status": "new", "owner_id": None,
                        "owner": "", "updated_at": "", "label": triage.LABELS["new"], "title": row["title"],
                        "when": row["ts"] or "", "severity": row["severity"],
                        "href": _item_path("event", row["id"])})
    return out
```

At the end of `_visible_items`, before `return out`:

```python
    if status in ("", "new") and not mine:
        out += _untouched(conn, user, srv)
        out.sort(key=lambda d: {"investigating": 0, "new": 1}.get(d["status"], 2))    # stable: keeps each group's order
```

and change its docstring to "The server's triaged objects, and the recent events nobody touched, that the user may
see; open ones first."

- [ ] **Step 4: Implement the bulk route** (inside `register`, after `triage_list`)

```python
    @app.post("/triage/bulk")
    def triage_bulk(request: Request, status: str = Form(""), ids: list[str] = Form([]),
                    listed: list[str] = Form([]), all: str = Form(""), csrf: str = Form(""),
                    server_id: int | None = Form(None), user=Depends(h.current_user),
                    conn: sqlite3.Connection = Depends(h.db)):
        """One status for many objects; the owner of each stays who it was."""
        h.check_csrf(request, csrf)
        srv = h.form_server(request, conn, user, server_id)
        if not triage.can_set(conn, user, srv):
            raise HTTPException(403, "Only the owner and the server's managers set the status.")
        done = 0
        for item in (listed if all == "1" else ids)[:QUEUE_MAX]:
            kind, _, ref = item.partition(":")
            try:
                triage.set_state(conn, user, srv, kind, ref, status, triage.get(conn, kind, ref)["owner_id"],
                                 h.client_ip(request))
                done += 1
            except PermissionError:
                continue                    # not his to see: skipped, the others are set
            except triage.TriageError as e:
                h.flash(request, str(e), "bad")
                break
        if done:
            h.flash(request, f"{done} set to {triage.LABELS[status]}.")
        return RedirectResponse(nav.server_path(srv["slug"], "/triage"), status_code=303)
```

`all` shadows the builtin inside this function; if the linter objects, name the parameter `every` with
`Form("", alias="all")`.

`triage_list`: pass `can_set=triage.can_set(conn, user, srv)` and `statuses=triage.STATUSES` to the template.

- [ ] **Step 5: Implement the template** (`sentinel/templates/triage_list.html`)

- The lead: `What needs a look: the events of the last 14 days that were worth a mail and have no status yet
  (<b>New</b>), and everything someone took up. Give an event a status when you have looked at it.`
- When `can_set`, wrap the table section in
  `<form method="post" action="{{ u('/triage/bulk') }}">` with the same hidden fields the status form in
  `sentinel/templates/triage.html` has (CSRF token, `server_id`); copy them from there.
- A first column (only when `can_set`): for every row
  `<input type="checkbox" name="ids" value="{{ i.object_kind }}:{{ i.object_ref }}">` and
  `<input type="hidden" name="listed" value="{{ i.object_kind }}:{{ i.object_ref }}">`. Adjust `colspan` of the
  empty row.
- Under the table, when `can_set and items`:

```html
  <div class="card-f">
    <label class="field inline"><span>Set status</span><select class="inp" name="status">{% for s in statuses %}{% if s != 'new' %}<option value="{{ s }}">{{ labels[s] }}</option>{% endif %}{% endfor %}</select></label>
    <button class="btn" type="submit">On the selected</button>
    <button class="btn" type="submit" name="all" value="1">On all {{ items|length }} listed</button>
  </div>
```

  Use the footer / form classes that other list pages with a form use (look at `sentinel/templates/actions.html`
  or the mute form in `sentinel/templates/_triage.html`); `card-f` and `field inline` are placeholders for them.
- The empty text: `Nothing waits for a look` + (` with this status` when filtered).

- [ ] **Step 6: Run the tests**

Run: `python -m pytest -q -p no:cacheprovider tests/test_triage_web.py tests/test_triage.py`
Expected: all pass. An existing assertion that the queue is empty for a server with untouched events is updated.

- [ ] **Step 7: Look at it**

Start the app on a copy of a database (`README.md`, "Run locally"), log in as a manager, open
`/s/<slug>/triage`: the events are listed, "New" has a count, selecting two and "On the selected" moves them, a
viewer sees the list without checkboxes.

- [ ] **Step 8: Full suite and commit**

```bash
python -m pytest -q -x -p no:cacheprovider
git add sentinel/ tests/
git commit -m "feat(triage): the queue lists untouched events; one form sets a status on many"
```

---

## After the last task

- [ ] Run the whole suite, read `git log --oneline`: five commits.
- [ ] Report to Alix: the table "What changes for the reader", the two new settings and their defaults, and that
  nothing was deployed.

**Checks on production after the deploy** (read-only):

```sql
-- mails per day and kind since the deploy; compare with about 34 a day before
SELECT substr(ts, 1, 10) day, kind, COUNT(*) FROM mail_log WHERE msg = 1 AND ok = 1 GROUP BY 1, 2 ORDER BY 1 DESC;
-- is anything held?
SELECT COUNT(*) FROM events WHERE notified_at IS NULL AND severity IN ('critical', 'high', 'medium');
-- does anybody triage now?
SELECT status, COUNT(*) FROM triage GROUP BY 1;
```

**Not in this plan** (decided, with the reason):

- One mail per person for all servers, and one event for the same CVE on several servers. Both need the per-server
  parts of `send_events` (throttle, pause, maintenance, subject prefix) rebuilt. The measured cases come from the
  false alarms; measure again from the ledger two weeks after both plans are live, then decide.
- A daily "still open" mail. The triage queue and the digest cover it; a third recurring mail is what this plan
  removes.
- Mute with a condition (a kind only from an address or with a text). The case that asked for it, root logins from
  the VPN, is solved at the source in the false-alarms plan. Mute per kind per server exists.
- Links in a mail that set a status with one click. Mail scanners open links; a status would be set by a robot.
  The link opens the event's page, the status is one button there.
- The triage chip on every list (Threats, Today, Host) and a menu entry with the count of new events: UI backlog,
  `docs/audits/2026-11-27-mail-ui-ai-audit.md` section 4.6.
