"""Cloudflare plan Task 14: approval-gated edge blocks (sentinel/cfblock.py, spec R12)."""
import dataclasses
import datetime as dt

import pyotp
import pytest

from sentinel import access, cfblock, cloudflare, exposure, hostaudit
from tests.cf_fake import ACC, KEY, LIST_ID, TOKEN, WRITE, Z1, err, standard, writable
from tests.roles_fixture import as_user, roles_app, user

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
IP = "45.155.205.233"                 # ruling F1: public and unprotected (TEST-NET is refused as "special")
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


def code(tc, c):
    """A fresh code (ruling F2: one login per test; the login spent the current window, so forget it)."""
    c.execute("UPDATE users SET totp_last = 0")
    c.commit()
    return pyotp.TOTP(tc.secret).now()


def approved(tc, c, s, cid, hours=24):
    """A block proposed and approved by the owner (tc: his one login), waiting for the watcher."""
    bid = cfblock.propose(c, s, cid, "block", IP, hours, user(c, "own"))
    cfblock.approve(c, s, bid, user(c, "own"), code(tc, c))
    c.commit()
    return bid


def test_protected_and_wide_nets_refused(env):
    a, s, c, cid, fake = env
    own = user(c, "own")
    for raw, text in (("10.0.0.1", "private"), ("45.155.0.0/16", "too wide"), ("nonsense", "not an IP"),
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
    with pytest.raises(cfblock.BlockError, match=cfblock.NOT_YOURS):        # final batch (ii): no oracle
        cfblock.propose(c, s, cid, "block", IP, 24, mm)
    bid = cfblock.propose(c, s, cid, "block", IP, 24, own, reason="scanner")
    with pytest.raises(cfblock.BlockError, match="already has a Cloudflare block"):
        cfblock.propose(c, s, cid, "block", IP, 168, own)                    # one block row per IP and account
    tc = as_user(a, "mm")
    with pytest.raises(cfblock.BlockError, match="manager of every server"):
        cfblock.approve(c, s, bid, user(c, "mm"), code(tc, c))
    access.set_member(c, mm["id"], 2, "manager", "test")
    c.commit()
    with pytest.raises(cfblock.BlockError, match="code"):
        cfblock.approve(c, s, bid, user(c, "mm"), "000000")
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare action refused'").fetchone()[0] == 1
    cfblock.approve(c, s, bid, user(c, "mm"), code(tc, c))
    row = c.execute("SELECT * FROM cf_blocks WHERE id = ?", (bid,)).fetchone()
    assert row["status"] == "queued" and row["decided_by"] == "mm"
    acts = [r[0] for r in c.execute("SELECT action FROM audit WHERE action LIKE 'cloudflare block%' ORDER BY id")]
    assert acts == ["cloudflare block proposed", "cloudflare block approved"]
    with pytest.raises(cfblock.BlockError, match="no longer open"):
        cfblock.reject(c, bid, user(c, "mm"))


def test_only_the_owner_when_no_site_is_mapped(env):
    a, s, c, cid, fake = env
    c.execute("DELETE FROM cf_sites")
    access.set_member(c, user(c, "mm")["id"], 2, "manager", "test")
    c.commit()
    assert not cfblock.may(c, user(c, "mm"), cid) and cfblock.may(c, user(c, "own"), cid)


def test_reject(env):
    a, s, c, cid, fake = env
    bid = cfblock.propose(c, s, cid, "block", IP, 24, user(c, "own"))
    with pytest.raises(cfblock.BlockError, match="manager of every server"):
        cfblock.reject(c, bid, user(c, "mm"))
    cfblock.reject(c, bid, user(c, "own"))
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "rejected"
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare block rejected'").fetchone()[0] == 1


def test_run_queued_creates_list_and_rule_then_adds_and_lifts(env):
    a, s, c, cid, fake = env
    bid = approved(as_user(a, "own"), c, s, cid)
    assert cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None) == 1
    row = c.execute("SELECT * FROM cf_blocks WHERE id = ?", (bid,)).fetchone()
    assert row["status"] == "done" and row["expires_at"].startswith("2026-12-02T12:00")
    assert [i["ip"] for i in fake.items] == [IP]
    assert c.execute("SELECT list_id FROM cf_conns").fetchone()[0] == LIST_ID
    puts = [x for x in fake.calls if x[0] == "PUT"]
    assert puts and puts[0][3]["rules"][0]["expression"] == "ip.src in $sentinel_block"
    assert puts[0][1] == f"/zones/{Z1}/rulesets/phases/http_request_firewall_custom/entrypoint"   # mapped zone only
    assert all(x[4] == f"Bearer {WRITE}" for x in fake.calls if x[0] in ("PUT", "POST", "DELETE"))
    assert cfblock.active(c, cid, IP)["id"] == bid
    # a day later the watcher lifts it on its own (no approval), audited
    assert cfblock.run_queued(s, transport=fake.transport, now=NOW + dt.timedelta(hours=25),
                              pause=lambda x: None) >= 1
    assert fake.items == []
    assert c.execute("SELECT status FROM cf_blocks WHERE id = ?", (bid,)).fetchone()[0] == "lifted"
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare block lifted'").fetchone()[0] == 1
    assert cfblock.active(c, cid, IP) is None
    for x in fake.calls:
        assert WRITE not in str(x[3])


def test_unblock_by_hand_needs_approval_too(env):
    a, s, c, cid, fake = env
    tc = as_user(a, "own")
    approved(tc, c, s, cid, hours=0)
    cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None)
    assert c.execute("SELECT expires_at FROM cf_blocks").fetchone()[0] is None          # permanent
    assert cfblock.run_queued(s, transport=fake.transport, now=NOW + dt.timedelta(days=400),
                              pause=lambda x: None) == 0
    ub = cfblock.propose(c, s, cid, "unblock", IP, 0, user(c, "own"))
    cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None)
    assert [i["ip"] for i in fake.items] == [IP]                                          # not approved yet
    cfblock.approve(c, s, ub, user(c, "own"), code(tc, c))
    c.commit()
    assert cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None) == 1
    assert fake.items == [] and cfblock.active(c, cid, IP) is None


def test_existing_rule_is_reused_and_busy_account_waits(env):
    a, s, c, cid, fake = env
    writable(fake, rules=[{"id": "r1", "ref": "sentinel_block", "expression": "ip.src in $sentinel_block"}],
             list_exists=True)
    fake.on("POST", f"/accounts/{ACC}/rules/lists/{LIST_ID}/items", (429, {"success": False, "errors": [
        {"code": 10000, "message": "pending bulk operation"}]}))
    approved(as_user(a, "own"), c, s, cid, hours=0)
    cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None)
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "queued"          # tried again next turn
    assert not [x for x in fake.calls if x[0] == "PUT"]                                    # entrypoint exists
    assert f"/zones/{Z1}/rulesets/{'c' * 32}/rules" not in fake.paths("POST")              # rule already there
    assert f"/accounts/{ACC}/rules/lists" not in fake.paths("POST")                        # list found by name


def test_client_rules_kept_and_full_zone_reported(env):
    a, s, c, cid, fake = env
    theirs = [{"id": f"r{i}", "ref": f"own{i}", "action": "skip", "expression": f"ip.src in $office{i}"}
              for i in range(5)]
    writable(fake, rules=theirs)
    fake.on("POST", f"/zones/{Z1}/rulesets/{'c' * 32}/rules", (400, err(20120, "rules limit exceeded")))
    approved(as_user(a, "own"), c, s, cid)
    cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None)
    row = c.execute("SELECT status, result FROM cf_blocks").fetchone()
    assert row["status"] == "done" and "no room" in row["result"] and "limit" in row["result"]
    posted = [x for x in fake.calls if x[0] == "POST" and x[1].endswith("/rules")]
    assert posted and "position" not in posted[0][3]                                     # appended after theirs
    assert not [x for x in fake.calls if x[0] in ("PUT", "PATCH") or (x[0] == "DELETE" and "/rulesets" in x[1])]
    assert c.execute("SELECT rule_state FROM cf_zones WHERE zone_id = ?", (Z1,)).fetchone()[0].startswith("no room")


def test_list_limit_reached_fails_with_a_clear_text(env):
    a, s, c, cid, fake = env
    fake.on("POST", f"/accounts/{ACC}/rules/lists", (400, err(10027, "quota exceeded")))
    approved(as_user(a, "own"), c, s, cid)
    cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None)
    row = c.execute("SELECT status, result FROM cf_blocks").fetchone()
    assert row["status"] == "failed" and "sentinel_block" in row["result"] and "quota exceeded" in row["result"]
    assert WRITE not in row["result"] and fake.items == []


def test_protected_at_execution_time_fails_the_row(env, monkeypatch):
    a, s, c, cid, fake = env
    approved(as_user(a, "own"), c, s, cid)
    monkeypatch.setattr(cfblock.actions, "protected", lambda *a, **k: "now on the never-block list")
    cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None)
    row = c.execute("SELECT status, result FROM cf_blocks").fetchone()
    assert row["status"] == "failed" and "never-block" in row["result"] and fake.items == []


def test_lift_without_write_token_retries_once_a_day(env):
    a, s, c, cid, fake = env
    approved(as_user(a, "own"), c, s, cid)
    cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None)
    cloudflare.clear_write(c, cid)
    c.commit()
    later = NOW + dt.timedelta(hours=25)
    for minutes in (0, 1, 2):
        cfblock.run_queued(s, transport=fake.transport, now=later + dt.timedelta(minutes=minutes),
                           pause=lambda x: None)
    assert c.execute("SELECT COUNT(*) FROM cf_blocks WHERE kind = 'unblock'").fetchone()[0] == 1
    cfblock.run_queued(s, transport=fake.transport, now=later + dt.timedelta(hours=25), pause=lambda x: None)
    assert c.execute("SELECT COUNT(*) FROM cf_blocks WHERE kind = 'unblock'").fetchone()[0] == 2


def test_proposals_expire(env):
    a, s, c, cid, fake = env
    cfblock.propose(c, s, cid, "block", IP, 24, user(c, "own"))
    c.execute("UPDATE cf_blocks SET proposed_at = '2026-01-01T00:00:00+00:00'")
    assert cfblock.expire(c, s) == 1
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "expired"


def test_deleted_connection_drops_its_blocks(env):
    a, s, c, cid, fake = env
    approved(as_user(a, "own"), c, s, cid)
    cloudflare.delete(c, cid)
    c.commit()
    assert cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None) == 0
    assert c.execute("SELECT COUNT(*) FROM cf_blocks").fetchone()[0] == 0


def test_second_block_of_a_blocked_ip_refused_and_timed_lift_ends_only_its_row(env):
    """Review Important 1: a timed lift must never end another approved block of the same IP."""
    a, s, c, cid, fake = env
    tc = as_user(a, "own")
    bid = approved(tc, c, s, cid)
    cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None)
    with pytest.raises(cfblock.BlockError, match="already has a Cloudflare block in this account"):
        cfblock.propose(c, s, cid, "block", IP, 0, user(c, "own"))
    # an older pair (from before the refusal, account_id is unique so one connection per account):
    # a permanent block of the same IP next to the timed one
    c.execute("INSERT INTO cf_blocks(id, conn_id, kind, net, hours, status, proposed_by, proposed_at, done_at)"
              " VALUES('perm', ?, 'block', ?, 0, 'done', 'own', ?, ?)", (cid, IP, NOW.isoformat(), NOW.isoformat()))
    c.commit()
    cfblock.run_queued(s, transport=fake.transport, now=NOW + dt.timedelta(hours=25), pause=lambda x: None)
    st = dict(c.execute("SELECT id, status FROM cf_blocks WHERE kind = 'block'").fetchall())
    assert st == {bid: "lifted", "perm": "done"}
    assert [i["ip"] for i in fake.items] == [IP]                         # the permanent block still holds
    assert not [x for x in fake.calls if x[0] == "DELETE"]


def test_unexpected_answer_fails_the_row_and_the_queue_goes_on(env):
    """Review Important 2: a non-CfError fails only its row (type name only), audited; the rest still runs."""
    a, s, c, cid, fake = env
    tc = as_user(a, "own")
    first = approved(tc, c, s, cid)
    second = cfblock.propose(c, s, cid, "block", "45.155.205.234", 24, user(c, "own"))
    cfblock.approve(c, s, second, user(c, "own"), code(tc, c))
    c.commit()
    calls = {"n": 0}

    def odd(req, body):                    # list create: the first answer has no id (KeyError), then a good one
        calls["n"] += 1
        return (200, {"success": True, "errors": [], "result": {} if calls["n"] == 1 else {"id": LIST_ID}})
    fake.on("POST", f"/accounts/{ACC}/rules/lists", odd)
    assert cfblock.run_queued(s, transport=fake.transport, now=NOW, pause=lambda x: None) == 2
    rows = dict(c.execute("SELECT id, status || ':' || result FROM cf_blocks").fetchall())
    assert rows[first] == "failed:unexpected answer: KeyError" and rows[second] == "done:blocked"
    assert [i["ip"] for i in fake.items] == ["45.155.205.234"]
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare block failed'").fetchone()[0] == 1


def test_racing_decisions_only_the_first_counts(env, monkeypatch):
    """Review Minor 1: the state change is compare-and-set; a reject landing during approval's step-up wins."""
    a, s, c, cid, fake = env
    tc = as_user(a, "own")
    bid = cfblock.propose(c, s, cid, "block", IP, 24, user(c, "own"))
    real = cfblock.auth.step_up

    def racing(*args, **kw):
        out = real(*args, **kw)
        c.execute("UPDATE cf_blocks SET status = 'rejected' WHERE id = ?", (bid,))   # the other admin's reject
        return out
    monkeypatch.setattr(cfblock.auth, "step_up", racing)
    with pytest.raises(cfblock.BlockError, match="no longer open"):
        cfblock.approve(c, s, bid, user(c, "own"), code(tc, c))
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "rejected"
    assert not c.execute("SELECT 1 FROM audit WHERE action = 'cloudflare block approved'").fetchone()


def test_ipv4_mapped_ipv6_is_the_ipv4_address(env):
    """Review Minor 4: ::ffff:a.b.c.d meets the never-block list and Cloudflare as a.b.c.d."""
    a, s, c, cid, fake = env
    own = user(c, "own")
    with pytest.raises(cfblock.BlockError, match="cannot be blocked"):
        cfblock.propose(c, s, cid, "block", "::ffff:11.22.33.44", 24, own)
    with pytest.raises(cfblock.BlockError, match="private"):
        cfblock.propose(c, s, cid, "block", "::ffff:10.0.0.1", 24, own)
    with pytest.raises(cfblock.BlockError, match="too wide"):
        cfblock.propose(c, s, cid, "block", "::ffff:45.155.0.0/112", 24, own)
    bid = cfblock.propose(c, s, cid, "block", f"::ffff:{IP}", 24, own)
    assert c.execute("SELECT net FROM cf_blocks WHERE id = ?", (bid,)).fetchone()[0] == IP


def test_watcher_round_runs_blocks_and_timed_lifts(env, monkeypatch):
    """The watch.run_once hook end to end: proposal -> approval -> round adds the item; time up -> round lifts."""
    from sentinel import watch
    a, s, c, cid, fake = env
    monkeypatch.setattr(cloudflare, "TRANSPORT", fake.transport)
    bid = approved(as_user(a, "own"), c, s, cid)
    assert watch.run_once(s, mail=False).get("cf_blocks") == 1
    assert [i["ip"] for i in fake.items] == [IP]
    assert c.execute("SELECT status FROM cf_blocks WHERE id = ?", (bid,)).fetchone()[0] == "done"
    c.execute("UPDATE cf_blocks SET expires_at = '2026-01-01T00:00:00+00:00' WHERE id = ?", (bid,))
    c.commit()
    assert watch.run_once(s, mail=False).get("cf_blocks") == 1
    assert fake.items == []
    assert c.execute("SELECT status FROM cf_blocks WHERE id = ?", (bid,)).fetchone()[0] == "lifted"


def test_watcher_round_leaves_blocks_alone_when_cloudflare_is_off(env, monkeypatch):
    from sentinel import watch
    a, s, c, cid, fake = env
    monkeypatch.setattr(cloudflare, "TRANSPORT", fake.transport)
    approved(as_user(a, "own"), c, s, cid)
    assert "cf_blocks" not in watch.run_once(dataclasses.replace(s, cloudflare=False), mail=False)
    assert fake.items == [] and c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "queued"


# ---- final batch C ---------------------------------------------------------------------------------------------

def run(s, fake, when=NOW):
    return cfblock.run_queued(s, transport=fake.transport, now=when, pause=lambda x: None)


def test_client_rule_using_the_list_is_recognised_by_its_list_reference(env):
    """(dd) A client rule that uses $sentinel_block in an expression of its own: Sentinel adds no second rule."""
    a, s, c, cid, fake = env
    writable(fake, rules=[{"id": "r1", "ref": "theirs", "action": "managed_challenge",
                           "expression": '(ip.src in $sentinel_block and http.host ne "shop.example.com")'}])
    tc = as_user(a, "own")
    approved(tc, c, s, cid)
    run(s, fake)
    assert c.execute("SELECT status, result FROM cf_blocks").fetchone()[:] == ("done", "blocked")
    assert not [x for x in fake.calls if x[0] in ("POST", "PUT") and "/rulesets" in x[1]]
    # a list of a similar name is not ours
    c.execute("DELETE FROM cf_blocks")
    c.commit()
    writable(fake, rules=[{"id": "r1", "ref": "theirs", "action": "block", "expression": "ip.src in $sentinel_block_x"}])
    approved(tc, c, s, cid)
    run(s, fake)
    assert [x for x in fake.calls if x[0] == "POST" and x[1].endswith("/rules")]


def test_rule_errors_are_labelled_by_their_cause(env):
    """(ee) "no room" only for the rule limit; a refused permission says so; no mapped zone is said too."""
    a, s, c, cid, fake = env
    writable(fake, rules=[])
    fake.on("POST", f"/zones/{Z1}/rulesets/{'c' * 32}/rules", (403, err(10000, "Authentication error")))
    tc = as_user(a, "own")
    approved(tc, c, s, cid)
    run(s, fake)
    row = c.execute("SELECT status, result FROM cf_blocks").fetchone()
    assert row["status"] == "done" and "rule not added" in row["result"] and "Authentication error" in row["result"]
    assert "no room" not in row["result"]
    assert c.execute("SELECT rule_state FROM cf_zones WHERE zone_id = ?", (Z1,)).fetchone()[0].startswith(
        "rule not added")
    c.execute("DELETE FROM cf_blocks")
    c.execute("DELETE FROM cf_sites")
    c.commit()
    bid = cfblock.propose(c, s, cid, "block", IP, 24, user(c, "own"))
    cfblock.approve(c, s, bid, user(c, "own"), code(tc, c))
    c.commit()
    run(s, fake)
    assert "no mapped zone" in c.execute("SELECT result FROM cf_blocks").fetchone()[0]


def test_no_write_lock_is_held_while_cloudflare_answers(env):
    """(ee) Another connection can write while Sentinel waits on the list item and on the rule."""
    import sqlite3
    a, s, c, cid, fake = env
    seen = []

    def probe():
        other = sqlite3.connect(s.db_path, timeout=0)
        try:
            other.execute("UPDATE cf_conns SET name = name")
            other.commit()
            seen.append("free")
        except sqlite3.OperationalError as e:
            seen.append(str(e))
        finally:
            other.close()

    def put(req, body):
        probe()
        return {"success": True, "errors": [], "result": {"id": "c" * 32}}

    def add(req, body):
        probe()
        fake.items.append({"id": "i0", "ip": body[0]["ip"]})
        return {"success": True, "errors": [], "result": {"operation_id": "op1"}}
    fake.on("PUT", f"/zones/{Z1}/rulesets/phases/http_request_firewall_custom/entrypoint", put)
    fake.on("POST", f"/accounts/{ACC}/rules/lists/{LIST_ID}/items", add)
    approved(as_user(a, "own"), c, s, cid)
    run(s, fake)
    assert seen == ["free", "free"]
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "done"
    assert c.execute("SELECT list_id FROM cf_conns").fetchone()[0] == LIST_ID
    assert c.execute("SELECT rule_state FROM cf_zones WHERE zone_id = ?", (Z1,)).fetchone()[0] == "created"


def test_transient_errors_stay_queued_then_give_up(env):
    """(dd) 5xx and network errors keep the row queued for the next turn, at most TRIES turns."""
    import httpx
    a, s, c, cid, fake = env
    answers = iter([(503, err(10013, "service unavailable"))] * 2)

    def flaky(req, body):
        a = next(answers, None)
        if a is None:
            raise httpx.ConnectError("down")
        return a
    fake.on("POST", f"/accounts/{ACC}/rules/lists/{LIST_ID}/items", flaky)
    approved(as_user(a, "own"), c, s, cid)
    run(s, fake)
    row = c.execute("SELECT status, tries, result FROM cf_blocks").fetchone()
    assert row["status"] == "queued" and row["tries"] == 1 and "service unavailable" in row["result"]
    for _ in range(cfblock.TRIES - 2):
        run(s, fake)
    row = c.execute("SELECT status, tries FROM cf_blocks").fetchone()
    assert row[:] == ("queued", cfblock.TRIES - 1)
    run(s, fake)
    row = c.execute("SELECT status, result FROM cf_blocks").fetchone()
    assert row["status"] == "failed" and row["result"].startswith(f"gave up after {cfblock.TRIES} tries: network")
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare block failed'").fetchone()[0] == 1


def test_a_stale_list_id_is_found_again_next_turn(env):
    """(dd) The stored list is gone (404): the row stays queued and the next turn finds the list by name."""
    a, s, c, cid, fake = env
    writable(fake, list_exists=True)
    c.execute("UPDATE cf_conns SET list_id = ?", ("d" * 32,))
    c.commit()
    approved(as_user(a, "own"), c, s, cid)
    run(s, fake)
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "queued"
    assert c.execute("SELECT list_id FROM cf_conns").fetchone()[0] is None
    run(s, fake)
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "done"
    assert [i["ip"] for i in fake.items] == [IP] and c.execute("SELECT list_id FROM cf_conns").fetchone()[0] == LIST_ID


def test_unblock_of_an_item_already_gone_is_done(env):
    """(dd) A 404 for the list item (or the list) on unblock: nothing to lift, the unblock is done."""
    a, s, c, cid, fake = env
    tc = as_user(a, "own")
    approved(tc, c, s, cid, hours=0)
    run(s, fake)
    fake.on("DELETE", f"/accounts/{ACC}/rules/lists/{LIST_ID}/items", (404, err(10001, "item not found")))
    ub = cfblock.propose(c, s, cid, "unblock", IP, 0, user(c, "own"))
    cfblock.approve(c, s, ub, user(c, "own"), code(tc, c))
    c.commit()
    run(s, fake)
    assert c.execute("SELECT status, result FROM cf_blocks WHERE id = ?", (ub,)).fetchone()[:] == (
        "done", "already gone at Cloudflare")
    assert cfblock.active(c, cid, IP) is None
    assert c.execute("SELECT status FROM cf_blocks WHERE kind = 'block'").fetchone()[0] == "lifted"


def test_server_block_path_reads_ipv4_mapped_as_ipv4(env):
    """(ff) actions._network (the server block) maps ::ffff:a.b.c.d to a.b.c.d, so its limits and the
    never-block list apply as for IPv4."""
    import ipaddress
    from sentinel import actions
    s = env[1]
    assert actions._network(f"::ffff:{IP}") == ipaddress.ip_network(f"{IP}/32")
    assert actions._network("::ffff:45.155.205.0/120") == ipaddress.ip_network("45.155.205.0/24")
    with pytest.raises(actions.ActionError, match="too wide"):
        actions._network("::ffff:45.155.0.0/112")
    assert actions.protected(s, actions._network("::ffff:10.0.0.1")) == "private or special address"
    assert actions._network("2001:db8::1") == ipaddress.ip_network("2001:db8::1/128")

