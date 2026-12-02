"""Cloudflare plan Task 15: edge block pages (IP page form, /admin/cloudflare-blocks)."""
import pyotp

from sentinel import access, auth, cfblock
from tests.roles_fixture import as_user, user
from tests.test_cf_block import IP, env  # noqa: F401 - the fixture

PAGE = "/admin/cloudflare-blocks"
S = "/s/redwood-staging"
IP2 = "45.155.205.234"                # ruling F1: public and unprotected


def csrf(tc):
    return tc.get(PAGE).text.split('name="csrf" value="')[1].split('"')[0]


def fresh(tc, c):
    """Ruling F2: one login per test; the login spent the current window, so forget it before a step-up."""
    c.execute("UPDATE users SET totp_last = 0")
    c.commit()
    return pyotp.TOTP(tc.secret).now()


def test_ip_page_offers_the_form_only_to_who_may(env):
    a, s, c, cid, fake = env
    r = as_user(a, "own").get(f"{S}/ip/{IP}")
    assert r.status_code == 200
    assert 'data-test="ip-cf-block"' in r.text and f'action="{PAGE}"' in r.text
    mm = as_user(a, "mm")
    page = mm.get(f"{S}/ip/{IP}")
    assert page.status_code == 200 and 'data-test="ip-cf-block"' not in page.text   # manager of srv 1 only
    access.set_member(c, user(c, "mm")["id"], 2, "manager", "test")
    c.commit()
    assert 'data-test="ip-cf-block"' in mm.get(f"{S}/ip/{IP}").text


def test_ip_page_shows_an_active_block_without_the_write_token(env):
    a, s, c, cid, fake = env
    own = as_user(a, "own")
    own.post(PAGE, data={"csrf": csrf(own), "conn_id": cid, "ip": IP, "kind": "block", "hours": 24})
    c.execute("UPDATE cf_conns SET write_enc = NULL")
    c.commit()
    page = own.get(f"{S}/ip/{IP}").text
    assert 'data-test="ip-cf-block"' in page and "Redwood: proposed" in page
    assert f'action="{PAGE}"' not in page                     # no write token: nothing to propose with
    assert 'data-test="ip-cf-block"' not in own.get(f"{S}/ip/{IP2}").text


def test_propose_approve_reject_through_the_pages(env):
    a, s, c, cid, fake = env
    own = as_user(a, "own")
    r = own.post(PAGE, data={"csrf": csrf(own), "conn_id": cid, "ip": IP, "kind": "block", "hours": 24,
                             "reason": "scanner"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == PAGE
    bid = c.execute("SELECT id FROM cf_blocks").fetchone()[0]
    page = own.get(PAGE).text
    assert IP in page and "scanner" in page and f"{PAGE}/{bid}/approve" in page
    r = own.post(f"{PAGE}/{bid}/approve", data={"csrf": csrf(own), "code": "000000"}, follow_redirects=True)
    assert auth.STEP_UP_TEXT["wrong"] in r.text                                   # ruling F8
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "proposed"
    assert c.execute("SELECT COUNT(*) FROM audit WHERE action = 'cloudflare action refused'").fetchone()[0] == 1
    own.post(f"{PAGE}/{bid}/approve", data={"csrf": csrf(own), "code": fresh(own, c)})
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "queued"
    assert "approved, applying" in own.get(PAGE).text
    bad = own.post(PAGE, data={"csrf": csrf(own), "conn_id": cid, "ip": "10.0.0.1", "kind": "block", "hours": 24},
                   follow_redirects=True)
    assert "cannot be blocked" in bad.text
    own.post(PAGE, data={"csrf": csrf(own), "conn_id": cid, "ip": IP2, "kind": "block", "hours": 24},
             follow_redirects=False)
    bid2 = c.execute("SELECT id FROM cf_blocks WHERE net = ?", (IP2,)).fetchone()[0]
    own.post(f"{PAGE}/{bid2}/reject", data={"csrf": csrf(own)})
    assert c.execute("SELECT status FROM cf_blocks WHERE id = ?", (bid2,)).fetchone()[0] == "rejected"
    assert "rejected" in own.get(PAGE).text                                       # history


def test_active_block_offers_lift(env):
    a, s, c, cid, fake = env
    own = as_user(a, "own")
    own.post(PAGE, data={"csrf": csrf(own), "conn_id": cid, "ip": IP, "kind": "block", "hours": 24})
    c.execute("UPDATE cf_blocks SET status = 'done', done_at = '2026-12-01T12:00:00+00:00',"
              " expires_at = '2026-12-02T12:00:00+00:00', result = 'blocked'")
    c.commit()
    page = own.get(PAGE).text
    assert 'data-test="cf-blocks-active"' in page and "2026-12-02 12:00" in page
    own.post(PAGE, data={"csrf": csrf(own), "conn_id": cid, "ip": IP, "kind": "unblock"})
    assert c.execute("SELECT status FROM cf_blocks WHERE kind = 'unblock'").fetchone()[0] == "proposed"


def test_access_and_csrf(env):
    a, s, c, cid, fake = env
    tcs = {name: as_user(a, name) for name in ("own", "mm", "dd", "vv")}        # ruling F2: one login each
    for name, status in (("own", 200), ("mm", 200), ("dd", 403), ("vv", 403)):
        assert tcs[name].get(PAGE).status_code == status, name
    own, mm = tcs["own"], tcs["mm"]
    r = own.post(PAGE, data={"conn_id": cid, "ip": IP, "kind": "block", "hours": 24}, follow_redirects=False)
    assert r.status_code == 400
    assert c.execute("SELECT COUNT(*) FROM cf_blocks").fetchone()[0] == 0
    assert "No Cloudflare connection you may block on" in mm.get(PAGE).text   # mm: srv 1 only
    r = mm.post(PAGE, data={"csrf": csrf(mm), "conn_id": cid, "ip": IP, "kind": "block", "hours": 24},
                follow_redirects=True)
    assert cfblock.NOT_YOURS in r.text                   # final batch (hh)/(ii): the flash itself, no oracle
    assert c.execute("SELECT COUNT(*) FROM cf_blocks").fetchone()[0] == 0
    # someone else's proposal: mm neither sees it nor may approve or reject it
    own.post(PAGE, data={"csrf": csrf(own), "conn_id": cid, "ip": IP, "kind": "block", "hours": 24})
    bid = c.execute("SELECT id FROM cf_blocks").fetchone()[0]
    assert IP not in mm.get(PAGE).text
    for path, data in ((f"{PAGE}/{bid}/approve", {"code": fresh(mm, c)}), (f"{PAGE}/{bid}/reject", {})):
        r = mm.post(path, data={"csrf": csrf(mm), **data}, follow_redirects=True)
        assert cfblock.WHO in r.text                     # final batch (hh): text only the refusal has
    assert c.execute("SELECT status FROM cf_blocks").fetchone()[0] == "proposed"


def test_cloudflare_page_links_the_blocks_page(env):
    a, s, c, cid, fake = env
    assert f'href="{PAGE}"' in as_user(a, "own").get("/admin/cloudflare").text


def flash_of(r):
    return r.text.split('class="note bad sec-s">')[1].split("</div></div>")[0] if 'class="note bad' in r.text else ""


def test_who_may_not_block_learns_nothing_about_connections(env):
    """(ii) mm (manager of server 1 only): his own refusal, a missing connection and one without a write token all
    get the same answer and the same page."""
    a, s, c, cid, fake = env
    mm = as_user(a, "mm")
    answers = []
    for conn_id in (cid, 999):
        answers.append(flash_of(mm.post(PAGE, data={"csrf": csrf(mm), "conn_id": conn_id, "ip": IP, "kind": "block",
                                                     "hours": 24}, follow_redirects=True)))
    c.execute("UPDATE cf_conns SET write_enc = NULL")
    c.commit()
    answers.append(flash_of(mm.post(PAGE, data={"csrf": csrf(mm), "conn_id": cid, "ip": IP, "kind": "block",
                                                "hours": 24}, follow_redirects=True)))
    assert answers[0] and cfblock.NOT_YOURS in answers[0] and len(set(answers)) == 1, answers
    page = mm.get(PAGE).text
    assert "No Cloudflare connection you may block on" in page and 'name="conn_id"' not in page
    assert c.execute("SELECT COUNT(*) FROM cf_blocks").fetchone()[0] == 0


def test_old_active_block_stays_listed_beyond_the_row_cap(env):
    """(ii) An old permanent block is still under "Blocked now" (and can be lifted) after 600 newer rows."""
    a, s, c, cid, fake = env
    old = "45.155.205.77"
    c.execute("INSERT INTO cf_blocks(id, conn_id, kind, net, hours, status, proposed_by, proposed_at, done_at, result)"
              " VALUES('old', ?, 'block', ?, 0, 'done', 'own', '2025-01-01T00:00:00+00:00',"
              " '2025-01-01T00:00:00+00:00', 'blocked')", (cid, old))
    c.executemany("INSERT INTO cf_blocks(id, conn_id, kind, net, hours, status, proposed_by, proposed_at)"
                  " VALUES(?, ?, 'block', ?, 24, 'rejected', 'own', ?)",
                  [(f"r{i}", cid, IP2, f"2026-06-01T00:{i // 60:02d}:{i % 60:02d}+00:00") for i in range(600)])
    c.commit()
    lst = cfblock.listing(c, user(c, "own"))
    assert [b["id"] for b in lst["active"]] == ["old"] and len(lst["history"]) == 50
    page = as_user(a, "own").get(PAGE).text
    active = page.split('data-test="cf-blocks-active"')[1].split("</section>")[0]
    assert old in active and 'value="unblock"' in active


def test_ip_page_shows_range_blocks_that_hold_the_address(env):
    """(gg) A done block of 45.155.205.0/24 shows on the IP page of 45.155.205.233 (and of its ::ffff: form)."""
    a, s, c, cid, fake = env
    c.execute("INSERT INTO cf_blocks(id, conn_id, kind, net, hours, status, proposed_by, proposed_at, done_at)"
              " VALUES('rng', ?, 'block', '45.155.205.0/24', 0, 'done', 'own', '2026-12-01T10:00:00+00:00',"
              " '2026-12-01T10:00:00+00:00')", (cid,))
    c.commit()
    own = as_user(a, "own")
    card = own.get(f"{S}/ip/{IP}").text.split('data-test="ip-cf-block"')[1].split("</section>")[0]
    assert "Redwood: blocked as part of" in card and "45.155.205.0/24" in card
    assert "45.155.205.0/24" not in own.get(f"{S}/ip/45.155.206.1").text
    u = user(c, "own")
    assert [b["id"] for b in cfblock.for_ip(c, u, f"::ffff:{IP}")["active"]] == ["rng"]
    assert cfblock.for_ip(c, user(c, "vv"), IP) is None                      # still scoped
