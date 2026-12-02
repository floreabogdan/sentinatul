"""followups-2fa review fixes: I1 (audit index), M1 (atomic lock check), M3 (a 2FA reset clears the lock)."""
import threading

import pyotp
import pytest

from sentinel import auth
from sentinel.db import connect

WRONG = "000001"


@pytest.fixture
def world(tmp_path):
    c = connect(tmp_path / "s.db")
    for name in ("alix", "bob"):
        auth.create_user(c, name, "a-long-enough-password", "admin")
        c.execute("UPDATE users SET totp_secret = ? WHERE username = ?", (auth.new_totp_secret(), name))
    c.commit()
    return c, tmp_path / "s.db"


def user(c, name="alix"):
    return c.execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()


def right(u):
    return pyotp.TOTP(u["totp_secret"]).now()


def rows(c, action):
    return c.execute("SELECT COUNT(*) FROM audit WHERE action = ?", (action,)).fetchone()[0]


def plan(c, sql, params):
    return " | ".join(r[3] for r in c.execute("EXPLAIN QUERY PLAN " + sql, params))


def test_lock_queries_use_the_audit_index(world):
    c, _ = world
    for i in range(200):       # some unrelated rows, so a scan and an index search differ
        c.execute("INSERT INTO audit(ts, username, ip, action, detail) VALUES(?, ?, '', 'login', '')",
                  (f"2026-01-01T00:00:{i % 60:02d}+00:00", f"user{i}"))
    c.commit()
    marks = ",".join("?" * len(auth.STEP_UP_REFUSED))
    counted = plan(c, auth.FAILS_SQL.format(marks=marks),
                   ("alix", *auth.STEP_UP_REFUSED, "2026-01-01", "alix", auth.TOTP_RESET))
    assert "audit_user_action" in counted and "SCAN audit" not in counted, counted
    already = plan(c, auth.LOCKED_SQL, ("alix", auth.STEP_UP_LOCKED, 1))
    assert "SCAN audit" not in already, already


@pytest.mark.parametrize("flow", ["login", "step_up"])
def test_parallel_wrong_codes_cannot_pass_the_limit(world, flow):
    c, path = world
    u, n = user(c), 20
    barrier, out = threading.Barrier(n), []

    def one():
        conn = connect(path)
        barrier.wait()
        if flow == "login":
            out.append(auth.login_code(conn, u, "1.2.3.4", WRONG))
        else:
            out.append(auth.step_up(conn, u, "1.2.3.4", WRONG, "probe key refused", "x"))
        conn.close()

    threads = [threading.Thread(target=one) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    refused, locked = ("2fa failed", "2fa locked") if flow == "login" else ("probe key refused", auth.STEP_UP_LOCKED)
    assert out.count("wrong") == auth.STEP_UP_LIMIT and out.count("locked") == n - auth.STEP_UP_LIMIT
    assert rows(c, refused) == auth.STEP_UP_LIMIT and rows(c, locked) == 1


def test_a_2fa_reset_clears_both_locks_of_that_user_only(world):
    c, _ = world
    for name in ("alix", "bob"):
        for _ in range(auth.STEP_UP_LIMIT):
            auth.login_code(c, user(c, name), "1.2.3.4", WRONG)
            auth.step_up(c, user(c, name), "1.2.3.4", WRONG, "probe key refused", "x")
    assert auth.login_code(c, user(c), "1.2.3.4", right(user(c))) == "locked"

    assert auth.reset_totp(c, "alix")          # access reset / admin 2FA reset / CLI reset-2fa
    assert rows(c, auth.TOTP_RESET) == 1
    c.execute("UPDATE users SET totp_secret = ? WHERE username = 'alix'", (auth.new_totp_secret(),))  # new enrolment
    c.commit()
    assert auth.login_code(c, user(c), "1.2.3.4", right(user(c))) == "ok"
    assert auth.step_up(c, user(c), "1.2.3.4", WRONG, "probe key refused", "x") == "wrong"    # counting again
    bob = user(c, "bob")
    assert auth.login_code(c, bob, "1.2.3.4", right(bob)) == "locked"
    assert auth.step_up(c, bob, "1.2.3.4", right(bob), "probe key refused", "x") == "locked"
