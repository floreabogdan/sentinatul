"""CLI adduser / passwd warn about a leaked password and continue (next6 plan 03, Task 3)."""
import io

import pytest

from sentinel import pwned
from sentinel.db import connect

WARNING = "warning: " + pwned.MESSAGE


def run(monkeypatch, tmp_path, argv, typed, count, setting="on", asked=None):
    from sentinel.__main__ import main
    asked = [] if asked is None else asked
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "c.db"))
    monkeypatch.setenv("SENTINEL_PWNED", setting)
    monkeypatch.setattr(pwned, "leaked", lambda password, get=None: asked.append(password) or count)
    monkeypatch.setattr("sys.stdin", io.StringIO(typed + "\n"))
    return main(argv), asked


def row(tmp_path, name):
    c = connect(tmp_path / "c.db")
    try:
        r = c.execute("SELECT * FROM users WHERE username = ?", (name,)).fetchone()
        return dict(r) if r else None
    finally:
        c.close()


def test_adduser_warns_and_continues(tmp_path, monkeypatch, capsys):
    rc, asked = run(monkeypatch, tmp_path, ["adduser", "ana", "--password-stdin"], "leaked-long-password", 42)
    io_ = capsys.readouterr()
    assert rc == 0 and "user ana created" in io_.out
    assert WARNING in io_.err.splitlines()
    assert row(tmp_path, "ana") is not None and asked == ["leaked-long-password"]
    assert "leaked-long-password" not in io_.out + io_.err


def test_adduser_clean_password_prints_no_warning(tmp_path, monkeypatch, capsys):
    rc, asked = run(monkeypatch, tmp_path, ["adduser", "ana", "--password-stdin"], "fresh-long-password", 0)
    io_ = capsys.readouterr()
    assert rc == 0 and WARNING not in io_.err and asked == ["fresh-long-password"]


def test_passwd_warns_and_continues(tmp_path, monkeypatch, capsys):
    run(monkeypatch, tmp_path, ["adduser", "ana", "--password-stdin"], "fresh-long-password", 0)
    before = row(tmp_path, "ana")
    capsys.readouterr()
    rc, asked = run(monkeypatch, tmp_path, ["passwd", "ana", "--password-stdin"], "leaked-long-password", 5)
    io_ = capsys.readouterr()
    assert rc == 0 and io_.out.strip() == "ok" and WARNING in io_.err.splitlines()
    assert row(tmp_path, "ana") != before                       # the password was set all the same


def test_passwd_unknown_user_does_not_ask(tmp_path, monkeypatch, capsys):
    rc, asked = run(monkeypatch, tmp_path, ["passwd", "nobody", "--password-stdin"], "leaked-long-password", 5)
    io_ = capsys.readouterr()
    assert io_.out.strip() == "no such user" and WARNING not in io_.err and asked == []


def test_no_answer_and_switched_off_print_no_warning(tmp_path, monkeypatch, capsys):
    rc, asked = run(monkeypatch, tmp_path, ["adduser", "ana", "--password-stdin"], "leaked-long-password", None)
    assert rc == 0 and WARNING not in capsys.readouterr().err and asked == ["leaked-long-password"]
    rc, asked = run(monkeypatch, tmp_path, ["adduser", "bob", "--password-stdin"], "leaked-long-password", 42,
                    setting="off")
    assert rc == 0 and WARNING not in capsys.readouterr().err and asked == []


def test_short_password_is_refused_before_the_check(tmp_path, monkeypatch):
    asked = []
    with pytest.raises((ValueError, SystemExit)):       # auth.create_user refuses under 12 characters
        run(monkeypatch, tmp_path, ["adduser", "ana", "--password-stdin"], "short", 42, asked=asked)
    assert asked == [] and row(tmp_path, "ana") is None
