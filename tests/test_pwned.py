"""Leaked-password check (next6 plan 03, Task 1): only the 5-character prefix leaves, every failure is None."""
import os
from types import SimpleNamespace

import httpx
import pytest

from sentinel import pwned
from sentinel.config import Settings

PREFIX = "5BAA6"                                    # SHA-1("password") = 5BAA6 + SUFFIX
SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
OTHER = "0018A45C4D1DEF81644B54AB7F969B88D65:3"
BODY = f"{OTHER}\r\n{SUFFIX}:10434004\r\n011053FD0102E94D6AE2F8B83D76FAF94F6:0\r\n"


class Answer:
    def __init__(self, status_code=200, text=""):
        self.status_code, self.text = status_code, text


def fake(text="", status=200, calls=None, boom=None):
    def get(url, headers=None, timeout=None):
        if calls is not None:
            calls.append((url, headers, timeout))
        if boom is not None:
            raise boom
        return Answer(status, text)
    return get


def test_found_returns_the_count():
    assert pwned.leaked("password", get=fake(BODY)) == 10434004


def test_not_found_returns_zero():
    assert pwned.leaked("password", get=fake(OTHER + "\r\n")) == 0


def test_padding_line_counts_as_not_found():
    assert pwned.leaked("password", get=fake(f"{OTHER}\r\n{SUFFIX}:0\r\n")) == 0


def test_lower_case_and_plain_newlines_are_read():
    assert pwned.leaked("password", get=fake(f"{SUFFIX.lower()}:7\n")) == 7


def test_only_the_prefix_leaves():
    calls = []
    pwned.leaked("password", get=fake(BODY, calls=calls))
    assert len(calls) == 1
    url, headers, timeout = calls[0]
    assert url == "https://api.pwnedpasswords.com/range/" + PREFIX
    assert headers == {"Add-Padding": "true"} and timeout == 3.0
    assert SUFFIX not in repr(calls) and SUFFIX.lower() not in repr(calls)
    calls.clear()
    pwned.leaked("correct horse battery", get=fake(BODY, calls=calls))
    assert "correct" not in repr(calls) and len(calls[0][0]) == len("https://api.pwnedpasswords.com/range/") + 5


@pytest.mark.parametrize("get", [
    fake(boom=httpx.ConnectTimeout("slow")),
    fake(boom=OSError("no route")),
    fake(BODY, status=500),
    fake(BODY, status=404),
    fake(BODY, status=429),
    fake("<html><body>502 Bad Gateway</body></html>"),
    fake(""),
    fake("not:a:line\r\nzz:1\r\n"),
])
def test_no_usable_answer_is_none(get):
    assert pwned.leaked("password", get=get) is None


def test_default_get_has_a_timeout_and_follows_no_redirect(monkeypatch):
    seen = {}

    def httpx_get(url, **kw):
        seen.update(kw, url=url)
        return Answer(200, BODY)
    monkeypatch.setattr(httpx, "get", httpx_get)
    assert pwned.leaked("password") == 10434004
    assert seen["follow_redirects"] is False and seen["timeout"] == 3.0
    assert seen["url"].endswith("/range/" + PREFIX)


def test_refusal():
    on, off = SimpleNamespace(pwned=True), SimpleNamespace(pwned=False)
    assert pwned.MESSAGE == "This password appears in known data leaks. Choose another one."
    assert pwned.refusal(on, "password", get=fake(BODY)) == pwned.MESSAGE
    assert pwned.refusal(on, "password", get=fake(OTHER + "\r\n")) is None
    assert pwned.refusal(on, "password", get=fake(status=503)) is None            # fail open
    calls = []
    assert pwned.refusal(off, "password", get=fake(BODY, calls=calls)) is None and calls == []


def test_setting_is_on_unless_off(tmp_path, monkeypatch):
    def made():
        return Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False).pwned
    monkeypatch.delenv("SENTINEL_PWNED", raising=False)
    assert made() is True
    for value, want in (("off", False), ("OFF", False), ("on", True), ("", True)):
        monkeypatch.setenv("SENTINEL_PWNED", value)
        assert made() is want


def test_the_test_run_has_the_service_off():
    assert os.environ.get("SENTINEL_PWNED") == "off"       # tests/conftest.py: no test may reach the network
