"""Leaked-password check (design 2026-11-30 §4.1): the Pwned Passwords range API, k-anonymity.
Only the first five characters of the password's SHA-1 leave Sentinel. The password, its hash and the rest of the
hash are never stored and never logged. When the service gives no usable answer the caller lets the password
through (fail open): a host without internet must still be able to set passwords."""
from __future__ import annotations

import hashlib
import re

import httpx

URL = "https://api.pwnedpasswords.com/range/"
TIMEOUT = 3.0
MAX_TEXT = 200_000          # a real answer is under 100 KB
MESSAGE = "This password appears in known data leaks. Choose another one."
_LINE = re.compile(r"^([0-9A-F]{35}):(\d{1,12})$")


def _get(url: str, headers: dict, timeout: float):
    return httpx.get(url, headers=headers, timeout=timeout, follow_redirects=False)


def leaked(password: str, get=None) -> int | None:
    """How many times the password is in the leak list (0 = not found); None = no usable answer."""
    digest = hashlib.sha1(password.encode("utf-8", "replace")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    try:
        r = (get or _get)(URL + prefix, headers={"Add-Padding": "true"}, timeout=TIMEOUT)
        if r.status_code != 200:
            return None
        text = r.text[:MAX_TEXT]
    except Exception:  # noqa: BLE001  any failure means "could not ask"; nothing is logged on purpose
        return None
    count, lines = 0, 0
    for line in text.splitlines():
        m = _LINE.match(line.strip().upper())
        if not m:
            continue
        lines += 1
        if m.group(1) == suffix:
            count = max(count, int(m.group(2)))
    return count if lines else None      # not one well-formed line = not the service's answer


def refusal(settings, password: str, get=None) -> str | None:
    """The sentence to show when the password must be refused, else None (check off, not found, no answer)."""
    if not settings.pwned:
        return None
    return MESSAGE if (leaked(password, get) or 0) > 0 else None
