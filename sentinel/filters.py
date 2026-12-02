"""Click-to-filter (U4): a value in a list adds a filter, a small ⊖ beside it a "not" filter.

The filters live in the query string: an include is one value (pkg=openssl), an exclusion is the same name with
an x in front and may repeat (xpkg=openssl&xpkg=curl). The helpers here are pure: they take the request's
(key, value) pairs and return URLs or SQL; the pages call them through the template globals fadd / fnot /
fdrop / xpills set up in web.py.
"""
from __future__ import annotations

from urllib.parse import urlencode

MAX_VALUES = 12          # exclusions per key that count (the rest are ignored)
MAX_LEN = 160            # a value longer than this is cut

# page -> {key: label}: the values a user may exclude on that page (the include keys are the same names)
EXCLUDABLE = {
    "findings": {"sev": "Severity", "pkg": "Package", "project": "Project", "target": "Target", "kind": "Kind"},
    "urgent": {"pkg": "Package", "srv": "Server"},
    "threats": {"sev": "Severity", "label": "Attack", "country": "Country", "ip": "IP"},
}

# findings: the SQL column of each key (severity: CRITICAL, HIGH, ... as stored)
FINDINGS_COLS = {"sev": "severity", "pkg": "pkg", "project": "project", "target": "target_id", "kind": "kind"}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


def _clean(v) -> str:
    return str(v if v is not None else "").strip()[:MAX_LEN]


def values(pairs, key: str) -> list[str]:
    """Every non-empty value of key, in order, without repeats, at most MAX_VALUES."""
    out: list[str] = []
    for k, v in pairs:
        v = _clean(v)
        if k == key and v and v not in out:
            out.append(v)
    return out[:MAX_VALUES]


def excluded(pairs, key: str) -> list[str]:
    return values(pairs, "x" + key)


def _url(path: str, pairs) -> str:
    pairs = [(k, v) for k, v in pairs if k != "page"]
    return path + ("?" + urlencode(pairs) if pairs else "")


def add(path: str, pairs, key: str, value) -> str:
    """Include filter key=value (replacing the one there was), the same value no longer excluded."""
    value = _clean(value)
    out = [(k, v) for k, v in pairs if k != key and not (k == "x" + key and v == value)]
    return _url(path, out + [(key, value)])


def exclude(path: str, pairs, key: str, value) -> str:
    """A "not" filter: x<key>=value added (once); an include of the same value goes."""
    value = _clean(value)
    out = [(k, v) for k, v in pairs if not (k == key and v == value) and not (k == "x" + key and v == value)]
    return _url(path, out + [("x" + key, value)])


def drop(path: str, pairs, key: str, value=None) -> str:
    """Without key (every value) or without the one key=value pair."""
    value = None if value is None else _clean(value)
    return _url(path, [(k, v) for k, v in pairs if not (k == key and (value is None or v == value))])


def pills(path: str, pairs, page: str, names: dict | None = None) -> list[dict]:
    """The exclusions in force on a page, for the Active filters bar: [{label, value, text, href}].
    names: optional {key: {value: shown text}} (a target id → its name)."""
    out = []
    for key, label in EXCLUDABLE.get(page, {}).items():
        for v in excluded(pairs, key):
            text = ((names or {}).get(key) or {}).get(v, v)
            out.append({"key": key, "label": label, "value": v, "text": text, "href": drop(path, pairs, "x" + key, v)})
    return out


def findings_where(pairs) -> tuple[list[str], list]:
    """SQL conditions (AND-ed by the caller) and args for the findings filters this module adds:
    sev= (include), xsev/xpkg/xproject/xtarget/xkind (exclusions). Values are bound, never pasted."""
    where, args = [], []
    sev = _clean(dict(pairs).get("sev", "")).upper()
    if sev in SEVERITIES:
        where.append("severity = ?")
        args.append(sev)
    for key, col in FINDINGS_COLS.items():
        xs = excluded(pairs, key)
        if key == "sev":
            xs = [x.upper() for x in xs if x.upper() in SEVERITIES]
        if key == "target":
            xs = [x for x in xs if x.isdigit()]
        if xs:
            where.append(f"{col} NOT IN ({','.join('?' * len(xs))})")
            args.extend(int(x) if key == "target" else x for x in xs)
    return where, args


def xpairs(pairs, page: str) -> list[tuple[str, str]]:
    """The page's exclusions as (name, value) pairs: the hidden inputs that keep them when a filter form is sent."""
    return [("x" + key, v) for key in EXCLUDABLE.get(page, {}) for v in excluded(pairs, key)]
