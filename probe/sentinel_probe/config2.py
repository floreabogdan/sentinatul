"""The twelve config keys of probe 2.0 (design §4.4): defaults, checks, and the non-fatal problems."""
from __future__ import annotations

import copy
import os
import re

from . import legacy

KEYS = ("reads", "beat", "sites", "project_depth", "docs", "git", "errors", "error_logs", "datastore", "recipes",
        "protected_containers", "dict")
LEGACY_KEYS = ("actions", "backups", "ban", "cert_dirs", "docker", "image_libs", "image_libs_max_new", "indicators",
               "logs", "lynis", "max_upload_mb", "project_dirs", "project_roots", "protected_ips", "protected_keys",
               "proxy_conf", "proxy_container", "server", "services", "token", "updates", "url")
READS = ("tail", "datastore", "collect")
SITES_DEFAULT = {"enabled": True, "max": 60, "timeout": 5}
DATASTORE_DEFAULT = {"exec": False, "projects": []}
MAX_ERROR_LOGS = 16
MAX_PATH = 512
MAX_DATASTORE_PROJECTS = 64
RE_PROJECT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

_DEFAULTS = {"reads": [], "sites": SITES_DEFAULT, "project_depth": 3, "docs": True, "git": True, "errors": True,
             "error_logs": [], "datastore": DATASTORE_DEFAULT, "recipes": [], "protected_containers": [],
             "dict": True}


def value(cfg: dict, key: str, root: bool) -> object:
    """The configured value of a 2.0 key, or its default; always a fresh copy. KeyError for another key."""
    if key not in KEYS:
        raise KeyError(key)
    if key == "beat":
        return bool(cfg.get("beat", root))
    if key in ("sites", "datastore"):
        out = copy.deepcopy(_DEFAULTS[key])
        got = cfg.get(key)
        if isinstance(got, dict):
            out.update(copy.deepcopy(got))
        return out
    return copy.deepcopy(cfg[key] if key in cfg else _DEFAULTS[key])


def _bad(msg: str) -> None:
    raise legacy.ProbeError(msg)


def _whole(v, lo: int, hi: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _number(v, lo: float, hi: float) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and lo <= v <= hi


def _bool(cfg: dict, key: str) -> None:
    if not isinstance(cfg[key], bool):
        _bad(f"{key} must be true or false")


def _reads(cfg: dict, key: str) -> None:
    v = cfg[key]
    if not isinstance(v, list) or any(not isinstance(r, str) or r not in READS for r in v):
        _bad(f"reads must be a list of {', '.join(READS)}")


def _sites(cfg: dict, key: str) -> None:
    v = cfg[key]
    if not isinstance(v, dict):
        _bad("sites must be an object")
    for k in v:
        if k not in SITES_DEFAULT:
            _bad(f"sites: unknown key {k!r}")
    if "enabled" in v and not isinstance(v["enabled"], bool):
        _bad("sites.enabled must be true or false")
    if "max" in v and not _whole(v["max"], 1, 200):
        _bad("sites.max must be a whole number from 1 to 200")
    if "timeout" in v and not _number(v["timeout"], 1, 10):
        _bad("sites.timeout must be a number from 1 to 10")


def _project_depth(cfg: dict, key: str) -> None:
    if not _whole(cfg[key], 1, 4):
        _bad("project_depth must be a whole number from 1 to 4")


def _error_logs(cfg: dict, key: str) -> None:
    v = cfg[key]
    if not isinstance(v, list):
        _bad("error_logs must be a list of paths")
    if len(v) > MAX_ERROR_LOGS:
        _bad(f"error_logs: at most {MAX_ERROR_LOGS} paths")
    for i, p in enumerate(v):
        if not (isinstance(p, str) and len(p) <= MAX_PATH and p.startswith("/") and "\x00" not in p
                and os.path.normpath(p) == p):
            _bad(f"error_logs[{i}]: path must be absolute and normalised")


def _datastore(cfg: dict, key: str) -> None:
    v = cfg[key]
    if not isinstance(v, dict):
        _bad("datastore must be an object")
    for k in v:
        if k not in DATASTORE_DEFAULT:
            _bad(f"datastore: unknown key {k!r}")
    if "exec" in v and not isinstance(v["exec"], bool):
        _bad("datastore.exec must be true or false")
    if "projects" in v:
        p = v["projects"]
        if not (p == "*" or (isinstance(p, list) and len(p) <= MAX_DATASTORE_PROJECTS
                             and all(isinstance(n, str) and RE_PROJECT.match(n) for n in p))):
            _bad('datastore.projects must be "*" or a list of project names')


def _list(cfg: dict, key: str) -> None:
    if not isinstance(cfg[key], list):     # plan 06 checks the rows
        _bad(f"{key} must be a list")


_CHECKS = {"reads": _reads, "beat": _bool, "sites": _sites, "project_depth": _project_depth, "docs": _bool,
           "git": _bool, "errors": _bool, "error_logs": _error_logs, "datastore": _datastore, "recipes": _list,
           "protected_containers": _list, "dict": _bool}


def check(cfg: dict, user_mode: bool) -> None:
    """Raise legacy.ProbeError on the first bad 2.0 value. user_mode: for later rules, unused here."""
    for key in KEYS:
        if key in cfg:
            _CHECKS[key](cfg, key)


def unknown_keys(cfg: dict) -> list[str]:
    return sorted(k for k in cfg if k not in KEYS and k not in LEGACY_KEYS)


def problems(cfg: dict) -> list[str]:
    """Non-fatal config problems (a typo never stops collect or poll)."""
    out = [f"unknown key {k!r}" for k in unknown_keys(cfg)]
    from . import recipes as _recipes
    out += _recipes.problems(cfg)
    return out
