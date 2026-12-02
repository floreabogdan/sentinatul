"""Probe 2.0 live config readers (design §4.4): beat, sites, errors, error_logs, and the poll_now hook that turns
the minute poll timer into the beat while `beat` is on. Never raise on a bad value: the default is used."""
from __future__ import annotations

from . import config2, kit, legacy

SITES_MAX = 200
TIMEOUT_MIN, TIMEOUT_MAX = 1.0, 10.0


def beat_on(cfg: dict, root: bool) -> bool:
    return bool(config2.value(cfg, "beat", root))


def sites_cfg(cfg: dict, root: bool) -> dict:
    d = config2.SITES_DEFAULT
    got = config2.value(cfg, "sites", root)
    enabled, mx, timeout = got.get("enabled"), got.get("max"), got.get("timeout")
    if not isinstance(enabled, bool):
        enabled = d["enabled"]
    if not isinstance(mx, int) or isinstance(mx, bool):
        mx = d["max"]
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout != timeout:
        timeout = d["timeout"]
    return {"enabled": enabled, "max": min(max(mx, 1), SITES_MAX),
            "timeout": float(min(max(timeout, TIMEOUT_MIN), TIMEOUT_MAX))}


def errors_on(cfg: dict, root: bool) -> bool:
    v = config2.value(cfg, "errors", root)
    return v if isinstance(v, bool) else True


def error_logs(cfg: dict, root: bool) -> list:
    got = config2.value(cfg, "error_logs", root)
    out: list = []
    for p in got if isinstance(got, list) else []:
        if (isinstance(p, str) and p.startswith("/") and len(p) <= config2.MAX_PATH and "\0" not in p
                and ".." not in p.split("/") and p not in out):
            out.append(p)
            if len(out) == config2.MAX_ERROR_LOGS:
                break
    return out


def poll_now(cfg: dict, state) -> bool:
    """True when the beat is on: every minute start of the poll timer then runs (the beat is due every
    BEAT_DUE seconds; the probe decides inside the run). Never raises (False)."""
    try:
        return beat_on(cfg, kit.probe_mode(legacy) == "root")
    except Exception:  # noqa: BLE001 - a hook never breaks the 1.x poll
        return False
