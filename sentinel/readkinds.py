"""Read kinds of probe 2.0 (plan 05) other than the data-store checks (sentinel/datastore.py): `tail` — the
last lines of one container's log; `collect` — "upload a fresh audit or inventory bundle now". Registered with sentinel/reads.py on import. The probe's answer is
untrusted: every key, type and length is checked, every line passes remotelogs.clean_line before it is stored."""
from __future__ import annotations

import datetime as dt
import json
import re

from . import access, reads, remotelogs, servers

RE_CONTAINER = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
LINES = (100, 200, 500, 1000)            # choices offered by the Logs tab; validate accepts 1..1000
MSG_MAX = 2000
LINES_MAX = 1000


def validate_tail(conn, server, params: dict) -> dict:
    container, lines = params.get("container"), params.get("lines")
    if not isinstance(container, str) or not RE_CONTAINER.match(container):
        raise ValueError("bad container")
    if type(lines) is not int or not 1 <= lines <= LINES_MAX:
        raise ValueError("bad lines")
    return {"container": container, "lines": lines}


def tail_params(container: str, lines: int) -> dict:
    return validate_tail(None, None, {"container": container, "lines": lines})


def tail_result(conn, settings, server, row, data: dict) -> str:
    if not isinstance(data, dict) or set(data) != {"driver", "lines", "truncated"}:
        raise ValueError("expected driver, lines, truncated")
    driver, lines, truncated = data["driver"], data["lines"], data["truncated"]
    if not isinstance(driver, str) or len(driver) > 32:
        raise ValueError("bad driver")
    if not isinstance(truncated, bool):
        raise ValueError("bad truncated")
    if not isinstance(lines, list) or len(lines) > LINES_MAX:
        raise ValueError("bad lines")
    out, hidden = [], 0
    for line in lines:
        if not isinstance(line, dict) or set(line) != {"t", "s", "m"}:
            raise ValueError("bad line")
        t, s, m = line["t"], line["s"], line["m"]
        if not isinstance(t, str) or len(t) > 40 or s not in ("o", "e") or not isinstance(m, str):
            raise ValueError("bad line")
        text = remotelogs.clean_line(m)
        if text is None:
            hidden += 1
            continue
        out.append({"t": remotelogs.clean_line(t) or "", "s": s, "m": text[:MSG_MAX]})
    return json.dumps({"driver": remotelogs.clean_line(driver) or "", "lines": out, "truncated": truncated,
                       "hidden": hidden})


reads.register(reads.ReadKind("tail", "logs", validate_tail, tail_result, ttl=120))


# ---- collect: "Collect audit now" / "Collect inventory now" on the host page ----------------------------

COLLECT_KINDS = ("audit", "inventory")
COLLECT_GAP = 600
WAIT_USER = "answers within 5 minutes"     # plain-user probe: cron */5, never X-Probe-Again (P5)


def validate_collect(conn, server, params: dict) -> dict:
    if not isinstance(params, dict) or set(params) != {"kind"} or params.get("kind") not in COLLECT_KINDS:
        raise ValueError("bad kind")
    clean = {"kind": params["kind"]}
    if conn is not None:
        row = reads.last(conn, server["id"], "collect", clean)
        since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=COLLECT_GAP)
        done = reads._parse(row["done_at"]) if row and row["state"] == "done" else None
        if done is not None and done > since:
            raise ValueError("A collect of this kind was asked less than 10 minutes ago.")
    return clean


def collect_result(conn, settings, server, row, data: dict) -> str:
    if not isinstance(data, dict) or data != {"started": True}:
        raise ValueError("expected started: true")
    return json.dumps({"started": True})


def wait_label(srv) -> str:
    return WAIT_USER if servers.probe_info(srv).get("mode", "root") == "user" else ""


def collect_ctx(conn, user, srv) -> dict | None:
    """The host page's Collect buttons: None unless the user may act on the host and the probe answers collect."""
    if srv is None or not access.can(conn, user, srv, "host_act") or "collect" not in servers.probe_reads(srv):
        return None
    return {k: reads.last(conn, srv["id"], "collect", {"kind": k}) for k in COLLECT_KINDS} | {"wait": wait_label(srv)}


reads.register(reads.ReadKind("collect", "host_act", validate_collect, collect_result, ttl=120))
