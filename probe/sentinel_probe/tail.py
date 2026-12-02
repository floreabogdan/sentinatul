"""Read kind `tail` (probe 2.0, plan 05): the last lines of one container's log for the Logs tab. A json-file
log is read directly (only the last window of the file, never the whole); any other driver goes through
`docker logs --tail`. Every line is cleaned here (ANSI and control characters out, secrets and private keys
redacted) before it leaves the server; Sentinel cleans it once more."""
from __future__ import annotations

import json
import os
import re

from . import kit, legacy

BYTES_PER_LINE = 400
MAX_BYTES = 2 << 20          # read window and `docker logs` output cap
MIN_BYTES = 64 << 10         # the window is never smaller: one long line must not hide the rest
LOGS_TIMEOUT = 10
MSG_MAX = 2000
T_MAX = 40
LINES_MAX = 1000
COMMANDS = (("docker", "ps"), ("docker", "inspect"), ("docker", "info"), ("docker", "logs"))
RE_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def tail_params(params) -> tuple:
    """(container, lines) of a valid tail read; kit.Refused("bad params") otherwise."""
    if not isinstance(params, dict) or set(params) != {"container", "lines"}:
        raise kit.Refused("bad params")
    name, lines = params["container"], params["lines"]
    if not isinstance(name, str) or not legacy.RE_LOG_CONTAINER.match(name):
        raise kit.Refused("bad params")
    if type(lines) is not int or not 1 <= lines <= LINES_MAX:
        raise kit.Refused("bad params")
    return name, lines


def parse_json_lines(raw: bytes, cut_first: bool) -> list:
    """[{"t","s","m"}] from json-file bytes; a line that is not a complete record is skipped."""
    if cut_first:
        nl = raw.find(b"\n")
        raw = raw[nl + 1:] if nl >= 0 else b""
    out = []
    for chunk in raw.split(b"\n"):
        if not chunk.strip():
            continue
        try:
            rec = json.loads(chunk.decode("utf-8", "replace"))
        except (ValueError, RecursionError):
            continue
        if not isinstance(rec, dict) or not isinstance(rec.get("log"), str):
            continue
        t = rec.get("time")
        out.append({"t": t if isinstance(t, str) else "", "s": "e" if rec.get("stream") == "stderr" else "o",
                    "m": rec["log"]})
    return out


def _split_ts(line: str, stream: str) -> dict:
    t, _, m = line.partition(" ")
    return {"t": t, "s": stream, "m": m}


def parse_docker_logs(out: bytes, err: str) -> list:
    """`docker logs --timestamps` output: stdout lines "o", stderr lines "e", merged by their time stamp."""
    if isinstance(err, bytes):
        err = err.decode("utf-8", "replace")
    rows = [_split_ts(x, "o") for x in out.decode("utf-8", "replace").splitlines() if x.strip()]
    rows += [_split_ts(x, "e") for x in (err or "").splitlines() if x.strip()]
    rows.sort(key=lambda r: r["t"])          # stable: same stamp keeps stdout before stderr
    return rows


def clean(entries: list) -> list:
    """ANSI and control characters out, then one redact_lines pass over all messages; each cut to MSG_MAX."""
    msgs = [RE_CTRL.sub("", legacy.RE_ANSI.sub("", e["m"])) for e in entries]
    red = legacy.redact_lines("\n".join(msgs)).split("\n") if msgs else []
    if len(red) != len(msgs):                 # never happens; never show an unredacted line if it does
        red = [legacy.redact(m) for m in msgs]
    return [{"t": RE_CTRL.sub("", e["t"])[:T_MAX], "s": e["s"], "m": m[:MSG_MAX]} for e, m in zip(entries, red)]


def _sh(argv, timeout, limit=4 << 20):
    return kit.sh(list(argv), timeout=timeout, limit=limit)


def _read_window(fd: int, lines: int) -> tuple:
    size = os.fstat(fd).st_size
    want = min(max(lines * BYTES_PER_LINE, MIN_BYTES), MAX_BYTES)
    offset = max(0, size - want)
    os.lseek(fd, offset, os.SEEK_SET)
    buf = bytearray()
    while len(buf) < want:
        got = os.read(fd, want - len(buf))
        if not got:
            break
        buf += got
    return bytes(buf), offset


@kit.read_kind("tail", word="reads", budget=20.0, commands=COMMANDS)
def tail(ctx, params) -> dict:
    name, lines = tail_params(params)
    rc, out, err = _sh(["docker", "ps", "-a", "--format", "{{.Names}}"], 5)
    if rc != 0:
        raise kit.Refused("docker is not available: %s" % (err or rc))
    if name not in out.decode("utf-8", "replace").split():
        raise kit.Refused("no such container")
    rc, out, _ = _sh(["docker", "inspect", "--format", "{{.HostConfig.LogConfig.Type}}", name], 5)
    driver = (out.decode("utf-8", "replace").strip() if rc == 0 else "")[:32] or "unknown"
    entries, truncated = None, False
    if driver == "json-file":
        files = legacy.resolve_log_files({"reader": "docker", "container": name},
                                         runner=lambda argv: kit.sh(argv, timeout=5)[:2])
        fd = legacy._open_log(files[0]) if files else None
        if fd is not None:
            try:
                raw, offset = _read_window(fd, lines)
            finally:
                os.close(fd)
            entries = parse_json_lines(raw, offset > 0)[-lines:]
            truncated = offset > 0 and len(entries) < lines
    if entries is None:
        rc, out, err = _sh(["docker", "logs", "--tail", str(lines), "--timestamps", name], LOGS_TIMEOUT,
                           limit=MAX_BYTES)
        if rc != 0 and not out and not err:
            raise kit.Refused("docker logs failed")
        entries = parse_docker_logs(out, err)[-lines:]
        truncated = len(out) >= MAX_BYTES
    return {"driver": driver, "lines": clean(entries), "truncated": bool(truncated)}
