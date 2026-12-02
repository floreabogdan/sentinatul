"""Collector `errors` (design §5.4): new error lines of the project logs, the json-file logs of the project's
containers and the config's error_logs, grouped by signature into meta/errors.json. Cursors only go forward
(state/errors.json, collect mode only); the first run of a file starts at its end."""
from __future__ import annotations

import errno
import fnmatch
import hashlib
import json
import os
import re
import stat

from . import kit, legacy, livecfg, statefiles

READ_MAX = 20 << 20
LINE_MAX = 8 << 10
MAX_SIGS = 300
CHUNK = 64 << 10
MAX_KNOWN = 3000
SAMPLE_MAX = 300
SOURCES = {"magento2": ("var/log/exception.log", "var/log/system.log"), "laravel": ("storage/logs/laravel*.log",),
           "symfony": ("var/log/prod*.log",), "wordpress": ("wp-content/debug.log",)}
RE_DOCKER = re.compile(r"PHP Fatal|PHP Parse|Uncaught |Traceback \(most recent|panic: |FATAL|CRITICAL|\bERROR\b"
                       r"|Out of memory")
RE_M2_LEVEL = re.compile(r"\.(ERROR|CRITICAL|ALERT|EMERGENCY):")
RE_PREFIX = re.compile(r"^(\s*(\[[^\]]{0,64}\]|\([^)]{0,64}\)|\d{4}-\d\d-\d\d[T ][\d:.,+Z-]{5,40}))+\s*")
RE_QUOTED = re.compile(r"\"[^\"]{0,512}\"|'[^']{0,512}'")
RE_HEX = re.compile(r"[0-9a-fA-F]{8,}")
RE_NUM = re.compile(r"\d+")
RE_PATH = re.compile(r"(/[^\s/:\"']+)+")
STATE = "errors.json"
MEMBER = "meta/errors.json"


def _tail(m) -> str:
    return "/".join(m.group(0).strip("/").split("/")[-2:])


def normalise(line: str) -> str:
    s = RE_PREFIX.sub("", line, count=1)
    s = RE_QUOTED.sub('"…"', s)
    s = RE_HEX.sub("<h>", s)
    s = RE_NUM.sub("<n>", s)
    s = RE_PATH.sub(_tail, s)
    return s.lower()[:200]


def signature(line: str) -> str:
    return hashlib.sha1(normalise(line).encode("utf-8", "replace")).hexdigest()[:16]


def lines(fd: int, cursor: dict, budget: list, stop=None):
    """New complete lines of the open file `fd` (closed here) from `cursor` {"ino", "off"}, which advances to
    the end of the last complete line. `budget[0]` = bytes left to read (shared by every file of the run);
    `stop()` true = no time left. A line longer than LINE_MAX is cut, the rest skipped in the same pass."""
    try:
        st = os.fstat(fd)
        size = st.st_size
        if not isinstance(cursor.get("off"), int) or not isinstance(cursor.get("ino"), int):
            cursor.update(ino=st.st_ino, off=size)
            return
        if cursor["ino"] != st.st_ino or size < cursor["off"]:
            cursor.update(ino=st.st_ino, off=0)
        pos = cursor["off"]
        os.lseek(fd, pos, os.SEEK_SET)
        buf, over = bytearray(), False
        while budget[0] > 0 and not (stop and stop()):
            chunk = os.read(fd, min(CHUNK, budget[0]))
            if not chunk:
                break
            budget[0] -= len(chunk)
            start = 0
            while True:
                nl = chunk.find(b"\n", start)
                if nl < 0:
                    if not over:
                        buf += chunk[start:start + LINE_MAX - len(buf)]
                        over = len(buf) >= LINE_MAX
                    pos += len(chunk) - start
                    break
                if not over:
                    buf += chunk[start:min(nl, start + LINE_MAX - len(buf))]
                pos += nl + 1 - start
                cursor["off"] = pos
                line = bytes(buf[:LINE_MAX]).decode("utf-8", "replace").rstrip("\r")
                buf, over = bytearray(), False
                start = nl + 1
                if line:
                    yield line
    finally:
        os.close(fd)


def _open_in(dfd: int, name: str) -> int:
    st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, "not a regular file", name)
    return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)


def _open_path(path: str) -> int:
    d, name = os.path.split(path)
    dfd = legacy.open_dir(d or "/")
    try:
        return _open_in(dfd, name)
    finally:
        os.close(dfd)


def _project_files(root: str, kind: str) -> list:
    """(source, absolute path) of the kind's log files inside the project tree; symlinks are skipped."""
    out = []
    for rel in SOURCES.get(kind, ()):
        d, pat = os.path.split(rel)
        try:
            dfd = legacy.open_dir(os.path.join(root, d))
        except OSError:
            continue
        try:
            for n in sorted(os.listdir(dfd)):
                if not fnmatch.fnmatchcase(n, pat):
                    continue
                try:
                    if stat.S_ISREG(os.stat(n, dir_fd=dfd, follow_symlinks=False).st_mode):
                        out.append((os.path.join(d, n), os.path.join(root, d, n)))
                except OSError:
                    continue
        except OSError:
            pass
        finally:
            os.close(dfd)
    return out


def _keep(kind: str, source: str, line: str) -> bool:
    if kind == "docker":
        return bool(RE_DOCKER.search(line))
    if kind == "magento2" and source.endswith("system.log"):
        return bool(RE_M2_LEVEL.search(line))
    return bool(RE_M2_LEVEL.search(line) or RE_DOCKER.search(line))


def _log_paths(names: list) -> dict:
    """{container name: absolute json-file LogPath} from one `docker inspect`."""
    names = [n for n in names if isinstance(n, str) and kit.RE_NAME.match(n)]
    if not names:
        return {}
    rc, out, err = kit.sh(("docker", "inspect", "--format", "{{.Name}} {{.LogPath}}", *names), timeout=10)
    if rc != 0 and not out:
        legacy.note("errors", "partial", f"docker inspect: {err or rc}"[:200])
        return {}
    got = {}
    for row in out.decode("utf-8", "replace").splitlines():
        name, _, path = row.strip().partition(" ")
        name = name.lstrip("/")
        if name in names and path.startswith("/") and "\0" not in path and ".." not in path.split("/"):
            got[name] = path
    return got


def _jobs(ctx) -> list:
    """(project, source, kind, path) of every log to read this run."""
    jobs, containers = [], []
    disc = ctx.share.get("discovery") if isinstance(ctx.share.get("discovery"), dict) else {}
    for p in disc.get("projects") or []:
        if not isinstance(p, dict) or not isinstance(p.get("path"), str) or not p["path"].startswith("/"):
            continue
        name, kind = str(p.get("name") or "")[:128], str(p.get("kind") or "")
        for source, path in _project_files(p["path"], kind):
            jobs.append((name, source, kind, path))
        containers += [(name, c) for c in p.get("containers") or [] if isinstance(c, str)]
    if containers and not ctx.root:
        legacy.note("errors", "needs-root", "container logs are read as root only")
    elif containers:
        paths = _log_paths([c for _, c in containers])
        jobs += [(proj, f"docker:{c}", "docker", paths[c]) for proj, c in containers if c in paths]
    jobs += [("", path, "", path) for path in livecfg.error_logs(ctx.cfg, ctx.root)]
    return jobs


def collect_errors(ctx) -> None:
    if not livecfg.errors_on(ctx.cfg, ctx.root):
        return None
    old = statefiles.read_json(ctx.state, STATE, {})
    old = old if isinstance(old, dict) else {}
    cursors = old.get("cursors") if isinstance(old.get("cursors"), dict) else {}
    known = old.get("known") if isinstance(old.get("known"), dict) else {}
    now = legacy.utc_now()
    budget, truncated, denied, rows, seen = [READ_MAX], [], [], {}, {}

    def stop():
        return kit.left(ctx) <= 0
    for proj, source, kind, path in _jobs(ctx):
        if stop():
            truncated.append("time")
            legacy.note("errors", "partial", "budget used up")
            break
        if budget[0] <= 0:
            truncated.append("read")
            break
        try:
            fd = _open_path(path)
        except OSError as e:
            if e.errno != errno.ENOENT:
                denied.append(path)
            continue
        cur = dict(cursors[path]) if isinstance(cursors.get(path), dict) else {}
        try:
            for line in lines(fd, cur, budget, stop):
                if kind == "docker":
                    try:
                        line = str(json.loads(line).get("log") or "").rstrip("\r\n")
                    except (ValueError, AttributeError):
                        continue
                if not line or not _keep(kind, source, line):
                    continue
                sig = signature(line)
                r = rows.get((proj, source, sig))
                if r is not None:
                    r["count"] += 1
                    continue
                first = known[sig] if isinstance(known.get(sig), str) else now
                known.setdefault(sig, first)
                rows[(proj, source, sig)] = {"project": proj, "source": source, "sig": sig, "count": 1,
                                             "sample": legacy.redact(line)[:SAMPLE_MAX], "first": first, "last": now}
        except OSError:
            denied.append(path)
        seen[path] = cur
    if denied:
        legacy.note("errors", "denied", f"{len(denied)} log file(s) not readable")
    out = sorted(rows.values(), key=lambda r: (-r["count"], r["project"], r["source"], r["sig"]))
    if len(out) > MAX_SIGS:
        out, truncated = out[:MAX_SIGS], truncated + ["errors"]
    ctx.put(MEMBER, json.dumps({"schema": 1, "errors": out, "truncated": truncated}).encode())
    if ctx.mode == "collect":
        statefiles.write_json(ctx.state, STATE, {"cursors": seen, "known": dict(list(known.items())[-MAX_KNOWN:])})
    return None


kit.collector("errors", budget=30.0, after=("discovery",), config="errors",
              commands=(("docker", "inspect", "--format", "{{.Name}} {{.LogPath}}"),))(collect_errors)
