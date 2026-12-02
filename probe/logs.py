"""Log shipping (probe 1.5): web server and ssh logs sent to Sentinel, where CrowdSec reads them. A section of the built
probe: probe/build.py copies the part between the markers into sentinel-probe.py before the probe body, so the helpers
used here (open_regular, capture, _put, _small, _http's helpers, log, ProbeError, STATE, HOST_ROOT, PAUSED) exist when
these functions run.

Runs as root from its own timer (sentinel-probe-logs.timer, every minute). Only the sources of the local config.json
are read (Sentinel never names a path), only below /var/log/ and /var/lib/docker/containers/ (checked again on the
resolved path, files opened without following a symlink), only complete lines, with a raw and a line budget per run
and a daily budget Sentinel sends back. Lines are masked like Sentinel masks them (query secrets, Cookie and
Authorization headers, control characters) before they are written to the spool."""
from __future__ import annotations

import datetime as dt
import fcntl
import glob
import gzip
import http.client
import json
import os
import re
import ssl
import stat
import urllib.error
import urllib.request
from pathlib import Path

# >>> logs
# ---------------------------------------------------------------- logs (probe 1.5)

LOG_TYPES = ("nginx", "apache2", "syslog")
LOG_READERS = ("file", "docker", "journal")
LOG_ROOTS = ("/var/log/", "/var/lib/docker/containers/")
DOCKER_LOGS = "/var/lib/docker/containers/"
RE_LOG_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
RE_UNIT = re.compile(r"^[a-zA-Z0-9@._-]{1,64}$")
RE_LOG_CONTAINER = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
RE_LOG_SITE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
RE_DOCKER_LOG = re.compile(r"^(/[^\x00]+/containers/)([0-9a-f]{12,64})/\2-json\.log$")
RE_ROTATED = re.compile(r"(\.\d{1,3}|\.gz|\.xz|\.bz2|\.zst|-\d{8})$")
LOG_MAX_SOURCES = 16
LOG_MAX_FILES = 32                   # files one glob may give
LOG_PATH_MAX = 255
RUN_RAW = 20 << 20                   # bytes read per run, all sources together
RUN_LINES = 200_000                  # lines per run
FIRST_SCAN = 20 << 20                # how far back the first run looks for the last 24 h
READ_CHUNK = 1 << 20
LOG_LINE_MAX = 8192                  # the same cut as Sentinel (remotelogs.MAX_LINE)
RECORD_LINES = 1000                  # lines per NDJSON record
SPOOL_FILE_RAW = 8 << 20             # raw NDJSON per spool file
SPOOL_FILE_RECORDS = 500
SPOOL_MAX = 50 << 20                 # gzip bytes kept waiting; the oldest go first (spool-full gap)
SEND_MAX = 10 << 20                  # gzip bytes per request (Sentinel: remotelogs.MAX_GZ)
SEND_RAW = 32 << 20                  # raw bytes per request (Sentinel refuses above 40 MB)
SEND_RECORDS = 2000                  # records per request (Sentinel: remotelogs.MAX_RECORDS)
DAY_LIMIT_FACTOR = 2                 # the same factor as Sentinel: up to 2x the budget is sent, then the day stops
DEFAULT_BUDGET_MB = 100
MAX_PENDING_GAPS = 100
JOURNAL_LIMIT = 32 << 20
JOURNAL_TIMEOUT = 60
LOGS_STATE = "logs.json"
LOGS_SPOOL = "logs-spool"
LOGS_LOCK = "logs.lock"
LOGS_PATH = "/api/probe/v1/logs"
RE_SPOOL = re.compile(r"^(\d{8}T\d{6}-\d{4})-(\d{1,6})-(\d{1,10})\.ndjson\.gz$")

# masking: the same expressions as sentinel/remotelogs.py (test_masking_matches_sentinel)
RE_LOG_SECRET = re.compile(r"(?i)([?&;](?:password|pass|token|key|secret|code)=)[^&;\s\"]*")
RE_LOG_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
RE_LOG_HEADER = re.compile(r"(?i)^\s*(cookie|authorization):")
RE_ANSI = re.compile(r"\x1b\[[0-9;?]{0,32}[A-Za-z]")
RE_FOREGO = re.compile(r"^[A-Za-z0-9_-]{1,40}\.\d{1,3} {0,40}\| ?")

RE_T_CLF = re.compile(r"\[(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]")
RE_T_ISO = re.compile(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})?")
RE_T_SYSLOG = re.compile(r"^([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) ")
MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                      "Dec"), 1)}


def _log_path_problem(p) -> str | None:
    if not isinstance(p, str) or not p or len(p) > LOG_PATH_MAX:
        return "path must be a text of at most 255 characters"
    if not p.startswith("/") or os.path.normpath(p) != p or "/../" in p + "/" or "\x00" in p:
        return "path must be absolute and normalised"
    if not p.startswith(LOG_ROOTS):
        return "log path outside /var/log (only /var/log/ and /var/lib/docker/containers/)"
    return None


def check_log_sources(raw) -> list[dict]:
    """The `logs` block of config.json, checked: [{id, type, reader, path|container|unit}]. ProbeError on the first
    bad entry ("logs[2]: ..."); nothing of it comes from Sentinel."""
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ProbeError("logs must be a list")
    if len(raw) > LOG_MAX_SOURCES:
        raise ProbeError(f"logs: at most {LOG_MAX_SOURCES} sources")
    out, ids = [], set()
    for i, s in enumerate(raw):
        where = f"logs[{i}]"
        if not isinstance(s, dict):
            raise ProbeError(f"{where}: not an object")
        sid = s.get("id")
        if not isinstance(sid, str) or not RE_LOG_ID.match(sid):
            raise ProbeError(f"{where}: id must be lowercase letters, digits and -, at most 32")
        if sid in ids:
            raise ProbeError(f"{where}: duplicate id {sid!r}")
        ids.add(sid)
        if s.get("type") not in LOG_TYPES:
            raise ProbeError(f"{where}: type must be one of {', '.join(LOG_TYPES)}")
        reader = s.get("reader", "file")
        if reader not in LOG_READERS:
            raise ProbeError(f"{where}: reader must be one of {', '.join(LOG_READERS)}")
        src = {"id": sid, "type": s["type"], "reader": reader}
        if reader == "file":
            if why := _log_path_problem(s.get("path")):
                raise ProbeError(f"{where}: {why}")
            src["path"] = s["path"]
        elif reader == "docker":
            c = s.get("container")
            if not isinstance(c, str) or not RE_LOG_CONTAINER.match(c):
                raise ProbeError(f"{where}: the docker reader needs a container name")
            src["container"] = c
        else:
            u = s.get("unit")
            if not isinstance(u, str) or not RE_UNIT.match(u):
                raise ProbeError(f"{where}: the journal reader needs a unit name")
            src["unit"] = u
        if "site" in s:
            site = s["site"].lower() if isinstance(s["site"], str) else ""
            if not RE_LOG_SITE.match(site):
                raise ProbeError(f"{where}: site must be a host name")
            src["site"] = site
        out.append(src)
    return out


def log_sources(cfg: dict) -> list[dict]:
    return cfg.get("logs") or []


def _host_path(rel: str) -> str:
    return os.path.join(HOST_ROOT, rel.lstrip("/"))


def _inside_log_roots(full: str, roots: tuple = LOG_ROOTS) -> str | None:
    """The path seen from the host root when `full` (after resolving every link) is a regular file under LOG_ROOTS
    (or the given roots)."""
    root = os.path.realpath(HOST_ROOT)
    real = os.path.realpath(full)
    if real != root and not real.startswith(root.rstrip("/") + "/"):
        return None
    rel = "/" + os.path.relpath(real, root)
    if not rel.startswith(roots):
        return None
    try:
        if not stat.S_ISREG(os.lstat(real).st_mode):
            return None
    except OSError:
        return None
    return rel


def resolve_log_files(src: dict, runner=None) -> list[str]:
    """The files of a source as seen from the host root, every one under LOG_ROOTS after resolving links. A glob
    skips rotated copies (.1, .gz, -20261126). docker: the container's LogPath (docker inspect). journal: none."""
    if src["reader"] == "journal":
        return []
    if src["reader"] == "docker":
        got = (runner or capture)(["docker", "inspect", "--format", "{{.LogPath}}", src["container"]])
        if not got or got[0] != 0:
            return []
        p = got[1].decode("utf-8", "replace").strip()
        if not _log_path_problem(p) and p.startswith(DOCKER_LOGS):
            rel = _inside_log_roots(_host_path(p))
            return [rel] if rel else []
        # a docker data root moved elsewhere (birch: /storage2/docker): only the exact json-file shape
        # <DockerRootDir>/containers/<id>/<id>-json.log, with the root docker itself reports
        m = RE_DOCKER_LOG.match(p)
        if not m or len(p) > LOG_PATH_MAX or os.path.normpath(p) != p:
            return []
        info = (runner or capture)(["docker", "info", "--format", "{{.DockerRootDir}}"])
        if not info or info[0] != 0:
            return []
        droot = info[1].decode("utf-8", "replace").strip().rstrip("/")
        if not droot.startswith("/") or os.path.normpath(droot) != droot or m.group(1) != droot + "/containers/":
            return []
        rel = _inside_log_roots(_host_path(p), (m.group(1),))
        return [rel] if rel else []
    out = []
    for full in sorted(glob.glob(_host_path(src["path"])))[:LOG_MAX_FILES * 4]:
        if RE_ROTATED.search(full):
            continue
        rel = _inside_log_roots(full)
        if rel and rel not in out:
            out.append(rel)
        if len(out) >= LOG_MAX_FILES:
            break
    return out


# ---- state ------------------------------------------------------------------------------------------------

def load_log_state(state: Path) -> dict:
    st = {}
    raw = _small(Path(state) / LOGS_STATE, 8 << 20)
    if raw:
        try:
            st = json.loads(raw)
        except ValueError:
            st = {}
    if not isinstance(st, dict):
        st = {}
    for k, v in (("files", {}), ("journal", {}), ("gaps", [])):
        if not isinstance(st.get(k), type(v)):
            st[k] = v
    st["day"] = str(st.get("day") or "")
    st["day_full"] = str(st.get("day_full") or "")
    st["error"] = str(st.get("error") or "")[:200]
    for k, d in (("sent_gz_today", 0), ("budget_mb", DEFAULT_BUDGET_MB)):
        v = st.get(k)
        st[k] = v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else d
    return st


def save_log_state(state: Path, st: dict) -> None:
    st["gaps"] = st.get("gaps", [])[-MAX_PENDING_GAPS:]
    _put(Path(state) / LOGS_STATE, json.dumps(st, sort_keys=True).encode())


# ---- lines ------------------------------------------------------------------------------------------------

def clean_log_line(line: str) -> str | None:
    """Sentinel's remotelogs.clean_line: cut, no Cookie/Authorization lines, secrets in query strings masked."""
    line = line.rstrip("\r\n")[:LOG_LINE_MAX]
    if RE_LOG_HEADER.match(line):
        return None
    line = RE_LOG_SECRET.sub(r"\1***", RE_LOG_CTRL.sub("?", line))
    return line if line.strip() else None


def unwrap_docker(line: str) -> str | None:
    """A json-file log line: its `log` text, ANSI colours and the forego prefix ("nginx.1    | ") taken off."""
    try:
        d = json.loads(line)
    except ValueError:
        return None
    text = d.get("log") if isinstance(d, dict) else None
    if not isinstance(text, str):
        return None
    return RE_FOREGO.sub("", RE_ANSI.sub("", text.rstrip("\r\n")))


def line_time(line: str, now: dt.datetime) -> dt.datetime | None:
    """When a line was written: nginx/apache [26/Nov/2026:10:00:00 +0000], ISO (journal short-iso, docker "time"),
    or syslog "Nov 26 10:00:00" (local time, this year or the last)."""
    try:
        m = RE_T_CLF.search(line)
        if m and m.group(2) in MONTHS:
            off = m.group(7)
            tz = dt.timezone((-1 if off[0] == "-" else 1) * dt.timedelta(hours=int(off[1:3]), minutes=int(off[3:5])))
            return dt.datetime(int(m.group(3)), MONTHS[m.group(2)], int(m.group(1)), int(m.group(4)), int(m.group(5)),
                               int(m.group(6)), tzinfo=tz)
        m = RE_T_ISO.search(line)
        if m:
            z = m.group(7)
            if not z or z == "Z":
                tz = dt.timezone.utc if z else now.astimezone().tzinfo
            else:
                z = z.replace(":", "")
                tz = dt.timezone((-1 if z[0] == "-" else 1) * dt.timedelta(hours=int(z[1:3]), minutes=int(z[3:5])))
            return dt.datetime(*(int(m.group(i)) for i in range(1, 7)), tzinfo=tz)
        m = RE_T_SYSLOG.match(line)
        if m and m.group(1) in MONTHS:
            local = now.astimezone()
            t = dt.datetime(local.year, MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)),
                            int(m.group(5)), tzinfo=local.tzinfo)
            return t.replace(year=t.year - 1) if t > local + dt.timedelta(days=1) else t
    except ValueError:
        return None
    return None


def _start_offset(fd: int, size: int, since: dt.datetime, now: dt.datetime, docker: bool) -> int:
    """First sight of a file: the first complete line of the last 24 h (looking at most FIRST_SCAN back);
    the end when no line has a time this probe understands."""
    start = max(0, size - FIRST_SCAN)
    os.lseek(fd, start, os.SEEK_SET)
    data = os.read(fd, size - start) if size > start else b""
    pos = 0
    if start > 0:
        nl = data.find(b"\n")
        if nl < 0:
            return size
        pos = nl + 1
    while pos < len(data):
        nl = data.find(b"\n", pos)
        if nl < 0:
            break
        line = data[pos:nl].decode("utf-8", "replace")
        if docker:
            line = unwrap_docker(line) or ""
        t = line_time(line, now)
        if t is not None and t >= since:
            return start + pos
        pos = nl + 1
    return size


def _gap(src: dict, file: str, reason: str, nbytes: int = 0, frm=None, to=None) -> dict:
    return {"source_id": src["id"], "type": src["type"], "file": file,
            "gap": {"from": frm, "to": to, "reason": reason, "bytes": max(0, int(nbytes))}}


def _emit(records: list, src: dict, file: str, lines: list[str]) -> None:
    for i in range(0, len(lines), RECORD_LINES):
        records.append({"source_id": src["id"], "type": src["type"], "file": file, "lines": lines[i:i + RECORD_LINES]})


def _read_from(fd: int, offset: int, size: int, budget: dict, docker: bool) -> tuple[list[str], int, bool]:
    """Complete lines from `offset` up to `size` within the run budget: (cleaned lines, offset after the last
    complete line, budget exhausted). A partial last line waits for the next run."""
    out, pos, buf = [], offset, b""
    os.lseek(fd, offset, os.SEEK_SET)
    while pos + len(buf) < size:
        if budget["raw"] <= 0 or budget["lines"] <= 0:
            return out, pos, True
        want = min(READ_CHUNK, size - pos - len(buf), budget["raw"])
        chunk = os.read(fd, want)
        if not chunk:
            break
        budget["raw"] -= len(chunk)
        buf += chunk
        while True:
            nl = buf.find(b"\n")
            if nl < 0:
                break
            raw, buf = buf[:nl], buf[nl + 1:]
            pos += nl + 1
            text = raw.decode("utf-8", "replace")
            if docker:
                text = unwrap_docker(text)
            line = clean_log_line(text) if text is not None else None
            if line is not None:
                out.append(line)
                budget["lines"] -= 1
                if budget["lines"] <= 0:
                    return out, pos, True
        if len(buf) > READ_CHUNK:                     # one line of more than 1 MB: cut, the rest skipped
            text = buf[:LOG_LINE_MAX].decode("utf-8", "replace")
            if (line := clean_log_line(text)) is not None and not docker:
                out.append(line)
                budget["lines"] -= 1
            pos += len(buf)
            buf = b""
    return out, pos, False


def _open_log(rel: str):
    try:
        fd = open_regular(_host_path(rel))
    except OSError:
        return None
    return fd


def _read_log_file(src: dict, rel: str, st: dict, budget: dict, records: list, gaps: list, now: dt.datetime,
               day_full: bool) -> None:
    docker = src["reader"] == "docker"
    fd = _open_log(rel)
    if fd is None:
        return
    try:
        fst = os.fstat(fd)
        ino, size = fst.st_ino, fst.st_size
        prev = st["files"].get(rel)
        if not isinstance(prev, dict) or not isinstance(prev.get("offset"), int):
            offset = _start_offset(fd, size, now - dt.timedelta(hours=24), now, docker)
        elif prev.get("inode") != ino:
            old = _open_log(rel + ".1")
            finished = False
            if old is not None:
                try:
                    ost = os.fstat(old)
                    if ost.st_ino == prev.get("inode"):
                        if day_full:
                            gaps.append(_gap(src, rel + ".1", "day-budget", ost.st_size - prev["offset"]))
                        else:
                            lines, _, over = _read_from(old, min(prev["offset"], ost.st_size), ost.st_size, budget,
                                                        docker)
                            _emit(records, src, rel + ".1", lines)
                            if over:
                                gaps.append(_gap(src, rel + ".1", "run-budget"))
                        finished = True
                finally:
                    os.close(old)
            if not finished:
                gaps.append(_gap(src, rel, "rotated-away"))
            offset = 0
        elif size < prev["offset"]:
            gaps.append(_gap(src, rel, "truncated", 0))
            offset = 0
        else:
            offset = prev["offset"]
        if day_full and size > offset:
            gaps.append(_gap(src, rel, "day-budget", size - offset))
            offset = size
        elif size > offset:
            lines, new, over = _read_from(fd, offset, size, budget, docker)
            _emit(records, src, rel, lines)
            offset = new
            if over and size > offset:
                gaps.append(_gap(src, rel, "run-budget", size - offset))
                offset = size
        st["files"][rel] = {"inode": ino, "offset": offset}
    finally:
        os.close(fd)


def journal_lines(unit: str, cursor: str | None, runner=None) -> tuple[list[str], str | None, bool]:
    """New journal lines of a unit after `cursor` (first time: the last 24 h), short-iso: (lines, new cursor, ok)."""
    cmd = ["journalctl", "-u", unit, "-o", "short-iso", "--no-pager", "--show-cursor", "-q"]
    cmd += ["--after-cursor", cursor] if cursor else ["--since", "-24h"]
    got = (runner or (lambda c: capture(c, JOURNAL_TIMEOUT, JOURNAL_LIMIT)))(cmd)
    if not got or got[0] != 0:
        return [], cursor, False
    lines, new = [], cursor
    for raw in got[1].decode("utf-8", "replace").splitlines():
        if raw.startswith("-- cursor: "):
            new = raw[len("-- cursor: "):].strip()[:512] or cursor
        elif not raw.startswith("-- "):
            lines.append(raw)
    return lines, new, True


def read_new(sources: list[dict], st: dict, now: dt.datetime, day_full: bool = False,
             runner=None) -> tuple[list[dict], list[dict]]:
    """What is new in every source since the offsets in `st` (updated in place): (records, gaps)."""
    records, gaps = [], []
    budget = {"raw": RUN_RAW, "lines": RUN_LINES}
    live = set()
    for src in sources:
        if src["reader"] == "journal":
            unit = src["unit"]
            lines, cur, ok = journal_lines(unit, st["journal"].get(unit), runner)
            if not ok:
                continue
            if day_full:
                if lines:
                    gaps.append(_gap(src, "journal:" + unit, "day-budget", sum(len(x) + 1 for x in lines)))
                lines = []
            kept = []
            for x in lines:
                if budget["lines"] <= 0 or budget["raw"] <= 0:
                    gaps.append(_gap(src, "journal:" + unit, "run-budget"))
                    break
                budget["raw"] -= len(x) + 1
                if (c := clean_log_line(x)) is not None:
                    kept.append(c)
                    budget["lines"] -= 1
            _emit(records, src, "journal:" + unit, kept)
            if cur:
                st["journal"][unit] = cur
            continue
        for rel in resolve_log_files(src, runner):
            live.add(rel)
            _read_log_file(src, rel, st, budget, records, gaps, now, day_full)
    for rel in [r for r in st["files"] if r not in live]:      # files no source names any more
        del st["files"][rel]
    return records, gaps


# ---- spool and send ---------------------------------------------------------------------------------------

def _spool_dir(state: Path) -> Path:
    return Path(state) / LOGS_SPOOL


def spool_files(state: Path) -> list[tuple[Path, int, int]]:
    """(path, records, raw bytes) of the waiting batches, oldest first."""
    d = _spool_dir(state)
    if not d.is_dir():
        return []
    out = []
    for p in sorted(d.iterdir()):
        m = RE_SPOOL.match(p.name)
        if m and p.is_file() and not p.is_symlink():
            out.append((p, int(m.group(2)), int(m.group(3))))
    return out


def spool_batch(state: Path, recs: list[dict], now: dt.datetime) -> list[Path]:
    """Write the records as gzip NDJSON files (0600) of at most SPOOL_FILE_RAW / SPOOL_FILE_RECORDS each."""
    d = _spool_dir(state)
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = now.astimezone(dt.timezone.utc).strftime("%Y%m%dT%H%M%S")
    have = {p.name[:20] for p, _, _ in spool_files(state)}
    n = 0
    written, cur, raw = [], [], 0

    def flush():
        nonlocal n, cur, raw
        if not cur:
            return
        while f"{stamp}-{n:04d}" in have:
            n += 1
        data = b"".join(cur)
        p = d / f"{stamp}-{n:04d}-{len(cur)}-{len(data)}.ndjson.gz"
        _put(p, gzip.compress(data, 6))
        have.add(f"{stamp}-{n:04d}")
        written.append(p)
        cur, raw = [], 0

    for r in recs:
        line = (json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8", "replace")
        if cur and (raw + len(line) > SPOOL_FILE_RAW or len(cur) >= SPOOL_FILE_RECORDS):
            flush()
        cur.append(line)
        raw += len(line)
    flush()
    return written


def trim_spool(state: Path, st: dict, sources: list[dict]) -> int:
    """Keep at most SPOOL_MAX gzip bytes waiting: the oldest batches go, a spool-full gap per source says so."""
    files = spool_files(state)
    total = sum(p.stat().st_size for p, _, _ in files)
    dropped = 0
    while files and total > SPOOL_MAX:
        p, _, raw = files.pop(0)
        total -= p.stat().st_size
        p.unlink()
        dropped += raw
    if dropped:
        for src in sources:
            st["gaps"].append(_gap(src, "", "spool-full", dropped))
    return dropped


def _http_raw(cfg: dict, path: str, data: bytes, headers: dict | None = None, limit: int = 1 << 16,
              timeout: float = 60) -> tuple[int, dict, bytes]:
    """POST bytes to Sentinel: (status, headers with lowercase names, body), also for an error status (its
    X-Probe-Logs-Budget and {"error": ...} matter); 0 when there was no answer."""
    base = _base(cfg)
    ctx = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE"))
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    h = {"Authorization": f"Bearer {cfg['token']}", "User-Agent": f"sentinel-probe/{PROBE_VERSION}",
         "Accept": "application/json", "Content-Type": "application/gzip"}
    h.update(headers or {})
    req = urllib.request.Request(base + path, data=data, method="POST", headers=h)
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(limit)
    except urllib.error.HTTPError as e:
        try:
            body = e.read(limit)
        except OSError:
            body = b""
        hdrs = {k.lower(): v for k, v in (e.headers or {}).items()}
        e.close()
        return e.code, hdrs, body
    except (urllib.error.URLError, OSError, http.client.HTTPException):
        return 0, {}, b""


def _pick(files: list) -> list:
    out, gz, raw, recs = [], 0, 0, 0
    for f in files:
        size = f[0].stat().st_size
        if out and (gz + size > SEND_MAX or raw + f[2] > SEND_RAW or recs + f[1] > SEND_RECORDS):
            break
        out.append(f)
        gz, raw, recs = gz + size, raw + f[2], recs + f[1]
    return out


def send_spool(cfg: dict, state: Path, st: dict, http=None, now: dt.datetime | None = None,
               sources: list[dict] | None = None) -> int:
    """One request: the oldest waiting batches (≤ 10 MB gzip). 0 = sent or nothing to send or retry later,
    1 = Sentinel refused the key (401/403: the run stops)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    files = _pick(spool_files(state))
    if not files:
        return 0
    post = http or _http_raw
    for attempt in (0, 1):
        data = b"".join(p.read_bytes() for p, _, _ in files)
        code, headers, body = post(cfg, LOGS_PATH, data)
        b = str((headers or {}).get("x-probe-logs-budget", "")).strip()
        if b.isdigit() and 1 <= int(b) <= 100000:
            st["budget_mb"] = int(b)
        if 200 <= code < 300:
            for p, _, _ in files:
                p.unlink()
            st["sent_gz_today"] += len(data)
            st["error"] = ""
            return 0
        try:
            err = str((json.loads(body or b"{}") or {}).get("error") or "")[:120]
        except (ValueError, AttributeError):
            err = ""
        if code == 413 and len(files) > 1 and attempt == 0:
            files = files[:1]                     # split once: the oldest batch alone
            continue
        if code in (413, 400):                    # Sentinel will never take this batch: dropped, a gap says so
            for p, _, raw in files:
                p.unlink()
                for src in sources or []:
                    st["gaps"].append(_gap(src, "", "spool-full", raw))
            st["error"] = f"Sentinel refused a batch (HTTP {code}{': ' + err if err else ''}): dropped"
            log(f"logs: {st['error']}")
            return 0
        if code == 429 and err == "day-budget":
            st["day_full"] = now.astimezone(dt.timezone.utc).strftime("%Y-%m-%d")
            st["error"] = "daily budget reached: no more logs today"
            return 0
        if code in (401, 403):
            st["error"] = f"Sentinel refused the probe key (HTTP {code})"
            log(f"logs: {st['error']}")
            return 1
        st["error"] = (f"Sentinel answered HTTP {code}" if code else "Sentinel did not answer") + ": kept for later"
        return 0
    return 0


def logs_status(cfg: dict, state: Path) -> dict:
    st = load_log_state(state)
    spool = sum(p.stat().st_size for p, _, _ in spool_files(state))
    return {"sources": len(log_sources(cfg)), "spool_kb": spool >> 10, "sent_kb_today": st["sent_gz_today"] >> 10,
            "error": st["error"]}


def run_logs(cfg: dict, state: Path | None = None, http=None, now: dt.datetime | None = None, runner=None) -> int:
    """One run of `sentinel-probe.py logs`: read what is new, spool it (before the offsets are saved: a crash sends
    lines twice, never loses them), send the oldest waiting batch."""
    state = Path(state or STATE)
    now = now or dt.datetime.now(dt.timezone.utc)
    if (state / PAUSED).exists():
        return 0
    sources = log_sources(cfg)
    st = load_log_state(state)
    day = now.astimezone(dt.timezone.utc).strftime("%Y-%m-%d")
    if st["day"] != day:
        st.update(day=day, sent_gz_today=0, day_full="")
    if sources:
        full = st["day_full"] == day or st["sent_gz_today"] >= DAY_LIMIT_FACTOR * (st["budget_mb"] << 20)
        records, gaps = read_new(sources, st, now, full, runner)
        pending, st["gaps"] = st["gaps"], []
        batch = records + pending + gaps
        if batch:
            spool_batch(state, batch, now)
        trim_spool(state, st, sources)
        save_log_state(state, st)
    rc = send_spool(cfg, state, st, http, now, sources)
    save_log_state(state, st)
    return rc


def run_logs_locked(cfg: dict, state: Path, **kw) -> int:
    with lock_file(Path(state) / LOGS_LOCK) as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            log("logs: another run is in progress")
            return 0
        return run_logs(cfg, state, **kw)


def propose_logs(runner=None) -> dict:
    """A `logs` block for config.json from what exists here (printed by `logs --propose`, never written)."""
    out = []

    def has(pattern: str) -> bool:
        return any(_inside_log_roots(p) for p in glob.glob(_host_path(pattern)) if not RE_ROTATED.search(p))

    for sid, typ, pattern in (("nginx", "nginx", "/var/log/nginx/*access.log"),
                              ("apache2", "apache2", "/var/log/apache2/*access.log"),
                              ("httpd", "apache2", "/var/log/httpd/*access_log"),
                              ("auth", "syslog", "/var/log/auth.log"),
                              ("secure", "syslog", "/var/log/secure")):
        if has(pattern):
            out.append({"id": sid, "type": typ, "reader": "file", "path": pattern})
    if not any(s["type"] == "syslog" for s in out):
        for unit in ("ssh", "sshd"):
            if any(os.path.isfile(_host_path(f"{d}/{unit}.service"))
                   for d in ("/lib/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/system")):
                out.append({"id": unit, "type": "syslog", "reader": "journal", "unit": f"{unit}.service"})
                break
    got = (runner or capture)(["docker", "ps", "--format", "{{.Names}}"])
    if got and got[0] == 0:
        for name in got[1].decode("utf-8", "replace").split():
            if "nginx-proxy" in name and RE_LOG_CONTAINER.match(name) and len(out) < LOG_MAX_SOURCES:
                sid = re.sub(r"[^a-z0-9-]", "-", name.lower())[:32].strip("-") or "proxy"
                if not RE_LOG_ID.match(sid) or any(s["id"] == sid for s in out):
                    sid = f"proxy-{len(out)}"
                out.append({"id": sid, "type": "nginx", "reader": "docker", "container": name})
    return {"logs": out}
# <<< logs
