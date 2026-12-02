"""Sentinel probe updater: installs a signed probe release handed over by the probe, with a selftest before the
swap and an automatic rollback when the new release does not check in within 1 hour.

Runs as root from sentinel-probe-update.service (started by sentinel-probe-update.path when the probe writes
state/update/ready, and every 5 minutes by sentinel-probe-update.timer for the watchdog). It is written only
by install.sh and is never replaced by an update; it trusts only /opt/sentinel-probe/release-key.json,
also written only by install.sh.

  sentinel-probe-updater.py tick                     the candidate (if any) and the 1 hour watchdog
  sentinel-probe-updater.py verify DIR [--key FILE]  check a release dir: prints "ok <version> seq <seq>"
  sentinel-probe-updater.py status                   what is installed, on probation, refused
  --base DIR                                         another root than /opt/sentinel-probe (tests, install.sh)

Layout under the base: release-key.json, sentinel-probe-updater.py, python3, config.json,
releases/<seq>/sentinel-probe.py, current -> releases/<seq>, state/ (release-seq, bad-seq, pending.json,
update/{ready, cand-<seq>/, status.json, ok-poll-<seq>, ok-upload-<seq>}).
"""
from __future__ import annotations

import argparse
import datetime
import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

# >>> updater-body
BASE = Path("/opt/sentinel-probe")
DEADLINE = 3600           # seconds the new release has to poll and upload, else rollback
KEEP = 2                  # releases kept: current + previous
SELFTEST_TIMEOUT = 300
NAMES = ("manifest.json", "manifest.sig", "sentinel-probe.py")
STEPS = ("downloaded", "refused", "swapped", "confirmed", "rolled_back")
STALE_CANDIDATE = 3600    # a cand-* dir without `ready` older than this is a leftover
BACKOFF_FILE = "backoff.json"           # shared with the probe: refused seqs it downloads again only later
BACKOFF = 3600
BACKOFF_MAX = 16
TIMEOUTS_FILE = "timeouts.json"         # selftest timeouts per signed seq
MAX_TIMEOUTS = 3                        # the 3rd timeout of the same signed seq makes it bad (no hourly retry forever)
RE_CONTROL_U = re.compile(r"[\x00-\x1f\x7f]")


class UpdaterError(Exception):
    pass


def say(msg: str) -> None:
    print("updater: " + RE_CONTROL_U.sub(" ", str(msg)), flush=True)


def _open_regular(path, dir_fd: int | None = None) -> int | None:
    """A read-only fd of the regular file `path` (relative to `dir_fd` when given), or None when it
    is anything else. Never through a symlink at the last component, and nothing but a regular file
    is ever opened (no FIFO wait, no device side effect, no tty becoming our controlling terminal):
    the name is looked up with O_PATH, checked with fstat, and that very inode reopened through
    /proc/self/fd (no second lookup, so it cannot be swapped in between). OSError when the
    lookup or the reopen fails."""
    pfd = os.open(path, os.O_PATH | os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(pfd).st_mode):
            return None
        return os.open(f"/proc/self/fd/{pfd}", os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
    finally:
        os.close(pfd)


def _small_at(path: Path, limit: int, dir_fd: int | None = None) -> bytes | None:
    """A regular file of at most `limit` bytes, never through a symlink; None otherwise."""
    try:
        fd = _open_regular(str(path), dir_fd)        # never a FIFO, a device or a tty
    except OSError:
        return None
    if fd is None:
        return None
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return None
        data = f.read(limit + 1)
    return data if len(data) <= limit else None


def _sync_dir(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _write(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Temp file + fsync + rename: the old or the new content, never a part."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.parent / f".{path.name}.{os.getpid()}"
    try:
        os.unlink(tmp)                  # a leftover (or a planted hard link) is never written through
    except FileNotFoundError:
        pass
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    _sync_dir(path.parent)


def _remove(path: Path) -> None:
    """Remove a file, a symlink (not its target) or a directory tree; missing is fine."""
    try:
        if path.is_symlink() or not path.is_dir():
            path.unlink()
        else:
            shutil.rmtree(path)
    except FileNotFoundError:
        pass


def _seq_of(raw) -> int | None:
    s = raw.decode("ascii", "replace").strip() if isinstance(raw, bytes) else str(raw).strip()
    return int(s) if s.isdigit() and len(s) <= 9 and int(s) > 0 else None


class Base:
    """Paths of one installation."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.state = self.root / "state"
        self.upd = self.state / "update"
        self.releases = self.root / "releases"
        self.current = self.root / "current"
        self.key = self.root / "release-key.json"
        self.config = self.root / "config.json"
        self.python = self.root / "python3"
        # plain-user layout (install.sh --user): `layout` says "user"; no systemd, everything stays under root
        raw = _small_at(self.root / "layout", 64)
        self.user = raw is not None and raw.strip() == b"user"
        self.dir_mode = 0o700 if self.user else 0o755

    def release_seq(self) -> int | None:
        raw = _small_at(self.state / "release-seq", 64)
        return _seq_of(raw) if raw is not None else None

    def set_release_seq(self, seq: int) -> None:
        _write(self.state / "release-seq", f"{seq}\n".encode(), 0o644)

    def bad(self) -> set:
        raw = _small_at(self.state / "bad-seq", 64 << 10) or b""
        return {s for s in (_seq_of(l) for l in raw.splitlines()) if s is not None}

    def add_bad(self, seq: int) -> None:
        """Only for a validly signed release of exactly this seq that failed by itself (selftest, rollback):
        nobody can put an unsigned seq here, so the cap never drops a real entry for garbage."""
        seqs = sorted(self.bad() | {seq})[-1000:]
        _write(self.state / "bad-seq", "".join(f"{s}\n" for s in seqs).encode())

    def backoff(self, seq: int, now: float) -> None:
        """A refusal that is not the release's fault (bad or missing files, python, min_from_seq, Sentinel
        down during the selftest): the probe downloads the seq again after BACKOFF, not at the next poll."""
        try:
            data = json.loads(_small_at(self.upd / BACKOFF_FILE, 4096) or b"{}")
        except ValueError:
            data = {}
        data = {k: v for k, v in data.items()       # a time beyond now + BACKOFF came from a wrong clock: dropped
                if _seq_of(k) and isinstance(v, (int, float)) and now < v <= now + BACKOFF} \
            if isinstance(data, dict) else {}
        data[str(seq)] = now + BACKOFF
        data = dict(sorted(data.items(), key=lambda kv: kv[1])[-BACKOFF_MAX:])
        _write(self.upd / BACKOFF_FILE, json.dumps(data).encode())

    def timed_out(self, seq: int) -> int:
        """Count one more selftest timeout of this seq; returns the count (few entries, newest seqs kept)."""
        try:
            data = json.loads(_small_at(self.upd / TIMEOUTS_FILE, 4096) or b"{}")
        except ValueError:
            data = {}
        data = {k: v for k, v in data.items() if _seq_of(k) and isinstance(v, int) and not isinstance(v, bool)} \
            if isinstance(data, dict) else {}
        data[str(seq)] = data.get(str(seq), 0) + 1
        data = dict(sorted(data.items(), key=lambda kv: int(kv[0]))[-BACKOFF_MAX:])
        _write(self.upd / TIMEOUTS_FILE, json.dumps(data).encode())
        return data[str(seq)]

    def pending(self) -> dict | None:
        try:
            data = json.loads(_small_at(self.state / "pending.json", 4096) or b"null")
        except ValueError:
            return None
        ok = isinstance(data, dict) and all(
            isinstance(data.get(k), int) and not isinstance(data.get(k), bool) for k in ("seq", "previous")) \
            and isinstance(data.get("deadline"), (int, float)) and not isinstance(data.get("deadline"), bool)
        return data if ok else None

    def current_seq(self) -> int | None:
        """The seq `current` points to (releases/<seq>), None when it is not such a symlink."""
        try:
            target = os.readlink(self.current)
        except OSError:
            return None
        p = Path(target)
        return _seq_of(p.name) if p.parent.name == "releases" else None

    def point_current(self, seq: int) -> None:
        tmp = self.root / f".current.{os.getpid()}"
        _remove(tmp)
        os.symlink(f"releases/{seq}", tmp)
        os.replace(tmp, self.current)
        _sync_dir(self.root)

    def status(self, seq: int, step: str, reason: str = "", now: float | None = None) -> None:
        at = datetime.datetime.fromtimestamp(time.time() if now is None else now, datetime.timezone.utc)
        _write(self.upd / "status.json", json.dumps(
            {"seq": seq, "state": step, "reason": RE_CONTROL_U.sub(" ", str(reason))[:200],
             "at": at.strftime("%Y-%m-%dT%H:%M:%SZ")}).encode())
        say(f"seq {seq} {step}" + (f": {reason}" if reason else ""))


def python_ok(need: str, have=None) -> bool:
    have = tuple(have or sys.version_info[:2])
    try:
        return tuple(int(x) for x in str(need).split(".")) <= have
    except ValueError:
        return False


def release_problem(m: dict, seq: int, cur: int, bad: set) -> str | None:
    """The probe's own checks, repeated: the updater trusts nothing the probe decided."""
    if m["seq"] != seq:
        return f"the manifest is for seq {m['seq']}, not {seq}"
    if seq <= cur:
        return f"seq {seq} is not newer than the installed seq {cur}"
    if seq in bad:
        return f"seq {seq} failed here before"
    if m["min_from_seq"] > cur:
        return f"{m['version']} updates only from seq {m['min_from_seq']} on (installed: {cur}); reinstall by hand"
    if not python_ok(m["min_python"]):
        return f"{m['version']} needs Python {m['min_python']}"
    if m["needs_reinstall"]:
        return f"{m['version']} needs a manual reinstall"
    return None


def read_release(d: Path) -> dict:
    """The three release files of a directory, size-capped before anything parses them, no symlinks."""
    try:
        fd = os.open(str(d), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise UpdaterError(f"{d}: not a directory ({e.strerror})") from None
    try:
        files = {}
        for name, limit in (("manifest.json", MAX_MANIFEST), ("manifest.sig", 1 << 10),
                            ("sentinel-probe.py", MAX_PROBE)):
            data = _small_at(Path(name), limit, dir_fd=fd)
            if data is None:
                raise UpdaterError(f"{name}: missing, not a regular file or larger than {limit} bytes")
            files[name] = data
        return files
    finally:
        os.close(fd)


def verify_files(files: dict, key_path: Path) -> dict:
    """The manifest of these release bytes when they are signed by the key in key_path (sha256 and size of
    the payload included); UpdaterError / SigError otherwise."""
    key_raw = _small_at(Path(key_path), MAX_KEY)
    if key_raw is None:
        raise UpdaterError(f"{key_path}: missing or not a regular file")
    return check_release(load_key(key_raw), files["manifest.json"], files["manifest.sig"],
                         files["sentinel-probe.py"])


def verify_dir(d: Path, key_path: Path) -> dict:
    """The manifest of a release directory signed by the key in key_path (UpdaterError / SigError otherwise)."""
    return verify_files(read_release(Path(d)), key_path)


SELFTEST_TIMED_OUT = "selftest failed: no answer within"
TRANSIENT_SELFTEST = ("selftest failed: hello", SELFTEST_TIMED_OUT, "selftest failed: cannot run")


def _write_payload(dest_dir: Path, data: bytes, dir_mode: int = 0o755) -> None:
    """The verified bytes, into a directory made here and now (O_EXCL, no link followed)."""
    dest_dir.mkdir(mode=dir_mode)
    fd = os.open(str(dest_dir / "sentinel-probe.py"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        os.fchmod(f.fileno(), 0o755)


def _markers(b: Base, seq: int) -> list[Path]:
    return [b.upd / f"ok-poll-{seq}", b.upd / f"ok-upload-{seq}"]


def _prune(b: Base, keep: list[int]) -> None:
    """Only `keep` (current + previous) stay under releases/."""
    try:
        entries = list(b.releases.iterdir())
    except OSError:
        return
    for e in entries:
        if _seq_of(e.name) not in keep:
            _remove(e)


def confirm(b: Base, p: dict, now: float) -> None:
    b.status(p["seq"], "confirmed", "", now)
    _remove(b.state / "pending.json")
    for m in _markers(b, p["seq"]):
        _remove(m)
    _prune(b, [p["seq"], p["previous"]])


def rollback(b: Base, p: dict, reason: str, now: float, sticky: bool = True) -> None:
    """Back to the previous release; a seq that failed by itself is never taken again."""
    failed, prev = p["seq"], p["previous"]
    if (b.releases / str(prev) / "sentinel-probe.py").is_file():
        b.point_current(prev)
        b.set_release_seq(prev)
    else:
        reason += f"; previous release {prev} missing: reinstall the probe by hand"
    if sticky:
        b.add_bad(failed)
    else:
        b.backoff(failed, now)
    b.status(failed, "rolled_back", reason, now)
    _remove(b.state / "pending.json")
    for m in _markers(b, failed):
        _remove(m)
    if b.current_seq() != failed:
        _remove(b.releases / str(failed))


def watchdog(b: Base, now: float) -> bool:
    """Settle a release on probation. True while it is still on probation (no candidate is taken then)."""
    p = b.pending()
    if p is None:
        if (b.state / "pending.json").exists():
            say("pending.json unreadable: removed")
            _remove(b.state / "pending.json")
        return False
    if b.current_seq() != p["seq"]:          # stopped between pending.json and the swap
        rollback(b, p, "the swap did not complete", now, sticky=False)   # our crash, not the release's
        return False
    if b.release_seq() != p["seq"]:          # stopped between the swap and release-seq
        b.set_release_seq(p["seq"])
    if all(m.is_file() and not m.is_symlink() for m in _markers(b, p["seq"])):
        confirm(b, p, now)
        return False
    if now > p["deadline"]:
        rollback(b, p, "no check-in within 1 hour", now)
        return False
    return True


def _selftest(b: Base, seq: int, run) -> str | None:
    """None when the new release's selftest passed, else why not."""
    cmd = [str(b.python), str(b.releases / str(seq) / "sentinel-probe.py")]
    if b.user:                                   # the probe checks the config as this user's (1.4.0 and newer)
        cmd += ["--base", str(b.root)]
    cmd += ["--config", str(b.config), "selftest"]
    try:
        r = run(cmd, capture_output=True, text=True, timeout=SELFTEST_TIMEOUT, cwd=str(b.root))
    except subprocess.TimeoutExpired as e:
        out = e.stdout or e.output or ""
        out = out.decode(errors="replace") if isinstance(out, bytes) else out
        steps = [l[len("selftest step: "):].strip() for l in out.splitlines() if l.startswith("selftest step: ")]
        if steps and steps[-1] == "hello":       # stuck talking to Sentinel: its fault, transient, not counted
            return f"selftest failed: hello: no answer within {SELFTEST_TIMEOUT} s"
        return f"selftest failed: no answer within {SELFTEST_TIMEOUT} s"
    except OSError as e:
        return f"selftest failed: cannot run {cmd[0]}: {e}"
    lines = [l for l in ((r.stdout or "") + "\n" + (r.stderr or "")).splitlines() if l.strip()]
    if r.returncode == 0 and "selftest ok" in lines:
        return None
    last = lines[-1].strip() if lines else f"exit code {r.returncode}"
    return last if last.startswith("selftest failed") else f"selftest failed: {last}"


def _default_after_swap() -> list[str] | None:
    """One collect right away so the new release uploads (its check-in) without waiting for the hourly timer."""
    if Path("/run/systemd/system").is_dir():
        return ["systemctl", "start", "--no-block", "sentinel-probe.service"]
    return None


USER_COLLECT_TIMEOUT = 1800
TIMEOUT_TOOLS = ("/usr/bin/timeout", "/bin/timeout")


def _user_collect_cmd(b: Base) -> list[str]:
    """Plain-user layout: the first collect of the new release, as the crontab line runs it."""
    cmd = [str(b.python), str(b.current / "sentinel-probe.py"), "--base", str(b.root), "collect"]
    tool = next((t for t in TIMEOUT_TOOLS if os.access(t, os.X_OK)), None)
    return [tool, str(USER_COLLECT_TIMEOUT)] + cmd if tool else cmd


def _spawn(cmd: list[str], cwd: str) -> None:
    """Started in its own session: the tick (and cron's timeout around it) does not wait for it or kill it."""
    subprocess.Popen(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)


def install_candidate(b: Base, seq: int, now: float, run, after_swap, spawn=_spawn) -> str:
    """Verify, copy, selftest and swap the candidate; "swapped" or "refused"."""
    cur = b.release_seq()
    if cur is None:
        b.status(seq, "refused", "no state/release-seq: reinstall the probe by hand", now)
        return "refused"
    def refuse(why: str, sticky: bool = False) -> str:
        (b.add_bad if sticky else lambda s: b.backoff(s, now))(seq)
        b.status(seq, "refused", why, now)
        return "refused"
    try:
        files = read_release(b.upd / f"cand-{seq}")     # read once: exactly these bytes are verified and installed
        m = verify_files(files, b.key)
    except UpdaterError as e:
        return refuse(str(e))
    except SigError as e:
        return refuse(f"signature check failed: {e}")    # unsigned: never sticky, Sentinel could poison seqs
    why = release_problem(m, seq, cur, b.bad())
    if why:
        return refuse(why)                                # python, min_from_seq...: local, may change
    if b.current_seq() == seq:
        return refuse(f"releases/{seq} is already current")
    b.releases.mkdir(mode=b.dir_mode, exist_ok=True)
    tmp, dest = b.releases / f"{seq}.tmp", b.releases / str(seq)
    _remove(tmp)
    _remove(dest)
    _write_payload(tmp, files["sentinel-probe.py"], b.dir_mode)
    os.rename(tmp, dest)
    _sync_dir(b.releases)
    failed = _selftest(b, seq, run)
    if failed:
        _remove(dest)
        # signed, this seq, and its own selftest failed: sticky, unless Sentinel was not reachable; a timeout
        # waits BACKOFF like those, but the MAX_TIMEOUTS-th one for the same seq is sticky too
        sticky = not failed.startswith(TRANSIENT_SELFTEST)
        if failed.startswith(SELFTEST_TIMED_OUT) and b.timed_out(seq) >= MAX_TIMEOUTS:
            failed, sticky = f"{failed} ({MAX_TIMEOUTS} times: given up)", True
        return refuse(failed, sticky=sticky)
    # pending.json first: a stop between the two steps is finished by the watchdog as a rollback
    _write(b.state / "pending.json", json.dumps({"seq": seq, "previous": cur, "deadline": now + DEADLINE}).encode())
    b.point_current(seq)
    b.set_release_seq(seq)
    b.status(seq, "swapped", m["version"], now)
    if b.user and after_swap is None:            # no systemd, no root: a detached collect, nothing else
        try:
            spawn(_user_collect_cmd(b), str(b.root))
        except (OSError, subprocess.SubprocessError) as e:
            say(f"could not start the first collect: {e}")
        return "swapped"
    cmd = after_swap if after_swap is not None else _default_after_swap()
    if cmd:
        try:
            run(cmd, capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as e:
            say(f"could not start the first collect: {e}")
    return "swapped"


def _clean_candidates(b: Base, keep_ready: bool, now: float) -> None:
    if not keep_ready:
        _remove(b.upd / "ready")
    try:
        entries = list(b.upd.iterdir())
    except OSError:
        return
    for e in entries:
        if e.name.startswith("cand-"):
            try:
                old = now - e.lstat().st_mtime > STALE_CANDIDATE
            except OSError:
                continue
            if not keep_ready or old:
                _remove(e)


def tick(base: Path = BASE, now: float | None = None, run=subprocess.run, after_swap=None, spawn=_spawn) -> int:
    """One pass: the watchdog, then the candidate named by state/update/ready. 0 (also when busy)."""
    b = Base(base)
    now = time.time() if now is None else now
    b.state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if b.upd.is_symlink() or (b.upd.exists() and not b.upd.is_dir()):
        say("state/update is not a directory: removed")
        _remove(b.upd)
    lock_fd = os.open(str(b.state / "update.lock"), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return 0                                     # another tick is running
        on_probation = watchdog(b, now)
        ready = b.upd / "ready"
        if not ready.exists() and not ready.is_symlink():
            _clean_candidates(b, True, now)              # only stale leftovers: the probe may be writing one
            return 0
        raw = _small_at(ready, 64)
        seq = _seq_of(raw) if raw is not None else None
        try:
            if on_probation:
                say("a release is on probation: the new candidate waits for the next offer")
            elif seq is None:
                say("state/update/ready is not a seq: ignored")
            elif not (b.upd / f"cand-{seq}").is_dir() or (b.upd / f"cand-{seq}").is_symlink():
                say(f"no candidate directory for seq {seq}: ignored")
            else:
                install_candidate(b, seq, now, run, after_swap, spawn)
        finally:
            _clean_candidates(b, False, now)
    return 0


def show_status(b: Base) -> dict:
    try:
        st = json.loads(_small_at(b.upd / "status.json", 4096) or b"null")
    except ValueError:
        st = None
    return {"release_seq": b.release_seq(), "current": b.current_seq(), "pending": b.pending(),
            "last": st, "bad_seq": sorted(b.bad())}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Sentinel probe updater")
    ap.add_argument("--base", type=Path, help="installation root (default /opt/sentinel-probe)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("tick", help="install a handed-over release, watch the one on probation")
    v = sub.add_parser("verify", help="check the signature of a release directory")
    v.add_argument("dir", type=Path)
    v.add_argument("--key", type=Path, help="public key (default <base>/release-key.json)")
    sub.add_parser("status", help="installed, on probation, refused")
    a = ap.parse_args(argv)
    if a.base is None and os.geteuid() != 0:
        print("sentinel-probe-updater: run it as root (or pass --base)", file=sys.stderr)
        return 2
    b = Base(a.base or BASE)
    if a.cmd == "verify":
        try:
            m = verify_dir(a.dir, a.key or b.key)
        except (UpdaterError, SigError) as e:
            print(RE_CONTROL_U.sub(" ", f"verify failed: {e}"))
            return 1
        print(f"ok {m['version']} seq {m['seq']}")
        return 0
    if a.cmd == "status":
        print(json.dumps(show_status(b), indent=1, sort_keys=True))
        return 0
    try:
        return tick(b.root)
    except Exception as e:   # noqa: BLE001 - logged for the journal; the unit shows failed
        say(f"error: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
