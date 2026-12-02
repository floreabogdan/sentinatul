"""Part `gitfacts` (design §5.4, ruling P8): what git knows about a project, from its files and the git binary."""
from __future__ import annotations

import os
import pwd
import re
import stat
import time

from . import kit

RE_HEAD = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
RE_REF = re.compile(r"^refs/heads/[A-Za-z0-9._/-]{1,200}$")
RE_REMOTE = re.compile(r'^\[remote\s+"origin"\]\s*$')
READ_MAX = 64 << 10


def repo_of(project: dict):
    """(repo_path, rel): the project dir when "git" is in found_by, else the first component holding .git."""
    path = project.get("path") or ""
    if "git" in (project.get("found_by") or []):
        return path, ""
    for c in project.get("components") or []:
        if ".git" in (c.get("markers") or []):
            return os.path.join(path, c["rel"]), c["rel"]
    return None


def empty_git(state: str, rel: str) -> dict:
    return {"state": state, "rel": rel, "branch": "", "head": "", "head_at": "", "remote": "", "fetched_at": "",
            "dirty": None, "dirty_files": [], "behind": None, "ahead": None, "log": [], "authors": []}


def _ref_ok(ref: str) -> bool:
    return bool(RE_REF.match(ref)) and ".." not in ref


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _mtime(dir_fd: int, rel: str) -> str:
    """mtime of the regular file rel below dir_fd (no symlink followed at any component), "" when absent."""
    parts = rel.split("/")
    fds = []
    try:
        for p in parts[:-1]:
            fds.append(os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[-1] if fds else dir_fd))
        st = os.stat(parts[-1], dir_fd=fds[-1] if fds else dir_fd, follow_symlinks=False)
        return _iso(st.st_mtime) if stat.S_ISREG(st.st_mode) else ""
    except OSError:
        return ""
    finally:
        for fd in reversed(fds):
            os.close(fd)


def _text(legacy, repo: str, rel: str) -> str:
    data = legacy.safe_read(repo, rel, READ_MAX)
    return data.decode("utf-8", "replace") if data is not None else ""


def _git_kind(legacy, repo: str):
    try:
        fd = legacy.open_dir(repo)
    except OSError:
        return None
    try:
        return stat.S_IFMT(os.stat(".git", dir_fd=fd, follow_symlinks=False).st_mode)
    except OSError:
        return None
    finally:
        os.close(fd)


def _remote(config: str, legacy) -> str:
    inside = False
    for line in config.splitlines()[:5000]:
        s = line.strip()
        if s.startswith("["):
            inside = bool(RE_REMOTE.match(s))
        elif inside and "=" in s:
            k, v = s.split("=", 1)
            if k.strip() == "url":
                return legacy.mask_userinfo(v.strip())[:512]
    return ""


def file_facts(legacy, repo: str, rel: str) -> dict:
    """empty_git filled from the files of repo/.git only; no git binary."""
    if _git_kind(legacy, repo) == stat.S_IFREG:
        data = legacy.safe_read(repo, ".git", READ_MAX) or b""
        if data.startswith(b"gitdir:"):
            return empty_git("file-only", rel)
    head_text = legacy.safe_read(repo, ".git/HEAD", READ_MAX)
    if head_text is None:
        return empty_git("unreadable", rel)
    out = empty_git("ok", rel)
    head = head_text.decode("utf-8", "replace").strip()
    ref = ""
    if head.startswith("ref:"):
        ref = head[4:].strip()
        if _ref_ok(ref):
            out["branch"] = ref[len("refs/heads/"):]
            sha = _text(legacy, repo, ".git/" + ref).strip()
            if not RE_HEAD.match(sha):
                sha = ""
                for line in _text(legacy, repo, ".git/packed-refs").splitlines():
                    f = line.split()
                    if len(f) == 2 and f[1] == ref:
                        sha = f[0]
                        break
            out["head"] = sha if RE_HEAD.match(sha) else ""
        else:
            ref = ""
    elif RE_HEAD.match(head):
        out["head"] = head
    out["remote"] = _remote(_text(legacy, repo, ".git/config"), legacy)
    try:
        fd = legacy.open_dir(repo.rstrip("/") + "/.git")
    except OSError:
        return out
    try:
        out["head_at"] = (_mtime(fd, ref) if ref else "") or _mtime(fd, "logs/HEAD")
        out["fetched_at"] = _mtime(fd, "FETCH_HEAD")
    finally:
        os.close(fd)
    return out


def choose_account(euid: int, owner_uid: int, git_mode: int, config_mode: int) -> tuple:
    """(uid to run git as, refusal reason)."""
    if euid != 0:
        return (euid, "") if owner_uid == euid else (None, "not the probe user's repository")
    if owner_uid != 0:
        return owner_uid, ""
    if (git_mode | config_mode) & 0o022:
        return None, "repository is writable by others"
    return 0, ""


GIT = ("git", "-c", "core.fsmonitor=", "-c", "core.hooksPath=/dev/null")
GIT_ENV = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "HOME": "/nonexistent",
           "PATH": "/usr/local/bin:/usr/bin:/bin"}
GIT_MIN = (2, 15)
LOG_FORMAT = "--format=%H%x1f%an%x1f%aI%x1f%s"
RE_VERSION = re.compile(r"git version (\d+)\.(\d+)")
RE_SHORTLOG = re.compile(r"^\s*(\d+)\t(.+)$")
LIST_MAX = 20


def _lines(out: bytes) -> list:
    return out.decode("utf-8", "replace").splitlines()


def parse_version(out: bytes) -> tuple:
    m = RE_VERSION.search(out.decode("utf-8", "replace"))
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def parse_status(out: bytes) -> tuple:
    """(count, first 20 paths) of `status --porcelain=v1`."""
    paths = [line[3:][:512] for line in _lines(out) if len(line) > 3]
    return len(paths), paths[:LIST_MAX]


def parse_counts(out: bytes) -> tuple:
    """(ahead, behind) of `rev-list --left-right --count HEAD...@{upstream}`."""
    f = out.decode("utf-8", "replace").split()
    if len(f) != 2 or not all(x.isdigit() for x in f):
        return None, None
    return int(f[0]), int(f[1])


def parse_log(out: bytes) -> list:
    out_ = []
    for line in _lines(out):
        f = line.split("\x1f")
        if len(f) != 4 or not RE_HEAD.match(f[0]):
            continue
        out_.append({"h": f[0], "an": f[1][:128], "at": f[2][:40], "s": f[3][:300]})
        if len(out_) >= LIST_MAX:
            break
    return out_


def parse_shortlog(out: bytes, log: list) -> list:
    res = []
    for line in _lines(out):
        m = RE_SHORTLOG.match(line)
        if not m:
            continue
        name = m.group(2).strip()[:128]
        ats = sorted((e["at"] for e in log if e.get("an") == name), reverse=True)
        res.append({"name": name, "commits": int(m.group(1)), "last": ats[0][:10] if ats else ""})
        if len(res) >= LIST_MAX:
            break
    return res


def _modes(legacy, repo: str):
    """(owner uid of repo, mode of .git, mode of .git/config), no symlink followed; None when unreadable."""
    try:
        fd = legacy.open_dir(repo)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        g = os.stat(".git", dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISDIR(g.st_mode):
            return None
        gfd = os.open(".git", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            c = os.stat("config", dir_fd=gfd, follow_symlinks=False)
        except OSError:
            c = None
        finally:
            os.close(gfd)
        return st.st_uid, stat.S_IMODE(g.st_mode), stat.S_IMODE(c.st_mode) if c else 0
    except OSError:
        return None
    finally:
        os.close(fd)


def _binary(ctx, repo: str, user, g: dict) -> None:
    def run(*args):
        t = min(10.0, kit.left(ctx))
        if ctx.mode != "collect":
            t = min(t, kit.CMD_TRIAL)
        rc, out, _ = kit.sh(GIT + ("-C", repo) + args, timeout=t, env=dict(GIT_ENV), user=user)
        return out if rc == 0 else None
    out = run("status", "--porcelain=v1", "--untracked-files=no")
    if out is not None:
        g["dirty"], g["dirty_files"] = parse_status(out)
    out = run("rev-list", "--left-right", "--count", "HEAD...@{upstream}")
    if out is not None:
        g["ahead"], g["behind"] = parse_counts(out)
    out = run("log", "-n", "20", LOG_FORMAT)
    if out is not None:
        g["log"] = parse_log(out)
    out = run("shortlog", "-sn", "--since=90.days", "HEAD")
    if out is not None:
        g["authors"] = parse_shortlog(out, g["log"])


@kit.collector("gitfacts", budget=120.0, after=("discovery",), config="git", commands=(("git", "--version"), GIT))
def collect(ctx) -> None:
    """project["git"] for every project of ctx.share["discovery"] with a repository. Never fetches."""
    note = ctx.legacy.note
    projects = (ctx.share.get("discovery") or {}).get("projects") or []
    t = min(10.0, kit.left(ctx), kit.CMD_TRIAL if ctx.mode != "collect" else 10.0)
    rc, out, _ = kit.sh(("git", "--version"), timeout=t, env=dict(GIT_ENV))
    binary = rc == 0 and parse_version(out) >= GIT_MIN
    if not binary:
        note("git", "missing-tool", "git 2.15 or newer needed")
    euid = os.geteuid()
    for p in projects:
        found = repo_of(p)
        if found is None:
            continue
        repo, rel = found
        g = file_facts(ctx.legacy, repo, rel)
        p["git"] = g
        if not binary or g["state"] != "ok" or kit.left(ctx) < 2:
            continue
        modes = _modes(ctx.legacy, repo)
        if modes is None:
            continue
        uid, why = choose_account(euid, *modes)
        if uid is None:
            if why == "repository is writable by others":
                note("git", "denied", why)
            continue
        user = None
        if uid != euid:
            try:
                user = pwd.getpwuid(uid).pw_name
            except KeyError:
                continue
        _binary(ctx, repo, user, g)
