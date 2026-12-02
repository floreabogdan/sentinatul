#!/usr/bin/env python3
"""Sentinel host audit: a read-only snapshot of who can get in and what is exposed.

Runs on the host as root (systemd sentinel-audit.service, hourly) because SSH keys of
other users, the sshd journal, fail2ban and sudoers are root-only. It only reads:
no package installs, no config changes, no network calls. Standard library only.
Exceptions, all asked for in the web UI and approved by an admin (<out>/requests/*.json,
see apply_requests): removing an SSH key (the app can never add one), and the phase 5
actions - block/unblock an IP in the nginx-proxy deny map, restart or update a container.
Every request is validated again here; addresses in --protect are never blocked.

Output: one JSON file, written atomically into --out (the dir is owned by the app user,
so the file is created with O_EXCL + rename and never follows a symlink planted there).

  sudo python3 sentinel-audit.py --out /var/www/utils/sentinel/data/host --owner 1000:1000
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import glob
import hashlib
import json
import os
import pwd
import grp
import re
import select
import shutil
import socket
import stat
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

# >>> probe-shared
# Everything between the probe-shared markers is copied verbatim into probe/sentinel-probe.py
# by probe/build.py (the probe runs on Python 3.9+: no 3.10+ syntax or library calls here).
SCHEMA = 1
NO_SHELL = re.compile(r"(nologin|false|sync|halt|shutdown)$")
# sshd lines, both the old "sshd" and the Debian 13 "sshd-session" identifiers
RE_ACCEPT = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port \d+ \w+(?:: (\S+) (SHA256:\S+))?")
RE_FAIL = re.compile(r"(?:Failed \S+ for (?:invalid user )?(\S+)|Invalid user (\S*)) from (\S+)")
KEY_TYPES = ("ssh-rsa", "ssh-ed25519", "ssh-dss", "ecdsa-sha2-", "sk-ssh-ed25519", "sk-ecdsa-sha2-")


def run(cmd: list[str], timeout: int = 60, ok=(0,), cwd: str | None = None) -> str | None:
    """stdout of cmd (minimal env, stdin /dev/null: nothing ever waits on a prompt) if it exits with one of
    `ok`, else None. cwd: where it runs (default: the caller's)."""
    if not shutil.which(cmd[0]):
        return None
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, cwd=cwd,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout if p.returncode in ok else None


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def open_regular(path, dir_fd: int | None = None) -> int | None:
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


def read_nofollow(path: str, limit: int = 1 << 20, dir_fd: int | None = None) -> str | None:
    """Read a file without following a symlink at the last component (user-owned paths);
    `path` is relative to `dir_fd` when given."""
    try:
        fd = open_regular(path, dir_fd)
    except OSError:
        return None
    if fd is None:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.read(fd, limit).decode("utf-8", "replace")
    finally:
        os.close(fd)


# ---------------------------------------------------------------- users, keys, sudo

def users() -> list[dict]:
    out = []
    for p in pwd.getpwall():
        login = not NO_SHELL.search(p.pw_shell or "")
        if not login and p.pw_uid != 0:
            continue
        groups = sorted(g.gr_name for g in grp.getgrall() if p.pw_name in g.gr_mem)
        try:
            groups.insert(0, grp.getgrgid(p.pw_gid).gr_name)
        except KeyError:
            pass
        out.append({"name": p.pw_name, "uid": p.pw_uid, "home": p.pw_dir, "shell": p.pw_shell,
                    "groups": sorted(set(groups)), "login_shell": login})
    return out


def key_fingerprint(line: str) -> tuple[str, str, int] | None:
    """(fingerprint, type, bits) of one public key via ssh-keygen, key passed on stdin."""
    if not shutil.which("ssh-keygen"):
        return None
    try:
        p = subprocess.run(["ssh-keygen", "-l", "-E", "sha256", "-f", "-"], input=line + "\n",
                           capture_output=True, text=True, timeout=10, env=CMD_ENV)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.match(r"(\d+) (SHA256:\S+) .*\((\S+)\)\s*$", p.stdout.strip())
    return (m.group(2), m.group(3), int(m.group(1))) if m else None


def split_key_line(line: str) -> tuple[str, str, str] | None:
    """-> (options, 'type base64', comment); None for lines that are not keys."""
    parts = line.split()
    for i, part in enumerate(parts):
        if part.startswith(KEY_TYPES) and i + 1 < len(parts):
            opts = " ".join(parts[:i])
            return opts, f"{part} {parts[i + 1]}", " ".join(parts[i + 2:])
    return None


def _open_ssh_dir(home: str) -> tuple[int | None, str | None, float | None]:
    """(fd of <home>/.ssh, None, None), or (None, problem, mtime) / (None, None, None) when absent.
    The home is followed only when it is not a symlink or is a root-owned one (set up by the
    admin); .ssh is opened relative to it with O_NOFOLLOW, so a user's ~/.ssh -> /root/.ssh is
    reported, never read."""
    try:
        hst = os.lstat(home)
        if stat.S_ISLNK(hst.st_mode) and hst.st_uid != 0:
            return None, "home directory is a symlink, not followed", hst.st_mtime
        hfd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return None, None, None
    try:
        try:
            sst = os.stat(".ssh", dir_fd=hfd, follow_symlinks=False)
        except OSError:
            return None, None, None
        if stat.S_ISLNK(sst.st_mode):
            return None, ".ssh is a symlink, not followed", sst.st_mtime
        try:
            return os.open(".ssh", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=hfd), None, None
        except OSError:          # not a directory / not readable: no keys there, as before
            return None, None, None
    finally:
        os.close(hfd)


def ssh_keys(user_list: list[dict]) -> list[dict]:
    keys = []
    for u in user_list:
        sfd, problem, mtime = _open_ssh_dir(u["home"])
        if sfd is None:
            if problem:
                keys.append({"user": u["name"], "file": os.path.join(u["home"], ".ssh"), "mtime": dt.datetime.fromtimestamp(
                    mtime, dt.timezone.utc).isoformat(timespec="seconds"), "problem": problem})
            continue
        try:
            for name in ("authorized_keys", "authorized_keys2"):
                path = os.path.join(u["home"], ".ssh", name)
                try:
                    st = os.stat(name, dir_fd=sfd, follow_symlinks=False)
                except OSError:
                    continue
                base = {"user": u["name"], "file": path, "mtime": dt.datetime.fromtimestamp(
                    st.st_mtime, dt.timezone.utc).isoformat(timespec="seconds")}
                if stat.S_ISLNK(st.st_mode):
                    keys.append({**base, "problem": "symlink, not followed"})
                    continue
                if st.st_mode & 0o022:
                    base["problem"] = "file is group/world writable"
                text = read_nofollow(name, dir_fd=sfd)
                if text is None:
                    keys.append({**base, "problem": "not readable"})
                    continue
                for n, line in enumerate(text.splitlines(), 1):
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parsed = split_key_line(line)
                    if not parsed:
                        keys.append({**base, "line": n, "problem": "unparsable line"})
                        continue
                    opts, key, comment = parsed
                    fp = key_fingerprint(key)
                    keys.append({**base, "line": n, "type": fp[1] if fp else key.split()[0],
                                 "bits": fp[2] if fp else None, "fingerprint": fp[0] if fp else None,
                                 "comment": comment[:120], "options": opts[:200],
                                 "restricted": bool(re.search(r"\b(from|command)=", opts))})
        finally:
            os.close(sfd)
    return keys


def sudoers() -> dict:
    files = ["/etc/sudoers"] + sorted(glob.glob("/etc/sudoers.d/*"))
    rules = []
    for f in files:
        if f.endswith(("~", ".dpkg-old", ".dpkg-dist")) or os.path.basename(f) == "README":
            continue
        text = read_nofollow(f)
        if text is None:
            rules.append({"file": f, "rule": None, "problem": "not readable"})
            continue
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith(("#", "Defaults")) or line.startswith(("#include", "@include")):
                rules.append({"file": f, "rule": line[:200], "nopasswd": "NOPASSWD" in line})
    groups = {}
    for g in ("sudo", "admin", "wheel", "docker"):
        try:
            gr = grp.getgrnam(g)
            groups[g] = sorted(set(gr.gr_mem) | {p.pw_name for p in pwd.getpwall() if p.pw_gid == gr.gr_gid})
        except KeyError:
            pass
    return {"rules": rules, "groups": groups}


def sshd_config() -> dict:
    out = run(["sshd", "-T"]) or ""
    want = ("port", "permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication",
            "pubkeyauthentication", "permitemptypasswords", "allowusers", "allowgroups", "x11forwarding",
            "maxauthtries", "allowtcpforwarding", "allowagentforwarding", "usepam", "authenticationmethods")
    cfg = defaultdict(list)
    for line in out.splitlines():
        k, _, v = line.partition(" ")
        if k in want:
            cfg[k].append(v)
    res: dict = {k: " ".join(v) for k, v in cfg.items()}
    if res:
        res["match"] = sshd_match_blocks(want)
    return res


def sshd_match_blocks(want, path="/etc/ssh/sshd_config") -> list[dict]:
    """`sshd -T` shows the global values only; Match blocks can re-enable passwords or root
    login for some addresses/users. List them: [{"match": "Address 1.2.3.4", "settings": {...}}]."""
    files, blocks = [], []

    def add(p):
        for f in sorted(glob.glob(p)) if any(c in p for c in "*?[") else [p]:
            if f in files or not os.path.isfile(f):
                continue
            files.append(f)
            cur = None
            try:
                lines = Path(f).read_text(errors="replace").splitlines()
            except OSError:
                continue
            for raw in lines:
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                k, _, v = line.partition(" ")
                k, v = k.lower(), v.strip()
                if k == "include" and cur is None:
                    for inc in v.split():
                        add(inc if inc.startswith("/") else os.path.join("/etc/ssh", inc))
                elif k == "match":
                    cur = None if v.lower() == "all" else {"match": v, "file": f, "settings": {}}
                    if cur:
                        blocks.append(cur)
                elif cur is not None and k in want:
                    cur["settings"][k] = v

    add(path)
    return [b for b in blocks if b["settings"]]


# ---------------------------------------------------------------- logins

def ssh_journal(days: int) -> list[str]:
    for ident in (["-t", "sshd", "-t", "sshd-session"], ["-u", "ssh", "-u", "sshd"]):
        out = run(["journalctl", *ident, "--since", f"-{days}d", "-o", "short-iso", "--no-pager", "-q"],
                  timeout=180)
        if out:
            return out.splitlines()
    for path in ("/var/log/auth.log", "/var/log/secure"):
        text = read_nofollow(path, 64 << 20)
        if text:
            return text.splitlines()
    return []


def logins(days: int = 90) -> dict:
    lines = ssh_journal(days)
    now = dt.datetime.now(dt.timezone.utc)
    by_key: dict[str, dict] = {}
    by_user: dict[str, dict] = {}
    accepted = []
    fail_ip_24h, fail_ip_7d, fail_user_7d = Counter(), Counter(), Counter()
    fails_hourly = Counter()
    fails_recent = []                  # the last failed attempts of 7 days: when, which user, from where
    for line in lines:
        ts_txt = line.split(" ", 1)[0]
        try:
            ts = dt.datetime.fromisoformat(ts_txt).astimezone(dt.timezone.utc)
        except ValueError:
            continue
        iso = ts.isoformat(timespec="seconds")
        if m := RE_ACCEPT.search(line):
            method, user, ip, _ktype, fp = m.groups()
            accepted.append({"ts": iso, "user": user, "ip": ip, "method": method, "fingerprint": fp})
            u = by_user.setdefault(user, {"count": 0})
            u.update(count=u["count"] + 1, last=iso, last_ip=ip)
            if fp:
                k = by_key.setdefault(fp, {"count": 0, "ips": set(), "first": iso})
                k.update(count=k["count"] + 1, last=iso, last_ip=ip, user=user)
                k["ips"].add(ip)
        elif m := RE_FAIL.search(line):
            user = m.group(1) or m.group(2) or "?"
            ip = m.group(3)
            age = (now - ts).total_seconds()
            if age <= 7 * 86400:
                fail_ip_7d[ip] += 1
                fail_user_7d[user] += 1
                fails_recent.append({"ts": iso, "user": user[:64], "ip": ip})
            if age <= 86400:
                fail_ip_24h[ip] += 1
                fails_hourly[ts.strftime("%Y-%m-%dT%H:00")] += 1
    for k in by_key.values():
        k["ips"] = sorted(k["ips"])[:20]
    return {"days": days, "journal_lines": len(lines), "by_key": by_key, "by_user": by_user,
            "accepted": accepted[-50:],
            "failed": {"total_24h": sum(fail_ip_24h.values()), "total_7d": sum(fail_ip_7d.values()),
                       "ips_24h": len(fail_ip_24h), "ips_7d": len(fail_ip_7d),
                       "top_ips_7d": fail_ip_7d.most_common(15), "top_users_7d": fail_user_7d.most_common(15),
                       "hourly_24h": sorted(fails_hourly.items()), "recent": fails_recent[-200:]}}


def fail2ban() -> dict | None:
    status = run(["fail2ban-client", "status"])
    if status is None:
        return None
    m = re.search(r"Jail list:\s*(.*)", status)
    jails = [j.strip() for j in (m.group(1) if m else "").split(",") if j.strip()]
    out = []
    for j in jails:
        s = run(["fail2ban-client", "status", j]) or ""
        num = lambda label: int((re.search(label + r":\s*(\d+)", s) or [0, 0])[1])
        ips = (re.search(r"Banned IP list:\s*(.*)", s) or [None, ""])[1].split()
        out.append({"jail": j, "failed_now": num("Currently failed"), "failed_total": num("Total failed"),
                    "banned_now": num("Currently banned"), "banned_total": num("Total banned"),
                    "banned_ips": ips[:50]})
    return {"jails": out}


# ---------------------------------------------------------------- exposure

def parse_ss(text: str, proto: str) -> list[dict]:
    """Rows of `ss -tlnp` / `ss -ulnp`, with or without the header line (iproute2 ss151103 on
    Ubuntu 16.04 has no -H): a line whose local address has no numeric port is skipped."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] in ("State", "Netid"):
            continue
        addr, _, port = parts[3].rpartition(":")
        addr = addr.strip("[]").split("%")[0]
        if not port.isdigit() or not addr:
            continue
        procs = sorted(set(re.findall(r'\("([^"]+)"', line)))
        public = not (addr.startswith("127.") or addr in ("::1", "localhost"))
        out.append({"proto": proto, "addr": addr, "port": int(port), "public": public, "process": ",".join(procs)})
    return out


def listeners() -> list[dict]:
    out = []
    for proto, flag in (("tcp", "-tlnp"), ("udp", "-ulnp")):
        # -H (no header) only from iproute2 4.x on: parse_ss drops the header itself
        out += parse_ss(run(["ss", "-H" + flag[1:]]) or run(["ss", flag]) or "", proto)
    seen, uniq = set(), []
    for l in sorted(out, key=lambda l: (l["proto"], l["port"], l["addr"])):
        key = (l["proto"], l["addr"], l["port"])
        if key not in seen:
            seen.add(key)
            uniq.append(l)
    return uniq


def ephemeral_range(path="/proc/sys/net/ipv4/ip_local_port_range"):
    """[low, high] of the ports the kernel hands to outgoing sockets, or None."""
    try:
        with open(path) as f:
            lo, hi = f.read().split()[:2]
        return [int(lo), int(hi)]
    except (OSError, ValueError):
        return None


def firewall() -> dict:
    fw: dict = {}
    if (ufw := run(["ufw", "status", "verbose"])) is not None:
        fw["ufw"] = ufw.strip()[:3000]
    if (ipt := run(["iptables", "-S", "INPUT"])) is not None:
        pol = re.search(r"^-P INPUT (\S+)", ipt, re.M)
        fw["iptables_input_policy"] = pol.group(1) if pol else None
        fw["iptables_input_rules"] = len([l for l in ipt.splitlines() if l.startswith("-A INPUT")])
    if (nft := run(["nft", "list", "ruleset"])) is not None:
        fw["nft_input_policy"] = (re.search(r"hook input priority \S+; policy (\w+);", nft) or [None, None])[1]
        fw["nft_tables"] = len(re.findall(r"^table ", nft, re.M))
    return fw


def updates() -> dict:
    out = run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "-o", "APT::Get::Show-User-Simulation-Note=false",
               "dist-upgrade"], timeout=120)
    checked, out = out is not None, out or ""
    pkgs = []
    for m in re.finditer(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (\S+)", out, re.M):
        name, old, new, origin = m.groups()
        pkgs.append({"name": name, "installed": old, "candidate": new, "origin": origin,
                     "security": "security" in origin.lower()})
    stamp = Path("/var/lib/apt/periodic/update-success-stamp")
    lists = sorted(Path("/var/lib/apt/lists").glob("*_InRelease"), key=lambda p: p.stat().st_mtime)
    ref = stamp if stamp.exists() else (lists[-1] if lists else None)
    reboot = Path("/var/run/reboot-required")
    return {"packages": pkgs, "security": sum(p["security"] for p in pkgs), "checked": checked,
            "lists_updated": dt.datetime.fromtimestamp(ref.stat().st_mtime, dt.timezone.utc).isoformat(
                timespec="seconds") if ref else None,
            "reboot_required": reboot.exists(),
            "reboot_pkgs": (read_nofollow("/var/run/reboot-required.pkgs") or "").split()[:30],
            "unattended": Path("/etc/apt/apt.conf.d/20auto-upgrades").exists()}


def certs(dirs: list[str]) -> list[dict]:
    out = []
    for d in dirs:
        for path in sorted(set(glob.glob(os.path.join(d, "*.crt")) + glob.glob(os.path.join(d, "*", "cert.pem")))):
            if os.path.islink(path) and os.path.basename(path) == "default.crt":
                continue
            txt = run(["openssl", "x509", "-noout", "-enddate", "-subject", "-issuer", "-in", path])
            if not txt:
                continue
            end = re.search(r"notAfter=(.+)", txt)
            subj = re.search(r"subject=.*?CN\s*=\s*([^,\n/]+)", txt)
            iss = re.search(r"issuer=.*?O\s*=\s*([^,\n/]+)", txt)
            try:
                exp = dt.datetime.strptime(end.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=dt.timezone.utc)
            except (AttributeError, ValueError):
                continue
            out.append({"file": path, "cn": subj.group(1).strip() if subj else os.path.basename(path),
                        "issuer": iss.group(1).strip() if iss else "", "expires": exp.isoformat(timespec="seconds"),
                        "days_left": (exp - dt.datetime.now(dt.timezone.utc)).days})
    seen, uniq = set(), []
    for c in sorted(out, key=lambda c: c["days_left"]):
        if c["cn"] not in seen:
            seen.add(c["cn"])
            uniq.append(c)
    return uniq


# ---------------------------------------------------------------- baselines (optional tools)

def lynis(tool: str, state: Path, max_age_days: int = 7) -> dict | None:
    """Run Lynis (if installed at `tool`) at most once a week; parse its report.

    Lynis writes only into `state`, a root-only directory (systemd StateDirectory), never into the
    app-owned output directory, so nothing the app user plants there can redirect a root write."""
    exe = os.path.join(tool, "lynis") if os.path.isdir(tool) else tool
    if not (os.path.isfile(exe) and os.access(exe, os.X_OK)):
        return None
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    report = state / "lynis-report.dat"
    fresh = report.exists() and time.time() - report.stat().st_mtime < max_age_days * 86400
    if not fresh:
        tmp, log = state / "lynis-report.tmp", state / "lynis.log"
        # Lynis loads ./include and ./db from its working directory: run it in its own (checked) directory for a
        # tarball, in / for a single executable, never in the caller's cwd (review R2-1: root running the probe by
        # hand from an app directory must not source that directory's include/); stdin is /dev/null
        run([exe, "audit", "system", "--quick", "--no-colors", "--quiet",
             "--report-file", str(tmp), "--logfile", str(log)], timeout=1800, ok=(0, 1, 2, 64, 78),
            cwd=tool if os.path.isdir(tool) else "/")
        if tmp.exists():
            os.replace(tmp, report)
    text = read_nofollow(str(report), 8 << 20)
    if not text:
        return {"error": "no report"}
    kv = defaultdict(list)
    for line in text.splitlines():
        k, _, v = line.partition("=")
        kv[k.rstrip("[]")].append(v)

    def items(key):
        res = []
        for v in kv.get(key, []):
            parts = v.split("|")
            res.append({"id": parts[0], "text": parts[1] if len(parts) > 1 else "",
                        "detail": parts[2] if len(parts) > 2 and parts[2] not in ("-", "") else ""})
        return res
    return {"ran": dt.datetime.fromtimestamp(report.stat().st_mtime, dt.timezone.utc).isoformat(timespec="seconds"),
            "version": (kv.get("lynis_version") or [""])[0],
            "hardening_index": int((kv.get("hardening_index") or ["0"])[0] or 0),
            "tests": int((kv.get("lynis_tests_done") or ["0"])[0] or 0),
            "warnings": items("warning"), "suggestions": items("suggestion")}


# ---------------------------------------------------------------- main

def write_atomic(outdir: Path, name: str, data: dict, owner: tuple[int, int] | None) -> Path:
    outdir.mkdir(parents=True, exist_ok=True)
    tmp = outdir / f".{name}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1, default=str)
    if owner and os.geteuid() == 0:
        os.chown(tmp, *owner)
    final = outdir / name
    os.replace(tmp, final)   # replaces a planted symlink itself, never its target
    return final


RE_FP = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
RE_REQ_ID = re.compile(r"^[a-z0-9-]{8,40}$")


SHADOW = "/etc/shadow"
RE_USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")


def blob_fingerprint(key: str) -> str | None:
    """SHA256 fingerprint of 'type base64' computed here (the same value ssh-keygen -l prints),
    so removing a key does not depend on ssh-keygen being installed."""
    try:
        blob = base64.b64decode(key.split()[1], validate=True)
    except (ValueError, IndexError):
        return None
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def password_login(user: str) -> bool:
    """Is it certain that `user` can still log in with a password alone? Only when sshd -T (with -C
    applying the Match blocks for this user; the address is a guess, a Match Address may differ)
    says passwordauthentication yes, AuthenticationMethods is any/unset or has a password-only
    list, for root permitrootlogin is exactly yes, and the /etc/shadow hash is set and not locked.
    Anything else or unknown -> no (the last-key guard then refuses)."""
    rc, out = run_out(["sshd", "-T", "-C", f"user={user},host=localhost,addr=127.0.0.1"], 30, 1 << 16)
    if rc != 0:
        return False
    opts = {}
    for line in out.splitlines():
        k, _, v = line.strip().partition(" ")
        opts.setdefault(k.lower(), v.strip())
    if opts.get("passwordauthentication", "").lower() != "yes":
        return False
    methods = opts.get("authenticationmethods", "any").strip()
    if methods.lower() != "any" and not any(lst.split(",") and all(m == "password" for m in lst.split(","))
                                            for lst in methods.split()):
        return False
    if user == "root" and opts.get("permitrootlogin", "").lower() != "yes":
        return False
    for line in (read_nofollow(SHADOW) or "").splitlines():
        f = line.split(":")
        if f[0] == user and len(f) > 1:
            return bool(f[1]) and not f[1].startswith(("!", "*"))
    return False


def as_user(pw, fn, timeout: int = 30):
    """Run fn() in a child process as the user `pw` (its groups, never root) and return its
    JSON-able [ok, detail]: files the user owns are then changed by the user, owners never change."""
    if os.geteuid() != 0:
        if os.geteuid() != pw.pw_uid:
            return [False, f"needs root to act as {pw.pw_name}"]
        return fn()
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:                      # child
        try:
            os.close(r)
            os.setgroups(os.getgrouplist(pw.pw_name, pw.pw_gid))
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
            os.umask(0o077)
            data = json.dumps(list(fn())).encode()
        except BaseException as e:   # noqa: BLE001 - everything must reach the parent
            data = json.dumps([False, f"error: {e}"]).encode()
        try:
            with os.fdopen(w, "wb") as f:
                f.write(data)
        finally:
            os._exit(0)
    os.close(w)
    chunks, deadline, timed_out = [], time.monotonic() + timeout, False
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                timed_out = True
                break
            ready, _, _ = select.select([r], [], [], left)
            if not ready:
                continue
            b = os.read(r, 1 << 16)
            if not b:
                break
            chunks.append(b)
    finally:
        os.close(r)
        if timed_out:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        os.waitpid(pid, 0)
    if timed_out:
        return [False, f"timed out after {timeout}s acting as {pw.pw_name}"]
    try:
        res = json.loads(b"".join(chunks) or b"null")
    except ValueError:
        return [False, "bad answer from the child"]
    return res if isinstance(res, list) and len(res) == 2 else [False, "no answer from the child"]


def _edit_keys(home: str, user: str, fingerprint: str, guard_block: bool, backups: Path | None) -> list:
    """The work of remove_key, in the process that does the writing (root, or the user itself).
    backups=None: the backup is written next to the file in ~/.ssh, by the user (0600)."""
    try:
        dfd = os.open(os.path.join(home, ".ssh"), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        return [False, f"~{user}/.ssh: {e.strerror}"]
    removed, remaining, notes, edits = 0, 0, [], []
    try:
        for name in ("authorized_keys", "authorized_keys2"):
            try:
                fd = open_regular(name, dfd)       # a user's FIFO or tty is never opened
            except FileNotFoundError:
                continue
            except OSError as e:
                notes.append(f"{name}: {e.strerror}")
                continue
            if fd is None:
                notes.append(f"{name}: not a regular file")
                continue
            with os.fdopen(fd, "rb") as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode):
                    notes.append(f"{name}: not a regular file")
                    continue
                raw = f.read(1 << 20)
            lines = raw.decode("utf-8", "replace").splitlines(keepends=True)
            keep = []
            for line in lines:
                s = line.strip()
                parsed = split_key_line(s) if s and not s.startswith("#") else None
                if parsed and blob_fingerprint(parsed[1]) == fingerprint:
                    removed += 1
                    continue
                remaining += 1 if parsed else 0
                keep.append(line)
            if len(keep) != len(lines):
                edits.append((name, raw, keep, st))
        if not removed:
            return [False, "; ".join(notes) or "key not found"]
        if guard_block and remaining == 0:
            return [False, f"refused: last key of {user} and no password login"]
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        for name, raw, keep, st in edits:
            if backups is None:
                bak = f"{name}.sentinel-bak-{stamp}"
                bfd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
                with os.fdopen(bfd, "wb") as b:
                    b.write(raw)
                bak = f"~{user}/.ssh/{bak}"
            else:
                backups.mkdir(parents=True, exist_ok=True, mode=0o700)
                bak = backups / f"{user}-{name}-{stamp}"
                bak.write_bytes(raw)
                os.chmod(bak, 0o600)
            tmp = f".{name}.sentinel.{os.getpid()}"
            tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
            with os.fdopen(tfd, "w") as t:
                t.write("".join(keep))
                t.flush()
                if os.geteuid() == 0 and backups is not None:
                    os.fchown(t.fileno(), st.st_uid, st.st_gid)
                os.fchmod(t.fileno(), stat.S_IMODE(st.st_mode))
                os.fsync(t.fileno())
            os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
            notes.append(f"{name}: removed, backup {bak}")
    finally:
        os.close(dfd)
    return [True, "; ".join(notes)]


def remove_key(user: str, fingerprint: str, backups: Path | None, as_owner: bool = False,
               guard: bool = False) -> tuple[bool, str]:
    """Drop every line with this key from the user's authorized_keys files.

    The .ssh dir belongs to the user, so everything goes through a dir fd opened with
    O_NOFOLLOW: a symlink planted as .ssh or as the file is never followed.
    as_owner (the probe): the files are read and rewritten by a child running as the user, the
    backup goes next to them; owner and mode stay. guard: refuse to take the user's last key
    when it has no password login either (it would be locked out)."""
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return False, f"no such user {user}"
    if NO_SHELL.search(pw.pw_shell or "") and pw.pw_uid != 0:
        return False, f"{user} has no login shell"
    guard_block = guard and not password_login(user)
    if as_owner:
        ok, detail = as_user(pw, lambda: _edit_keys(pw.pw_dir, user, fingerprint, guard_block, None))
    else:
        ok, detail = _edit_keys(pw.pw_dir, user, fingerprint, guard_block, backups)
    return bool(ok), str(detail)


# ---------------------------------------------------------------- phase 5 actions
#
# The app only writes a request after an admin approved it with a TOTP code. The request dir
# is writable by the app user, so every request is treated as untrusted data and checked
# again here: one of the known actions, strict parameters, never a protected address.

BLOCK_FILE = "sentinel-blocklist.conf"
BAN_HOURS = (0, 24, 168, 720)
RE_CONTAINER = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
CMD_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/root"}


def run_out(cmd: list[str], timeout: int = 120, keep: int = 1500, user: str | None = None) -> tuple[int, str]:
    """Run a command, return (exit code, the last `keep` chars of stdout+stderr).
    With `user`, the command runs as that user with its own groups (docker compose as the owner
    of the compose files needs the docker group) and its HOME."""
    kw, env = {}, CMD_ENV
    if user:
        pw = pwd.getpwnam(user)
        kw = {"user": pw.pw_uid, "group": pw.pw_gid,
              "extra_groups": os.getgrouplist(pw.pw_name, pw.pw_gid)}
        env = dict(CMD_ENV, HOME=pw.pw_dir)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, **kw)
    except FileNotFoundError:
        return 127, f"{cmd[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    return p.returncode, ((p.stdout or "") + (p.stderr or "")).strip()[-keep:]


REALIP = re.compile(r"^\s*set_real_ip_from\s+([0-9a-fA-F.:/]+)\s*;", re.M)


def _stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


class NginxProxyBan:
    """redwood-staging: a geo map in the nginx-proxy conf.d (the dir belongs to the app user),
    used by vhost.d/default; nginx runs in the proxy container."""
    name = "nginx-proxy"
    note = " WARNING: vhost.d/default is not active yet, so nothing is blocked (README, phase 5)."

    def __init__(self, conf: str, container: str, runner=None):
        self.conf = Path(conf)
        self.proxy = container
        self.run = runner or run_out
        self.where = str(self.conf / BLOCK_FILE)

    @staticmethod
    def render(blocks: dict) -> str:
        lines = ["# Managed by sentinel-audit (Sentinel, phase 5): IPs blocked on every site.",
                 "# Change it from Sentinel -> Actions, not by hand. Used by vhost.d/default:",
                 "#   if ($sentinel_blocked) { return 403; }",
                 "geo $sentinel_blocked {", "    default 0;"]
        for net in sorted(blocks):
            b = blocks[net]
            lines.append(f"    {net} 1;  # until {b.get('until') or 'permanent'} ({b.get('id', '')})")
        return "\n".join(lines + ["}", ""])

    def write_conf(self, text: str | None) -> None:
        """Replace (text=None: remove) the conf file. The dir belongs to the app user: never follow links."""
        path = self.conf / BLOCK_FILE
        if text is None:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            return
        tmp = self.conf / f".{BLOCK_FILE}.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, path)

    def publish(self, blocks: dict) -> tuple[bool, str]:
        """Write the geo map, test it, reload nginx; put the old file back when the test fails."""
        if not self.conf.is_dir() or self.conf.is_symlink():
            return False, f"{self.conf} is not a directory"
        old = read_nofollow(str(self.conf / BLOCK_FILE))
        self.write_conf(self.render(blocks))
        rc, out = self.run(["docker", "exec", self.proxy, "nginx", "-t"], 60)
        if rc != 0:
            self.write_conf(old)
            return False, f"nginx -t failed, change undone: {out[-500:]}"
        rc, out = self.run(["docker", "exec", self.proxy, "nginx", "-s", "reload"], 60)
        if rc != 0:
            return False, f"nginx reload failed: {out[-500:]}"
        return True, "nginx reloaded"

    def clear(self) -> tuple[bool, str]:
        """Empty the geo map (uninstall-ban, decommission): nothing blocked any more. The file stays (an empty
        map), because vhost.d/default uses $sentinel_blocked. When nginx refuses the change or does not reload,
        the previous map goes back (it is what nginx still runs) and the answer is (False, why)."""
        if not self.conf.is_dir() or self.conf.is_symlink():
            return False, f"{self.conf} is not a directory"
        old = read_nofollow(str(self.conf / BLOCK_FILE))
        if old is None:
            return True, "no geo map: nothing to remove"
        self.write_conf(self.render({}))
        for cmd, what in ((["nginx", "-t"], "nginx -t"), (["nginx", "-s", "reload"], "nginx reload")):
            rc, out = self.run(["docker", "exec", self.proxy] + cmd, 60)
            if rc != 0:
                self.write_conf(old)
                return False, f"{what} failed, the previous map is back: {out[-300:]}"
        return True, "geo map emptied, nginx reloaded"

    def active(self) -> bool:
        """The geo map only blocks once the generated server blocks use it (vhost.d/default)."""
        vhost = read_nofollow(str(self.conf.parent / "vhost" / "default"), 1 << 16) or ""
        generated = read_nofollow(str(self.conf / "default.conf"), 8 << 20) or ""
        return "$sentinel_blocked" in vhost and "include /etc/nginx/vhost.d/default;" in generated

    def trusted(self) -> list[str]:
        out = []
        for f in sorted(self.conf.glob("*.conf")) if self.conf.is_dir() else []:
            out += REALIP.findall(read_nofollow(str(f)) or "")
        return out

    def present(self) -> bool:
        return (self.conf / BLOCK_FILE).exists()


class NginxBan:
    """A host nginx (meridian): `deny` lines in a root-owned file the admin includes once in the
    http block (include <deny_file>;). Written atomically, tested, reloaded; the old text is put
    back when nginx -t fails and kept in <backups>/ when the change goes through."""
    name = "nginx"

    def __init__(self, deny_file, runner=None, backups=None):
        self.file = Path(deny_file)
        self.run = runner or run_out
        self.backups = Path(backups) if backups else self.file.parent / "backups"
        self.where = str(self.file)
        self.note = f" WARNING: nginx does not include {self.file} yet, so nothing is blocked."

    @staticmethod
    def render(blocks: dict) -> str:
        lines = ["# Managed by sentinel-probe (Sentinel -> Actions): IPs blocked on every site.",
                 "# Do not edit by hand. Included from the http block of nginx.conf."]
        for net in sorted(blocks):
            b = blocks[net]
            lines.append(f"deny {net};  # until {b.get('until') or 'permanent'} ({b.get('id', '')})")
        return "\n".join(lines + [""])

    def _write(self, text: str | None) -> None:
        if text is None:
            try:
                os.unlink(self.file)
            except FileNotFoundError:
                pass
            return
        self.file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.file.parent / f".{self.file.name}.{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "w") as f:
            f.write(text)
            os.fchmod(f.fileno(), 0o644)
        os.replace(tmp, self.file)

    def publish(self, blocks: dict) -> tuple[bool, str]:
        old = read_nofollow(str(self.file))
        self._write(self.render(blocks))
        rc, out = self.run(["nginx", "-t"], 60)
        if rc != 0:
            self._write(old)
            return False, f"nginx -t failed, change undone: {out[-500:]}"
        rc, out = self.run(["nginx", "-s", "reload"], 60)
        if rc != 0:
            # the running nginx still has the old rules: put the old file back so the file,
            # blocklist.json (not saved by the caller) and nginx agree
            self._write(old)
            return False, f"nginx reload failed, change undone: {out[-500:]}"
        if old is not None:
            self.backups.mkdir(parents=True, exist_ok=True, mode=0o700)
            bak = self.backups / f"{self.file.name}.{_stamp()}"
            fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(old)
            for stale in sorted(self.backups.glob(f"{self.file.name}.*"))[:-20]:
                stale.unlink()
        return True, "nginx reloaded"

    def _dump(self) -> str | None:
        rc, out = self.run(["nginx", "-T"], 60, 1 << 24)
        return out if rc == 0 else None

    def active(self) -> bool:
        return bool(re.search(r"^\s*include\s+" + re.escape(str(self.file)) + r"\s*;", self._dump() or "", re.M))

    def trusted(self) -> list[str] | None:
        """set_real_ip_from of the running config; None when nginx -T fails (bans are then refused)."""
        dump = self._dump()
        return None if dump is None else REALIP.findall(dump)

    def present(self) -> bool:
        return self.file.exists()


class FirewallBan:
    """birch: DROP rules in an own chain SENTINEL-BAN, jumped to from INPUT and (with docker)
    DOCKER-USER. The chain is rebuilt on every poll (rules do not survive a reboot); nothing
    else in the firewall is touched: no policy, no other chain."""
    name = "firewall"
    chain = "SENTINEL-BAN"
    note = " WARNING: the SENTINEL-BAN chain is not hooked into INPUT, so nothing is blocked."

    def __init__(self, runner=None, binaries=("iptables", "ip6tables")):
        self.run = runner or run_out
        self.binaries = tuple(binaries)
        self.where = f"{'/'.join(self.binaries)} chain {self.chain}"

    def _ipt(self, binary: str, *args: str, keep: int = 1500) -> tuple[int, str]:
        return self.run([binary, "-w", *args], 60, keep)

    def _hooks(self, binary: str):
        """INPUT, then DOCKER-USER when docker made one (traffic to published ports skips INPUT)."""
        yield "INPUT"
        if self._ipt(binary, "-L", "DOCKER-USER", "-n")[0] == 0:
            yield "DOCKER-USER"

    def publish(self, blocks: dict) -> tuple[bool, str]:
        import ipaddress
        fams = {b: [] for b in self.binaries}
        for raw in sorted(blocks):
            try:
                net = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                continue
            binary = self.binaries[0] if net.version == 4 else self.binaries[-1]
            fams[binary].append(str(net))
        done = []
        for binary, nets in fams.items():
            rc, cur = self._ipt(binary, "-S", self.chain, keep=1 << 22)
            if rc != 0 and not nets:
                continue                   # nothing to block and nothing to clean up in this family
            want = [f"-A {self.chain} -s {n} -j DROP" for n in nets]
            have = [l.strip() for l in cur.splitlines() if l.startswith("-A ")] if rc == 0 else None
            if have != want:               # unchanged (every poll): no flush, so no window without rules
                if rc != 0:
                    rc, out = self._ipt(binary, "-N", self.chain)
                    if rc not in (0, 1):
                        return False, f"{binary} -N {self.chain} failed: {out[-300:]}"
                steps = [("-F", self.chain)] + [("-A", self.chain, "-s", n, "-j", "DROP") for n in nets]
                for step in steps:
                    rc, out = self._ipt(binary, *step)
                    if rc != 0:
                        return False, f"{binary} {' '.join(step)} failed: {out[-300:]}"
            for hook in self._hooks(binary):
                if self._ipt(binary, "-C", hook, "-j", self.chain)[0] != 0:
                    rc, out = self._ipt(binary, "-I", hook, "1", "-j", self.chain)
                    if rc != 0:
                        return False, f"{binary} -I {hook} failed: {out[-300:]}"
            done.append(f"{binary} {len(nets)} rule(s)")
        return True, "firewall chain loaded (" + (", ".join(done) or "empty") + ")"

    def active(self) -> bool:
        """Hooked into INPUT (and DOCKER-USER) for IPv4, and for every other family that has the chain."""
        for i, binary in enumerate(self.binaries):
            if i and self._ipt(binary, "-L", self.chain, "-n")[0] != 0:
                continue
            if not all(self._ipt(binary, "-C", hook, "-j", self.chain)[0] == 0 for hook in self._hooks(binary)):
                return False
        return True

    def trusted(self) -> list[str]:
        return []

    def present(self) -> bool:
        return False                       # rebuilt on every poll (prune), it may be gone after a reboot

    def remove(self) -> tuple[bool, str]:
        """uninstall-ban: unhook and delete the chain, nothing else."""
        notes, ok = [], True
        for binary in self.binaries:
            if self._ipt(binary, "-L", self.chain, "-n")[0] != 0:
                continue
            for hook in self._hooks(binary):
                for _ in range(10):
                    if self._ipt(binary, "-C", hook, "-j", self.chain)[0] != 0:
                        break
                    self._ipt(binary, "-D", hook, "-j", self.chain)
            for op in ("-F", "-X"):
                rc, out = self._ipt(binary, op, self.chain)
                if rc != 0:
                    ok = False
                    notes.append(f"{binary} {op} failed: {out[-200:]}")
            notes.append(f"{binary}: {self.chain} removed")
        return ok, "; ".join(notes) or "nothing to remove"


class NoBan:
    name = "none"
    where = ""
    note = ""

    def publish(self, blocks: dict) -> tuple[bool, str]:
        return False, "IP blocking is not set up on this server"

    def active(self) -> bool:
        return False

    def trusted(self) -> list[str]:
        return []

    def present(self) -> bool:
        return True


def compose_identity(files, build_files=(), dirs=()):
    """(the account to run docker compose as, "") or (None, why not). The compose files and
    Dockerfiles must not be symlinks nor changeable by anyone who is not already root-equivalent:
    writable_by_others for the files and the directories above them (sticky dirs excepted), and
    every directory above them (and `dirs`, e.g. the project and build dirs) owned by root or a
    docker group member - the owner of a directory can rename the file away and drop in another.
    All files owned by root -> root; one other owner who is in the docker group -> that user;
    anything else: refused."""
    try:
        dock = grp.getgrnam("docker")
        docker_members, docker_gid = set(dock.gr_mem), dock.gr_gid
    except KeyError:
        docker_members, docker_gid = set(), None

    def trusted_uid(uid):
        try:
            p = pwd.getpwuid(uid)
        except KeyError:
            return None, f"uid {uid}, which has no account"
        if p.pw_uid == 0 or p.pw_name in docker_members or (docker_gid is not None and p.pw_gid == docker_gid):
            return p, ""
        return None, f"{p.pw_name}, who is not root or in the docker group"

    seen = set()

    def walk(d):
        while d not in seen:
            seen.add(d)
            try:
                dst = os.stat(d)
            except OSError as e:
                return f"{d}: {e.strerror}"
            if not dst.st_mode & stat.S_ISVTX:
                why = writable_by_others(file_facts(d) or {}, docker_members)
                if why:
                    return f"{d} is {why}"
            ok, who = trusted_uid(dst.st_uid)
            if ok is None:
                return f"{d} belongs to {who}"
            parent = os.path.dirname(d)
            if parent == d:
                break
            d = parent
        return ""

    uids = set()
    for d in dirs:
        why = walk(os.path.abspath(d))
        if why:
            return None, why
    for path in list(files) + list(build_files):
        try:
            st = os.lstat(path)
        except OSError as e:
            return None, f"{path}: {e.strerror}"
        if stat.S_ISLNK(st.st_mode):
            return None, f"{path} is a symlink"
        if not stat.S_ISREG(st.st_mode):
            return None, f"{path} is not a regular file"
        why = writable_by_others(file_facts(path) or {}, docker_members)
        if why:
            return None, f"{path} is {why}"
        why = walk(os.path.dirname(os.path.abspath(path)))
        if why:
            return None, why
        uids.add(st.st_uid)
    if not uids:
        return None, "no compose file"
    pws = []
    for uid in sorted(uids):
        try:
            pws.append(pwd.getpwuid(uid))
        except KeyError:
            return None, f"the compose files belong to uid {uid}, which has no account"
    users = [p for p in pws if p.pw_uid != 0]
    if not users:
        return pws[0], ""
    if len(users) > 1:
        return None, "the compose files belong to several users: " + ", ".join(p.pw_name for p in users)
    pw = users[0]
    if pw.pw_name in docker_members or (docker_gid is not None and pw.pw_gid == docker_gid):
        return pw, ""
    return None, f"the compose files belong to {pw.pw_name}, who is not in the docker group"


def compose_includes(files) -> str:
    """Compose files that pull in other compose files (top-level include:; extends together with a file: key anywhere, conservative)
    are refused: those files would not be checked by compose_identity."""
    for f in files:
        text = read_nofollow(f, 1 << 20) or ""
        if re.search(r"^include\s*:", text, re.M):
            return f"{f} uses include:, update it by hand"
        if re.search(r"\bextends\b", text) and re.search(r"(^|[\s{,])[\"']?file[\"']?\s*:", text, re.M):
            return f"{f} uses extends with another file, update it by hand"
    return ""


class Agent:
    """What the actions may touch. `runner` is swapped out in tests; `ban` is how IPs are
    blocked (default: the nginx-proxy geo map of redwood-staging); `own` are the server's own
    addresses; as_owner (the probe): docker compose runs as the owner of the compose files."""

    def __init__(self, state: Path, proxy_conf: str = "/var/www/utils/nginxProxy/conf",
                 proxy_container: str = "proxy-nginx-proxy", protect: list[str] | None = None, runner=run_out,
                 ban=None, own: list[str] | None = None, as_owner: bool = False):
        self.state = state
        self.conf = Path(proxy_conf)
        self.proxy = proxy_container
        self.protect = list(protect or [])
        self.run = runner
        self.ban = ban if ban is not None else NginxProxyBan(proxy_conf, proxy_container, runner)
        self.own = list(own or [])
        self.as_owner = as_owner

    # probe 2.0: fn(container, service, image_id) -> None, called before pull/build; the root agent leaves it None
    pre_update = None

    # --- addresses that are never blocked: private/special, --protect, own addresses, trusted proxies
    def protected(self, net) -> str | None:
        import ipaddress
        a = net.network_address
        if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified:
            return "private or special address"
        trusted = self.ban.trusted()
        if trusted is None:
            return "the trusted proxies are unknown (nginx -T failed), so nothing can be checked"
        for raw in self.protect + self.own + list(trusted):
            try:
                other = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                continue
            if other.version == net.version and (net.subnet_of(other) or other.subnet_of(net)):
                return f"overlaps protected {raw}"
        return None

    @staticmethod
    def network(raw):
        import ipaddress
        try:
            net = ipaddress.ip_network(str(raw).strip(), strict=False)
        except ValueError:
            return None, f"{raw!r} is not an IP address"
        if net.prefixlen < (24 if net.version == 4 else 48):
            return None, "range too wide"
        return net, ""

    # --- blocklist: state in <state>/blocklist.json, published by the ban method
    def blocks(self) -> dict:
        try:
            data = json.loads((self.state / "blocklist.json").read_text())
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def save_blocks(self, blocks: dict) -> None:
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.state / ".blocklist.json.tmp"
        tmp.write_text(json.dumps(blocks, indent=1, sort_keys=True))
        os.replace(tmp, self.state / "blocklist.json")

    render = staticmethod(NginxProxyBan.render)

    def publish(self, blocks: dict) -> tuple[bool, str]:
        return self.ban.publish(blocks)

    def active(self) -> bool:
        return self.ban.active()

    def prune(self) -> tuple[bool, str] | None:
        """Drop expired blocks (every run); also publishes when the published form is missing
        (the firewall chain: always, it does not survive a reboot)."""
        blocks = self.blocks()
        t = utc_now()
        keep = {n: b for n, b in blocks.items() if not b.get("until") or b["until"] > t}
        if keep == blocks and self.ban.present():
            return None
        res = self.publish(keep)
        if res[0] and keep != blocks:
            self.save_blocks(keep)
        return res

    def status(self) -> dict:
        return {"method": self.ban.name, "file": self.ban.where, "active": self.active(),
                "entries": [{"net": n, **b} for n, b in sorted(self.blocks().items())]}

    # --- the actions; each returns (ok, detail)
    def ban_ip(self, p: dict, rid: str, req: dict) -> tuple[bool, str]:
        net, err = self.network(p.get("ip"))
        if net is None:
            return False, err
        why = self.protected(net)
        if why:
            return False, f"{net} cannot be blocked: {why}"
        hours = p.get("hours")
        if isinstance(hours, bool) or not isinstance(hours, int) or hours not in BAN_HOURS:
            return False, "bad duration"
        until = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=hours)).isoformat(timespec="seconds") \
            if hours else None
        key = str(net.network_address) if net.num_addresses == 1 else str(net)
        blocks = self.blocks()
        blocks[key] = {"until": until, "id": rid, "by": str(req.get("approved_by") or "")[:40]}
        ok, detail = self.publish(blocks)
        if not ok:
            return False, detail
        self.save_blocks(blocks)
        note = "" if self.active() else self.ban.note
        return True, f"{key} blocked on all sites until {until or 'unblocked by hand'}; {detail}.{note}"

    def unban_ip(self, p: dict, rid: str, req: dict) -> tuple[bool, str]:
        net, err = self.network(p.get("ip"))
        if net is None:
            return False, err
        key = str(net.network_address) if net.num_addresses == 1 else str(net)
        blocks = self.blocks()
        if key not in blocks:
            return True, f"{key} was not blocked, nothing to do"
        del blocks[key]
        ok, detail = self.publish(blocks)
        if not ok:
            return False, detail
        self.save_blocks(blocks)
        return True, f"{key} unblocked; {detail}"

    def _container(self, p: dict):
        name = str(p.get("container") or "")
        if not RE_CONTAINER.match(name):
            return None, None, "bad container name"
        rc, out = self.run(["docker", "inspect", "--type", "container", "--format", "{{json .Config.Labels}}", name], 30)
        if rc != 0:
            return None, None, f"no container {name}"
        try:
            labels = json.loads(out.splitlines()[-1]) or {}
        except (ValueError, IndexError):
            labels = {}
        return name, labels, ""

    def restart_container(self, p: dict, rid: str, req: dict) -> tuple[bool, str]:
        name, _, err = self._container(p)
        if not name:
            return False, err
        rc, out = self.run(["docker", "restart", "--time", "30", name], 180)
        return (True, f"{name} restarted") if rc == 0 else (False, f"docker restart failed: {out}")

    def compose_v2(self) -> bool:
        return self.run(["docker", "compose", "version"], 30)[0] == 0

    def update_container(self, p: dict, rid: str, req: dict) -> tuple[bool, str]:
        """New image for a compose service (build --pull when it is built locally, else pull),
        then recreate only that service. Containers not started by compose are refused.
        as_owner: docker compose runs as the owner of the compose files (compose_identity)."""
        if self.as_owner and not self.compose_v2():
            return False, "docker compose v2 missing, update the container by hand"
        name, labels, err = self._container(p)
        if not name:
            return False, err
        project = labels.get("com.docker.compose.project")
        service = labels.get("com.docker.compose.service")
        wd = labels.get("com.docker.compose.project.working_dir")
        files = [f for f in (labels.get("com.docker.compose.project.config_files") or "").split(",") if f]
        if not (project and service and wd and files):
            return False, f"{name} was not started by docker compose, update it by hand"
        if not all(os.path.isfile(f) for f in files) or not os.path.isdir(wd):
            return False, f"compose files of {name} are gone ({', '.join(files)})"
        user = None
        if self.as_owner:
            env = [os.path.join(wd, ".env")] if os.path.lexists(os.path.join(wd, ".env")) else []
            pw, why = compose_identity(files + env, dirs=[wd])
            if pw is None:
                return False, f"refused: {why}"
            why = compose_includes(files)
            if why:
                return False, f"refused: {why}"
            user = None if pw.pw_uid == 0 else pw.pw_name
        run = (lambda cmd, timeout, *a: self.run(cmd, timeout, *a, user=user)) if user else self.run
        base = ["docker", "compose", "-p", project, "--project-directory", wd]
        for f in files:
            base += ["-f", f]
        rc, out = run(base + ["config", "--format", "json"], 60, 1 << 22)
        try:
            cfg, _ = json.JSONDecoder().raw_decode(out[out.index("{"):]) if rc == 0 else ({}, 0)
        except ValueError:
            cfg = {}
        svc = (cfg.get("services") or {}).get(service)
        if svc is None:
            return False, f"docker compose config failed or has no service {service}: {out[-300:]}"
        built = "build" in svc
        if self.as_owner:
            env_files = svc.get("env_file") or []
            env_files = [env_files] if isinstance(env_files, (str, dict)) else env_files
            env_files = [e.get("path") if isinstance(e, dict) else e for e in env_files]
            more = [os.path.join(wd, str(e)) for e in env_files if e and os.path.lexists(os.path.join(wd, str(e)))]
            build_files, dirs = [], [wd]
            if built:
                b = svc["build"] if isinstance(svc["build"], dict) else {"context": svc["build"]}
                raw_ctx = str(b.get("context") or ".")
                if not re.match(r"^([a-z]+://|git@)", raw_ctx):      # a remote context is not on this disk
                    ctx = os.path.join(wd, raw_ctx)
                    dirs.append(ctx)
                    if not b.get("dockerfile_inline"):
                        build_files = [os.path.join(ctx, str(b.get("dockerfile") or "Dockerfile"))]
            pw2, why = compose_identity(files + env + more, build_files, dirs)
            if pw2 is None:
                return False, f"refused: {why}"
            if (None if pw2.pw_uid == 0 else pw2.pw_name) != user:
                return False, f"refused: the Dockerfile or env files belong to {pw2.pw_name}, " \
                              f"the compose files to {user or 'root'}"
        note = ""
        if self.pre_update is not None:       # never set in the root agent (sentinel-audit)
            rc, iid = self.run(["docker", "inspect", "--type", "container", "--format", "{{.Image}}", name], 30)
            try:
                self.pre_update(name, service, iid.strip() if rc == 0 else "")
            except Exception as e:  # noqa: BLE001 - a failed rollback record never stops the update
                note = f" (rollback record failed: {str(e)[:200]})"
        rc, out = run(base + (["build", "--pull", service] if built else ["pull", service]), 1800)
        if rc != 0:
            return False, f"{'build' if built else 'pull'} failed: {out}"
        rc, out = run(base + ["up", "-d", "--no-deps", service], 600)
        if rc != 0:
            return False, f"recreate failed: {out}"
        return True, f"{name}: {'rebuilt with --pull' if built else 'new image pulled'}, recreated ({project}/{service})" \
            + (f" as {user}" if user else "") + note


ACTIONS = ("ban_ip", "unban_ip", "restart_container", "update_container")


def file_facts(path: str) -> dict | None:
    """Owner, group, mode and the group's members of a file (lstat: a symlink is not followed)."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    try:
        owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        owner = str(st.st_uid)
    try:
        g = grp.getgrgid(st.st_gid)
        group = g.gr_name
        members = sorted(set(g.gr_mem) | {p.pw_name for p in pwd.getpwall() if p.pw_gid == st.st_gid})
    except KeyError:
        group, members = str(st.st_gid), None
    mode = stat.S_IMODE(st.st_mode)
    return {"path": path, "owner": owner, "group": group, "mode": f"{mode:04o}",
            "world_writable": bool(mode & 0o002), "group_members": members}


def writable_by_others(entry: dict, docker_members=()) -> str:
    """Why a file (compose file, Dockerfile) can be changed by someone who is not already root-equivalent,
    or "" when it cannot. The same rule as sentinel/hostaudit.py writable_by_others (the dashboard check):
    world-writable, or group-writable by a group with members outside root and the docker group
    (whose members are root anyway). A group-writable file with unknown members counts as writable."""
    try:
        mode = int(str(entry.get("mode") or "0"), 8)
    except ValueError:
        return ""
    if mode & 0o002 or entry.get("world_writable"):
        return "world-writable"
    group = entry.get("group") or ""
    if not mode & 0o020 or group in ("root", "docker"):
        return ""
    members = entry.get("group_members")
    if members is None:
        return f"writable by group {group or '?'}"
    others = sorted(set(members) - {"root"} - set(docker_members))
    return f"writable by group {group} ({', '.join(others)})" if others else ""
# <<< probe-shared


def apply_requests(out: Path, owner: tuple[int, int] | None, state: Path, agent: Agent | None = None) -> int:
    """Requests from the web UI: <out>/requests/<id>.json -> <out>/results/<id>.json.

    The requests dir is written by the app user, so a request is only data: one known
    action with strict parameters. Key requests can only take keys away, never add one."""
    agent = agent or Agent(state)
    reqdir = out / "requests"
    if not reqdir.is_dir() or reqdir.is_symlink():
        return 0
    done = 0
    for name in sorted(os.listdir(reqdir))[:50]:
        if not name.endswith(".json"):
            continue
        rid = name[:-5]
        text = read_nofollow(str(reqdir / name), 8192)
        try:
            req = json.loads(text or "")
        except ValueError:
            req = {}
        res = {"id": rid, "done_at": utc_now(), "ok": False}
        action = req.get("action") if isinstance(req, dict) else None
        params = req.get("params") if isinstance(req, dict) else None
        if not RE_REQ_ID.match(rid) or not isinstance(req, dict):
            res["detail"] = "bad request"
        elif action == "remove_key":
            if not RE_FP.match(str(req.get("fingerprint") or "")) \
                    or not RE_USER.match(str(req.get("user") or "")):
                res["detail"] = "bad user or fingerprint"
            else:
                res.update(user=req["user"], fingerprint=req["fingerprint"])
                try:
                    res["ok"], res["detail"] = remove_key(req["user"], req["fingerprint"], state / "key-backups")
                except OSError as e:
                    res["detail"] = f"error: {e}"
        elif action in ACTIONS and isinstance(params, dict):
            res["action"] = action
            try:
                res["ok"], res["detail"] = getattr(agent, action)(params, rid, req)
            except OSError as e:
                res["detail"] = f"error: {e}"
        else:
            res["detail"] = f"unknown action {action!r}"
        print(f"request {rid} ({action}): {'done' if res['ok'] else 'refused'}: {res['detail']}")
        resdir = out / "results"
        if RE_REQ_ID.match(rid) and not resdir.is_symlink():
            if not resdir.exists():
                resdir.mkdir(mode=0o750)
                if owner and os.geteuid() == 0:
                    os.chown(resdir, *owner)
            write_atomic(resdir, f"{rid}.json", res, owner)
        try:
            os.unlink(reqdir / name)
        except OSError:
            pass
        done += 1
    return done


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", required=True, help="directory for audit.json (inside the app data dir)")
    ap.add_argument("--owner", help="uid:gid for the written file, e.g. 1000:1000")
    ap.add_argument("--certs", nargs="*", default=["/var/www/utils/nginxProxy/certs"])
    ap.add_argument("--lynis", default="/opt/lynis", help="Lynis checkout/binary (skipped when missing)")
    ap.add_argument("--state", default="/var/lib/sentinel-audit", help="root-only work dir (Lynis report)")
    ap.add_argument("--days", type=int, default=90, help="how far back to read the sshd journal")
    ap.add_argument("--proxy-conf", default="/var/www/utils/nginxProxy/conf", help="nginx-proxy conf.d on the host")
    ap.add_argument("--proxy-container", default="proxy-nginx-proxy")
    ap.add_argument("--protect", default="",
                    help="comma separated IPs/ranges that are never blocked (e.g. your office VPN, the server itself)")
    a = ap.parse_args()
    owner = tuple(int(x) for x in a.owner.split(":")) if a.owner else None
    out = Path(a.out)
    if out.is_symlink():
        print(f"{out} is a symlink, refusing", file=sys.stderr)
        return 1
    blocklist = None
    if os.geteuid() == 0:
        agent = Agent(Path(a.state), a.proxy_conf, a.proxy_container, [x for x in a.protect.split(",") if x])
        apply_requests(out, owner, Path(a.state), agent)
        if (res := agent.prune()) is not None:
            print(f"blocklist refreshed: {res[1]}")
        blocklist = agent.status()
    t0 = time.time()
    us = users()
    data = {"schema": SCHEMA, "collected_at": utc_now(), "hostname": socket.gethostname(),
            "as_root": os.geteuid() == 0, "users": us, "ssh_keys": ssh_keys(us), "sudo": sudoers(),
            "sshd": sshd_config(), "logins": logins(a.days), "fail2ban": fail2ban(),
            "listeners": listeners(), "ephemeral": ephemeral_range(), "firewall": firewall(), "updates": updates(),
            "certs": certs(a.certs),
            "lynis": lynis(a.lynis, Path(a.state)) if os.geteuid() == 0 else None, "blocklist": blocklist}
    data["seconds"] = round(time.time() - t0, 1)
    path = write_atomic(out, "audit.json", data, owner)
    print(f"audit written: {path} ({len(data['ssh_keys'])} keys, {len(data['listeners'])} listeners, "
          f"{data['updates']['security']} security updates, {data['seconds']}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
