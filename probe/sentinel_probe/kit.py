"""The 2.0 part contract (design §4.2): contexts, parts, the four decorators and the registry."""
from __future__ import annotations

import contextlib
import os
import pkgutil
import pwd
import re
import signal
import subprocess
import time
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from . import config2, legacy  # noqa: F401


class Refused(Exception):
    """A read or action refused locally; the message goes to Sentinel."""


@dataclass
class Ctx:
    cfg: dict
    kind: str
    mode: str
    root: bool
    state: str
    legacy: types.ModuleType
    now: float
    deadline: float
    put: Callable[[str, bytes], None]
    share: dict


@dataclass(frozen=True)
class Part:
    name: str
    group: str
    fn: Callable
    kinds: tuple
    budget: float
    after: tuple
    needs_root: bool
    reads: tuple
    commands: tuple
    config: Optional[str]
    word: str
    params: tuple


GROUPS = {"collector": "collectors", "beat": "beat", "read": "reads", "action": "actions"}
KINDS = ("audit", "inventory", "beat", "read")
RE_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
RE_META = re.compile(r"^meta/[A-Za-z0-9][A-Za-z0-9._-]{0,127}(/[A-Za-z0-9][A-Za-z0-9._-]{0,127}){0,2}$")
BUDGET_AUDIT = 300.0
BUDGET_INVENTORY = 900.0
BUDGET_BEAT = 60.0
BUDGET_READ = 60.0
BUDGET_TRIAL = 45.0
CMD_TRIAL = 5.0
ACTION_BUDGET = 900.0
BUDGETS = {"audit": BUDGET_AUDIT, "inventory": BUDGET_INVENTORY, "beat": BUDGET_BEAT, "read": BUDGET_READ}
LAST_RUN: list = []                                # rows {"name","group","status","seconds"} of the last run_collectors

_REG = {g: {} for g in GROUPS.values()}
_STACK: list = []                                  # (part, deadline, mode) of the running parts, innermost last


def registry() -> dict:
    return _REG


def _register(group: str, name: str, fn: Callable, *, kinds: tuple, budget: float, after: tuple = (),
              needs_root: bool = False, reads: tuple = (), commands: tuple = (), config: Optional[str] = None,
              word: str = "", params: tuple = ()) -> Callable:
    if not isinstance(name, str) or not RE_NAME.match(name):
        raise ValueError("bad part name: %r" % (name,))
    reg = _REG[GROUPS[group]]
    if name in reg:
        raise ValueError("part %s already registered in %s" % (name, GROUPS[group]))
    for cmd in commands:
        if not isinstance(cmd, tuple) or not cmd or not all(isinstance(a, str) for a in cmd):
            raise ValueError("part %s: commands must be tuples of str, got %r" % (name, cmd))
    reg[name] = Part(name=name, group=group, fn=fn, kinds=tuple(kinds), budget=float(budget), after=tuple(after),
                     needs_root=bool(needs_root), reads=tuple(reads), commands=tuple(commands), config=config,
                     word=word, params=tuple(params))
    return fn


def collector(name, *, kinds=("audit", "inventory"), budget=30.0, after=(), needs_root=False,
              reads=(), commands=(), config=None):
    """Decorates fn(ctx) -> None, run by run_collectors for the listed bundle kinds."""
    def deco(fn):
        return _register("collector", name, fn, kinds=kinds, budget=budget, after=after, needs_root=needs_root,
                         reads=reads, commands=commands, config=config)
    return deco


def beat_part(name, *, budget=8.0, reads=(), commands=(), config=None):
    """Decorates fn(ctx) -> dict or None, one section of the beat."""
    def deco(fn):
        return _register("beat", name, fn, kinds=("beat",), budget=budget, reads=reads, commands=commands,
                         config=config)
    return deco


def read_kind(name, *, word, budget=30.0, reads=(), commands=()):
    """Decorates fn(ctx, params) -> dict, a read Sentinel may ask for."""
    def deco(fn):
        return _register("read", name, fn, kinds=("read",), budget=budget, reads=reads, commands=commands,
                         word=word)
    return deco


def action_kind(name, *, params, commands=()):
    """Decorates fn(agent, p, rid, req) -> tuple[bool, str], an action item kind."""
    def deco(fn):
        return _register("action", name, fn, kinds=(), budget=ACTION_BUDGET, commands=commands,
                         params=tuple(sorted(params)))
    return deco


@contextlib.contextmanager
def _running(part: Part, budget: float, mode: str):
    """Records `part` as the running part: `sh` checks its commands, `left` and `sh` respect its deadline."""
    _STACK.append((part, time.monotonic() + budget, mode))
    try:
        yield
    finally:
        _STACK.pop()


def left(ctx: Ctx) -> float:
    """Seconds left for the running part (or the whole run when no part is running)."""
    end = min(ctx.deadline, _STACK[-1][1]) if _STACK else ctx.deadline
    return max(0.0, end - time.monotonic())


def run_part(ctx: Ctx, part: Part, *args):
    """Runs one part and returns its value (None when skipped or failed); re-raises Refused."""
    note, caps = ctx.legacy.note, ctx.legacy.CAPS
    if part.config and not is_on(ctx, part.config):
        note(part.name, "empty", "off in config.json")
        return None
    if part.needs_root and not ctx.root:
        note(part.name, "needs-root", "runs as root only")
        return None
    budget = min(part.budget, left(ctx))
    if budget <= 0:
        note(part.name, "partial", "no time left in this run")
        return None
    before = caps.get(part.name)
    end = time.monotonic() + budget
    try:
        with _running(part, budget, ctx.mode):
            value = part.fn(ctx, *args)
    except Refused:
        raise
    except Exception as e:  # noqa: BLE001 - a part never breaks the run
        note(part.name, "error", f"{type(e).__name__}: {e}")
        return None
    now = time.monotonic()
    if now > end or now > ctx.deadline:
        note(part.name, "partial", f"budget of {part.budget:g} s used up")
    elif caps.get(part.name) is before:
        note(part.name, "ok")
    return value


def _as_user(name: str, env: dict):
    acct = pwd.getpwnam(name)
    env["HOME"] = acct.pw_dir

    def drop():
        os.setgid(acct.pw_gid)
        os.initgroups(acct.pw_name, acct.pw_gid)
        os.setuid(acct.pw_uid)
    return drop


def sh(argv, *, timeout, limit=4 << 20, stdin=None, env=None, user=None, cwd=None) -> tuple:
    """Runs one declared command of the running part: (rc, stdout[:limit], stderr text or reason)."""
    assert _STACK, "sh() outside a running part"
    part, deadline, mode = _STACK[-1]
    cmd = tuple(argv)
    assert any(cmd[:len(c)] == c for c in part.commands), f"{part.name}: undeclared command {cmd!r}"
    t = min(timeout, deadline - time.monotonic())
    if mode != "collect":
        t = min(t, CMD_TRIAL)
    if t <= 0:
        return -1, b"", "no time left"
    env = dict(env or legacy.CMD_ENV)
    pre = None
    if user is not None:
        if os.geteuid() != 0:
            return -1, b"", f"needs root to run as {user}"
        pre = _as_user(user, env)
    try:
        proc = subprocess.Popen(list(argv), stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd,
                                start_new_session=True, preexec_fn=pre)
    except FileNotFoundError:
        return 127, b"", f"missing tool: {argv[0]}"
    try:
        out, err = proc.communicate(stdin, timeout=t)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)
        out, _ = proc.communicate()
        return -1, out[:limit], f"timeout after {t:g} s"
    rc = proc.returncode
    return rc, out[:limit], err.decode("utf-8", "replace")[:300] if rc != 0 else ""


def _ordered(parts: list) -> list:
    """Topological order by `after`, then by name; "*" in `after` = after every other part; a cycle falls back
    to name order."""
    parts = sorted(parts, key=lambda p: p.name)
    names = {p.name for p in parts}
    plain = {p.name for p in parts if "*" not in p.after}
    done: list = []
    placed: set = set()
    rest = parts
    while rest:
        later = []
        for p in rest:
            deps = {a for a in p.after if a in names and a != p.name}
            if "*" in p.after:
                deps |= plain - {p.name}
            if deps <= placed:
                done.append(p)
                placed.add(p.name)
            else:
                later.append(p)
        if len(later) == len(rest):
            done += later
            break
        rest = later
    return done


def run_collectors(ctx: Ctx) -> None:
    """Runs every collector of ctx.kind in order; fills LAST_RUN; never raises."""
    del LAST_RUN[:]
    caps = ctx.legacy.CAPS
    try:
        parts = [p for p in registry()["collectors"].values() if ctx.kind in p.kinds]
        for part in _ordered(parts):
            t = time.monotonic()
            try:
                run_part(ctx, part)
            except Exception as e:  # noqa: BLE001 - Refused from a collector is its own error
                ctx.legacy.note(part.name, "error", f"{type(e).__name__}: {e}")
            LAST_RUN.append({"name": part.name, "group": "collector",
                             "status": caps.get(part.name, {}).get("status", "error"),
                             "seconds": round(time.monotonic() - t, 2)})
    except Exception as e:  # noqa: BLE001
        ctx.legacy.note("kit", "error", f"{type(e).__name__}: {e}")
        return
    if left(ctx) <= 0:
        ctx.legacy.note("kit", "partial", "budget used up")
    else:
        ctx.legacy.note("kit", "ok")


def probe_mode(legacy) -> str:
    return "user" if legacy.USER_MODE or os.geteuid() != 0 else "root"


def _put_into(staging: Optional[Path]) -> Callable[[str, bytes], None]:
    def put(name: str, data: bytes) -> None:
        if not isinstance(name, str) or not RE_META.match(name):
            raise ValueError("bad bundle member: %r" % (name,))
        if staging is None:
            raise RuntimeError("no bundle in this run")
        path = Path(staging) / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    return put


def make_ctx(kind: str, cfg: dict, staging: Optional[Path], state, mode: str, legacy) -> Ctx:
    assert kind in KINDS, kind
    assert mode in legacy.BUNDLE_MODES, mode
    budget = BUDGETS[kind]
    if mode != "collect":
        budget = min(budget, BUDGET_TRIAL)
    return Ctx(cfg=cfg, kind=kind, mode=mode, root=probe_mode(legacy) == "root", state=str(state), legacy=legacy,
               now=time.time(), deadline=time.monotonic() + budget, put=_put_into(staging), share={})


def is_on(ctx: Ctx, key: str) -> bool:
    if key not in config2.KEYS:
        return bool(ctx.cfg.get(key, True))
    v = config2.value(ctx.cfg, key, ctx.root)
    if isinstance(v, dict):
        return v.get("enabled") is not False
    return bool(v)


def action_lookup(kind: str) -> Optional[tuple]:
    part = _REG["actions"].get(kind)
    if part is None:
        return None

    def run(agent, p, rid, req):
        with _running(part, ACTION_BUDGET, "collect"):
            return part.fn(agent, p, rid, req)
    return frozenset(part.params), run


def data(name: str) -> bytes:
    return pkgutil.get_data(__package__, "data/" + name)
