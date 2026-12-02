"""The live poll (probe 2.0, plan 04): poll_main runs the 1.x poll once, then poll_end runs the steps
(reads, beat, outbox, dict) that are registered, each in its own try. Paused: nothing; decommission: only the
ON_DECOMMISSION cleanups; a poll Sentinel did not answer with 200: only the outbox. Plan 05: while Sentinel
answers with X-Probe-Again (someone watches, a read waits) a root probe polls again after that many seconds,
for at most POLL_WINDOW seconds per process; poll_answer keeps the header and the `reads` of the answer."""
from __future__ import annotations

import time

from . import kit, legacy

CURRENT = {"cfg": None, "state": None}
CONFIG = {"path": None}           # the --config of this poll; the collect a read asks for uses it
ON_DECOMMISSION: list = []
STEPS: dict = {}
STEP_ORDER = ("reads", "beat", "outbox", "dict")


def register_step(name: str, fn) -> None:
    if name not in STEP_ORDER:
        raise ValueError("unknown poll step: %r" % (name,))
    STEPS[name] = fn


def poll_end(result: dict) -> None:
    result = result if isinstance(result, dict) else {}
    cfg, state = CURRENT["cfg"] or {}, CURRENT["state"] or legacy.STATE
    if result.get("paused"):
        return
    if result.get("decommission"):
        for fn in list(ON_DECOMMISSION):
            try:
                fn(state)
            except Exception as e:  # noqa: BLE001 - every cleanup runs
                legacy.log(f"poll: decommission cleanup: {e}")
        return
    names = STEP_ORDER if result.get("status") == 200 else ("outbox",)
    for name in names:
        fn = STEPS.get(name)
        if fn is None:
            continue
        try:
            fn(cfg, state, result)
        except Exception as e:  # noqa: BLE001 - a step never stops the others
            legacy.log(f"poll: step {name}: {e}")


POLL_WINDOW = 540                 # one process repeats the poll for at most 540 s (design §6.1, ruling P5)
AGAIN_MIN, AGAIN_MAX = 2, 30
MAX_READS = 10
_sleep = time.sleep               # tests replace these two
_clock = time.monotonic


def parse_again(value) -> int | None:
    """X-Probe-Again: seconds 2..30 as plain digits, else None."""
    if not isinstance(value, str) or not value.isdigit() or len(value) > 3:
        return None
    n = int(value)
    return n if AGAIN_MIN <= n <= AGAIN_MAX else None


def parse_dict_version(value):
    """X-Probe-Dict: the dictionary version Sentinel has, 1-12 plain digits, else None (plan 09)."""
    if not isinstance(value, str) or not value.isascii() or not value.isdigit() or not 1 <= len(value) <= 12:
        return None
    return value


def poll_answer(data: dict, headers: dict, last: dict) -> None:
    """legacy.poll's hook after the answer is parsed: X-Probe-Again and the reads of the answer."""
    last["again"] = parse_again((headers or {}).get("x-probe-again"))
    got = data.get("reads") if isinstance(data, dict) else None
    if got is None:
        last["reads"] = []
    elif isinstance(got, list) and len(got) <= MAX_READS:
        last["reads"] = got
    else:
        last["reads"] = []
        legacy.log("poll: reads dropped, expected a list of at most %d" % MAX_READS)
    last["dict"] = parse_dict_version((headers or {}).get("x-probe-dict"))    # plan 09 (dictsync)


def poll_round(args) -> int:
    path = getattr(args, "config", None)
    cfg = legacy.load_mode_config(path) if path else (CURRENT["cfg"] or {})
    CURRENT.update(cfg=cfg, state=legacy.STATE if path else (CURRENT["state"] or legacy.STATE))
    rc = legacy.poll(cfg, CURRENT["state"], cfg_path=path)
    poll_end(dict(legacy.LAST_POLL))
    return rc


def poll_main(args) -> int:
    """Poll, then poll again after X-Probe-Again seconds while Sentinel asks for it (root probe only); then
    the collect a read asked for, once (plan 05 Task 14)."""
    CONFIG["path"] = getattr(args, "config", None)
    start = _clock()
    while True:
        rc = poll_round(args)
        r = legacy.LAST_POLL
        again = r.get("again")
        if (r.get("status") != 200 or r.get("paused") or r.get("decommission") or again is None
                or kit.probe_mode(legacy) != "root" or _clock() - start + again >= POLL_WINDOW):
            break
        _sleep(again)
    from . import reads
    try:
        reads.run_wanted(CURRENT["cfg"] or {}, CURRENT["state"] or legacy.STATE)
    except Exception as e:  # noqa: BLE001 - the poll exit code stays the poll's
        legacy.log(f"poll: collect: {e}")
    return rc
