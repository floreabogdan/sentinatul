"""Beat part `dockerevents` (design §6.3): the container events since the previous beat (the cursor in beat.json),
at most MAX_EVENTS (the newest kept); the first beat looks back LOOKBACK seconds."""
from __future__ import annotations

import collections
import json

from . import kit, legacy

ACTIONS = ("create", "start", "die", "oom", "kill", "destroy", "health_status")
MAX_EVENTS = 500
LOOKBACK = 300
MAX_BACK = 86400


def argv(since: int, until: int) -> tuple:
    out = ("docker", "events", "--since", str(since), "--until", str(until), "--format", "{{json .}}",
           "--filter", "type=container")
    for a in ACTIONS:
        out += ("--filter", f"event={a}")
    return out


def parse(lines: bytes, limit=MAX_EVENTS) -> tuple:
    rows: collections.deque = collections.deque(maxlen=limit)
    seen = 0
    for line in lines.decode("utf-8", "replace").splitlines():
        try:
            v = json.loads(line)
        except ValueError:
            continue
        if not isinstance(v, dict):
            continue
        t, action = v.get("time"), v.get("Action")
        if not isinstance(t, int) or isinstance(t, bool) or not isinstance(action, str):
            continue
        action = action.split(":", 1)[0].strip()
        if action not in ACTIONS:
            continue
        actor = v.get("Actor") if isinstance(v.get("Actor"), dict) else {}
        attrs = actor.get("Attributes") if isinstance(actor.get("Attributes"), dict) else {}
        name = attrs.get("name")
        if not isinstance(name, str) or not kit.RE_NAME.match(name):
            continue
        image = attrs.get("image") if isinstance(attrs.get("image"), str) else ""
        code = attrs.get("exitCode")
        exit_ = int(code) if isinstance(code, str) and code.isdigit() and len(code) <= 9 else None
        rows.append({"t": t, "action": action, "container": name, "image": image[:256], "exit": exit_})
        seen += 1
    return list(rows), seen > limit


@kit.beat_part("dockerevents", budget=10.0, commands=(("docker", "events"),))
def part_dockerevents(ctx):
    until = int(ctx.now)
    st = ctx.share.get("beat_state") if isinstance(ctx.share.get("beat_state"), dict) else {}
    cur = st.get("cursor")
    since = cur if isinstance(cur, int) and not isinstance(cur, bool) and until - MAX_BACK <= cur <= until \
        else until - LOOKBACK
    rc, out, err = kit.sh(argv(since, until), timeout=min(10, kit.left(ctx)), limit=4 << 20)
    if rc != 0:
        legacy.note("beat.dockerevents", "denied" if "permission denied" in err.lower() else "missing-tool",
                    err[:200])
        return None
    rows, cut = parse(out)
    return {"events": rows, "events_truncated": cut, "_cursor": until}
