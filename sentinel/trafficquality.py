"""Traffic quality (probe 2.0, plan 09, design §12.6): the owner marks a random draw of stored traffic samples by
hand — low-score answered requests (did the score miss something?) and high-score requests (was it right?). The
miss rate and the precision decide the gate of the optional classifier task (plan 09 Task 25): it may run only
after two dictionary review rounds, with enough marks, and when the literal dictionary falls short."""
from __future__ import annotations

import datetime as dt
import json
import random

from .db import kv_get, kv_set, now as db_now

SAMPLE_N = 300              # design §12.6: 300 low-score answered + 300 high-score requests
DAYS = 7
MIN_MARKS = 100             # not in design: marks per sample before a rate is shown or the gate is judged
MISS_MAX = 0.10             # design §12.6: classifier only if miss rate >= 10% ...
PRECISION_MIN = 0.80        # ... or precision < 80%
ROUNDS_MIN = 2              # ... after two dictionary review rounds (kv dict_rounds)
MARKS = ("fine", "suspicious")
KV_DRAW = "quality:draw"        # JSON {"at", "cold": [ids], "hot": [ids]}
KV_HISTORY = "quality:history"  # JSON list, newest first, at most 10 metrics dicts with "at"
HISTORY_MAX = 10


def _json(raw, default):
    try:
        v = json.loads(raw) if raw else default
    except ValueError:
        return default
    return v if isinstance(v, type(default)) else default


def current(conn) -> dict:
    d = _json(kv_get(conn, KV_DRAW), {})
    out = {"at": str(d.get("at") or ""), "cold": [], "hot": []}
    for k in ("cold", "hot"):
        v = d.get(k)
        if isinstance(v, list):
            out[k] = [int(i) for i in v if isinstance(i, int)]
    return out


def history(conn) -> list:
    return [h for h in _json(kv_get(conn, KV_HISTORY), []) if isinstance(h, dict)]


def draw(conn, now=None, rng=None) -> dict:
    """A new random draw; the old draw's metrics (when anything was marked) go to KV_HISTORY."""
    now = now or dt.datetime.now(dt.timezone.utc)
    rng = rng or random.SystemRandom()
    old = current(conn)
    if old["cold"] or old["hot"]:
        m = metrics(conn, old)
        if m["cold_marked"] or m["hot_marked"]:
            hist = [{"at": old["at"], **m}, *history(conn)][:HISTORY_MAX]
            kv_set(conn, KV_HISTORY, json.dumps(hist))
    since = (now - dt.timedelta(days=DAYS)).isoformat(timespec="seconds")
    cold = [r[0] for r in conn.execute("SELECT id FROM traffic_samples WHERE hot = 0 AND status >= 200 AND status < 400 "
                                       "AND at >= ?", (since,))]
    hot = [r[0] for r in conn.execute("SELECT id FROM traffic_samples WHERE hot = 1 AND at >= ?", (since,))]
    d = {"at": now.isoformat(timespec="seconds"),
         "cold": sorted(rng.sample(cold, min(SAMPLE_N, len(cold)))),
         "hot": sorted(rng.sample(hot, min(SAMPLE_N, len(hot))))}
    kv_set(conn, KV_DRAW, json.dumps(d))
    conn.commit()
    return d


def mark(conn, draw: dict, picks: dict, user: str, now=None) -> int:
    """Sets mark/marked_by/marked_at on the ids of the draw; other ids and values are ignored."""
    allowed = set(draw.get("cold") or []) | set(draw.get("hot") or [])
    at = (now.isoformat(timespec="seconds") if now else db_now())
    n = 0
    for i, v in picks.items():
        if not isinstance(i, int) or i not in allowed or v not in MARKS:
            continue
        n += conn.execute("UPDATE traffic_samples SET mark = ?, marked_by = ?, marked_at = ? WHERE id = ?",
                          (v, user, at, i)).rowcount
    conn.commit()
    return n


def _count(conn, ids: list[int]) -> tuple[int, int]:
    marked = susp = 0
    for k in range(0, len(ids), 500):
        part = ids[k:k + 500]
        q = ",".join("?" * len(part))
        r = conn.execute(f"SELECT COALESCE(SUM(mark != ''), 0), COALESCE(SUM(mark = 'suspicious'), 0) "
                         f"FROM traffic_samples WHERE id IN ({q})", part).fetchone()
        marked += r[0]
        susp += r[1]
    return marked, susp


def metrics(conn, draw: dict) -> dict:
    cm, cs = _count(conn, list(draw.get("cold") or []))
    hm, hs = _count(conn, list(draw.get("hot") or []))
    return {"cold_marked": cm, "cold_suspicious": cs, "miss": cs / cm if cm >= MIN_MARKS else None,
            "hot_marked": hm, "hot_suspicious": hs, "precision": hs / hm if hm >= MIN_MARKS else None}


def gate(conn) -> dict:
    try:
        rounds = int(kv_get(conn, "dict_rounds", "0") or 0)
    except ValueError:
        rounds = 0
    m = metrics(conn, current(conn))
    miss, prec = m["miss"], m["precision"]
    out = {"open": False, "rounds": rounds, "miss": miss, "precision": prec, "reason": ""}
    if rounds < ROUNDS_MIN:
        out["reason"] = f"{rounds} of {ROUNDS_MIN} dictionary review rounds done."
    elif miss is None or prec is None:
        out["reason"] = f"Mark at least {MIN_MARKS} rows of each sample."
    elif miss >= MISS_MAX:
        out.update(open=True, reason=f"Miss rate {miss * 100:.1f}% >= {MISS_MAX * 100:.0f}%: the classifier task may run.")
    elif prec < PRECISION_MIN:
        out.update(open=True, reason=f"Precision {prec * 100:.1f}% < {PRECISION_MIN * 100:.0f}%: "
                                     f"the classifier task may run.")
    else:
        out["reason"] = (f"Miss rate {miss * 100:.1f}% and precision {prec * 100:.1f}% meet the target: "
                         f"no classifier.")
    return out


def rows(conn, ids: list[int]) -> list[dict]:
    """The draw's samples for the page, unmarked first."""
    out = []
    for k in range(0, len(ids), 500):
        part = ids[k:k + 500]
        q = ",".join("?" * len(part))
        for r in conn.execute(f"SELECT id, site, at, line, score, status, feats, mark FROM traffic_samples "
                              f"WHERE id IN ({q})", part):
            d = dict(r)
            feats = _json(d.pop("feats"), [])
            d["feats"] = [str(f)[:80] for f in feats if isinstance(f, str)][:12]
            out.append(d)
    out.sort(key=lambda d: (d["mark"] != "", d["at"], d["id"]))
    return out


def wave_rule() -> str:
    """The scrape-wave rule of sentinel/traffic.py in words, built from its constants."""
    from . import traffic
    return (f"A wave: at least {traffic.WAVE_IPS} addresses, ≥ {traffic.WAVE_NEW * 100:.0f}% new, "
            f"≥ {traffic.WAVE_SINGLE * 100:.0f}% with one or two requests, requests > {traffic.WAVE_GROWTH} × the "
            f"median of the same hour, and one template ≥ {traffic.WAVE_TPL * 100:.0f}% or one UA ≥ "
            f"{traffic.WAVE_UA * 100:.0f}% of requests.")


def waves(conn, now_hour: int, limit: int = 200) -> list[dict]:
    """wave = 1 hours of the last 30 days, fleet-wide, newest first."""
    out = []
    for r in conn.execute(
            "SELECT s.name, h.site, h.hour, h.ips, h.new_ips, h.top_tpl FROM traffic_site_hours h "
            "JOIN servers s ON s.id = h.server_id WHERE h.wave = 1 AND h.hour >= ? ORDER BY h.hour DESC, s.name, h.site "
            "LIMIT ?", (now_hour - 30 * 24, limit)):
        out.append({"server": r["name"], "site": r["site"],
                    "hour": dt.datetime.fromtimestamp(r["hour"] * 3600, dt.timezone.utc).isoformat(timespec="minutes"),
                    "ips": r["ips"], "new": round(100 * (r["new_ips"] or 0) / r["ips"]) if r["ips"] else 0,
                    "top_tpl": r["top_tpl"] or ""})
    return out
