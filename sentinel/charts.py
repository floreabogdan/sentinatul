"""Pre-computed SVG geometry for the charts (the CSP allows no inline style or script, so templates only draw
the numbers computed here): risk trend, bars, priority donut, sparkline, stacked priority area."""
import math


def trend_chart(points: list[dict], w: int = 640, h: int = 170) -> dict | None:
    """Pre-computed SVG geometry for the risk trend (no inline styles or scripts allowed)."""
    if len(points) < 2:
        return None
    pad_l, pad_r, pad_t, pad_b = 40, 10, 12, 24
    top = max(max(p["score"] for p in points), 1)
    step = 10 ** max(len(str(int(top))) - 1, 0)
    top = ((top // step) + 1) * step
    xs = [pad_l + i * (w - pad_l - pad_r) / (len(points) - 1) for i in range(len(points))]

    def y(v):
        return pad_t + (1 - v / top) * (h - pad_t - pad_b)

    line = " ".join(f"{x:.1f},{y(p['score']):.1f}" for x, p in zip(xs, points))
    urgent = " ".join(f"{x:.1f},{y((p['counts'][1] * 10 + p['counts'][2] * 3)):.1f}" for x, p in zip(xs, points))
    area = f"M{xs[0]:.1f},{h - pad_b} L" + line.replace(" ", " L") + f" L{xs[-1]:.1f},{h - pad_b} Z"
    grid = [{"y": round(y(top * f), 1), "label": f"{int(top * f):,}"} for f in (0, .5, 1)]
    n = len(points)
    ticks = [{"x": round(xs[i], 1), "label": points[i]["ts"][5:10]} for i in sorted({0, n // 2, n - 1})]
    last = {"x": round(xs[-1], 1), "y": round(y(points[-1]["score"]), 1)}
    return {"w": w, "h": h, "line": line, "urgent": urgent, "area": area, "grid": grid, "ticks": ticks,
            "last": last, "x0": pad_l, "x1": w - pad_r}


def bars(values: list[int], w: int = 640, h: int = 120, gap: int = 3) -> list[dict]:
    """One rect per value, scaled to the largest; a non-zero value is at least 2 px high."""
    top = max(values or [0]) or 1
    bw = (w - gap * (len(values) - 1)) / max(len(values), 1)
    return [{"x": round(i * (bw + gap), 1), "w": round(bw, 1), "h": round(max(v / top * (h - 4), 2 if v else 0), 1),
             "y": round(h - max(v / top * (h - 4), 2 if v else 0), 1), "v": v} for i, v in enumerate(values)]


def donut(counts: dict[int, int], r: int = 28) -> dict:
    """Ring segments per priority (P1 first, empty priorities skipped) as stroke-dasharray / -dashoffset on a
    circle of radius r: {"c": circumference, "segs": [{"p", "n", "dash", "offset"}], "total"}."""
    c = round(2 * math.pi * r, 3)
    total = sum(counts.get(p, 0) for p in (1, 2, 3, 4))
    segs, done = [], 0.0
    if total:
        for p in (1, 2, 3, 4):
            n = counts.get(p, 0)
            if n:
                dash = round(n / total * c, 3)
                segs.append({"p": p, "n": n, "dash": dash, "gap": round(c - dash, 3), "offset": round(-done, 3)})
                done += dash
    return {"c": c, "segs": segs, "total": total}


def sparkline(values: list[int], w: int = 120, h: int = 28) -> dict | None:
    """A polyline of the values (one value: a flat line); None without values."""
    if not values:
        return None
    if len(values) == 1:
        values = values * 2
    top = max(values) or 1
    pad = 2
    xs = [i * w / (len(values) - 1) for i in range(len(values))]
    pts = " ".join(f"{x:.1f},{pad + (1 - v / top) * (h - 2 * pad):.1f}" for x, v in zip(xs, values))
    return {"w": w, "h": h, "points": pts, "last": values[-1], "max": max(values)}


def stacked_area(days: list[dict], w: int = 640, h: int = 150) -> dict | None:
    """Stacked bands per day ({"ts", "counts": {1..4}}): P3+P4 at the bottom, then P2, then P1 on top, as polygon
    points. None with fewer than two days."""
    if len(days) < 2:
        return None
    pad_l, pad_r, pad_t, pad_b = 40, 10, 10, 22
    layers = [("P3+P4", "low", lambda c: c.get(3, 0) + c.get(4, 0)),
              ("P2", "p2", lambda c: c.get(2, 0)),
              ("P1", "p1", lambda c: c.get(1, 0))]
    stacks = []                                 # cumulative height per layer per day
    acc = [0] * len(days)
    for _, _, f in layers:
        acc = [a + f(d["counts"]) for a, d in zip(acc, days)]
        stacks.append(acc)
    top = max(max(acc), 1)
    step = 10 ** max(len(str(int(top))) - 1, 0)
    top = ((top // step) + 1) * step
    xs = [pad_l + i * (w - pad_l - pad_r) / (len(days) - 1) for i in range(len(days))]

    def y(v):
        return pad_t + (1 - v / top) * (h - pad_t - pad_b)

    bands, below = [], [0] * len(days)
    for (name, cls, _), cum in zip(layers, stacks):
        upper = " ".join(f"{x:.1f},{y(v):.1f}" for x, v in zip(xs, cum))
        lower = " ".join(f"{x:.1f},{y(v):.1f}" for x, v in reversed(list(zip(xs, below))))
        bands.append({"name": name, "cls": cls, "top": upper, "poly": f"{upper} {lower}",
                      "last": cum[-1] - below[-1]})
        below = cum
    grid = [{"y": round(y(top * f), 1), "label": f"{int(top * f):,}"} for f in (0, .5, 1)]
    n = len(days)
    ticks = [{"x": round(xs[i], 1), "label": days[i]["ts"][5:10]} for i in sorted({0, n // 2, n - 1})]
    return {"w": w, "h": h, "bands": bands, "grid": grid, "ticks": ticks, "x0": pad_l, "x1": w - pad_r}
