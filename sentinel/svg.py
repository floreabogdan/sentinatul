"""UI v2 charts as ready SVG markup, drawn on the server (the CSP allows no inline style or script, and no
external library). Colours come from CSS classes in static/v2/app.css, except the gradient stops, which SVG
only takes as attributes."""
import datetime as dt
import math
from itertools import count

from markupsafe import Markup, escape

COLORS = {"p1": "#ff4d5e", "p2": "#ff9a3c", "p3": "#f2c94c", "p4": "#5d7bb5", "ok": "#2dd4a7", "blu": "#7f9be0"}
_ids = count(1)


def _gid(prefix: str) -> str:
    return f"{prefix}{next(_ids)}"


def _grad(gid: str, color: str, top: float = .38) -> str:
    return (f'<linearGradient id="{gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="{color}"'
            f' stop-opacity="{top}"/><stop offset="1" stop-color="{color}" stop-opacity="0"/></linearGradient>')


def smooth(points: list[tuple[float, float]]) -> str:
    """Catmull-Rom spline through the points, as one cubic Bezier path."""
    if not points:
        return ""
    d = [f"M{points[0][0]:.1f} {points[0][1]:.1f}"]
    for i in range(len(points) - 1):
        p0 = points[i - 1] if i else points[i]
        p1, p2 = points[i], points[i + 1]
        p3 = points[i + 2] if i + 2 < len(points) else p2
        c1 = (p1[0] + (p2[0] - p0[0]) / 6, p1[1] + (p2[1] - p0[1]) / 6)
        c2 = (p2[0] - (p3[0] - p1[0]) / 6, p2[1] - (p3[1] - p1[1]) / 6)
        d.append(f"C{c1[0]:.1f} {c1[1]:.1f} {c2[0]:.1f} {c2[1]:.1f} {p2[0]:.1f} {p2[1]:.1f}")
    return " ".join(d)


def nice_top(v: float) -> float:
    """A round number a bit above v (axis maximum)."""
    if v <= 0:
        return 1
    step = 10 ** math.floor(math.log10(v))
    for m in (1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10):
        if m * step >= v * 1.08:
            return m * step
    return 10 * step


def _counts(c, p: int) -> int:
    """c[p] for a dict {1: n, …} or a list [P1, P2, …]."""
    if isinstance(c, dict):
        return int(c.get(p) or c.get(str(p)) or 0)
    return int(c[p - 1]) if len(c) >= p else 0


def donut(c, label: str = "OPEN CVEs", prios=(1, 2, 3), total: int | None = None) -> Markup:
    """Priority ring; P4 is left out by default so P1–P3 stay readable. The centre shows every open CVE."""
    vals = [_counts(c, p) for p in prios]
    ring = sum(vals) or 1
    shown = total if total is not None else sum(_counts(c, p) for p in (1, 2, 3, 4))
    out = ['<svg class="donut" viewBox="0 0 42 42" aria-hidden="true">'
           '<circle class="track" cx="21" cy="21" r="15.9155" fill="none" stroke-width="4"/>']
    off = 25.0
    for p, v in zip(prios, vals):
        seg = 100.0 * v / ring
        if seg:
            out.append(f'<circle class="seg p{p}" cx="21" cy="21" r="15.9155" fill="none" stroke-width="4"'
                       f' stroke-dasharray="{seg:.2f} {100 - seg:.2f}" stroke-dashoffset="{off:.2f}"/>')
        off -= seg
    long = ' class="long"' if shown >= 10000 else ""        # 12,345 does not fit the ring at the full size
    out.append(f'<text{long} x="21" y="22.5">{shown:,}</text><text class="lbl" x="21" y="27.5">{escape(label)}</text></svg>')
    return Markup("".join(out))


def riskbar(c, top: float | None = None) -> Markup:
    """Risk weight of P1/P2/P3 (10/3/0.5) as one bar; `top` scales several bars against the biggest one."""
    w = [_counts(c, 1) * 10, _counts(c, 2) * 3, _counts(c, 3) * 0.5]
    scale = 100.0 / (top or sum(w) or 1)
    out, x = ['<svg class="bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">'
              '<rect class="track" width="100" height="6"/>'], 0.0
    for v, cls in zip(w, ("f-p1", "f-p2", "f-p3")):
        ww = max(0.0, min(v * scale, 100 - x))
        if ww:
            out.append(f'<rect class="{cls}" x="{x:.2f}" width="{ww:.2f}" height="6"/>')
        x += ww
    out.append('</svg>')
    return Markup("".join(out))


def spark(values: list[float], cls: str = "p1") -> Markup:
    """A soft sparkline with a gradient area; empty when there is nothing to draw."""
    if len(values) < 2:
        return Markup("")
    w, h = 240, 38
    if max(values) == min(values):                 # nothing changed: one thin line, no filled band under it
        y = h / 2 if values[0] else h - 3
        return Markup(f'<svg class="spark flat" viewBox="0 0 {w} {h}" preserveAspectRatio="none" aria-hidden="true">'
                      f'<path class="ln {cls}" d="M0 {y:g} L{w} {y:g}"/></svg>')
    top_v = max(values) * 1.15 or 1
    pts = [(w * i / (len(values) - 1), 3 + (h - 6) * (1 - v / top_v)) for i, v in enumerate(values)]
    line, gid, color = smooth(pts), _gid("sg"), COLORS.get(cls, COLORS["p1"])
    return Markup(f'<svg class="spark" viewBox="0 0 {w} {h}" preserveAspectRatio="none" aria-hidden="true"><defs>'
                  f'{_grad(gid, color, .35)}</defs><path d="{line} L{w} {h} L0 {h} Z" fill="url(#{gid})"/>'
                  f'<path class="ln {cls}" d="{line}"/></svg>')


def _day(ts: str) -> str:
    try:
        d = dt.date.fromisoformat(ts[:10])
    except (TypeError, ValueError):
        return ts or ""
    return f"{d.day} {d:%b}"


def lines(series: list[dict], labels: list[str], aria: str, w: int = 1000, h: int = 260,
          marker: tuple[int, str] | None = None, fmt=lambda v: f"{int(v):,}") -> Markup:
    """Smooth glowing lines with gradient areas. series = [{"values": [...], "cls": "p1", "name": "P1"}];
    labels = one x label per point (only 4–5 are printed); marker = (index, text) draws a dashed note."""
    n = len(labels)
    if n < 2:
        return Markup("")
    left, right, top, bottom = 48, 78, 16, 30
    top_v = nice_top(max(max(s["values"]) for s in series))
    xs = [left + (w - left - right) * i / (n - 1) for i in range(n)]

    def y(v):
        return top + (h - top - bottom) * (1 - v / top_v)

    base = h - bottom
    out = [f'<svg class="chart" viewBox="0 0 {w} {h}" role="img" aria-label="{escape(aria)}"><defs>']
    ids = []
    for s in series:
        ids.append(_gid("lg"))
        out.append(_grad(ids[-1], COLORS.get(s["cls"], COLORS["p1"]), .4 if s["cls"] == "p1" else .26))
    out.append('</defs>')
    for f in (0, .25, .5, .75, 1):
        out.append(f'<line class="grid-l" x1="{left}" x2="{w - right}" y1="{y(top_v * f):.1f}" y2="{y(top_v * f):.1f}"/>'
                   f'<text class="ax" x="{left - 10}" y="{y(top_v * f) + 3.5:.1f}" text-anchor="end">{fmt(top_v * f)}</text>')
    for i in sorted({0, n // 4, n // 2, 3 * n // 4, n - 1}):
        out.append(f'<text class="ax" x="{xs[i]:.1f}" y="{h - 8}" text-anchor="middle">{escape(labels[i])}</text>')
    if marker and 0 <= marker[0] < n:
        mx = xs[marker[0]]
        anchor = "end" if mx > w * .6 else "start"
        tx = mx - 8 if anchor == "end" else mx + 8
        out.append(f'<line class="now" x1="{mx:.1f}" x2="{mx:.1f}" y1="{top}" y2="{base}"/>'
                   f'<text class="mark-t" x="{tx:.1f}" y="{top + 10}" text-anchor="{anchor}">{escape(marker[1])}</text>')
    for s, gid in zip(series, ids):
        pts = [(xs[i], y(v)) for i, v in enumerate(s["values"])]
        line = smooth(pts)
        out.append(f'<path d="{line} L{xs[-1]:.1f} {base} L{xs[0]:.1f} {base} Z" fill="url(#{gid})"/>')
        out.append(f'<path class="ln {s["cls"]}" d="{line}"/>')
        out.append(f'<circle class="end {s["cls"]}" cx="{pts[-1][0]:.1f}" cy="{pts[-1][1]:.1f}" r="5"/>')
        name = f'{s["name"]} · ' if s.get("name") else ""
        out.append(f'<text class="mark-t" x="{pts[-1][0] + 10:.1f}" y="{pts[-1][1] + 4:.1f}">{escape(name)}{fmt(s["values"][-1])}</text>')
    # hover: one invisible column per point; hovering it shows a guide line, a dot on every line and a box
    # with the day and each value (pure CSS, see .chart .hv)
    slot = xs[1] - xs[0]
    tw, th = 150, 30 + 19 * len(series)
    for i in range(n):
        x = xs[i]
        tx = x + 12 if x + 12 + tw < w - 4 else x - 12 - tw
        g = [f'<g class="hv"><rect class="hv-hit" x="{x - slot / 2:.1f}" y="{top}" width="{slot:.1f}" height="{base - top}"/>',
             f'<line class="hv-l" x1="{x:.1f}" x2="{x:.1f}" y1="{top}" y2="{base}"/>']
        for s in series:
            g.append(f'<circle class="hv-d {s["cls"]}" cx="{x:.1f}" cy="{y(s["values"][i]):.1f}" r="4.5"/>')
        g.append(f'<g class="hv-tip"><rect x="{tx:.1f}" y="{top + 4}" width="{tw}" height="{th}" rx="9"/>'
                 f'<text class="hv-t" x="{tx + 12:.1f}" y="{top + 23}">{escape(labels[i])}</text>')
        for k, s in enumerate(series):
            ty = top + 23 + 19 * (k + 1)
            g.append(f'<circle class="hv-k {s["cls"]}" cx="{tx + 16:.1f}" cy="{ty - 4:.1f}" r="3.5"/>'
                     f'<text class="hv-n" x="{tx + 26:.1f}" y="{ty:.1f}">{escape(s.get("name") or "value")}</text>'
                     f'<text class="hv-v" x="{tx + tw - 12:.1f}" y="{ty:.1f}" text-anchor="end">{fmt(s["values"][i])}</text>')
        g.append('</g></g>')
        out.append("".join(g))
    out.append('</svg>')
    return Markup("".join(out))


def score_trend(points: list[dict], w: int = 460, h: int = 200) -> Markup:
    """Overview: risk score per scan (points from insights.trend: ts, score, counts)."""
    if len(points) < 2:
        return Markup("")
    return lines([{"values": [p["score"] for p in points], "cls": "p1"}],
                 [_day(p["ts"]) for p in points], "Risk score per scan", w=w, h=h)


def bars(values: list[int], labels: list[str], aria: str, hot=(), links=None) -> Markup:
    """Rounded gradient bars (alerts per day); indexes in `hot` are drawn red."""
    if not values:
        return Markup("")
    w, h, left, bottom, top = 640, 170, 30, 24, 10
    top_v = max(2, math.ceil(max(values) / 2) * 2)
    char = 6.4                                   # width of one axis character (10.5px mono)
    left = max(left, round(12 + char * len(str(top_v))))     # room for the widest y label: 2526 is not cut to 526
    slot = (w - left) / len(values)
    bw = min(34, slot * 0.55)
    g1, g2 = _gid("gb"), _gid("gbh")
    out = [f'<svg class="chart" viewBox="0 0 {w} {h}" role="img" aria-label="{escape(aria)}"><defs>'
           f'<linearGradient id="{g1}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#7f9be0"/>'
           f'<stop offset="1" stop-color="#3b4f86" stop-opacity=".35"/></linearGradient>'
           f'<linearGradient id="{g2}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ff5a5b"/>'
           f'<stop offset="1" stop-color="#a8232b" stop-opacity=".4"/></linearGradient></defs>']
    for frac in (0, 0.5, 1):
        yy = top + (h - top - bottom) * (1 - frac)
        out.append(f'<line class="grid-l" x1="{left}" x2="{w}" y1="{yy:.1f}" y2="{yy:.1f}"/>'
                   f'<text class="ax" x="{left - 8}" y="{yy + 3.5:.1f}" text-anchor="end">{int(top_v * frac)}</text>')
    # x labels: every `step` bars, counted from the last one, so two labels never overlap
    lw = char * max(len(str(x)) for x in labels)
    step = max(1, math.ceil((lw + 12 + max(0, (lw - slot) / 2)) / slot))     # the last label is pulled in from the edge
    last = len(values) - 1
    for i, v in enumerate(values):
        bh = (h - top - bottom) * v / top_v
        x = left + slot * i + (slot - bw) / 2
        rect = (f'<rect x="{x:.1f}" y="{h - bottom - max(bh, 2):.1f}" width="{bw:.1f}" height="{max(bh, 2):.1f}"'
                f' rx="5" fill="url(#{g2 if i in hot else g1})"><title>{escape(labels[i])}: {v}</title></rect>')
        if links and i < len(links) and links[i]:
            rect = f'<a href="{escape(links[i])}" aria-label="{escape(labels[i])}: {v}">{rect}</a>'
        out.append(rect)
        if (last - i) % step == 0:
            cx, half = x + bw / 2, char * len(str(labels[i])) / 2
            anchor, cx = ("end", w) if cx + half > w else ("start", 0) if cx - half < 0 else ("middle", cx)
            out.append(f'<text class="ax" x="{cx:.1f}" y="{h - 7}" text-anchor="{anchor}">{escape(labels[i])}</text>')
    out.append('</svg>')
    return Markup("".join(out))


def meter(pct: float, cls: str = "") -> Markup:
    """Thin horizontal meter 0..100; the number is written next to it in HTML."""
    pct = max(0.0, min(100.0, float(pct)))
    return Markup(f'<svg class="fx-meter {cls}" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">'
                  f'<rect class="track" width="100" height="6"/><rect class="fill" width="{pct:.1f}" height="6"/></svg>')


def burn(values: list[float], mark: int | None = None) -> Markup:
    """Step-down chart: the risk left after each fix of the plan, in order. values = [now, after fix 1, ...]."""
    if not values or not values[0]:
        return Markup("")
    w, h, top, bot = 600.0, 120.0, 6.0, 4.0
    step = w / len(values)
    vmax = float(values[0])

    def y(v: float) -> float:
        return top + (1 - v / vmax) * (h - top - bot)

    d = [f"M0,{y(values[0]):.1f}"]
    for i, v in enumerate(values):
        if i:
            d.append(f"V{y(v):.1f}")
        d.append(f"H{(i + 1) * step:.1f}")
    line = " ".join(d)
    lg, ag = _gid("fxl"), _gid("fxa")
    out = [f'<svg class="fx-burn" viewBox="0 0 {w:.0f} {h:.0f}" preserveAspectRatio="none" aria-hidden="true">',
           f'<defs><linearGradient id="{lg}" x1="0" x2="1" y1="0" y2="0"><stop offset="0" stop-color="#ff4d5e"/>'
           '<stop offset=".45" stop-color="#ff9a3c"/><stop offset="1" stop-color="#2dd4a7"/></linearGradient>'
           f'<linearGradient id="{ag}" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#ff4d5e" stop-opacity=".2"/>'
           '<stop offset="1" stop-color="#2dd4a7" stop-opacity=".02"/></linearGradient></defs>']
    for frac in (0.0, 0.5):
        out.append(f'<path class="g" d="M0,{top + frac * (h - top - bot):.1f} H{w:.0f}"/>')
    out.append(f'<path class="a" fill="url(#{ag})" d="{line} V{h:.0f} H0 Z"/>')
    if mark:
        out.append(f'<path class="m" d="M{mark * step:.1f},0 V{h:.0f}"/>')
    out.append(f'<path class="l" stroke="url(#{lg})" d="{line}"/>')
    out.append("</svg>")
    return Markup("".join(out))
