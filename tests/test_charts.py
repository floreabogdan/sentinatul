"""charts: pre-computed SVG geometry (no inline style or script): donut, sparkline, stacked area, trend, bars."""
from sentinel import charts


def test_donut_segments_sum_to_circumference():
    d = charts.donut({1: 2, 2: 3, 3: 0, 4: 5})
    assert abs(sum(s["dash"] for s in d["segs"]) - d["c"]) < 0.01 and [s["p"] for s in d["segs"]] == [1, 2, 4]
    assert d["total"] == 10
    # segments follow each other around the ring
    assert d["segs"][0]["offset"] == 0
    assert abs(d["segs"][1]["offset"] + d["segs"][0]["dash"]) < 0.01


def test_donut_empty():
    assert charts.donut({1: 0, 2: 0, 3: 0, 4: 0}) == {"c": charts.donut({1: 1})["c"], "segs": [], "total": 0}


def test_sparkline_flat_and_single_point():
    assert charts.sparkline([]) is None
    assert charts.sparkline([5])["points"].count(",") == 2            # one point drawn as a flat line
    assert charts.sparkline([3, 3, 3])["max"] == 3
    s = charts.sparkline([0, 4, 2], w=100, h=20)
    assert s["last"] == 2 and len(s["points"].split()) == 3


def test_stacked_area_bands_never_cross():
    days = [{"ts": f"2026-11-{d:02d}", "counts": {1: d % 3, 2: 2, 3: 1, 4: 4}} for d in range(1, 31)]
    a = charts.stacked_area(days)
    assert [b["name"] for b in a["bands"]] == ["P3+P4", "P2", "P1"]
    tops = [[float(p.split(",")[1]) for p in b["top"].split()] for b in a["bands"]]
    for lower, upper in zip(tops, tops[1:]):                          # svg y grows downwards
        assert all(u <= lo + 0.01 for u, lo in zip(upper, lower))
    assert charts.stacked_area(days[:1]) is None


def test_trend_chart_and_bars_moved():
    from sentinel import web
    assert web.trend_chart is charts.trend_chart and web.bars is charts.bars
    assert charts.bars([0, 2], w=10, h=10, gap=0)[1]["h"] == 6
