# tests/test_traffic_quality.py
import datetime as dt
import json
import random

from sentinel import db, trafficquality as q
from tests.roles_fixture import as_user, make_roles_db, roles_app
from tests.test_sentinel import csrf

PAGE = "/admin/intel/quality"

def add(c, n, hot, status=200, days=1, line="GET /p"):
    at = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")
    for _ in range(n):
        c.execute("INSERT INTO traffic_samples(server_id, site, at, line, score, hot, status, feats) "
                  "VALUES(1, 'alpha.example.com', ?, ?, ?, ?, ?, '[\"tool\"]')", (at, line, 70 if hot else 10, hot, status))
    c.commit()

def test_draw_filters_and_caps(tmp_path):
    s, c = make_roles_db(tmp_path)
    add(c, 400, 0)                     # cold answered
    add(c, 50, 0, status=404)          # cold unanswered: never drawn
    add(c, 20, 1, days=9)              # outside 7 days
    add(c, 120, 1)
    d = q.draw(c, rng=random.Random(1))
    assert len(d["cold"]) == q.SAMPLE_N and len(d["hot"]) == 120
    rows = {r[0]: r for r in c.execute("SELECT id, hot, status, at FROM traffic_samples")}
    assert all(rows[i][1] == 0 and 200 <= rows[i][2] < 400 for i in d["cold"])
    assert q.current(c) == json.loads(db.kv_get(c, q.KV_DRAW))

def test_mark_only_draw_ids_and_known_values(tmp_path):
    s, c = make_roles_db(tmp_path)
    add(c, 5, 0)
    add(c, 5, 1)
    d = q.draw(c, rng=random.Random(1))
    outside = 10_000
    n = q.mark(c, d, {d["cold"][0]: "suspicious", d["hot"][0]: "fine", outside: "fine", d["hot"][1]: "evil"}, "own")
    assert n == 2
    assert c.execute("SELECT COUNT(*) FROM traffic_samples WHERE mark != ''").fetchone()[0] == 2

def test_metrics_and_gate(tmp_path):
    s, c = make_roles_db(tmp_path)
    add(c, 200, 0)
    add(c, 200, 1)
    d = q.draw(c, rng=random.Random(2))
    q.mark(c, d, {i: ("suspicious" if k < 15 else "fine") for k, i in enumerate(d["cold"][:100])}, "own")
    q.mark(c, d, {i: ("suspicious" if k < 90 else "fine") for k, i in enumerate(d["hot"][:100])}, "own")
    m = q.metrics(c, d)
    assert (m["cold_marked"], m["cold_suspicious"], m["hot_marked"], m["hot_suspicious"]) == (100, 15, 100, 90)
    assert abs(m["miss"] - 0.15) < 1e-9 and abs(m["precision"] - 0.90) < 1e-9
    db.kv_set(c, "dict_rounds", "1")
    g = q.gate(c)
    assert g["open"] is False and "1 of 2" in g["reason"]
    db.kv_set(c, "dict_rounds", "2")
    assert q.gate(c)["open"] is True                       # miss 15% >= 10%

def test_gate_needs_marks_and_closes_on_good_numbers(tmp_path):
    s, c = make_roles_db(tmp_path)
    db.kv_set(c, "dict_rounds", "3")
    add(c, 150, 0)
    add(c, 150, 1)
    d = q.draw(c, rng=random.Random(3))
    q.mark(c, d, {i: "fine" for i in d["cold"][:40]}, "own")
    g = q.gate(c)
    assert g["open"] is False and "at least 100" in g["reason"] and g["miss"] is None
    q.mark(c, d, {i: "fine" for i in d["cold"][:120]}, "own")
    q.mark(c, d, {i: "suspicious" for i in d["hot"][:120]}, "own")
    g = q.gate(c)
    assert g["open"] is False and g["miss"] == 0 and g["precision"] == 1

def test_page_owner_only_marks_audited_and_escaped(tmp_path):
    app, s, c = roles_app(tmp_path)
    add(c, 3, 1, line='GET /<script>alert(1)</script>')
    own = as_user(app, "own")
    for name in ("mm", "dd", "vv", "out"):
        assert as_user(app, name).get(PAGE).status_code == 403
    r = own.post(PAGE + "/draw", data={"csrf": csrf(own.get("/me").text)}, follow_redirects=True)
    assert r.status_code == 200 and "<script>alert" not in r.text and "&lt;script&gt;" in r.text
    assert "300 addresses" in r.text and "70%" in r.text                     # constants printed
    ids = q.current(c)["hot"]
    data = {"csrf": csrf(own.get("/me").text), f"m{ids[0]}": "suspicious", "m999999": "fine"}
    assert own.post(PAGE + "/mark", data=data, follow_redirects=False).status_code == 303
    assert c.execute("SELECT mark FROM traffic_samples WHERE id = ?", (ids[0],)).fetchone()[0] == "suspicious"
    acts = [r[0] for r in c.execute("SELECT action FROM audit ORDER BY id")]
    assert "Traffic samples drawn" in acts and "Traffic samples marked" in acts
    assert own.post(PAGE + "/mark", data={"csrf": "bad", f"m{ids[1]}": "fine"}).status_code in (400, 403)

def test_empty_state(tmp_path):
    app, s, c = roles_app(tmp_path)
    assert "No samples yet" in as_user(app, "own").get(PAGE).text
