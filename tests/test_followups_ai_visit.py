"""followups-2fa review: on_visit of a text already waiting in the queue returns its place after the move."""
import datetime as dt

from sentinel import ai, threats

from tests.test_phase45 import world  # noqa: F401 (fixture)


def test_visit_of_a_waiting_text_returns_the_new_place(world):
    s, c = world
    c.execute("UPDATE cs_alerts SET severity = 'high', created_at = ?", (threats.since_iso(0.01),))
    base = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=0.01)
    for i in range(10):         # the last low alert is a second newer: plan() queues it behind the high one
        ts = (base + dt.timedelta(seconds=1 if i == 9 else 0)).isoformat(timespec="seconds")
        c.execute("INSERT INTO cs_alerts(uuid, created_at, scenario, label, severity, ip, events_count, targets, paths)"
                  " VALUES(?, ?, 'x', 'x', 'low', ?, 1, '[]', '[]')", (f"u{i}", ts, f"45.148.11.{i}"))
    c.commit()
    ai.plan(c, s)
    assert ai.view(c, s, "threat:45.148.11.9")["queue"] > 1        # waiting, not first
    v = ai.on_visit(c, s, "threat:45.148.11.9")
    assert v["status"] == "pending" and v["queue"] == 1
