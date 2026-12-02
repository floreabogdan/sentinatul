"""automations: a silent server holds its exposure / coverage / log / anomaly items as one bell/Today item."""
from sentinel import inbox


def item(key, rank=2, title="x"):
    return {"key": key, "rank": rank, "title": title, "url": "/", "bits": []}


def test_silent_server_folds_its_children():
    items = [item("cover:3:Silent", 2, "rs: silent"), item("exposure:3:abc", 0, "port open"),
             item("cover:3:Stale"), item("attack:3:1.2.3.4:2026-11-26", 1), item("exposure:4:def", 0),
             item("action:9", 1)]
    out = inbox.roll_up(items)
    keys = [i["key"] for i in out]
    assert "exposure:3:abc" not in keys and "cover:3:Stale" not in keys
    assert {"attack:3:1.2.3.4:2026-11-26", "exposure:4:def", "action:9"} <= set(keys)   # never folded / other
    [s] = [i for i in out if i["key"].startswith("silent:3:")]
    assert s["rank"] == 0 and len(s["held"]) == 2 and "holds 2 more items" in s["bits"]


def test_no_silent_no_change_and_new_child_new_key():
    items = [item("exposure:3:abc", 0)]
    assert inbox.roll_up(items) == items
    a = inbox.roll_up([item("cover:3:Silent"), item("exposure:3:abc")])[0]["key"]
    b = inbox.roll_up([item("cover:3:Silent"), item("exposure:3:abc"), item("log:3:z")])[0]["key"]
    assert a != b
