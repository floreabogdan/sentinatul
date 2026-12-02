# tests/test_ai_roles.py
import dataclasses
import httpx
from sentinel import ai
from tests.test_phase45 import llm, world  # noqa: F401


def _record(urls):
    def handler(req):
        urls.append(str(req.url))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_small_role_falls_back_to_big_url(world):
    s, _ = world
    assert s.ai_url_small == ""
    assert ai.url_for(s, "small") == s.ai_url == ai.url_for(s, "big")


def test_small_role_uses_its_own_url(world):
    s, _ = world
    s2 = dataclasses.replace(s, ai_url_small="http://llm-small:8080")
    urls = []
    ai.complete(s2, "hi", client=_record(urls), role="small")
    ai.complete(s2, "hi", client=_record(urls))
    assert urls == ["http://llm-small:8080/v1/chat/completions", f"{s.ai_url}/v1/chat/completions"]


def test_unknown_role_is_refused(world):
    s, _ = world
    import pytest
    with pytest.raises(ValueError):
        ai.url_for(s, "embed")


def test_process_one_uses_the_gen_role(world, monkeypatch):
    import re
    s, c = world
    s2 = dataclasses.replace(s, ai_url_small="http://llm-small:8080")
    monkeypatch.setattr(ai, "RE_KEY", re.compile(r".*"))
    monkeypatch.setitem(ai.GENS, "t", ai.Gen("t", "T", lambda conn, st, k: ai.Prompt("x"), role="small"))
    ai.request(c, s2, "t:1", "test", force=True)
    urls = []
    assert ai.process_one(c, s2, _record(urls)) == "t:1"
    assert urls == ["http://llm-small:8080/v1/chat/completions"]


def test_default_caps_keep_existing_prompts_identical(world):
    s, _ = world
    obj = {"a": "x" * 7000}
    assert ai._data(obj) == ai._data(obj, string_max=6000, chunk_max=16000)
    assert "at most about 250 words" in ai.system_prompt(s, "vuln:CVE-1")
    assert ai.system_prompt(s, "vuln:CVE-1") == ai.system_prompt(s, "vuln:CVE-1", words=250)


def test_data_for_uses_the_kind_caps(monkeypatch):
    monkeypatch.setitem(ai.GENS, "big1", ai.Gen("big1", "B", lambda c, s, k: None, string_max=12000, chunk_max=20000))
    long = "y" * 11000
    assert "…[cut]" not in ai.data_for("big1", {"t": long})
    assert "…[cut]" in ai.data_for("vuln", {"t": long})          # 6000 per string
    assert len(ai.data_for("big1", {"t": "z" * 30000})) < 20100


def test_words_reach_the_system_text(world):
    s, _ = world
    assert "at most about 350 words" in ai.system_prompt(s, "vuln:CVE-1", words=350)
    assert "at most about 350 words" in ai.system_prompt(s, "project:redwood-staging:alpha", words=350)


def test_pieces_split_on_paragraph_ends():
    text = "\n\n".join(["a" * 2500] * 5)
    out = ai.pieces(text, size=6000, most=5)
    assert len(out) == 3 and all(len(p) <= 6000 for p in out)
    assert ai.pieces("b" * 40000, size=6000, most=5) == ["b" * 6000] * 5   # hard cut, at most `most`
    assert ai.pieces("", size=6000) == []


def test_night_order_within_one_priority(world, monkeypatch):
    s, c = world
    for k in ("zz", "sheet", "preport"):
        monkeypatch.setitem(ai.GENS, k, ai.Gen(k, k, lambda c, s, key: None))
    for i, (key, kind) in enumerate([("zz:1", "zz"), ("sheet:a", "sheet"), ("preport:a", "preport")]):
        c.execute("INSERT INTO ai_notes(key, kind, status, prio, requested_at) VALUES(?, ?, 'pending', ?, ?)",
                  (key, kind, ai.PRIO_LOW, f"2026-11-27T01:0{i}:00Z"))
    c.execute("INSERT INTO ai_notes(key, kind, status, prio, requested_at) VALUES('vuln:CVE-1', 'vuln', 'pending', ?,"
              " '2026-11-27T01:09:00Z')", (ai.PRIO_VISIT,))
    assert ai.next_key(c, s) == "vuln:CVE-1"                       # someone waits: first, whatever the kind
    c.execute("DELETE FROM ai_notes WHERE key = 'vuln:CVE-1'")
    assert ai.next_key(c, s) == "preport:a"
    c.execute("DELETE FROM ai_notes WHERE key = 'preport:a'")
    assert ai.next_key(c, s) == "sheet:a"


import datetime as dt  # noqa: E402


def _sched(monkeypatch, **kw):
    monkeypatch.setattr(ai, "SCHEDULES", [ai.Schedule("w", "02:00", lambda c, s, at: ["vuln:CVE-1"], **kw)])


def test_weekly_schedule_runs_on_its_weekday(world, monkeypatch):
    s, c = world
    _sched(monkeypatch, weekday=0)
    assert ai.run_schedules(c, s, dt.datetime(2026, 11, 30, 1, 59, tzinfo=ai.TZ)) == 0   # Monday before 02:00
    assert ai.run_schedules(c, s, dt.datetime(2026, 11, 30, 2, 1, tzinfo=ai.TZ)) == 1
    assert ai.run_schedules(c, s, dt.datetime(2026, 12, 2, 2, 1, tzinfo=ai.TZ)) == 0    # same ISO week
    assert ai.kv_get(c, "ai:sched:w") == "2026-W49"


def test_weekly_schedule_catches_up_within_72h(world, monkeypatch):
    s, c = world
    _sched(monkeypatch, weekday=0)
    assert ai.run_schedules(c, s, dt.datetime(2026, 12, 3, 1, 0, tzinfo=ai.TZ)) == 1    # Thu 01:00 = 71 h late
    c.execute("DELETE FROM kv WHERE k = 'ai:sched:w'")
    c.execute("DELETE FROM ai_notes")
    assert ai.run_schedules(c, s, dt.datetime(2026, 12, 3, 3, 0, tzinfo=ai.TZ)) == 0    # 73 h: skipped


def test_monthly_schedule_catches_up_on_day_three(world, monkeypatch):
    s, c = world
    _sched(monkeypatch, monthly=True)
    assert ai.run_schedules(c, s, dt.datetime(2026, 12, 3, 23, 0, tzinfo=ai.TZ)) == 1   # 69 h after Dec 1 02:00
    assert ai.kv_get(c, "ai:sched:w") == "2026-12"


def test_weekday_and_monthly_together_are_refused():
    import pytest
    with pytest.raises(ValueError):
        ai.Schedule("x", "02:00", lambda c, s, at: [], monthly=True, weekday=0)


import pytest  # noqa: E402


@pytest.mark.parametrize("key,ok", [
    ("sheet:redwood-staging:alpha", True), ("sheet:redwood-staging:Alpha", False), ("sheet:alpha", False),
    ("cfgnote:redwood-staging:shop.v2", True), ("why:redwood-staging:alpha:0123456789abcdef", True),
    ("why:redwood-staging:alpha:0123456789abcde", False), ("dsplan:redwood-staging:alpha:mysql", True),
    ("dsplan:redwood-staging:alpha:mongo", False), ("preport:redwood-staging:alpha:W2026-48", True),
    ("preport:redwood-staging:alpha:W2026-54", False), ("preport:redwood-staging:alpha:M2026-11", True),
    ("preport:redwood-staging:alpha:M2026-13", False), ("sheet:redwood-staging:" + "a" * 81, False),
])
def test_new_key_grammar(key, ok):
    assert bool(ai.RE_KEY.match(key)) is ok


def test_new_kinds_use_remote_text_english_and_keep_report_history(world):
    s, _ = world
    s2 = dataclasses.replace(s, ai_lang="Romanian")
    for k in ("sheet:x1:a", "cfgnote:x1:a", "why:x1:a:0123456789abcdef", "dsplan:x1:a:mysql", "preport:x1:a:W2026-48"):
        assert "Redwood's staging server" not in ai.system_prompt(s2, k)
    assert ai.lang(s2, "preport:x1:a:W2026-48") == "English"
    assert ai.lang(s2, "sheet:x1:a") == "Romanian"          # other kinds follow SENTINEL_AI_LANG


def test_preport_history_keeps_every_version(world, monkeypatch):
    s, c = world
    key = "preport:x1:a:W2026-48"
    monkeypatch.setitem(ai.GENS, "preport", ai.Gen("preport", "P", lambda conn, st, k: ai.Prompt("x")))
    c.execute("INSERT INTO ai_notes(key, kind, status) VALUES(?, 'preport', 'pending')", (key,))
    for i in range(7):
        ai.save(c, s, key, ai.Prompt(f"p{i}"), f"text {i}")
    assert c.execute("SELECT COUNT(*) FROM ai_note_history WHERE key = ?", (key,)).fetchone()[0] == 6
