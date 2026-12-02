# tests/test_projreports_ai.py
import datetime as dt
import json
from sentinel import ai, aiproj, projreports as pr
from tests.projreports_fixture import report_db
from tests.test_phase45 import llm

KEY = "preport:redwood-staging:alpha:W2026-48"


def test_preport_queued_only_for_changed_projects(tmp_path):
    s, c = report_db(tmp_path, ai_url="http://llm:8080")
    from tests.aiproj_fixture import add_project
    add_project(c, 1, "quiet")                                   # no data at all: nothing changed
    pr.build_due(c, s, dt.datetime(2026, 11, 30, 2, 5, tzinfo=ai.TZ))
    keys = [r[0] for r in c.execute("SELECT key FROM ai_notes WHERE kind = 'preport'")]
    assert keys == [KEY]
    assert aiproj.preport_prompt(c, s, "preport:redwood-staging:quiet:W2026-48") is None


def test_preport_english_grounded_and_first_sentence(tmp_path):
    s, c = report_db(tmp_path, ai_url="http://llm:8080", ai_lang="Romanian")
    pr.build_due(c, s, dt.datetime(2026, 11, 30, 2, 5, tzinfo=ai.TZ))
    seen = []
    ai.process_one(c, s, llm(json.dumps({"text": "One critical vulnerability is new. 17 sites went down."}), seen))
    assert "English" in seen[0]["messages"][0]["content"] and "at most about 180 words" in seen[0]["messages"][0]["content"]
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    text = pr.paragraph(c, s, srv, "alpha", "W2026-48")
    assert text == "One critical vulnerability is new."
    assert pr.first_sentence("Up 2. Down 3.") == "Up 2."
