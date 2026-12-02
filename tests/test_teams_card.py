import json

from sentinel import teams

FACTS = [("Severity", "High"), ("Server", "redwood-staging"), ("Time", "2026-11-30 11:55 UTC")]


def test_card_shape():
    c = teams.card("Disk almost full", "high", FACTS, "97% used on /", "https://sentinel.example/s/x/triage/event/7")
    assert c["type"] == "AdaptiveCard" and c["version"] == "1.4"
    assert c["$schema"] == "http://adaptivecards.io/schemas/adaptive-card.json"
    title, facts, note = c["body"]
    assert title == {"type": "TextBlock", "text": "Disk almost full", "weight": "Bolder", "size": "Medium",
                     "wrap": True, "color": "Attention"}
    assert facts == {"type": "FactSet", "facts": [{"title": "Severity", "value": "High"},
                                                  {"title": "Server", "value": "redwood-staging"},
                                                  {"title": "Time", "value": "2026-11-30 11:55 UTC"}]}
    assert note == {"type": "TextBlock", "text": "97% used on /", "wrap": True, "isSubtle": True}
    assert c["actions"] == [{"type": "Action.OpenUrl", "title": "Open in Sentinel",
                             "url": "https://sentinel.example/s/x/triage/event/7"}]


def test_card_colours_and_optional_parts():
    assert teams.card("t", "critical", [], "", "")["body"][0]["color"] == "Attention"
    assert teams.card("t", "medium", [], "", "")["body"][0]["color"] == "Warning"
    assert teams.card("t", "info", [], "", "")["body"][0]["color"] == "Default"
    bare = teams.card("t", "high", [("Project", ""), ("Server", None)], None, "")
    assert len(bare["body"]) == 1 and "actions" not in bare          # empty facts, no note, no link
    assert teams.card("", "high", [], "", "")["body"][0]["text"] == "Sentinel alert"
    assert teams.card("t", "high", [], "", "https://s.example/x", button="Open the action")["actions"][0]["title"] \
        == "Open the action"


def test_card_text_cannot_make_a_link_or_a_new_line():
    c = teams.card("see [here](http://evil.example)\nnow", "high", [("Server", "a](http://evil.example)")],
                   "[x](http://evil.example)", "")
    text = json.dumps(c)
    assert "](" not in text and "\\n" not in text
    assert c["body"][0]["text"] == "see [here] (http://evil.example) now"


def test_card_stays_under_20_kb():
    big = "😀" * 5000                                   # 12 bytes each in JSON
    c = teams.card(big, "high", [(f"k{i}", big) for i in range(30)], big, "https://sentinel.example/x")
    assert len(json.dumps(c).encode()) <= teams.CARD_MAX == 20_000
    assert len(c["body"][1]["facts"]) == 8             # at most 8 facts
    assert c["body"][0]["text"].endswith("…")
    assert c["actions"][0]["url"] == "https://sentinel.example/x"


def test_message_envelope():
    c = teams.card("t", "high", [], "", "")
    assert teams.message(c) == {"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "content": c}]}
