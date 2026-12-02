"""One-sentence verdicts (sentinel/verdict.py, next6 plan 04): pure functions, exact sentences."""
import pytest

from sentinel import verdict

CASES = [
    ({}, "ok", "Nothing urgent."),
    ({"findings": {"critical": 0, "high": 0, "medium": 0, "low": 0}, "cert_days": 15, "attacks_2xx": 0, "waves": 0},
     "ok", "Nothing urgent."),
    ({"down": True, "findings": {"critical": 1, "high": 1, "low": 2}, "attacks_2xx": 3, "cert_days": 5},
     "bad", "Site is down, 2 critical or high findings open, 3 attack patterns answered with 2xx in 7 days."),
    ({"findings": {"high": 1}}, "bad", "1 critical or high finding open."),
    ({"attacks_2xx": 1}, "bad", "1 attack pattern answered with 2xx in 7 days."),
    ({"cert_days": -2}, "bad", "Certificate expired."),
    ({"cert_days": 0}, "warn", "Certificate expires in 0 days."),
    ({"cert_days": 1}, "warn", "Certificate expires in 1 day."),
    ({"cert_days": 14, "findings": {"low": 2}, "waves": 1},
     "warn", "Certificate expires in 14 days, 2 lower findings open, 1 traffic wave in 7 days."),
    ({"findings": {"medium": 1}, "attacks_2xx": None, "waves": None}, "warn", "1 lower finding open."),
    ({"soft404": True}, "info", "Answers 200 for any address."),
    ({"soft404": True, "attacks_2xx": 4}, "info", "Answers 200 for any address."),
    ({"soft404": True, "waves": 2}, "warn", "2 traffic waves in 7 days, answers 200 for any address."),
    ({"down": True, "findings": {"critical": 2}, "cert_days": -1, "waves": 9, "soft404": True},
     "bad", "Site is down, 2 critical or high findings open, certificate expired."),
]


@pytest.mark.parametrize("kw, tone, text", CASES)
def test_site_sentences(kw, tone, text):
    assert verdict.site(**kw) == {"tone": tone, "text": text}


def test_site_shape():
    for kw, _tone, _text in CASES:
        v = verdict.site(**kw)
        assert set(v) == {"tone", "text"} and v["tone"] in verdict.TONES
        assert v["text"].endswith(".") and v["text"].count(", ") <= 2 and v["text"][0] == v["text"][0].upper()


def test_helpers():
    assert verdict._n(1, "finding") == "1 finding" and verdict._n(0, "day") == "0 days"
    assert verdict._n(3, "finding") == "3 findings"
    assert verdict._join([]) == "Nothing urgent."
    assert verdict._join(["a", "b", "c", "d"]) == "A, b, c."
    assert verdict._verdict([]) == {"tone": "ok", "text": "Nothing urgent."}
    assert verdict._verdict([("warn", "x"), ("info", "y")]) == {"tone": "warn", "text": "X, y."}


def test_partial_renders_text_escaped_and_nothing_without_a_verdict():
    from jinja2 import Environment, FileSystemLoader
    env = Environment(loader=FileSystemLoader("sentinel/templates"), autoescape=True)
    t = env.get_template("_verdict.html")
    assert t.render(verdict={"tone": "bad", "text": "<b>x</b>."}) == \
        '<p class="vline vline-bad" data-test="verdict">&lt;b&gt;x&lt;/b&gt;.</p>'
    assert t.render(verdict=None).strip() == "" and t.render().strip() == ""
