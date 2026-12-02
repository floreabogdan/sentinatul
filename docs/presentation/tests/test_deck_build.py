"""The presentation's single-file build: docs/presentation/scripts/build.py. Hermetic: everything in tmp_path."""
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build as deck_build  # noqa: E402

INDEX = """<!doctype html><html><head><style>{{CSS}}</style></head>
<body><main id="stage">{{SLIDES}}</main>
<script type="application/json" id="glossary">{{GLOSSARY_JSON}}</script><script>{{JS}}</script></body></html>"""


def make_src(tmp_path: Path, slides: dict[str, str], glossary=None) -> Path:
    src = tmp_path / "src"
    (src / "slides").mkdir(parents=True)
    (src / "index.html").write_text(INDEX)
    (src / "deck.css").write_text("@font-face{font-family:Inter;src:url({{FONT_URL}})}")
    (src / "deck.js").write_text("window.x = 1;")
    (src / "glossary.json").write_text(json.dumps(glossary or {"cve": {"label": "CVE", "text": "o rechemare"}}))
    for name, body in slides.items():
        (src / "slides" / name).write_text(body)
    return src


def make_build(tmp_path: Path, data=None, shots=(), mails=()) -> Path:
    b = tmp_path / "build"
    (b / "shots").mkdir(parents=True)
    (b / "mails").mkdir()
    (b / "data.json").write_text(json.dumps(data or {}))
    for s in shots:
        (b / "shots" / f"{s}.webp").write_bytes(b"RIFF0000WEBP")
    for m in mails:
        (b / "mails" / f"{m}.html").write_text('<p style="color:red">mail <a href="https://x.example/">link</a></p>')
    return b


def test_build_inlines_everything(tmp_path):
    slide = ('<section class="slide"><h2>{{n}} servere</h2><img data-shot="a" alt="x">'
             '<figure data-mail="m"></figure><dfn data-term="cve">CVE</dfn></section>')
    src = make_src(tmp_path, {"01-a.html": slide})
    b = make_build(tmp_path, {"n": 12}, shots=["a"], mails=["m"])
    out = deck_build.build(src, b, b / "out.html")
    html = out.read_text()
    assert "12 servere" in html
    assert "data:image/webp;base64," in html
    assert re.search(r"<iframe[^>]*\bsandbox\b[^>]*\bsrcdoc=", html)
    assert "{{" not in html
    assert not re.search(r"""\b(?:src|href)=["']https?://""", html)
    assert "data:font/woff2;base64," in html
    assert '"cve"' in html


def test_build_reports_every_missing_reference(tmp_path):
    slide = ('<section class="slide">{{a}} {{b}} <img data-shot="s" alt=""> <figure data-mail="m"></figure>'
             '<dfn data-term="x">X</dfn></section>')
    src = make_src(tmp_path, {"01-a.html": slide})
    b = make_build(tmp_path)
    out = b / "out.html"
    with pytest.raises(deck_build.BuildError) as e:
        deck_build.build(src, b, out)
    assert sorted(e.value.missing) == ["mail:m", "placeholder:a", "placeholder:b", "shot:s", "term:x"]
    assert not out.exists()


def test_build_escapes_data_values(tmp_path):
    src = make_src(tmp_path, {"01-a.html": '<section class="slide">{{n}}</section>'})
    b = make_build(tmp_path, {"n": "<b>"})
    html = deck_build.build(src, b, b / "out.html").read_text()
    assert "&lt;b&gt;" in html
    assert "<b>" not in html


def test_build_orders_slides_by_filename(tmp_path):
    src = make_src(tmp_path, {"02-b.html": '<section class="slide">BETA</section>',
                              "01-a.html": '<section class="slide">ALFA</section>'})
    b = make_build(tmp_path)
    html = deck_build.build(src, b, b / "out.html").read_text()
    assert html.index("ALFA") < html.index("BETA")


def test_build_formats_big_numbers_romanian_style(tmp_path):
    src = make_src(tmp_path, {"01-a.html": '<section class="slide">[{{a}}] [{{b}}] [{{c}}]</section>'})
    b = make_build(tmp_path, {"a": 15475, "b": 2430, "c": "15475"})
    html = deck_build.build(src, b, b / "out.html").read_text()
    assert "[15.475] [2430] [15475]" in html
