"""Assemble the presentation into one offline HTML file.

Inputs (spec docs/superpowers/specs/2026-11-27-prezentare-design.md §9):
  src/index.html      skeleton with the reserved tokens {{CSS}} {{JS}} {{SLIDES}} {{GLOSSARY_JSON}}
  src/deck.css        may use {{FONT_URL}} (Inter, inlined as a data: URL)
  src/deck.js
  src/glossary.json   {"term": {"label": ..., "text": ...}}
  src/slides/*.html   one <section class="slide"> per file, in file-name order; may use
                        {{key}}                lower-case key from build/data.json (HTML-escaped; integers
                                               from 10 000 up get a dot every 3 digits: 15.475)
                        {{LOGO_SVG}}           the Sentinel lockup, inline SVG
                        <img data-shot="id">   build/shots/id.webp
                        <figure data-mail="id"> build/mails/id.html, in a sandboxed iframe
                        <dfn data-term="id">   must exist in glossary.json
Everything real (numbers, screenshots, mails) lives in build/, which git ignores.
Anything missing stops the build and every missing reference is listed: a blank slide or a literal
{{key}} in front of the audience is worse than a failed build.
"""
from __future__ import annotations

import base64
import html
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRESENTATION = HERE.parent
REPO = PRESENTATION.parent.parent
STATIC = REPO / "sentinel" / "static"

DATA_KEY = re.compile(r"\{\{([a-z0-9_]+)\}\}")
SHOT = re.compile(r'<img\b([^>]*?)\bdata-shot="([^"]+)"([^>]*)>')
MAIL = re.compile(r'(<figure\b[^>]*\bdata-mail="([^"]+)"[^>]*>)')
TERM = re.compile(r'\bdata-term="([^"]+)"')


class BuildError(Exception):
    def __init__(self, missing: list[str]):
        self.missing = missing
        super().__init__("missing: " + ", ".join(missing))


def _fmt(v) -> str:
    """Romanian number style: 15475 → "15.475" (from 10 000 up; 2430 stays as is, as Romanian usage allows)."""
    if isinstance(v, int) and not isinstance(v, bool) and abs(v) >= 10000:
        return f"{v:,}".replace(",", ".")
    return str(v)


def _data_url(mime: str, raw: bytes) -> str:
    return f"data:{mime};base64,{base64.b64encode(raw).decode()}"


def _slides(src: Path, data: dict, build_dir: Path, glossary: dict, missing: list[str], logo: str) -> str:
    parts = []
    for path in sorted((src / "slides").glob("*.html")):
        # the lockup may be inlined on several slides, and a hidden slide is display:none: a gradient referenced
        # from a hidden copy does not paint, so every copy gets its own gradient id
        own = logo.replace('id="sg"', f'id="sg-{path.stem}"').replace("url(#sg)", f"url(#sg-{path.stem})")
        text = path.read_text(encoding="utf-8").replace("{{LOGO_SVG}}", own)

        def key(m: re.Match) -> str:
            k = m.group(1)
            if k not in data:
                missing.append(f"placeholder:{k}")
                return m.group(0)
            return html.escape(_fmt(data[k]))

        def shot(m: re.Match) -> str:
            f = build_dir / "shots" / f"{m.group(2)}.webp"
            if not f.is_file():
                missing.append(f"shot:{m.group(2)}")
                return m.group(0)
            return (f'<img{m.group(1)}data-shot="{m.group(2)}"{m.group(3)} '
                    f'src="{_data_url("image/webp", f.read_bytes())}">')

        def mail(m: re.Match) -> str:
            f = build_dir / "mails" / f"{m.group(2)}.html"
            if not f.is_file():
                missing.append(f"mail:{m.group(2)}")
                return m.group(1)
            doc = html.escape(f.read_text(encoding="utf-8"), quote=True)
            # allow-popups: a link in the mail opens a new tab, never replaces the deck; no scripts run.
            return (m.group(1) + '<iframe class="mail-frame" sandbox="allow-popups allow-popups-to-escape-sandbox" '
                    f'srcdoc="{doc}"></iframe>')

        text = DATA_KEY.sub(key, text)
        text = SHOT.sub(shot, text)
        text = MAIL.sub(mail, text)
        for term in TERM.findall(text):
            if term not in glossary:
                missing.append(f"term:{term}")
        parts.append(text)
    return "\n".join(parts)


def build(src: Path, build_dir: Path, out: Path, static: Path = STATIC) -> Path:
    data_file = build_dir / "data.json"
    data = json.loads(data_file.read_text(encoding="utf-8")) if data_file.is_file() else {}
    glossary = json.loads((src / "glossary.json").read_text(encoding="utf-8"))
    logo = (static / "img" / "sentinel-lockup.svg").read_text(encoding="utf-8")
    missing: list[str] = []
    slides = _slides(src, data, build_dir, glossary, missing, logo)
    if missing:
        raise BuildError(sorted(set(missing)))
    font = _data_url("font/woff2", (static / "fonts" / "inter-var.woff2").read_bytes())
    css = (src / "deck.css").read_text(encoding="utf-8").replace("{{FONT_URL}}", font)
    glossary_json = json.dumps(glossary, ensure_ascii=False).replace("</", "<\\/")
    page = (src / "index.html").read_text(encoding="utf-8")
    for token, value in (("{{CSS}}", css), ("{{GLOSSARY_JSON}}", glossary_json),
                         ("{{JS}}", (src / "deck.js").read_text(encoding="utf-8")), ("{{SLIDES}}", slides)):
        page = page.replace(token, value)   # {{SLIDES}} last: slide text is never re-scanned for tokens
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    return out


def main() -> int:
    build_dir = PRESENTATION / "build"
    out = build_dir / "sentinel-prezentare.html"
    try:
        build(PRESENTATION / "src", build_dir, out)
    except BuildError as e:
        print("build failed, missing:", *e.missing, sep="\n  ", file=sys.stderr)
        return 1
    print(f"{out} ({out.stat().st_size / 1e6:.1f} MB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
