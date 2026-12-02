"""UI v2 stylesheet and template guards: CSP, motion, keyboard focus, phones, icon sprite
(CSS has no runtime to test, so check the rules exist)."""
import re
from pathlib import Path

STATIC = Path(__file__).parent.parent / "sentinel" / "static"
TEMPLATES = Path(__file__).parent.parent / "sentinel" / "templates"
APP = (STATIC / "v2" / "app.css").read_text()


def test_templates_have_no_inline_code():
    """CSP: no inline style or script in page templates (mail templates need inline styles and are not pages)."""
    for f in TEMPLATES.rglob("*.html"):
        if f.parent.name == "mail":
            continue
        t = f.read_text()
        assert ' style="' not in t and "<style" not in t, f
        assert not re.search(r"<script(?![^>]*\bsrc=)", t), f
        assert "onclick=" not in t and "onchange=" not in t and "onsubmit=" not in t, f


def test_no_external_assets():
    """Everything is self-hosted: no CDN, no remote font (links to NVD and the like are fine)."""
    for f in [*TEMPLATES.rglob("*.html"), *(STATIC / "v2").glob("*.css")]:
        assert not re.search(r"""src=["']https?://|<link[^>]+href=["']https?://|url\(["']?https?://""",
                             f.read_text()), f
        assert "@import url(http" not in f.read_text(), f


def test_motion_off_for_reduced_motion():
    assert re.search(r"@media \(prefers-reduced-motion: reduce\) {\s*\*\s*{[^}]*transition: none !important;"
                     r"[^}]*animation: none !important;", APP)


def test_keyboard_focus_is_visible():
    assert re.search(r":focus-visible\s*{[^}]*outline: 2px solid", APP)


def test_wide_tables_scroll_in_their_card():
    assert re.search(r"\.scroll-x\s*{[^}]*overflow-x: auto", APP)


def test_sidebar_collapses_and_goes_off_canvas_on_phones():
    assert ".collapsed" in APP and "@media (max-width: 860px)" in APP


def test_every_icon_used_is_in_the_sprite():
    sprite = set(re.findall(r'<symbol id="i-([\w-]+)"', (STATIC / "v2" / "icons.svg").read_text()))
    used = set()
    for f in TEMPLATES.rglob("*.html"):
        used |= set(re.findall(r"""\bic\(\s*['"]([\w-]+)['"]""", f.read_text()))
    assert not used - sprite, sorted(used - sprite)


def test_old_stylesheet_is_gone():
    assert not (STATIC / "style.css").exists() and not (STATIC / "app.js").exists()
    assert not (STATIC / "v2" / "legacy.css").exists()


def test_no_class_names_that_ad_blockers_hide():
    """Ad blockers hide generic `.ad`, `.ad-…` elements (the audit log lost its "What happened" column)."""
    import re
    root = Path(__file__).resolve().parent.parent / "sentinel"
    bad = re.compile(r'(?<![\w-])\.ad(?:-|(?![\w-]))')
    for f in (root / "static" / "v2").glob("*.css"):
        assert not bad.search(f.read_text()), f
    cls = re.compile(r'class="[^"]*(?<![\w-])ad(?:-[\w-]+)?(?![\w-])')
    for f in (root / "templates").rglob("*.html"):
        assert not cls.search(f.read_text()), f
