"""live.js and its CSS. There is no browser in the tests: check that the files say what they must, as
tests/test_logs_tab.py does for logs.js and tests/test_style.py does for app.css."""
import re
from pathlib import Path

from fastapi.testclient import TestClient

from tests.roles_fixture import as_user, roles_app

V2 = Path(__file__).parent.parent / "sentinel" / "static" / "v2"
JS = (V2 / "live.js").read_text()
CSS = (V2 / "app.css").read_text()
TAG = '<script src="/static/v2/live.js?v='


def test_live_js_is_csp_safe():
    for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "document.write"):
        assert bad not in JS, bad
    assert "'use strict'" in JS and "textContent" in JS


def test_live_js_opens_the_stream_and_falls_back_to_polling():
    assert "new EventSource('/live')" in JS and "EventSource.CLOSED" in JS
    for name in ("'open'", "'job'", "'alerts'", "'error'"):
        assert f"addEventListener({name}" in JS, name
    assert "MAX_ERRORS = 3" in JS and "POLL_MS = 5000" in JS and "setInterval(poll, POLL_MS)" in JS
    assert "fetch('/jobs.json'" in JS and "credentials: 'same-origin'" in JS and "es.close()" in JS
    assert "/jobs.json?since" not in JS                          # since keeps only new ids: the bars would stop


def test_live_js_moves_the_bars_and_reuses_the_toast():
    for hook in ("'data-job'", "'data-job-count'", "'data-job-step'", "'data-job-state'", "'data-job-msg'",
                 "[data-jobs-page]", "data-last"):
        assert hook in JS, hook
    assert "getElementById('toast')" in JS and "classList.add('show')" in JS and "TOAST_MS = 6000" in JS


def test_live_js_is_loaded_on_signed_in_pages_only(tmp_path):
    app, s, c = roles_app(tmp_path)
    assert TAG in as_user(app, "mm").get("/").text
    anon = TestClient(app)
    assert TAG not in anon.get("/login").text
    assert anon.get("/static/v2/live.js").status_code == 200


def test_bar_and_strip_css_move_only_opacity_and_transform():
    assert re.search(r"progress\.job-bar\s*{[^}]*appearance: none", CSS)
    assert "progress.job-bar::-webkit-progress-value" in CSS and "progress.job-bar::-moz-progress-bar" in CSS
    m = re.search(r"@keyframes run-in\s*{(.*?)}\s*}", CSS, re.S)
    assert m and set(re.findall(r"([a-z-]+)\s*:", m.group(1))) == {"opacity", "transform"}
    assert re.search(r"\.run-now\s*{[^}]*animation: run-in", CSS)
    assert not re.search(r"(?:job-bar|run-now)[^{]*{[^}]*transition", CSS)     # no width or colour animation
    assert re.search(r"@media \(prefers-reduced-motion: reduce\) {\s*\*\s*{[^}]*animation: none !important;", CSS)


def test_live_js_toast_points_to_activity_not_the_bell():
    """final review: the bell does not list general events; Activity does."""
    assert "'1 new event. See Activity.'" in JS and "' new events. See Activity.'" in JS
    assert "Open the bell" not in JS
