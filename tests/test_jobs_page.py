"""The page /jobs, its JSON twin /jobs.json and the "Running now" strip of every page."""
import re

import pytest
from fastapi.testclient import TestClient

from sentinel import jobs, menu
from tests.roles_fixture import as_user, make_client, roles_app

REFRESH = '<noscript><meta http-equiv="refresh" content="5"></noscript>'


@pytest.fixture
def ja(tmp_path):
    app, s, c = roles_app(tmp_path)
    return app, c


def seed(c):
    """a: the nightly exposure run on server 1; b: a rescan vv asked on server 1; d: an action of `out` on server 2."""
    a = jobs.start(c, "exposure", 1, total=4, by_user="", step="checking the sites")
    b = jobs.start(c, "rescan", 1, total=2, by_user="vv", ref="1", step="asked", state="queued")
    d = jobs.start(c, "action", 2, total=2, by_user="out", ref="x1", step="approved", state="queued")
    return a, b, d


def shown(html):
    return {int(n) for n in re.findall(r'data-job-row="(\d+)"', html)}


def test_jobs_page_by_role(ja):
    app, c = ja
    a, b, d = seed(c)
    assert shown(as_user(app, "own").get("/jobs").text) == {a, b, d}
    mm = as_user(app, "mm").get("/jobs").text
    assert shown(mm) == {a, b} and "Started by" in mm                     # staff of server 1
    assert shown(as_user(app, "out").get("/jobs").text) == {d}            # a user of another server
    make_client(c, "vv")
    make_client(c, "dd")
    tc = as_user(app, "vv")
    vv = tc.get("/jobs").text
    assert shown(vv) == {b} and "Started by" not in vv                    # a client who started the job
    assert {j["id"] for j in tc.get("/jobs.json").json()["jobs"]} == {b}
    dd = as_user(app, "dd").get("/jobs")                                  # a client who did not
    assert dd.status_code == 200 and shown(dd.text) == set() and "No jobs yet" in dd.text
    assert TestClient(app).get("/jobs", follow_redirects=False).status_code == 303
    assert TestClient(app).get("/jobs.json", follow_redirects=False).status_code == 303


def test_jobs_page_progress_and_reload(ja):
    app, c = ja
    mm = as_user(app, "mm")
    assert REFRESH not in mm.get("/jobs").text                             # no job at all
    jid = jobs.start(c, "exposure", 1, total=4, by_user="mm", step="checking the sites")
    jobs.advance(c, jid, done=3)
    html = mm.get("/jobs").text
    assert REFRESH in html and REFRESH not in mm.get("/").text             # only /jobs reloads itself
    assert f'<progress class="job-bar" data-job="{jid}" value="3" max="4"' in html
    assert "3 of 4" in html and ">Running<" in html and "checking the sites" in html
    jobs.finish(c, jid, True, "3 of 3 sites checked.")
    html = mm.get("/jobs").text
    assert REFRESH not in html and ">Done<" in html and "3 of 3 sites checked." in html


def test_hostile_text_is_escaped(ja):
    app, c = ja
    evil = '<script>alert(1)</script>"><img src=x>'
    jid = jobs.start(c, evil, 1, total=1, by_user="mm", step=evil)
    jobs.advance(c, jid, message=evil)
    html = as_user(app, "mm").get("/jobs").text
    assert "<script>alert(1)" not in html and "<img src=x>" not in html and "&lt;script&gt;" in html


def test_jobs_json_bad_since(ja):
    app, c = ja
    a, b, d = seed(c)
    mm = as_user(app, "mm")
    for since, want in (("abc", {a, b}), ("-5", {a, b}), ("", {a, b}), ("1%27%20OR%201=1", {a, b}),
                        (str(a), {b}), ("99999999999999999999", set())):
        r = mm.get(f"/jobs.json?since={since}")
        assert r.status_code == 200 and {j["id"] for j in r.json()["jobs"]} == want, since


def test_jobs_is_a_global_page_in_the_home_menu(ja):
    app, c = ja
    mm = as_user(app, "mm")
    assert 'href="/jobs"' in mm.get("/").text
    assert menu.active_key("home", "/jobs") == "jobs"
    assert mm.get("/s/redwood-staging/jobs", follow_redirects=False).status_code == 404


# ---------------------------------------------------------------- the "Running now" strip (Task 10)

STRIP = "data-running"


def test_running_strip_only_with_an_unfinished_job(ja):
    app, c = ja
    mm = as_user(app, "mm")
    assert STRIP not in mm.get("/").text                                  # no job: no strip
    jid = jobs.start(c, "exposure", 1, total=4, by_user="", step="checking the sites")
    jobs.advance(c, jid, done=1)
    html = mm.get("/").text
    assert STRIP in html and "<span>Running now</span>" in html and "checking the sites" in html
    assert f'<progress class="job-bar" data-job="{jid}" value="1" max="4"' in html and "1 of 4" in html
    assert STRIP in mm.get("/s/redwood-staging/").text                      # a server page has it too
    assert STRIP not in as_user(app, "out").get("/").text                 # a user of another server
    jobs.finish(c, jid, True, "4 of 4 sites checked.")
    assert STRIP not in mm.get("/").text                                  # finished: gone


def test_running_strip_waiting_and_more(ja):
    app, c = ja
    seed(c)                                       # a: running on server 1, b: queued on server 1, d: queued on server 2
    mm = as_user(app, "mm").get("/").text
    assert "<span>Running now</span>" in mm and ">1 more</a>" in mm      # mm sees a and b
    out = as_user(app, "out").get("/").text
    assert "<span>Waiting</span>" in out and "<span>Running now</span>" not in out
    assert not re.search(r">\d+ more</a>", out)                           # out sees only d


def test_running_strip_escapes_and_survives_a_jobs_error(ja, monkeypatch):
    app, c = ja
    jobs.start(c, "exposure", 1, total=1, by_user="mm", step="<script>alert(1)</script>")
    mm = as_user(app, "mm")                       # one login: a second as_user of mm finds TOTP already set
    html = mm.get("/").text
    assert STRIP in html and "<script>alert(1)" not in html and "&lt;script&gt;alert(1)" in html

    def boom(*a, **kw):
        raise RuntimeError("no such table: jobs")
    monkeypatch.setattr(jobs, "strip", boom)
    r = mm.get("/")
    assert r.status_code == 200 and STRIP not in r.text                  # jobs.safe swallowed it


# ---------------------------------------------------------------- README (Task 12)

def test_readme_names_the_jobs_page_and_the_stream():
    from pathlib import Path
    from tests.test_docs_2_0 import MAIN_HEAD, section
    sec = " ".join(section(Path(__file__).resolve().parent.parent / "README.md", MAIN_HEAD).split())
    for words in ("on the page `/jobs`", "Jobs are kept for 14 days.", 'a "Running now" strip',
                  "`GET /live` (server-sent events)", "asks `/jobs.json` every 5 seconds",
                  "Without JavaScript `/jobs` reloads itself every 5 seconds"):
        assert words in sec, words
