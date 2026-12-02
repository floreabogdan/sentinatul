"""Sentinel's side of probe 1.4: the needs-root capability status, then indicators.json and samples/ in bundles."""
from __future__ import annotations

import json
from pathlib import Path

import jinja2
import pytest

from sentinel import probeapi
from sentinel.config import Settings

TEMPLATES = Path(probeapi.__file__).resolve().parent / "templates"


@pytest.fixture
def settings(tmp_path):
    return Settings(db_path=tmp_path / "data" / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)


def write_caps(settings, slug, collectors, **extra):
    d = probeapi.data_dir(settings) / "probe" / slug / "20261201T100000Z"
    d.mkdir(parents=True)
    (d / "capabilities.json").write_text(json.dumps(dict({"schema": 1, "collectors": collectors}, **extra)))
    return d


# --- A0: needs-root -------------------------------------------------------------------------------------------

def test_capabilities_keep_needs_root(settings):
    write_caps(settings, "oakdale", {
        "sshd_config": {"status": "needs-root", "reason": "only root can read it"},
        "docker": {"status": "needs-root", "reason": ""},
        "users": {"status": "ok"}, "certs": {"status": "error", "reason": "boom"}}, user="oakdale", as_root=False)
    caps = probeapi.capabilities(settings, "oakdale")
    assert caps["needs_root"] == ["docker", "sshd_config"]
    assert caps["counts"] == {"ok": 1, "empty": 0, "denied": 0, "missing-tool": 0, "error": 1, "partial": 0}
    assert [g["name"] for g in caps["gaps"]] == ["certs"]           # needs-root is not a gap, not an error


def test_status_set(settings):
    assert probeapi.CAP_STATUSES == ("ok", "empty", "denied", "missing-tool", "error", "partial")
    write_caps(settings, "meridian", {"a": {"status": "denied"}, "b": {"status": "weird"}, "c": {"status": "missing-tool"}})
    caps = probeapi.capabilities(settings, "meridian")
    assert caps["counts"] == {"ok": 0, "empty": 0, "denied": 1, "missing-tool": 1, "error": 1, "partial": 0}
    assert caps["needs_root"] == []


def render_blind(caps):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=True)
    return str(env.get_template("_server_macros.html").module.blind({"blind": [], "caps": caps}))


def test_blind_macro_shows_needs_root_grey(settings):
    write_caps(settings, "oakdale", {"sshd_config": {"status": "needs-root"}, "firewall": {"status": "needs-root"},
                                  "x": {"status": "error"}}, user="oakdale", as_root=False)
    html = render_blind(probeapi.capabilities(settings, "oakdale"))
    assert '<span class="tag needs-root">2 not available without root</span>' in html
    assert "not available without root: firewall, sshd_config" in html
    assert "1 error" in html and "3 error" not in html and "2 error" not in html
    assert "needs-root" not in html.replace('class="tag needs-root"', "").replace('needs-root">not', "")
    # nothing about needs-root for an old report
    write_caps(settings, "meridian", {"x": {"status": "ok"}})
    assert "without root" not in render_blind(probeapi.capabilities(settings, "meridian"))


# --- A9: receiver accepts indicators.json and samples/ -------------------------------------------------------

import hashlib
import os
import stat
import time

from sentinel import indicators
from tests.test_probe_api import api, bundle, db, post, probe_dirs  # noqa: F401  (api is a fixture)

IND = json.dumps({"schema": 1, "collected_at": "2026-11-25T10:00:00+00:00", "user": "shop", "as_root": False,
                  "areas": {}, "findings": [], "critical": [], "overflow": 0}).encode()


def sample(i=0, size=100):
    data = (f"<?php eval(base64_decode('{i}'));" + "x" * size).encode()[:size]
    return hashlib.sha256(data).hexdigest(), data


def switch_on(api, enabled=1, samples=1):
    c = db(api)
    c.execute("UPDATE servers SET ind_enabled = ?, ind_samples = ?, last_upload_at = NULL WHERE id = ?",
              (enabled, samples, api["meridian_id"]))           # last_upload_at: the next upload is not rate limited
    c.commit()
    c.close()
    return api


def stored(api, slug="meridian"):
    d = api["data"] / "samples" / slug
    return sorted(p.name for p in d.iterdir()) if d.exists() else []


def test_receiver_accepts_indicators_and_samples(api):
    switch_on(api)
    s1, d1 = sample(1)
    s2, d2 = sample(2)
    r = post(api["tc"], api["meridian"], bundle(files={"indicators.json": IND, f"samples/{s1}": d1,
                                                   f"samples/{s2}": d2}))
    assert r.status_code == 200, r.text
    assert stored(api) == sorted([s1, s2])
    assert (api["data"] / "samples" / "meridian" / s1).read_bytes() == d1
    newest = probe_dirs(api, "meridian")[-1]
    assert (api["data"] / "probe" / "meridian" / newest / "indicators.json").read_bytes() == IND


def refused(api, files, extra=(), tamper=None):
    r = post(api["tc"], api["meridian"], bundle(files=files, extra=extra, tamper=tamper))
    assert r.status_code in (400, 413), r.text
    assert probe_dirs(api, "meridian") == [] and stored(api) == []
    return r


def test_receiver_rejects_bad_sample_name(api):
    s1, d1 = sample(1)
    for name in (f"samples/{s1.upper()}", f"samples/{s1}.php", "samples/x", f"samples/a/{s1}", "samples/" + "0" * 63):
        refused(api, {name: d1})


def test_receiver_rejects_sample_hash_mismatch(api):
    s1, d1 = sample(1)
    s2, _ = sample(2)
    refused(api, {f"samples/{s2}": d1})


def test_receiver_rejects_oversize_sample(api):
    s, d = sample(1, (64 << 10) + 1)
    refused(api, {f"samples/{s}": d})
    big = b"{" + b" " * (1 << 20) + b"}"
    refused(api, {"indicators.json": big})


def test_receiver_rejects_21_samples(api):
    switch_on(api)
    files = {f"samples/{h}": d for h, d in (sample(i) for i in range(21))}
    refused(api, files)
    files.pop(next(iter(files)))
    assert post(api["tc"], api["meridian"], bundle(files=files)).status_code == 200
    assert len(stored(api)) == 20


def test_samples_stored_0600(api):
    switch_on(api)
    s1, d1 = sample(1)
    assert post(api["tc"], api["meridian"], bundle(files={f"samples/{s1}": d1})).status_code == 200
    d = api["data"] / "samples" / "meridian"
    assert stat.S_IMODE(d.stat().st_mode) == 0o700 and stat.S_IMODE(d.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE((d / s1).stat().st_mode) == 0o600


def test_samples_retention_30_days(settings):
    d = indicators.samples_dir(settings, "meridian")
    d.mkdir(parents=True)
    old, new = d / ("a" * 64), d / ("b" * 64)
    old.write_bytes(b"x")
    new.write_bytes(b"y")
    now = time.time()
    os.utime(old, (now - 31 * 86400, now - 31 * 86400))
    os.utime(new, (now - 29 * 86400, now - 29 * 86400))
    probeapi.retain(settings, "meridian")
    assert sorted(p.name for p in d.iterdir()) == ["b" * 64]


def test_old_bundle_without_indicators_still_ok(api):
    assert post(api["tc"], api["meridian"], bundle()).status_code == 200
    assert stored(api) == [] and not (api["data"] / "samples").exists()


class Timed:
    """The same members with a later audit.json collected_at on every next()."""
    def __init__(self, files, tick):
        self.files, self.tick = files, tick

    def next(self):
        from tests.test_phase23 import audit
        at = f"2026-11-24T10:00:{next(self.tick):02d}+00:00"
        return {**self.files, "audit.json": json.dumps(audit(hostname="meridian-host", collected_at=at)).encode()}


def test_sentinel_drops_what_it_switched_off(api):
    """Review M5: the probe's config.json may still say "on"; Sentinel's switches decide what is kept."""
    s1, d1 = sample(1)
    ind = json.dumps({"schema": 1, "collected_at": "x", "user": "shop", "as_root": False,
                      "areas": {"crontab": {"status": "ok"}}, "findings": [], "critical": [], "overflow": 0}).encode()
    files = {"indicators.json": ind, f"samples/{s1}": d1}
    tick = iter(range(10))      # each upload is newer than the last: an older one is dropped (S3, plan 04)
    files = Timed(files, tick)
    r = post(api["tc"], api["meridian"], bundle(files=files.next()))                                  # all off
    assert r.status_code == 200 and r.json()["indicators"] == "dropped"     # the probe keeps its memory as it was
    c = db(api)
    assert stored(api) == [] and c.execute("SELECT COUNT(*) FROM indicator_areas").fetchone()[0] == 0
    sid = api["meridian_id"]
    drop = lambda: c.execute("SELECT ind_dropped FROM servers WHERE id = ?", (sid,)).fetchone()[0]  # noqa: E731
    events = lambda: c.execute("SELECT COUNT(*) FROM events WHERE kind = 'indicators-dropped'").fetchone()[0]  # noqa: E731
    assert "switched off in Sentinel" in drop() and events() == 1            # review round 3 M3
    switch_on(api, enabled=0, samples=0)
    post(api["tc"], api["meridian"], bundle(files=files.next()))
    assert events() == 1                                                     # one event per stop, not per bundle
    switch_on(api, enabled=1, samples=0)
    r = post(api["tc"], api["meridian"], bundle(files=files.next()))
    assert r.status_code == 200 and r.json()["indicators"] == "stored"
    assert stored(api) == [] and c.execute("SELECT COUNT(*) FROM indicator_areas").fetchone()[0] == 1
    assert drop() == ""
    switch_on(api, enabled=1, samples=1)
    assert post(api["tc"], api["meridian"], bundle(files=files.next())).status_code == 200
    assert stored(api) == [s1]
    c.close()


def test_broken_indicators_never_cost_the_audit(api, monkeypatch):
    """Review M7: an exception while ingesting indicators is logged; the bundle and its audit still count."""
    switch_on(api)
    monkeypatch.setattr(indicators, "ingest", lambda *a, **k: 1 / 0)
    ind = json.dumps({"schema": 1, "collected_at": "x", "user": "u", "as_root": False, "areas": {},
                      "findings": [], "critical": [], "overflow": 0}).encode()
    r = post(api["tc"], api["meridian"], bundle(files={"indicators.json": ind}))
    assert r.status_code == 200 and r.json()["indicators"] == "dropped"
