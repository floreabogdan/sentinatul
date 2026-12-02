"""Probe fleet B16: the canary gate of manual "Update now" (spec §3.7, DECISIONS batch 3).

Elsewhere than on the canary (redwood-staging), Update now offers only releases confirmed there. Before the canary
runs any probe, only the owner may push an unconfirmed release, with TOTP and the tick; managers see it disabled."""
import datetime as dt
import json

import pyotp
import pytest

from sentinel import access, probeupdates, servers
from sentinel.db import connect
from sentinel.routes import servers as servers_routes

from tests.roles_fixture import as_user, roles_app
from tests.test_phase23 import settings_for
from tests.test_probe_updates import add_release, confirmed_at, report
from tests.test_sentinel import csrf

CANARY = "redwood-staging"
NOW = dt.datetime(2026, 12, 1, 12, 0, tzinfo=dt.timezone.utc)


def db(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    c.execute("INSERT INTO servers(id, slug, name, enabled) VALUES(2, 'meridian', 'MERIDIAN', 1)")
    c.commit()
    add_release(c, 7)
    add_release(c, 8)
    report(c, 2, seq=7)
    return c


def canary_probe(c, seq, since=None, upload=None):
    """The canary's probe reports release seq (since `since`), last upload at `upload` (redwood-staging on the probe:
    staging-on-probe review M3, a stale sha on the old collector no longer counts)."""
    report(c, 1, seq=seq)
    c.execute("UPDATE servers SET collector = 'probe', probe_sha256 = ?, release_since = ?, last_upload_at = ?"
              " WHERE id = 1",
              ("b" * 64, (since or NOW).isoformat(timespec="seconds"), (upload or NOW).isoformat(timespec="seconds")))
    c.commit()


def seqs(rows):
    return [r["seq"] for r in rows]


def test_manual_update_offers_only_canary_confirmed(tmp_path):
    c = db(tmp_path)
    meridian = servers.get(c, 2)
    assert seqs(probeupdates.candidates(c, meridian)) == [8]
    assert probeupdates.manual_candidates(c, meridian, CANARY, NOW) == []
    confirmed_at(c, 1, 8, NOW - dt.timedelta(minutes=5))         # a confirmed row counts at once
    assert probeupdates.canary_confirmed(c, 8, CANARY, NOW)
    assert seqs(probeupdates.manual_candidates(c, meridian, CANARY, NOW)) == [8]


def test_canary_sees_unconfirmed_release(tmp_path):
    c = db(tmp_path)
    c.execute("UPDATE servers SET collector = 'probe' WHERE id = 1")    # staging-on-probe A9: switched
    report(c, 1, seq=7)
    assert seqs(probeupdates.manual_candidates(c, servers.get(c, 1), CANARY, NOW)) == [8]


def test_rolled_back_release_not_offered(tmp_path):
    c = db(tmp_path)
    confirmed_at(c, 1, 8, NOW - dt.timedelta(days=2))
    c.execute("INSERT INTO servers(id, slug, name, enabled) VALUES(3, 'birch', 'B', 1)")
    c.execute("INSERT INTO probe_updates(server_id, seq, state, reason, at, recorded_at)"
              " VALUES(3, 8, 'rolled_back', 'x', '', ?)", (NOW.isoformat(),))
    c.commit()
    assert not probeupdates.canary_confirmed(c, 8, CANARY, NOW)
    assert probeupdates.manual_candidates(c, servers.get(c, 2), CANARY, NOW) == []


def test_confirmed_by_24h_healthy_run_counts(tmp_path):
    c = db(tmp_path)
    canary_probe(c, 8, since=NOW - dt.timedelta(hours=20), upload=NOW)
    assert not probeupdates.canary_confirmed(c, 8, CANARY, NOW)                    # not 24 h yet
    canary_probe(c, 8, since=NOW - dt.timedelta(hours=30), upload=NOW - dt.timedelta(hours=4))
    assert not probeupdates.canary_confirmed(c, 8, CANARY, NOW)                    # uploads late now
    canary_probe(c, 8, since=NOW - dt.timedelta(hours=30), upload=NOW - dt.timedelta(minutes=30))
    assert probeupdates.canary_confirmed(c, 8, CANARY, NOW)
    assert not probeupdates.canary_confirmed(c, 7, CANARY, NOW)                    # another seq


def run_canary(c, monkeypatch, upload_hours):
    """The canary takes release 8 at NOW - 30 h, then uploads at these hours after that (record_status)."""
    start = NOW - dt.timedelta(hours=30)
    clock = {"t": start}
    monkeypatch.setattr(servers, "_now", lambda: clock["t"].isoformat(timespec="seconds"))
    servers.record_status(c, servers.get(c, 1), None, {"version": "1.3.0", "release_seq": 8})
    for h in upload_hours:
        clock["t"] = start + dt.timedelta(hours=h)
        servers.record_status(c, servers.get(c, 1), {"version": "1.3.0", "sha256": "b" * 64},
                              {"version": "1.3.0", "release_seq": 8})
    return servers.get(c, 1)


def test_canary_gap_in_uploads_not_confirmed(tmp_path, monkeypatch):
    """review M-2: on time the whole 24 h, not only at the end: a 5 h hole in the uploads keeps it unconfirmed."""
    c = db(tmp_path)
    s = run_canary(c, monkeypatch, [1, 2, 7, 8] + list(range(9, 30)))
    assert s["release_gap"] == str(5 * 3600)
    assert not probeupdates.canary_confirmed(c, 8, CANARY, NOW)


def test_canary_hourly_uploads_confirmed(tmp_path, monkeypatch):
    c = db(tmp_path)
    s = run_canary(c, monkeypatch, range(1, 30))
    assert s["release_gap"] == "3600"
    assert probeupdates.canary_confirmed(c, 8, CANARY, NOW)
    servers.record_status(c, s, None, {"version": "1.3.0", "release_seq": 9})       # a new release: from 0
    assert servers.get(c, 1)["release_gap"] == "0"


def test_canary_first_upload_late_counts(tmp_path, monkeypatch):
    c = db(tmp_path)
    run_canary(c, monkeypatch, [4] + list(range(5, 30)))       # 4 h from the release to its first upload
    assert not probeupdates.canary_confirmed(c, 8, CANARY, NOW)


def test_release_since_moves_with_the_reported_seq(tmp_path):
    c = db(tmp_path)
    report(c, 2, seq=7)
    first = servers.get(c, 2)["release_since"]
    assert first
    c.execute("UPDATE servers SET release_since = '2020-01-01T00:00:00+00:00' WHERE id = 2")
    c.commit()
    report(c, 2, seq=7)
    assert servers.get(c, 2)["release_since"] == "2020-01-01T00:00:00+00:00"       # same seq: kept
    report(c, 2, seq=8)
    assert servers.get(c, 2)["release_since"] != "2020-01-01T00:00:00+00:00"       # new seq: now


def test_canary_has_probe(tmp_path):
    c = db(tmp_path)
    assert not probeupdates.canary_has_probe(c, CANARY)
    canary_probe(c, 7)
    assert probeupdates.canary_has_probe(c, CANARY)


# ---------- the server page and the Update now POST ----------

def post(c, tc, path, **data):
    c.execute("UPDATE users SET totp_last = 0")
    c.commit()
    data.setdefault("code", pyotp.TOTP(tc.secret).now())
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def web(tmp_path):
    app, s, c = roles_app(tmp_path)
    add_release(c, 7)
    add_release(c, 8)
    report(c, 2, seq=7)
    access.set_member(c, c.execute("SELECT id FROM users WHERE username = 'mm'").fetchone()[0], 2, "manager", "test")
    c.commit()
    return app, s, c


def requests(c):
    return [tuple(r) for r in c.execute("SELECT server_id, seq, requested_by FROM probe_update_requests")]


def test_before_canary_probe_owner_can_push_unconfirmed_with_tick(tmp_path):
    app, s, c = web(tmp_path)
    own = as_user(app, "own")
    page = own.get("/admin/servers/2").text
    assert "Not confirmed on redwood-staging" in page and 'name="unconfirmed_ok"' in page
    assert "I know it has not run on redwood-staging" in page
    r = post(c, own, "/admin/servers/2/probe/update", seq="8", unconfirmed_ok="1")
    assert r.status_code == 303 and requests(c) == [(2, 8, "own")]


def test_unconfirmed_push_audited(tmp_path):
    app, s, c = web(tmp_path)
    own = as_user(app, "own")
    post(c, own, "/admin/servers/2/probe/update", seq="8", unconfirmed_ok="1")
    row = c.execute("SELECT server_id, username, detail FROM audit WHERE action = 'probe update unconfirmed'").fetchone()
    assert row[0] == 2 and row[1] == "own" and "seq 8" in row[2]


def test_unconfirmed_push_without_tick_refused(tmp_path):
    app, s, c = web(tmp_path)
    own = as_user(app, "own")
    r = post(c, own, "/admin/servers/2/probe/update", seq="8")
    assert r.status_code == 303 and requests(c) == []
    assert "has not run on redwood-staging" in own.get("/admin/servers/2").text


def test_before_canary_probe_manager_disabled(tmp_path):
    app, s, c = web(tmp_path)
    mm = as_user(app, "mm")
    page = mm.get("/admin/servers/2").text
    assert "Not confirmed on redwood-staging" in page and "disabled" in page
    assert 'name="unconfirmed_ok"' not in page
    r = post(c, mm, "/admin/servers/2/probe/update", seq="8", unconfirmed_ok="1")
    assert r.status_code == 303 and requests(c) == []
    confirmed_at(c, 1, 8, dt.datetime.now(dt.timezone.utc))                          # confirmed: he may
    assert ">Update now</button>" in mm.get("/admin/servers/2").text
    assert post(c, mm, "/admin/servers/2/probe/update", seq="8").status_code == 303
    assert requests(c) == [(2, 8, "mm")]


def test_after_canary_probe_unconfirmed_not_offered_even_to_owner(tmp_path):
    app, s, c = web(tmp_path)
    report(c, 1, seq=7)
    c.execute("UPDATE servers SET collector = 'probe', probe_sha256 = ? WHERE id = 1", ("b" * 64,))
    c.commit()
    own = as_user(app, "own")
    page = own.get("/admin/servers/2").text
    assert 'name="unconfirmed_ok"' not in page and "Not confirmed on redwood-staging" in page
    r = post(c, own, "/admin/servers/2/probe/update", seq="8", unconfirmed_ok="1")
    assert r.status_code == 303 and requests(c) == []


def test_canary_update_now_owner_only_with_probe(tmp_path):
    app, s, c = web(tmp_path)
    report(c, 1, seq=7)
    # staging-on-probe A9: the local server gets Update now only once it uses the probe (server use-probe)
    c.execute("UPDATE servers SET probe_sha256 = ?, collector = 'probe' WHERE id = 1", ("b" * 64,))
    c.commit()
    own = as_user(app, "own")
    assert ">Update now</button>" in own.get("/admin/servers/1").text
    assert post(c, own, "/admin/servers/1/probe/update", seq="8").status_code == 303
    assert requests(c) == [(1, 8, "own")]
    mm = as_user(app, "mm")                    # manager of redwood-staging in the fixture
    assert post(c, mm, "/admin/servers/1/probe/update", seq="8").status_code == 404


# ---------- staging-on-probe A9: redwood-staging on the probe, and its shadow rs-shadow ----------

def shadow(c, s, seq=None, since=None, upload=None):
    sid, _ = servers.add_shadow(c, s)
    if seq is not None:
        report(c, sid, seq=seq)
        c.execute("UPDATE servers SET probe_sha256 = ?, release_since = ?, last_upload_at = ? WHERE id = ?",
                  ("c" * 64, (since or NOW).isoformat(timespec="seconds"),
                   (upload or NOW).isoformat(timespec="seconds"), sid))
        c.commit()
    return servers.get(c, sid)


def test_update_now_local_owner_only_with_probe(tmp_path):
    """The local server: Update now only once it uses the probe and its probe reported; the owner only."""
    app, s, c = web(tmp_path)
    report(c, 1, seq=7)
    c.execute("UPDATE servers SET probe_sha256 = ? WHERE id = 1", ("b" * 64,))     # stale, still on the collector
    c.commit()
    own = as_user(app, "own")
    page = own.get("/admin/servers/1").text
    assert ">Update now</button>" not in page and "still uses the old collector" in page
    post(c, own, "/admin/servers/1/probe/update", seq="8")
    assert requests(c) == []
    servers.use_probe(c, s, 1)
    report(c, 1, seq=7)
    assert ">Update now</button>" in own.get("/admin/servers/1").text
    assert post(c, own, "/admin/servers/1/probe/update", seq="8").status_code == 303
    assert requests(c) == [(1, 8, "own")]


def test_update_now_local_manager_refused(tmp_path):
    """A manager of redwood-staging never updates Sentinel's own host, probe or not (404, like before)."""
    app, s, c = web(tmp_path)
    servers.use_probe(c, s, 1)
    report(c, 1, seq=7)
    mm = as_user(app, "mm")
    assert ">Update now</button>" not in mm.get("/admin/servers/1").text
    assert post(c, mm, "/admin/servers/1/probe/update", seq="8").status_code == 404
    assert requests(c) == []


def test_update_now_shadow_owner_only(tmp_path):
    """rs-shadow takes any release first, like the canary; its page and Update now are the owner's."""
    app, s, c = web(tmp_path)
    sh = shadow(c, s, seq=7)
    assert probeupdates.on_canary(c, sh, CANARY) and not probeupdates.on_canary(c, servers.get(c, 2), CANARY)
    own = as_user(app, "own")
    page = own.get(f"/admin/servers/{sh['id']}").text
    assert ">Update now</button>" in page and 'name="unconfirmed_ok"' not in page
    mm = as_user(app, "mm")
    assert mm.get(f"/admin/servers/{sh['id']}").status_code == 404
    assert post(c, mm, f"/admin/servers/{sh['id']}/probe/update", seq="8").status_code == 404
    assert post(c, own, f"/admin/servers/{sh['id']}/probe/update", seq="8").status_code == 303
    assert requests(c) == [(sh["id"], 8, "own")]


def test_shadow_confirmation_counts_for_canary(tmp_path):
    """Confirmed on rs-shadow = confirmed on the canary: for Update now elsewhere and for auto-update's 24 h."""
    c = db(tmp_path)
    s = settings_for(tmp_path)
    sh = shadow(c, s, seq=7)
    meridian = servers.get(c, 2)
    assert probeupdates.manual_candidates(c, meridian, CANARY, NOW) == []
    confirmed_at(c, sh["id"], 8, NOW - dt.timedelta(hours=25))
    assert probeupdates.canary_confirmed(c, 8, CANARY, NOW)
    assert probeupdates.canary_ok(c, 8, NOW, CANARY)
    assert seqs(probeupdates.manual_candidates(c, meridian, CANARY, NOW)) == [8]


def test_shadow_healthy_run_counts_for_canary(tmp_path):
    c = db(tmp_path)
    s = settings_for(tmp_path)
    shadow(c, s, seq=8, since=NOW - dt.timedelta(hours=25), upload=NOW - dt.timedelta(minutes=30))
    c.execute("UPDATE servers SET release_gap = 3600 WHERE slug = 'rs-shadow'")
    c.commit()
    assert probeupdates.canary_confirmed(c, 8, CANARY, NOW)


def test_shadow_install_flips_canary_has_probe(tmp_path):
    """Installing the shadow probe closes the owner's "push unconfirmed" door: from then on releases go through
    redwood-staging's shadow first."""
    c = db(tmp_path)
    s = settings_for(tmp_path)
    shadow(c, s)
    assert not probeupdates.canary_has_probe(c, CANARY)
    shadow_row = servers.by_slug(c, "rs-shadow")
    c.execute("UPDATE servers SET probe_sha256 = ? WHERE id = ?", ("c" * 64, shadow_row["id"]))
    c.commit()
    assert probeupdates.canary_has_probe(c, CANARY)
    with pytest.raises(probeupdates.UpdateError, match="not confirmed on redwood-staging"):
        probeupdates.request_manual(c, servers.get(c, 2), 8, "alix", "1.2.3.4", CANARY, owner=True,
                                    unconfirmed_ok=True)


def test_new_key_for_local_probe_owner_only(tmp_path):
    """review I2: "Generate new key" on redwood-staging once it uses the probe: the owner only, with 2FA."""
    app, s, c = web(tmp_path)
    own, mm = as_user(app, "own"), as_user(app, "mm")
    assert post(c, own, "/admin/servers/1/key").status_code == 400          # the old collector: no key
    token = servers.use_probe(c, s, 1)
    assert 'action="/admin/servers/1/key"' in own.get("/admin/servers/1").text
    assert 'action="/admin/servers/1/key"' not in mm.get("/admin/servers/1").text
    assert post(c, mm, "/admin/servers/1/key").status_code == 404
    assert servers.by_token(c, token)["id"] == 1
    r = post(c, own, "/admin/servers/1/key")
    assert r.status_code == 200 and "This key is shown once" in r.text
    assert servers.by_token(c, token) is None


@pytest.mark.parametrize("set_token", [True, False])
def test_new_key_for_local_probe_is_set_on_the_host(tmp_path, set_token):
    """review R2-2: redwood-staging is Sentinel's own host: its new-key screen shows only the local set-token line,
    never the ssh/scp install screen of a remote server. Review R3-3: set-token even before the probe reported its
    commands (its probe always comes from a 1.3+ bundle), never sudoedit (copies left in /var/tmp)."""
    app, s, c = web(tmp_path)
    own = as_user(app, "own")
    servers.use_probe(c, s, 1)
    info = {"commands": ["set-token"]} if set_token else {}
    c.execute("UPDATE servers SET probe_info = ?, ssh_user = 'dev' WHERE id = 1", (json.dumps(info),))
    c.commit()
    r = post(c, own, "/admin/servers/1/key")
    assert r.status_code == 200 and "Replace the key" in r.text
    commands = r.text.split('id="install-commands" class="result">', 1)[1].split("</pre>", 1)[0]
    assert "ssh" not in commands and "scp" not in commands and "install.sh" not in commands
    assert "--systemd-old" not in r.text and "Set the SSH user" not in r.text
    assert commands == servers_routes.SET_TOKEN_COMMAND
    assert "sudoedit" not in r.text and "server rotate redwood-staging" in r.text
    assert 'id="probe-key-value"' in r.text and '"token": ""' not in r.text.split('id="probe-key"')[0]
    remote = servers.get(c, 2)
    c.execute("UPDATE servers SET probe_info = ?, ssh_user = 'dev' WHERE id = 2", (json.dumps(info),))
    c.commit()
    r = post(c, own, f"/admin/servers/{remote['id']}/key")
    assert "ssh -p" in r.text                                              # a remote server keeps its ssh line


def test_rollback_reopens_the_gate(tmp_path):
    """review M3: after `use-probe --back` (rs-shadow disabled at the switch) no canary runs a probe: the gate must
    let the owner push with the tick again, not refuse every release fleet-wide."""
    c = db(tmp_path)
    s = settings_for(tmp_path)
    shadow(c, s, seq=7)
    servers.use_probe(c, s, 1)
    c.execute("UPDATE servers SET probe_sha256 = ? WHERE id = 1", ("d" * 64,))
    c.commit()
    assert probeupdates.canary_has_probe(c, CANARY)                      # redwood-staging on the probe
    servers.use_probe(c, s, 1, back=True)
    assert servers.get(c, 1)["probe_sha256"] and not servers.by_slug(c, "rs-shadow")["enabled"]
    assert not probeupdates.canary_has_probe(c, CANARY)                  # stale sha, disabled shadow: no probe
    probeupdates.request_manual(c, servers.get(c, 2), 8, "alix", "1.2.3.4", CANARY, owner=True, unconfirmed_ok=True)


def test_disabled_shadow_takes_no_release(tmp_path):
    """review M3: a disabled server (rs-shadow after the switch) is never offered a release, Update now included."""
    c = db(tmp_path)
    s = settings_for(tmp_path)
    sh = shadow(c, s, seq=7)
    assert probeupdates.offerable(c, sh, 8) is None
    c.execute("UPDATE servers SET enabled = 0 WHERE id = ?", (sh["id"],))
    c.commit()
    sh = servers.get(c, sh["id"])
    assert probeupdates.offerable(c, sh, 8) == probeupdates.DISABLED
    with pytest.raises(probeupdates.UpdateError, match="disabled"):
        probeupdates.request_update(c, sh, 8, "alix", "1.2.3.4")
