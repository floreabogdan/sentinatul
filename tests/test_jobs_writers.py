"""The three writers of the jobs table: the exposure run, a rescan asked from Sentinel, an approved action."""
import datetime as dt
import json

import pytest

from sentinel import actions, exposure, hostaudit, jobs, metaprobe, rescan, servers
from tests.roles_fixture import make_roles_db, user
from tests.test_actions_server import META, on_probe
from tests.test_exposure import SEAMS, _server, transport

T0 = dt.datetime(2026, 11, 26, 12, 0, tzinfo=dt.timezone.utc)


@pytest.fixture
def wc(tmp_path):
    s, c = make_roles_db(tmp_path)
    yield s, c
    c.close()


def job_rows(c, kind):
    return [dict(r) for r in c.execute("SELECT * FROM jobs WHERE kind = ? ORDER BY id", (kind,))]


def boom(*a, **k):
    raise RuntimeError("jobs is broken")


def break_jobs(monkeypatch, *names):
    for name in names:
        monkeypatch.setattr(jobs, name, boom)


# ---------------------------------------------------------------- (a) the exposure run

def run_exposure(s, by_user=None):
    """The check of server 2 (meridian) with every network seam faked, the way the route starts it."""
    return exposure.run_all(s, [2], "manual" if by_user else "night", by_user, transport=transport({}),
                            resolver=lambda h: ["93.184.216.34"], opener=lambda a, p: False, **SEAMS)


def test_exposure_run_writes_one_job(wc, monkeypatch):
    s, c = wc
    srv = _server(c, domains="shop.example.com\nshop2.example.com")
    n = len(exposure.sites(c, srv))
    assert n >= 2
    seen, real = [], jobs.advance

    def spy(conn, job_id, **kw):
        seen.append(kw)
        real(conn, job_id, **kw)
    monkeypatch.setattr(jobs, "advance", spy)
    out = run_exposure(s, "mm")
    assert [r["server"] for r in out] == ["meridian"]
    [j] = job_rows(c, "exposure")
    assert (j["server_id"], j["by_user"], j["state"], j["total"], j["done"]) == (2, "mm", "done", n + 1, n + 1)
    assert j["step"] == "checking the open ports" and j["finished_at"]
    assert j["message"] == f"{out[0]['checked']} of {n} sites checked."
    assert seen == [{"done": i} for i in range(n)] + [{"done": n, "step": "checking the open ports"}]
    assert "example.com" not in json.dumps(j)                       # a job row never names a site


def test_night_run_has_no_user(wc):
    s, c = wc
    _server(c)
    run_exposure(s)
    [j] = job_rows(c, "exposure")
    assert j["by_user"] == "" and j["state"] == "done"


@pytest.mark.parametrize("broken", [("advance",), ("start", "advance", "finish")])
def test_a_jobs_error_never_stops_the_exposure_run(wc, monkeypatch, broken):
    s, c = wc
    _server(c)
    break_jobs(monkeypatch, *broken)
    out = run_exposure(s, "mm")
    assert [r["server"] for r in out] == ["meridian"] and out[0]["run"]
    assert exposure.last_run(c, 2)["finished_at"]
    assert len(job_rows(c, "exposure")) == (0 if "start" in broken else 1)


def test_a_failed_run_ends_its_job_as_failed(wc, monkeypatch):
    s, c = wc
    _server(c)
    monkeypatch.setattr(exposure, "port_targets", boom)
    assert run_exposure(s, "mm") == []
    [j] = job_rows(c, "exposure")
    assert j["state"] == "failed" and j["message"] == "The check stopped with an error." and j["finished_at"]


# ---------------------------------------------------------------- (b) a rescan asked from Sentinel

@pytest.fixture
def rc(wc):
    """Server 1 (redwood-staging) run by a probe that knows the rescan command and uploaded 20 minutes ago."""
    s, c = wc
    c.execute("UPDATE servers SET probe_info = ?, collector = 'probe', last_upload_at = ? WHERE id = 1",
              ('{"commands": ["pause", "rescan"]}', (T0 - dt.timedelta(minutes=20)).isoformat()))
    c.commit()
    return s, c


def test_rescan_job_steps(rc):
    s, c = rc
    rid = rescan.request(c, user(c, "mm"), servers.get(c, 1), now=T0)
    [j] = job_rows(c, "rescan")
    assert (j["server_id"], j["ref"], j["by_user"], j["state"], j["step"], j["done"], j["total"]) == \
        (1, str(rid), "mm", "queued", "asked", 0, 2)
    assert rescan.pick(c, servers.get(c, 1), {"commands": ["rescan"]}, now=T0) == rid
    [j] = job_rows(c, "rescan")
    assert (j["state"], j["step"], j["done"]) == ("running", "picked up by the probe", 1)
    rescan.on_upload(c, 1, now=T0 + dt.timedelta(minutes=3))
    [j] = job_rows(c, "rescan")
    assert (j["state"], j["step"], j["done"], j["message"]) == \
        ("done", "results imported", 2, "The fresh inventory is in.")


def test_an_upload_without_a_picked_rescan_changes_nothing(rc):
    s, c = rc
    rescan.request(c, user(c, "mm"), servers.get(c, 1), now=T0)
    rescan.on_upload(c, 1, now=T0)                                  # nothing was handed out yet
    rescan.on_upload(c, 2, now=T0)                                  # another server
    [j] = job_rows(c, "rescan")
    assert (j["state"], j["step"]) == ("queued", "asked")


def test_a_jobs_error_never_stops_a_rescan(rc, monkeypatch):
    s, c = rc
    break_jobs(monkeypatch, "start", "advance", "finish", "find")
    rid = rescan.request(c, user(c, "mm"), servers.get(c, 1), now=T0)
    assert rid and rescan.pick(c, servers.get(c, 1), {"commands": ["rescan"]}, now=T0) == rid
    rescan.on_upload(c, 1, now=T0 + dt.timedelta(minutes=3))
    assert rescan.state(c, 1, now=T0 + dt.timedelta(minutes=4))["state"] == "done"
    assert job_rows(c, "rescan") == []


# ---------------------------------------------------------------- (c) an approved action

@pytest.fixture
def ac(wc, monkeypatch):
    """No authenticator prompt, and the probe's project list faked (like the `meta` fixture of test_actions_server)."""
    s, c = wc
    monkeypatch.setattr(metaprobe, "view", lambda conn, settings, server: META)
    monkeypatch.setattr(actions.auth, "step_up", lambda *a, **k: "ok")
    return s, c


def approved_on_probe(s, c):
    srv = on_probe(c)                                               # server 1 run by a 2.0 probe
    aid = actions.propose(c, s, "stop_container", {"container": "alpha-php"}, "own", server=srv)
    assert job_rows(c, "action") == []                              # a proposal is not a job yet
    actions.approve(c, s, aid, user(c, "own"), "123456")
    return aid


@pytest.mark.parametrize("ok", [True, False])
def test_action_job_on_a_probe_server(ac, ok):
    s, c = ac
    aid = approved_on_probe(s, c)
    [j] = job_rows(c, "action")
    assert (j["server_id"], j["ref"], j["by_user"], j["state"], j["step"], j["done"], j["total"]) == \
        (1, aid, "own", "queued", "approved", 0, 2)
    assert [i["id"] for i in actions.pending_for(c, s, servers.get(c, 1))] == [aid]
    [j] = job_rows(c, "action")
    assert (j["state"], j["step"], j["done"]) == ("running", "sent to the server", 1)
    assert actions.record_result(c, servers.get(c, 1), aid, ok, "<b>alpha-php</b> says hello")
    [j] = job_rows(c, "action")
    assert (j["state"], j["step"], j["done"], j["message"]) == \
        (("done", "done", 2, "The server ran it.") if ok else ("failed", "failed", 1, "The server did not run it."))
    assert "alpha-php" not in json.dumps(j)                         # neither the summary nor the result text


def test_action_job_on_this_host(ac):
    s, c = ac
    aid = actions.propose(c, s, "ban_ip", {"ip": "45.148.10.7", "hours": 24}, "own")
    actions.approve(c, s, aid, user(c, "own"), "123456")
    [j] = job_rows(c, "action")
    assert (j["ref"], j["state"], j["step"], j["done"]) == (aid, "running", "sent to the server", 1)
    results = s.host_dir / "results"
    results.mkdir(parents=True, exist_ok=True)
    (results / f"{aid}.json").write_text(json.dumps({"ok": True, "detail": "banned"}))
    hostaudit.sync_requests(c, s)
    [j] = job_rows(c, "action")
    assert (j["state"], j["step"], j["done"], j["message"]) == ("done", "done", 2, "The server ran it.")


def test_a_jobs_error_never_stops_an_action(ac, monkeypatch):
    s, c = ac
    break_jobs(monkeypatch, "start", "advance", "finish", "find")
    aid = approved_on_probe(s, c)
    assert [i["id"] for i in actions.pending_for(c, s, servers.get(c, 1))] == [aid]
    assert actions.record_result(c, servers.get(c, 1), aid, True, "ok")
    assert actions.get(c, aid)["status"] == "done" and job_rows(c, "action") == []
