"""logs-part5 Task 15: probe -> Sentinel -> (CrowdSec, faked) -> the alert on the server it came from."""
import datetime as dt
import json

from sentinel import mailer, remotelogs, servers, threats
from sentinel.db import connect
from tests.test_logs_api import api  # noqa: F401  (fixture)
from tests.test_probe import PROBE, _load
from tests.test_threats_servers import alert, ev


def test_probe_to_alert_end_to_end(api, tmp_path, monkeypatch):
    probe = _load(PROBE, "sentinel_probe_e2e")
    root = tmp_path / "host"
    (root / "var/log/nginx").mkdir(parents=True)
    monkeypatch.setattr(probe, "HOST_ROOT", str(root))
    now = dt.datetime.now(dt.timezone.utc)
    line = (f'203.0.113.5 - - [{now.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET /admin?id=1%27%20OR%201=1'
            f'&token=s3cret HTTP/1.1" 404 5 "-" "sqlmap"')
    (root / "var/log/nginx/access.log").write_text(line + "\n")
    state = tmp_path / "state"
    state.mkdir()
    cfg = {"logs": [{"id": "web", "type": "nginx", "reader": "file", "path": "/var/log/nginx/access.log"}],
           "url": "https://sentinel", "token": api["meridian"]}

    def http(c, path, data):                       # the probe's transport -> the real route
        r = api["tc"].post(path, content=data, headers={"Authorization": f"Bearer {c['token']}",
                                                        "Content-Type": "application/gzip"})
        return r.status_code, {k.lower(): v for k, v in r.headers.items()}, r.content

    assert probe.run_logs(cfg, state, http=http, now=now) == 0
    assert probe.spool_files(state) == [] and probe.load_log_state(state)["error"] == ""
    assert probe.load_log_state(state)["budget_mb"] == 100

    base = remotelogs.logs_dir(api["s"])
    got = [p for p in (base / "meridian" / "nginx").rglob("*") if p.is_file()]
    assert len(got) == 1
    stored = got[0].read_text()
    assert "sqlmap" in stored and "s3cret" not in stored and "token=***" in stored

    # CrowdSec read that file (the sentinel-server parser tags the events with the folder name)
    class Lapi:
        def alerts(self, since):
            return [alert("e2e-1", [ev("meridian", path="/admin")], ip="203.0.113.5")]

    sent = []
    monkeypatch.setattr(mailer, "send", lambda settings, subject, *a, **k: sent.append(subject))
    c = connect(api["s"].db_path)
    threats.poll(c, Lapi())
    row = c.execute("SELECT server_id, ip FROM cs_alerts WHERE uuid = 'e2e-1'").fetchone()
    assert tuple(row) == (api["meridian_id"], "203.0.113.5")
    ev_row = dict(c.execute("SELECT * FROM events WHERE source = 'crowdsec'").fetchone())
    assert ev_row["server_id"] == api["meridian_id"]
    server = servers.get(c, api["meridian_id"])
    subject = mailer._send_event_mail(c, api["s"], "a@b.c", [ev_row], "", server)
    assert subject.startswith(mailer.subject_prefix(server))
    intake = c.execute("SELECT source_id, lines FROM log_intake WHERE server_id = ?", (api["meridian_id"],)).fetchall()
    assert [tuple(r) for r in intake] == [("web", 1)]
    c.close()
    assert json.loads(json.dumps(probe.logs_status(cfg, state)))["sources"] == 1
