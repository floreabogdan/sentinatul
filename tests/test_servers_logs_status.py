"""logs-part5 Task 6: the "logs" key in the probe config and in the probe's status."""
import json

from sentinel import servers
from sentinel.db import connect
from tests.test_phase23 import settings_for


def test_probe_config_has_empty_logs(tmp_path):
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    sid, token = servers.add(c, "meridian", "MERIDIAN", "192.0.2.10", 22)
    assert servers.probe_config(s, servers.get(c, sid), token)["logs"] == []


def test_status_logs_cleaned():
    out = servers.clean_status({"logs": {"sources": 2, "spool_kb": True, "sent_kb_today": -1, "x": 1,
                                         "error": "e" * 500}})
    assert out["logs"] == {"sources": 2, "error": "e" * 200}
    assert "logs" not in servers.clean_status({"logs": "broken"})
    assert "logs" in servers.STATUS_KEYS


def test_status_header_size_still_capped():
    raw = json.dumps({"version": "1.5.0", "logs": {"error": "x" * 5000}})
    assert servers.parse_status(raw) is None
    assert servers.parse_status(json.dumps({"logs": {"sources": 1}}))["logs"] == {"sources": 1}
