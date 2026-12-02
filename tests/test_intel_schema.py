from sentinel import db
from sentinel.config import Settings
from tests.roles_fixture import make_roles_db

NAMES = {"intel_articles", "intel_iocs", "traffic_patterns", "traffic_hits", "traffic_ip_hours",
         "traffic_site_hours", "traffic_shape_hours", "traffic_templates", "traffic_offsets", "traffic_samples",
         "traffic_template_days"}

def test_tables_and_column(tmp_path):
    s, c = make_roles_db(tmp_path)
    got = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert NAMES <= got
    cols = {r[1]: r for r in c.execute("PRAGMA table_info(servers)")}
    assert cols["dict_version"][4] == "0"
    wave = {r[1] for r in c.execute("PRAGMA table_info(traffic_site_hours)")}
    assert {"new_ips", "single_ips", "top_tpl", "top_tpl_reqs", "top_ua", "top_ua_reqs", "wave"} <= wave
    db.migrate_intel(c)                 # twice is harmless
    db.migrate_intel(c)

def test_key_setting_is_hidden(monkeypatch):
    monkeypatch.setenv("SENTINEL_ABUSECH_KEY", "TESTKEY0123456789")
    s = Settings()
    assert s.abusech_key == "TESTKEY0123456789"
    assert "TESTKEY0123456789" not in repr(s)
