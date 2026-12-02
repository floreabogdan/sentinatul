import datetime as dt
import gzip

from sentinel import feeds, geo
from sentinel.config import Settings
from sentinel.db import connect

CSV = "1.0.0.0,1.0.0.255,AU\n66.77.64.0,66.77.95.255,RO\n2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,DE\n"


def settings(tmp_path):
    return Settings(db_path=tmp_path / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)


def test_feed_url_uses_previous_month_on_first_days():
    assert geo.feed_url(dt.date(2026, 11, 25)).endswith("dbip-country-lite-2026-11.csv.gz")
    assert geo.feed_url(dt.date(2026, 1, 2)).endswith("dbip-country-lite-2025-12.csv.gz")
    assert geo.feed_url(dt.date(2026, 1, 3)).endswith("dbip-country-lite-2026-01.csv.gz")
    assert any(f.name == "dbip-country" for f in feeds.registry())


def test_parse_and_lookup(tmp_path):
    s = settings(tmp_path)
    c = connect(s.db_path)
    raw = tmp_path / "f.csv.gz"
    raw.write_bytes(gzip.compress(CSV.encode()))
    assert geo.parse(c, raw) == 3
    assert (tmp_path / "geo.db").exists()
    assert geo.country(s, "66.77.77.30") == "RO"
    assert geo.country(s, "::ffff:1.0.0.7") == "AU"
    assert geo.country(s, "2001:db8:1::5") == "DE"
    assert geo.country(s, "8.8.8.8") is None
    assert geo.country(s, "testclient") is None
    assert geo.country_name("de") == "Germany (DE)" and geo.country_name(None) == "unknown"
    # a broken file keeps the previous data
    bad = tmp_path / "bad.csv"
    bad.write_text("garbage\n")
    try:
        geo.parse(c, bad)
    except ValueError:
        pass
    assert geo.country(s, "66.77.77.30") == "RO"


def test_no_geo_db_means_unknown(tmp_path):
    assert geo.country(settings(tmp_path), "66.77.77.30") is None
