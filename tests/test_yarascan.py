"""Server-side YARA on captured samples (sentinel/yarascan.py): capability check, one scan per rule set, credit."""
import datetime as dt
import hashlib
from pathlib import Path

from sentinel import status, yarascan
from sentinel.config import Settings
from sentinel.db import connect
from sentinel.indicators import samples_dir


def test_capability_and_rule_credit(monkeypatch):
    monkeypatch.setattr(yarascan.importlib.util, "find_spec", lambda name: None)
    monkeypatch.setattr(yarascan.shutil, "which", lambda name: None)
    assert yarascan.engine() is None
    assert yarascan.status_note()[1].startswith("YARA not installed")
    monkeypatch.setattr(yarascan.shutil, "which", lambda name: "/usr/bin/yr")
    assert yarascan.engine() == "yara-x"
    who = yarascan.authors()
    assert who["Webshell_in_image"] == "@bartblaze" and who["EXT_WEBSHELL_PHP_Generic"].startswith("Arnim Rupp")
    p = Path("/data/samples/shop/ab")
    assert yarascan.parse_yr(f"EXT_WEBSHELL_PHP_Generic {p}\nother /x/y\n", p) == ["EXT_WEBSHELL_PHP_Generic"]


def test_scan_once_per_ruleset_with_author_in_event(tmp_path, monkeypatch):
    s = Settings(db_path=tmp_path / "t.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)
    c = connect(s.db_path)
    c.execute("INSERT INTO servers(id, slug, name, enabled) VALUES(2, 'shop', 'Shop', 1)")
    body = b"<?php eval($_POST['x']);"
    sha = hashlib.sha256(body).hexdigest()
    d = samples_dir(s, "shop")
    d.mkdir(parents=True)
    (d / sha).write_bytes(body)
    c.execute("INSERT INTO indicators(server_id, key, area, rule, severity, path, sample, scope, first_seen, last_seen)"
              " VALUES(2, 'k1', 'webroot', 'php-eval', 'high', '/var/www/shop/pub/x.php', ?, 'server', 't', 't')", (sha,))
    c.commit()
    assert yarascan.scan(c, s, how=None) == {"skipped": "YARA not installed"}
    seen = []
    hit = lambda p: seen.append(p) or ["EXT_WEBSHELL_PHP_Generic"]       # noqa: E731
    assert yarascan.scan(c, s, how="yara-x", matcher=hit)["matched"] == 1
    assert yarascan.scan(c, s, how="yara-x", matcher=hit)["scanned"] == 0 and len(seen) == 1   # once per rule set
    ev = c.execute("SELECT * FROM events WHERE kind = 'yara_match'").fetchone()
    assert ev["severity"] == "critical" and ev["server_id"] == 2 and "Arnim Rupp" in ev["detail"]
    assert "Detection Rule License" in ev["detail"] and yarascan.results(c, 2) == {sha: ["EXT_WEBSHELL_PHP_Generic"]}
    monkeypatch.setattr(yarascan, "engine", lambda: None)
    row = status.intel_checks(c, s, dt.datetime.now(dt.timezone.utc))[1]
    assert not row["applies"] and "YARA not installed" in row["note"]
