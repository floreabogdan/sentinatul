# tests/test_traffic_score.py
import re

import pytest

from sentinel import traffic

SRC = traffic.Source("shop.test")
ROWS = [{"id": 1, "kind": "path", "value": "/app/etc/env.php", "family": "sensitive-file", "severity": "critical", "state": "approved"},
        {"id": 2, "kind": "suffix", "value": ".env", "family": "sensitive-file", "severity": "high", "state": "approved"},
        {"id": 3, "kind": "prefix", "value": "/wp-content/plugins/", "family": "scanner", "severity": "low", "state": "auto"},
        {"id": 4, "kind": "contains", "value": "estimateshippingmethod", "family": "magento-exploit", "severity": "medium", "state": "approved"},
        {"id": 5, "kind": "ua", "value": "evilbot/", "family": "scanner", "severity": "low", "state": "approved"},
        {"id": 6, "kind": "path", "value": ".*", "family": "other", "severity": "high", "state": "approved"}]   # invalid: skipped

def R(target="/", status=200, method="GET", ua="Mozilla/5.0 Chrome/131"):
    return traffic.parse(f'203.0.113.7 - - [26/Nov/2026:10:00:00 +0000] "{method} {target} HTTP/1.1" {status} 1 "-" "{ua}"', SRC)

M = traffic.Matcher.of(ROWS)
F = traffic.Facts()

@pytest.mark.parametrize("req, facts, points", [
    (R("/"), F, 0),
    (R("/app/etc/env.php", 404), F, 60),
    (R("/app/etc/env.php", 200), F, 100),                                   # 60 + 40 answered
    (R("/x/.env", 403), F, 45),
    (R("/wp-content/plugins/x/readme.txt", 404), F, 20),                    # auto row
    (R("/rest/V1/carts/1/estimateShippingMethod"), F, 70),                  # 30 + 40 (magento-exploit, 2xx)
    (R("/a?q=1%27%20UNION%20SELECT%201"), F, 35),
    (R("/a?f=%252e%252e%252fetc%252fpasswd"), F, 35),                      # double-encoded, counted once
    (R("/", ua="sqlmap/1.8"), F, 30),
    (R("/", ua="curl/8.5"), F, 10),
    (R("/", ua="-"), F, 10),
    (R("/", method="PROPFIND"), F, 10),
    (R("/", ua="EvilBot/2"), F, 15),
    (R("/"), traffic.Facts(intel=True, elsewhere=True), 30),
    (R("/app/etc/env.php", 404), traffic.Facts(good=True), 20),
    (R("/"), traffic.Facts(good=True), 0),
])
def test_points_table(req, facts, points):
    assert traffic.score(req, M, facts).points == points

def test_two_patterns_count_once_and_attack_ids():
    s = traffic.score(R("/app/etc/env.php/.env", 200), M, F)      # rows 2 (suffix) only: exact path differs
    assert s.pattern_ids == (2,) and s.attack_ids == (2,) and s.points == 85
    s = traffic.score(R("/app/etc/env.php", 500), M, F)
    assert s.attack_ids == () and "answered" not in s.reasons

def test_cap():
    s = traffic.score(R("/app/etc/env.php?x=../", 200, "DELETE", "nikto"), M, traffic.Facts(intel=True, elsewhere=True))
    assert s.points == traffic.CAP

def test_invalid_rows_skipped_and_no_regex_compiled(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("a dictionary value was compiled")
    monkeypatch.setattr(re, "compile", boom)
    m = traffic.Matcher.of(ROWS)
    assert m.match(".*", "", "") == [] and [r["id"] for r in m.match("/app/etc/env.php", "", "")] == [1]

def test_hostile_text_is_linear():
    import time
    t0 = time.perf_counter()
    traffic.score(R("/" + "%25" * 3000 + "union"), M, F)
    assert time.perf_counter() - t0 < 0.5

def test_hour_flags():
    assert traffic.hour_flags(30, 24, 3) == (20, "probe")
    assert traffic.hour_flags(29, 29, 3) == (0, "")
    assert traffic.hour_flags(1000, 0, 250) == (0, "crawl,flood")
    assert traffic.hour_flags(1200, 1100, 300) == (20, "probe,crawl,flood")

def test_ua_class():
    assert [traffic.ua_class(u) for u in ("nuclei - x", "Go-http-client/1.1", "", "Mozilla/5.0")] == ["tool", "scripted", "empty", "browser"]
