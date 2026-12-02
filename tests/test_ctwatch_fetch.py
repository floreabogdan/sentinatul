"""One crt.sh request (next6 plan 03, Task 5): the URL, the caps, every failure is None. No network."""
import json

import httpx
import pytest

from sentinel import ctwatch

SITE = "shop.example.com"
GOOD = json.dumps([{"issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": SITE, "name_value": SITE,
                    "serial_number": "0a01", "not_before": "2026-10-11T00:05:44",
                    "not_after": "2027-01-09T00:05:43"}]).encode()
HTML = b"<html><body><h1>502 Bad Gateway</h1></body></html>"


def boom(url):
    raise httpx.ReadTimeout("slow")


def test_one_request_with_the_right_url():
    urls = []

    def get(url):
        urls.append(url)
        return 200, GOOD
    certs = ctwatch.fetch(SITE, get=get)
    assert urls == ["https://crt.sh/?q=shop.example.com&output=json&exclude=expired"]
    assert [c["serial"] for c in certs] == ["0a01"] and certs[0]["issuer"] == "Let's Encrypt"


@pytest.mark.parametrize("get", [
    lambda url: (502, HTML),
    lambda url: (404, HTML),
    lambda url: (200, HTML),
    lambda url: (200, b'{"error": "x"}'),
    lambda url: (302, b""),
    lambda url: (200, b"[" + b" " * 3_000_000 + b"]"),         # 3 MB: over the cap, although it is valid JSON
    boom,
])
def test_failures_are_none(get):
    assert ctwatch.fetch(SITE, get=get) is None


def test_default_get_stops_reading_at_the_cap():
    def handler(request):
        assert request.headers["user-agent"] == ctwatch.UA
        return httpx.Response(200, content=b"x" * 3_000_000)
    status, body = ctwatch._get("https://crt.sh/?q=x", transport=httpx.MockTransport(handler))
    assert status == 200 and ctwatch.MAX_BODY < len(body) <= ctwatch.MAX_BODY + 65_536


def test_default_get_follows_no_redirect():
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://elsewhere.example/"})
    status, body = ctwatch._get("https://crt.sh/?q=x", transport=httpx.MockTransport(handler))
    assert status == 302 and seen == ["https://crt.sh/?q=x"]
