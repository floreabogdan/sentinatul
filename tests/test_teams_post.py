import json

import httpx

from sentinel import teams

URL = ("https://prod-12.westeurope.logic.azure.com:443/workflows/abc123/triggers/manual/paths/invoke"
       "?api-version=2016-06-01&sig=S3cr3tSigValue9")
CARD = teams.card("t", "high", [], "", "")


def client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_post_sends_the_envelope():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(202)
    assert teams.post(URL, CARD, client=client(handler)) == (202, "")
    assert len(seen) == 1 and seen[0].method == "POST"
    assert seen[0].url.host == "prod-12.westeurope.logic.azure.com" and seen[0].url.params["sig"] == "S3cr3tSigValue9"
    assert seen[0].headers["content-type"] == "application/json"
    assert json.loads(seen[0].content) == teams.message(CARD)


def test_200_is_success_too():
    assert teams.post(URL, CARD, client=client(lambda request: httpx.Response(200, text="ok"))) == (200, "")


def test_error_text_never_holds_the_link():
    def handler(request):
        return httpx.Response(500, text=f"failed for {URL}\nsig S3cr3tSigValue9 " + "x" * 500)
    status, err = teams.post(URL, CARD, client=client(handler))
    assert status == 500 and err.startswith("failed for [link] sig [link]") and len(err) == 120
    assert URL not in err and "S3cr3tSigValue9" not in err and "abc123" not in err and "\n" not in err


def test_redirect_is_not_followed():
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://evil.example/steal"})
    status, err = teams.post(URL, CARD, client=client(handler))
    assert status == 302 and len(calls) == 1


def test_post_never_raises():
    def refused(request):
        raise httpx.ConnectError(f"cannot reach {URL}")

    def slow(request):
        raise httpx.ReadTimeout("timed out")

    def broken(request):
        raise RuntimeError(URL)
    assert teams.post(URL, CARD, client=client(refused)) == (0, "ConnectError")
    assert teams.post(URL, CARD, client=client(slow)) == (0, "ReadTimeout")
    assert teams.post(URL, CARD, client=client(broken)) == (0, "RuntimeError")


def test_post_refuses_a_bad_link_without_a_request():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(202)
    for bad in ("http://prod-12.westeurope.logic.azure.com/x", "https://10.0.0.5/x", "https://evil.example/x", "", None):
        assert teams.post(bad, CARD, client=client(handler)) == (0, "link refused")
    assert calls == []


def test_post_without_a_client_uses_10_seconds_and_no_redirects(monkeypatch):
    seen = {}

    class Fake:
        def __init__(self, **kw):
            seen.update(kw)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, json=None):
            seen["url"], seen["json"] = url, json
            return httpx.Response(202)
    monkeypatch.setattr(teams.httpx, "Client", Fake)
    assert teams.post(URL, CARD) == (202, "")
    assert seen == {"timeout": 10.0, "follow_redirects": False, "url": URL, "json": teams.message(CARD)}
