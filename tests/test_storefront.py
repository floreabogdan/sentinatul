"""Storefront script & form-action inventory (sentinel/storefront.py, research idea #3). No network: pages are
strings, DNS is a lambda."""
import re
from pathlib import Path

from sentinel import storefront
from tests.roles_fixture import make_roles_db

HOME = """<html><head>
<script src="https://www.googletagmanager.com/gtm.js?id=GTM-X"></script>
<script src="/static/frontend/app.js"></script>
<script src="//cdn.shop.example.com/x.js"></script>
<script>var FORM_KEY = 'abc';</script>
<script src="https://googletagrnanager.com/gtm.js"></script>
<script src='https://sub.cdns.space/a.js'></script>
</head><body>
<form action="https://pay.acme-payments.example/checkout"></form>
<form action="/newsletter/subscriber/new/"></form>
<form action="javascript:void(0)"></form>
</body></html>"""


def test_probe_script_hosts_kept_in_sync():
    src = (Path(__file__).parents[1] / "probe" / "indicators.py").read_text()
    m = re.search(r"SCRIPT_HOSTS = \((.*?)\)", src, re.S)
    assert set(re.findall(r'"([^"]+)"', m.group(1))) == set(storefront.SCRIPT_HOSTS)


def test_magecart_list_hosts_parents_and_url_prefixes():
    assert storefront.magecart_hit("https://cdns.space/x.js") == "cdns.space"
    assert storefront.magecart_hit("https://a.b.cdns.space/x.js") == "cdns.space"          # every parent
    assert storefront.magecart_hit("https://notcdns.space/x.js") == ""
    # a host/path entry is a hacked shop: only that URL, never the whole host
    assert storefront.magecart_hit("https://savemoneyoffice.com/js/varien/print.js")
    assert storefront.magecart_hit("https://savemoneyoffice.com/js/other.js") == ""
    hosts, prefixes = storefront.magecart()
    assert len(hosts) > 10000 and not any(h.startswith("/") for h in hosts)


def test_lookalike():
    known = list(storefront.SCRIPT_HOSTS) + list(storefront.SIBLINGS)
    assert "letters" in storefront.lookalike("googletagrnanager.com", known)
    assert "another domain ending" in storefront.lookalike("google-analytics.cc", known)
    assert "word added" in storefront.lookalike("stripe-js.com", known)
    assert "punycode" in storefront.lookalike("xn--googl-fsa.com", known)
    for good in ("www.googletagmanager.com", "js.stripe.com", "cdn.jsdelivr.net", "fonts.gstatic.com",
                 "static.klaviyo.com", "connect.facebook.net"):
        assert storefront.lookalike(good, known) == "", good
    assert storefront.dl_distance("ab", "ba") == 1 and storefront.dl_distance("kitten", "sitting") == 3


def test_extract_and_inventory_external_only():
    inv = storefront.inventory("shop.example.com", [("https://shop.example.com/", HOME)])
    assert set(inv["scripts"]) == {"www.googletagmanager.com", "googletagrnanager.com", "sub.cdns.space"}
    assert set(inv["forms"]) == {"pay.acme-payments.example"}
    assert len(inv["inline"]) == 1 and len(inv["inline"][0]) == 64


def test_judge_findings():
    inv = storefront.inventory("shop.example.com", [("https://shop.example.com/", HOME)])
    dns = {"googletagrnanager.com": "nxdomain"}
    got = storefront.judge("shop.example.com", inv, storefront.SCRIPT_HOSTS, set(), lambda h: dns.get(h, "ok"))
    keys = {f["check_key"]: f["severity"] for f in got}
    assert keys == {"script-magecart:sub.cdns.space": "critical", "script-lookalike:googletagrnanager.com": "high",
                    "script-nxdomain:googletagrnanager.com": "high", "form-new:pay.acme-payments.example": "medium"}
    # accepted: no "new" / look-alike finding, but a Magecart host stays critical
    acc = {("form", "pay.acme-payments.example"), ("script", "sub.cdns.space"), ("script", "googletagrnanager.com")}
    got = storefront.judge("shop.example.com", inv, storefront.SCRIPT_HOSTS, acc, lambda h: "ok")
    assert {f["check_key"] for f in got} == {"script-magecart:sub.cdns.space"}


def test_first_inventory_is_the_baseline_then_new_hosts_and_accept(tmp_path):
    s, c = make_roles_db(tmp_path)
    page = '<script src="https://cdn.widget.example/a.js"></script>'
    inv = storefront.inventory("shop.example.com", [("https://shop.example.com/", page)])
    found = storefront.judge("shop.example.com", inv, [], set(), lambda h: "ok")
    assert [f["check_key"] for f in found] == ["script-new:cdn.widget.example"]
    storefront.store(c, 2, "shop.example.com", inv, found)
    assert found == []                                         # first inventory: accepted as the baseline
    assert storefront.accepted(c, 2, "shop.example.com") == {("script", "cdn.widget.example")}
    inv2 = storefront.inventory("shop.example.com", [("https://shop.example.com/",
                                                     page + '<script src="https://other.example/b.js"></script>')])
    found = storefront.judge("shop.example.com", inv2, [], storefront.accepted(c, 2, "shop.example.com"),
                             lambda h: "ok")
    storefront.store(c, 2, "shop.example.com", inv2, found)
    assert [f["check_key"] for f in found] == ["script-new:other.example"]
    assert storefront.accept(c, 2, "shop.example.com", "script", "other.example", "mm")
    assert not storefront.accept(c, 2, "shop.example.com", "script", "never.example", "mm")
    assert ("script", "other.example") in storefront.accepted(c, 2, "shop.example.com")
