"""crt.sh answer -> certificates of one site (next6 plan 03, Task 4). Everything in the body is hostile input."""
import json
import sqlite3

import pytest

from sentinel import ctwatch

from tests.roles_fixture import make_roles_db

SITE = "shop.example.com"
SAMPLE = [
    {"issuer_ca_id": 431054, "issuer_name": "C=US, O=Let's Encrypt, CN=YE2", "common_name": "estimates.preview.example",
     "name_value": "estimates.preview.example", "id": 29997997094, "not_before": "2026-10-11T00:05:44",
     "not_after": "2027-01-09T00:05:43", "serial_number": "05d50b82ef46e462d2beb280f5f790436895", "result_count": 2},
    {"issuer_ca_id": 431055, "issuer_name": "C=US, O=Let's Encrypt, CN=YR2", "common_name": "docs.preview.example",
     "name_value": "docs.preview.example", "id": 29986543210, "not_before": "2026-10-10T08:43:17",
     "not_after": "2027-01-08T08:43:16", "serial_number": "06cf4726b638683ffd07336c7007ca47ef2f", "result_count": 2},
    {"issuer_ca_id": 431056, "issuer_name": "C=US, O=Let's Encrypt, CN=YR1", "common_name": "rabbitmq.preview.example",
     "name_value": "rabbitmq.preview.example", "id": 29975432109, "not_before": "2026-10-09T07:12:01",
     "not_after": "2027-01-07T07:12:00", "serial_number": "0589b65432d2a36535c839d52857d20f6965", "result_count": 2},
]


def body(rows) -> bytes:
    return json.dumps(rows).encode()


def row(serial="0a01", names=SITE, issuer="C=US, O=Let's Encrypt, CN=R11", **kw):
    first = names.split("\n")[0] if isinstance(names, str) else names
    return {"issuer_ca_id": 1, "issuer_name": issuer, "common_name": first, "name_value": names, "id": 1,
            "not_before": "2026-10-11T00:05:44", "not_after": "2027-01-09T00:05:43", "serial_number": serial,
            "result_count": 2, **kw}


def serials(certs):
    return [c["serial"] for c in certs]


def test_table(tmp_path):
    s, c = make_roles_db(tmp_path)
    assert [r[1] for r in c.execute("PRAGMA table_info(ct_certs)")] == [
        "id", "server_id", "site", "serial", "issuer", "names", "not_before", "not_after", "first_seen", "baseline"]
    ins = ("INSERT INTO ct_certs (server_id, site, serial, issuer, names, first_seen)"
           " VALUES (2, 's.example.com', '0a', 'X', '[]', '2026-11-30T03:00:00+00:00')")
    c.execute(ins)
    assert c.execute("SELECT baseline FROM ct_certs").fetchone()[0] == 0
    with pytest.raises(sqlite3.IntegrityError):
        c.execute(ins)                                   # UNIQUE (server_id, site, serial)


def test_sample_gives_the_site_its_own_certificate():
    assert ctwatch.parse(body(SAMPLE), "estimates.preview.example") == [{
        "serial": "05d50b82ef46e462d2beb280f5f790436895", "issuer": "Let's Encrypt",
        "names": ["estimates.preview.example"], "not_before": "2026-10-11T00:05:44", "not_after": "2027-01-09T00:05:43"}]
    assert serials(ctwatch.parse(body(SAMPLE), "docs.preview.example")) == ["06cf4726b638683ffd07336c7007ca47ef2f"]
    assert ctwatch.parse(body(SAMPLE), "other.preview.example") == []
    assert ctwatch.parse(b"[]", SITE) == []              # an empty list is an answer, not a failure


def test_wildcard_of_the_same_parent_counts():
    rows = [row("0a01", names="*.example.com\nexample.com")]
    assert serials(ctwatch.parse(body(rows), "shop.example.com")) == ["0a01"]
    assert serials(ctwatch.parse(body(rows), "example.com")) == ["0a01"]
    assert ctwatch.parse(body(rows), "a.shop.example.com") == []
    assert ctwatch.parse(body(rows), "shop.example.org") == []


def test_precertificate_and_certificate_are_one_row():
    rows = [row("0A01", id=1), row("0a01", id=2), row("0a02", id=3)]
    assert serials(ctwatch.parse(body(rows), SITE)) == ["0a01", "0a02"]


@pytest.mark.parametrize("name, want", [
    ("C=US, O=Let's Encrypt, CN=YE2", "Let's Encrypt"),
    ('C=US, O="Cloudflare, Inc.", CN=Cloudflare TLS Issuing ECC CA 1', "Cloudflare, Inc."),
    ("CN=Some CA, OU=Web, O=Acme", "Acme"),
    ("OU=Web, CN=Only A Unit", "OU=Web, CN=Only A Unit"),
    ("C=US, O=, CN=Empty Org", "C=US, O=, CN=Empty Org"),
    ("O=Evil\r\nCA\x00, CN=x", "Evil CA"),
    ("CN=" + "x" * 300, ("CN=" + "x" * 300)[:120]),
    ("O=" + "y" * 300, "y" * 120),
])
def test_issuer(name, want):
    assert ctwatch.issuer(name) == want


@pytest.mark.parametrize("raw", [
    b"<html><body><h1>502 Bad Gateway</h1></body></html>", b"", b"not json", b"\xff\xfe\x00", b"[" * 100_000])
def test_html_body_is_not_an_answer(raw):
    assert ctwatch.parse(raw, SITE) is None


@pytest.mark.parametrize("raw", [b'{"error": "rate limited"}', b"null", b'"text"', b"7", b"true"])
def test_json_object_is_not_an_answer(raw):
    assert ctwatch.parse(raw, SITE) is None


def test_rows_with_missing_keys_are_skipped():
    def without(r, *keys):
        return {k: v for k, v in r.items() if k not in keys}
    rows = [{}, None, "text", 7, ["list"],
            without(row("0a02"), "issuer_name"), without(row("0a03"), "serial_number"),
            without(row("0a04"), "name_value", "common_name"),
            row(12345), row("zz; DROP TABLE ct_certs"), row("0a" * 40), row("0a05", issuer=""),
            row("0a06", issuer=None), row("0a07", name_value=None, common_name=None),
            row("0a08", name_value=["shop.example.com"], common_name={"a": 1}),
            row("0a01")]
    assert serials(ctwatch.parse(body(rows), SITE)) == ["0a01"]


def test_names_are_cleaned():
    names = "Shop.Example.COM \n<script>alert(1)</script>\n*.example.com\nwww.example.com\n\n-bad-.example.com"
    got = ctwatch.parse(body([row("0a01", names=names)]), SITE)
    assert got[0]["names"] == ["shop.example.com", "*.example.com", "www.example.com"]


def test_names_are_cut_to_50_and_keep_the_site():
    names = "\n".join([f"a{i}.example.com" for i in range(200)] + [SITE])
    got = ctwatch.parse(body([row("0a01", names=names)]), SITE)
    assert len(got[0]["names"]) == 50 and got[0]["names"][0] == SITE


def test_bad_dates_become_none():
    got = ctwatch.parse(body([row("0a01", not_before="<b>soon</b>", not_after=20270109),
                              row("0a02", not_before="2026-10-11T00:05:44.123", not_after=None)]), SITE)
    assert (got[0]["not_before"], got[0]["not_after"]) == (None, None)
    assert (got[1]["not_before"], got[1]["not_after"]) == ("2026-10-11T00:05:44", None)


def test_ten_thousand_rows_use_the_first_300():
    rows = [row(f"{i:04x}") for i in range(10_000)]
    got = ctwatch.parse(body(rows), SITE)
    assert serials(got) == [f"{i:04x}" for i in range(300)]
