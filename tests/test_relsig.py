"""probe/relsig.py: the stdlib RSA release verifier (the probe's trust anchor), checked against OpenSSL."""
from __future__ import annotations

import hashlib
import json

import pytest

from .relsig_util import load_relsig, make_key, openssl_sign

relsig = load_relsig()

# spec §3.2, with sha256 = 64 × "a"
EXAMPLE = {"format": 1, "version": "1.2.0", "seq": 7, "sha256": "a" * 64, "size": 81234,
           "min_python": "3.9", "min_from_seq": 5, "needs_reinstall": False,
           "released_at": "2026-12-01T10:00:00Z", "changelog": "- one\n- two"}


def raw(m: dict) -> bytes:
    return (json.dumps(m, indent=1, sort_keys=True) + "\n").encode()


@pytest.fixture(scope="module")
def k(tmp_path_factory):
    pem, n = make_key(tmp_path_factory.mktemp("relsig"))
    return {"pem": pem, "n": n, "key": relsig.load_key(relsig.key_json(n).encode())}


@pytest.fixture(scope="module")
def other(tmp_path_factory):
    """A second, unrelated 3072-bit key."""
    pem, n = make_key(tmp_path_factory.mktemp("relsig-other"))
    return {"pem": pem, "n": n}


def key_doc(modulus: int, **over) -> bytes:
    """release-key.json for any modulus size (key_json itself only takes 3072-bit ones)."""
    nbytes = (modulus.bit_length() + 7) // 8
    d = {"alg": relsig.ALG, "n": format(modulus, "x"), "e": 65537,
         "id": hashlib.sha256(modulus.to_bytes(nbytes, "big")).hexdigest()}
    d.update(over)
    return json.dumps(d).encode()


# --- verify -----------------------------------------------------------------------------------

def test_constants():
    assert relsig.ALG == "rsa-pkcs1v15-sha256"
    assert (relsig.KEY_BITS, relsig.SIG_LEN) == (3072, 384)
    assert relsig.MAX_PROBE == 2 * 1024 * 1024 and relsig.MAX_MANIFEST == 64 * 1024


def test_verify_accepts_openssl_signature(k):
    msg = raw(EXAMPLE)
    assert relsig.verify(k["key"], msg, openssl_sign(k["pem"], msg)) is None


def test_verify_refuses_tampered_message(k):
    msg = raw(EXAMPLE)
    sig = openssl_sign(k["pem"], msg)
    bad = bytearray(msg)
    bad[10] ^= 1
    with pytest.raises(relsig.SigError):
        relsig.verify(k["key"], bytes(bad), sig)


def test_verify_refuses_tampered_signature(k):
    msg = raw(EXAMPLE)
    sig = bytearray(openssl_sign(k["pem"], msg))
    sig[-1] ^= 1
    with pytest.raises(relsig.SigError):
        relsig.verify(k["key"], msg, bytes(sig))


def test_verify_refuses_wrong_key(k, other):
    msg = raw(EXAMPLE)
    with pytest.raises(relsig.SigError):
        relsig.verify(k["key"], msg, openssl_sign(other["pem"], msg))


@pytest.mark.parametrize("cut", ["short", "long", "empty", "str", "none"])
def test_verify_refuses_bad_lengths(k, cut):
    msg = raw(EXAMPLE)
    sig = openssl_sign(k["pem"], msg)
    bad = {"short": sig[:-1], "long": sig + b"\0", "empty": b"", "str": sig.hex(), "none": None}[cut]
    with pytest.raises(relsig.SigError):
        relsig.verify(k["key"], msg, bad)


def test_verify_refuses_leading_zero_padded_signature(k):
    """385 bytes whose integer value is the right one: still a length error, never accepted."""
    msg = raw(EXAMPLE)
    with pytest.raises(relsig.SigError):
        relsig.verify(k["key"], msg, b"\0" + openssl_sign(k["pem"], msg))


@pytest.mark.parametrize("value", ["n", "n+1", "max"])
def test_verify_refuses_sig_ge_modulus(k, value):
    n = k["n"]
    s = {"n": n, "n+1": n + 1, "max": (1 << 3072) - 1}[value]
    with pytest.raises(relsig.SigError):
        relsig.verify(k["key"], b"x", s.to_bytes(384, "big"))


@pytest.mark.parametrize("s", [0, 1])
def test_verify_refuses_trivial_signatures(k, s):
    with pytest.raises(relsig.SigError):
        relsig.verify(k["key"], b"x", s.to_bytes(384, "big"))


def test_verify_refuses_sha1_signature(k):
    msg = raw(EXAMPLE)
    with pytest.raises(relsig.SigError):
        relsig.verify(k["key"], msg, openssl_sign(k["pem"], msg, "sha1"))


def test_verify_refuses_sha512_signature(k):
    msg = raw(EXAMPLE)
    with pytest.raises(relsig.SigError):
        relsig.verify(k["key"], msg, openssl_sign(k["pem"], msg, "sha512"))


@pytest.mark.parametrize("case", ["e3", "e_bool", "n2048", "n_str", "no_n", "not_dict"])
def test_verify_refuses_weak_or_handmade_key(k, n2048, case):
    """verify() checks the key itself: a wrong dict fails closed with SigError, never verifies."""
    msg = raw(EXAMPLE)
    sig = openssl_sign(k["pem"], msg)
    key = {"e3": dict(k["key"], e=3), "e_bool": dict(k["key"], e=True), "n2048": dict(k["key"], n=n2048),
           "n_str": dict(k["key"], n=format(k["n"], "x")), "no_n": {"e": 65537}, "not_dict": None}[case]
    with pytest.raises(relsig.SigError):
        relsig.verify(key, msg, sig)


def test_check_release_sizes_before_hashing(k, monkeypatch):
    """A huge manifest or probe file is refused before any signature or hash work."""
    def boom(*a):
        raise AssertionError("verify must not run")
    monkeypatch.setattr(relsig, "verify", boom)
    with pytest.raises(relsig.SigError, match="manifest"):
        relsig.check_release(k["key"], b" " * (relsig.MAX_MANIFEST + 1), b"s" * 384, b"p")
    with pytest.raises(relsig.SigError, match="probe file"):
        relsig.check_release(k["key"], raw(EXAMPLE), b"s" * 384, b"p" * (relsig.MAX_PROBE + 1))


def test_verify_refuses_non_bytes_message(k):
    msg = raw(EXAMPLE)
    with pytest.raises(relsig.SigError):
        relsig.verify(k["key"], msg.decode(), openssl_sign(k["pem"], msg))


# --- keys -------------------------------------------------------------------------------------

def test_key_json_roundtrip(k):
    text = relsig.key_json(k["n"])
    assert text.endswith("\n")
    key = relsig.load_key(text.encode())
    assert key == {"alg": relsig.ALG, "n": k["n"], "e": 65537, "id": relsig.key_id(k["n"])}
    assert key["id"] == hashlib.sha256(k["n"].to_bytes(384, "big")).hexdigest()
    assert json.loads(text) == {"alg": "rsa-pkcs1v15-sha256", "n": format(k["n"], "x"), "e": 65537,
                                "id": key["id"]}


@pytest.fixture(scope="module")
def n2048(tmp_path_factory):
    return make_key(tmp_path_factory.mktemp("relsig-2048"), bits=2048)[1]


@pytest.fixture(scope="module")
def n4096(tmp_path_factory):
    return make_key(tmp_path_factory.mktemp("relsig-4096"), bits=4096)[1]


def _key_case(case, n, other_n, n2048, n4096) -> bytes:
    hx = format(n, "x")
    if case == "alg":
        return key_doc(n, alg="rsa-pss-sha256")
    if case == "e3":
        return key_doc(n, e=3)
    if case == "e_str":
        return key_doc(n, e="65537")
    if case == "e_bool":
        return key_doc(n, e=True)
    if case == "e_float":
        return key_doc(n, e=65537.0)
    if case == "2048":
        return key_doc(n2048)                    # its own id is right, the size is not
    if case == "4096":
        return key_doc(n4096)
    if case == "even_n":
        return key_doc(n, n=format(n - 1, "x"), id=relsig.key_id(n - 1))
    if case == "wrong_id":
        return key_doc(n, id="0" * 64)
    if case == "id_other_key":
        return key_doc(n, id=relsig.key_id(other_n))
    if case == "non_hex_n":
        return key_doc(n, n="zz" + hx[2:])
    if case == "upper_n":
        return key_doc(n, n=hx.upper())
    if case == "0x_n":
        return key_doc(n, n="0x" + hx)
    if case == "leading_zero_n":
        return key_doc(n, n="00" + hx)
    if case == "n_int":
        return key_doc(n, n=n)
    if case == "not_json":
        return b"not json"
    if case == "not_utf8":
        return b"\xff\xfe"
    if case == "list":
        return b"[1, 2]"
    if case == "extra":
        return key_doc(n, comment="x")
    if case == "missing":
        d = json.loads(relsig.key_json(n))
        del d["id"]
        return json.dumps(d).encode()
    if case == "dup_key":
        return relsig.key_json(n).replace('"e": 65537', '"e": 3,\n "e": 65537').encode()
    if case == "huge":
        return b" " * 100_000 + relsig.key_json(n).encode()
    raise AssertionError(case)


@pytest.mark.parametrize("case", [
    "alg", "e3", "e_str", "e_bool", "e_float", "2048", "4096", "even_n", "wrong_id", "id_other_key", "non_hex_n",
    "upper_n", "0x_n", "leading_zero_n", "n_int", "not_json", "not_utf8", "list", "extra", "missing", "dup_key",
    "huge"])
def test_load_key_refuses(k, other, n2048, n4096, case):
    data = _key_case(case, k["n"], other["n"], n2048, n4096)
    with pytest.raises(relsig.SigError):
        relsig.load_key(data)


def test_key_json_refuses_other_sizes(n2048):
    with pytest.raises(relsig.SigError):
        relsig.key_json(n2048)


def test_load_key_refuses_str(k):
    with pytest.raises(relsig.SigError):
        relsig.load_key(relsig.key_json(k["n"]))      # str, not bytes


# --- manifest ---------------------------------------------------------------------------------

def test_parse_manifest_ok():
    assert relsig.parse_manifest(raw(EXAMPLE)) == EXAMPLE
    assert relsig.parse_manifest(json.dumps(EXAMPLE).encode()) == EXAMPLE


def test_parse_manifest_limits_ok():
    m = dict(EXAMPLE, size=relsig.MAX_PROBE, changelog="x" * 16384, min_from_seq=0, seq=1, min_python="3.13",
             needs_reinstall=True)
    assert relsig.parse_manifest(raw(m)) == m
    m = dict(EXAMPLE, min_from_seq=7)      # equal to seq: allowed
    assert relsig.parse_manifest(raw(m))["min_from_seq"] == 7


def test_parse_manifest_text_ok():
    """Newlines, accents, symbols and emoji (a valid surrogate pair in JSON) stay allowed."""
    for text in ("- one\n- two\n", "- Rezolvă problema ș/ț — ok ✓", "- \U0001F600 done"):
        m = dict(EXAMPLE, changelog=text)
        assert relsig.parse_manifest(raw(m))["changelog"] == text
        assert relsig.parse_manifest(json.dumps(m, ensure_ascii=False).encode())["changelog"] == text
    for version in ("0.0.0", "1.10.0", "10.0.1"):
        assert relsig.parse_manifest(raw(dict(EXAMPLE, version=version)))["version"] == version
    assert relsig.parse_manifest(raw(dict(EXAMPLE, min_python="3.10")))["min_python"] == "3.10"


def _without(key):
    m = dict(EXAMPLE)
    del m[key]
    return raw(m)


BAD_MANIFESTS = {
    "missing_changelog": lambda: _without("changelog"),
    "missing_seq": lambda: _without("seq"),
    "extra_key": lambda: raw(dict(EXAMPLE, url="https://evil")),
    "format_2": lambda: raw(dict(EXAMPLE, format=2)),
    "format_str": lambda: raw(dict(EXAMPLE, format="1")),
    "format_true": lambda: raw(dict(EXAMPLE, format=True)),
    "seq_0": lambda: raw(dict(EXAMPLE, seq=0, min_from_seq=0)),
    "seq_negative": lambda: raw(dict(EXAMPLE, seq=-1, min_from_seq=0)),
    "seq_true": lambda: raw(dict(EXAMPLE, seq=True, min_from_seq=0)),
    "seq_float": lambda: raw(dict(EXAMPLE, seq=7.0)),
    "seq_str": lambda: raw(dict(EXAMPLE, seq="7")),
    "seq_huge": lambda: raw(dict(EXAMPLE, seq=2 ** 63)),
    "min_from_seq_negative": lambda: raw(dict(EXAMPLE, min_from_seq=-1)),
    "min_from_seq_above_seq": lambda: raw(dict(EXAMPLE, min_from_seq=8)),
    "min_from_seq_bool": lambda: raw(dict(EXAMPLE, min_from_seq=False)),
    "min_from_seq_null": lambda: raw(dict(EXAMPLE, min_from_seq=None)),
    "version_2_parts": lambda: raw(dict(EXAMPLE, version="1.2")),
    "version_suffix": lambda: raw(dict(EXAMPLE, version="1.2.0-rc1")),
    "version_newline": lambda: raw(dict(EXAMPLE, version="1.2.0\n")),
    "version_unicode_digit": lambda: raw(dict(EXAMPLE, version="1.2.\u0663")),
    "version_int": lambda: raw(dict(EXAMPLE, version=120)),
    "sha256_upper": lambda: raw(dict(EXAMPLE, sha256="A" * 64)),
    "sha256_short": lambda: raw(dict(EXAMPLE, sha256="a" * 63)),
    "size_0": lambda: raw(dict(EXAMPLE, size=0)),
    "size_over": lambda: raw(dict(EXAMPLE, size=relsig.MAX_PROBE + 1)),
    "size_bool": lambda: raw(dict(EXAMPLE, size=True)),
    "min_python_2.7": lambda: raw(dict(EXAMPLE, min_python="2.7")),
    "min_python_float": lambda: raw(dict(EXAMPLE, min_python=3.9)),
    "min_python_3": lambda: raw(dict(EXAMPLE, min_python="3")),
    "needs_reinstall_int": lambda: raw(dict(EXAMPLE, needs_reinstall=0)),
    "released_at_offset": lambda: raw(dict(EXAMPLE, released_at="2026-12-01T10:00:00+00:00")),
    "released_at_invalid_date": lambda: raw(dict(EXAMPLE, released_at="2026-13-01T10:00:00Z")),
    "released_at_no_z": lambda: raw(dict(EXAMPLE, released_at="2026-12-01T10:00:00")),
    "changelog_too_long": lambda: raw(dict(EXAMPLE, changelog="x" * 16385)),
    "changelog_list": lambda: raw(dict(EXAMPLE, changelog=["a"])),
    "raw_over_64k": lambda: raw(EXAMPLE)[:-2] + b" " * (64 * 1024) + b"}\n",
    "not_utf8": lambda: raw(EXAMPLE).replace(b"- one", b"- \xff"),
    "not_json": lambda: b"{",
    "list": lambda: b"[]",
    "str_input": lambda: raw(EXAMPLE).decode(),
    "duplicate_key": lambda: raw(EXAMPLE).replace(b'"seq": 7', b'"seq": 9,\n "seq": 7'),
    "nan": lambda: raw(EXAMPLE).replace(b'"size": 81234', b'"size": NaN'),
    "deep_nesting": lambda: b"[" * 30_000 + b"]" * 30_000,
    # review fixes: canonical numbers, no terminal/bidi control text in the changelog
    "version_leading_zero_major": lambda: raw(dict(EXAMPLE, version="01.2.0")),
    "version_leading_zero_minor": lambda: raw(dict(EXAMPLE, version="1.02.0")),
    "version_leading_zero_patch": lambda: raw(dict(EXAMPLE, version="1.2.00")),
    "min_python_leading_zero": lambda: raw(dict(EXAMPLE, min_python="3.09")),
    **{f"changelog_ctl_U+{ord(c):04X}": (lambda c=c: raw(dict(EXAMPLE, changelog=f"- one{c}[2K- two")))
       for c in "\x00\x07\t\r\x1b\x7f\x85\x9b\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
                "\u2066\u2067\u2068\u2069\ud800\udfff"},
}


@pytest.mark.parametrize("case", sorted(BAD_MANIFESTS))
def test_parse_manifest_refuses(case):
    with pytest.raises(relsig.SigError):
        relsig.parse_manifest(BAD_MANIFESTS[case]())


# --- check_release ----------------------------------------------------------------------------

def _release(k, payload: bytes, **over):
    m = dict(EXAMPLE, sha256=hashlib.sha256(payload).hexdigest(), size=len(payload), **over)
    mraw = raw(m)
    return m, mraw, openssl_sign(k["pem"], mraw)


def test_check_release_size_and_hash(k):
    payload = b"#!/usr/bin/env python3\nprint('probe')\n"
    m, mraw, sig = _release(k, payload)
    assert relsig.check_release(k["key"], mraw, sig, payload) == m
    with pytest.raises(relsig.SigError):            # same size, other bytes: hash mismatch
        relsig.check_release(k["key"], mraw, sig, payload.replace(b"probe", b"evil!"))
    with pytest.raises(relsig.SigError):            # size mismatch
        relsig.check_release(k["key"], mraw, sig, payload + b"\n")


def test_check_release_refuses_tampered_manifest(k):
    payload = b"print(1)\n"
    _, mraw, sig = _release(k, payload)
    with pytest.raises(relsig.SigError):
        relsig.check_release(k["key"], mraw.replace(b'"seq": 7', b'"seq": 8'), sig, payload)


def test_check_release_refuses_signed_but_invalid_manifest(k):
    """A valid signature over a manifest that breaks the schema is still refused."""
    payload = b"print(1)\n"
    _, mraw, sig = _release(k, payload, extra="x")
    relsig.verify(k["key"], mraw, sig)
    with pytest.raises(relsig.SigError):
        relsig.check_release(k["key"], mraw, sig, payload)


def test_check_release_refuses_wrong_key(k, other):
    payload = b"print(1)\n"
    m = dict(EXAMPLE, sha256=hashlib.sha256(payload).hexdigest(), size=len(payload))
    mraw = raw(m)
    with pytest.raises(relsig.SigError):
        relsig.check_release(k["key"], mraw, openssl_sign(other["pem"], mraw), payload)


# --- the image ---------------------------------------------------------------------------------

def test_dockerfile_copies_relsig():
    """Sentinel loads probe/relsig.py and the committed public key; data/ stays out of the build context."""
    from .relsig_util import ROOT
    lines = (ROOT / "Dockerfile").read_text().splitlines()
    assert "COPY probe/relsig.py probe/release-key.json ./probe/" in lines
    assert "data/" in (ROOT / ".dockerignore").read_text().splitlines()
