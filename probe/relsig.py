"""Signed probe releases: public key, signature check and manifest schema. The probe's trust anchor.

Python 3.9+, stdlib only (it runs on the monitored servers, which have no third-party crypto). The same file is
loaded by Sentinel and by tools/probe_release.py, and probe/build.py will inline it into sentinel-probe.py.
Changing it changes what the probe trusts: keep it small and review every line.

  RSA-3072, PKCS#1 v1.5, SHA-256, e = 65537 ("rsa-pkcs1v15-sha256"). The signature is checked by rebuilding the
  whole expected encoding 00 01 FF..FF 00 || DigestInfo(SHA-256) || sha256(message) and comparing it in constant
  time with s^e mod n. The padding is never parsed, which avoids the forgeries of lax PKCS#1 parsers.

  Public key file (probe/release-key.json):
    {"alg": "rsa-pkcs1v15-sha256", "n": "<lowercase hex>", "e": 65537, "id": "<sha256 of n as 384 bytes>"}

  Every failure raises SigError, never anything else.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import re

# >>> relsig
ALG = "rsa-pkcs1v15-sha256"
KEY_BITS = 3072
SIG_LEN = 384                     # KEY_BITS // 8
E = 65537
MAX_PROBE = 2 << 20               # sentinel-probe.py, bytes
MAX_MANIFEST = 64 << 10           # manifest.json, bytes
MAX_KEY = 4 << 10                 # release-key.json, bytes
MAX_CHANGELOG = 16384             # characters
MAX_SEQ = (1 << 31) - 1
# DER of DigestInfo{AlgorithmIdentifier{sha256, NULL}, OCTET STRING(32)} (RFC 8017 §9.2 note 1)
DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")

MANIFEST_KEYS = frozenset(("format", "version", "seq", "sha256", "size", "min_python", "min_from_seq",
                           "needs_reinstall", "released_at", "changelog"))
KEY_KEYS = frozenset(("alg", "n", "e", "id"))
RE_VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")   # no leading zeros
RE_SHA256 = re.compile(r"[0-9a-f]{64}")
RE_HEX = re.compile(r"[1-9a-f][0-9a-f]*")
RE_PYTHON = re.compile(r"3\.(?:0|[1-9][0-9]*)")
# Text that could rewrite what a terminal or a page shows: control characters except "\n" (C0, DEL, C1),
# bidi controls and marks, zero-width and invisible characters, line/paragraph separators, BOM, lone
# surrogates. The changelog is shown to Alix before he signs, and on Sentinel.
RE_BAD_TEXT = re.compile("[\x00-\x09\x0b-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069"
                         "\ufeff\ud800-\udfff]")
RE_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


class SigError(Exception):
    """The key, the signature, the manifest or the file is not acceptable."""


def key_id(n: int) -> str:
    """The key fingerprint: sha256 of the modulus as SIG_LEN big-endian bytes, hex."""
    return hashlib.sha256(n.to_bytes(SIG_LEN, "big")).hexdigest()


def key_json(n: int, e: int = E) -> str:
    """The text of release-key.json for modulus n."""
    if n.bit_length() != KEY_BITS or e != E:
        raise SigError(f"release key: need a {KEY_BITS}-bit modulus and e = {E}")
    return json.dumps({"alg": ALG, "n": format(n, "x"), "e": e, "id": key_id(n)}, indent=1) + "\n"


def _pairs(pairs: list) -> dict:
    d = {}
    for k, v in pairs:
        if k in d:
            raise SigError(f"duplicate key {k!r}")
        d[k] = v
    return d


def _no_constant(name: str):
    raise SigError(f"{name} is not allowed")


def _json(data: bytes, limit: int, what: str) -> dict:
    if not isinstance(data, bytes):
        raise SigError(f"{what}: bytes expected")
    if len(data) > limit:
        raise SigError(f"{what}: larger than {limit} bytes")
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_no_constant)
    except (ValueError, RecursionError) as e:          # UnicodeDecodeError and JSONDecodeError are ValueErrors
        raise SigError(f"{what}: not valid JSON") from e
    if not isinstance(doc, dict):
        raise SigError(f"{what}: not a JSON object")
    return doc


def _int(v) -> bool:
    return type(v) is int                              # bool is a subclass of int: refused


def load_key(data: bytes) -> dict:
    """Parse release-key.json; return {"alg", "n": int, "e": int, "id": str}."""
    doc = _json(data, MAX_KEY, "release key")
    if set(doc) != KEY_KEYS:
        raise SigError("release key: keys must be exactly alg, n, e, id")
    if doc["alg"] != ALG:
        raise SigError("release key: unknown algorithm")
    if not _int(doc["e"]) or doc["e"] != E:
        raise SigError(f"release key: e must be {E}")
    hx = doc["n"]
    if not isinstance(hx, str) or not RE_HEX.fullmatch(hx):
        raise SigError("release key: n must be lowercase hex without leading zeros")
    n = int(hx, 16)
    if n.bit_length() != KEY_BITS or n % 2 == 0:
        raise SigError(f"release key: n must be an odd {KEY_BITS}-bit number")
    if doc["id"] != key_id(n):                         # public value: no constant time needed
        raise SigError("release key: id does not match n")
    return {"alg": ALG, "n": n, "e": E, "id": doc["id"]}


def verify(key: dict, message: bytes, sig: bytes) -> None:
    """Raise SigError unless sig is the RSASSA-PKCS1-v1_5 SHA-256 signature of message under key."""
    if not isinstance(message, bytes):
        raise SigError("message: bytes expected")
    if not isinstance(sig, bytes) or len(sig) != SIG_LEN:
        raise SigError("signature length")
    if (not isinstance(key, dict) or not _int(key.get("n")) or key["n"].bit_length() != KEY_BITS
            or not _int(key.get("e")) or key["e"] != E):      # a hand-made key dict fails closed too
        raise SigError(f"release key: need a {KEY_BITS}-bit modulus and e = {E}")
    s = int.from_bytes(sig, "big")
    if s >= key["n"]:
        raise SigError("signature out of range")
    em = pow(s, key["e"], key["n"]).to_bytes(SIG_LEN, "big")
    t = DIGESTINFO + hashlib.sha256(message).digest()
    expected = b"\x00\x01" + b"\xff" * (SIG_LEN - len(t) - 3) + b"\x00" + t
    if not hmac.compare_digest(em, expected):
        raise SigError("bad signature")


def parse_manifest(raw: bytes) -> dict:
    """Parse and check manifest.json (schema in docs/superpowers/specs/...-part5-design.md §3.2)."""
    m = _json(raw, MAX_MANIFEST, "manifest")
    if set(m) != MANIFEST_KEYS:
        extra, missing = sorted(set(m) - MANIFEST_KEYS), sorted(MANIFEST_KEYS - set(m))
        raise SigError(f"manifest: unknown keys {extra}, missing keys {missing}")
    if not _int(m["format"]) or m["format"] != 1:
        raise SigError("manifest: format must be 1")
    if not isinstance(m["version"], str) or not RE_VERSION.fullmatch(m["version"]):
        raise SigError("manifest: version must be X.Y.Z")
    if not _int(m["seq"]) or not 1 <= m["seq"] <= MAX_SEQ:
        raise SigError("manifest: seq must be a positive integer")
    if not _int(m["min_from_seq"]) or not 0 <= m["min_from_seq"] <= m["seq"]:
        raise SigError("manifest: min_from_seq must be an integer from 0 to seq")
    if not isinstance(m["sha256"], str) or not RE_SHA256.fullmatch(m["sha256"]):
        raise SigError("manifest: sha256 must be 64 lowercase hex digits")
    if not _int(m["size"]) or not 1 <= m["size"] <= MAX_PROBE:
        raise SigError(f"manifest: size must be 1..{MAX_PROBE}")
    if not isinstance(m["min_python"], str) or not RE_PYTHON.fullmatch(m["min_python"]):
        raise SigError("manifest: min_python must be 3.N")
    if not isinstance(m["needs_reinstall"], bool):
        raise SigError("manifest: needs_reinstall must be true or false")
    ts = m["released_at"]
    if not isinstance(ts, str) or not RE_TIME.fullmatch(ts):
        raise SigError("manifest: released_at must be YYYY-MM-DDTHH:MM:SSZ")
    try:
        datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as e:
        raise SigError("manifest: released_at is not a valid time") from e
    if not isinstance(m["changelog"], str) or len(m["changelog"]) > MAX_CHANGELOG:
        raise SigError(f"manifest: changelog must be text of at most {MAX_CHANGELOG} characters")
    bad = RE_BAD_TEXT.search(m["changelog"])
    if bad:
        raise SigError(f"manifest: changelog contains a control character (U+{ord(bad.group()):04X})")
    return m


def check_release(key: dict, manifest_raw: bytes, sig: bytes, payload: bytes) -> dict:
    """Signature, schema, then size and sha256 of sentinel-probe.py; return the manifest."""
    if isinstance(manifest_raw, bytes) and len(manifest_raw) > MAX_MANIFEST:   # sizes before any hashing
        raise SigError(f"manifest: larger than {MAX_MANIFEST} bytes")
    if isinstance(payload, bytes) and len(payload) > MAX_PROBE:
        raise SigError(f"probe file: larger than {MAX_PROBE} bytes")
    verify(key, manifest_raw, sig)
    m = parse_manifest(manifest_raw)
    if not isinstance(payload, bytes) or len(payload) != m["size"]:
        raise SigError("probe file: size differs from the manifest")
    if not hmac.compare_digest(hashlib.sha256(payload).hexdigest(), m["sha256"]):
        raise SigError("probe file: sha256 differs from the manifest")
    return m
# <<< relsig
