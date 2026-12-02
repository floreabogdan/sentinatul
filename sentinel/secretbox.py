"""Secrets Sentinel must use again later (Cloudflare tokens), stored encrypted with a key that is not in the
database: SENTINEL_SECRETS_KEY (env, at least 32 characters). Standard library only: HMAC-SHA256 in counter mode as
key stream, then HMAC-SHA256 over nonce and ciphertext (encrypt-then-MAC). Stored form:
"v1:" + urlsafe base64(nonce 16 bytes | ciphertext | tag 32 bytes). Losing the key loses the tokens, nothing else."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets

PREFIX = "v1:"
MIN_KEY = 32
NONCE, TAG = 16, 32


class SecretError(Exception):
    """No usable key, or a value that was changed, is not ours or was sealed with another key."""


def ready(master: str | None) -> bool:
    return len(master or "") >= MIN_KEY


def _keys(master: str | None) -> tuple[bytes, bytes]:
    if not ready(master):
        raise SecretError("SENTINEL_SECRETS_KEY is not set (at least 32 characters)")
    root = hashlib.sha256(master.encode()).digest()
    return (hmac.new(root, b"sentinel secretbox enc", hashlib.sha256).digest(),
            hmac.new(root, b"sentinel secretbox mac", hashlib.sha256).digest())


def _stream(key: bytes, nonce: bytes, n: int) -> bytes:
    out = bytearray()
    block = 0
    while len(out) < n:
        out += hmac.new(key, nonce + block.to_bytes(8, "big"), hashlib.sha256).digest()
        block += 1
    return bytes(out[:n])


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream))


def seal(master: str | None, plain: str) -> str:
    enc, mac = _keys(master)
    nonce = secrets.token_bytes(NONCE)
    data = plain.encode()
    ct = _xor(data, _stream(enc, nonce, len(data)))
    tag = hmac.new(mac, nonce + ct, hashlib.sha256).digest()
    return PREFIX + base64.urlsafe_b64encode(nonce + ct + tag).decode()


def unseal(master: str | None, sealed: str) -> str:
    enc, mac = _keys(master)
    if not (sealed or "").startswith(PREFIX):
        raise SecretError("not a sealed value")
    try:
        raw = base64.urlsafe_b64decode(sealed[len(PREFIX):].encode())
    except (ValueError, binascii.Error):
        raise SecretError("not a sealed value") from None
    if len(raw) < NONCE + TAG:
        raise SecretError("not a sealed value")
    nonce, ct, tag = raw[:NONCE], raw[NONCE:-TAG], raw[-TAG:]
    if not hmac.compare_digest(tag, hmac.new(mac, nonce + ct, hashlib.sha256).digest()):
        raise SecretError("cannot decrypt: wrong SENTINEL_SECRETS_KEY or a changed value")
    return _xor(ct, _stream(enc, nonce, len(ct))).decode()


def hint(token: str) -> str:
    """What a page shows of a token: its Cloudflare kind and its last 4 characters."""
    t = (token or "").strip()
    if len(t) < 12:
        return "…"
    kind = t[:5] if t[:5] in ("cfat_", "cfut_") else ""
    return f"{kind}…{t[-4:]}"
