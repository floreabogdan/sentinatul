#!/usr/bin/env python3
"""Build sentinel/vendor/badkeys-ssh.txt.gz: OpenSSH SHA256 fingerprints of known-compromised keys.

badkeys (github.com/badkeys/badkeys, MIT) publishes its blocklist as truncated SHA256 hashes of the key's
numbers (RSA modulus, EC x, Ed25519 raw key). Sentinel only knows the SSH fingerprint the probe sends
(SHA256 of the key blob), which cannot be matched against those hashes. So this script reads the key
repositories the blocklist is built from (the private keys are public there) and writes the SSH
fingerprint of every RSA / ECDSA / Ed25519 / DSA key, with the badkeys list name. Only the first 16 base64
characters (96 bits) of each fingerprint are kept: 165k full fingerprints are 9 MB, the prefixes 2 MB
gzipped, and a chance collision with one of our keys is ~1e-24.

Run by hand about once a quarter (needs `cryptography`, not needed by Sentinel itself):

    git clone --depth 1 https://github.com/badkeys/keypairvuln.git      # likewise webkeys gitkeys pkgkeys
    git clone --depth 1 --filter=blob:none --sparse https://github.com/SecurityFail/kompromat.git
    (cd kompromat && git sparse-checkout set src/documentation src/softwaretests src/misc src/rfc \
        src/testvectors src/localroot)
    python tools/badkeys_ssh.py <dir with the clones> | gzip -9n > sentinel/vendor/badkeys-ssh.txt.gz

Not covered: badkeys/debianopenssl (Debian 2008 weak keys, GBs), kompromat firmware/localhostcert,
SecurityFail/malware, fortikeys (TLS device keys).
"""
from __future__ import annotations

import base64
import warnings
import hashlib
import re
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa

# clone dir -> badkeys blocklist name (update.badkeys.info/v0/badkeysdata.json)
REPOS = {"keypairvuln": "keypair", "webkeys": "web", "gitkeys": "git", "pkgkeys": "pkg", "fwkeys": "firmwares",
         "osimagekeys": "osimage", "kompromat/src/documentation": "documentation",
         "kompromat/src/softwaretests": "softwaretests", "kompromat/src/misc": "misc", "kompromat/src/rfc": "rfc",
         "kompromat/src/testvectors": "testvectors", "kompromat/src/localroot": "localroot"}
RE_BLOCK = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.+?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)
SSH_KEYS = (rsa.RSAPublicKey, ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey, dsa.DSAPublicKey)


def fingerprint(pub) -> str | None:
    if not isinstance(pub, SSH_KEYS):
        return None
    if isinstance(pub, ec.EllipticCurvePublicKey) and pub.curve.name not in ("secp256r1", "secp384r1", "secp521r1"):
        return None
    try:
        line = pub.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    except (ValueError, TypeError):
        return None
    blob = base64.b64decode(line.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def keys_in(data: bytes):
    for m in RE_BLOCK.finditer(data):
        block = m.group(0)
        try:
            if b"OPENSSH PRIVATE KEY" in block:
                yield serialization.load_ssh_private_key(block, None).public_key()
            else:
                yield serialization.load_pem_private_key(block, None, unsafe_skip_rsa_key_validation=True).public_key()
        except Exception:  # noqa: BLE001 - odd curves, broken or encrypted keys: not an SSH key we can match
            continue


def main(root: Path) -> None:
    warnings.simplefilter("ignore")
    rows: dict[str, str] = {}
    pins = []
    for rel, name in REPOS.items():
        d = root / rel
        if not d.is_dir():
            print(f"skip {d}", file=sys.stderr)
            continue
        repo = root / rel.split("/")[0]
        head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        pins.append(f"{rel}@{head[:12]}")
        n = 0
        for p in sorted(d.rglob("*")):
            if p.is_file() and ".git" not in p.parts and p.stat().st_size < 200_000:
                for pub in keys_in(p.read_bytes()):
                    fp = fingerprint(pub)
                    if fp and fp not in rows:
                        rows[fp] = name
                        n += 1
        print(f"{rel}: {n}", file=sys.stderr)
    print("# Known-compromised keys: the first 16 characters of the OpenSSH SHA256 fingerprint (after 'SHA256:')")
    print("# and the badkeys list name, one key per line.")
    print("# Derived by tools/badkeys_ssh.py from the key repositories of the badkeys blocklist (badkeys MIT,")
    print("# (c) Hanno Böck; keypairvuln CC0; key collections of github.com/badkeys and SecurityFail/kompromat).")
    print(f"# Sources: {' '.join(pins)}")
    for fp in sorted(rows, key=lambda f: f[7:23]):
        print(f"{fp[7:23]} {rows[fp]}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
