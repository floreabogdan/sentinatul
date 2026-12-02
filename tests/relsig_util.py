"""Test helpers for signed probe releases: throwaway OpenSSL keys made at test time (never committed)."""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RELSIG = ROOT / "probe" / "relsig.py"


def load_relsig(path: Path = RELSIG, name: str = "relsig"):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def need_openssl() -> str:
    exe = shutil.which("openssl")
    if exe is None:
        pytest.skip("openssl not on PATH")
    return exe


def make_key(d: Path, bits: int = 3072, name: str = "k") -> tuple[Path, int]:
    """An unencrypted RSA key (PEM) in d and its modulus."""
    need_openssl()
    d.mkdir(parents=True, exist_ok=True)
    pem = d / f"{name}.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}",
                    "-out", str(pem)], check=True, capture_output=True)
    out = subprocess.run(["openssl", "rsa", "-in", str(pem), "-noout", "-modulus"],
                         check=True, capture_output=True, text=True).stdout.strip()
    assert out.startswith("Modulus=")
    return pem, int(out.split("=", 1)[1], 16)


def openssl_sign(pem: Path, data: bytes, digest: str = "sha256") -> bytes:
    d = pem.parent
    msg, sig = d / "msg.bin", d / "msg.sig"
    msg.write_bytes(data)
    subprocess.run(["openssl", "dgst", f"-{digest}", "-sign", str(pem), "-out", str(sig), str(msg)],
                   check=True, capture_output=True)
    return sig.read_bytes()
