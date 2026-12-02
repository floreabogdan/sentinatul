#!/usr/bin/env python3
"""Signed probe releases, on Alix's laptop only (spec 2026-11-24-probe-management-part5-design.md §3.3).

  python3 tools/probe_release.py keygen          once: encrypted key pair in ~/.ssh/sentinel + probe/release-key.json
  python3 tools/probe_release.py fingerprint     id of probe/release-key.json and of the laptop key, match or not
  python3 tools/probe_release.py prepare VERSION [--min-from-seq N] [--needs-reinstall]
                                                 anyone, no key: checks, tests, dist/probe-release-<seq>/, commit
  python3 tools/probe_release.py sign VERSION    Alix: summary, type the version, OpenSSL asks the passphrase,
                                                 double check, tag probe-v<VERSION>, probe/releases/<seq>/ (commit it)

The private key stays in KEY_DIR (~/.ssh/sentinel, or $SENTINEL_RELEASE_KEY_DIR): this tool never copies it, never
reads it and never takes the passphrase; OpenSSL asks for it on the terminal. Stdlib + the openssl CLI.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY_DIR = Path(os.environ.get("SENTINEL_RELEASE_KEY_DIR", "~/.ssh/sentinel")).expanduser()
MIN_PYTHON = "3.9"
RELEASE_FILES = ("manifest.json", "manifest.sig", "sentinel-probe.py")
RE_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
RE_RELEASE = re.compile(r"([0-9]+) ([0-9]+\.[0-9]+\.[0-9]+) ([0-9a-f]{64})")
RE_PROBE_VERSION = re.compile(r'^PROBE_VERSION = "([^"]+)"$', re.M)


class Stop(Exception):
    """Refused: print the message, exit 1, nothing (more) written."""
    code = 1


def _relsig(root: Path):
    spec = importlib.util.spec_from_file_location("relsig", root / "probe" / "relsig.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _git(root: Path, *args: str) -> str:
    r = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, errors="replace")
    if r.returncode:
        raise Stop(f"git {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout


def _tag_exists(root: Path, tag: str) -> bool:
    return subprocess.run(["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}"], cwd=root,
                          capture_output=True).returncode == 0


def _vtuple(version: str) -> tuple:
    return tuple(int(x) for x in version.split("."))


def _group(key_id: str) -> str:
    return " ".join(key_id[i:i + 4] for i in range(0, len(key_id), 4))


def _require_clean(root: Path) -> None:
    if _git(root, "status", "--porcelain").strip():
        raise Stop("the tree is not clean: commit or stash first (git status)")


def read_releases(root: Path) -> list[tuple[int, str, str]]:
    """(seq, version, sha256) of every release in probe/releases.txt, oldest first."""
    out = []
    for i, line in enumerate((root / "probe" / "releases.txt").read_text().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = RE_RELEASE.fullmatch(line)
        if not m:
            raise Stop(f"probe/releases.txt line {i} is not '<seq> <version> <sha256>'")
        seq = int(m.group(1))
        if out and (seq <= out[-1][0] or _vtuple(m.group(2)) <= _vtuple(out[-1][1])):
            raise Stop(f"probe/releases.txt line {i}: seq and version must grow")
        out.append((seq, m.group(2), m.group(3)))
    return out


def changelog_section(root: Path, version: str) -> str | None:
    """The text under '## <version>' in probe/CHANGELOG.md, up to the next '## ' (None when missing)."""
    lines = (root / "probe" / "CHANGELOG.md").read_text().splitlines()
    try:
        start = lines.index(f"## {version}") + 1
    except ValueError:
        return None
    end = next((i for i in range(start, len(lines)) if lines[i].startswith("## ")), len(lines))
    return "\n".join(lines[start:end]).strip()


def draft_changelog(root: Path, prev_tag: str | None) -> str:
    """'- <subject>' for every commit since prev_tag that touched the probe sources."""
    rng = [f"{prev_tag}..HEAD"] if prev_tag else ["HEAD"]
    subjects = _git(root, "log", "--format=%s", *rng, "--", "probe/", "collector/sentinel-audit.py").splitlines()
    return "\n".join(f"- {s}" for s in subjects if s.strip())


def _insert_section(root: Path, version: str, text: str) -> None:
    p = root / "probe" / "CHANGELOG.md"
    lines = p.read_text().splitlines()
    at = next((i for i, l in enumerate(lines) if l.startswith("## ")), len(lines))
    section = [f"## {version}", "", *(text or "- (no commits found, describe the changes)").splitlines(), ""]
    p.write_text("\n".join(lines[:at] + section + lines[at:]) + "\n")


def make_manifest(version: str, seq: int, payload: bytes, changelog: str, min_from_seq: int, needs_reinstall: bool,
                  now: dt.datetime) -> bytes:
    m = {"format": 1, "version": version, "seq": seq, "sha256": hashlib.sha256(payload).hexdigest(),
         "size": len(payload), "min_python": MIN_PYTHON, "min_from_seq": min_from_seq,
         "needs_reinstall": bool(needs_reinstall),
         "released_at": now.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "changelog": changelog}
    return (json.dumps(m, indent=1, sort_keys=True) + "\n").encode()


def _build(root: Path) -> bytes:
    """probe/build.py --check, then the probe built into a temp file; its bytes."""
    script = root / "probe" / "build.py"
    r = subprocess.run([sys.executable, str(script), "--check"], cwd=root, capture_output=True, text=True)
    if r.returncode:
        raise Stop(f"probe/build.py --check failed: {(r.stdout + r.stderr).strip()}")
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "sentinel-probe.py"
        r = subprocess.run([sys.executable, str(script), "--out", str(out)], cwd=root, capture_output=True, text=True)
        if r.returncode:
            raise Stop(f"probe/build.py failed: {(r.stdout + r.stderr).strip()}")
        return out.read_bytes()


def _tests_python(root: Path) -> str:
    venv = root / ".venv" / "bin" / "python"
    return str(venv) if venv.is_file() else sys.executable


def prepare(root: Path, version: str, min_from_seq: int = 1, needs_reinstall: bool = False, run_tests: bool = True,
            build=None, now: dt.datetime | None = None) -> Path:
    """Checks, tests, dist/probe-release-<seq>/{sentinel-probe.py,manifest.json}, releases.txt line + commit."""
    relsig = _relsig(root)
    build = build or _build
    if not RE_VERSION.fullmatch(version):
        raise Stop(f"version must be X.Y.Z, not {version!r}")
    _require_clean(root)
    releases = read_releases(root)
    last = releases[-1] if releases else None
    if last and _vtuple(version) <= _vtuple(last[1]):
        raise Stop(f"{version} is not newer than the last release {last[1]} (probe/releases.txt)")
    found = RE_PROBE_VERSION.search((root / "probe" / "probe.py").read_text())
    if not found or found.group(1) != version:
        raise Stop(f"PROBE_VERSION in probe/probe.py is {found.group(1) if found else 'missing'}, not {version}")
    payload = build(root)
    if payload != (root / "probe" / "sentinel-probe.py").read_bytes():
        raise Stop("probe/sentinel-probe.py is not what the sources build: run python3 probe/build.py and commit")
    changelog = changelog_section(root, version)
    if changelog is None:
        prev = f"probe-v{last[1]}" if last else None
        _insert_section(root, version, draft_changelog(root, prev if prev and _tag_exists(root, prev) else None))
        raise Stop(f"drafted '## {version}' in probe/CHANGELOG.md from git log: "
                   "edit probe/CHANGELOG.md into plain sentences, commit, run prepare again")
    if not changelog:
        raise Stop(f"the '## {version}' section of probe/CHANGELOG.md is empty")
    seq = last[0] + 1 if last else 1
    raw = make_manifest(version, seq, payload, changelog, min_from_seq, needs_reinstall,
                        now or dt.datetime.now(dt.timezone.utc))
    try:
        relsig.parse_manifest(raw)
    except relsig.SigError as e:
        raise Stop(str(e)) from None
    if run_tests:
        print("running the tests...", flush=True)
        if subprocess.run([_tests_python(root), "-m", "pytest", "-q"], cwd=root).returncode:
            raise Stop("tests failed: nothing written")
        _require_clean(root)
    out = root / "dist" / f"probe-release-{seq}"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    (out / "sentinel-probe.py").write_bytes(payload)
    (out / "manifest.json").write_bytes(raw)
    sha = json.loads(raw)["sha256"]
    with open(root / "probe" / "releases.txt", "a") as f:
        f.write(f"{seq} {version} {sha}\n")
    _git(root, "add", "probe/releases.txt")
    _git(root, "commit", "-q", "-m", f"probe: release {version} (seq {seq})", "--", "probe/releases.txt")
    print(f"prepared {out}\nseq {seq}, sha256 {sha}\nnow Alix runs: python3 tools/probe_release.py sign {version}")
    return out


def shown(text) -> str:
    """Text for the terminal: escape everything not printable (ESC, C1, bidi controls, surrogates) so a
    commit subject or changelog line cannot rewrite or hide other lines of the summary."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(text))


def summary(manifest: dict, commits: str) -> str:
    m = manifest
    rows = [("version", m["version"]), ("seq", m["seq"]), ("sha256", m["sha256"]), ("size", f"{m['size']} bytes"),
            ("min_python", m["min_python"]), ("min_from_seq", m["min_from_seq"]),
            ("needs_reinstall", "yes" if m["needs_reinstall"] else "no"), ("released_at", m["released_at"])]
    text = ["Probe release", *(f"  {k:16} {shown(v)}" for k, v in rows), "",
            "Changelog (signed, shown in Sentinel):"]
    text += [f"  {shown(l)}" for l in m["changelog"].split("\n")]
    text += ["", "Commits included (all paths):"]
    text += [f"  {shown(l)}" for l in (commits.strip() or "(none)").split("\n")]
    return "\n".join(text) + "\n"


def _check_key_files(pem: Path, pub: Path) -> None:
    for p in (pem, pub):
        if not p.is_file():
            raise Stop(f"{p} missing: is this Alix's laptop (keygen, or the USB copy)?")
    for p in (pem.parent, pem, pub):
        if p.stat().st_uid != os.getuid():
            raise Stop(f"{p} is owned by uid {p.stat().st_uid}, not by you (uid {os.getuid()})")
    if stat.S_IMODE(pem.parent.stat().st_mode) & 0o077:
        raise Stop(f"{pem.parent} must be 0700 (chmod 700 {pem.parent})")
    if stat.S_IMODE(pem.stat().st_mode) & 0o077:
        raise Stop(f"{pem} must be 0600 (chmod 600 {pem})")


def _modulus(openssl: str, pub: Path) -> int:
    r = subprocess.run([openssl, "rsa", "-pubin", "-in", str(pub), "-noout", "-modulus"], capture_output=True,
                       text=True)
    out = r.stdout.strip()
    if r.returncode or not out.startswith("Modulus="):
        raise Stop(f"openssl could not read {pub}: {r.stderr.strip()}")
    return int(out.split("=", 1)[1], 16)


def sign(root: Path, version: str, ask=input, openssl: str = "openssl", build=None) -> Path:
    """Summary, confirmation, OpenSSL signature (passphrase on the tty), double check, probe/releases/<seq>/, tag."""
    relsig = _relsig(root)
    build = build or _build
    line = next((r for r in read_releases(root) if r[1] == version), None)
    if line is None:
        raise Stop(f"{version} is not in probe/releases.txt: run prepare first")
    seq, _, line_sha = line
    _require_clean(root)
    subject = _git(root, "log", "-1", "--format=%s").strip()
    if subject != f"probe: release {version} (seq {seq})":
        raise Stop(f"HEAD is '{subject}', not the release commit of {version}: "
                   "the code changed after prepare, run prepare again")
    tag = f"probe-v{version}"
    if _tag_exists(root, tag):
        raise Stop(f"tag {tag} exists: {version} is already signed")
    if (root / "probe" / "releases" / str(seq)).exists():
        raise Stop(f"probe/releases/{seq} exists: seq {seq} is already signed")
    pem, pub = KEY_DIR / "release-key.pem", KEY_DIR / "release-key.pub.pem"
    _check_key_files(pem, pub)
    try:
        key = relsig.load_key((root / "probe" / "release-key.json").read_bytes())
    except (OSError, relsig.SigError) as e:
        raise Stop(f"probe/release-key.json: {e}") from None
    if relsig.key_id(_modulus(openssl, pub)) != key["id"]:
        raise Stop(f"{pub} is not the key in probe/release-key.json (run fingerprint)")
    d = root / "dist" / f"probe-release-{seq}"
    try:
        raw = (d / "manifest.json").read_bytes()
        payload = (d / "sentinel-probe.py").read_bytes()
    except OSError:
        raise Stop(f"{d} is incomplete: run prepare in this checkout") from None
    try:
        m = relsig.parse_manifest(raw)
    except relsig.SigError as e:
        raise Stop(f"{d / 'manifest.json'}: {e}") from None
    rebuilt = build(root)
    shas = {hashlib.sha256(rebuilt).hexdigest(), hashlib.sha256(payload).hexdigest(), m["sha256"], line_sha}
    if len(shas) != 1 or len(rebuilt) != m["size"] or (m["version"], m["seq"]) != (version, seq):
        raise Stop("the code changed after prepare (rebuilt probe, dist/ and probe/releases.txt differ): "
                   "run prepare again")
    prev = [r for r in read_releases(root) if r[0] < seq]
    rng = [f"probe-v{prev[-1][1]}..HEAD"] if prev and _tag_exists(root, f"probe-v{prev[-1][1]}") else ["-20"]
    print(summary(m, _git(root, "log", "--oneline", *rng)))      # every path: tools/ and build.py changes too
    try:
        answer = ask(f"Sign probe {version} (seq {seq})? Type the version to confirm: ")
    except EOFError:
        answer = None
    if answer != version:
        raise Stop("not confirmed: nothing written")
    sig_path, tmp_sig = d / "manifest.sig", d / ".manifest.sig.tmp"
    try:
        if subprocess.run([openssl, "dgst", "-sha256", "-sign", str(pem), "-out", str(tmp_sig),
                           str(d / "manifest.json")]).returncode:
            raise Stop("openssl could not sign (wrong passphrase?): nothing written")
        r = subprocess.run([openssl, "dgst", "-sha256", "-verify", str(pub), "-signature", str(tmp_sig),
                            str(d / "manifest.json")], capture_output=True, text=True)
        if r.returncode or r.stdout.strip() != "Verified OK":
            raise Stop(f"openssl does not verify the new signature: {(r.stdout + r.stderr).strip()}")
        sig = tmp_sig.read_bytes()
        try:
            relsig.check_release(key, raw, sig, payload)
        except relsig.SigError as e:
            raise Stop(f"the probe's verifier refuses the new signature: {e}") from None
        os.replace(tmp_sig, sig_path)
    finally:
        tmp_sig.unlink(missing_ok=True)
    files = {"manifest.json": raw, "manifest.sig": sig, "sentinel-probe.py": payload}
    out = write_release(root, seq, files)
    _git(root, "tag", tag)
    rel = out.relative_to(root)
    print(f"signed {version} (seq {seq}), tagged {tag}: {rel}/\n"
          f"commit and push it; Sentinel imports it at the next deploy (startup) or sync:\n"
          f"  git add {rel} && git commit -m \"probe: signed release {version} (seq {seq})\" "
          f"&& git push && git push origin {tag}")
    return out


def write_release(root: Path, seq: int, files: dict[str, bytes]) -> Path:
    """probe/releases/<seq>/: the exact bytes the probe verifies (0644), via a temp dir + rename."""
    base = root / "probe" / "releases"
    base.mkdir(exist_ok=True)
    out = base / str(seq)
    if out.exists():
        raise Stop(f"{out} exists: seq {seq} is already signed")
    tmp = Path(tempfile.mkdtemp(prefix=f".{seq}-", dir=base))
    try:
        for name in RELEASE_FILES:
            (tmp / name).write_bytes(files[name])
            os.chmod(tmp / name, 0o644)
        os.chmod(tmp, 0o755)
        os.rename(tmp, out)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return out


def keygen(root: Path, openssl: str = "openssl") -> None:
    """The encrypted RSA-3072 key pair in KEY_DIR and probe/release-key.json. OpenSSL asks for the passphrase."""
    relsig = _relsig(root)
    pem, pub = KEY_DIR / "release-key.pem", KEY_DIR / "release-key.pub.pem"
    repo_key = root / "probe" / "release-key.json"
    if pem.exists() or pub.exists():
        raise Stop(f"{pem} exists: refusing to replace the release key")
    if repo_key.exists():
        raise Stop("probe/release-key.json exists: a new key means a manual reinstall on every server; "
                   "remove it first if that is what you want")
    KEY_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(KEY_DIR, 0o700)
    old = os.umask(0o077)
    try:
        print("OpenSSL asks for the new passphrase (put it in your password manager):", flush=True)
        if subprocess.run([openssl, "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072",
                           "-aes-256-cbc", "-out", str(pem)]).returncode:
            pem.unlink(missing_ok=True)
            raise Stop("openssl genpkey failed")
        os.chmod(pem, 0o600)
        print("OpenSSL asks for the passphrase again, to write the public key:", flush=True)
        if subprocess.run([openssl, "rsa", "-in", str(pem), "-pubout", "-out", str(pub)]).returncode:
            raise Stop(f"openssl could not write {pub}; {pem} is kept, write the public key by hand")
    finally:
        os.umask(old)
    os.chmod(pub, 0o644)
    n = _modulus(openssl, pub)
    try:
        text = relsig.key_json(n)
    except relsig.SigError as e:
        raise Stop(str(e)) from None
    repo_key.write_text(text)
    print(f"wrote {pem} (0600), {pub} and probe/release-key.json (commit it)")
    print(f"fingerprint: {_group(relsig.key_id(n))}")
    print(f"Copy {pem} to your USB stick now; keep the passphrase in your password manager.")


def fingerprint(root: Path, openssl: str = "openssl") -> int:
    """Print the id of probe/release-key.json and of the laptop public key; 0 when they match."""
    relsig = _relsig(root)
    repo_id = laptop_id = None
    try:
        repo_id = relsig.load_key((root / "probe" / "release-key.json").read_bytes())["id"]
        print(f"probe/release-key.json  {_group(repo_id)}")
    except FileNotFoundError:
        print("probe/release-key.json  missing (run keygen)")
    except relsig.SigError as e:
        print(f"probe/release-key.json  invalid: {e}")
    pub = KEY_DIR / "release-key.pub.pem"
    if pub.is_file():
        laptop_id = relsig.key_id(_modulus(openssl, pub))
        print(f"{pub}  {_group(laptop_id)}")
    else:
        print(f"{pub}  missing")
    if repo_id and laptop_id:
        print("match" if repo_id == laptop_id else "MISMATCH")
        return 0 if repo_id == laptop_id else 1
    return 0 if repo_id else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="probe_release.py", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("keygen", help="create the release key pair (once, Alix's laptop)")
    sub.add_parser("fingerprint", help="show the release key ids")
    p = sub.add_parser("prepare", help="prepare a release (no key needed)")
    p.add_argument("version")
    p.add_argument("--min-from-seq", type=int, default=1, help="older probes must reinstall instead (default 1)")
    p.add_argument("--needs-reinstall", action="store_true", help="units/updater/layout changed: never auto-applied")
    p = sub.add_parser("sign", help="sign a prepared release (Alix)")
    p.add_argument("version")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "keygen":
            keygen(ROOT)
        elif a.cmd == "fingerprint":
            return fingerprint(ROOT)
        elif a.cmd == "prepare":
            prepare(ROOT, a.version, min_from_seq=a.min_from_seq, needs_reinstall=a.needs_reinstall)
        else:
            sign(ROOT, a.version)
    except Stop as e:
        print(f"probe_release: {e}", file=sys.stderr)
        return e.code
    except KeyboardInterrupt:
        print("\nprobe_release: interrupted", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
