#!/usr/bin/env python3
"""Build probe/sentinel-probe.py, the single file installed on monitored servers.

  sentinel-probe.py = a zipapp: the line "#!/usr/bin/env python3" + a stored zip of probe/sentinel_probe/*
                      (its __main__.py at the zip root) + member sentinel_probe/legacy.py = the pasted module:
                      shebang + docstring of probe/probe.py + the union of the imports
                      + collector/sentinel-audit.py between "# >>> probe-shared" and "# <<< probe-shared"
                      + probe/relsig.py between "# >>> relsig" and "# <<< relsig" (the signature check)
                      + probe/indicators.py, probe/logs.py and probe/imagelibs.py between their markers
                      + probe/probe.py from "# >>> probe-body" on
                      (an "# >>> early" ... "# <<< early" block of probe/probe.py, before "# >>> probe-body",
                      goes right after the imports: code that must run first)
  sentinel-probe-updater.py = shebang + docstring of probe/updater.py + the union of the imports
                      + probe/relsig.py (same section) + probe/updater.py from "# >>> updater-body" on

  python3 probe/build.py           write both (and probe/config.example.json)
  python3 probe/build.py --check   exit 1 when the committed files are not what the sources give
"""
from __future__ import annotations

import argparse
import ast
import io
import json
import re
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
COLLECTOR = ROOT / "collector" / "sentinel-audit.py"
BODY = HERE / "probe.py"
RELSIG = HERE / "relsig.py"
INDICATORS = HERE / "indicators.py"
LOGS = HERE / "logs.py"
IMAGE_LIBS = HERE / "imagelibs.py"
UPDATER = HERE / "updater.py"
OUT = HERE / "sentinel-probe.py"
UPDATER_OUT = HERE / "sentinel-probe-updater.py"
EXAMPLE = HERE / "config.example.json"
# the keys of sentinel/servers.py probe_config(), with placeholder values
EXAMPLE_CONFIG = {"server": "my-server", "url": "https://sentinel.example.com", "token": "sp_REPLACE",
                  "project_roots": ["/var/www"], "docker": True, "max_upload_mb": 50, "actions": [],
                  "protected_ips": ["203.0.113.7"], "protected_keys": [], "ban": "none",
                  "updates": "manual",
                  "indicators": {"enabled": False, "send_samples": False, "magento_db": False,
                                 "expected_ports": [22, 80, 443]},
                  "logs": [], "image_libs": True, "image_libs_max_new": 5, "backups": []}
PKG = HERE / "sentinel_probe"
LEGACY_MEMBER = "sentinel_probe/legacy.py"
SHEBANG = b"#!/usr/bin/env python3\n"
ZIP_DATE = (1980, 1, 1, 0, 0, 0)
MAX_ZIP = 1_500_000
RE_LEGACY_IMPORT = re.compile(r"^\s*(from\s+\.|from\s+sentinel_probe|import\s+sentinel_probe)", re.M)
EARLY = ("# >>> early", "# <<< early")
RE_IMPORT = re.compile(r"^(import \S+( as \S+)?|from \S+ import .+)$")


def between(text: str, start: str, end: str | None, what: str) -> str:
    i = text.find(start + "\n")
    if i < 0:
        sys.exit(f"build: marker {start!r} missing in {what}")
    if end is None:
        return text[i:]
    j = text.find(end + "\n", i)
    if j < 0:
        sys.exit(f"build: marker {end!r} missing in {what}")
    return text[i:j + len(end) + 1]


def imports(text: str, upto: str) -> list[str]:
    head = text[:text.find(upto + "\n")]
    return [l for l in head.splitlines() if RE_IMPORT.match(l) and "__future__" not in l]


def assemble(main: Path, marker: str, sections: list[tuple[Path, str, str]], title: str = "Sentinel probe") -> str:
    """shebang + main's docstring + the union of the imports + each (file, start, end) section + main from
    `marker` on. `from __future__ import annotations` stays the first statement."""
    body = main.read_text()
    tree = ast.parse(body)
    first = tree.body[0]
    if not (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str)):
        sys.exit(f"build: {main.name} must start with its docstring")
    docstring = ast.get_source_segment(body, first)
    version = re.search(r'^PROBE_VERSION = "([^"]+)"$', BODY.read_text(), re.M)
    if not version:
        sys.exit("build: PROBE_VERSION missing in probe/probe.py")
    texts = [(p.read_text(), start, end, p) for p, start, end in sections]
    imps = []
    for l in [l for text, start, _, _ in texts for l in imports(text, start)] + imports(body, marker):
        if l not in imps:
            imps.append(l)
    plain = sorted((l for l in imps if l.startswith("import ")), key=lambda l: l.split()[1])
    froms = sorted((l for l in imps if l.startswith("from ")), key=lambda l: l.split()[1])
    parts = [between(body, EARLY[0], EARLY[1], str(main.relative_to(ROOT))), ""] \
        if EARLY[0] + "\n" in body[:body.find(marker + "\n")] else []
    for text, start, end, p in texts:
        parts += [between(text, start, end, str(p.relative_to(ROOT))), ""]
    return "\n".join([
        "#!/usr/bin/env python3",
        docstring,
        f"# {title} {version.group(1)} - GENERATED by probe/build.py, do not edit.",
        "from __future__ import annotations",
        "",
        *plain,
        *froms,
        "",
        *parts,
        between(body, marker, None, str(main.relative_to(ROOT))),
    ])


RELSIG_PART = (RELSIG, "# >>> relsig", "# <<< relsig")


def legacy_text() -> str:
    return assemble(BODY, "# >>> probe-body",
                    [(COLLECTOR, "# >>> probe-shared", "# <<< probe-shared"), RELSIG_PART,
                     (INDICATORS, "# >>> indicators", "# <<< indicators"),
                     (LOGS, "# >>> logs", "# <<< logs"),
                     (IMAGE_LIBS, "# >>> image-libs", "# <<< image-libs")])


def package_files() -> dict[str, bytes]:
    """probe/sentinel_probe/* as zip members: sorted, never __pycache__/*.pyc, never a stale legacy.py."""
    if (PKG / "legacy.py").exists():
        sys.exit("build: probe/sentinel_probe/legacy.py must not exist (legacy.py is generated)")
    out: dict[str, bytes] = {}
    for p in sorted(PKG.rglob("*")):
        rel = p.relative_to(PKG).as_posix()
        if "__pycache__" in p.relative_to(PKG).parts or p.suffix == ".pyc":
            continue
        if p.is_symlink():
            sys.exit(f"build: symlink in probe/sentinel_probe: {rel}")
        if p.is_file():
            out["__main__.py" if rel == "__main__.py" else f"sentinel_probe/{rel}"] = p.read_bytes()
    return out


def zipapp(legacy: str, files: dict[str, bytes]) -> bytes:
    """D1: shebang line, then a stored zip, members sorted, fixed date and mode, no extra fields."""
    members = dict(files)
    members[LEGACY_MEMBER] = legacy.encode()
    buf = io.BytesIO()
    buf.write(SHEBANG)
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        for name in sorted(members):
            zi = zipfile.ZipInfo(name, ZIP_DATE)
            zi.compress_type = zipfile.ZIP_STORED
            zi.create_system = 3
            zi.external_attr = 0o100644 << 16
            z.writestr(zi, members[name])
    data = buf.getvalue()
    if len(data) > MAX_ZIP:
        sys.exit(f"build: zipapp is {len(data)} bytes, more than {MAX_ZIP}")
    return data


def build() -> bytes:
    legacy = legacy_text()
    if RE_LEGACY_IMPORT.search(legacy):
        sys.exit("build: the legacy module must not import sentinel_probe")
    return zipapp(legacy, package_files())


def build_updater() -> str:
    return assemble(UPDATER, "# >>> updater-body", [RELSIG_PART], "Sentinel probe updater")


def clashes(text: str) -> list[str]:
    """Top-level functions/classes defined twice: the parts are pasted into one file, so a second
    definition silently replaces the first (1.6.0: image-libs' _json() shadowed relsig's)."""
    seen: dict[str, int] = {}
    for n in ast.parse(text).body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            seen[n.name] = seen.get(n.name, 0) + 1
    return sorted(k for k, v in seen.items() if v > 1)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="only compare, exit 1 when out of date")
    ap.add_argument("--out", type=Path, default=OUT)
    a = ap.parse_args()
    for p, text in {a.out: legacy_text(), UPDATER_OUT: build_updater()}.items():
        if dup := clashes(text):
            sys.exit(f"build: defined twice in {p.name}: {', '.join(dup)} (rename one; the parts share one namespace)")
    want: dict[Path, bytes] = {a.out: build(), UPDATER_OUT: build_updater().encode(),
                               EXAMPLE: (json.dumps(EXAMPLE_CONFIG, indent=1) + "\n").encode()}
    if a.check:
        stale = [str(p) for p, data in want.items() if not p.is_file() or p.read_bytes() != data]
        if stale:
            print(f"out of date, run python3 probe/build.py: {', '.join(stale)}")
            return 1
        return 0
    for p, data in want.items():
        p.write_bytes(data)
        if p.suffix == ".py":
            p.chmod(0o755)
        print(f"written: {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
