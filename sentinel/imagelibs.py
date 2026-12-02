"""Application libraries inside docker images (probe 1.6, plan C4-C7).

The probe sends one CycloneDX SBOM per running image (images/<id>/app-libs.cdx.json); this module checks those
members when a bundle arrives. collector/sentinel-collect.py scans them with `trivy sbom`, sentinel/importer.py
joins the result with the OS packages of the same image, and sentinel/parity.py compares them with a local scan."""
from __future__ import annotations

import json
import re
from pathlib import Path

SBOM_NAME = "app-libs.cdx.json"
SBOM_MAX = 4 << 20
RE_SBOM = re.compile(r"images/[0-9a-f]{64}/app-libs\.cdx\.json")
REJECTED = "sbom-rejected.json"      # written by Sentinel into the unpacked bundle, read by the server page


def bad_sbom_path(name: str) -> bool:
    """A member that looks like an SBOM but is not at images/<64 hex>/app-libs.cdx.json: the whole upload is
    refused, as for any other member path that is not allowed."""
    return name.endswith(".cdx.json") and not RE_SBOM.fullmatch(name)


def _sbom_problem(path: Path) -> str | None:
    try:
        size = path.lstat().st_size
        if size > SBOM_MAX:
            return f"over {SBOM_MAX >> 20} MB"
        doc = json.loads(path.read_bytes())
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        return "not JSON"
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX" or not isinstance(doc.get("components"), list):
        return "not a CycloneDX SBOM"
    return None


def check_sboms(dest: Path) -> list[dict]:
    """After a bundle passed the manifest checks: every SBOM over SBOM_MAX or not CycloneDX JSON is removed (the
    upload is still accepted) and listed in <dest>/sbom-rejected.json for the server page."""
    rejected = []
    images = dest / "images"
    if not images.is_dir():
        return rejected
    for path in sorted(images.glob(f"*/{SBOM_NAME}")):
        problem = _sbom_problem(path)
        if problem:
            path.unlink(missing_ok=True)
            rejected.append({"image": path.parent.name, "reason": problem})
    if rejected:
        (dest / REJECTED).write_text(json.dumps(rejected))
    return rejected


def rejected(unpacked: Path) -> dict[str, str]:
    """{image id: reason} of the SBOMs Sentinel dropped from this bundle."""
    try:
        rows = json.loads((unpacked / REJECTED).read_text())
    except (OSError, ValueError):
        return {}
    return {r["image"]: str(r.get("reason", ""))[:80] for r in rows if isinstance(r, dict) and isinstance(r.get("image"), str)} \
        if isinstance(rows, list) else {}


def sbom_gap(unpacked: Path) -> dict | None:
    """The server page's blind-spot line for SBOMs dropped from the newest bundle ("SBOM rejected"), or None."""
    bad = rejected(unpacked)
    if not bad:
        return None
    reasons = ", ".join(sorted(set(bad.values())))
    return {"name": "image_libs", "status": "error",
            "reason": f"SBOM rejected for {len(bad)} image{'' if len(bad) == 1 else 's'} ({reasons})"}
