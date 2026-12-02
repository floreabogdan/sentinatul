"""Collector `disk` (design §5.4, inventory): `du -sxk` per project and `docker system df -v` into
meta/disk.json. Never raises; a missing or unreachable docker is capability `disk.docker` missing-tool."""
from __future__ import annotations

import json
import os
import re

from . import kit, legacy, stats

DU = ("nice", "-n", "19", "du", "-sxk")
DF = ("docker", "system", "df", "-v", "--format", "{{json .}}")
DU_EACH = 60
DU_TOTAL = 300
DF_TIMEOUT = 120
MAX_PROJECTS = 300
MAX_ROWS = 500
MEMBER = "meta/disk.json"
SOCKET = "/var/run/docker.sock"
RE_VOLUME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$")      # docker's own volume name rule
RE_ID = re.compile(r"^(sha256:)?[0-9a-f]{12,64}$")
RE_TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")


def _int(v) -> int:
    v = str(v if v is not None else "").strip()
    return int(v) if v.isdigit() and len(v) < 12 else 0


def _size(v) -> int:
    n = stats.parse_size(v) if isinstance(v, str) else None
    return int(n) if n is not None else 0


def _docs(raw: bytes) -> list:
    text = raw.decode("utf-8", "replace").strip()
    try:
        doc = json.loads(text)
        return [doc] if isinstance(doc, dict) else []
    except ValueError:
        pass
    out = []
    for line in text.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if isinstance(doc, dict):
            out.append(doc)
    return out


def parse_df(raw: bytes) -> dict:
    vols, imgs, cache = [], [], 0
    for doc in _docs(raw):
        for v in doc.get("Volumes") or []:
            if isinstance(v, dict) and isinstance(v.get("Name"), str) and RE_VOLUME.match(v["Name"]) \
                    and len(vols) < MAX_ROWS:
                vols.append({"name": v["Name"], "bytes": _size(v.get("Size")), "links": _int(v.get("Links"))})
        for i in doc.get("Images") or []:
            if not isinstance(i, dict) or not isinstance(i.get("ID"), str) or not RE_ID.match(i["ID"]) \
                    or len(imgs) >= MAX_ROWS:
                continue
            repo, tag = str(i.get("Repository") or ""), str(i.get("Tag") or "")
            tags = [f"{repo}:{tag}"] if repo and tag and "<none>" not in (repo, tag) \
                and RE_TAG.match(f"{repo}:{tag}") else []
            imgs.append({"id": i["ID"], "tags": tags, "bytes": _size(i.get("Size")),
                         "shared": _size(i.get("SharedSize")), "containers": _int(i.get("Containers"))})
        for b in doc.get("BuildCache") or []:
            if isinstance(b, dict):
                cache += _size(b.get("Size"))
    return {"volumes": vols, "images": imgs, "build_cache": cache}


def _projects(ctx, truncated: list) -> list:
    out, du_left = [], float(DU_TOTAL)
    disc = ctx.share.get("discovery") if isinstance(ctx.share.get("discovery"), dict) else {}
    projects = [p for p in disc.get("projects") or [] if isinstance(p, dict)][:MAX_PROJECTS]
    for p in projects:
        name, path = str(p.get("name") or "")[:128], p.get("path")
        if not isinstance(path, str) or not path.startswith("/") or ".." in path.split("/") or "\0" in path:
            continue
        t = min(DU_EACH, du_left, kit.left(ctx))
        if t <= 0:
            truncated.append(name)
            continue
        start = kit.left(ctx)
        try:
            rc, got, _err = kit.sh(DU + (path,), timeout=t)
        except Exception:  # noqa: BLE001 - a project left out, never the run
            rc, got = -1, b""
        du_left -= max(0.0, start - kit.left(ctx))
        field = got.decode("utf-8", "replace").split("\t", 1)[0].split(None, 1)[0] if got.strip() else ""
        if rc == 0 and field.isdigit():
            out.append({"name": name, "bytes": int(field) * 1024})
        else:
            truncated.append(name)
    return out


def _df(ctx) -> dict:
    empty = {"volumes": [], "images": [], "build_cache": 0}
    if not ctx.root and not os.access(SOCKET, os.R_OK | os.W_OK):
        legacy.note("disk.docker", "missing-tool", "docker socket")
        return empty
    try:
        rc, got, err = kit.sh(DF, timeout=min(DF_TIMEOUT, kit.left(ctx)))
    except Exception as e:  # noqa: BLE001
        rc, got, err = -1, b"", f"{type(e).__name__}: {e}"
    if rc != 0:
        legacy.note("disk.docker", "missing-tool", str(err or rc)[:200])
        return empty
    legacy.note("disk.docker", "ok")
    return parse_df(got)


def collect_disk(ctx) -> None:
    truncated: list = []
    doc = {"schema": 1, "projects": [], "volumes": [], "images": [], "build_cache": 0, "truncated": truncated}
    try:
        doc["projects"] = _projects(ctx, truncated)
        doc.update(_df(ctx))
    except Exception as e:  # noqa: BLE001 - the part writes what it has
        legacy.note("disk", "error", f"{type(e).__name__}: {e}"[:200])
    ctx.put(MEMBER, json.dumps(doc).encode())
    return None


kit.collector("disk", kinds=("inventory",), budget=420.0, after=("discovery",), commands=(DU, DF))(collect_disk)
