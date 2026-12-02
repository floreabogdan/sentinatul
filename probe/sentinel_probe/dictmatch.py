"""Part `dict-match` (probe 2.0, plan 09, design §6.5): the files of each project's web roots changed in the last
DAYS days are searched, in one linear pass each, for the skimmer domains and GTM ids of the approved dictionary
(state/dict.json, dictsync). Values are compared as literals; nothing from the dictionary is ever compiled.
Never follows a symlink, never raises; a non-root probe reads what its user can read."""
from __future__ import annotations

import json
import os
import re
import stat

from . import dictsync, kit, legacy

EXTS = (".js", ".php", ".phtml", ".html", ".htm")
FILE_MAX = 2 << 20
FILES_MAX = 2000
HITS_MAX = 200
DAYS = 7
SKIP_DIRS = (".git", "node_modules")
RE_TOKEN = re.compile(rb"[A-Za-z0-9.-]{4,253}")        # one linear pass; hosts and GTM ids are checked per token


def _domain(t: str, domains) -> str | None:
    """The dictionary entry `t` is or is below (a parent with at least 2 labels), else None."""
    if not dictsync.RE_HOST.fullmatch(t):
        return None
    if t in domains:
        return t
    i = t.find(".")
    while i >= 0:
        rest = t[i + 1:]
        if rest.count(".") < 1:
            break
        if rest in domains:
            return rest
        i = t.find(".", i + 1)
    return None


def tokens(data: bytes, sets: dict) -> list:
    """(line, kind "domain" | "gtm", value) of the tokens of `data` in the sets, in file order, distinct."""
    domains, gtm = sets.get("domains") or set(), sets.get("gtm") or set()
    out, seen = [], set()
    line, last = 1, 0
    for m in RE_TOKEN.finditer(data):
        t = m.group().decode("ascii").strip(".-")
        if not t:
            continue
        hit = None
        up = t.upper()
        if gtm and up in gtm and dictsync.RE_GTM.fullmatch(up):
            hit = ("gtm", up)
        elif domains:
            v = _domain(t.lower(), domains)
            if v is not None:
                hit = ("domain", v)
        if hit is None or hit in seen:
            continue
        seen.add(hit)
        line += data.count(b"\n", last, m.start())
        last = m.start()
        out.append((line, hit[0], hit[1]))
    return out


def scan(ctx, projects: list, sets: dict, now: float) -> dict:
    hits, truncated, seen = [], [], set()
    files = 0
    since = now - DAYS * 86400

    def stop(word: str) -> bool:
        if word not in truncated:
            truncated.append(word)
        return True

    done = False
    for p in projects if isinstance(projects, list) else []:
        if done:
            break
        if not isinstance(p, dict) or not isinstance(p.get("name"), str):
            continue
        roots = p.get("web_roots") if isinstance(p.get("web_roots"), list) else []
        for root in roots:
            if done:
                break
            if not isinstance(root, str) or not root.startswith("/"):
                continue
            try:
                fd = legacy.open_dir(root)
            except OSError:
                continue
            try:
                for dirpath, dirnames, filenames, dirfd in os.fwalk(".", dir_fd=fd, follow_symlinks=False):
                    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                    for name in sorted(filenames):
                        if not name.endswith(EXTS):
                            continue
                        if kit.left(ctx) <= 0:
                            done = stop("time")
                            break
                        if files >= FILES_MAX:
                            done = stop("files")
                            break
                        try:
                            st = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                        except OSError:
                            continue
                        if not stat.S_ISREG(st.st_mode) or st.st_mtime < since or st.st_size > FILE_MAX:
                            continue
                        files += 1
                        data = legacy.read_at(dirfd, name, FILE_MAX)
                        if not data:
                            continue
                        path = os.path.normpath(os.path.join(root, dirpath, name))[:512]
                        for line, kind, value in tokens(data, sets):
                            key = (p["name"], path, kind, value)
                            if key in seen:
                                continue
                            if len(hits) >= HITS_MAX:
                                done = stop("hits")
                                break
                            seen.add(key)
                            hits.append({"project": p["name"], "file": path, "line": line, "kind": kind,
                                         "value": value})
                        if done:
                            break
                    if done:
                        break
            except OSError:
                pass
            finally:
                os.close(fd)
    return {"hits": hits, "truncated": truncated}


@kit.collector("dict-match", kinds=("audit",), budget=30.0, after=("discovery",), config="dict")
def dict_match(ctx) -> None:
    doc = {"schema": 1, "version": 0, "hits": [], "truncated": []}
    try:
        sets = dictsync.load(ctx.state)
        doc["version"] = sets.get("version", 0)
        if any(sets.get(k) for k in ("domains", "gtm")):
            disc = ctx.share.get("discovery")
            projects = disc.get("projects") if isinstance(disc, dict) else None
            doc.update(scan(ctx, projects or [], sets, ctx.now))
    except Exception as e:  # noqa: BLE001 - a collector never raises
        ctx.legacy.note("dict-match", "error", str(e))
    try:
        ctx.put("meta/dicthits.json", json.dumps(doc).encode())
    except Exception as e:  # noqa: BLE001
        ctx.legacy.note("dict-match", "error", str(e))
