"""The Config tab of a project page (plan 07): current vs recommended runtime settings, with copyable snippets."""
from __future__ import annotations

from . import configrules, projecthub
from . import aiproj


def groups(rows: list[dict]) -> list[dict]:
    """One dict per (container, runtime) in row order, each with its rows and its config snippet."""
    out: dict[tuple[str, str], dict] = {}
    for r in rows:
        k = (r["container"], r["runtime"])
        if k not in out:
            out[k] = {"container": r["container"], "runtime": r["runtime"], "flavour": r.get("flavour", ""),
                      "version": r.get("version", ""), "rows": []}
        out[k]["rows"].append(r)
    res = list(out.values())
    for n, g in enumerate(res, 1):
        g["snippet"] = configrules.snippet(g["rows"], g["runtime"])
        g["id"] = f"cfg-snip-{n}"
    return res


def build(request, hub) -> dict:
    rep = configrules.report(hub)
    rows = rep["rows"]
    return {"cfg": {"at": rep["facts"].get("at"), "env": rep["env"], "kind": rep["kind"], "groups": groups(rows),
                    "counts": configrules.counts(rows)},
            "cfgnote": aiproj.cfgnote_box(hub)}


def badge(hub) -> str | None:
    try:
        c = configrules.counts(configrules.evaluate(hub))
    except Exception:
        return None
    n = c["high"] + c["medium"]
    return str(n) if n > 0 else None


TAB = projecthub.Tab(id="config", label="Config", icon="sliders", order=70, perm="", build=build,
                     template="project/config.html", badge=badge)
