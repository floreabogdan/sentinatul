"""The diagram of one project (plan 03): Internet → sites → entry containers → app → data stores → outside
addresses, from the `containers` and `edges` tables of meta/topology.json. Pure layout, deterministic: the same
rows give the same dict. A neighbour container of a project the user may not see is drawn without its name.

Only the columns that hold something are drawn, each column is ordered by what it is linked to (fewer crossings),
a volume is a line in its container's box, and a container that only shares a network gets one dotted link to
the container it most likely talks to — so nothing stands alone without a reason."""
from __future__ import annotations

import re

from . import indicators, intel, links, mapview

W = 1220
NW = 184
NH = 46
GAP = 12
TOP = 66
OUT_MAX = 12
GUT_MAX = 150
COLS = (("internet", "INTERNET"), ("sites", "SITES"), ("entry", "ENTRY"), ("app", "APP"), ("data", "DATA"),
        ("out", "OUTSIDE"))
SUBS = {"internet": "", "sites": "names it answers to", "entry": "takes the traffic in", "app": "runs the code",
        "data": "stores and queues", "out": "addresses it called"}
X = {name: 20 + i * 200 for i, (name, _) in enumerate(COLS)}        # the widest case: all six columns
STORE_PORTS = frozenset({3306, 5432, 6379, 11211, 9200, 5672, 27017})
RE_STORE = re.compile(r"(mysql|mariadb|postgres|redis|valkey|memcached|elasticsearch|opensearch|rabbitmq|mongo)", re.I)
ICON = {"internet": "globe", "sites": "link", "entry": "proxy", "app": "box", "data": "database", "out": "external"}
ARROW = {"edge web": "pub", "edge pub": "pub", "edge proxy": "proxy", "edge dep": "dep", "edge seen": "seen",
         "edge out": "out", "edge out bad": "bad"}


def _port(detail: str) -> int:
    try:
        return int(detail)
    except (TypeError, ValueError):
        return 0


def classify(names, edges, images) -> dict[str, str]:
    """container -> "entry" (it proxies a site or has a published port), "data" (a store image, or reached by a
    `seen` edge on a store port), else "app". Entry wins over data."""
    names = set(names)
    entry = {e["detail"] for e in edges if e["kind"] == "proxy"} | {e["dst"] for e in edges if e["kind"] == "pub"}
    data = {n for n in names if RE_STORE.search(images.get(n) or "")} | \
        {e["dst"] for e in edges if e["kind"] == "seen" and _port(e["detail"]) in STORE_PORTS}
    return {n: "entry" if n in entry else ("data" if n in data else "app") for n in sorted(names)}


def _empty() -> dict:
    return {"w": W, "h": TOP + 30, "nodes": [], "edges": [], "cols": [], "labels": [], "x": dict(X), "host": False}


def _image(image: str | None) -> str:
    """mysql:8.4 from docker.io/library/mysql:8.4@sha256:…"""
    s = (image or "").split("@")[0]
    return s.rsplit("/", 1)[-1] if s.count("/") > 1 or s.startswith(("docker.io/", "library/")) else s


def _layout(cols: dict[str, list]) -> tuple[list, dict, dict, int, int]:
    """Place the boxes: (nodes, id -> node, column -> x, width, bottom). Columns without a box are left out."""
    used = [name for name, _ in COLS if cols[name]]
    n = len(used)
    gut = min(GUT_MAX, max(64, (W - 40 - n * NW) / (n - 1))) if n > 1 else 0
    width = max(W, int(40 + n * NW + (n - 1) * gut))
    xs = {name: round(20 + i * (NW + gut), 1) for i, name in enumerate(used)}
    nodes, pos, bottom = [], {}, TOP
    for name in used:
        y = TOP
        for it in cols[name]:
            node = mapview._node(it["id"], None, y, it["h"], it["title"], it["sub"], it.get("level", "none"),
                                 it.get("score"), it["href"], it["cls"], it.get("lines", ()), w=NW, x=xs[name],
                                 icon=it.get("icon"))
            if it.get("tip"):
                node["tip"] = it["tip"]
            nodes.append(node)
            pos[it["id"]] = node
            y += it["h"] + GAP
        bottom = max(bottom, y - GAP)
    return nodes, pos, xs, width, bottom


def _order(cols: dict[str, list], pairs: list[tuple[str, str]]) -> None:
    """Order every column by the mean row of what its boxes are linked to in the columns before it (two passes,
    left to right then right to left then left to right): linked boxes face each other, lines cross less.
    A box with no link keeps its place after the linked ones, by name."""
    col_of = {it["id"]: name for name, items in cols.items() for it in items}
    order = [name for name, _ in COLS]
    near: dict[str, set] = {}
    for a, b in pairs:
        if a in col_of and b in col_of and col_of[a] != col_of[b]:
            near.setdefault(a, set()).add(b)
            near.setdefault(b, set()).add(a)

    def rows() -> dict[str, int]:
        return {it["id"]: i for items in cols.values() for i, it in enumerate(items)}

    def sweep(names, side) -> None:
        for name in names:
            row = rows()
            idx = order.index(name)

            def key(it):
                peers = [row[p] for p in near.get(it["id"], ()) if side(order.index(col_of[p]), idx)]
                return (0, sum(peers) / len(peers), it["sort"]) if peers else (1, 0, it["sort"])
            cols[name].sort(key=key)

    for items in cols.values():
        items.sort(key=lambda it: it["sort"])
    sweep(order[1:], lambda p, i: p < i)
    sweep(order[-2::-1], lambda p, i: p > i)
    sweep(order[1:], lambda p, i: p < i)


def build(hub) -> dict:
    """{"w", "h", "nodes", "edges", "cols", "labels", "x", "host"} of the hub's project; no nodes when it has no
    container row and no site of the host's web server."""
    conn, sid, key, slug = hub.conn, hub.srv["id"], hub.area["key"], hub.srv["slug"]
    rows = {r["name"]: dict(r) for r in conn.execute(
        "SELECT name, image, state, facts FROM containers WHERE server_id = ? AND project_key = ? AND gone_at IS NULL"
        " ORDER BY name", (sid, key))}
    if not rows:
        return _host_build(hub)
    ours = set(rows)
    edges = [dict(r) for r in conn.execute("SELECT kind, src, dst, detail FROM edges WHERE server_id = ?"
                                           " ORDER BY kind, src, dst, detail", (sid,))]
    edges = [e for e in edges if e["src"] in ours or e["dst"] in ours or e["detail"] in ours]
    # neighbours: containers of other projects reached by `seen` or `proxy`
    other = set()
    for e in edges:
        if e["kind"] == "seen":
            other |= {x for x in (e["src"], e["dst"]) if x not in ours and x != "host"}
        elif e["kind"] == "proxy" and (e["detail"] in ours or e["dst"] in ours):
            other |= {x for x in (e["dst"], e["detail"]) if x and x not in ours}
    nb_rows = {}
    if other:
        marks = ",".join("?" * len(other))
        nb_rows = {r["name"]: dict(r) for r in conn.execute(
            f"SELECT name, image, project_key FROM containers WHERE server_id = ? AND name IN ({marks})",
            (sid, *sorted(other)))}
    images = {n: r["image"] for n, r in {**nb_rows, **rows}.items()}
    cls_of = classify(ours | set(nb_rows), edges, images)
    risk = {c["name"]: c for c in hub.area.get("containers") or [] if c.get("name")}
    volumes: dict[str, list] = {}
    for e in edges:
        if e["kind"] == "vol" and e["src"] in ours:
            volumes.setdefault(e["src"], []).append(e["detail"] or e["dst"].split(":", 1)[-1])

    cols: dict[str, list] = {n: [] for n, _ in COLS}
    ids: dict[str, str] = {}                              # container name -> node id

    for n in sorted(ours):
        r, col = rows[n], cls_of[n]
        ids[n] = f"c:{n}"
        running = (r["state"] or "running") == "running"
        c = risk.get(n) or {}
        vols = sorted(set(volumes.get(n) or []))
        line = [f"{len(vols)} volume{'' if len(vols) == 1 else 's'} · {vols[0]}"] if vols else []
        cols[col].append({"sort": ("" if running else "~") + n, "id": ids[n], "title": n,
                          "sub": _image(r["image"]) + ("" if running else f" · {r['state']}"),
                          "href": links.container(slug, key, n), "cls": f"pm {col}" + ("" if running else " stopped"),
                          "h": NH + 13 * len(line), "lines": line, "icon": ICON[col],
                          "level": c.get("level", "none"), "score": c.get("score") if c.get("tid") else None,
                          "tip": f"{n} — {r['image']}" + ("" if running else f" ({r['state']})")
                                 + "".join(f"\nvolume {v}" for v in vols)})
    hidden = 0
    for n in sorted(nb_rows):
        their = nb_rows[n]["project_key"]
        col = cls_of.get(n, "app")
        if their and their in hub.snap.areas_by_key:
            ids[n] = f"c:{n}"
            cols[col].append({"sort": n, "id": ids[n], "title": n, "sub": "another project",
                              "href": links.container(slug, their, n), "cls": "pm nb", "h": NH, "icon": ICON[col]})
        else:
            ids[n] = f"nb:{hidden}"
            cols[col].append({"sort": f"~{hidden:04d}", "id": ids[n], "title": "another project", "sub": "",
                              "href": None, "cls": "pm nb", "h": NH, "icon": ICON[col]})
            hidden += 1

    sites = set(s for s in hub.area.get("vhosts") or [] if isinstance(s, str))
    sites |= {e["src"] for e in edges if e["kind"] == "proxy" and (e["dst"] in ours or e["detail"] in ours)}
    from .projectview import linkable_sites
    site_links = linkable_sites(conn, hub.user, hub.srv)
    for st in sorted(sites):
        cols["sites"].append({"sort": st, "id": f"s:{st}", "title": st, "sub": "", "h": 34,
                              "href": links.site(slug, st) if st in site_links else None, "cls": "pm sites",
                              "icon": ICON["sites"]})
    pub = [e for e in edges if e["kind"] == "pub" and e["dst"] in ours]
    if pub or sites:
        cols["internet"].append({"sort": "", "id": "i:net", "title": "Internet", "sub": "anyone", "href": None,
                                 "cls": "pm internet", "h": NH, "icon": ICON["internet"], "level": "p1"})

    seen_out = [p for p in indicators.outbound_peers(conn, sid) if p.get("container") in ours]
    peers = sorted({p["ip"] for p in seen_out})[:OUT_MAX]
    out_edges = sorted({(p["container"], p["ip"]) for p in seen_out if p["ip"] in peers})
    bad = {ip for ip in peers if intel.lookup(conn, ip)}
    for ip in peers:
        cols["out"].append({"sort": ip, "id": f"o:{ip}", "title": ip, "sub": "listed address" if ip in bad else "",
                            "href": links.ip(slug, ip), "cls": "pm out", "h": NH if ip in bad else 34,
                            "icon": ICON["out"], "level": "p1" if ip in bad else "none"})

    # ---------- what is linked to what: (from id, to id, class, label) ----------
    wires: list[tuple] = []
    joined: set = set()

    def wire(a, b, cls, label=None):
        if a and b and a != b and (a, b, cls, label) not in wires:
            wires.append((a, b, cls, label))

    for st in sorted(sites):
        wire("i:net", f"s:{st}", "edge web")
    for e in pub:
        wire("i:net", ids.get(e["dst"]), "edge pub", e["detail"] if _port(e["detail"]) else None)
    proxied = set()
    for e in edges:
        k, src, dst, det = e["kind"], e["src"], e["dst"], e["detail"]
        if k == "proxy" and src in sites:
            proxied.add(src)
            if det and det in ids:
                wire(f"s:{src}", ids[det], "edge proxy")
                wire(ids[det], ids.get(dst), "edge proxy")
                joined |= {frozenset((det, dst))}
            else:
                wire(f"s:{src}", ids.get(dst), "edge proxy")
        elif k == "dep" and src in ids and dst in ids:
            wire(ids[src], ids[dst], "edge dep")
            joined.add(frozenset((src, dst)))
        elif k == "seen" and src in ids and dst in ids:
            wire(ids[src], ids[dst], "edge seen", det)
            joined.add(frozenset((src, dst)))
    # a site no proxy edge explains: the container that names it in VIRTUAL_HOST serves it
    for st in sorted(sites - proxied):
        for n in sorted(ours):
            hosts = [h.strip() for h in ((risk.get(n) or {}).get("virtual_host") or "").split(",")]
            if st in hosts:
                wire(f"s:{st}", ids[n], "edge proxy")
    # a container with no link yet: one dotted line from the container on its network that has the most links
    linked = {x for w in wires for x in w[:2]}
    weight: dict[str, int] = {}
    for w in wires:
        for x in w[:2]:
            weight[x] = weight.get(x, 0) + 1
    mates: dict[str, set] = {}
    for e in edges:
        if e["kind"] == "net" and e["src"] in ours and e["dst"] in ours:
            mates.setdefault(e["src"], set()).add(e["dst"])
            mates.setdefault(e["dst"], set()).add(e["src"])
    rank = {"entry": 0, "app": 1, "data": 2}
    for n in sorted(ours):
        if ids[n] in linked:
            continue
        best = sorted((m for m in mates.get(n, ()) if ids[m] in linked and cls_of[m] != "data"),
                      key=lambda m: (abs(rank[cls_of[m]] - rank[cls_of[n]]) != 1, -weight.get(ids[m], 0), m))
        best = best or sorted((m for m in mates.get(n, ()) if ids[m] in linked), key=lambda m: (-weight.get(ids[m], 0), m))
        if best:
            a, b = (best[0], n) if rank[cls_of[best[0]]] <= rank[cls_of[n]] else (n, best[0])
            wire(ids[a], ids[b], "edge net")
    for cname, ip in out_edges:
        wire(ids[cname], f"o:{ip}", "edge out bad" if ip in bad else "edge out")

    _order(cols, [(a, b) for a, b, _, _ in wires])
    nodes, pos, xs, width, bottom = _layout(cols)
    out, labels = _draw(wires, pos)
    return {"w": width, "h": bottom + 28, "nodes": nodes, "edges": out, "labels": labels, "x": xs, "host": False,
            "cols": [(xs[n], t, SUBS[n]) for n, t in COLS if n in xs]}


def _draw(wires: list[tuple], pos: dict) -> tuple[list, list]:
    """The paths and the port labels of the wires between placed boxes."""
    out, spots = [], {}
    for a, b, cls, label in wires:
        if a not in pos or b not in pos:
            continue
        s, d = pos[a], pos[b]
        y1, y2 = s["y"] + s["h"] / 2, d["y"] + d["h"] / 2
        arrow = ARROW.get(cls)
        if abs(s["x"] - d["x"]) < 1:                   # same column: a loop on the right side
            x = s["x"] + s["w"]
            bow = 26 + min(40, abs(y2 - y1) / 6)
            e = {"d": f"M{x:.1f},{y1:.1f} C{x + bow:.1f},{y1:.1f} {x + bow:.1f},{y2:.1f} {x:.1f},{y2:.1f}", "cls": cls}
            lx, ly = x + bow * 0.75 + 4, (y1 + y2) / 2 + 3
        else:
            x1, x2 = (s["x"] + s["w"], d["x"]) if d["x"] > s["x"] else (s["x"], d["x"] + d["w"])
            e = mapview._curve(x1, y1, x2, y2, cls)
            lx, ly = x2 - 30 if x2 > x1 else x2 + 30, y2 + 3
        e["arrow"] = arrow
        if e not in out:
            out.append(e)
        if label:
            spot = spots.setdefault((round(lx, 1), round(ly, 1)), [])
            if str(label) not in spot:
                spot.append(str(label))
    labels = [{"x": x, "y": y, "text": " · ".join(t), "w": 12 + 5.6 * len(" · ".join(t)), "cls": ""}
              for (x, y), t in sorted(spots.items())]
    return out, labels


def _host_build(hub) -> dict:
    """A project the host's own web server serves (no container): Internet → its sites → the web server → the
    code, and the stores that listen on this server. Empty when the project has no such site."""
    a, snap, slug = hub.area, hub.snap, hub.srv["slug"]
    sites = sorted(s for s in a.get("host_sites") or [] if isinstance(s, str))
    if not sites:
        return _empty()
    from .projectview import linkable_sites
    site_links = linkable_sites(hub.conn, hub.user, hub.srv)
    cols: dict[str, list] = {n: [] for n, _ in COLS}
    cols["internet"].append({"sort": "", "id": "i:net", "title": "Internet", "sub": "anyone", "href": None,
                             "cls": "pm internet", "h": NH, "icon": ICON["internet"], "level": "p1"})
    for st in sites:
        cols["sites"].append({"sort": st, "id": f"s:{st}", "title": st, "sub": "", "h": 34,
                              "href": links.site(slug, st) if st in site_links else None, "cls": "pm sites",
                              "icon": ICON["sites"]})
    _, names = snap._host_web()
    cols["entry"].append({"sort": "", "id": "h:web", "title": " + ".join(names) or "web server",
                          "sub": "web server on the host itself", "href": None, "cls": "pm entry", "h": NH,
                          "icon": ICON["entry"]})
    kinds = [k for k in (a.get("facts") or {}).get("kinds") or [] if ":" not in k]
    cols["app"].append({"sort": "", "id": "h:app", "title": a["name"], "sub": " · ".join(kinds) or "code on disk",
                        "href": links.project(slug, a["key"]), "cls": "pm app", "h": NH + 13, "icon": "folder",
                        "lines": [a["path"] or ""], "level": a["level"], "score": a["score"]})
    wires = [("i:net", f"s:{st}", "edge web", None) for st in sites]
    wires += [(f"s:{st}", "h:web", "edge proxy", None) for st in sites]
    wires.append(("h:web", "h:app", "edge proxy", None))
    listeners = snap.meta.get("listeners") if isinstance(snap.meta.get("listeners"), list) else []
    ports = sorted({l["port"] for l in listeners if isinstance(l, dict) and l.get("port") in STORE_PORTS})
    for p in ports:
        open_ = any(l.get("public") for l in listeners if isinstance(l, dict) and l.get("port") == p)
        cols["data"].append({"sort": f"{p:05d}", "id": f"h:{p}", "title": mapview.PORT_NAMES.get(p, "service"),
                             "sub": f":{p} · " + ("open to the internet" if open_ else "localhost only"),
                             "href": None, "cls": "pm data", "h": NH, "icon": ICON["data"],
                             "level": "p2" if open_ else "none"})
        wires.append(("h:app", f"h:{p}", "edge net", None))
    nodes, pos, xs, width, bottom = _layout(cols)
    out, labels = _draw(wires, pos)
    return {"w": width, "h": bottom + 28, "nodes": nodes, "edges": out, "labels": labels, "x": xs, "host": True,
            "cols": [(xs[n], t, SUBS[n]) for n, t in COLS if n in xs]}
