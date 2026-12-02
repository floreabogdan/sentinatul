"""Server-side layout of the infrastructure map (an SVG drawn by templates/map.html).

Columns, left to right: Internet -> entry points -> projects -> workloads. Rows are bands that say how a project
is reached: behind the front door (the proxy or the host's web server), on a port of its own, or not at all;
the last band is the server itself (SSH, host services, host OS, kernel). Every line is a right-angled
connector on a lane of its own, so a project with a way in always shows it and one without says why.
"""
from __future__ import annotations

from . import links, nav
from .insights import Snapshot

W = 1262
X_NET, W_NET = 16, 130
X_ENT, W_ENT = 196, 214
X_AREA, W_AREA = 470, 270
X_WK, CHIP_W, CHIP_GAP = 784, 226, 10
COL = {"net": (X_NET, W_NET), "entry": (X_ENT, W_ENT), "area": (X_AREA, W_AREA), "wk": (X_WK, CHIP_W)}
TOP = 62
CHIP_H, ROW_GAP, AREA_GAP = 28, 6, 18
BAND_H, BAND_GAP = 36, 22
DOOR_H, PILL_H, PILL_GAP = 62, 40, 8
WK_MAX = 12                     # chips drawn per project; the rest is one "+N more" chip
PORT_NAMES = {21: "ftp", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp", 143: "imap",
              443: "https", 465: "smtps", 587: "smtp", 993: "imaps", 995: "pop3s", 2049: "nfs", 2082: "cpanel",
              2083: "cpanel", 2086: "whm", 2087: "whm", 3306: "mysql", 4949: "munin", 5432: "postgres",
              5666: "nrpe", 5672: "amqp", 6379: "redis", 8080: "http", 8443: "https", 9100: "node-exporter",
              9200: "opensearch", 9300: "opensearch", 10050: "zabbix", 11211: "memcached", 15672: "rabbitmq",
              27017: "mongodb"}


def _fit(text: str, width: float, px: float = 7.0) -> str:
    n = max(4, int(width / px))
    return text if len(text) <= n else text[: n - 1] + "…"


def _node(id_, col, y, h, title, sub="", level="none", score=None, href=None, cls="", lines=(), w=None, x=None,
          icon=None):
    x0, w0 = COL[col] if col in COL else (x, w)
    x0 = x if x is not None else x0
    w0 = w if w is not None else w0
    small = cls.startswith("wk")
    pw = (10 + 6.6 * len(f"{score:,}")) if score is not None else 0
    text_w = w0 - 26 - (pw + 12 if score is not None else 0) - (20 if icon else 0)
    return {"id": id_, "x": x0, "y": y, "w": w0, "h": h, "cls": cls, "level": level, "href": href, "icon": icon,
            "title": _fit(title, text_w, 6.4 if small else 7.4), "full": title, "sub": _fit(sub, w0 - 30, 5.6),
            "score": score, "pw": pw, "lines": [_fit(l, w0 - 30, 5.4) for l in lines]}


def _n(k: int, word: str) -> str:
    return f"{k} {word}{'' if k == 1 else 's'}"


def _curve(x1, y1, x2, y2, cls):
    mx = (x1 + x2) / 2
    return {"d": f"M{x1:.1f},{y1:.1f} C{mx:.1f},{y1:.1f} {mx:.1f},{y2:.1f} {x2:.1f},{y2:.1f}", "cls": cls}


def _path(points, cls, arrow=None) -> dict:
    """A right-angled connector through `points`; `arrow` names the marker at its end."""
    d = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(points))
    return {"d": d, "cls": cls, "arrow": arrow}


def _elbow(x1, y1, x2, y2, lane, cls, arrow=None) -> dict:
    """From (x1, y1) to (x2, y2) turning on the vertical lane; a straight line when both are level."""
    if abs(y1 - y2) < 0.5:
        return _path([(x1, y1), (x2, y2)], cls, arrow)
    return _path([(x1, y1), (lane, y1), (lane, y2), (x2, y2)], cls, arrow)


def _href(slug: str | None, url_of) -> str:
    """url_of(slug) is a links.* call; without a slug the same path without the /s/<slug> prefix."""
    return url_of(slug) if slug else url_of("x")[len(nav.PREFIX) + 1:]


def _ports(ports) -> str:
    return ", ".join(f":{p}" for p in ports)


def port_label(port) -> str:
    """":9200 opensearch" for a well-known port, ":41715" otherwise."""
    name = PORT_NAMES.get(port) if isinstance(port, int) else None
    return f":{port} {name}" if name else f":{port}"


def build(snap: Snapshot, slug: str | None = None, stopped: dict | None = None) -> dict:
    """The map; node links point at /s/<slug>/... when slug is given. `stopped`: project key -> number of
    containers that exist but do not run (the scan lists running ones only)."""
    nodes, edges, bands = [], [], []
    stopped = stopped or {}
    areas = [a for a in snap.areas if a["workloads"] or a["vhosts"]]      # a site alone is a way in: draw it
    idle = [a for a in snap.areas if not (a["workloads"] or a["vhosts"])]
    entries, local = snap.entries()

    # ---------- who lets whom in ----------
    doors = [g for g in entries if g["kind"] == "web" or (g["kind"] == "container" and g["proxy"])]
    if not doors and any(a["vhosts"] for a in areas):
        # sites are known but no listener was matched to them: still a way in, never an island
        doors = [{"key": "web", "label": "web server", "kind": "web", "ports": [], "score": None, "level": "host",
                  "proxy": False, "container": None}]
    door_ctr = {g["key"]: g for g in doors if g["kind"] == "container"}
    host_door = next((g for g in doors if g["kind"] == "web"), None)
    ctr_door = next(iter(door_ctr.values()), None)
    own: dict[str, list] = {}                   # project key -> entries of its own published ports
    for g in entries:
        if g["kind"] == "container" and g["key"] not in door_ctr:
            a = next((a for a in areas if any(c["name"] == g["key"] for c in a["containers"])), None)
            if a is not None:
                own.setdefault(a["key"], []).append(g)

    def door_of(a) -> dict | None:
        mine = next((door_ctr[c["name"]] for c in a["containers"] if c["name"] in door_ctr), None)
        if mine is not None:
            return mine
        if not a["vhosts"]:
            return None
        if a.get("host_sites") and host_door is not None:
            return host_door
        return ctr_door or host_door

    behind = [a for a in areas if door_of(a) is not None]
    direct = [a for a in areas if door_of(a) is None and own.get(a["key"])]
    inside = [a for a in areas if door_of(a) is None and not own.get(a["key"])]

    y = TOP
    public_mids: list[float] = []               # entry nodes the Internet reaches, top to bottom
    first_entry_y: float | None = None

    def band(title: str, sub: str) -> None:
        nonlocal y
        bands.append({"y": y, "title": title, "sub": sub, "x1": X_ENT, "x2": W - 16})
        y += BAND_H

    def entry_node(n: dict) -> None:
        nonlocal first_entry_y
        nodes.append(n)
        if first_entry_y is None:
            first_entry_y = n["y"]

    def place(a: dict, y0: float, dashed: bool) -> tuple[float, float]:
        """Draw the project at y0 with its workloads and its own ports; (height of the block, y where a line
        from the left meets the project box)."""
        vh = a["vhosts"][:3] + ([f"+{len(a['vhosts']) - 3} more"] if len(a["vhosts"]) > 3 else [])
        ah = 50 + 13 * len(vh)
        gone = stopped.get(a["key"], 0)
        sub = f"{_n(len(a['containers']), 'container')} · {_n(len(a['lockfiles']), 'lockfile')}"
        if gone:
            sub = f"{len(a['containers'])} running · {gone} stopped · {_n(len(a['lockfiles']), 'lockfile')}"
        elif not a["containers"] and a.get("host_sites"):
            sub = f"runs on the host · {_n(len(a['lockfiles']), 'lockfile')}"
        project = _href(slug, lambda s, k=a["key"]: links.project(s, k))
        nodes.append(_node(f"a-{a['key']}", "area", y0, ah, a["name"], sub, a["level"], a["score"], project,
                           "area" + (" dashed" if dashed else ""), vh, icon="folder"))
        items = [("c", c) for c in a["containers"]] + [("l", l) for l in a["lockfiles"]]
        extra = max(0, len(items) - WK_MAX)
        shown = items[:WK_MAX - 1] if extra else items
        extra = len(items) - len(shown)
        cells = len(shown) + (1 if extra else 0)
        rows = (cells + 1) // 2
        for i, (kind, it) in enumerate(shown):
            r, c = divmod(i, 2)
            cx, cy = X_WK + c * (CHIP_W + CHIP_GAP), y0 + r * (CHIP_H + ROW_GAP)
            if kind == "c":
                img = (it.get("image") or "").split("@")[0]
                nodes.append(_node(f"c-{it['name']}", None, cy, CHIP_H, it["name"] or "?", "", it["level"],
                                   it["score"] if it["tid"] else None,
                                   _href(slug, lambda s, k=a["key"], n=it["name"]: links.container(s, k, n))
                                   if it["name"] else None, "wk", w=CHIP_W, x=cx, icon="box"))
                nodes[-1]["tip"] = f"{it['name']} — {img}"
            else:
                nodes.append(_node(f"l-{it['tid']}", None, cy, CHIP_H, it["name"].split("/", 1)[-1], "", it["level"],
                                   it["score"], _href(slug, lambda s, t=it["tid"]: links.target(s, t)), "wk lock",
                                   w=CHIP_W, x=cx, icon="file"))
                nodes[-1]["tip"] = f"lockfile {it['name']}"
        if extra:
            r, c = divmod(len(shown), 2)
            nodes.append(_node(f"m-{a['key']}", None, y0 + r * (CHIP_H + ROW_GAP), CHIP_H, f"+{extra} more", "",
                               "none", None, project, "wk more", w=CHIP_W, x=X_WK + c * (CHIP_W + CHIP_GAP)))
            nodes[-1]["tip"] = f"{extra} more workloads of {a['name']}: open the project"
        wk_h = rows * CHIP_H + (rows - 1) * ROW_GAP
        # one bracket per project: a stub to each row of chips
        bx = (X_AREA + W_AREA + X_WK) / 2
        row_ys = [y0 + r * (CHIP_H + ROW_GAP) + CHIP_H / 2 for r in range(rows)]
        if row_ys:
            edges.append(_path([(X_AREA + W_AREA, row_ys[0]), (X_WK, row_ys[0])], "edge wk"))
            if len(row_ys) > 1:
                edges.append(_path([(bx, row_ys[0]), (bx, row_ys[-1])], "edge wk"))
                for ry in row_ys[1:]:
                    edges.append(_path([(bx, ry), (X_WK, ry)], "edge wk"))
        # the ports this project publishes itself: one pill each, in the entry column
        pills = own.get(a["key"]) or []
        for i, g in enumerate(pills):
            py = y0 + i * (PILL_H + PILL_GAP)
            ctr = g["key"]
            entry_node(_node(f"e-{ctr}", "entry", py, PILL_H, g["label"], _ports(g["ports"]), g["level"], g["score"],
                             _href(slug, lambda s, k=a["key"], n=ctr: links.container(s, k, n)), "entry port",
                             icon="port"))
            nodes[-1]["tip"] = f"{ctr} publishes {_ports(g['ports'])} on the server's address"
            mid = py + PILL_H / 2
            public_mids.append(mid)
            edges.append(_elbow(X_ENT + W_ENT, mid, X_AREA, min(max(mid, y0 + 12), y0 + ah - 12), X_AREA - 36,
                                "edge pub", "pub"))
        pill_h = len(pills) * PILL_H + max(0, len(pills) - 1) * PILL_GAP
        return max(ah, wk_h, pill_h), y0 + ah / 2

    # ---------- band 1: behind the front door ----------
    if doors:
        names = " and ".join(dict.fromkeys(
            ("nginx-proxy" if "nginx-proxy" in ((g.get("container") or {}).get("image") or "") else g["label"])
            for g in doors))
        band("BEHIND THE FRONT DOOR", f"sites served through {names}")
        door_mid: dict[str, float] = {}
        dy = y
        for g in doors:
            ctr = g.get("container")
            sites = len([a for a in behind if door_of(a) is g and a["vhosts"]])
            ports = _ports(g["ports"])
            sub = " · ".join(x for x in (ports, _n(sites, "site")) if x)
            if g["kind"] == "container":
                area = next((a for a in snap.areas for c in a["containers"] if c["name"] == g["key"]), None)
                title = "nginx-proxy" if "nginx-proxy" in ((ctr or {}).get("image") or "") else g["label"]
                href = _href(slug, lambda s: links.container(s, area["key"], g["key"])) if area else None
                n = _node(f"e-{g['key']}", "entry", dy, DOOR_H, title, sub, g["level"], g["score"], href,
                          "entry door", [f"container {g['label']}"], icon="proxy")
            else:
                n = _node(f"e-{g['key']}", "entry", dy, DOOR_H, g["label"], sub, "host", None,
                          _href(slug, lambda s: links.findings(s, kind="host")), "entry door",
                          ["web server on the host itself"], icon="globe")
            entry_node(n)
            door_mid[g["key"]] = dy + DOOR_H / 2
            public_mids.append(dy + DOOR_H / 2)
            dy += DOOR_H + 14
        # projects start beside the door when it is alone, below the doors otherwise (pills need the column)
        crowded = len(doors) > 1 or any(own.get(a["key"]) for a in behind)
        if crowded:
            y = dy + 4
        reach: dict[str, list[float]] = {}
        for a in behind:
            block, mid = place(a, y, False)
            reach.setdefault(door_of(a)["key"], []).append(mid)
            y += block + AREA_GAP
        for i, g in enumerate(doors):
            mids, dm = reach.get(g["key"]) or [], door_mid[g["key"]]
            if not mids:
                continue
            lane = X_AREA - 16 - 10 * i
            edges.append(_path([(X_ENT + W_ENT, dm), (lane, dm)], "edge pub"))
            edges.append(_path([(lane, min(mids + [dm])), (lane, max(mids + [dm]))], "edge pub"))
            for m in mids:
                edges.append(_path([(lane, m), (X_AREA, m)], "edge pub", "pub"))
        y = max(y, dy) + BAND_GAP - AREA_GAP

    # ---------- band 2: a port of its own ----------
    if direct:
        band("ON A PORT OF ITS OWN", "published straight on the server's address, no proxy in front")
        for a in direct:
            block, _ = place(a, y, False)
            y += block + AREA_GAP
        y += BAND_GAP - AREA_GAP

    # ---------- band 3: no way in ----------
    if inside:
        band("NO WAY IN FROM THE INTERNET", "no site and no published port: reached only from the server or from "
                                            "other containers")
        for a in inside:
            block, _ = place(a, y, True)
            y += block + AREA_GAP
        y += BAND_GAP - AREA_GAP

    # ---------- band 4: the server itself ----------
    band("THE SERVER ITSELF", "admin access, host services and the foundation every workload shares — a hole here "
                              "affects everything above")
    fy = y
    kern = next((l for l in snap.layers if l["kind"] == "kernel"), None)
    host = next((l for l in snap.layers if l["kind"] == "host"), None)
    ki = snap.meta.get("kernel_info") or {}
    host_t = next(iter(snap.targets_of("host")), None)
    right = X_WK + 2 * CHIP_W + CHIP_GAP
    fw = (right - X_AREA - 16) / 2
    if host:
        pkgs = (host_t or {}).get("pkg_count") or 0
        scanned = bool(pkgs or host["total"])       # a lite probe sends no package list: unknown, not clean
        nodes.append(_node("f-host", None, fy, DOOR_H, f"Host OS · {snap.meta.get('os') or (host_t or {}).get('os') or '?'}",
                           f"{host['total']:,} open CVEs in OS packages" if scanned else "OS packages are not scanned here",
                           host["level"] if scanned else "none", host["score"] if scanned else None,
                           "/findings?kind=host", "found",
                           [" · ".join(x for x in (f"{pkgs} packages" if scanned else "", snap.meta.get("hostname") or "") if x)],
                           w=fw, x=X_AREA, icon="host"))
    kern_sub = (f"{kern['total']:,} open CVEs" if kern and kern["targets"] else "not scanned yet (collector update)")
    lines = [f"package {ki.get('version')}" + (" · reboot pending" if ki.get("reboot_required") else "")] if ki.get("version") else []
    nodes.append(_node("f-kernel", None, fy, DOOR_H, f"Kernel · {snap.meta.get('kernel') or '?'}", kern_sub,
                       kern["level"] if kern and kern["targets"] else "none", kern["score"] if kern and kern["targets"] else None,
                       "/findings?kind=kernel" if kern and kern["targets"] else None, "found", lines,
                       w=fw, x=X_AREA + fw + 16, icon="kernel"))
    ey = fy
    ssh_mid = None
    host_x = X_AREA                             # the host OS box takes the lines of this band
    ssh = next((g for g in entries if g["kind"] == "ssh"), None)
    if ssh:
        entry_node(_node("e-ssh", "entry", ey, DOOR_H, "SSH", f"admin access {_ports(ssh['ports'])}", "host", None,
                         _href(slug, lambda s: links.findings(s, kind="host")), "entry ssh",
                         ["a login here is the whole server"], icon="key"))
        ssh_mid = ey + DOOR_H / 2
        if host:
            edges.append(_path([(X_ENT + W_ENT, ssh_mid), (host_x, ssh_mid)], "edge ssh", "ssh"))
        ey += DOOR_H + 14
    others = sorted((p for g in entries if g["kind"] == "host" for p in g["ports"]), key=str)
    if others:
        labels = [port_label(p) for p in others]
        rows_ = [" · ".join(labels[i:i + 2]) for i in range(0, min(len(labels), 8), 2)]
        if len(labels) > 8:
            rows_[-1] += f" · +{len(labels) - 8} more"
        hh = 44 + 13 * len(rows_)
        entry_node(_node("e-host", "entry", ey, hh, "Other open ports", _n(len(others), "host service"), "host", None,
                         _href(slug, lambda s: links.findings(s, kind="host")), "entry hostsvc", rows_, icon="server"))
        nodes[-1]["tip"] = "listening on a public address, run by the host itself: " + ", ".join(labels)
        mid = ey + hh / 2
        public_mids.append(mid)
        if host:
            edges.append(_elbow(X_ENT + W_ENT, mid, host_x, fy + DOOR_H - 14, X_AREA - 26, "edge hostsvc", "host"))
        ey += hh + 14
    if local:
        nodes.append(_node("e-local", "entry", ey, DOOR_H, "localhost only",
                           f"{_n(len(local), 'port')}, closed to the outside", "ok", None, "/targets", "entry dashed",
                           [", ".join(f":{p}" for p in local[:6]) + (" …" if len(local) > 6 else "")], icon="lock"))
        ey += DOOR_H + 14
    y = max(fy + DOOR_H + 14, ey)

    # ---------- internet ----------
    net_y = first_entry_y if first_entry_y is not None else fy
    nodes.append(_node("net", "net", net_y, DOOR_H, "Internet", "anyone", "p1", None, None, "internet",
                       ["public traffic"], icon="globe"))
    net_mid = net_y + DOOR_H / 2
    if public_mids:
        lane = X_ENT - 24
        edges.append(_path([(X_NET + W_NET, net_mid), (lane, net_mid)], "edge pub"))
        edges.append(_path([(lane, min(public_mids + [net_mid])), (lane, max(public_mids + [net_mid]))], "edge pub"))
        for m in public_mids:
            edges.append(_path([(lane, m), (X_ENT, m)], "edge pub", "pub"))
    if ssh_mid is not None:
        if abs(ssh_mid - net_mid) < 1:
            edges.append(_path([(X_NET + W_NET, ssh_mid), (X_ENT, ssh_mid)], "edge ssh", "ssh"))
        else:
            cx = X_NET + W_NET / 2
            edges.append(_path([(cx, net_y + DOOR_H), (cx, ssh_mid), (X_ENT, ssh_mid)], "edge ssh", "ssh"))

    cols = [(X_NET, "INTERNET", ""), (X_ENT, "ENTRY POINTS", "what listens on a public address"),
            (X_AREA, "PROJECTS", "risk score on each box"), (X_WK, "WORKLOADS", "containers · lockfiles")]
    if slug:
        for n in nodes:
            if n["href"] and not n["href"].startswith(nav.PREFIX):
                n["href"] = nav.server_path(slug, n["href"])
    return {"w": W, "h": y + 16, "nodes": nodes, "edges": edges, "cols": cols, "bands": bands, "idle": idle,
            "stopped": stopped}
