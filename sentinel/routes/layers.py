"""One layer of the server on a page of its own: /layer/kernel, /layer/host, /layer/image, /layer/lockfile.

The Overview's layer cards used to open the vulnerability list filtered by kind; this page answers what a
filter cannot: how much risk sits in the layer, where it goes, which few updates clear most of it and
which targets carry it. Read side only."""
import sqlite3

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse

from .. import access as useraccess
from .. import fixplan, insights, projecthub

ABOUT = {   # kind -> (how it gets fixed, who usually does it)
    "kernel": ("Install the newer kernel package and reboot the server: a kernel is replaced only by a restart.",
               "the server administrator, in a maintenance window"),
    "host": ("Update the operating system packages (apt upgrade / dnf upgrade). Services restart, containers keep running.",
             "the server administrator"),
    "image": ("Rebuild the image on a newer base or pull the newer tag, then recreate the container.",
              "the project's developers; a vendor image needs only a pull"),
    "lockfile": ("Update the dependency (composer / npm / pip), commit the lockfile and deploy.",
                 "the project's developers"),
}
ICONS = {"kernel": "kernel", "host": "host", "image": "box", "lockfile": "code"}


def register(app: FastAPI, h) -> None:
    @app.get("/layer/{kind}", response_class=HTMLResponse)
    def layer_page(request: Request, kind: str, user=Depends(h.current_user),
                   conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        from ..web import grouped                       # the vulnerability rows of the Overview and lists
        scope = useraccess.view_scope(conn, user, srv)
        snap = insights.snapshot(conn, srv["id"]).restrict(scope)
        layer = next((l for l in snap.layers if l["kind"] == kind), None)
        if layer is None:
            raise HTTPException(404, "No such layer.")
        tids = layer["tids"]
        area_of = {tid: a for a in snap.areas for tid in a["tids"]}
        rows = []
        for t in snap.targets_of(kind):
            b = snap.by_target[t["id"]]
            rows.append({**t, "counts": b.counts, "score": b.score, "total": b.total, "area": area_of.get(t["id"]),
                         "level": insights.level_of(b.counts, t["error"] is None)})
        rows.sort(key=lambda r: (-r["score"], r["name"]))
        plan = fixplan.build(conn, srv["id"], tids, snap.exposure) if tids else None
        urgent = []
        if tids:
            marks = ",".join(str(int(t)) for t in tids)
            urgent = conn.execute(grouped(f"server_id = ? AND priority <= 2 AND target_id IN ({marks})", 8),
                                  (srv["id"],)).fetchall()
        server_score = sum(l["score"] for l in snap.layers) or 0
        how, who = ABOUT[kind]
        return h.render(request, "layer.html", user, conn=conn, srv=srv, layer=layer, rows=rows[:40],
                        n_rows=len(rows), plan=plan, urgent=urgent, how=how, who=who, icon=ICONS[kind],
                        layers=snap.layers, share=(100 * layer["score"] / server_score) if server_score else 0,
                        trend=insights.trend(conn, srv["id"], tids=set(tids)) if tids else [],
                        homes=projecthub.homes(snap), kernel=snap.meta.get("kernel"),
                        kernel_info=snap.meta.get("kernel_info") or {})
