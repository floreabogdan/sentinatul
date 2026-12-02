"""An attack type and a country on pages of their own (sentinel/attackview.py): /threats/attack/<label>,
/threats/country/<code>. Host pages, like Threats itself."""
import sqlite3

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse

from .. import access as useraccess
from .. import attackview, links, svg
from . import exposure as exposure_routes


def register(app: FastAPI, h) -> None:
    def page(request: Request, user, conn, srv, days, label: str = "", country: str = ""):
        if not srv or not useraccess.can(conn, user, srv, "host_view"):
            raise HTTPException(404, "Not found.")
        days = attackview.period_of(days)
        v = attackview.view(conn, srv["id"], days, label=label.strip()[:120], country=country.strip()[:8])
        if v is None:
            raise HTTPException(404, "No such attack on this server.")
        slug = srv["slug"]
        here = links.attack(slug, v["value"]) if label else links.country(slug, v["value"])
        key = "label" if label else "country"
        bar_links = [None if d["week"] else links.alerts(slug, days=days, day=d["d"], **{key: v["value"]})
                     for d in v["daily"]]
        chart = svg.bars([d["n"] for d in v["daily"]], [d["d"][8:] + "." + d["d"][5:7] for d in v["daily"]],
                         f"Alerts per {'week' if days > 31 else 'day'}", links=bar_links)
        known = set((exposure_routes.section(conn, user, srv) or {}).get("sites") or [])
        return h.render(request, "attack.html", user, conn=conn, srv=srv, v=v, about=attackview.about(v["value"])
                        if label else None, chart=chart, self_url=here, periods=attackview.PERIODS,
                        all_url=links.alerts(slug, days=days, **{key: v["value"]}), known_sites=known)

    @app.get("/threats/attack/{label}", response_class=HTMLResponse)
    def attack_page(request: Request, label: str, days: str = "", user=Depends(h.current_user),
                    conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        return page(request, user, conn, srv, days, label=label)

    @app.get("/threats/country/{code}", response_class=HTMLResponse)
    def country_page(request: Request, code: str, days: str = "", user=Depends(h.current_user),
                     conn: sqlite3.Connection = Depends(h.db), srv=Depends(h.current_server)):
        return page(request, user, conn, srv, days, country=code)
