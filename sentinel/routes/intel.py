"""Admin → Intel (probe 2.0, plan 09, design §11.4 / §12): the four intel feeds, the security articles with the
indicators the AI found in them, the traffic dictionary review (proposed → approved / rejected) and the fleet path
templates. Owner only; every POST checks CSRF and writes one audit row. Filters are compared with known values and
never put into SQL text; a form value never becomes an indicator by itself."""
from __future__ import annotations

import json
import re
import sqlite3
import time

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from .. import backscan, feeds, intelfeeds, servers, trafficdict, trafficquality
from ..db import audit, kv_get, kv_set, now

PAGE = "/admin/intel"
LIST_MAX = 200                 # pattern rows per page
IDS_MAX = 500                  # ids per bulk decision
ARTICLES_MAX = 50
TEMPLATES_TOP = 50
STATES = ("proposed", "approved", "rejected", "auto")
RE_MARK = re.compile(r"^m([0-9]{1,12})$")


def _json(raw, default):
    try:
        v = json.loads(raw) if raw else default
    except ValueError:
        return default
    return v if isinstance(v, type(default)) else default


def view(conn: sqlite3.Connection, settings, state: str, source: str, family: str,
         page: int = 1, per: int = 50) -> dict:
    """The page context, pure SQL reads. The review list comes one page at a time (`pg`, the pager's numbers)."""
    from ..web import paging
    state = state if state in STATES else "proposed"
    sources = [r[0] for r in conn.execute("SELECT DISTINCT source FROM traffic_patterns ORDER BY source")]
    source = source if source in sources else ""
    family = family if family in trafficdict.FAMILIES else ""
    where, args = ["state = ?"], [state]
    if source:
        where.append("source = ?")
        args.append(source)
    if family:
        where.append("family = ?")
        args.append(family)
    pg = paging(page, min(per, LIST_MAX), conn.execute(
        f"SELECT COUNT(*) FROM traffic_patterns WHERE {' AND '.join(where)}", args).fetchone()[0])
    rows = [dict(r) for r in conn.execute(
        f"SELECT id, kind, value, family, severity, source, ref, state, created_at FROM traffic_patterns "
        f"WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT ? OFFSET ?", (*args, pg["per"], pg["offset"]))]
    for r in rows:
        r["article"] = r["ref"][8:] if r["ref"].startswith("article:") and r["ref"][8:].isdigit() else ""
    counts = {s: 0 for s in STATES}
    counts.update({r[0]: r[1] for r in conn.execute("SELECT state, COUNT(*) FROM traffic_patterns GROUP BY state")})

    version = trafficdict.version(conn)
    behind = []
    for srv in servers.enabled(conn):
        if servers.is_local(srv) or (srv["dict_version"] or 0) >= version:
            continue
        behind.append({"name": srv["name"], "version": srv["dict_version"] or 0,
                       "has_dict": servers.supports(servers.probe_info(srv), "dict")})

    names = {f.name for f in intelfeeds.FEEDS}
    feed_rows = [{**f, "error": feeds.scrub(f.get("error") or "", settings)} for f in feeds.state(conn)
                 if f["name"] in names]
    seen = {f["name"] for f in feed_rows}
    feed_rows += [{"name": n, "fetched_at": None, "ok": None, "rows": None, "error": ""} for n in sorted(names - seen)]

    articles = []
    for a in conn.execute("SELECT id, source, url, title, state, applies, fetched_at FROM intel_articles "
                          "ORDER BY id DESC LIMIT ?", (ARTICLES_MAX,)):
        merged = _json(kv_get(conn, f"article_ai:{a['id']}"), {})
        iocs = [i for i in merged.get("iocs") or [] if isinstance(i, dict) and not i.get("state")]
        articles.append({**dict(a), "applies_n": len(_json(a["applies"], [])), "summary": merged.get("summary", ""),
                         "iocs": iocs, "url_ok": str(a["url"]).startswith(("https://", "http://"))})

    templates = [dict(r) for r in conn.execute(
        "SELECT template, hits, s4, servers, state, label FROM traffic_templates ORDER BY hits DESC, template LIMIT ?",
        (TEMPLATES_TOP,))]
    for t in templates:
        t["share"] = round(100 * t["s4"] / t["hits"]) if t["hits"] else 0
    return {"state": state, "source": source, "family": family, "sources": sources, "families": trafficdict.FAMILIES,
            "states": STATES, "counts": counts, "rows": rows, "pg": pg, "version": version,
            "rounds": int(kv_get(conn, "dict_rounds", "0") or 0), "behind": behind, "feeds": feed_rows,
            "articles": articles, "templates": templates, "backscan": backscan.last(conn)}


def _ids(raw: list[str]) -> list[int]:
    out = []
    for v in raw:
        if not str(v).strip().isdigit():
            raise HTTPException(400, "Bad row id.")
        n = int(v)
        if n not in out:
            out.append(n)
    if len(out) > IDS_MAX:
        raise HTTPException(400, "Too many rows at once.")
    return out


def register(app: FastAPI, h) -> None:
    @app.get(PAGE)
    def intel_page(request: Request, state: str = "proposed", source: str = "", family: str = "",
                   page: str = "1", per: str = "50",
                   user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        num = lambda v, d: int(v) if v.isdigit() else d                     # a bad number is page 1, not an error page
        return h.render(request, "intel.html", user, conn=conn,
                        v=view(conn, h.settings, state, source, family, num(page, 1), num(per, 50)))

    @app.post(PAGE + "/patterns")
    def intel_patterns(request: Request, ids: list[str] = Form([]), action: str = Form(""), csrf: str = Form(""),
                       user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        if action not in ("approve", "reject"):
            raise HTTPException(400, "Unknown action.")
        picked = _ids(ids)
        state = "approved" if action == "approve" else "rejected"
        q = ",".join("?" * len(picked)) or "NULL"
        before = {r[0] for r in conn.execute(
            f"SELECT id FROM traffic_patterns WHERE state = 'approved' AND id IN ({q})", picked)}
        n = trafficdict.decide(conn, picked, state, user["username"])
        conn.commit()
        audit(conn, user["username"], h.client_ip(request), f"Intel patterns {state}",
              f"{n} rows: {', '.join(str(i) for i in picked[:20])}")
        msg = f"{n} pattern(s) {state}."
        if state == "approved":
            new = [r[0] for r in conn.execute(
                f"SELECT id FROM traffic_patterns WHERE state = 'approved' AND id IN ({q}) ORDER BY id", picked)
                   if r[0] not in before]
            if new:
                msg += (" Back-scan of the stored logs started." if backscan.start(h.settings, new)
                        else " Back-scan of the stored logs queued.")
        h.flash(request, msg, "ok")
        return RedirectResponse(PAGE + "#review", status_code=303)

    @app.post(PAGE + "/iocs")
    def intel_iocs(request: Request, aid: int = Form(0), picks: list[str] = Form([]), action: str = Form(""),
                   csrf: str = Form(""), user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        if action not in ("approve", "reject"):
            raise HTTPException(400, "Unknown action.")
        key = f"article_ai:{int(aid)}"
        raw = kv_get(conn, key)
        merged = _json(raw, {}) if raw else None
        if not merged:
            raise HTTPException(404, "No indicators for this article.")
        wanted = set(picks)
        n = 0
        ts = now()
        for item in merged.get("iocs") or []:
            if not isinstance(item, dict) or item.get("state"):
                continue
            if f"{item.get('kind')}|{item.get('value')}" not in wanted:
                continue
            if action == "approve":
                intelfeeds.upsert_ioc(conn, "article", str(item["kind"]), str(item["value"]), f"article:{int(aid)}", ts)
                item["state"] = "approved"
            else:
                item["state"] = "rejected"
            n += 1
        if n and action == "approve":
            trafficdict.bump(conn)
        kv_set(conn, key, json.dumps(merged, ensure_ascii=False))
        conn.commit()
        state = "approved" if action == "approve" else "rejected"
        audit(conn, user["username"], h.client_ip(request), f"Intel indicators {state}", f"article {int(aid)}: {n}")
        h.flash(request, f"{n} indicator(s) {state}.", "ok")
        return RedirectResponse(PAGE + "#articles", status_code=303)

    @app.post(PAGE + "/article")
    def intel_article(request: Request, aid: int = Form(0), action: str = Form(""), csrf: str = Form(""),
                      user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        if action != "ignore":
            raise HTTPException(400, "Unknown action.")
        cur = conn.execute("UPDATE intel_articles SET state = 'ignored' WHERE id = ?", (int(aid),))
        if not cur.rowcount:
            raise HTTPException(404, "Unknown article.")
        conn.commit()
        audit(conn, user["username"], h.client_ip(request), "Intel article ignored", f"article {int(aid)}")
        h.flash(request, "Article ignored.", "ok")
        return RedirectResponse(PAGE + "#articles", status_code=303)

    @app.get(PAGE + "/quality")
    def intel_quality(request: Request, user=Depends(h.superuser_user), conn: sqlite3.Connection = Depends(h.db)):
        d = trafficquality.current(conn)
        has = conn.execute("SELECT 1 FROM traffic_samples LIMIT 1").fetchone() is not None
        return h.render(request, "intel_quality.html", user, conn=conn, has=has, d=d,
                        cold=trafficquality.rows(conn, d["cold"]), hot=trafficquality.rows(conn, d["hot"]),
                        m=trafficquality.metrics(conn, d), g=trafficquality.gate(conn),
                        history=trafficquality.history(conn), rule=trafficquality.wave_rule(),
                        waves=trafficquality.waves(conn, int(time.time()) // 3600),
                        q={"n": trafficquality.SAMPLE_N, "days": trafficquality.DAYS,
                           "min": trafficquality.MIN_MARKS, "miss": trafficquality.MISS_MAX * 100,
                           "prec": trafficquality.PRECISION_MIN * 100, "rounds": trafficquality.ROUNDS_MIN})

    @app.post(PAGE + "/quality/draw")
    def intel_quality_draw(request: Request, csrf: str = Form(""), user=Depends(h.superuser_user),
                           conn: sqlite3.Connection = Depends(h.db)):
        h.check_csrf(request, csrf)
        d = trafficquality.draw(conn)
        audit(conn, user["username"], h.client_ip(request), "Traffic samples drawn",
              f"cold {len(d['cold'])}, hot {len(d['hot'])}")
        h.flash(request, f"New draw: {len(d['cold'])} low-score and {len(d['hot'])} high-score samples.", "ok")
        return RedirectResponse(PAGE + "/quality#marks", status_code=303)

    @app.post(PAGE + "/quality/mark")
    async def intel_quality_mark(request: Request, user=Depends(h.superuser_user),
                                 conn: sqlite3.Connection = Depends(h.db)):
        form = await request.form()
        h.check_csrf(request, str(form.get("csrf", "")))
        picks = {}
        for i, k in enumerate(form.keys()):
            if i >= 2 * trafficquality.SAMPLE_N + 1:      # + the csrf field
                break
            m = RE_MARK.match(k)
            if m:
                picks[int(m.group(1))] = str(form.get(k, ""))
        n = trafficquality.mark(conn, trafficquality.current(conn), picks, user["username"])
        audit(conn, user["username"], h.client_ip(request), "Traffic samples marked", f"{n} rows")
        h.flash(request, f"{n} sample(s) marked.", "ok")
        return RedirectResponse(PAGE + "/quality#marks", status_code=303)
