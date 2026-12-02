"""/admin/cloudflare (Cloudflare plan Task 5): Cloudflare account connections. Owner: all; a manager: the ones he
added (any other id is a 404). Tokens and the webhook secret are never shown again after the POST that set them;
pages get cloudflare.public_row only, never the sealed columns."""
from __future__ import annotations

import re

from fastapi import Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from .. import access, actions, auth, cfapi, cfblock, cfhooks, cloudflare, secretbox
from ..db import audit

PAGE = "/admin/cloudflare"
BLOCKS = "/admin/cloudflare-blocks"     # edge blocks (Task 15): owner, or a manager of every server of the account
REFUSED = "cloudflare token refused"     # audit action of a wrong 2FA code; also listed in auth.STEP_UP_REFUSED
HOOKS = 10                               # "Last webhooks" on the connection page
SHOWN = 3                                # subjects of an insight type shown before "+N more"
SEV = {"high": 0, "medium": 1}
# Cloudflare's own names for the checks seen on the Redwood account (2026-12-02); others: the type, humanized
INSIGHT_LABEL = {
    "a_record_not_proxied": "A records not proxied (grey cloud)",
    "always_https_not_enabled": "\"Always Use HTTPS\" off",
    "cname_record_not_proxied": "CNAME records not proxied (grey cloud)",
    "dmarc_record_insecure_policy": "DMARC policy does not block spoofed mail",
    "dmarc_record_missing": "No DMARC record",
    "dns_record_origin_leaked": "DNS record exposes the origin IP",
    "hsts_not_enabled": "HSTS off",
    "manage_bot_fight_mode": "Bot Fight Mode off",
    "mfa_not_enabled": "Users without 2FA",
    "no_challenge_ai_bots": "AI bots not challenged",
    "no_turnstile_enabled": "No Turnstile",
    "root_record_missing": "No record on the zone root",
    "security_txt_not_enabled": "No security.txt",
    "spf_record_insecure_policy": "SPF record does not block unauthorized senders",
    "spf_record_invalid_syntax": "SPF record has invalid syntax",
    "spf_record_multiple": "Multiple SPF records",
    "tls_not_enabled": "No TLS encryption",
    "tls_version_old": "Minimum TLS version below 1.2",
}
TEXT_KEY = re.compile(r"[a-z0-9_]+(\.[a-z0-9_]+)+")   # an untranslated dashboard key (security_center.checks...)


def code_ok(conn, user, ip: str, code: str, what: str) -> str:
    """An empty text when the 2FA code is good, else the sentence to show. Always a fresh code (session=None)."""
    result = auth.step_up(conn, user, ip, code, REFUSED, what, session=None)
    return "" if result == "ok" else auth.STEP_UP_TEXT.get(result, auth.STEP_UP_TEXT["wrong"])


def _own(conn, user, cid: int):
    for r in cloudflare.conns_for(conn, user):
        if r["id"] == cid:
            return r
    raise HTTPException(404, "No such Cloudflare connection.")


def _insight_groups(insights) -> list[dict]:
    """One row per insight type (a zone can have 80 subdomains with the same check): severity, label, the subjects,
    the resolve text once (not a dashboard translation key). Worst first, then the biggest."""
    groups: dict[tuple, dict] = {}
    for i in insights:
        kind = i["issue_type"] or "other"
        g = groups.setdefault((i["severity"], kind), {
            "severity": i["severity"], "type": kind, "subjects": [], "text": "",
            "label": INSIGHT_LABEL.get(kind) or kind.replace("_", " ").capitalize()})
        text = (i["text"] or "").strip()
        if text and not g["text"] and not TEXT_KEY.fullmatch(text):
            g["text"] = text
        g["subjects"].append(i["subject"] or "–")
    return sorted(groups.values(), key=lambda g: (SEV.get(g["severity"], 2), -len(g["subjects"]), g["type"]))


def _detail(conn, settings, row, user) -> dict:
    """The connection page. Ruling F24/F27: the owner sees every mapped site and open insight; a manager only the
    sites on servers he can see, and the insights about such a site or its zone (no account-level ones)."""
    zones = conn.execute("SELECT name, status, plan, groups FROM cf_zones WHERE conn_id = ? ORDER BY name",
                         (row["id"],)).fetchall()
    sites = conn.execute(
        "SELECT s.site, s.proxied, s.server_id, z.name AS zone, v.slug, v.name AS server FROM cf_sites s"
        " JOIN cf_zones z ON z.zone_id = s.zone_id JOIN servers v ON v.id = s.server_id"
        " WHERE z.conn_id = ? ORDER BY s.site, v.slug", (row["id"],)).fetchall()
    insights = conn.execute(
        "SELECT severity, issue_type, subject, text FROM cf_insights WHERE conn_id = ? AND resolved_at IS NULL"
        " ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, issue_type, subject",
        (row["id"],)).fetchall()
    owner = access.is_superadmin(user)
    hooks = cfhooks.recent(conn, row["id"], HOOKS if owner else 20 * HOOKS)
    if not owner:
        seen = {s["id"] for s in access.visible_servers(conn, user)}
        sites = [s for s in sites if s["server_id"] in seen]
        insights = [i for i in insights if any(r["server_id"] in seen for r in cloudflare._sites_of_subject(
            conn, row["id"], i["subject"] or ""))]
        # final review M1: a webhook about a site he sees (as receive() mapped it); unmapped and test ones are
        # account-level: owner only, like the account's insights (F27)
        hooks = [w for w in hooks if any(r["server_id"] in seen for r in cfhooks._targets(
            conn, row["id"], w["target"] or "", w["zone"] or ""))][:HOOKS]
    base = (settings.base_url or "").rstrip("/")
    return {"c": cloudflare.public_row(row), "zones": zones, "sites": sites, "insights": insights,
            "insight_groups": _insight_groups(insights), "shown": SHOWN,
            "hook_url": f"{base}/hooks/cloudflare/{row['hook_id']}", "has_hook": bool(row["hook_hash"]),
            "hook_full": base.startswith(("http://", "https://")),
            "expiring": cloudflare.expiring(row), "expired": cloudflare.expired(row),
            "hooks": hooks}


def register(app, h) -> None:
    def listing(conn, user) -> list[dict]:
        out = []
        for r in cloudflare.conns_for(conn, user):
            zones, sites = conn.execute(
                "SELECT COUNT(*), (SELECT COUNT(*) FROM cf_sites s JOIN cf_zones z ON z.zone_id = s.zone_id"
                " WHERE z.conn_id = ?) FROM cf_zones WHERE conn_id = ?", (r["id"], r["id"])).fetchone()
            out.append({**cloudflare.public_row(r), "zones": zones, "sites": sites,
                        "expiring": cloudflare.expiring(r), "expired": cloudflare.expired(r)})
        return out

    def page(request, user, conn, status=200, error="", form=None):
        # form: the add form's name and account id after a refusal (never the token)
        return h.render(request, "admin_cloudflare.html", user, status_code=status, conn=conn, error=error,
                        conns=listing(conn, user), key_ready=secretbox.ready(h.settings.secrets_key),
                        on=h.settings.cloudflare, stepup_fresh=False, form=form or {})

    def conn_page(request, user, conn, row, status=200, error="", secret=""):
        return h.render(request, "admin_cloudflare_conn.html", user, status_code=status, conn=conn, error=error,
                        secret=secret, stepup_fresh=False, **_detail(conn, h.settings, row, user))

    def act(request, cid, user, conn, csrf, code, action, fn, need_code=True):
        """csrf, ownership, a fresh 2FA code (need_code), then fn(row) and one audit row.
        Returns (the page to show instead, None) on a refusal, else (None, what fn returned)."""
        h.check_csrf(request, csrf)
        row, ip = _own(conn, user, cid), h.client_ip(request)
        if need_code and (err := code_ok(conn, user, ip, code, f"cloudflare #{cid}")):
            return conn_page(request, user, conn, row, 200, err), None
        try:
            out = fn(row)
        except (cloudflare.CfUserError, cfapi.CfError, secretbox.SecretError) as e:
            conn.rollback()
            return conn_page(request, user, conn, row, 200, str(e)), None
        audit(conn, user["username"], ip, action, f"#{cid} {row['name']}")      # commits
        return None, out

    def back(request, cid: int, text: str):
        h.flash(request, text)
        return RedirectResponse(f"{PAGE}/{cid}", status_code=303)

    @app.get(PAGE)
    def cf_admin(request: Request, user=Depends(h.user_admin), conn=Depends(h.db)):
        return page(request, user, conn)

    @app.post(PAGE)
    def cf_admin_add(request: Request, name: str = Form(""), account_id: str = Form(""), token: str = Form(""),
                     code: str = Form(""), csrf: str = Form(""), user=Depends(h.user_admin), conn=Depends(h.db)):
        h.check_csrf(request, csrf)
        ip = h.client_ip(request)
        form = {"name": name.strip()[:cloudflare.NAME_MAX], "account_id": account_id.strip()[:64]}
        if err := code_ok(conn, user, ip, code, "cloudflare connection"):
            return page(request, user, conn, 200, err, form)
        try:
            cid = cloudflare.add(conn, h.settings, name=name, account_id=account_id, token=token,
                                 by=user["username"], transport=cloudflare.TRANSPORT)
        except cloudflare.CfUserError as e:
            conn.rollback()
            return page(request, user, conn, 200, str(e), form)
        acc = conn.execute("SELECT account_id FROM cf_conns WHERE id = ?", (cid,)).fetchone()[0]   # may be found
        audit(conn, user["username"], ip, "cloudflare connection added",
              f"#{cid} {name.strip()[:cloudflare.NAME_MAX]} account …{acc[-4:]}")    # commits
        h.flash(request, "Connected. Sentinel reads this account from now on.")
        return RedirectResponse(f"{PAGE}/{cid}", status_code=303)

    @app.get(PAGE + "/{cid}")
    def cf_admin_conn(request: Request, cid: int, user=Depends(h.user_admin), conn=Depends(h.db)):
        return conn_page(request, user, conn, _own(conn, user, cid))

    @app.post(PAGE + "/{cid}/token")
    def cf_admin_read_token(request: Request, cid: int, token: str = Form(""), code: str = Form(""),
                            csrf: str = Form(""), user=Depends(h.user_admin), conn=Depends(h.db)):
        refused, _ = act(request, cid, user, conn, csrf, code, "cloudflare read token replaced",
                         lambda row: cloudflare.set_read(conn, h.settings, cid, token, transport=cloudflare.TRANSPORT))
        return refused if refused is not None else back(request, cid, "Read token replaced.")

    @app.post(PAGE + "/{cid}/write")
    def cf_admin_write(request: Request, cid: int, token: str = Form(""), code: str = Form(""), csrf: str = Form(""),
                       user=Depends(h.user_admin), conn=Depends(h.db)):
        refused, _ = act(request, cid, user, conn, csrf, code, "cloudflare write token set",
                         lambda row: cloudflare.set_write(conn, h.settings, cid, token, transport=cloudflare.TRANSPORT))
        return refused if refused is not None else back(request, cid, "Write token saved.")

    @app.post(PAGE + "/{cid}/write/clear")
    def cf_admin_write_clear(request: Request, cid: int, code: str = Form(""), csrf: str = Form(""),
                             user=Depends(h.user_admin), conn=Depends(h.db)):
        refused, _ = act(request, cid, user, conn, csrf, code, "cloudflare write token removed",
                         lambda row: cloudflare.clear_write(conn, cid))
        return refused if refused is not None else back(request, cid, "Write token removed.")

    @app.post(PAGE + "/{cid}/hook")
    def cf_admin_hook(request: Request, cid: int, code: str = Form(""), csrf: str = Form(""),
                      user=Depends(h.user_admin), conn=Depends(h.db)):
        refused, secret = act(request, cid, user, conn, csrf, code, "cloudflare webhook secret made",
                              lambda row: cloudflare.new_hook_secret(conn, cid))
        if refused is not None:
            return refused
        # shown on this answer only: no redirect, and a refresh of it is a new POST that needs a new code
        resp = conn_page(request, user, conn, _own(conn, user, cid), secret=secret)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.post(PAGE + "/{cid}/refresh")
    def cf_admin_refresh(request: Request, cid: int, csrf: str = Form(""), user=Depends(h.user_admin),
                         conn=Depends(h.db)):
        # the whole daily round of this account (ruling F25), so "checked again with Read zones again" is true;
        # without the origin probe (ruling F28: only the scheduled round sends handshakes to origins); under the
        # daily round's lock, once a minute per connection (final review M2)
        refused, out = act(request, cid, user, conn, csrf, "", "cloudflare zones refreshed",
                           lambda row: cloudflare.manual_round(conn, h.settings, cid, transport=cloudflare.TRANSPORT),
                           need_code=False)
        if refused is not None:
            return refused
        h.flash(request, f"Checked again: {out['zones']} zone(s), {out['new']} new finding(s), {out['resolved']}"
                         " resolved." + (" Some calls failed: see Last error above." if out["failed"] else ""),
                "bad" if out["failed"] else "ok")
        return RedirectResponse(f"{PAGE}/{cid}", status_code=303)

    @app.post(PAGE + "/{cid}/delete")
    def cf_admin_delete(request: Request, cid: int, code: str = Form(""), csrf: str = Form(""),
                        user=Depends(h.user_admin), conn=Depends(h.db)):
        refused, _ = act(request, cid, user, conn, csrf, code, "cloudflare connection deleted",
                         lambda row: (cloudflare.check_deletable(conn, cid), cloudflare.delete(conn, cid),
                                      cloudflare.resolve_orphans(conn))[1])
        if refused is not None:
            return refused
        h.flash(request, "Connection deleted. Its data is gone from Sentinel; revoke the token in Cloudflare too.")
        return RedirectResponse(PAGE, status_code=303)

    # ---- edge blocks (Task 15). Not under PAGE: /admin/cloudflare/{cid} would catch "blocks" ----------------

    @app.get(BLOCKS)
    def cf_blocks_page(request: Request, user=Depends(h.user_admin), conn=Depends(h.db)):
        cfblock.expire(conn, h.settings)
        conn.commit()
        return h.render(request, "admin_cloudflare_blocks.html", user, conn=conn, ban_hours=actions.BAN_HOURS,
                        stepup_fresh=False, **cfblock.listing(conn, user))

    def blocks_back(request, text: str, kind: str = "ok"):
        h.flash(request, text, kind)
        return RedirectResponse(BLOCKS, status_code=303)

    @app.post(BLOCKS)
    def cf_blocks_propose(request: Request, conn_id: int = Form(0), ip: str = Form(""), kind: str = Form("block"),
                          hours: str = Form("24"), reason: str = Form(""), csrf: str = Form(""),
                          user=Depends(h.user_admin), conn=Depends(h.db)):
        h.check_csrf(request, csrf)
        try:
            cfblock.propose(conn, h.settings, conn_id, kind, ip, hours, user, reason=reason, ip=h.client_ip(request))
        except cfblock.BlockError as e:
            conn.rollback()
            return blocks_back(request, str(e), "bad")
        conn.commit()
        return blocks_back(request, "Proposed. A second look with an authenticator code puts it live.")

    @app.post(BLOCKS + "/{bid}/approve")
    def cf_blocks_approve(request: Request, bid: str, code: str = Form(""), csrf: str = Form(""),
                          user=Depends(h.user_admin), conn=Depends(h.db)):
        h.check_csrf(request, csrf)
        try:
            cfblock.approve(conn, h.settings, bid, user, code, ip=h.client_ip(request))
        except cfblock.BlockError as e:
            conn.commit()                       # keeps the refusal audit row of a wrong code (auth.step_up)
            return blocks_back(request, str(e), "bad")
        conn.commit()
        return blocks_back(request, "Approved. Sentinel applies it at Cloudflare within a minute.")

    @app.post(BLOCKS + "/{bid}/reject")
    def cf_blocks_reject(request: Request, bid: str, csrf: str = Form(""), user=Depends(h.user_admin),
                         conn=Depends(h.db)):
        h.check_csrf(request, csrf)
        try:
            cfblock.reject(conn, bid, user, ip=h.client_ip(request))
        except cfblock.BlockError as e:
            conn.rollback()
            return blocks_back(request, str(e), "bad")
        conn.commit()
        return blocks_back(request, "Rejected.")
