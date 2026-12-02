"""Background watcher: every SENTINEL_WATCH_SECONDS read the host audit, poll CrowdSec and mail
new events. Runs as a daemon thread inside the web process (one container, one SQLite writer
at a time thanks to WAL + busy timeout); `python -m sentinel watch --once` runs one round."""
from __future__ import annotations

import datetime as dt
import logging
import threading

from . import (actions, agentscan, ai, cshub, escalate, exposure, feeds, hostaudit, indicators, insights, mailer,
               remotelogs, rules, servers, stats, threats)
from . import reads
from . import datastore
from . import traffic  # probe 2.0 plan 09
from . import ctwatch  # next6 plan 03
from . import cloudflare   # Cloudflare plan
from . import cfedge   # Cloudflare plan
from . import pkgverify   # audit 2026-12-02
from .config import Settings
from .db import connect

log = logging.getLogger("sentinel.watch")


def warm(settings: Settings) -> None:
    """Fill what the Fleet page reads (this process's snapshot cache, the one-time stats backfill), so
    the first visitor after an import or a feed update does not pay for it. A no-op when nothing changed."""
    conn = connect(settings.db_path)
    try:
        stats.backfill(conn)
        for (sid,) in conn.execute("SELECT id FROM servers").fetchall():
            insights.snapshot(conn, sid)
    finally:
        conn.close()


def run_once(settings: Settings, lapi: threats.Lapi | None = None, mail: bool = True) -> dict:
    out: dict = {}
    conn = connect(settings.db_path)
    try:
        if n := hostaudit.sync_requests(conn, settings):
            out["key_requests"] = n
        if n := actions.expire(conn, settings):
            out["actions_expired"] = n
        if n := actions.expire_delivered(conn, settings=settings):      # remote: no answer / never polled
            out["actions_failed"] = n
        try:     # probe 2.0 reads: unanswered -> failed, older than 1 h -> deleted (archived servers too; plan 05)
            reads.expire(conn)
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("reads expiry failed: %s", e)
        try:
            datastore.run_weekly(conn, settings)
        except Exception as e:  # noqa: BLE001 - one failing step must not stop the watcher
            conn.rollback()
            log.warning("weekly data-store checks failed: %s", e)
        if n := servers.prune_key_files(conn, settings):                # key files left > 24 h (review R3-2)
            out["key_files_deleted"] = n
        data = hostaudit.load(settings)
        if data:
            out["host_events"] = hostaudit.ingest(conn, data, settings)
        for server in servers.enabled(conn):
            if servers.is_local(server):
                continue
            try:     # the upload already ingests; this catches what it missed (a no-op when unchanged)
                if (sdata := hostaudit.load(settings, server)) and (n := hostaudit.ingest(conn, sdata, settings, server)):
                    out[f"host_events:{server['slug']}"] = n
            except Exception as e:  # noqa: BLE001 - one broken audit must not stop the others
                conn.rollback()
                out[f"host_error:{server['slug']}"] = str(e)
                log.warning("host audit of %s failed: %s", server["slug"], e)
            try:
                if indicators.check_heartbeat(conn, settings, server):
                    out[f"probe_late:{server['slug']}"] = 1
            except Exception as e:  # noqa: BLE001
                conn.rollback()
                log.warning("heartbeat check of %s failed: %s", server["slug"], e)
            try:     # probe 2.0: a probe that beats and stopped (plan 04)
                from . import live
                if live.silent(conn, settings, server):
                    out[f"probe_silent:{server['slug']}"] = 1
            except Exception as e:  # noqa: BLE001
                conn.rollback()
                log.warning("silent check of %s failed: %s", server["slug"], type(e).__name__)
            try:     # samples age out even when the server stopped uploading (retain() runs only on upload)
                indicators.retain_samples(settings, server["slug"])
            except OSError as e:
                log.warning("sample retention of %s failed: %s", server["slug"], e)
        try:     # probe 2.0 beats: hourly roll-ups and retention (plan 04)
            from . import live
            if (r := live.rollup(conn, settings)) and any(r.values()):
                out["live_rollup"] = r
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("live rollup failed: %s", type(e).__name__)
        try:     # server-side YARA on newly kept samples (only when yara-python or `yr` is installed)
            from . import yarascan
            y = yarascan.scan(conn, settings)
            if y.get("matched"):
                out["yara_matches"] = y["matched"]
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("yara scan failed: %s", type(e).__name__)
        if lapi is not None:
            p = threats.poll_logged(conn, lapi, "watch")    # keeps the watcher alive, the UI shows the error
            if p["ok"]:
                out["crowdsec_events"] = p["n"]
            else:
                out["crowdsec_error"] = p["error"]
        try:     # alerts that started (or stopped) aiming at a CVE move priorities: attacked AND vulnerable -> P1
            if cshub.refresh_attacks(conn) and (n := escalate.run(conn)):
                out["escalations"] = n
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("attacked CVEs / escalations failed: %s", e)
        try:     # automated scans in the shipped web logs; before maintenance archives the settled day files
            if (a := agentscan.run(settings, conn))["events"]:
                out["agent_scans"] = a["events"]
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("automated scan detection failed: %s", e)
        try:                                        # probe 2.0 plan 09: traffic engine (sentinel/traffic.py)
            if (t := traffic.run(settings, conn))["events"]:
                out["traffic_events"] = t["events"]
        except Exception as e:  # noqa: BLE001 - one bad round never stops the watcher
            conn.rollback()
            log.warning("traffic engine: %s", e)
        try:     # remote logs: nightly archive, 30 days / 100 GB, and the 1-year purge (same uid that wrote them)
            if (m := remotelogs.maintain_if_due(settings, conn)) and any(m.values()):
                out["remote_logs"] = m
        except Exception as e:  # noqa: BLE001 - shown on the status page, never stops the round
            conn.rollback()
            remotelogs.set_error(conn, f"maintenance failed: {type(e).__name__}: {e}"[:300],
                                 dt.datetime.now(dt.timezone.utc))
            log.warning("remote logs maintenance failed: %s", e)
        try:     # automation rules: they only PROPOSE; a person approves with 2FA (sentinel/rules.py)
            if new := rules.run(conn, settings):
                out["rule_proposals"] = new
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("automation rules failed: %s", e)
        try:     # pair candidates: one git remote on two servers (sentinel/projectlinks.py, plan 10)
            from . import projectlinks
            if n := projectlinks.auto_pairs(conn):
                out["pair_candidates"] = n
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("pair candidates failed: %s", e)
        try:     # fix orders whose findings are gone: merged / closed (sentinel/fixorders.py, plan 10)
            from . import fixorders
            if n := fixorders.sync(conn):
                out["fix_orders_done"] = n
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("fix order sync failed: %s", e)
        try:     # weekly / monthly project reports (sentinel/projreports.py, probe 2.0 plan 08)
            from . import projreports
            if built := projreports.build_due(conn, settings):
                out["project_reports"] = built
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("project reports failed: %s", e)
        try:     # next6-06: end the jobs that stopped answering, forget the old ones (sentinel/jobs.py)
            from . import jobs
            if n := jobs.sweep(conn):
                out["jobs_swept"] = n
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("jobs sweep failed: %s", e)
        try:     # Cloudflare plan: approved edge blocks and expired timed ones (sentinel/cfblock.py)
            if settings.cloudflare:
                from . import cfblock
                if n := cfblock.run_queued(settings):
                    out["cf_blocks"] = n
        except Exception as e:  # noqa: BLE001 - never stops the round
            conn.rollback()
            log.warning("cloudflare blocks failed: %s", e)
        if settings.ai_url and (n := ai.plan(conn, settings)):
            out["ai_queued"] = n
        if mail and settings.smtp_host:
            try:
                out["mail"] = mailer.send_events(conn, settings, (data or {}).get("hostname", ""))
            except Exception as e:  # noqa: BLE001
                out["mail_error"] = str(e)
                log.warning("event mail failed: %s", e)
            try:     # 4 h / 12 h approval reminders, one reminder per unacknowledged critical event (nudges.py)
                from . import nudges
                if (nd := nudges.run(conn, settings)) and any(nd.values()):
                    out["nudges"] = nd
            except Exception as e:  # noqa: BLE001
                conn.rollback()
                log.warning("reminder mail failed: %s", e)
            try:     # the monthly client report, on the first days of a month (sentinel/report.py)
                from . import report
                if sent := report.send_monthly(conn, settings):
                    out["reports"] = sent
            except Exception as e:  # noqa: BLE001
                conn.rollback()
                out["report_error"] = str(e)
                log.warning("monthly report mail failed: %s", e)
            try:     # Monday 08:00: weekly project report mail (sentinel/projreports.py, probe 2.0 plan 08)
                from . import projreports
                if sent := projreports.send_weekly(conn, settings):
                    out["weekly_projects"] = sent
            except Exception as e:  # noqa: BLE001
                conn.rollback()
                log.warning("weekly project mail failed: %s", e)
        if mail:     # cards to Microsoft Teams (sentinel/teams.py, next6 plan 01); needs no mail server
            try:
                from . import teams
                if (tm := teams.send_pending(conn, settings)) and any(tm.values()):
                    out["teams"] = tm
            except Exception as e:  # noqa: BLE001 - never stops the round; the text of e could hold a link
                conn.rollback()
                log.warning("teams round failed: %s", type(e).__name__)
    finally:
        conn.close()
    return out


def start(settings: Settings) -> threading.Thread | None:
    if settings.watch_seconds <= 0:
        return None
    lapi = threats.Lapi(settings) if settings.crowdsec_url and settings.crowdsec_password else None
    stop = threading.Event()

    def loop():
        try:
            warm(settings)
        except Exception:  # noqa: BLE001
            log.exception("warming the Fleet caches failed")
        while not stop.wait(settings.watch_seconds):
            try:
                r = run_once(settings, lapi)
                warm(settings)
                if any(r.get(k) for k in ("key_requests", "host_events", "crowdsec_events", "crowdsec_error", "mail_error",
                                            "actions_expired", "actions_failed", "ai_reviews", "key_files_deleted", "remote_logs", "agent_scans", "rule_proposals", "nudges")) or any(":" in k for k in r):
                    log.info("watch: %s", r)
            except Exception:  # noqa: BLE001
                log.exception("watch round failed")
            try:   # feeds faster than the nightly sync (the Tor exit list every 6 h), in their own thread
                if feeds.start_frequent_if_due(settings):
                    log.info("watch: frequent feeds refresh started")
            except Exception:  # noqa: BLE001
                log.exception("starting the frequent feeds refresh failed")
            try:   # the nightly outside-in exposure check runs in its own thread (sentinel/exposure.py)
                if exposure.start_if_due(settings):
                    log.info("watch: nightly exposure check started")
            except Exception:  # noqa: BLE001
                log.exception("starting the exposure check failed")
            try:   # the daily Certificate Transparency round runs in its own thread (sentinel/ctwatch.py)
                if ctwatch.start_if_due(settings):
                    log.info("watch: daily certificate watch started")
            except Exception:  # noqa: BLE001
                log.exception("starting the certificate watch failed")
            try:   # Cloudflare plan: the daily account round runs in its own thread (sentinel/cloudflare.py)
                if cloudflare.start_if_due(settings):
                    log.info("watch: daily Cloudflare round started")
            except Exception:  # noqa: BLE001
                log.exception("starting the Cloudflare round failed")
            try:   # audit 2026-12-02: vendor findings compared with the official packages (sentinel/pkgverify.py)
                if pkgverify.start_if_due(settings):
                    log.info("watch: package check started")
            except Exception:  # noqa: BLE001
                log.exception("starting the package check failed")
            try:   # Cloudflare plan: edge security events every 15 minutes (sentinel/cfedge.py)
                cfedge.start_if_due(settings)
            except Exception:  # noqa: BLE001
                log.exception("starting the Cloudflare events poll failed")

    t = threading.Thread(target=loop, name="sentinel-watch", daemon=True)
    t.stop = stop  # type: ignore[attr-defined]
    t.start()
    return t
