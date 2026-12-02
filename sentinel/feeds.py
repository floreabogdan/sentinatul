"""Public data feeds: download at most once a day, keep the raw file, parse it into the DB.

Each feed is a URL, a file name under data/feeds/ and a parser `parse(conn, path) -> rows`. A download
uses ETag / If-Modified-Since, a timeout and a size cap; the raw file stays on disk so it can be parsed
again (`python -m sentinel feeds --offline`). Any failure keeps the previous data and is recorded in
feed_state (name, fetched_at, ok, error, rows, etag, ...); it never raises into the caller.

A feed with `guard=True` also refuses a file that parses to 0 rows or loses more than half of the rows of the
last accepted one (a truncated download, an upstream outage serving an empty list): the old rows stay and the
refusal shows on the Status page like any other failure. `allow_empty=True` accepts 0 rows (Feodo).
"""
from __future__ import annotations

import datetime as dt
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import httpx

from .db import now

MAX_BYTES = 50 * 1024 * 1024
TIMEOUT = httpx.Timeout(60, connect=15)
DEADLINE = 300                    # seconds for one whole download
MIN_AGE = dt.timedelta(hours=20)  # "once a day" for a nightly sync whose start time drifts a little
RETRY_AGE = dt.timedelta(hours=2)  # after a failed attempt: retry on a later sync the same day
MAX_LOSS = 0.5                     # guarded feeds: refuse an update that drops more than half of the rows
MIN_GUARDED = 10                   # ... of a list that had at least this many (tiny lists swing freely)


@dataclass(frozen=True)
class Feed:
    name: str
    url: str
    file: str
    parse: Callable[[sqlite3.Connection, Path], int]
    # False when the feed's rows are missing (e.g. DB restored): ignore the ETag and fetch in full
    has_rows: Callable[[sqlite3.Connection], bool] | None = None
    guard: bool = False                # refuse 0 rows or a loss above MAX_LOSS (check_sane)
    max_bytes: int | None = None       # None: MAX_BYTES; a bigger cap (and deadline) for the few big files
    deadline: int | None = None        # None: DEADLINE
    min_age: dt.timedelta | None = None  # None: MIN_AGE (daily); a big full file: weekly
    allow_empty: bool = False          # guard: 0 rows is a real answer (Feodo: abuse.ch may list no C2 at all)
    resolve: Callable[..., str] | None = None   # (settings) -> the real URL (with its key); "" = feed off (no key)


SECRETS = ("abusech_key",)             # Settings attributes scrubbed from every stored and logged text


def scrub(text: str, settings) -> str:
    """Replace every non-empty secret of SECRETS in text by "<KEY>"."""
    text = str(text)
    for name in SECRETS:
        secret = getattr(settings, name, "") if settings is not None else ""
        if secret:
            text = text.replace(secret, "<KEY>")
    return text


class FeedRefused(ValueError):
    """The sanity guard refused a parsed file; the previous rows are kept."""


def check_sane(old: int | None, new: int, max_loss: float = MAX_LOSS, allow_empty: bool = False) -> None:
    """Raise FeedRefused for 0 rows, or for fewer than (1 - max_loss) of the last accepted count (when that
    count was at least MIN_GUARDED: a 5-row list going to 2 is news, not a broken download). allow_empty:
    0 rows is accepted as such (the list is really empty), a partial loss is still refused."""
    if new <= 0 and allow_empty:
        return
    if new <= 0:
        raise FeedRefused(f"refused: 0 rows (kept the {old or 0} old ones)")
    if old and old >= MIN_GUARDED and new < old * (1 - max_loss):
        raise FeedRefused(f"refused: {new} rows, {old} before (lost {100 - new * 100 // old}%, kept the old ones)")


def registry() -> list[Feed]:
    from . import cshub, eol, exploits, geo, intel, intelfeeds, magentoadv, malpkg
    return (exploits.FEEDS + cshub.FEEDS + eol.FEEDS + [eol._mageos_feed()] + geo.feeds() + magentoadv.feeds() + malpkg.feeds()
            + intel.feeds() + intelfeeds.FEEDS)


def user_agent(smtp_from: str | None) -> str:
    m = re.search(r"@([A-Za-z0-9.-]+)", smtp_from or "")
    domain = m.group(1) if m else "sentinel.preview.example"
    return f"Sentinel/1.0 (security dashboard; +https://{domain}; contact security@{domain})"


def feeds_dir(settings) -> Path:
    return Path(settings.db_path).parent / "feeds"


def state(conn: sqlite3.Connection) -> list[dict]:
    """feed_state rows for status pages: name, url, fetched_at (last attempt), ok, error, rows, etag,
    last_modified, ok_at (last success), bytes, seconds."""
    return [dict(r) for r in conn.execute("SELECT * FROM feed_state ORDER BY name")]


def _record(conn: sqlite3.Connection, feed: Feed, **cols) -> None:
    conn.execute("INSERT INTO feed_state(name, url) VALUES(?, ?) ON CONFLICT(name) DO UPDATE SET url = excluded.url",
                 (feed.name, feed.url))
    sets = ", ".join(f"{k} = ?" for k in cols)
    conn.execute(f"UPDATE feed_state SET {sets} WHERE name = ?", (*cols.values(), feed.name))
    conn.commit()


def _parse(conn: sqlite3.Connection, feed: Feed, path: Path) -> int:
    """Parse in one transaction: a broken file leaves the previous rows untouched."""
    conn.commit()
    try:
        rows = feed.parse(conn, path)
        if feed.guard:
            prev = conn.execute("SELECT rows FROM feed_state WHERE name = ? AND rows > 0", (feed.name,)).fetchone()
            check_sane(prev[0] if prev else None, rows, allow_empty=feed.allow_empty)
        conn.commit()
        return rows
    except BaseException:
        conn.rollback()
        raise


def _download(client: httpx.Client, feed: Feed, part: Path, headers: dict, url: str | None = None) -> httpx.Response:
    start, cap, limit = time.monotonic(), feed.max_bytes or MAX_BYTES, feed.deadline or DEADLINE
    with client.stream("GET", url or feed.url, headers=headers) as resp:
        if resp.status_code != 200:
            return resp
        size = int(resp.headers.get("content-length") or 0)
        if size > cap:
            raise ValueError(f"too large: {size} bytes (cap {cap})")
        got = 0
        with part.open("wb") as fh:
            for chunk in resp.iter_bytes():
                got += len(chunk)
                if got > cap:
                    raise ValueError(f"too large: over {cap} bytes")
                if time.monotonic() - start > limit:
                    raise TimeoutError(f"download took over {limit}s")
                fh.write(chunk)
        return resp


def due(feed: Feed, prev, now: dt.datetime | None = None) -> bool:
    """Is the feed's last attempt (feed_state row, or None) older than its interval (after a failure: RETRY_AGE)?"""
    if not prev or not prev["fetched_at"]:
        return True
    last = dt.datetime.fromisoformat(prev["fetched_at"])
    return (now or dt.datetime.now(dt.timezone.utc)) - last >= ((feed.min_age or MIN_AGE) if prev["ok"] else RETRY_AGE)


def fetch(conn: sqlite3.Connection, feed: Feed, folder: Path, client: httpx.Client | None,
          force: bool = False, settings=None) -> dict:
    """Refresh one feed. client=None re-parses the kept raw file without network. A feed with `resolve` gets its
    real URL from settings (no key: skipped as "off"); feed_state keeps the placeholder URL, errors are scrubbed."""
    url = None
    if feed.resolve is not None:
        url = feed.resolve(settings) if settings is not None else ""
        if not url:
            return {"feed": feed.name, "skipped": "off"}
    folder.mkdir(parents=True, exist_ok=True)
    raw, part = folder / feed.file, folder / f"{feed.file}.part.{os.getpid()}"   # two syncs never share it
    prev = conn.execute("SELECT * FROM feed_state WHERE name = ?", (feed.name,)).fetchone()
    started, ts = time.monotonic(), now()
    if client is None:
        if not raw.exists():
            return {"feed": feed.name, "skipped": "no raw file"}
        try:
            rows = _parse(conn, feed, raw)
        except Exception as e:
            _record(conn, feed, fetched_at=ts, ok=0, error=scrub(f"parse: {type(e).__name__}: {e}", settings)[:500])
            return {"feed": feed.name, "error": scrub(str(e), settings)[:200]}
        _record(conn, feed, ok=1, error=None, rows=rows)
        return {"feed": feed.name, "rows": rows, "offline": True}
    if not force and not due(feed, prev):
        return {"feed": feed.name, "skipped": "fresh" if prev["ok"] else "retry later"}
    headers = {}
    if prev and raw.exists() and not force and (feed.has_rows is None or feed.has_rows(conn)):
        if prev["etag"]:
            headers["If-None-Match"] = prev["etag"]
        if prev["last_modified"]:
            headers["If-Modified-Since"] = prev["last_modified"]
    try:
        resp = _download(client, feed, part, headers, url)
        if resp.status_code == 304:
            _record(conn, feed, fetched_at=ts, ok=1, error=None, ok_at=ts,
                    seconds=round(time.monotonic() - started, 2))
            return {"feed": feed.name, "unchanged": True}
        if resp.status_code != 200:
            raise ValueError(f"HTTP {resp.status_code}")
        rows = _parse(conn, feed, part)
        part.replace(raw)
    except Exception as e:
        part.unlink(missing_ok=True)
        _record(conn, feed, fetched_at=ts, ok=0, error=scrub(f"{type(e).__name__}: {e}", settings)[:500],
                seconds=round(time.monotonic() - started, 2))
        return {"feed": feed.name, "error": scrub(f"{type(e).__name__}: {e}", settings)[:200]}
    _record(conn, feed, fetched_at=ts, ok=1, error=None, rows=rows, ok_at=ts, bytes=raw.stat().st_size,
            etag=resp.headers.get("etag"), last_modified=resp.headers.get("last-modified"),
            seconds=round(time.monotonic() - started, 2))
    return {"feed": feed.name, "rows": rows}


PART_MAX_AGE = dt.timedelta(days=1)


def clean_parts(folder: Path, max_age: dt.timedelta = PART_MAX_AGE) -> int:
    """Delete '<file>.part.<pid>' downloads older than a day: left behind when a sync was killed.
    Younger ones may belong to a sync running right now. Never raises."""
    removed = 0
    cutoff = time.time() - max_age.total_seconds()
    try:
        for p in folder.glob("*.part.*"):
            try:
                if p.is_file() and p.stat().st_mtime < cutoff:
                    p.unlink()
                    removed += 1
            except OSError:
                pass
    except OSError:
        pass
    return removed


# --- feeds faster than the nightly sync (min_age < MIN_AGE, e.g. the Tor exit list every 6 h) ------------------
_frequent_lock = threading.Lock()


def frequent() -> list[Feed]:
    return [f for f in registry() if f.min_age is not None and f.min_age < MIN_AGE]


def frequent_due(conn: sqlite3.Connection, now: dt.datetime | None = None) -> list[Feed]:
    rows = {r["name"]: r for r in conn.execute("SELECT * FROM feed_state")}
    return [f for f in frequent() if due(f, rows.get(f.name), now)]


def refresh_frequent(settings) -> list[dict]:
    """Fetch the due frequent feeds (own connection: it runs in its own thread) and re-match what our servers
    saw when an intel list changed. The nightly derive steps (advisories, malicious packages) stay nightly."""
    from .db import connect
    conn = connect(settings.db_path)
    try:
        todo = frequent_due(conn)
        out = []
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True,
                          headers={"User-Agent": user_agent(getattr(settings, "smtp_from", None))}) as client:
            for feed in todo:
                try:
                    out.append(fetch(conn, feed, feeds_dir(settings), client, settings=settings))
                except Exception as e:     # noqa: BLE001
                    conn.rollback()
                    out.append({"feed": feed.name, "error": scrub(f"{type(e).__name__}: {e}", settings)[:200]})
        if any(r.get("rows") and str(r.get("feed", "")).startswith("intel-") for r in out):
            from . import intel
            out.append({"intel_retro": intel.retro_match(conn)})
        return out
    finally:
        conn.close()


def start_frequent_if_due(settings, spawn=None) -> bool:
    """Called by the watcher each round: when a frequent feed is due, fetch it in its own thread (one at a time),
    so the minute rounds never wait on a download."""
    from .db import connect
    if _frequent_lock.locked():
        return False
    conn = connect(settings.db_path)
    try:
        if not frequent_due(conn):
            return False
    finally:
        conn.close()

    def run():
        if not _frequent_lock.acquire(blocking=False):
            return
        try:
            refresh_frequent(settings)
        except Exception:      # noqa: BLE001 - recorded per feed in feed_state; never kills the thread loudly
            pass
        finally:
            _frequent_lock.release()
    (spawn or (lambda f: threading.Thread(target=f, name="sentinel-feeds", daemon=True).start()))(run)
    return True


def refresh(conn: sqlite3.Connection, settings, force: bool = False, offline: bool = False,
            client: httpx.Client | None = None, feeds: list[Feed] | None = None) -> list[dict]:
    """Refresh every feed, then derive what depends on them. Never raises."""
    out = []
    clean_parts(feeds_dir(settings))
    own = client is None and not offline
    if own:
        client = httpx.Client(timeout=TIMEOUT, follow_redirects=True,
                              headers={"User-Agent": user_agent(getattr(settings, "smtp_from", None))})
    try:
        for feed in feeds if feeds is not None else registry():
            try:
                out.append(fetch(conn, feed, feeds_dir(settings), None if offline else client, force,
                                 settings=settings))
            except Exception as e:     # belt and braces: one feed must not stop the others or the sync
                conn.rollback()
                out.append({"feed": feed.name, "error": scrub(f"{type(e).__name__}: {e}", settings)[:200]})
        if client is not None and not offline and (feeds is None or any(f.name.startswith("osv-mal-") for f in feeds)):
            try:                    # the npm malicious-package reports changed since the weekly full file
                from . import malpkg
                out.append({"malicious_packages_recent": malpkg.fetch_pending(conn, client)})
            except Exception as e:
                conn.rollback()
                out.append({"malicious_packages_recent": f"error: {type(e).__name__}: {e}"[:200]})
    finally:
        if own:
            client.close()
    try:     # Magento core advisories against every server's project versions; before the exploit flags

        from . import magentoadv
        out.append({"magento_advisories": magentoadv.rematch(conn)})
        conn.commit()
    except Exception as e:
        conn.rollback()
        out.append({"magento_advisories": f"error: {type(e).__name__}: {e}"[:200]})
    try:     # known-malicious npm / Composer packages in our lockfiles: critical findings + events
        from . import malpkg
        out.append({"malicious_packages": malpkg.rematch(conn)})
        conn.commit()
    except Exception as e:
        conn.rollback()
        out.append({"malicious_packages": f"error: {type(e).__name__}: {e}"[:200]})
    try:
        from . import exploits
        out.append({"exploit_flags": exploits.mark(conn)})
    except Exception as e:
        conn.rollback()
        out.append({"exploit_flags": f"error: {type(e).__name__}: {e}"[:200]})
    if any(r.get("rows") and str(r.get("feed", "")).startswith("intel-") for r in out):
        try:                                   # a list changed: re-match what our servers saw (90 days)
            from . import intel
            out.append({"intel_retro": intel.retro_match(conn)})
        except Exception as e:
            conn.rollback()
            out.append({"intel_retro": f"error: {type(e).__name__}: {e}"[:200]})
    try:                                       # plan 09: outbound peers and data-store script hosts vs the IOCs
        from . import iocmatch                 # here: iocmatch -> datastore -> hostaudit -> intel -> feeds
        iocmatch.rematch(conn)
        conn.commit()
    except Exception:
        conn.rollback()
        import logging
        logging.getLogger(__name__).exception("ioc rematch failed")
    return out
