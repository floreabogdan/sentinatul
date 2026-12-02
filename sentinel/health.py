"""Protections and health of a server, from audit.json "protections" and "health" (probe 1.7).

ingest() compares each audit with the previous one of the same server and returns host events: a protection that
was on and is off (one high event per audit, whatever how many went), the docker API opened on TCP, backups that
stopped or shrank, a disk filling up, containers that stopped or turned unhealthy, a new container outside docker
compose, a wrong clock, OOM kills, a shop that left production mode. An alert is raised once, when it starts; it
shows on the Health strip while it lasts. card() is the eight-light status card (Hardening page, Fleet cards),
strip() the Health strip (server Overview, Hardening page).
"""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
import statistics

from . import servers
from .db import kv_get, kv_set

LIGHTS = ("CrowdSec", "Bouncer", "fail2ban", "Firewall", "Updates/reboot", "IoCs", "Health", "Probe")
PROTECTIONS = ("crowdsec", "bouncer", "fail2ban", "firewall", "timers")
PROT_NAMES = {"crowdsec": "CrowdSec", "bouncer": "CrowdSec bouncer", "fail2ban": "fail2ban",
              "firewall": "firewall rules", "timers": "probe timers"}
BOUNCER_FRESH = 15 * 60          # a bouncer that pulled the decisions this recently is working
BACKUP_HOURS = 26                # the newest backup file older than this: the backup stopped
BACKUP_SHRINK = 0.5              # the newest backup smaller than half the 7-day median: it broke
BACKUP_MIN_SAMPLES = 3           # earlier backups needed before the size is judged
DISK_LOW = 0.10                  # free space / inodes below 10%
DISK_DAYS = 7                    # full within this many days at the trend of the last 7 days
DISK_TREND_MIN = 12 * 3600       # trend only over at least 12 hours of samples
SKEW_MAX = 60                    # seconds
SAMPLE_DAYS = 30
STALE_HOURS = 26                 # the probe's last audit older than this: the Probe light is red
MAX_CONTAINER_EVENTS = 5
RESTART_REMIND = dt.timedelta(hours=24)      # a container in a restart loop: said when it starts, then once a day
REF = "/host#health"


def _kv(server) -> str:
    return servers.kv_key("health_state", server)


def _ts(s) -> dt.datetime | None:
    if not isinstance(s, str) or not s:
        return None
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _int(v, default=0) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else default


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _list(v) -> list:
    return v if isinstance(v, list) else []


def state(conn: sqlite3.Connection, server) -> dict:
    try:
        st = json.loads(kv_get(conn, _kv(server)) or "{}")
    except ValueError:
        st = {}
    return st if isinstance(st, dict) else {}


# ---------------------------------------------------------------- what is on

def protections_on(data: dict) -> dict:
    """{protection: True/False/None} from one audit. None = not visible (plain user, hidepid, old probe): such a
    protection keeps its previous value instead of turning "off"."""
    p = _dict(data.get("protections"))
    fw = _dict(data.get("firewall"))
    fallback = (("Status: active" in str(fw.get("ufw") or "") or fw.get("iptables_input_policy") == "DROP"
                 or fw.get("nft_input_policy") == "drop") if data.get("as_root") and fw else None)
    if not p:                           # audit.json before 1.7: only the firewall policy is known
        return {**{k: None for k in PROTECTIONS}, "firewall": fallback}
    visible = p.get("procs_visible") is not False
    out = {"crowdsec": bool(p.get("crowdsec")) if visible else None,
           "fail2ban": bool(p.get("fail2ban")) if visible else None}
    bouncers = p.get("bouncers")
    procs = bool(_list(p.get("bouncer_procs")))
    if isinstance(bouncers, list):
        at = _ts(p.get("collected_at")) or dt.datetime.now(dt.timezone.utc)
        fresh = any(isinstance(b, dict) and b.get("valid") and _ts(b.get("last_pull"))
                    and abs((at - _ts(b.get("last_pull"))).total_seconds()) < BOUNCER_FRESH for b in bouncers)
        out["bouncer"] = fresh or procs
    else:
        out["bouncer"] = procs if (visible and procs) else (None if not visible or p.get("crowdsec") else False)
    rs = p.get("ruleset")
    if isinstance(rs, dict):
        out["firewall"] = _int(rs.get("rules")) > 0
    else:
        out["firewall"] = fallback
    t = _dict(p.get("timers"))
    if t.get("mode") == "cron":
        out["timers"] = bool(t.get("cron"))
    elif t.get("mode") == "systemd":
        units = _dict(t.get("units"))
        out["timers"] = bool(units) and all(v == "enabled" for k, v in units.items() if k != "sentinel-probe-logs.timer")
    else:
        out["timers"] = None
    return out


# ---------------------------------------------------------------- import (events)

def _samples(conn: sqlite3.Connection, sid: int, kind: str, name: str, since: str) -> list:
    return conn.execute("SELECT at, value, extra FROM health_samples WHERE server_id = ? AND kind = ? AND name = ?"
                        " AND at >= ? ORDER BY at", (sid, kind, name, since)).fetchall()


def _add_sample(conn: sqlite3.Connection, sid: int, at: str, kind: str, name: str, value, extra=None) -> None:
    conn.execute("INSERT OR REPLACE INTO health_samples(server_id, at, kind, name, value, extra) VALUES(?, ?, ?, ?, ?, ?)",
                 (sid, at, kind, name[:300], float(value), None if extra is None else float(extra)))


def _gb(n) -> str:
    return f"{n / (1 << 30):.1f} GB"


def alerts_of(conn: sqlite3.Connection, sid: int, data: dict, at: str, now_dt: dt.datetime) -> dict:
    """{key: (severity, title, detail)} of the health conditions true in this audit (samples are stored here)."""
    h = _dict(data.get("health"))
    out: dict = {}
    week = (now_dt - dt.timedelta(days=7)).isoformat(timespec="seconds")
    now_epoch = _int(h.get("now")) or int(now_dt.timestamp())
    for d in _list(h.get("disks")):
        if not isinstance(d, dict) or not _int(d.get("total")):
            continue
        path, total, avail = str(d.get("path") or "?")[:200], _int(d.get("total")), _int(d.get("avail"))
        _add_sample(conn, sid, at, "disk", path, avail, total)
        if avail / total < DISK_LOW:
            out[f"disk:{path}"] = ("high", f"Disk {path} is almost full: {_gb(avail)} free of {_gb(total)}", "")
        else:
            rows = _samples(conn, sid, "disk", path, week)
            old = next((r for r in rows if (now_dt - (_ts(r["at"]) or now_dt)).total_seconds() >= DISK_TREND_MIN), None)
            if old is not None and old["value"] > avail:
                secs = (now_dt - _ts(old["at"])).total_seconds()
                days = avail / ((old["value"] - avail) / secs) / 86400
                if days < DISK_DAYS:
                    out[f"disk-trend:{path}"] = ("medium", f"Disk {path} full in about {max(days, 0.1):.1f} days",
                                                 f"{_gb(avail)} free, {_gb(old['value'] - avail)} used since {old['at'][:16]}")
        inodes, ifree = _int(d.get("inodes")), _int(d.get("inodes_avail"))
        if inodes and ifree / inodes < DISK_LOW:
            out[f"inodes:{path}"] = ("high", f"Disk {path} is running out of inodes: {ifree} of {inodes} free", "")
    for b in _list(h.get("backups")):
        if not isinstance(b, dict):
            continue
        name = str(b.get("name") or b.get("glob") or "?")[:80]
        newest, size = b.get("newest"), b.get("newest_size")
        if b.get("error"):
            out[f"backup:{name}"] = ("medium", f"Backup {name}: {str(b['error'])[:100]}", str(b.get("glob") or ""))
            continue
        if not _int(newest):
            out[f"backup:{name}"] = ("high", f"Backup {name}: no file matches", str(b.get("glob") or ""))
            continue
        age_h = (now_epoch - newest) / 3600
        if age_h > BACKUP_HOURS:
            out[f"backup:{name}"] = ("high", f"Backup {name} stopped: the newest file is {age_h:.0f} hours old",
                                     str(b.get("glob") or ""))
        if _int(size, -1) >= 0:
            earlier = {r["extra"]: r["value"] for r in _samples(conn, sid, "backup", name, week)
                       if r["extra"] is not None and int(r["extra"]) != newest}
            _add_sample(conn, sid, at, "backup", name, size, newest)
            if len(earlier) >= BACKUP_MIN_SAMPLES:
                med = statistics.median(earlier.values())
                if med > 0 and size < med * BACKUP_SHRINK:
                    out[f"backup-size:{name}"] = ("medium", f"Backup {name} shrank: {size} bytes, the 7-day median "
                                                            f"is {int(med)}", str(b.get("glob") or ""))
    clock = _dict(h.get("clock"))
    skew = clock.get("skew")
    if isinstance(skew, (int, float)) and not isinstance(skew, bool) and abs(skew) > SKEW_MAX:
        out["clock"] = ("medium", f"Server clock is {abs(skew):.0f} s {'ahead of' if skew > 0 else 'behind'} Sentinel",
                        "measured on the probe's last upload")
    if h.get("ntp") is False:
        out["ntp"] = ("low", "Time is not synchronised (NTP)", "timedatectl NTPSynchronized=no")
    return out


def ingest(conn: sqlite3.Connection, data: dict, server, sid: int, at: str) -> list[tuple]:
    """Events (kind, severity, title, detail, ref, None, scope) of this audit, and the new state kept. The first
    audit with protections/health only records the baseline (except the docker API on TCP: always worth a mail)."""
    if not isinstance(data.get("protections"), dict) and not isinstance(data.get("health"), dict):
        return []                       # probe before 1.7
    prev = state(conn, server)
    first = not prev
    events: list[tuple] = []

    def ev(kind, severity, title, detail="", ref=REF, always=False):
        if not first or always:
            events.append((kind, severity, title, detail, ref, None, "server"))

    now_dt = _ts(at) or dt.datetime.now(dt.timezone.utc)
    on = protections_on(data)
    was = _dict(prev.get("prot"))
    ever = set(_list(prev.get("ever")))
    went = [k for k in PROTECTIONS if was.get(k) is True and on.get(k) is False]
    if went:
        ev("protection_off", "high", "Protection switched off: " + ", ".join(PROT_NAMES[k] for k in went),
           "Was running on the previous audit.", "/host#protections")
    prot = {k: (on[k] if on[k] is not None else was.get(k)) for k in PROTECTIONS}
    ever |= {k for k, v in prot.items() if v}

    p = _dict(data.get("protections"))
    tcp = sorted(h for h in _list(p.get("docker_tcp")) if isinstance(h, str))[:10]
    new_tcp = [h for h in tcp if h not in _list(prev.get("tcp"))]
    if new_tcp:
        # critical (Batch 17 #8): root on the server for whoever reaches the port; high only with TLS client checks
        ev("docker_api_tcp", "high" if p.get("docker_tls") else "critical", "Docker API open on TCP: " + ", ".join(new_tcp),
           "Anyone who reaches this port is root on the server." + (" TLS client verification is on."
                                                                  if p.get("docker_tls") else ""),
           "/host#hardening", always=True)

    h = _dict(data.get("health"))
    # containers: stopped / restarting / unhealthy after running; new ones outside docker compose
    cprev = _dict(prev.get("containers"))
    cnow: dict = {}
    cev: list[tuple] = []
    ctrs = h.get("containers")
    for c in _list(ctrs):
        if not isinstance(c, dict) or not c.get("name"):
            continue
        name = str(c["name"])[:200]
        cur = {"state": str(c.get("state") or ""), "health": str(c.get("health") or ""),
               "restarts": _int(c.get("restarts")), "project": c.get("project") or None,
               "image_id": str(c.get("image_id") or "")[:80]}
        cnow[name] = cur
        old = cprev.get(name)
        if not isinstance(old, dict):
            if cprev and not cur["project"]:
                cev.append(("container_new", "medium", f"New container {name} outside docker compose",
                            f"image {str(c.get('image') or '?')[:200]}"))
            continue
        for k in ("flap_alert", "flap_from"):         # carried from audit to audit, not to a recreated container
            if old.get(k) is not None and cur["restarts"] >= _int(old.get("restarts")):
                cur[k] = old[k]
        if old.get("state") == "running":
            if cur["state"] in ("exited", "dead"):
                cev.append(("container_stopped", "medium", f"Container {name} stopped (exit code {_int(c.get('exit'))})", ""))
            elif cur["state"] == "restarting" or cur["restarts"] > _int(old.get("restarts")):
                last = _ts(cur.get("flap_alert"))
                if last is None or now_dt - last >= RESTART_REMIND:
                    more = f", {cur['restarts'] - _int(cur.get('flap_from'))} since the last notice" if last else ""
                    cev.append(("container_restarting", "medium", f"Container {name} is restarting",
                                f"{cur['restarts']} restart(s){more}"))
                    cur["flap_alert"], cur["flap_from"] = now_dt.isoformat(timespec="seconds"), cur["restarts"]
        if cur["health"] == "unhealthy" and old.get("health") != "unhealthy":
            cev.append(("container_unhealthy", "medium", f"Container {name} is unhealthy", ""))
    if len(cev) > MAX_CONTAINER_EVENTS:
        ev("containers", "medium", f"{len(cev)} container changes", "; ".join(e[2] for e in cev)[:1900])
    else:
        for kind, sev, title, detail in cev:
            ev(kind, sev, title, detail)
    if ctrs is None:
        cnow = cprev                    # docker did not answer: keep what we knew

    mem = _dict(h.get("mem"))
    oom_prev = _list(prev.get("oom"))
    boot, n = mem.get("boot_id"), mem.get("oom_kill")
    if isinstance(n, int) and len(oom_prev) == 2 and oom_prev[0] == boot and n > _int(oom_prev[1]):
        ev("oom_kill", "medium", f"{n - oom_prev[1]} process(es) killed for lack of memory (OOM)",
           f"MemAvailable {_gb(_int(mem.get('MemAvailable')))} of {_gb(_int(mem.get('MemTotal')))}")
    oom = [boot, n] if isinstance(n, int) else oom_prev

    # Magento shops leaving production mode (probe posture: env.php MAGE_MODE)
    modes = {}
    for m in _list(_dict(data.get("posture")).get("magento")):
        if isinstance(m, dict) and m.get("path"):
            modes[str(m["path"])[:300]] = str(m.get("mode") or "default")[:20]
    for path, mode in modes.items():
        old = _dict(prev.get("modes")).get(path)
        if old == "production" and mode != "production":
            ev("magento_mode", "high" if mode == "developer" else "medium",
               f"Magento shop left production mode: {path} is in {mode} mode",
               "Developer mode shows errors and stack traces to visitors." if mode == "developer" else "",
               "/host#hardening")

    # health alerts: raised once, when they start
    active = alerts_of(conn, sid, data, at, now_dt) if h else {}
    before = _dict(prev.get("alerts"))
    for key, (sev, title, detail) in active.items():
        if key not in before:
            ev("health_" + key.split(":")[0].replace("-", "_"), sev, title, detail)
    cutoff = (now_dt - dt.timedelta(days=SAMPLE_DAYS)).isoformat(timespec="seconds")
    conn.execute("DELETE FROM health_samples WHERE server_id = ? AND at < ?", (sid, cutoff))

    kv_set(conn, _kv(server), json.dumps({
        "prot": prot, "ever": sorted(ever), "tcp": tcp, "containers": cnow, "oom": oom, "modes": modes,
        "alerts": {k: list(v) for k, v in active.items()} if h else before, "at": at}))
    return events


# ---------------------------------------------------------------- card and strip

def _light(label: str, st: str, detail: str = "") -> dict:
    return {"label": label, "state": st, "detail": detail}


def card(conn: sqlite3.Connection, server, data: dict | None, now: dt.datetime | None = None) -> list[dict]:
    """The eight lights: ok (green), warn (orange), bad (red), off (grey: not installed or not visible)."""
    d = data or {}
    st = state(conn, server) if server is not None else {}
    on = protections_on(d)
    ever = set(_list(st.get("ever")))
    lights = []

    def prot(label, key):
        v = on.get(key)
        if v is True:
            lights.append(_light(label, "ok", "running"))
        elif v is False and key in ever:
            lights.append(_light(label, "bad", "was running, now off"))
        else:
            lights.append(_light(label, "off", "not seen" if v is False else "not visible"))
    prot("CrowdSec", "crowdsec")
    prot("Bouncer", "bouncer")
    if on.get("fail2ban") is None and d.get("as_root") and _dict(d.get("fail2ban")).get("jails"):
        on["fail2ban"] = True           # audit.json before 1.7: fail2ban-client answered
    prot("fail2ban", "fail2ban")
    v = on.get("firewall")
    rs = _dict(_dict(d.get("protections")).get("ruleset"))
    lights.append(_light("Firewall", "ok" if v else ("bad" if v is False and "firewall" in ever else
                                                     "warn" if v is False else "off"),
                         f"{_int(rs.get('rules'))} rule(s)" if rs else ("" if v is None else "default-deny" if v else
                                                                         "no default-deny rules")))
    up = _dict(d.get("updates"))
    if not up:
        lights.append(_light("Updates/reboot", "off", "not reported"))
    else:
        sec, reboot = _int(up.get("security")), bool(up.get("reboot_required"))
        lights.append(_light("Updates/reboot", "warn" if sec or reboot else "ok",
                             ", ".join(x for x in (f"{sec} security update(s)" if sec else "",
                                                   "reboot pending" if reboot else "") if x) or "up to date"))
    if server is not None and "ind_enabled" in server.keys() and server["ind_enabled"]:
        from .indicators import open_counts          # local: indicators imports hostaudit
        n, high = open_counts(conn, server["id"])
        lights.append(_light("IoCs", "bad" if high else "warn" if n else "ok",
                             f"{n} open, {high} high" if n else "none open"))
    else:
        lights.append(_light("IoCs", "off", "indicators switched off"))
    alerts = _dict(st.get("alerts"))
    if not isinstance(d.get("health"), dict):
        lights.append(_light("Health", "off", "probe 1.7 or newer reports it"))
    else:
        sevs = [a[0] for a in alerts.values() if isinstance(a, list) and a]
        lights.append(_light("Health", "bad" if "high" in sevs else "warn" if sevs else "ok",
                             f"{len(sevs)} alert(s)" if sevs else "no alert"))
    now = now or dt.datetime.now(dt.timezone.utc)
    seen = _ts(d.get("collected_at"))
    age = (now - seen).total_seconds() / 3600 if seen else None
    timers = on.get("timers")
    if age is None:
        lights.append(_light("Probe", "off", "no audit yet"))
    elif age > STALE_HOURS:
        lights.append(_light("Probe", "bad", f"last audit {age:.0f} h ago"))
    elif timers is False:
        lights.append(_light("Probe", "bad" if "timers" in ever else "warn", "a probe timer is not enabled"))
    else:
        lights.append(_light("Probe", "ok", f"last audit {age:.0f} h ago" if age >= 1 else "audited this hour"))
    return lights


def strip(conn: sqlite3.Connection, server, data: dict | None) -> dict | None:
    """The Health strip: disks, memory, containers, backups, time, current alerts. None without health data."""
    h = _dict((data or {}).get("health"))
    if not h:
        return None
    st = state(conn, server) if server is not None else {}
    disks = []
    for d in _list(h.get("disks")):
        if isinstance(d, dict) and _int(d.get("total")):
            free = _int(d.get("avail")) / _int(d.get("total"))
            disks.append({"path": str(d.get("path") or "?"), "free_pct": round(free * 100),
                          "free": _gb(_int(d.get("avail"))), "low": free < DISK_LOW})
    mem = _dict(h.get("mem"))
    mem_pct = (round(_int(mem.get("MemAvailable")) * 100 / _int(mem.get("MemTotal")))
               if _int(mem.get("MemTotal")) else None)
    ctrs = [c for c in _list(h.get("containers")) if isinstance(c, dict)]
    now_epoch = _int(h.get("now"))
    backups = []
    for b in _list(h.get("backups")):
        if isinstance(b, dict):
            age = (now_epoch - b["newest"]) / 3600 if _int(b.get("newest")) and now_epoch else None
            backups.append({"name": str(b.get("name") or "?"), "age_h": None if age is None else round(age),
                            "ok": age is not None and age <= BACKUP_HOURS and not b.get("error")})
    skew = _dict(h.get("clock")).get("skew")
    alerts = [{"severity": v[0], "title": v[1]} for v in _dict(st.get("alerts")).values()
              if isinstance(v, list) and len(v) >= 2]
    alerts.sort(key=lambda a: ("high", "medium", "low").index(a["severity"]) if a["severity"] in
                ("high", "medium", "low") else 3)
    return {"disks": disks, "mem_pct": mem_pct, "containers": len(ctrs),
            "running": sum(1 for c in ctrs if c.get("state") == "running"),
            "unhealthy": sum(1 for c in ctrs if c.get("health") == "unhealthy"),
            "stopped": sum(1 for c in ctrs if c.get("state") in ("exited", "dead", "restarting")),
            "docker": h.get("containers") is not None, "backups": backups, "ntp": h.get("ntp"),
            "skew": skew if isinstance(skew, (int, float)) and not isinstance(skew, bool) else None,
            "alerts": alerts, "collected_at": str(h.get("collected_at") or "")[:16]}
