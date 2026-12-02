"""`explain [--json]`: what every part (2.0) and every 1.x collector reads and runs, and whether it is on."""
from __future__ import annotations

import json
import sys

from . import kit, legacy

LEGACY_EXPLAIN = {
    "packages":   {"reads": ("/var/lib/dpkg/status", "/var/lib/rpm/*"),
                   "commands": (("dpkg-query",), ("rpm",), ("apt-get",), ("needs-restarting",))},
    "docker":     {"reads": ("/var/run/docker.sock", "<compose files>"), "commands": (("docker",),)},
    "firewall":   {"reads": (), "commands": (("iptables",), ("ip6tables",), ("nft",), ("ufw",),
                                             ("fail2ban-client",), ("ip",))},
    "network":    {"reads": ("/proc/net/*",), "commands": (("ss",),)},
    "ssh":        {"reads": ("/etc/ssh/sshd_config", "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys"),
                   "commands": (("sshd",), ("ssh-keygen",))},
    "web":        {"reads": ("/etc/nginx/**", "/etc/apache2/**", "/etc/letsencrypt/live/*/cert.pem"),
                   "commands": (("nginx",), ("openssl",))},
    "logs":       {"reads": ("<logs[].path>",), "commands": (("journalctl",),)},
    "indicators": {"reads": ("/etc/passwd", "/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/*", "/var/log/wtmp",
                             "/var/log/btmp", "<project_roots>/*/app/etc/env.php"),
                   "commands": (("atq",), ("crontab",), ("last",), ("lastb",), ("mysql",), ("mariadb",),
                                ("rpm", "-V"))},
    "lynis":      {"reads": ("<lynis tool directory>",), "commands": (("lynis",),)},
    "projects":   {"reads": ("<project_roots>/*/composer.json", "<project_roots>/*/composer.lock",
                             "<project_roots>/*/package-lock.json"), "commands": ()},
}


def parts(cfg: dict, root: bool) -> list:
    ctx = kit.Ctx(cfg=cfg, kind="audit", mode="dry-run", root=root, state="", legacy=legacy, now=0.0, deadline=0.0,
                  put=lambda name, data: None, share={})
    rows = []
    for group in kit.registry().values():
        for part in group.values():
            reason = ""
            if part.config and not kit.is_on(ctx, part.config):
                reason = "off in config.json"
            elif part.needs_root and not root:
                reason = "runs as root only"
            rows.append({"name": part.name, "group": part.group, "on": not reason, "reason": reason,
                         "reads": list(part.reads), "commands": [list(c) for c in part.commands]})
    return sorted(rows, key=lambda r: (r["group"], r["name"]))


def _detail(reads, commands) -> list:
    out = []
    if reads:
        out.append("  reads: " + ", ".join(reads))
    if commands:
        out.append("  runs: " + "; ".join(" ".join(c) for c in commands))
    return out


def main(args) -> int:
    try:
        cfg = legacy.load_config(args.config or legacy.DEFAULT_CONFIG, dry_run=True)
    except legacy.ProbeError as e:
        print(f"config error: {e}", file=sys.stderr, flush=True)
        cfg = {}
    rows = parts(cfg, kit.probe_mode(legacy) == "root")
    if getattr(args, "json", False):
        legacy_rows = {k: {"reads": list(v["reads"]), "commands": [list(c) for c in v["commands"]]}
                       for k, v in LEGACY_EXPLAIN.items()}
        print(json.dumps({"parts": rows, "legacy": legacy_rows}, indent=1), flush=True)
        return 0
    lines = []
    for r in rows:
        lines.append(f"{r['group']} {r['name']}: " + ("on" if r["on"] else f"off ({r['reason']})"))
        lines += _detail(r["reads"], r["commands"])
    lines.append("1.x collectors:")
    for name, v in LEGACY_EXPLAIN.items():
        lines.append(f"{name}: on")
        lines += _detail(v["reads"], v["commands"])
    print("\n".join(lines), flush=True)
    return 0
