"""Command line: python -m sentinel <command>."""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import hashlib
import json
import os
import sys
from pathlib import Path

from . import access, auth
from . import pwned
from .config import get_settings
from . import servers
from .db import audit, connect, counts


def _password(args) -> str:
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\n")
    pw = getpass.getpass("Password (min 12 chars): ")
    if pw != getpass.getpass("Again: "):
        sys.exit("passwords differ")
    return pw


def _warn_if_leaked(settings, password: str) -> None:
    """The CLI only warns (design 2026-11-30 §4.1): the operator may set a first password on purpose."""
    msg = pwned.refusal(settings, password)
    if msg:
        print(f"warning: {msg}", file=sys.stderr)


def _key_out(settings, slug: str, config: dict, to_stdout: bool) -> None:
    """add, add-shadow, use-probe and rotate make a probe config.json holding a new probe key (review R2-1).
    By default it goes to a new file of its own, mode 600 in a 700 directory under the data dir, and stdout gets
    only that file's path: the key never reaches a terminal, its scrollback or a log of the command's output
    (`docker compose exec -T` has no terminal, so checking for one proves nothing). `--stdout` prints the
    config itself, for a pipe the caller controls. Whoever installs the file deletes it afterwards; Sentinel
    deletes it after 24 h anyway (servers.prune_key_files)."""
    text = json.dumps(config, indent=2) + "\n"
    if to_stdout:
        sys.stdout.write(text)
        return
    folder = servers.key_dir(settings)
    folder.mkdir(mode=0o700, exist_ok=True)
    os.chmod(folder, 0o700)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = folder / f"{slug}-{stamp}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    print(path.resolve())
    print(f"the probe config.json for {slug}, with its new key, is in that file (mode 600): install it, then"
          " delete it (it is not shown here on purpose; --stdout prints it instead)", file=sys.stderr)


def _server(conn, settings, args) -> None:
    """`server ...`: add, add-shadow, use-probe and rotate write the probe config.json (with the new key) to a
    private file and print its path (`--stdout`: the config itself); errors go to stderr."""
    if args.action == "list":
        for s in servers.listing(conn):
            state = "enabled" if s["enabled"] else "disabled"
            print(f"{s['slug']:20} {s['variant']:5} {s['address'] or '-':15} {state:8} "
                  f"upload={s['last_upload_at'] or '-'} probe={s['probe_version'] or '-'}")
        return
    try:
        if args.action == "add":
            actions = [a.strip() for a in args.actions.split(",") if a.strip()]
            sid, token = servers.add(conn, args.slug, args.name, args.address, args.ssh_port, args.variant,
                                     args.roots, args.ban, actions, args.note)
            _key_out(settings, args.slug, servers.probe_config(settings, servers.get(conn, sid), token), args.stdout)
            return
        if args.action == "add-shadow":     # staging-on-probe A3: the probe next to the old collector
            sid, token = servers.add_shadow(conn, settings)
            _key_out(settings, servers.SHADOW_SLUG, servers.probe_config(settings, servers.get(conn, sid), token),
                     args.stdout)
            return
        server = servers.by_slug(conn, args.slug)
        if server is None:
            sys.exit(f"no such server: {args.slug}")
        if args.action == "collector":      # A8: deploy/sentinel-scan.sh asks who brings this server's data
            print(server["collector"])
            return
        if args.action == "use-probe":      # staging-on-probe A6: redwood-staging, collector <-> probe
            token = servers.use_probe(conn, settings, server["id"], back=args.back)
            if token is None:
                print(f"{args.slug} uses the old collector again; re-enable sentinel-audit.timer and"
                      " sentinel-audit.path on the host (runbook docs/runbooks/redwood-staging-probe.md).")
            else:
                _key_out(settings, args.slug, servers.probe_config(settings, servers.get(conn, server["id"]), token),
                         args.stdout)
            return
        if args.action == "rotate":
            token = servers.rotate(conn, server["id"])
            _key_out(settings, args.slug, servers.probe_config(settings, servers.get(conn, server["id"]), token),
                     args.stdout)
        else:
            servers.set_enabled(conn, server["id"], args.action == "enable")
            print(f"{args.slug} {args.action}d")
    except servers.ServerError as e:
        sys.exit(str(e))


def _probe_release(conn, settings, args) -> None:
    """`probe-release ...`: import probe/releases/ (signed, committed), list, yank, restore; errors go to stderr."""
    from . import probereleases as pr
    try:
        if args.action == "import":
            res = pr.import_releases(conn, settings)
            print(json.dumps({"probe_releases": res}))
            for name, why in res["refused"]:
                print(f"probe/releases/{name}: refused: {why}", file=sys.stderr)
            if res["refused"]:
                sys.exit(1)
        elif args.action == "bundle":     # staging-on-probe A10: the install tar on Sentinel's own host
            from . import probeupdates
            seq = probeupdates.latest_seq(conn)        # like GET /probe/install-<seq>.tar: newest, not yanked
            if seq is None:
                sys.exit("no probe release imported yet (or every one is yanked)")
            if sys.stdout.isatty():
                sys.exit("the bundle is a tar: redirect it to a file (> install.tar)")
            data = pr.install_tar(settings, seq)
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
            print(f"install bundle seq {seq}: {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}",
                  file=sys.stderr)
        elif args.action == "yank":
            if pr.yank(conn, args.seq, "cli", None):
                print(f"seq {args.seq} yanked (undo: probe-release restore {args.seq})")
            else:
                print(f"seq {args.seq} is already yanked: nothing changed")
        elif args.action == "restore":
            if pr.restore(conn, args.seq, "cli", None):
                print(f"seq {args.seq} restored: servers can be offered it again")
            else:
                print(f"seq {args.seq} is not yanked: nothing changed")
        else:
            for r in pr.listing(conn):
                state = f"yanked {r['yanked_at']}" if r["yanked_at"] else "active"
                print(f"{r['seq']:>5} {r['version']:10} released={r['released_at']} servers={r['servers_on']} "
                      f"{state}")
    except (pr.ReleaseError, OSError) as e:
        sys.exit(str(e))


def _member(conn, args) -> None:
    """`member <user> <slug> <role|none>`: prints the user's memberships after the change."""
    user = conn.execute("SELECT * FROM users WHERE username = ?", (args.username.strip().lower(),)).fetchone()
    if user is None:
        sys.exit(f"no such user: {args.username}")
    if auth.is_superadmin(user):
        sys.exit("the owner sees every server; he has no memberships")
    server = servers.by_slug(conn, args.slug)
    if server is None:
        sys.exit(f"no such server: {args.slug}")
    if args.role == "none":
        access.remove_member(conn, user["id"], server["id"])
        audit(conn, "cli", None, "member removed", f"{user['username']} on {args.slug}", server_id=server["id"])
    else:
        access.set_member(conn, user["id"], server["id"], args.role, "cli")
        audit(conn, "cli", None, "member set", f"{user['username']} on {args.slug}: {args.role}",
              server_id=server["id"])
    slugs = {s["id"]: s["slug"] for s in servers.listing(conn)}
    have = access.memberships(conn, user["id"])
    print("\n".join(f"{slugs.get(sid, sid)}: {role}" for sid, role in have.items()) or "no servers")


def parser() -> argparse.ArgumentParser:
    """The CLI (also parsed by tests/test_runbook.py: every command in the runbooks must exist)."""
    ap = argparse.ArgumentParser(prog="sentinel")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("import", help="import a collector run (default: the latest in the inbox)")
    p.add_argument("run_dir", nargs="?")
    p.add_argument("--force", action="store_true")
    sub.add_parser("enrich", help="refresh CISA KEV and EPSS data")
    p = sub.add_parser("feeds", help="refresh public exploit and end-of-life feeds (sync runs this daily)")
    p.add_argument("--force", action="store_true", help="download even if fetched in the last 20 h")
    p.add_argument("--offline", action="store_true", help="re-parse the kept raw files, no network")
    p = sub.add_parser("digest", help="mail new P1/P2 vulnerabilities")
    p.add_argument("--force", action="store_true", help="send even when nothing is new (test)")
    p = sub.add_parser("sync", help="import latest + feeds + enrich + digest (run after the collector)")
    p.add_argument("--no-mail", action="store_true")
    p.add_argument("--force", action="store_true", help="re-import runs already imported")
    p = sub.add_parser("adduser")
    p.add_argument("username")
    p.add_argument("--role", default="viewer", choices=auth.ROLES)
    p.add_argument("--password-stdin", action="store_true")
    p = sub.add_parser("member", help="set a user's role on one server (none = remove)")
    p.add_argument("username")
    p.add_argument("slug")
    p.add_argument("role", choices=access.ROLES + ("none",))
    p = sub.add_parser("passwd")
    p.add_argument("username")
    p.add_argument("--password-stdin", action="store_true")
    p = sub.add_parser("reset-2fa")
    p.add_argument("username")
    sub.add_parser("users")
    sub.add_parser("counts", help="row counts of the local server, one JSON line (migration check)")
    p = sub.add_parser("watch", help="one round: host audit -> events, CrowdSec alerts, event mail")
    p.add_argument("--no-mail", action="store_true")
    p = sub.add_parser("server", help="the servers registry: add, rotate, enable, disable, list, add-shadow, use-probe")
    ssub = p.add_subparsers(dest="action", required=True)
    to_file = (" (with the new key) into a private file under the data dir (data/probe-configs/, mode 600) and"
               " print that file's path")
    stdout_help = "print the config.json itself instead of a file path (it holds the probe key)"
    s = ssub.add_parser("add", help="register a remote server, write its probe config.json" + to_file)
    s.add_argument("--stdout", action="store_true", help=stdout_help)
    s.add_argument("slug")
    s.add_argument("--name", required=True)
    s.add_argument("--address", required=True)
    s.add_argument("--ssh-port", type=int, required=True)
    s.add_argument("--variant", default="full", choices=("full", "lite"))
    s.add_argument("--roots", nargs="+", default=[])
    s.add_argument("--ban", default="none", choices=servers.BAN_METHODS)
    s.add_argument("--actions", default="", help="comma separated, e.g. remove_key,ban_ip")
    s.add_argument("--note", default="")
    s = ssub.add_parser("rotate", help="a new probe key: write the probe config.json" + to_file)
    s.add_argument("--stdout", action="store_true", help=stdout_help)
    s.add_argument("slug")
    for action in ("enable", "disable"):
        ssub.add_parser(action).add_argument("slug")
    ssub.add_parser("list")
    ssub.add_parser("collector", help="print who brings the server's data: probe or collector (the old"
                    " root agent + Trivy collector)").add_argument("slug")
    s = ssub.add_parser("use-probe", help="redwood-staging: switch from the old collector to the probe and write"
                        " the new probe config.json" + to_file + "; or back with --back")
    s.add_argument("--stdout", action="store_true", help=stdout_help)
    s.add_argument("slug")
    s.add_argument("--back", action="store_true", help="rollback: the old collector again, the probe key cleared")
    s = ssub.add_parser("add-shadow", help="register rs-shadow (the shadow probe on redwood-staging, reads only)"
                        " and write its probe config.json" + to_file)
    s.add_argument("--stdout", action="store_true", help=stdout_help)
    p = sub.add_parser("parity", help="the old collector vs the probe on redwood-staging (shadow week report)")
    p.add_argument("--shadow", default=servers.SHADOW_SLUG)
    p = sub.add_parser("canary", help="check the 2.0 canary gates of one server")
    p.add_argument("slug")
    p.add_argument("--seq", type=int, required=True)
    p.add_argument("--hours", type=int, default=48)
    p = sub.add_parser("probe-release", help="signed probe releases: import probe/releases/, list, yank, restore")
    ssub = p.add_subparsers(dest="action", required=True)
    ssub.add_parser("import", help="import new signed releases from probe/releases/ (also at startup and sync)")
    ssub.add_parser("list")
    ssub.add_parser("yank", help="withdraw a release: no longer offered (servers on it keep it)").add_argument(
        "seq", type=int)
    ssub.add_parser("restore", help="undo a yank: the release can be offered again").add_argument("seq", type=int)
    ssub.add_parser("bundle", help="write the install bundle of the newest release that is not yanked (as GET"
                    " /probe/install-<seq>.tar) to stdout")
    p = sub.add_parser("serve", help="run the web app")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8090)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)

    settings = get_settings()
    conn = connect(settings.db_path)

    status = 0
    if args.cmd == "import":
        from .importer import import_run, latest_run_dir
        run_dir = Path(args.run_dir) if args.run_dir else latest_run_dir(settings.inbox)
        if run_dir is None:
            sys.exit(f"no collector run found in {settings.inbox}")
        print(json.dumps(import_run(conn, run_dir, force=args.force)))
    if args.cmd == "sync":
        from . import probereleases     # new signed releases from the deployed repo; never raises
        res = probereleases.import_safely(conn, settings)
        print(json.dumps({"probe_releases": res}))
        if n := servers.prune_key_files(conn, settings):      # also in every watch round; names only, never content
            print(json.dumps({"probe_key_files_deleted": n}))
        from .importer import import_run, latest_runs
        run_dirs = latest_runs(conn, settings.inbox)
        if not run_dirs:
            sys.exit(f"no collector run found in {settings.inbox}")
        for run_dir in run_dirs:
            try:     # one bad server run must not block the others
                print(json.dumps(import_run(conn, run_dir, force=args.force)))
            except Exception as e:
                print(f"{run_dir}: {type(e).__name__}: {e}", file=sys.stderr)
                status = 1
    if args.cmd in ("feeds", "sync"):
        from . import feeds     # exploit references + end of life; at most once a day, never raises
        force = args.cmd == "feeds" and args.force
        print(json.dumps({"feeds": feeds.refresh(conn, settings, force=force,
                                                 offline=args.cmd == "feeds" and args.offline)}))
        if not (args.cmd == "feeds" and args.offline):
            from . import dnsbl     # Spamhaus DQS lookups of our own addresses, daily; inactive without a key
            try:
                print(json.dumps({"dnsbl": dnsbl.run(conn, settings, force=force)}))
            except Exception as e:      # noqa: BLE001 - never the key: the message names the type only
                conn.rollback()
                print(f"dnsbl: {type(e).__name__}", file=sys.stderr)
    if args.cmd in ("enrich", "sync"):
        from .enrich import enrich
        res = enrich(conn)       # a failed step keeps the previous KEV/EPSS data and does not stop the sync
        print(json.dumps({"enriched": res}))
        for k, v in (res.items() if isinstance(res, dict) else ()):
            if isinstance(v, str):
                print(f"enrich {k}: {v}", file=sys.stderr)
    if args.cmd == "sync":
        from . import intelnews  # article bodies, nuclei proposals, IOC matches, AI extraction; never stops the sync
        try:
            print(json.dumps({"intelnews": intelnews.nightly(conn, settings)}))
        except Exception as e:      # noqa: BLE001
            conn.rollback()
            print(f"intelnews: {type(e).__name__}", file=sys.stderr)
    if args.cmd in ("feeds", "enrich", "sync"):
        from . import cshub, escalate   # what became more dangerous since the last update; never stops the sync
        try:
            cshub.refresh_attacks(conn)
            print(json.dumps({"escalations": escalate.run(conn)}))
        except Exception as e:
            conn.rollback()
            print(f"escalations: {type(e).__name__}: {e}", file=sys.stderr)
        from . import stats     # KEV/EPSS moved priorities: today's Fleet rows follow
        stats.backfill(conn)
        stats.write_all(conn)
    if args.cmd == "digest" or (args.cmd == "sync" and not args.no_mail):
        from .mailer import send_digest
        print(send_digest(conn, settings, force=args.cmd == "digest" and args.force))
    if args.cmd == "adduser":
        pw = _password(args)
        auth.create_user(conn, args.username, pw, args.role)
        print(f"user {args.username} created; 2FA is set up at first login")
        _warn_if_leaked(settings, pw)
    elif args.cmd == "member":
        _member(conn, args)
    elif args.cmd == "passwd":
        pw = _password(args)
        changed = auth.set_password(conn, args.username, pw)
        print("ok" if changed else "no such user")
        if changed:
            _warn_if_leaked(settings, pw)
    elif args.cmd == "reset-2fa":
        print("ok" if auth.reset_totp(conn, args.username) else "no such user")
    elif args.cmd == "counts":
        print(json.dumps(counts(conn)))
    elif args.cmd == "users":
        for u in conn.execute("SELECT username, role, totp_secret IS NOT NULL AS has2fa, last_login FROM users"):
            print(f"{u['username']:20} {u['role']:7} 2fa={'yes' if u['has2fa'] else 'no '} last={u['last_login']}")
    elif args.cmd == "server":
        _server(conn, settings, args)
    elif args.cmd == "probe-release":
        _probe_release(conn, settings, args)
    elif args.cmd == "parity":
        from . import parity
        print(parity.table(parity.compare(conn, settings, shadow=args.shadow)))
    elif args.cmd == "canary":
        from . import canary
        srv = servers.by_slug(conn, args.slug)
        if srv is None:
            print(f"unknown server: {args.slug}", file=sys.stderr)
            return 2
        r = canary.gates(conn, settings, srv, args.seq, hours=args.hours)
        print(canary.text(r))
        status = 0 if r["ok"] else 1
    elif args.cmd == "watch":
        from .threats import Lapi
        from .watch import run_once
        lapi = Lapi(settings) if settings.crowdsec_url and settings.crowdsec_password else None
        print(json.dumps(run_once(settings, lapi, mail=not args.no_mail)))
    elif args.cmd == "serve":
        import uvicorn
        from .web import create_app
        import logging
        from .watch import start
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
        logging.getLogger("httpx").setLevel(logging.WARNING)   # one LAPI poll a minute is noise
        start(settings)
        from . import ai
        ai.start(settings)
        # proxy_headers off: uvicorn would take the client-written first X-Forwarded-For value as the peer.
        # The real client comes from sentinel/clientip.py (X-Real-IP, only from SENTINEL_TRUSTED_PROXIES).
        # timeout_graceful_shutdown: a /live stream lasts up to 10 minutes; on SIGTERM cut it after 3 s (the browser
        # reconnects) instead of waiting until Docker's SIGKILL.
        uvicorn.run(create_app(settings), host=args.host, port=args.port, proxy_headers=False,
                    timeout_graceful_shutdown=3)
    return status


if __name__ == "__main__":
    sys.exit(main())
