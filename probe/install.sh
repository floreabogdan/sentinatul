#!/bin/sh
# Sentinel probe installer (POSIX sh). Run as root on the monitored server, from the directory that
# holds a signed release (manifest.json, manifest.sig, sentinel-probe.py from probe/releases/<seq>/),
# sentinel-probe-updater.py, release-key.json, the eight systemd units (here or in systemd/) and, on a
# first install, the config.json from Sentinel's install screen (https://<sentinel>/probe/install-<seq>.tar).
#
#   sh install.sh --python PATH [--systemd-old] [--replace-config] [--collect-now] [--new-key] [--token-stdin]
#   sh install.sh --uninstall [--force]
#   sh install.sh --user --python PATH [--collect-now] [--new-key] [--token-stdin]
#   sh install.sh --uninstall --user
#
#   --python PATH      Python 3.9+ that runs the probe (linked as /opt/sentinel-probe/python3)
#   --systemd-old      systemd < 231 (birch, 229): MemoryLimit= and SSL_CERT_FILE drop-ins
#   --replace-config   replace an existing /opt/sentinel-probe/config.json (token rotation);
#                      without it an installed config is never overwritten
#   --collect-now      run the first inventory (and upload it) through sentinel-probe-inventory.service
#   --new-key          accept a release-key.json other than the installed one (a new trust anchor)
#   --token-stdin      the probe key (when config.json has "token": "") is the first line of stdin;
#                      without it the key is asked for on the terminal, never shown
#   --uninstall        stop the timers, remove the ban rules, the nginx include, the units and
#                      /opt/sentinel-probe; --force goes on when the ban rules cannot be removed
#                      (a copy of this script stays in /opt/sentinel-probe/install.sh for this)
#   --user             a plain user without root (no systemd): installs into ~/.sentinel-probe (0700), the
#                      config owned by this user (0600), and two crontab lines marked "# sentinel-probe"
#                      (collect at minute 17, poll + update check every 5 minutes); other crontab lines are kept.
#                      The probe then never acts (no actions, no ban, updates only when offered by hand).
#                      With --uninstall: removes only the marked crontab lines and ~/.sentinel-probe
#
# Safe to run again. The timers and the updater's .path unit are never switched on here: see README.md.
# The release key and the updater are written only here: an update never replaces them.
set -eu

DEST=/opt/sentinel-probe
UNITDIR=/etc/systemd/system
SERVICES="sentinel-probe.service sentinel-probe-inventory.service sentinel-probe-poll.service sentinel-probe-update.service sentinel-probe-logs.service"
TIMERS="sentinel-probe.timer sentinel-probe-poll.timer sentinel-probe-update.timer sentinel-probe-logs.timer"
PATHS="sentinel-probe-update.path"
RELEASE_FILES="manifest.json manifest.sig sentinel-probe.py sentinel-probe-updater.py release-key.json"
# Sentinel's own address, added to protected_ips so a probe never bans it. Empty by default: the config from
# Sentinel's install screen already lists it when SENTINEL_PROTECTED_IPS is set there. To add it here instead:
# sudo SENTINEL_IP=<address> sh install.sh ...
SENTINEL_IP="${SENTINEL_IP:-}"
CA_FILE=/etc/ssl/certs/ca-certificates.crt
NGINX_INCLUDE=/etc/nginx/conf.d/sentinel-deny.conf
CHAIN=SENTINEL-BAN

say() { printf 'sentinel-probe install: %s\n' "$*"; }
warn() { printf 'sentinel-probe install: WARNING: %s\n' "$*" >&2; }
die() { printf 'sentinel-probe install: ERROR: %s\n' "$*" >&2; exit 1; }
usage() { sed -n '7,27p' "$0" | sed 's/^# \{0,1\}//'; }

PYTHON=
OLD=0
REPLACE_CONFIG=0
COLLECT=0
UNINSTALL=0
FORCE=0
NEW_KEY=0
TOKEN_STDIN=0
TOKEN=
USER_INSTALL=0
CRON_TAG='# sentinel-probe'
while [ $# -gt 0 ]; do
    case $1 in
        --python) [ $# -ge 2 ] || die "--python needs a path"; PYTHON=$2; shift 2 ;;
        --python=*) PYTHON=${1#--python=}; shift ;;
        --systemd-old) OLD=1; shift ;;
        --replace-config) REPLACE_CONFIG=1; shift ;;
        --collect-now) COLLECT=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --force) FORCE=1; shift ;;
        --new-key) NEW_KEY=1; shift ;;
        --token-stdin) TOKEN_STDIN=1; shift ;;
        --user) USER_INSTALL=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
done

if [ "$USER_INSTALL" -eq 1 ]; then
    [ "$(id -u)" -ne 0 ] || die "--user is for a plain user: run it as that user (as root, run it without --user)"
    case ${HOME:-} in /?*) ;; *) die "--user needs HOME (an absolute path)" ;; esac
    DEST=${HOME%/}/.sentinel-probe
    # the path goes into crontab lines: nothing a shell or cron would read as special (% ends a cron command)
    case $DEST in *[!A-Za-z0-9/._-]*) die "--user: $DEST holds characters a crontab line cannot carry" ;; esac
    OWNER=
    RELDIR_MODE=0700
else
    [ "$(id -u)" -eq 0 ] || die "run as root"
    OWNER="-o root -g root"
    RELDIR_MODE=0755
fi
SRC=$(cd "$(dirname "$0")" && pwd)
SELF=$SRC/$(basename "$0")
# --uninstall from the installed copy: it removes /opt/sentinel-probe, so run from a copy outside it
if [ "$UNINSTALL" -eq 1 ] && [ "$SRC" = "$DEST" ] && [ -z "${SENTINEL_PROBE_UNINSTALL_COPY:-}" ]; then
    COPY=$(mktemp)
    cp "$SELF" "$COPY"
    if [ "$FORCE" -eq 1 ]; then set -- --uninstall --force; else set -- --uninstall; fi
    [ "$USER_INSTALL" -eq 0 ] || set -- "$@" --user
    SENTINEL_PROBE_UNINSTALL_COPY=$COPY
    export SENTINEL_PROBE_UNINSTALL_COPY
    exec sh "$COPY" "$@"
fi
if [ -n "${SENTINEL_PROBE_UNINSTALL_COPY:-}" ] && [ "$SELF" = "$SENTINEL_PROBE_UNINSTALL_COPY" ]; then
    trap 'rm -f "$SELF"' EXIT      # the temporary copy goes away however the uninstall ends
fi

ban_left() {
    # the ban rules could not be removed: say loudly how to do it by hand
    warn "$1"
    cat >&2 <<EOF
################################################################################
  The probe's ban rules may still be active. Remove them by hand:
  birch (firewall):
    for t in iptables ip6tables; do
      \$t -D INPUT -j $CHAIN; \$t -D DOCKER-USER -j $CHAIN   # repeat until "Bad rule"
      \$t -F $CHAIN; \$t -X $CHAIN
    done
  meridian (nginx):
    rm -f $NGINX_INCLUDE && nginx -t && nginx -s reload
################################################################################
EOF
    if [ "$FORCE" -eq 1 ]; then
        warn "--force: going on with the uninstall"
    else
        die "nothing removed; fix it and run --uninstall again, or add --force"
    fi
}

uninstall() {
    say "uninstalling"
    for t in $TIMERS $PATHS; do
        if [ -f "$UNITDIR/$t" ]; then
            systemctl disable --now "$t" || warn "systemctl disable --now $t failed"
        fi
    done
    for s in $SERVICES; do
        if [ -f "$UNITDIR/$s" ]; then
            systemctl stop "$s" || warn "systemctl stop $s failed"
        fi
    done
    # the 1.2 layout runs current/sentinel-probe.py; a 1.1 install still has the flat file
    PROBE=$DEST/current/sentinel-probe.py
    [ -f "$PROBE" ] || PROBE=$DEST/sentinel-probe.py
    if [ ! -d "$DEST" ]; then
        say "$DEST is not there: no probe, no ban rules to remove"
    elif [ -f "$PROBE" ] && [ -x "$DEST/python3" ] && [ -f "$DEST/config.json" ]; then
        # local only (iptables, nginx deny file): no network, so no SSL_CERT_FILE needed
        if "$DEST/python3" "$PROBE" uninstall-ban; then
            say "ban rules removed (uninstall-ban)"
        else
            ban_left "uninstall-ban failed"
        fi
    else
        ban_left "$DEST is incomplete (probe, python3 or config.json missing): uninstall-ban cannot run"
    fi
    if [ -f "$NGINX_INCLUDE" ] && grep -q "$DEST/" "$NGINX_INCLUDE"; then
        keep=$(mktemp)
        cp -p "$NGINX_INCLUDE" "$keep"
        rm -f "$NGINX_INCLUDE"
        if nginx -t && nginx -s reload; then
            rm -f "$keep"
            say "removed $NGINX_INCLUDE, nginx reloaded"
        else
            mv "$keep" "$NGINX_INCLUDE"
            die "nginx -t or reload failed without $NGINX_INCLUDE: put back, nothing else removed"
        fi
    fi
    for u in $SERVICES $TIMERS $PATHS; do
        rm -f "$UNITDIR/$u"
        rm -rf "${UNITDIR:?}/$u.d"
        rm -f "/var/lib/systemd/timers/stamp-$u"
    done
    say "removed the units from $UNITDIR"
    rm -rf "${DEST:?}"
    say "removed $DEST"
    systemctl daemon-reload
    systemctl reset-failed $SERVICES 2>/dev/null || true    # fails when none is in failed state
    # a decommissioned probe whose `systemctl disable` failed masked its timers in /run until the next boot
    systemctl unmask --runtime $TIMERS $PATHS 2>/dev/null || true
    say "done"
}

# ---- plain-user mode: crontab instead of systemd ----
current_crontab() {
    # this user's crontab into $1 (empty when there is none); any other failure stops here: a crontab that could
    # not be read is never overwritten
    cron_err=$(mktemp)
    if LC_ALL=C LANG=C crontab -l >"$1" 2>"$cron_err"; then     # C: the "no crontab" text below is English
        rm -f "$cron_err"
        return 0
    fi
    if grep -qi 'no crontab' "$cron_err"; then
        rm -f "$cron_err"
        : >"$1"
        return 0
    fi
    cat "$cron_err" >&2
    rm -f "$cron_err"
    die "crontab -l failed: the crontab is not changed"
}

without_ours() {
    # every line of $1 except the probe's own (ending in the marker) into $2, in the same order
    if grep -v -e " $CRON_TAG\$" "$1" >"$2"; then :; else
        [ $? -eq 1 ] || die "grep failed on the crontab: nothing changed"
    fi
}

user_uninstall() {
    say "uninstalling the plain-user probe ($DEST)"
    cur=$(mktemp)
    new=$(mktemp)
    current_crontab "$cur"
    without_ours "$cur" "$new"
    if cmp -s "$cur" "$new"; then
        say "no crontab line marked '$CRON_TAG'"
    else
        crontab - <"$new" || die "crontab - failed: the crontab is not changed"
        say "removed the crontab lines marked '$CRON_TAG' (the other lines are kept)"
    fi
    rm -f "$cur" "$new"
    rm -rf "${DEST:?}"
    say "removed $DEST"
    say "done"
}

if [ "$UNINSTALL" -eq 1 ]; then
    if [ "$USER_INSTALL" -eq 1 ]; then user_uninstall; else uninstall; fi
    exit 0
fi

# ---- checks first: nothing is changed until all of them pass ----
[ -n "$PYTHON" ] || { usage >&2; die "--python PATH is required"; }
case $PYTHON in /*) ;; *) die "--python needs an absolute path: $PYTHON" ;; esac
[ -x "$PYTHON" ] || die "$PYTHON is not an executable"
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
    || die "$PYTHON is older than Python 3.9"
for f in $RELEASE_FILES; do
    [ -f "$SRC/$f" ] || die "$f missing in $SRC (copy probe/releases/<seq>/*, probe/sentinel-probe-updater.py and probe/release-key.json)"
done
if [ "$USER_INSTALL" -eq 1 ]; then
    command -v crontab >/dev/null 2>&1 || die "crontab not found: --user runs the probe from cron"
    grep -q '^def user_mode_overrides' "$SRC/sentinel-probe.py" 2>/dev/null \
        || die "this release has no plain-user mode (it needs probe 1.4.0 or newer)"
    grep -q 'self.root / "layout"' "$SRC/sentinel-probe-updater.py" 2>/dev/null \
        || die "$SRC/sentinel-probe-updater.py has no plain-user mode (take it from probe 1.4.0 or newer)"
    command -v timeout >/dev/null 2>&1 || die "timeout (coreutils) not found: the crontab lines need it"
    CRON_CHECK=$(mktemp)
    current_crontab "$CRON_CHECK"                # an unreadable crontab stops here, before anything is copied
    rm -f "$CRON_CHECK"
else
    if [ -f "$SRC/sentinel-probe.service" ]; then UNITSRC=$SRC; else UNITSRC=$SRC/systemd; fi
    for u in $SERVICES $TIMERS $PATHS; do
        [ -f "$UNITSRC/$u" ] || die "$u missing in $UNITSRC"
    done
fi
# the release must be signed by the key shipped with it, and that key must be the installed one
VERIFIED=$("$PYTHON" "$SRC/sentinel-probe-updater.py" --base "$SRC" verify "$SRC" --key "$SRC/release-key.json") \
    || die "release not verified: $VERIFIED"
set -- $VERIFIED
[ $# -eq 4 ] && [ "$1" = ok ] && [ "$3" = seq ] || die "unexpected answer from verify: $VERIFIED"
VERSION=$2
SEQ=$4
case $SEQ in ''|*[!0-9]*) die "bad seq from verify: $SEQ" ;; esac
say "release $VERSION (seq $SEQ) verified with $SRC/release-key.json"
FINGERPRINT=$("$PYTHON" -c 'import json, sys; k = json.load(open(sys.argv[1]))["id"]; print(" ".join(k[i:i + 4] for i in range(0, len(k), 4)))' "$SRC/release-key.json") \
    || die "cannot read the key id of $SRC/release-key.json"
say "Signing key fingerprint: $FINGERPRINT (the same as on Sentinel's install screen)"
if [ -f "$DEST/release-key.json" ] && ! cmp -s "$SRC/release-key.json" "$DEST/release-key.json"; then
    [ "$NEW_KEY" -eq 1 ] || die "release key differs from the installed one; pass --new-key to change the trust anchor"
    warn "--new-key: the installed release key is replaced"
fi
if [ -f "$DEST/state/release-seq" ]; then
    OLD_SEQ=$(head -c 16 "$DEST/state/release-seq" | tr -cd '0-9')
    if [ -n "$OLD_SEQ" ] && [ "$OLD_SEQ" -gt "$SEQ" ]; then
        die "installed release $OLD_SEQ is newer than $SEQ"
    fi
fi
# a probe decommissioned from Sentinel (probe 1.3): its config has no key and the old identity, its timers may
# be masked until the next boot and every subcommand is a no-op while DECOMMISSIONED.txt is there. Installing
# again takes the new config.json from Sentinel, removes the marker and unmasks the timers.
DECOMMISSIONED=0
if [ -f "$DEST/DECOMMISSIONED.txt" ]; then
    DECOMMISSIONED=1
    if [ "$REPLACE_CONFIG" -eq 0 ]; then
        { [ "$SRC" != "$DEST" ] && [ -f "$SRC/config.json" ]; } || die "$DEST was decommissioned" \
            "($DEST/DECOMMISSIONED.txt): the new config.json from Sentinel (Servers -> Add) must be next to install.sh"
        REPLACE_CONFIG=1
        warn "$DEST was decommissioned: its config.json is replaced by $SRC/config.json"
    fi
fi
NEW_CONFIG=0
if [ -f "$DEST/config.json" ] && [ "$REPLACE_CONFIG" -eq 0 ]; then
    CONFIG_FROM=$DEST/config.json
elif [ -f "$SRC/config.json" ]; then
    NEW_CONFIG=1
    CONFIG_FROM=$SRC/config.json
elif [ "$REPLACE_CONFIG" -eq 1 ]; then
    die "--replace-config given but $SRC/config.json is missing"
else
    die "config.json missing in $SRC (generate it in Sentinel: python -m sentinel server add|rotate)"
fi
if [ "$OLD" -eq 1 ] && [ ! -f "$CA_FILE" ]; then
    die "$CA_FILE missing (needed with --systemd-old for SSL_CERT_FILE)"
fi

# the config as it will be installed: a root 0600 copy, Sentinel's own address always protected
# (the probe also enforces it), loaded the way the probe loads it (root-owned, 0600, required keys; with --user
# the copy is this user's and the probe checks the owner itself at every run)
CONFIG_TMP=$(mktemp)
trap 'rm -f "$CONFIG_TMP"' EXIT
chmod 0600 "$CONFIG_TMP"
cat "$CONFIG_FROM" > "$CONFIG_TMP"
CHECK_USER=""
[ "$USER_INSTALL" -eq 1 ] && CHECK_USER="--user"
if "$PYTHON" "$SRC/sentinel-probe.py" version --json 2>/dev/null \
        | "$PYTHON" -c 'import json, sys; json.loads(sys.stdin.read())' >/dev/null 2>&1; then
    # probe 2.0 (a zipapp): the payload checks its own config; nothing is imported here
    "$PYTHON" "$SRC/sentinel-probe.py" --config "$CONFIG_TMP" check-config $CHECK_USER \
        || die "invalid config $CONFIG_FROM: nothing changed"
    "$PYTHON" - "$CONFIG_TMP" "$SENTINEL_IP" <<'PY' || die "invalid config $CONFIG_FROM: nothing changed"
import json, sys
path, ip = sys.argv[1:3]
with open(path) as f:
    cfg = json.load(f)
ips = cfg.get("protected_ips") or []
if ip and ip not in ips:
    cfg["protected_ips"] = list(ips) + [ip]
    with open(path, "w") as f:
        json.dump(cfg, f, indent=1)
        f.write("\n")
    print(f"sentinel-probe install: added {ip} (Sentinel) to protected_ips")
print(f"sentinel-probe install: config ok: server {cfg['server']}, url {cfg['url']}")
PY
    "$PYTHON" "$SRC/sentinel-probe.py" --config "$CONFIG_TMP" check-config $CHECK_USER >/dev/null \
        || die "invalid config $CONFIG_FROM: nothing changed"
    echo "sentinel-probe install: config checked by sentinel-probe.py check-config"
else
    "$PYTHON" - "$CONFIG_TMP" "$SENTINEL_IP" "$SRC/sentinel-probe.py" "$USER_INSTALL" <<'PY' || die "invalid config $CONFIG_FROM: nothing changed"
import importlib.util, json, sys
path, ip, probe, user = sys.argv[1:5]
spec = importlib.util.spec_from_file_location("sentinel_probe", probe)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
try:
    mod.load_config(path, dry_run=user == "1")
except mod.ProbeError as e:
    sys.exit(f"sentinel-probe install: ERROR: {e}")
with open(path) as f:
    cfg = json.load(f)
ips = cfg.get("protected_ips") or []
if ip and ip not in ips:
    cfg["protected_ips"] = list(ips) + [ip]
    with open(path, "w") as f:
        json.dump(cfg, f, indent=1)
        f.write("\n")
    print(f"sentinel-probe install: added {ip} (Sentinel) to protected_ips")
cfg = mod.load_config(path, dry_run=user == "1")
print(f"sentinel-probe install: config ok: server {cfg['server']}, url {cfg['url']}")
PY
fi

# A config without the key (Sentinel's install screen shows it apart, once): ask for it on the terminal with
# echo off, or take the first line of stdin (--token-stdin). It goes from the shell to python on a pipe (printf
# is a shell builtin: never on a command line) into the root 0600 copy; it is never printed.
SET_TOKEN='
import json, re, sys
token = sys.stdin.readline().strip()
if not re.match(r"^sp_[A-Za-z0-9_-]{20,128}$", token):
    sys.exit("sentinel-probe install: ERROR: this is not a probe key (sp_ followed by 20-128 letters, digits, _ or -): nothing changed")
path = sys.argv[1]
with open(path) as f:
    cfg = json.load(f)
cfg["token"] = token
with open(path, "w") as f:
    json.dump(cfg, f, indent=1)
    f.write("\n")
'
if "$PYTHON" -c 'import json, sys; sys.exit(0 if json.load(open(sys.argv[1])).get("token") else 1)' "$CONFIG_TMP"; then
    [ "$TOKEN_STDIN" -eq 0 ] || warn "config.json has a key already: --token-stdin ignored"
else
    if [ "$TOKEN_STDIN" -eq 1 ]; then
        IFS= read -r TOKEN || [ -n "$TOKEN" ] || die "--token-stdin: no key on stdin: nothing changed"
    else
        [ -t 0 ] || die "config.json has no key and stdin is not a terminal: pass the key with --token-stdin, read without echo first (bash: IFS= read -rs K; printf '%s\\n' \"\$K\" | sudo sh install.sh ... --token-stdin), never with echo or on a command line"
        STTY_SAVED=$(stty -g) || die "stty -g failed"
        # the terminal gets its echo back however this ends (error, Ctrl-C)
        trap 'stty "$STTY_SAVED" 2>/dev/null; rm -f "$CONFIG_TMP"' EXIT
        trap 'exit 130' INT TERM HUP
        stty -echo
        printf 'Probe key (not shown): ' >&2
        IFS= read -r TOKEN || TOKEN=
        stty "$STTY_SAVED"
        trap 'rm -f "$CONFIG_TMP"' EXIT
        trap - INT TERM HUP
        printf '\n' >&2
    fi
    printf '%s\n' "$TOKEN" | "$PYTHON" -c "$SET_TOKEN" "$CONFIG_TMP" || die "the key was not saved: nothing changed"
    TOKEN=
    say "probe key written into the config (not shown)"
fi

# ---- install ----
install -d $OWNER -m 0700 "$DEST" "$DEST/state"
chmod 0700 "$DEST" "$DEST/state"                 # install -d keeps an existing directory's mode
install -d $OWNER -m $RELDIR_MODE "$DEST/releases"
say "directories $DEST and $DEST/state (${OWNER:+root, }0700), $DEST/releases"
if command -v flock >/dev/null 2>&1; then
    # the updater holds this lock while it works: wait for it to finish
    exec 9>"$DEST/state/update.lock"
    flock -w 900 9 || die "the updater holds $DEST/state/update.lock: try again later"
fi
install $OWNER -m 0644 "$SRC/release-key.json" "$DEST/release-key.json.new"
mv -f "$DEST/release-key.json.new" "$DEST/release-key.json"
say "release key $DEST/release-key.json (the only key the probe and the updater trust)"
install $OWNER -m 0755 "$SRC/sentinel-probe-updater.py" "$DEST/sentinel-probe-updater.py.new"
mv -f "$DEST/sentinel-probe-updater.py.new" "$DEST/sentinel-probe-updater.py"
say "updater $DEST/sentinel-probe-updater.py"
rm -rf "${DEST:?}/releases/$SEQ.new"
install -d $OWNER -m $RELDIR_MODE "$DEST/releases/$SEQ.new"
install $OWNER -m 0755 "$SRC/sentinel-probe.py" "$DEST/releases/$SEQ.new/sentinel-probe.py"
rm -rf "${DEST:?}/releases/$SEQ"
mv "$DEST/releases/$SEQ.new" "$DEST/releases/$SEQ"
ln -sfn "releases/$SEQ" "$DEST/current.new"
mv -T "$DEST/current.new" "$DEST/current"
rm -f "$DEST/state/release-seq.new"             # never write through a planted link
printf '%s\n' "$SEQ" > "$DEST/state/release-seq.new"
chmod 0644 "$DEST/state/release-seq.new"
mv -f "$DEST/state/release-seq.new" "$DEST/state/release-seq"
# a manual install ends any update on probation and drops what was handed over
rm -f "$DEST/state/pending.json" "$DEST/state/update/ready" "$DEST/state/update"/ok-* \
    "$DEST/state/update/backoff.json" "$DEST/state/update/timeouts.json"
rm -rf "$DEST/state/update"/cand-*
# failed seqs at or below the one installed by hand can never be offered again: forget them (without awk, or
# when it fails, the old list stays as it is: forgetting nothing is the safe side)
if [ -f "$DEST/state/bad-seq" ] && [ ! -L "$DEST/state/bad-seq" ] && command -v awk >/dev/null 2>&1; then
    rm -f "$DEST/state/bad-seq.new"
    if awk -v s="$SEQ" '/^[0-9]+$/ && $1 + 0 > s + 0' "$DEST/state/bad-seq" > "$DEST/state/bad-seq.new"; then
        chmod 0600 "$DEST/state/bad-seq.new"
        mv -f "$DEST/state/bad-seq.new" "$DEST/state/bad-seq"
    else
        rm -f "$DEST/state/bad-seq.new"
    fi
fi
say "probe $DEST/releases/$SEQ/sentinel-probe.py, $DEST/current -> releases/$SEQ" \
    "(sha256 $(sha256sum "$DEST/current/sentinel-probe.py" | cut -d' ' -f1))"
if [ -f "$DEST/sentinel-probe.py" ]; then
    rm -f "$DEST/sentinel-probe.py"
    say "removed the 1.1 layout file $DEST/sentinel-probe.py"
fi
install $OWNER -m 0600 "$CONFIG_TMP" "$DEST/config.json.new"
mv -f "$DEST/config.json.new" "$DEST/config.json"
if [ "$NEW_CONFIG" -eq 1 ]; then
    say "config $DEST/config.json (root, 0600)"
    # a new config from Sentinel is a new start: a pause asked under the old one would keep --collect-now and
    # the hourly run from uploading until the next poll (review R2-2); Sentinel sends it again if still wanted
    if [ -f "$DEST/state/paused" ] || [ -L "$DEST/state/paused" ]; then
        rm -f "$DEST/state/paused"
        say "removed $DEST/state/paused (a pause from before the new config; Sentinel repeats it if still asked)"
    fi
    # the token lives only in the installed config
    rm -f "$SRC/config.json"
    say "removed $SRC/config.json (the token copy)"
else
    say "config $DEST/config.json kept (use --replace-config to replace it)"
fi
ln -sfn "$PYTHON" "$DEST/python3"
say "python $DEST/python3 -> $PYTHON"
if [ "$SRC" != "$DEST" ]; then
    install $OWNER -m 0700 "$SELF" "$DEST/install.sh.new"
    mv -f "$DEST/install.sh.new" "$DEST/install.sh"
    say "this script copied to $DEST/install.sh (for: sh $DEST/install.sh --uninstall${OWNER:- --user})"
fi

if [ "$USER_INSTALL" -eq 1 ]; then
    # the probe runs in user mode only with --base pointing at a directory whose `layout` file says so
    rm -f "$DEST/layout.new"
    printf 'user\n' > "$DEST/layout.new"
    chmod 0600 "$DEST/layout.new"
    mv -f "$DEST/layout.new" "$DEST/layout"
    if [ "$DECOMMISSIONED" -eq 1 ]; then
        rm -f "$DEST/DECOMMISSIONED.txt"
        say "decommissioned before: $DEST/DECOMMISSIONED.txt removed"
    fi
    NICE="nice -n 19"
    if command -v ionice >/dev/null 2>&1; then NICE="$NICE ionice -c3"; else warn "ionice not found: the crontab lines use only nice -n 19"; fi
    RUN="$DEST/python3 $DEST/current/sentinel-probe.py --base $DEST"
    LINE_COLLECT="17 * * * * $NICE timeout 1800 $RUN collect $CRON_TAG"
    LINE_TICK="*/5 * * * * $NICE timeout 600 $RUN poll; $NICE timeout 900 $DEST/python3 $DEST/sentinel-probe-updater.py --base $DEST tick $CRON_TAG"
    cur=$(mktemp)
    new=$(mktemp)
    current_crontab "$cur"
    without_ours "$cur" "$new"
    printf '%s\n%s\n' "$LINE_COLLECT" "$LINE_TICK" >>"$new"
    crontab - <"$new" || { rm -f "$cur" "$new"; die "crontab - failed: the probe is installed but does not run"; }
    rm -f "$cur" "$new"
    say "crontab: two lines marked '$CRON_TAG' (collect at minute 17, poll + update check every 5 minutes)"
    if [ "$COLLECT" -eq 1 ]; then
        say "first inventory (may take several minutes)"
        rm -f "$DEST/state/last-inventory"
        if $NICE "$DEST/python3" "$DEST/current/sentinel-probe.py" --base "$DEST" collect --kind inventory \
                && [ -f "$DEST/state/last-inventory" ]; then
            say "first inventory uploaded"
        else
            die "the probe is installed but the first inventory did NOT reach Sentinel: run" \
                "$RUN collect --kind inventory"
        fi
    else
        say "next: a dry run, check the bundle:"
        say "  $RUN collect --dry-run --out \$HOME/sentinel-bundle"
    fi
    say "installed $VERSION (seq $SEQ) for user $(id -un) in $DEST; it runs from cron"
    exit 0
fi

for u in $SERVICES $TIMERS $PATHS; do
    install -o root -g root -m 0644 "$UNITSRC/$u" "$UNITDIR/$u"
done
say "units $SERVICES $TIMERS $PATHS in $UNITDIR"
for s in $SERVICES; do
    if [ "$OLD" -eq 1 ]; then
        install -d -o root -g root -m 0755 "$UNITDIR/$s.d"
        printf '[Service]\nMemoryLimit=256M\n' > "$UNITDIR/$s.d/memory.conf"
        printf '[Service]\nEnvironment=SSL_CERT_FILE=%s\n' "$CA_FILE" > "$UNITDIR/$s.d/ssl.conf"
        chmod 0644 "$UNITDIR/$s.d/memory.conf" "$UNITDIR/$s.d/ssl.conf"
        say "drop-ins $UNITDIR/$s.d/memory.conf (MemoryLimit=256M), ssl.conf (SSL_CERT_FILE)"
    else
        # a server moved off --systemd-old: drop what an earlier run put there
        rm -f "$UNITDIR/$s.d/memory.conf" "$UNITDIR/$s.d/ssl.conf"
        rmdir "$UNITDIR/$s.d" 2>/dev/null || true
    fi
done
if [ "$DECOMMISSIONED" -eq 1 ]; then
    systemctl unmask --runtime $TIMERS $PATHS 2>/dev/null || true
    rm -f "$DEST/DECOMMISSIONED.txt"
    say "decommissioned before: $DEST/DECOMMISSIONED.txt removed, the timers unmasked (systemctl unmask --runtime)"
fi
systemctl daemon-reload
say "systemctl daemon-reload"

DRY="$DEST/python3 $DEST/current/sentinel-probe.py --config $DEST/config.json collect --dry-run --out /tmp/sentinel-bundle"
if [ "$COLLECT" -eq 1 ]; then
    # inside the unit: the same CPU/memory/IO limits and sandbox as the hourly run
    # the probe touches state/last-inventory only when Sentinel took the inventory (HTTP 200): a unit that
    # exits 0 without uploading (paused, decommissioned, ...) is a failure here, not "uploaded"
    say "first inventory: systemctl start sentinel-probe-inventory.service (may take several minutes)"
    rm -f "$DEST/state/last-inventory"
    if systemctl start sentinel-probe-inventory.service && [ -f "$DEST/state/last-inventory" ]; then
        say "first inventory uploaded"
    else
        die "the probe is installed but the first inventory did NOT reach Sentinel:" \
            "journalctl -u sentinel-probe-inventory.service -n 50, then systemctl start sentinel-probe-inventory.service"
    fi
else
    say "next: a dry run, check the bundle, then the first inventory inside its limits:"
    say "  $DRY"
    say "  systemctl start sentinel-probe-inventory.service"
    say "  journalctl -u sentinel-probe-inventory.service -n 50"
fi
say "installed $VERSION (seq $SEQ); the timers and the update .path are NOT switched on: see README.md"
