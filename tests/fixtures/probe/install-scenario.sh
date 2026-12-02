#!/bin/sh
# Runs inside a throwaway python:3.9-slim container as root (tests/test_probe.py::test_installer_in_container).
# systemctl and nginx are stubs that log to /tmp/calls; the probe itself is stubbed by /fakepy.
# Failure switches: /tmp/fail-nginx-t (nginx -t exits 1), /tmp/fail-probe (the probe exits 1).
# /rel holds releases signed with a throwaway key by the test: good (seq 5), next (seq 6), lower (seq 4),
# tampered (seq 5, payload changed), otherkey (seq 6, another key and its release-key.json).
set -eu
fail() { echo "FAIL: $*"; echo "--- calls:"; cat /tmp/calls 2>/dev/null || true; exit 1; }
mode() { stat -c '%a %U:%G' "$1"; }
calls() { cat /tmp/calls 2>/dev/null || true; }

mkdir -p /stub
# the inventory unit "uploads" (the probe touches state/last-inventory on HTTP 200) unless /tmp/no-upload exists
cat > /stub/systemctl <<'EOF'
#!/bin/sh
echo "systemctl $*" >> /tmp/calls
if [ "$*" = "start sentinel-probe-inventory.service" ] && [ ! -e /tmp/no-upload ]; then
  touch /opt/sentinel-probe/state/last-inventory
fi
exit 0
EOF
cat > /stub/nginx <<'EOF'
#!/bin/sh
echo "nginx $*" >> /tmp/calls
[ "$*" = "-t" ] && [ -e /tmp/fail-nginx-t ] && exit 1
exit 0
EOF
cat > /fakepy <<'EOF'
#!/bin/sh
case "${1:-}" in
  */sentinel-probe.py)
    # the 2.0 zipapp checks its own config at install time: version and check-config run for real
    case " $* " in *" version --json "*|*" check-config "*) exec /usr/local/bin/python3 "$@" ;; esac
    echo "probe $* SSL_CERT_FILE=${SSL_CERT_FILE:-}" >> /tmp/calls
    [ -e /tmp/fail-probe ] && exit 1
    exit 0 ;;
esac
exec /usr/local/bin/python3 "$@"
EOF
chmod 755 /stub/systemctl /stub/nginx /fakepy
PATH=/stub:$PATH
export PATH
# install.sh adds Sentinel's address to protected_ips only when it is given (empty by default)
SENTINEL_IP=11.22.33.44
export SENTINEL_IP

W=/tmp/inst
mkdir -p $W
prep() {   # prep RELEASE: the install dir with that signed release (config.json is left as it is)
  rm -f $W/manifest.json $W/manifest.sig $W/sentinel-probe.py $W/release-key.json
  cp /src/probe/install.sh /src/probe/sentinel-probe-updater.py /src/probe/systemd/* /rel/$1/* $W/
  chmod 755 $W && chmod 644 $W/*   # the non-root check below must be able to read install.sh
}
prep good
D=/opt/sentinel-probe
U=/etc/systemd/system
SERVICES="sentinel-probe.service sentinel-probe-inventory.service sentinel-probe-poll.service sentinel-probe-update.service"
UNITS="$SERVICES sentinel-probe.timer sentinel-probe-poll.timer sentinel-probe-update.timer sentinel-probe-update.path"
mkcfg() {   # mkcfg TOKEN: the fixture config without the Sentinel IP, as Sentinel would hand it over
  python3 - "$1" <<'EOF'
import json, sys
c = json.load(open("/src/tests/fixtures/probe/config.json"))
c["protected_ips"] = ["66.77.77.30"]
c["token"] = sys.argv[1]
json.dump(c, open("/tmp/inst/config.json", "w"))
EOF
  chmod 644 $W/config.json
}

# not root -> refused
if setpriv --reuid=65534 --regid=65534 --clear-groups sh $W/install.sh --python /fakepy >/tmp/out 2>&1; then
  fail "ran without root"
fi
grep -q "root" /tmp/out || fail "no root message: $(cat /tmp/out)"

# no --python -> refused; no config.json anywhere -> refused, nothing installed
if sh $W/install.sh >/tmp/out 2>&1; then fail "ran without --python"; fi
if sh $W/install.sh --python /fakepy >/tmp/out 2>&1; then fail "ran without config.json"; fi
grep -q "config.json" /tmp/out || fail "no config message: $(cat /tmp/out)"
[ ! -e $D/current ] || fail "installed without config"
# the updater missing -> refused
rm $W/sentinel-probe-updater.py
mkcfg sp_TEST_NOT_A_SECRET
if sh $W/install.sh --python /fakepy >/tmp/out 2>&1; then fail "installed without the updater"; fi
grep -q "sentinel-probe-updater.py missing" /tmp/out || fail "no missing-file message: $(cat /tmp/out)"
[ ! -e $D ] || fail "installed without the updater"
prep good
# a python older than 3.9 -> refused
printf '#!/bin/sh\nexit 1\n' > /oldpy && chmod 755 /oldpy
if sh $W/install.sh --python /oldpy >/tmp/out 2>&1; then fail "accepted an old python"; fi
# an invalid config -> refused before anything is installed
echo '{"server": "meridian"}' > $W/config.json
if sh $W/install.sh --python /fakepy >/tmp/out 2>&1; then fail "accepted an invalid config"; fi
grep -q "missing" /tmp/out || fail "no invalid-config message: $(cat /tmp/out)"
[ ! -e $D ] || fail "installed with an invalid config"
[ -e $W/config.json ] || fail "invalid config removed from the install dir"

# first install on an old systemd, config without the Sentinel IP, no collection by default
mkcfg sp_TEST_NOT_A_SECRET
sh $W/install.sh --python /fakepy --systemd-old > /tmp/out1 2>&1 || fail "install: $(cat /tmp/out1)"
[ "$(mode $D)" = "700 root:root" ] || fail "dir mode $(mode $D)"
[ "$(mode $D/state)" = "700 root:root" ] || fail "state mode $(mode $D/state)"
[ "$(mode $D/releases/5/sentinel-probe.py)" = "755 root:root" ] || fail "probe mode"
[ "$(readlink $D/current)" = "releases/5" ] || fail "current -> $(readlink $D/current)"
[ "$(cat $D/state/release-seq)" = "5" ] || fail "release-seq $(cat $D/state/release-seq)"
[ "$(mode $D/release-key.json)" = "644 root:root" ] || fail "key mode"
cmp -s /rel/good/release-key.json $D/release-key.json || fail "key differs"
[ "$(mode $D/sentinel-probe-updater.py)" = "755 root:root" ] || fail "updater mode"
cmp -s /src/probe/sentinel-probe-updater.py $D/sentinel-probe-updater.py || fail "updater differs"
[ ! -e $D/sentinel-probe.py ] || fail "flat 1.1 file written"
grep -q "release 1.2.0 (seq 5) verified" /tmp/out1 || fail "no verify line: $(cat /tmp/out1)"
[ "$(mode $D/config.json)" = "600 root:root" ] || fail "config mode $(mode $D/config.json)"
[ "$(readlink $D/python3)" = "/fakepy" ] || fail "python link"
cmp -s /rel/good/sentinel-probe.py $D/current/sentinel-probe.py || fail "probe differs"
for u in $UNITS; do
  [ "$(mode $U/$u)" = "644 root:root" ] || fail "unit $u"
  cmp -s /src/probe/systemd/$u $U/$u || fail "unit $u differs"
done
for s in $SERVICES; do
  grep -qx "MemoryLimit=256M" $U/$s.d/memory.conf || fail "memory drop-in $s"
  grep -qx "Environment=SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt" $U/$s.d/ssl.conf || fail "ssl drop-in $s"
done
python3 -c 'import json;assert "11.22.33.44" in json.load(open("/opt/sentinel-probe/config.json"))["protected_ips"]' \
  || fail "Sentinel IP not added"
grep -q sp_TEST_NOT_A_SECRET $D/config.json || fail "token not installed"
[ ! -e $W/config.json ] || fail "token copy left in the install dir"
calls | grep -qx "systemctl daemon-reload" || fail "no daemon-reload"
calls | grep -q "^probe" && fail "collected without --collect-now"
calls | grep -q "systemctl start" && fail "started a unit without --collect-now"
grep -q "collect --dry-run" /tmp/out1 || fail "no dry-run hint"
grep -q "systemctl start sentinel-probe-inventory.service" /tmp/out1 || fail "no first-inventory hint"
calls | grep -q "enable" && fail "a unit was enabled"
grep -q "$D/config.json" /tmp/out1 || fail "does not print what it did"

# re-run, new systemd, a different config.json next to it, --collect-now: existing config kept,
# old drop-ins gone, the inventory goes through its unit
: > /tmp/calls
mkcfg sp_SECOND
sh $W/install.sh --python /fakepy --collect-now > /tmp/out2 2>&1 || fail "re-run: $(cat /tmp/out2)"
grep -q sp_TEST_NOT_A_SECRET $D/config.json || fail "existing config was overwritten"
grep -q "replace-config" /tmp/out2 || fail "no hint about --replace-config"
[ ! -e $U/sentinel-probe.service.d/memory.conf ] || fail "old drop-in left"
[ ! -e $U/sentinel-probe.service.d ] || fail "empty drop-in dir left"
calls | grep -qx "systemctl start sentinel-probe-inventory.service" || fail "--collect-now did not start the unit"
calls | grep -q "^probe" && fail "collected outside the unit"
[ "$(mode $D/config.json)" = "600 root:root" ] || fail "config mode after re-run"

# --replace-config takes the new one
sh $W/install.sh --python /fakepy --replace-config > /tmp/out3 2>&1 || fail "replace: $(cat /tmp/out3)"
grep -q sp_SECOND $D/config.json || fail "config not replaced"
[ ! -e $W/config.json ] || fail "token copy left after replace"

# with only the installed config (no config.json in the install dir) a re-run still works
sh $W/install.sh --python /fakepy > /tmp/out4 2>&1 || fail "re-run without config: $(cat /tmp/out4)"

# a tampered release, a lower seq, another key: refused, the installed release stays
prep tampered
if sh $W/install.sh --python /fakepy > /tmp/out 2>&1; then fail "installed a tampered release"; fi
grep -q "release not verified" /tmp/out || fail "no verify refusal: $(cat /tmp/out)"
prep lower
if sh $W/install.sh --python /fakepy > /tmp/out 2>&1; then fail "installed a lower seq"; fi
grep -q "installed release 5 is newer than 4" /tmp/out || fail "no lower-seq refusal: $(cat /tmp/out)"
prep otherkey
if sh $W/install.sh --python /fakepy > /tmp/out 2>&1; then fail "took another key"; fi
grep -q "release key differs from the installed one; pass --new-key" /tmp/out || fail "no key refusal: $(cat /tmp/out)"
[ "$(readlink $D/current)" = "releases/5" ] && cmp -s /rel/good/release-key.json $D/release-key.json \
  || fail "a refused install changed something"

# the next release by hand: ends an update on probation, drops a handed-over candidate
mkdir -p $D/state/update/cand-7
echo '{"seq": 5, "previous": 4, "deadline": 1}' > $D/state/pending.json
echo 7 > $D/state/update/ready
touch $D/state/update/ok-poll-5
echo '{"6": 9999999999}' > $D/state/update/backoff.json
echo '{"6": 2}' > $D/state/update/timeouts.json
printf '3\n6\n9\n' > $D/state/bad-seq
echo keep > /tmp/victim
ln -s /tmp/victim $D/state/bad-seq.new          # planted links: root must not write through them
ln -s /tmp/victim $D/state/release-seq.new
prep next
sh $W/install.sh --python /fakepy > /tmp/out 2>&1 || fail "next: $(cat /tmp/out)"
[ "$(cat /tmp/victim)" = "keep" ] || fail "wrote through a planted .new link"
[ ! -e $D/state/update/timeouts.json ] || fail "timeouts.json left"
[ "$(readlink $D/current)" = "releases/6" ] && [ "$(cat $D/state/release-seq)" = "6" ] || fail "not on 6"
[ ! -e $D/state/pending.json ] && [ ! -e $D/state/update/ready ] && [ ! -e $D/state/update/cand-7 ] \
  && [ ! -e $D/state/update/ok-poll-5 ] && [ ! -e $D/state/update/backoff.json ] || fail "probation state left"
[ "$(cat $D/state/bad-seq)" = "9" ] || fail "bad-seq not pruned to the seqs above 6: $(cat $D/state/bad-seq)"
python3 $D/sentinel-probe-updater.py status | grep -q '"release_seq": 6' || fail "updater status"
# awk failing (or missing): the bad-seq list stays as it was, never emptied
printf '3\n9\n' > $D/state/bad-seq
mkdir -p /tmp/badawk && printf '#!/bin/sh\nexit 2\n' > /tmp/badawk/awk && chmod 0755 /tmp/badawk/awk
PATH=/tmp/badawk:$PATH sh $W/install.sh --python /fakepy > /tmp/out 2>&1 || fail "awk fails: $(cat /tmp/out)"
[ "$(cat $D/state/bad-seq)" = "$(printf '3\n9')" ] || fail "bad-seq changed when awk failed: $(cat $D/state/bad-seq)"
[ ! -e $D/state/bad-seq.new ] || fail "bad-seq.new left"
# another key with --new-key: the trust anchor changes
prep otherkey
sh $W/install.sh --python /fakepy --new-key > /tmp/out 2>&1 || fail "--new-key: $(cat /tmp/out)"
cmp -s /rel/otherkey/release-key.json $D/release-key.json || fail "key not replaced"

# uninstall, uninstall-ban fails -> loud warning with the manual commands, nothing removed
mkdir -p /etc/nginx/conf.d
printf 'include /opt/sentinel-probe/state/nginx-deny.conf;\n' > /etc/nginx/conf.d/sentinel-deny.conf
touch /tmp/fail-probe
if sh $W/install.sh --uninstall > /tmp/out5 2>&1; then fail "uninstall went on after uninstall-ban failed"; fi
grep -q "F SENTINEL-BAN" /tmp/out5 || fail "no manual commands: $(cat /tmp/out5)"
[ -e $D/config.json ] && [ -e $U/sentinel-probe.service ] || fail "removed things after uninstall-ban failed"
[ -e /etc/nginx/conf.d/sentinel-deny.conf ] || fail "include removed after uninstall-ban failed"
rm /tmp/fail-probe

# uninstall, nginx -t fails without the include -> include put back, nothing else removed
touch /tmp/fail-nginx-t
if sh $W/install.sh --uninstall > /tmp/out6 2>&1; then fail "uninstall went on after nginx -t failed"; fi
grep -qx "include /opt/sentinel-probe/state/nginx-deny.conf;" /etc/nginx/conf.d/sentinel-deny.conf \
  || fail "nginx include not put back"
[ -e $D/config.json ] && [ -e $U/sentinel-probe.service ] || fail "removed things after nginx -t failed"
rm /tmp/fail-nginx-t

# uninstall: ban rules removed, nginx include removed + reloaded, everything gone
: > /tmp/calls
mkdir -p /var/lib/systemd/timers && touch /var/lib/systemd/timers/stamp-sentinel-probe.timer
sh $W/install.sh --uninstall > /tmp/out7 2>&1 || fail "uninstall: $(cat /tmp/out7)"
calls | grep -qx "systemctl disable --now sentinel-probe.timer" || fail "collect timer not disabled"
calls | grep -qx "systemctl disable --now sentinel-probe-poll.timer" || fail "poll timer not disabled"
calls | grep -qx "systemctl disable --now sentinel-probe-update.timer" || fail "update timer not disabled"
calls | grep -qx "systemctl disable --now sentinel-probe-update.path" || fail "update path not disabled"
calls | grep -q "^probe $D/current/sentinel-probe.py uninstall-ban" || fail "no uninstall-ban"
calls | grep -qx "nginx -t" || fail "no nginx -t"
calls | grep -qx "nginx -s reload" || fail "no nginx reload"
[ ! -e /etc/nginx/conf.d/sentinel-deny.conf ] || fail "nginx include left"
[ ! -e $D ] || fail "$D left"
[ ! -e /var/lib/systemd/timers/stamp-sentinel-probe.timer ] || fail "timer stamp left"
ls $U | grep -q sentinel-probe && fail "units left"
calls | grep -qx "systemctl daemon-reload" || fail "no final daemon-reload"
# uninstall again is harmless
sh $W/install.sh --uninstall > /tmp/out8 2>&1 || fail "second uninstall: $(cat /tmp/out8)"

# a half-removed install (no config): loud warning, refused; --force goes on
prep good
sh $W/install.sh --python /fakepy > /dev/null 2>&1 && fail "installed without config after uninstall"
mkcfg sp_THIRD
sh $W/install.sh --python /fakepy > /tmp/out9 2>&1 || fail "reinstall: $(cat /tmp/out9)"
rm $D/config.json
if sh $W/install.sh --uninstall > /tmp/out10 2>&1; then fail "uninstall of a broken install without --force"; fi
grep -q "WARNING" /tmp/out10 && grep -q "SENTINEL-BAN" /tmp/out10 || fail "no loud warning: $(cat /tmp/out10)"
sh $W/install.sh --uninstall --force > /tmp/out11 2>&1 || fail "uninstall --force: $(cat /tmp/out11)"
[ ! -e $D ] || fail "$D left after --force"

# a 1.1 install (flat sentinel-probe.py, no release-seq) moves to the signed layout, config kept
install -d -m 0700 $D $D/state
echo '# probe 1.1' > $D/sentinel-probe.py
mkcfg sp_ONE_ONE
install -m 0600 $W/config.json $D/config.json
rm $W/config.json
: > /tmp/calls
sh $W/install.sh --python /fakepy > /tmp/out12 2>&1 || fail "1.1 migration: $(cat /tmp/out12)"
[ ! -e $D/sentinel-probe.py ] || fail "1.1 flat file left"
grep -q "removed the 1.1 layout file" /tmp/out12 || fail "no 1.1 removal line"
[ "$(readlink $D/current)" = "releases/5" ] && grep -q sp_ONE_ONE $D/config.json || fail "1.1 not migrated"
sh $W/install.sh --uninstall > /tmp/out13 2>&1 || fail "last uninstall: $(cat /tmp/out13)"
[ ! -e $D ] || fail "$D left"
# ---- the install screen flow: config.json with "token": "", the key typed (or piped) apart ----
prep good
KEY=sp_InstallScreenKey_0123456789abcdef
mkcfg ""
# no key, stdin not a terminal, no --token-stdin -> refused, nothing installed
if sh $W/install.sh --python /fakepy </dev/null >/tmp/out14 2>&1; then fail "installed without a key"; fi
grep -q -- "--token-stdin" /tmp/out14 || fail "no --token-stdin hint: $(cat /tmp/out14)"
[ ! -e $D ] || fail "installed something without a key"
# a bad key on stdin -> refused, never printed
if echo "sp_BAD_KEY" | sh $W/install.sh --python /fakepy --token-stdin >/tmp/out15 2>&1; then fail "took a bad key"; fi
grep -q "not a probe key" /tmp/out15 || fail "no bad-key message: $(cat /tmp/out15)"
grep -q "sp_BAD_KEY" /tmp/out15 && fail "bad key printed"
[ ! -e $D ] || fail "installed something with a bad key"
# the key on stdin -> installed, never printed, signing key fingerprint shown, the script kept in $D
printf '%s\n' "$KEY" | sh $W/install.sh --python /fakepy --token-stdin >/tmp/out16 2>&1 \
  || fail "--token-stdin install: $(cat /tmp/out16)"
grep -q "$KEY" /tmp/out16 && fail "key printed: $(cat /tmp/out16)"
FP=$(python3 -c 'import json; k = json.load(open("/rel/good/release-key.json"))["id"]; print(" ".join(k[i:i + 4] for i in range(0, len(k), 4)))')
grep -q "Signing key fingerprint: $FP" /tmp/out16 || fail "no fingerprint line: $(cat /tmp/out16)"
python3 -c 'import json, sys; sys.exit(json.load(open("/opt/sentinel-probe/config.json"))["token"] != sys.argv[1])' "$KEY" \
  || fail "key not in the installed config"
[ "$(mode $D/config.json)" = "600 root:root" ] || fail "config mode $(mode $D/config.json)"
[ "$(mode $D/install.sh)" = "700 root:root" ] || fail "install.sh copy mode $(mode $D/install.sh)"
cmp -s $D/install.sh /src/probe/install.sh || fail "install.sh copy differs"
# typed on a terminal: asked with echo off, the key never comes back on the terminal
mkcfg ""
python3 - "$KEY" > /tmp/out17 2>&1 <<'EOF' || fail "terminal prompt: $(cat /tmp/out17)"
import os, pty, sys, termios, time
key = sys.argv[1]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("sh", ["sh", "/tmp/inst/install.sh", "--python", "/fakepy", "--replace-config"])
out, typed = b"", False
while True:
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    out += chunk
    if not typed and "Probe key (not shown): ".encode() in out:
        echo = termios.tcgetattr(fd)[3] & termios.ECHO
        time.sleep(0.2)
        os.write(fd, (key + "\n").encode())
        typed = True
        if echo:
            sys.exit("echo still on at the prompt")
status = os.waitpid(pid, 0)[1]
text = out.decode("utf-8", "replace")
print(text)
if not typed:
    sys.exit("no prompt")
if key in text:
    sys.exit("the key came back on the terminal")
sys.exit(os.waitstatus_to_exitcode(status))
EOF
grep -q "probe key written into the config (not shown)" /tmp/out17 || fail "no key line: $(cat /tmp/out17)"
python3 -c 'import json, sys; sys.exit(json.load(open("/opt/sentinel-probe/config.json"))["token"] != sys.argv[1])' "$KEY" \
  || fail "typed key not in the installed config"
# ---- a decommissioned host installed again (review I-3) ----
python3 - <<'EOF'
import json
p = "/opt/sentinel-probe/config.json"
c = json.load(open(p)); c["token"] = ""; json.dump(c, open(p, "w"))
EOF
echo "decommissioned" > $D/DECOMMISSIONED.txt
[ ! -e $W/config.json ] || fail "config.json left in the install dir"
if sh $W/install.sh --python /fakepy --collect-now >/tmp/out19 2>&1; then fail "reinstalled a decommissioned host without a new config"; fi
grep -q "was decommissioned" /tmp/out19 || fail "no decommissioned message: $(cat /tmp/out19)"
[ -e $D/DECOMMISSIONED.txt ] || fail "marker removed by a refused install"
NEWKEY=sp_AfterDecommission_0123456789
mkcfg "$NEWKEY"
touch $D/state/paused                     # paused before it was decommissioned (review R2-2)
: > /tmp/calls
sh $W/install.sh --python /fakepy --collect-now >/tmp/out20 2>&1 || fail "reinstall after decommission: $(cat /tmp/out20)"
[ ! -e $D/DECOMMISSIONED.txt ] || fail "DECOMMISSIONED.txt left"
[ ! -e $D/state/paused ] || fail "state/paused left after a new config"
grep -q "removed $D/state/paused" /tmp/out20 || fail "no paused-removed line: $(cat /tmp/out20)"
calls | grep -q "^systemctl unmask --runtime sentinel-probe.timer" || fail "timers not unmasked: $(calls)"
python3 -c 'import json, sys; sys.exit(json.load(open("/opt/sentinel-probe/config.json"))["token"] != sys.argv[1])' "$NEWKEY" \
  || fail "the new config was not taken"
grep -q "first inventory uploaded" /tmp/out20 || fail "no upload line: $(cat /tmp/out20)"
# the unit exits 0 but nothing reached Sentinel -> a loud failure, not "uploaded"
touch /tmp/no-upload
if sh $W/install.sh --python /fakepy --collect-now >/tmp/out21 2>&1; then fail "no upload reported as success"; fi
grep -q "did NOT reach Sentinel" /tmp/out21 || fail "no upload-failure message: $(cat /tmp/out21)"
grep -q "first inventory uploaded" /tmp/out21 && fail "claimed an upload"
rm -f /tmp/no-upload
# --uninstall from the copy in $D: runs from a temporary copy, removes $D, unmasks, leaves no copy behind
BEFORE=$(ls -d /tmp/tmp.* 2>/dev/null || true)
: > /tmp/calls
sh $D/install.sh --uninstall > /tmp/out18 2>&1 || fail "uninstall from the copy: $(cat /tmp/out18)"
[ ! -e $D ] || fail "$D left after uninstall from the copy"
calls | grep -q "^probe $D/current/sentinel-probe.py uninstall-ban" || fail "no uninstall-ban from the copy"
calls | grep -q "^systemctl unmask --runtime" || fail "no unmask --runtime"
[ "$(ls -d /tmp/tmp.* 2>/dev/null || true)" = "$BEFORE" ] || fail "temporary copy left: $(ls -d /tmp/tmp.*)"
echo "SCENARIO OK"
