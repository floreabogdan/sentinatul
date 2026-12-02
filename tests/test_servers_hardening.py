"""servers-admin independent review fixes: clearing fields, step-up 2FA lockout, address/command quoting,
printable names, per-server event mail, IP labels by visibility, ASCII digits, refreshed key page."""
import datetime as dt
import shlex

import pyotp
import pytest

from sentinel import mailer, servers
from sentinel.routes.servers import STEP_UP_LIMIT, install_commands

from tests.roles_fixture import as_user, roles_app
from tests.test_probe_key import code, post, token_hash
from tests.test_probe_updates import add_release


def wrong_code(secret: str) -> str:
    totp, now = pyotp.TOTP(secret), dt.datetime.now(dt.timezone.utc)
    near = {totp.at(now + dt.timedelta(seconds=30 * k)) for k in (-2, -1, 0, 1, 2)}
    return next(f"{n:06d}" for n in range(1000000) if f"{n:06d}" not in near)


def audits(c, action):
    return c.execute("SELECT COUNT(*) FROM audit WHERE action = ?", (action,)).fetchone()[0]


# ---------- I-1: an edit can clear a field ----------
def test_edit_clears_fields(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    post(own, "/admin/servers/2/edit", section="identity", name="elmwood.example", alias="meridian", address="11.22.33.55",
         ssh_user="deploy", ssh_port="2222", note="hello")
    post(own, "/admin/servers/2/edit", section="collection", roots="/var/www", expected_ports="80,443,2222")
    post(own, "/admin/servers/2/edit", section="actions", ban="none", actions="restart_container")
    row = servers.get(c, 2)
    assert (row["alias"], row["ssh_user"], row["ssh_port"], row["note"]) == ("meridian", "deploy", 2222, "hello")
    assert servers.json_list(row["project_roots"]) == ["/var/www"] and row["expected_ports"] == "80,443,2222"
    # now empty every field the forms send (the browser sends them as empty strings)
    r = post(own, "/admin/servers/2/edit", section="identity", name="elmwood.example", alias="", address="11.22.33.55",
             ssh_user="", ssh_port="", note="")
    assert r.status_code == 303
    post(own, "/admin/servers/2/edit", section="collection", roots="", expected_ports="")
    post(own, "/admin/servers/2/edit", section="actions", ban="none")          # no box ticked
    row = servers.get(c, 2)
    assert (row["alias"], row["ssh_user"], row["ssh_port"], row["note"] or "") == ("", "", None, "")
    assert servers.json_list(row["project_roots"]) == [] and (row["expected_ports"] or "") == ""
    assert servers.json_list(row["actions"]) == [] and row["name"] == "elmwood.example"
    # "Use it" (section=name) still touches the name only
    post(own, "/admin/servers/2/edit", section="name", name="meridian.example")
    row2 = servers.get(c, 2)
    assert row2["name"] == "meridian.example" and row2["address"] == "11.22.33.55"
    # a section name that is not one of ours changes nothing beyond the non-empty fields
    post(own, "/admin/servers/2/edit", section="token_hash", note="")
    assert servers.get(c, 2)["note"] in ("", None)


def test_server_page_forms_name_their_section(tmp_path):
    app, s, c = roles_app(tmp_path)
    html = as_user(app, "own").get("/admin/servers/2").text
    for sec in ("identity", "collection", "actions"):
        assert f'name="section" value="{sec}"' in html


# ---------- I-2: wrong step-up codes lock the 2FA actions ----------
def test_wrong_codes_lock_step_up(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    before = token_hash(c, 2)
    bad = wrong_code(own.secret)
    for _ in range(STEP_UP_LIMIT):
        r = post(own, "/admin/servers/2/key", code=bad)
        assert r.status_code == 303
    assert audits(c, "probe key refused") == STEP_UP_LIMIT
    # locked: even the right code is refused, audited once, and the other step-up actions are locked too
    r = post(own, "/admin/servers/2/key", code=code(c, own))
    assert r.status_code == 303 and token_hash(c, 2) == before
    assert "Too many wrong 2FA codes" in own.get("/admin/servers/2").text
    post(own, "/admin/servers/2/key", code=bad)
    post(own, "/admin/servers/2/probe/update", seq="8", code=code(c, own))
    add_release(c, 7, yanked_at="x")
    add_release(c, 8)
    post(own, "/admin/probe-releases/8/yank", confirm="1.2.8", code=code(c, own))       # the right code: locked
    post(own, "/admin/probe-releases/7/restore", code=code(c, own))
    rows = c.execute("SELECT seq, yanked_at FROM probe_releases WHERE seq IN (7, 8) ORDER BY seq").fetchall()
    assert [tuple(r) for r in rows] == [(7, "x"), (8, None)]
    assert audits(c, "2fa actions locked") == 1
    assert audits(c, "probe key refused") == STEP_UP_LIMIT          # no row per attempt after the limit
    assert c.execute("SELECT server_id FROM audit WHERE action = '2fa actions locked'").fetchone()[0] == 2
    # 15 minutes later the window has slid: the right code works again
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=16)).isoformat(timespec="seconds")
    c.execute("UPDATE audit SET ts = ? WHERE action IN ('probe key refused', '2fa actions locked')", (old,))
    c.commit()
    r = post(own, "/admin/servers/2/key", code=code(c, own))
    assert r.status_code == 200 and token_hash(c, 2) != before


def test_wrong_restore_codes_lock_step_up(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    add_release(c, 7, yanked_at="x")
    before = token_hash(c, 2)
    bad = wrong_code(own.secret)
    for _ in range(STEP_UP_LIMIT):
        assert post(own, "/admin/probe-releases/7/restore", code=bad).status_code == 303
    assert audits(c, "probe release refused") == STEP_UP_LIMIT
    post(own, "/admin/servers/2/key", code=code(c, own))                       # the right code: locked
    post(own, "/admin/probe-releases/7/restore", code=code(c, own))
    assert token_hash(c, 2) == before and audits(c, "2fa actions locked") == 1
    assert c.execute("SELECT yanked_at FROM probe_releases WHERE seq = 7").fetchone()[0] == "x"


def test_lock_is_per_user(tmp_path):
    app, s, c = roles_app(tmp_path)
    mm = as_user(app, "mm")
    c.execute("INSERT INTO server_members(user_id, server_id, role, added_by, added_at)"
              " SELECT id, 2, 'manager', 'test', '' FROM users WHERE username = 'mm'")
    c.commit()
    for _ in range(STEP_UP_LIMIT):
        post(mm, "/admin/servers/2/key", code=wrong_code(mm.secret))
    own = as_user(app, "own")
    assert post(own, "/admin/servers/2/key", code=code(c, own)).status_code == 200


# ---------- M-5: a refreshed new-key page ----------
def test_refreshed_key_page_says_code_used(tmp_path, monkeypatch):
    from sentinel import auth as _auth
    monkeypatch.setattr(_auth, "STEP_UP_FRESH", 0)   # the 5-minute window would accept the refresh
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    good = code(c, own)
    assert post(own, "/admin/servers/2/key", code=good).status_code == 200
    after = token_hash(c, 2)
    r = post(own, "/admin/servers/2/key", code=good)                       # the browser re-posts the form
    assert r.status_code == 303 and token_hash(c, 2) == after
    assert "already used" in own.get("/admin/servers/2").text
    assert audits(c, "probe key refused") == 0


# ---------- I-3: address and install commands ----------
PAYLOADS = ["fe80::1%$(id)", "fe80::1%a;b c", "fe80::1%`x`", "fe80::1%a\nrm -rf x", "1.2.3.4;id", "1.2.3.4 x",
            "$(id)", "host.example", "fe80::1%eth0"]


@pytest.mark.parametrize("value", PAYLOADS)
def test_address_rejects_scope_ids_and_junk(value):
    with pytest.raises(servers.ServerError):
        servers._address(value)


def test_address_normalised():
    assert servers._address(" 11.22.33.55 ") == "11.22.33.55"
    assert servers._address("2001:DB8::1") == "2001:db8::1"


def test_add_and_edit_refuse_payload_addresses(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="evil", address="fe80::1%$(id)", ssh_port="22")
    assert r.status_code == 400 and not c.execute("SELECT 1 FROM servers WHERE slug = 'evil'").fetchone()
    post(own, "/admin/servers/2/edit", section="identity", name="x", alias="", address="fe80::1%a;b c",
         ssh_user="", ssh_port="", note="")
    assert "%" not in (servers.get(c, 2)["address"] or "")


def test_install_commands_quote_and_bracket():
    row = {"ssh_port": 38501, "ssh_user": "alix", "address": "2001:db8::1"}
    first = install_commands(row, True).splitlines()
    # review M-5: a fresh private directory on the server (mktemp -d), never a fixed /tmp path
    assert first[0].startswith('SP=$(ssh -p 38501 alix@2001:db8::1 mktemp -d) && { case "$SP" in ')
    assert first[1] == """scp -P 38501 -r probe-bundle/* 'alix@[2001:db8::1]:'"$SP/" &&"""
    assert first[2] == ('ssh -t -p 38501 alix@2001:db8::1'
                        ' "cd $SP && sudo sh install.sh --python /usr/bin/python3 --collect-now"')
    plain = install_commands({"ssh_port": 22, "ssh_user": "alix", "address": "11.22.33.55"}, False).splitlines()
    assert plain[1] == 'scp -P 22 -r probe-bundle/* config.json alix@11.22.33.55:"$SP/" &&'
    assert "--replace-config" in plain[2] and "/tmp/sentinel-probe" not in "".join(first + plain)
    # defense in depth: even a row that slipped past validation is one quoted word per value
    for evil in ("fe80::1%$(id)", "fe80::1%a;b c", "fe80::1%`x`"):
        lines = install_commands({"ssh_port": "22;id", "ssh_user": "a b", "address": evil}, True).splitlines()
        assert shlex.split(lines[2])[:5] == ["ssh", "-t", "-p", "22;id", f"a b@{evil}"]
        assert shlex.split(lines[1])[-2] == f"a b@[{evil}]:$SP/"
        inner = lines[0][len("SP=$("):lines[0].index(") && { case")]
        assert shlex.split(inner) == ["ssh", "-p", "22;id", f"a b@{evil}", "mktemp", "-d"]
    empty = install_commands({"ssh_port": None, "ssh_user": "", "address": ""}, True).splitlines()
    assert empty[2].startswith("ssh -t -p 22 '<user>@<address>' ")


# ---------- M-1: printable names; one bad server does not stop event mail ----------
@pytest.mark.parametrize("value", ["a\u2028b", "a\u2029b", "a\x85b", "a\x7fb", "a\tb"])
def test_name_must_be_printable(value):
    with pytest.raises(servers.ServerError):
        servers._name(value)


@pytest.mark.parametrize("value", ["ms\nec", "meridian\u2028x"])
def test_alias_strict(value):
    with pytest.raises(servers.ServerError):
        servers._alias(value)


def test_one_failing_server_does_not_block_event_mail(tmp_path, monkeypatch):
    app, s, c = roles_app(tmp_path)
    for sid in (1, 2):
        c.execute("INSERT INTO events(ts, source, severity, kind, title, server_id)"
                  " VALUES(?, 'test', 'high', 'x', 'y', ?)",
                  (dt.datetime.now(dt.timezone.utc).isoformat(), sid))
    c.commit()

    def fake(conn, settings, server, rows, hostname):
        if server["id"] == 2:
            raise ValueError("Header values may not contain linefeed or carriage return characters")
        return "mailed"
    monkeypatch.setattr(mailer, "_send_events_of", fake)
    out = mailer.send_events(c, s)
    assert "mailed" in out and "meridian: mail failed" in out

    def down(*a, **k):
        raise OSError("SMTP down")
    monkeypatch.setattr(mailer, "_send_events_of", down)
    with pytest.raises(OSError):                     # nothing went out at all: the caller still sees it
        mailer.send_events(c, s)


# ---------- M-2: IP labels only for servers the viewer sees ----------
def test_ip_labels_only_for_visible_servers(tmp_path):
    app, s, c = roles_app(tmp_path)
    c.execute("UPDATE servers SET name = 'elmwood.example', alias = 'meridian', address = '11.22.33.55' WHERE id = 2")
    c.commit()
    assert "elmwood.example · meridian" in as_user(app, "own").get("/ip/11.22.33.55").text
    page = as_user(app, "mm").get("/ip/11.22.33.55")                    # manager of redwood-staging only
    assert page.status_code == 200 and "11.22.33.55" in page.text and "elmwood.example · meridian" not in page.text
    c.execute("INSERT INTO server_members(user_id, server_id, role, added_by, added_at)"
              " SELECT id, 2, 'developer', 'test', '' FROM users WHERE username = 'dn'")
    c.commit()
    page = as_user(app, "dn").get("/ip/11.22.33.55")                    # now also a member of meridian
    assert page.status_code == 200 and "elmwood.example · meridian" in page.text


# ---------- M-3: non-ASCII digits are a 400, not a 500 ----------
def test_unicode_digits_refused(tmp_path):
    app, s, c = roles_app(tmp_path)
    own = as_user(app, "own")
    assert post(own, "/admin/servers/add", slug="uni", address="10.1.1.1", ssh_port="²").status_code == 400
    assert post(own, "/admin/servers/add", slug="uni", address="10.1.1.1", ssh_port="22",
                manager_user="²").status_code == 400
    r = post(own, "/admin/servers/2/edit", section="identity", name="x", alias="", address="11.22.33.55",
             ssh_user="", ssh_port="٢٢", note="")
    assert r.status_code == 303 and "SSH port must be" in own.get("/admin/servers/2").text
    assert not c.execute("SELECT 1 FROM servers WHERE slug = 'uni'").fetchone()


@pytest.mark.parametrize("printed,ok", [
    ("/tmp/tmp.Ab12Cd", True),
    ("Welcome to birch\n/tmp/tmp.Ab12Cd", False),     # a login banner on stdout
    ("", False), ("tmp/tmp.x", False), ("/tmp/a b", False), ("/", False), ("/tmp/x;id", False),
])
def test_install_commands_check_the_remote_dir(tmp_path, printed, ok):
    """review R2-4: SP must be one absolute path before scp/ssh use it; anything else stops the chain."""
    import subprocess
    stub = tmp_path / "stub"
    stub.mkdir()
    log = tmp_path / "calls"
    (tmp_path / "printed").write_text(printed)
    (stub / "ssh").write_text(f'#!/bin/sh\necho "ssh $*" >> {log}\n'
                              f'case "$*" in *mktemp*) cat {tmp_path / "printed"};; esac\n')
    (stub / "scp").write_text(f'#!/bin/sh\necho "scp $*" >> {log}\n')
    for p in stub.iterdir():
        p.chmod(0o755)
    (tmp_path / "probe-bundle").mkdir()
    (tmp_path / "probe-bundle" / "install.sh").write_text("")
    text = install_commands({"ssh_port": 22, "ssh_user": "alix", "address": "x"}, True)
    for shell in ("sh", "bash"):
        log.write_text("")
        r = subprocess.run([shell, "-c", text], cwd=tmp_path, capture_output=True, text=True,
                           env={"PATH": f"{stub}:/usr/bin:/bin"})
        calls = log.read_text()
        assert ("scp" in calls and "ssh -t" in calls) is ok, (shell, calls, r.stderr)
        if not ok:
            assert "did not print one path" in r.stderr
