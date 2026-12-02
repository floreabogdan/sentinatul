# tests/test_probe_datastore_mysql.py
import os
import stat
import time

import pytest

from tests import probeload

legacy = probeload.load()
ds, kit = legacy.v2["datastore"], legacy.v2["kit"]
CRED = {"host": "172.20.0.2", "port": 3306, "socket": "", "user": "shop", "password": "S3cr3t-pw",
        "db": "magento", "prefix": "m2_"}
NET = {"via": "network", "container": "shop-db", "host": "172.20.0.2", "port": 3306}


@pytest.mark.parametrize("version,extra", [
    ("10.11.6-MariaDB-1:10.11.6+maria~ubu2204", "SET SESSION max_statement_time=5;\n"),
    ("8.0.36", "SET SESSION max_execution_time=5000;\n"), ("5.7.8-log", "SET SESSION max_execution_time=5000;\n"),
    ("5.7.7", ""), ("garbage", ""),
])
def test_session_sql(version, extra):
    assert ds.session_sql(version) == "SET SESSION TRANSACTION READ ONLY;\n" + extra


def test_parse_batch_escapes_and_hostile():
    out = b"a\\tb\tNULL\n\\\\x\\n\t2\n"
    assert ds.parse_batch(out, 2, 10) == [["a\tb", None], ["\\x\n", "2"]]
    with pytest.raises(ValueError, match="bad output"):
        ds.parse_batch(b"one\ttwo\tthree\n", 2, 10)              # a forged column never passes
    assert ds.parse_batch(b"\xff\xfe\t" + b"y" * 5000 + b"\n", 2, 10) == [["\ufffd\ufffd", "y" * 200]]
    assert len(ds.parse_batch(b"a\tb\n" * 500, 2, 25)) == 25
    t = time.monotonic()
    assert len(ds.parse_batch(b"a\tb\n" * 200000, 2, 200)) == 200
    assert time.monotonic() - t < 2.0


def test_derive_hosts_and_flags_never_the_text():
    text = '<script src="https://evil.example/x.js"></script><script>eval(atob("eA=="))</script>'
    row = ds.derive(["design/head/includes", "default:0", "90", "ab" * 20, text],
                    ["path", "scope", "length", "sha1", "hosts", "flags"])
    assert row == ["design/head/includes", "default:0", "90", "ab" * 20, ["evil.example"], ["atob", "eval"]]


def test_password_never_in_argv(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(legacy, "ind_tool", lambda n: "/usr/bin/mysql" if n == "mysql" else None)
    cnf = tmp_path / "c.cnf"
    argv, env = ds.client_argv(kit.make_ctx("read", {}, None, str(tmp_path), "collect", legacy), NET, CRED, str(cnf))
    seen.append(argv)
    assert argv[0] == "mysql" and "--defaults-file=" + str(cnf) in argv and "--raw" not in argv
    assert env["PATH"] == "/usr/bin" and env["MYSQL_TEST_LOGIN_FILE"] == "/dev/null"
    monkeypatch.setattr(legacy, "ind_tool", lambda n: None)
    monkeypatch.setattr(legacy, "HOST_ROOT", str(tmp_path))
    (tmp_path / "proc/4242/root/usr/bin").mkdir(parents=True)
    (tmp_path / "proc/4242/root/usr/bin/mariadb").write_text("")
    monkeypatch.setattr(kit, "sh", lambda argv, **kw: (0, b"4242\n", ""))
    ctx = kit.make_ctx("read", {"datastore": {"exec": True, "projects": ["*"]}}, None, str(tmp_path), "collect", legacy)
    argv, env = ds.client_argv(ctx, NET, CRED, None)
    assert argv[:7] == ["docker", "exec", "-i", "-e", "MYSQL_PWD", "shop-db", "/usr/bin/mariadb"]
    assert env["MYSQL_PWD"] == "S3cr3t-pw" and "--raw" not in argv
    assert all("S3cr3t" not in a for a in seen[0] + argv)
    ctx.cfg["datastore"]["exec"] = False
    with pytest.raises(kit.Refused, match="no MySQL client"):
        ds.client_argv(ctx, NET, CRED, None)


def test_mysql_checks_runs_catalogue_sql_only(tmp_path, monkeypatch):
    cat = ds.load_catalogue()
    stdins, files = [], []
    monkeypatch.setattr(legacy, "ind_tool", lambda n: "/usr/bin/mysql" if n == "mysql" else None)
    monkeypatch.setattr(ds, "credentials", lambda ctx, p, r: dict(CRED))
    monkeypatch.setattr(ds, "target_of", lambda ctx, p, r: dict(NET))

    def sh(argv, *, timeout, stdin=None, env=None, limit=None, **kw):
        cnf = next(a.split("=", 1)[1] for a in argv if a.startswith("--defaults-file="))
        files.append((cnf, stat.S_IMODE(os.stat(cnf).st_mode)))
        stdins.append(stdin.decode())
        assert timeout == 10
        if stdin == b"SELECT VERSION();\n":
            return 0, b"10.11.6-MariaDB\n", ""
        if b"admin_user" in stdin:
            return 1, b"", "ERROR 1142 (42000): SELECT command denied to user 'shop' password S3cr3t-pw"
        return 0, b"magento_quote\t10\t2048\n", ""
    monkeypatch.setattr(kit, "sh", sh)
    ctx = kit.make_ctx("read", {}, None, str(tmp_path), "collect", legacy)
    label, res = ds.mysql_checks(ctx, {"kind": "magento2"}, {"store": "mysql"},
                                 [cat["mysql.sizes"], cat["magento.admins"]])
    assert label == "shop-db"
    assert res[0] == {"id": "mysql.sizes", "status": "ok", "rows": [["magento_quote", "10", "2048"]], "error": ""}
    assert res[1]["status"] == "denied" and "S3cr3t" not in res[1]["error"]
    assert stdins[1].startswith("SET SESSION TRANSACTION READ ONLY;\nSET SESSION max_statement_time=5;\nSELECT ")
    assert "{p}" not in stdins[2] and "m2_admin_user" in stdins[2]
    assert all(mode == 0o600 and not os.path.exists(f) for f, mode in files)


def test_version_and_vars_result_shape(tmp_path, monkeypatch):      # the shape plan 07 reads
    cat = ds.load_catalogue()
    monkeypatch.setattr(legacy, "ind_tool", lambda n: "/usr/bin/mysql" if n == "mysql" else None)
    monkeypatch.setattr(ds, "credentials", lambda ctx, p, r: dict(CRED))
    monkeypatch.setattr(ds, "target_of", lambda ctx, p, r: dict(NET))

    def sh(argv, *, timeout, stdin=None, env=None, limit=None, **kw):
        if stdin == b"SELECT VERSION();\n":
            return 0, b"10.11.6-MariaDB-0+deb12u1\n", ""
        assert b"information_schema.global_variables" in stdin          # MariaDB flavour picked
        return 0, b"max_connections\t151\nslow_query_log\tOFF\n", ""
    monkeypatch.setattr(kit, "sh", sh)
    ctx = kit.make_ctx("read", {}, None, str(tmp_path), "collect", legacy)
    label, res = ds.mysql_checks(ctx, {"kind": "magento2"}, {"store": "mysql"},
                                 [cat["mysql.version"], cat["mysql.vars"]])
    assert res[0] == {"id": "mysql.version", "status": "ok", "rows": [["10.11.6-MariaDB-0+deb12u1"]], "error": ""}
    assert res[1] == {"id": "mysql.vars", "status": "ok", "error": "",
                      "rows": [["max_connections", "151"], ["slow_query_log", "OFF"]]}

    def broken(argv, *, timeout, stdin=None, env=None, limit=None, **kw):
        return 1, b"", "ERROR 2002 (HY000): Can't connect"
    monkeypatch.setattr(kit, "sh", broken)
    label, res = ds.mysql_checks(ctx, {"kind": "magento2"}, {"store": "mysql"}, [cat["mysql.vars"]])
    assert res[0]["status"] == "error" and "connect" in res[0]["error"]
