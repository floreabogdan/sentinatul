"""Probe 1.2.0 fixes from the 1.1 rollout: old ss without -H, vhosts from `nginx -T` / `apache2ctl -S`
and from web servers in containers, refused links reported as such, and empty-where-something-is-expected
counted as a coverage gap (probe and Sentinel)."""
from __future__ import annotations

import json
import os
import sys

import pytest

from tests.test_probe import probe  # noqa: F401  (fixture)

OLD_SS = """State      Recv-Q Send-Q Local Address:Port               Peer Address:Port
LISTEN     0      128          *:80                       *:*                   users:(("docker-proxy",pid=12,fd=4))
LISTEN     0      128    127.0.0.1:3306                     *:*                   users:(("mysqld",pid=3,fd=20))
LISTEN     0      128         :::443                     :::*                   users:(("docker-proxy",pid=13,fd=4))
"""
NEW_SS = """LISTEN 0      511          0.0.0.0:80        0.0.0.0:*    users:(("nginx",pid=1,fd=6),("nginx",pid=2,fd=6))
LISTEN 0      128             [::1]:631          [::]:*    users:(("cupsd",pid=9,fd=7))
"""


def test_parse_ss_with_and_without_header(probe):
    old = probe.parse_ss(OLD_SS, "tcp")
    assert [(l["addr"], l["port"], l["public"], l["process"]) for l in old] == [
        ("*", 80, True, "docker-proxy"), ("127.0.0.1", 3306, False, "mysqld"), ("::", 443, True, "docker-proxy")]
    new = probe.parse_ss(NEW_SS, "tcp")
    assert [(l["addr"], l["port"], l["public"], l["process"]) for l in new] == [
        ("0.0.0.0", 80, True, "nginx"), ("::1", 631, False, "cupsd")]


def test_ephemeral_range_is_read(probe, tmp_path):
    f = tmp_path / "ip_local_port_range"
    f.write_text("32768\t60999\n")
    assert probe.ephemeral_range(str(f)) == [32768, 60999]
    f.write_text("garbage\n")
    assert probe.ephemeral_range(str(f)) is None
    assert probe.ephemeral_range(str(tmp_path / "missing")) is None


def test_audit_data_sends_the_ephemeral_range(probe, monkeypatch):
    for name in ("users", "ssh_keys", "sudoers", "sshd_config", "logins", "fail2ban", "listeners", "firewall", "certs",
                 "updates"):
        monkeypatch.setattr(probe, name, lambda *a, **k: {})
    monkeypatch.setattr(probe, "ephemeral_range", lambda: [10000, 65535])
    assert probe.audit_data({})["ephemeral"] == [10000, 65535]


def test_listeners_retry_without_H(probe, monkeypatch):
    calls = []

    def run(cmd, timeout=60, ok=(0,)):
        calls.append(cmd)
        if "-H" in cmd[1]:
            return None          # ss151103: "ss: invalid option -- 'H'"
        return OLD_SS if cmd[1] == "-tlnp" else ""
    monkeypatch.setattr(probe, "run", run)
    got = probe.listeners()
    assert [l["port"] for l in got] == [80, 443, 3306]
    assert calls == [["ss", "-Htlnp"], ["ss", "-tlnp"], ["ss", "-Hulnp"], ["ss", "-ulnp"]]


def test_empty_listeners_are_an_error(probe, monkeypatch):
    monkeypatch.setattr(probe.shutil, "which", lambda t, *a, **k: "/usr/bin/" + t)
    probe.CAPS.clear()
    probe.classify({"listeners": []}, {"as_root": True})
    assert probe.CAPS["listeners"] == {"status": "error", "reason": "ss listed no listening socket"}


DUMP = """# configuration file /etc/nginx/nginx.conf:
http { include /etc/nginx/sites-enabled/*; }

# configuration file /etc/nginx/sites-enabled/shop:
server { listen 443 ssl; server_name shop.ro; root /var/www/shop; }
# a comment: # configuration file /etc/nginx/fake: is not a marker here
server { listen 80; server_name www.shop.ro; }

# configuration file /etc/nginx/sites-enabled/api:
server { listen 443 ssl; server_name api.ro; location / { proxy_pass http://127.0.0.1:9000; } }
"""


def _script(tmp_path, body):
    s = tmp_path / "fake-tool"
    s.write_text(f"#!{sys.executable}\n{body}\n")
    s.chmod(0o755)
    return [str(s)]


def test_nginx_dump_is_parsed_as_data(probe, tmp_path):
    cmd = _script(tmp_path, f"import sys\nsys.stderr.write('nginx: syntax is ok\\n')\nsys.stdout.write({DUMP!r})")
    files = probe.nginx_dump(cmd)
    assert [f for f, _ in files] == ["/etc/nginx/nginx.conf", "/etc/nginx/sites-enabled/shop",
                                     "/etc/nginx/sites-enabled/api"]
    got = [v for f, text in files for v in probe.nginx_vhosts(f, text)]
    assert [(v["file"], v["names"]) for v in got] == [("/etc/nginx/sites-enabled/shop", ["shop.ro"]),
                                                      ("/etc/nginx/sites-enabled/shop", ["www.shop.ro"]),
                                                      ("/etc/nginx/sites-enabled/api", ["api.ro"])]
    assert got[2]["proxy_pass"] == ["http://127.0.0.1:9000"]


def test_nginx_dump_bounded(probe, tmp_path, monkeypatch):
    assert probe.nginx_dump(_script(tmp_path, "import sys\nsys.stdout.write('x')\nsys.exit(1)")) is None
    assert probe.nginx_dump(_script(tmp_path, "print('no markers')")) is None
    monkeypatch.setattr(probe, "NGINX_DUMP_LIMIT", 1000)
    big = _script(tmp_path, "import sys\nsys.stdout.write('# configuration file /a:\\n' + 'x' * 5000)")
    assert probe.capture(big, 10, 1000) is None
    slow = _script(tmp_path, "import time\ntime.sleep(30)")
    assert probe.capture(slow, 1, 1000) is None


def _as_root_with_nginx(probe, monkeypatch, dump):
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    monkeypatch.setattr(probe.shutil, "which", lambda t, *a, **k: "/usr/sbin/nginx" if t == "nginx" else None)
    monkeypatch.setattr(probe, "nginx_dump", lambda cmd=None: dump)
    monkeypatch.setattr(probe, "NGINX_CONF", [])
    monkeypatch.setattr(probe, "APACHE_CONF", [])
    monkeypatch.setattr(probe, "web_processes", lambda proc="/proc": [])


def test_vhosts_from_nginx_T_as_root(probe, monkeypatch):
    _as_root_with_nginx(probe, monkeypatch, [("/etc/nginx/sites-enabled/shop", "server { server_name shop.ro; }")])
    got = probe.vhosts()
    assert [v["names"] for v in got] == [["shop.ro"]]
    probe.CAPS.clear()
    probe.classify({"vhosts": got}, {"as_root": True})
    assert probe.CAPS["vhosts"] == {"status": "ok", "reason": "from nginx -T"}


def test_group_writable_sites_enabled_is_not_trusted(probe, tmp_path, monkeypatch):
    """meridian: sites-enabled 0775 root:root with symlinks: the walk refuses them and says why."""
    monkeypatch.setattr(probe, "ROOT_UID", os.getuid())
    avail = tmp_path / "sites-available"
    avail.mkdir()
    (avail / "shop").write_text("server { server_name shop.ro; }")
    en = tmp_path / "sites-enabled"
    en.mkdir()
    os.symlink(avail / "shop", en / "shop")
    os.chmod(en, 0o775)
    assert probe.vhosts([str(en / "*")], []) == []
    assert probe.VHOST_INFO["refused"] == [(str(en / "shop"), f"group-writable dir {en}")]
    probe.CAPS.clear()
    probe.classify({"vhosts": []}, {"as_root": True})
    assert probe.CAPS["vhosts"]["status"] == "denied"
    assert probe.CAPS["vhosts"]["reason"].startswith(f"not trusted (group-writable dir {en}): 1 file(s)")
    os.chmod(en, 0o755)                     # the same tree in a 0755 dir is read
    assert [v["names"] for v in probe.vhosts([str(en / "*")], [])] == [["shop.ro"]]


def test_web_server_without_vhosts_is_an_error(probe, monkeypatch):
    monkeypatch.setattr(probe.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(probe, "NGINX_CONF", [])
    monkeypatch.setattr(probe, "APACHE_CONF", [])
    monkeypatch.setattr(probe, "web_processes",
                        lambda proc="/proc": [{"pid": 5, "name": "apache2", "container": "1150e7515907", "own_ns": False}])
    assert probe.vhosts() == []
    probe.CAPS.clear()
    probe.classify({"vhosts": []}, {"as_root": False})
    assert probe.CAPS["vhosts"] == {"status": "error",
                                    "reason": "apache2 (container 1150e7515907) runs but no vhost was read"}
    probe.VHOST_INFO.clear()
    probe.CAPS.clear()
    probe.classify({"vhosts": []}, {"as_root": False})
    assert probe.CAPS["vhosts"]["status"] == "empty"


APACHE_S = """VirtualHost configuration:
*:80                   birch.example (/etc/apache2/sites-enabled/000-default.conf:1)
*:443                  is a NameVirtualHost
         default server shop.ro (/etc/apache2/sites-enabled/shop-ssl.conf:2)
         port 443 namevhost shop.ro (/etc/apache2/sites-enabled/shop-ssl.conf:2)
                 alias www.shop.ro
ServerRoot: "/etc/apache2"
"""


def test_apache_dump(probe, tmp_path):
    cmd = _script(tmp_path, f"import sys\nsys.stdout.write({APACHE_S!r})")
    got = probe.apache_dump([cmd])
    assert [(v["file"], v["names"], v["listen"]) for v in got] == [
        ("/etc/apache2/sites-enabled/000-default.conf", ["birch.example"], ["*:80"]),
        ("/etc/apache2/sites-enabled/shop-ssl.conf", ["shop.ro", "www.shop.ro"], ["*:443"])]
    assert probe.apache_dump([["/nonexistent/apache2ctl", "-S"]]) is None


def _fake_proc(tmp_path, own_ns="mnt:[1]"):
    proc = tmp_path / "proc"
    (proc / "self" / "ns").mkdir(parents=True)
    os.symlink(own_ns, proc / "self" / "ns" / "mnt")
    cid = "1150e75159070c88b85b6359a5219155ca3cb1d079c6bba8e286ab25e8ba1a3f"
    for pid, comm, ppid, ns in ((1, "init", 0, "mnt:[1]"), (4979, "apache2", 4978, "mnt:[9]"),
                                (4980, "apache2", 4979, "mnt:[9]"), (700, "nginx", 1, "mnt:[1]"),
                                (701, "nginx", 700, "mnt:[1]")):
        d = proc / str(pid)
        (d / "ns").mkdir(parents=True)
        (d / "comm").write_text(comm + "\n")
        (d / "stat").write_text(f"{pid} ({comm}) S {ppid} 1 1\n")
        (d / "cgroup").write_text(f"11:devices:/docker/{cid}\n" if comm == "apache2" else "0::/init.scope\n")
        os.symlink(ns, d / "ns" / "mnt")
    return proc


def test_web_processes(probe, tmp_path):
    got = probe.web_processes(str(_fake_proc(tmp_path)))
    assert got == [{"pid": 700, "name": "nginx", "container": None, "own_ns": True},
                   {"pid": 4979, "name": "apache2", "container": "1150e7515907", "own_ns": False}]


def test_container_vhosts_resolve_inside_the_container(probe, tmp_path, monkeypatch):
    """birch: apache2 runs in a docker container; its config is read through /proc/<pid>/root."""
    monkeypatch.setattr(probe, "ROOT_UID", os.getuid())
    root = tmp_path / "proc" / "4979" / "root"
    avail = root / "etc" / "apache2" / "sites-available"
    avail.mkdir(parents=True)
    (avail / "000-default.conf").write_text("<VirtualHost *:80>\n ServerName birch.example\n DocumentRoot /var/www/html\n</VirtualHost>\n")
    (avail / "abs.conf").write_text("<VirtualHost *:443>\n ServerName abs.ro\n</VirtualHost>\n")
    en = root / "etc" / "apache2" / "sites-enabled"
    en.mkdir()
    os.symlink("../sites-available/000-default.conf", en / "000-default.conf")
    os.symlink("/etc/apache2/sites-available/abs.conf", en / "abs.conf")        # absolute: inside the container
    os.symlink("../../../../../../etc/passwd", en / "escape.conf")              # leaves the root: skipped
    (en / "plain.conf").write_text("<VirtualHost *:8080>\n ServerName plain.ro\n</VirtualHost>\n")
    got = probe.container_vhosts(str(tmp_path / "proc" / "4979"), "apache2", "container 1150e7515907")
    assert [(v["file"], v["names"]) for v in got] == [
        ("container 1150e7515907:/etc/apache2/sites-enabled/000-default.conf", ["birch.example"]),
        ("container 1150e7515907:/etc/apache2/sites-enabled/abs.conf", ["abs.ro"]),
        ("container 1150e7515907:/etc/apache2/sites-enabled/plain.conf", ["plain.ro"])]
    assert got[0]["root"] == "/var/www/html"
    assert probe.container_vhosts(str(tmp_path / "proc" / "nope"), "apache2", "x") == []


# --- Sentinel: empty where something is expected is a gap ----------------------------------------

def test_sentinel_counts_expected_empties_as_gaps(tmp_path):
    from sentinel import probeapi
    from sentinel.config import Settings
    s = Settings(db_path=tmp_path / "data" / "s.db")
    d = probeapi.data_dir(s) / "probe" / "birch" / "20261125T010000Z"
    (d / "host").mkdir(parents=True)
    (d / "capabilities.json").write_text(json.dumps({"collectors": {
        "listeners": {"status": "empty", "reason": ""}, "vhosts": {"status": "empty", "reason": ""},
        "certs": {"status": "empty", "reason": ""}}}))
    caps = probeapi.capabilities(s, "birch")
    assert [(g["name"], g["reason"]) for g in caps["gaps"]] == [
        ("listeners", "no listening socket found: every server has some")]
    (d / "host" / "facts.json").write_text(json.dumps({"listeners": [{"port": 443, "process": "docker-proxy"}],
                                                       "services": {}}))
    caps = probeapi.capabilities(s, "birch")
    assert [(g["name"], g["reason"]) for g in caps["gaps"]] == [
        ("listeners", "no listening socket found: every server has some"),
        ("vhosts", "no vhost read although port 443 is listening")]
    assert caps["counts"]["empty"] == 3
    (d / "host" / "facts.json").write_text(json.dumps({"listeners": [], "services": {"nginx": "nginx/1.22"}}))
    assert probeapi.capabilities(s, "birch")["gaps"][1]["reason"] == "no vhost read although nginx is installed"
    (d / "host" / "facts.json").write_text("[1, 2]")
    assert len(probeapi.capabilities(s, "birch")["gaps"]) == 1


def test_proxy_pass_userinfo_masked(probe):
    """Review M8: user:password@ in a proxy target never leaves the server."""
    ng = probe.nginx_vhosts("/x", "server { server_name a; location / { proxy_pass http://bob:s3cr@t@10.0.0.1:8080/app; } }")
    assert ng[0]["proxy_pass"] == ["http://***@10.0.0.1:8080/app"]
    ap = probe.apache_vhosts("/y", "<VirtualHost *:80>\nServerName b\nProxyPass / https://u:p@backend/\n"
                                   "ProxyPass /keep http://backend/a@b\n</VirtualHost>")
    assert ap[0]["proxy_pass"] == ["https://***@backend/", "http://backend/a@b"]
