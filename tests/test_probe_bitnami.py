"""Probe 1.3: vhosts of Bitnami and official httpd images, read through /proc/<pid>/root."""
import os

import pytest

from tests.test_probe import probe  # noqa: F401

LABEL = "container 1150e7515907"
TESTLINK = """<VirtualHost 127.0.0.1:8080 _default_:8080>
  ServerName testlink.example.ro
  ServerAlias *
  DocumentRoot /opt/bitnami/testlink
  <Directory "/opt/bitnami/testlink">
    AllowOverride None
  </Directory>
</VirtualHost>
"""
TESTLINK_HTTPS = TESTLINK.replace("8080", "8443").replace("testlink.example.ro", "secure.example.ro")


@pytest.fixture
def ctr(probe, tmp_path, monkeypatch):
    """A fake /proc/4979 whose root is a container filesystem; VHOST_INFO reset."""
    monkeypatch.setattr(probe, "ROOT_UID", os.getuid())
    probe.VHOST_INFO.clear()
    pid = tmp_path / "proc" / "4979"
    (pid / "root").mkdir(parents=True)
    return pid


def _put(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def _got(probe, pid, name="httpd"):
    return [(v["file"], v["names"], v["root"]) for v in probe.container_vhosts(str(pid), name, LABEL)]


# ------------------------------------------------------------------ B4: image layouts

def test_container_vhosts_read_bitnami_layout(probe, ctr):
    vh = "opt/bitnami/apache/conf/vhosts"
    _put(ctr / "root", f"{vh}/testlink-vhost.conf", TESTLINK)
    _put(ctr / "root", f"{vh}/testlink-https-vhost.conf", TESTLINK_HTTPS)
    _put(ctr / "root", f"{vh}/README", "<VirtualHost *:1>\n ServerName no.example.ro\n</VirtualHost>\n")
    got = _got(probe, ctr)
    assert (f"{LABEL}:/{vh}/testlink-vhost.conf", ["testlink.example.ro", "*"], "/opt/bitnami/testlink") in got
    assert (f"{LABEL}:/{vh}/testlink-https-vhost.conf", ["secure.example.ro", "*"], "/opt/bitnami/testlink") in got
    assert not any("no.example.ro" in v[1] for v in got)          # only *.conf


def test_container_vhosts_read_bitnami_default(probe, ctr):
    _put(ctr / "root", "opt/bitnami/apache/conf/bitnami/bitnami.conf",
         "<VirtualHost _default_:80>\n  DocumentRoot \"/opt/bitnami/apache/htdocs\"\n</VirtualHost>\n")
    got = _got(probe, ctr)
    assert got == [(f"{LABEL}:/opt/bitnami/apache/conf/bitnami/bitnami.conf", [], "/opt/bitnami/apache/htdocs")]


def test_container_vhosts_refuse_bitnami_symlink(probe, ctr):
    vh = ctr / "root" / "opt/bitnami/apache/conf/vhosts"
    _put(ctr / "root", "elsewhere/evil.conf", TESTLINK)
    vh.mkdir(parents=True)
    os.symlink("/elsewhere/evil.conf", vh / "evil.conf")
    os.chmod(vh, 0o775)              # bitnami makes its conf group-writable (it runs as uid 1001, gid 0)
    got = _got(probe, ctr)
    assert got == []
    assert probe.VHOST_INFO["refused"] == [(f"{LABEL}:/opt/bitnami/apache/conf/vhosts/evil.conf",
                                            "group-writable dir")]


def test_container_vhosts_read_official_httpd_extra(probe, ctr):
    _put(ctr / "root", "usr/local/apache2/conf/extra/httpd-vhosts.conf",
         "<VirtualHost *:80>\n  ServerName site.example.ro\n  DocumentRoot \"/usr/local/apache2/docs/site\"\n"
         "</VirtualHost>\n")
    _put(ctr / "root", "usr/local/apache2/conf/extra/httpd-ssl.conf.bak", TESTLINK)
    assert _got(probe, ctr) == [(f"{LABEL}:/usr/local/apache2/conf/extra/httpd-vhosts.conf",
                                 ["site.example.ro"], "/usr/local/apache2/docs/site")]


def test_container_vhosts_missing_dirs_are_silent(probe, ctr):
    assert _got(probe, ctr) == []
    assert probe.VHOST_INFO.get("refused", []) == []


def test_vhosts_no_gap_for_bitnami_httpd(probe, ctr, monkeypatch):
    _put(ctr / "root", "opt/bitnami/apache/conf/vhosts/testlink-vhost.conf", TESTLINK)
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    monkeypatch.setattr(probe, "NGINX_CONF", [])
    monkeypatch.setattr(probe, "APACHE_CONF", [])
    monkeypatch.setattr(probe, "nginx_dump", lambda cmd=None: None)
    monkeypatch.setattr(probe, "apache_dump", lambda cmds=None: None)
    monkeypatch.setattr(probe, "container_vhosts",
                        lambda pid, name, label, *a, real=probe.container_vhosts: real(str(ctr), name, label, *a))
    monkeypatch.setattr(probe, "web_processes",
                        lambda proc="/proc": [{"pid": 4979, "name": "httpd", "container": "1150e7515907",
                                               "own_ns": False}])
    got = probe.vhosts()
    assert [v["names"][0] for v in got] == ["testlink.example.ro"]
    probe.CAPS.clear()
    probe.classify({"vhosts": got}, {"as_root": True})
    assert probe.CAPS["vhosts"]["status"] == "ok"


# ------------------------------------------------------------------ B5: container short id

def _fake_docker(probe, monkeypatch, cid, **extra):
    import json as _json
    ps = _json.dumps({"ID": cid, "Names": "testlink", "Image": "bitnami/testlink:1.9", "Status": "Up",
                      "CreatedAt": "x", "Ports": "", "Labels": ""})
    inspect = _json.dumps({"name": "/testlink", "image_id": "sha256:" + "b" * 64, "workdir": None,
                           "config_files": None, "networks": ["bridge", ""], "env": ["VIRTUAL_HOST=t.ro", ""],
                           **extra})
    seen = []
    monkeypatch.setattr(probe.shutil, "which", lambda *a, **k: "/usr/bin/docker")
    monkeypatch.setattr(probe, "run_out", lambda cmd, *a, **k: (seen.append(cmd) or 0,
                                                                ps if cmd[1] == "ps" else inspect))
    return probe.docker_facts({"docker": True})["containers"][0]


def test_docker_facts_keep_short_id(probe, monkeypatch):
    c = _fake_docker(probe, monkeypatch, "1150e75159070c88b85b6359a5219155ca3cb1d079c6bba8e286ab25e8ba1a3f")
    assert c["id"] == "1150e7515907"
    assert c["name"] == "testlink"


@pytest.mark.parametrize("cid", ["", None, "XYZ", "1150e751590", "1150e7515907;rm", 123, "g" * 64])
def test_docker_facts_drop_bad_id(probe, monkeypatch, cid):
    assert "id" not in _fake_docker(probe, monkeypatch, cid)


# ------------------------------------------------------------------ B10: httpd.conf includes, ${VAR} roots

BITNAMI_HTTPD = """ServerRoot "/opt/bitnami/apache"
Listen 8080
# Include "conf/never/*.conf"
Include "/opt/bitnami/apache/conf/extra/httpd-default.conf"
Include "conf/deflate.conf"
IncludeOptional "/opt/bitnami/apache/conf/sites/*.conf"
"""


def test_container_vhosts_follow_httpd_conf_includes(probe, ctr):
    r = ctr / "root"
    _put(r, "opt/bitnami/apache/conf/httpd.conf", BITNAMI_HTTPD)
    _put(r, "opt/bitnami/apache/conf/extra/httpd-default.conf", "Timeout 60\n")
    _put(r, "opt/bitnami/apache/conf/deflate.conf", "Include conf/custom/app.conf\n")
    _put(r, "opt/bitnami/apache/conf/custom/app.conf", TESTLINK.replace("testlink.example.ro", "app.example.ro"))
    _put(r, "opt/bitnami/apache/conf/sites/one.conf", TESTLINK)
    _put(r, "opt/bitnami/apache/conf/never/x.conf", TESTLINK.replace("testlink.example.ro", "never.example.ro"))
    names = [v[1][0] for v in _got(probe, ctr)]
    assert sorted(names) == ["app.example.ro", "testlink.example.ro"]


def test_container_vhosts_file_read_once(probe, ctr):
    r = ctr / "root"
    _put(r, "opt/bitnami/apache/conf/httpd.conf", 'IncludeOptional "conf/vhosts/*.conf"\n')
    _put(r, "opt/bitnami/apache/conf/vhosts/testlink-vhost.conf", TESTLINK)
    assert [v[1][0] for v in _got(probe, ctr)] == ["testlink.example.ro"]


def test_container_include_cannot_escape_root(probe, ctr, tmp_path):
    r = ctr / "root"
    _put(tmp_path, "outside.conf", TESTLINK.replace("testlink.example.ro", "outside.example.ro"))
    _put(r, "opt/bitnami/apache/conf/httpd.conf",
         "Include ../../../../../../../outside.conf\nInclude /../../../outside.conf\n"
         f"Include {tmp_path}/outside.conf\n")
    assert _got(probe, ctr) == []


def test_container_include_loop_and_depth_limited(probe, ctr):
    r = ctr / "root"
    _put(r, "opt/bitnami/apache/conf/httpd.conf", "Include conf/a.conf\n")
    _put(r, "opt/bitnami/apache/conf/a.conf", "Include conf/a.conf\nInclude conf/b.conf\n")
    _put(r, "opt/bitnami/apache/conf/b.conf", "Include conf/c.conf\n")
    _put(r, "opt/bitnami/apache/conf/c.conf", "Include conf/d.conf\n")
    _put(r, "opt/bitnami/apache/conf/d.conf", "Include conf/e.conf\n")
    _put(r, "opt/bitnami/apache/conf/e.conf", TESTLINK)
    assert _got(probe, ctr) == []          # e.conf is 5 includes deep: past the limit


def test_container_include_wildcard_dir_is_skipped(probe, ctr):
    r = ctr / "root"
    _put(r, "opt/bitnami/apache/conf/httpd.conf", "Include conf/*/x.conf\n")
    _put(r, "opt/bitnami/apache/conf/a/x.conf", TESTLINK)
    assert _got(probe, ctr) == []


def test_container_conf_dir_trusted_symlink_followed_inside_root(probe, ctr):
    """bitnami: /opt/bitnami/apache/conf may be a root-made link to /bitnami/apache/conf."""
    r = ctr / "root"
    _put(r, "bitnami/apache/conf/vhosts/testlink-vhost.conf", TESTLINK)
    (r / "opt/bitnami/apache").mkdir(parents=True)
    os.symlink("/bitnami/apache/conf", r / "opt/bitnami/apache/conf")
    got = _got(probe, ctr)
    assert got == [(f"{LABEL}:/opt/bitnami/apache/conf/vhosts/testlink-vhost.conf",
                    ["testlink.example.ro", "*"], "/opt/bitnami/testlink")]


def test_container_conf_dir_untrusted_symlink_not_followed(probe, ctr):
    r = ctr / "root"
    _put(r, "bitnami/apache/conf/vhosts/testlink-vhost.conf", TESTLINK)
    (r / "opt/bitnami/apache").mkdir(parents=True)
    os.symlink("/bitnami/apache/conf", r / "opt/bitnami/apache/conf")
    os.chmod(r / "opt/bitnami/apache", 0o775)
    assert _got(probe, ctr) == []


def test_container_conf_dir_symlink_cannot_escape(probe, ctr, tmp_path):
    r = ctr / "root"
    _put(tmp_path, "out/vhosts/testlink-vhost.conf", TESTLINK)
    (r / "opt/bitnami/apache").mkdir(parents=True)
    os.symlink("../../../../out", r / "opt/bitnami/apache/conf")
    assert _got(probe, ctr) == []


UVDESK = """<VirtualHost *:80>
    ServerName helpdesk.example.ro
    DocumentRoot ${ABSOLUTE_APACHE_DOCUMENT_ROOT}
</VirtualHost>
<VirtualHost *:81>
    ServerName pw.example.ro
    DocumentRoot ${DB_PASSWORD}
</VirtualHost>
<VirtualHost *:82>
    ServerName odd.example.ro
    DocumentRoot "${ODD}/x"
</VirtualHost>
<VirtualHost *:83>
    ServerName def.example.ro
    DocumentRoot "${SITE_DIR}/public"
</VirtualHost>
"""


def _environ(pid, **env):
    (pid / "environ").write_bytes(b"\0".join(f"{k}={v}".encode() for k, v in env.items()) + b"\0")


def test_container_docroot_env_resolved(probe, ctr):
    _put(ctr / "root", "etc/apache2/sites-enabled/000-default.conf", "Define SITE_DIR /srv/site\n" + UVDESK)
    (ctr / "root" / "var/www/uvdesk/public").mkdir(parents=True)
    (ctr / "root" / "hunter2").mkdir()
    _environ(ctr, ABSOLUTE_APACHE_DOCUMENT_ROOT="/var/www/uvdesk/public", DB_PASSWORD="/hunter2",
             ODD="/a b")
    roots = {v[1][0]: v[2] for v in _got(probe, ctr, "apache2")}
    assert roots["helpdesk.example.ro"] == "/var/www/uvdesk/public"
    assert roots["def.example.ro"] == "/srv/site/public"
    # a secret-looking name or a value that is not a plain path is never put in the bundle
    assert roots["pw.example.ro"] == "${DB_PASSWORD}"
    assert roots["odd.example.ro"] == "${ODD}/x"


def test_container_docroot_env_missing_stays_raw(probe, ctr):
    _put(ctr / "root", "etc/apache2/sites-enabled/000-default.conf", UVDESK)
    roots = {v[1][0]: v[2] for v in _got(probe, ctr, "apache2")}
    assert roots["helpdesk.example.ro"] == "${ABSOLUTE_APACHE_DOCUMENT_ROOT}"



def test_container_vhosts_byte_budget(probe, ctr, monkeypatch):
    """A container cannot make the probe hold hundreds of MB: reading stops past CONTAINER_BYTES_MAX."""
    monkeypatch.setattr(probe, "CONTAINER_BYTES_MAX", 3 * probe.CONTAINER_FILE_COST + 10)
    vh = "opt/bitnami/apache/conf/vhosts"
    for i in range(8):
        _put(ctr / "root", f"{vh}/v{i}.conf", TESTLINK.replace("testlink.example.ro", f"t{i}.example.ro"))
    names = [v[1][0] for v in _got(probe, ctr)]
    assert names == ["t0.example.ro", "t1.example.ro", "t2.example.ro"]


def test_docker_facts_keep_container_ips(probe, monkeypatch):
    """Host vhosts proxying to a container IP are placed in its project (Sentinel insights)."""
    c = _fake_docker(probe, monkeypatch, "1150e7515907", ips=["172.18.0.5", "", "fd00::5", "not-an-ip", "10.0.0.1;x"])
    assert c["ips"] == ["172.18.0.5", "fd00::5"]


def test_docker_facts_no_ips_key_when_none(probe, monkeypatch):
    assert "ips" not in _fake_docker(probe, monkeypatch, "1150e7515907", ips=["", ""])


# ------------------------------------------------------------------ review round 3 (I-3, M-1, M-2, M-3)

def test_container_docroot_env_only_existing_dir(probe, ctr):
    """M-1: an environment value is used only when it is a directory inside the container (a password
    never is one); a value that is no such directory stays ${VAR}."""
    conf = ("<VirtualHost *:80>\nServerName a.example.ro\nDocumentRoot ${ABSOLUTE_APACHE_DOCUMENT_ROOT}\n</VirtualHost>\n"
            "<VirtualHost *:81>\nServerName b.example.ro\nDocumentRoot ${SMTP_PW}\n</VirtualHost>\n"
            "<VirtualHost *:82>\nServerName c.example.ro\nDocumentRoot ${MAIL_FROM}\n</VirtualHost>\n"
            "<VirtualHost *:83>\nServerName d.example.ro\nDocumentRoot ${API_DIR}\n</VirtualHost>\n")
    _put(ctr / "root", "etc/apache2/sites-enabled/000-default.conf", conf)
    (ctr / "root" / "9j+abc").mkdir()
    (ctr / "root" / "apidir").mkdir()
    _environ(ctr, ABSOLUTE_APACHE_DOCUMENT_ROOT="/var/www/uvdesk/public", SMTP_PW="/9j+abc",
             MAIL_FROM="/hunter2+Secret=", API_DIR="/apidir")
    roots = {v[1][0]: v[2] for v in _got(probe, ctr, "apache2")}
    assert roots == {"a.example.ro": "${ABSOLUTE_APACHE_DOCUMENT_ROOT}", "b.example.ro": "${SMTP_PW}",
                     "c.example.ro": "${MAIL_FROM}", "d.example.ro": "${API_DIR}"}
    (ctr / "root" / "var/www/uvdesk/public").mkdir(parents=True)
    roots = {v[1][0]: v[2] for v in _got(probe, ctr, "apache2")}
    assert roots["a.example.ro"] == "/var/www/uvdesk/public"


def test_container_include_env_value_must_be_dir(probe, ctr):
    r = ctr / "root"
    _put(r, "opt/bitnami/apache/conf/httpd.conf", "Include ${APP_CONF}/*.conf\n")
    _put(r, "srv/conf/a.conf", TESTLINK)
    _environ(ctr, APP_CONF="/srv/conf")
    assert [v[1][0] for v in _got(probe, ctr)] == ["testlink.example.ro"]
    _environ(ctr, APP_CONF="/srv/nothere")
    assert _got(probe, ctr) == []


def test_container_include_into_proc_sys_dev_dropped(probe, ctr):
    """M-2: procfs/sysfs/dev files of the container are never read through an Include."""
    r = ctr / "root"
    for d in ("proc", "sys", "dev"):
        _put(r, f"{d}/x.conf", TESTLINK)
    _put(r, "opt/bitnami/apache/conf/httpd.conf",
         "Include /proc/x.conf\nInclude /sys/*.conf\nIncludeOptional /dev/x.conf\nInclude ../../../dev/x.conf\n"
         "Include /opt/../proc/x.conf\n")
    assert _got(probe, ctr) == []


def test_container_repeated_include_globbed_once(probe, ctr, monkeypatch):
    """I-3: the same Include line repeated is looked at once."""
    r = ctr / "root"
    _put(r, "opt/bitnami/apache/conf/httpd.conf", 'Include "conf/sites/*.conf"\n' * 200)
    _put(r, "opt/bitnami/apache/conf/sites/one.conf", TESTLINK)
    calls = []
    real = probe._container_glob
    monkeypatch.setattr(probe, "_container_glob", lambda root, d, *a, **k: calls.append(d) or real(root, d, *a, **k))
    assert [v[1][0] for v in _got(probe, ctr)] == ["testlink.example.ro"]
    assert calls.count("opt/bitnami/apache/conf/sites") == 1


def _count_reads(probe, monkeypatch):
    n = []
    real = probe.read_at
    monkeypatch.setattr(probe, "read_at", lambda *a, **k: n.append(1) or real(*a, **k))
    return n


def test_container_empty_files_still_cost(probe, ctr, monkeypatch):
    """I-3: every file read costs at least CONTAINER_FILE_COST, an empty one included."""
    monkeypatch.setattr(probe, "CONTAINER_BYTES_MAX", 5 * probe.CONTAINER_FILE_COST)
    r = ctr / "root"
    for i in range(50):
        _put(r, f"opt/bitnami/apache/conf/vhosts/e{i:02}.conf", "")
    reads = _count_reads(probe, monkeypatch)
    assert _got(probe, ctr) == []
    assert len(reads) <= 6
    assert probe.VHOST_INFO["cut"] == [(LABEL, "more than 20 KB of text")]


def test_container_stops_at_file_cap(probe, ctr, monkeypatch):
    """I-3: past CONTAINER_FILES_MAX nothing more is read (not read and then thrown away)."""
    monkeypatch.setattr(probe, "CONTAINER_FILES_MAX", 3)
    r = ctr / "root"
    _put(r, "opt/bitnami/apache/conf/httpd.conf", "IncludeOptional conf/sites/*.conf\n" + "".join(
        f"Include conf/sites/s{i}.conf\n" for i in range(30)))
    for i in range(30):
        _put(r, f"opt/bitnami/apache/conf/sites/s{i}.conf", TESTLINK.replace("testlink.example.ro", f"s{i}.example.ro"))
    reads = _count_reads(probe, monkeypatch)
    got = _got(probe, ctr)
    assert len(got) <= 3 and len(reads) <= 4
    assert probe.VHOST_INFO["cut"] == [(LABEL, "more than 3 files")]


def test_container_stops_at_open_cap(probe, ctr, monkeypatch):
    monkeypatch.setattr(probe, "CONTAINER_OPENS_MAX", 10)
    r = ctr / "root"
    _put(r, "opt/bitnami/apache/conf/httpd.conf", "".join(f"Include conf/missing{i}/*.conf\n" for i in range(100)))
    calls = []
    real = probe._container_open
    monkeypatch.setattr(probe, "_container_open", lambda *a, **k: calls.append(1) or real(*a, **k))
    assert _got(probe, ctr) == []
    assert len(calls) <= 12
    assert probe.VHOST_INFO["cut"] == [(LABEL, "more than 10 opens")]


def test_container_deadline(probe, ctr, monkeypatch):
    """I-3: one container gets at most CONTAINER_SECONDS; then reading stops and the cut is reported."""
    monkeypatch.setattr(probe, "CONTAINER_SECONDS", -1)
    _put(ctr / "root", "opt/bitnami/apache/conf/vhosts/testlink-vhost.conf", TESTLINK)
    assert _got(probe, ctr) == []
    assert probe.VHOST_INFO["cut"] == [(LABEL, "more than -1 s")]


def test_container_listing_capped(probe, ctr, monkeypatch):
    """M-3: a directory with a huge number of names is listed up to EXPAND_LIST_MAX entries."""
    monkeypatch.setattr(probe, "EXPAND_LIST_MAX", 5)
    for i in range(12):
        _put(ctr / "root", f"opt/bitnami/apache/conf/vhosts/v{i:02}.conf",
             TESTLINK.replace("testlink.example.ro", f"v{i}.example.ro"))
    assert len(_got(probe, ctr)) == 5
    assert probe.VHOST_INFO["cut"] == [(f"{LABEL}:/opt/bitnami/apache/conf/vhosts", "more than 5 entries")]


def test_vhosts_capability_mentions_cut(probe, monkeypatch):
    probe.CAPS.clear()
    probe.VHOST_INFO.clear()
    probe.VHOST_INFO.update(sources=["httpd in container 1150e7515907"], refused=[], web=[],
                            cut=[(LABEL, "more than 20 s")])
    probe.classify({"vhosts": [{"server": "apache", "names": ["a.ro"]}]}, {}, None)
    assert probe.CAPS["vhosts"]["status"] == "ok"
    assert "cut short: container 1150e7515907 (more than 20 s)" in probe.CAPS["vhosts"]["reason"]


# ------------------------------------------------------------------ review round 2


def _two_containers(probe, ctr, monkeypatch):
    _put(ctr / "root", "opt/bitnami/apache/conf/vhosts/testlink-vhost.conf", TESTLINK)
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    monkeypatch.setattr(probe, "NGINX_CONF", [])
    monkeypatch.setattr(probe, "APACHE_CONF", [])
    monkeypatch.setattr(probe, "nginx_dump", lambda cmd=None: None)
    monkeypatch.setattr(probe, "apache_dump", lambda cmds=None: None)
    real = probe.container_vhosts
    monkeypatch.setattr(probe, "container_vhosts", lambda pid, name, label, *a: real(str(ctr), name, label, *a))
    monkeypatch.setattr(probe, "web_processes", lambda proc="/proc": [
        {"pid": 4979, "name": "httpd", "container": "1150e7515907", "own_ns": False},
        {"pid": 4980, "name": "httpd", "container": "2250e7515907", "own_ns": False}])


def test_vhosts_overall_deadline_across_containers(probe, ctr, monkeypatch):
    """R2-M2: all containers together get VHOSTS_SECONDS; the ones left are recorded as cut, not read."""
    _two_containers(probe, ctr, monkeypatch)
    monkeypatch.setattr(probe, "VHOSTS_SECONDS", -1)
    assert probe.vhosts() == []
    assert probe.VHOST_INFO["cut"] == [("container 1150e7515907", "more than -1 s for all web servers"),
                                       ("container 2250e7515907", "more than -1 s for all web servers")]
    probe.CAPS.clear()
    probe.classify({"vhosts": []}, {"as_root": True})
    assert "cut short: container 1150e7515907 (more than -1 s for all web servers)" in probe.CAPS["vhosts"]["reason"]


def test_vhosts_overall_deadline_bounds_each_container(probe, ctr, monkeypatch):
    """R2-M2: a container started close to the overall deadline gets only what is left of it."""
    _two_containers(probe, ctr, monkeypatch)
    monkeypatch.setattr(probe, "VHOSTS_SECONDS", 1000)
    got = probe.container_vhosts("/proc/4979", "httpd", LABEL, probe.time.monotonic() - 1)
    assert got == [] and probe.VHOST_INFO["cut"] == [(LABEL, "more than 1000 s for all web servers")]


def test_vhosts_within_overall_deadline_read_all(probe, ctr, monkeypatch):
    _two_containers(probe, ctr, monkeypatch)
    assert [v["names"][0] for v in probe.vhosts()] == ["testlink.example.ro", "testlink.example.ro"]
    assert "cut" not in probe.VHOST_INFO


@pytest.mark.parametrize("target", ["/dev/vhost.conf", "/proc/1/vhost.conf", "/sys/vhost.conf"])
def test_container_trusted_link_into_proc_sys_dev_not_read(probe, ctr, target):
    """R2-M3: a root-made link in the image pointing into /dev, /proc or /sys is not followed there."""
    r = ctr / "root"
    _put(r, target.lstrip("/"), TESTLINK)
    (r / "opt/bitnami/apache/conf/vhosts").mkdir(parents=True)
    os.symlink(target, r / "opt/bitnami/apache/conf/vhosts/link.conf")
    assert _got(probe, ctr) == []
    _put(r, "opt/bitnami/apache/conf/httpd.conf", f"Include {target}\n")      # nor by an Include
    assert _got(probe, ctr) == []
