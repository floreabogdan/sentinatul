"""Probe 1.7: container network namespaces, protections, health, backups, clock skew, PolyShell, gitleaks rules."""
import json
import os
import time

from tests.test_probe import probe  # noqa: F401
from tests.test_probe_indicators import ME, fake_proc, make_site, tcp_line, web

CID = "ab" * 32


def _netns(proc, pid, inode):
    (proc / str(pid) / "ns").mkdir(parents=True, exist_ok=True)
    os.symlink(f"net:[{inode}]", proc / str(pid) / "ns" / "net")


def _container_proc(tmp_path):
    """pid 1 = host netns 100; pid 20 = a docker container in netns 200 (connects to 8.8.8.8:4444 and 1.1.1.1:443,
    listens on :3306); pid 21 = the same container (its netns is read once); pid 30 = a sandboxed service in netns 300."""
    host_tcp = tcp_line("0500000A:9C40", "04040808:01BB", "01", 0, 111)
    proc = fake_proc(tmp_path, {1: {"uid": 0, "comm": "systemd"}, 20: {"uid": 0, "comm": "php-fpm"},
                                21: {"uid": 0, "comm": "php-fpm"}, 30: {"uid": 0, "comm": "chronyd"}}, tcp=host_tcp)
    head = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    for pid, ns in ((1, 100), (20, 200), (21, 200), (30, 300)):
        _netns(proc, pid, ns)
    (proc / "20" / "cgroup").write_text(f"0::/system.slice/docker-{CID}.scope\n")
    (proc / "21" / "cgroup").write_text(f"0::/system.slice/docker-{CID}.scope\n")
    (proc / "30" / "cgroup").write_text("0::/system.slice/chronyd.service\n")
    ctr = (tcp_line("020011AC:9C40", "08080808:115C", "01", 33, 201)
           + tcp_line("020011AC:9C41", "01010101:01BB", "01", 33, 202)
           + tcp_line("00000000:0CEA", "00000000:0000", "0A", 999, 203)
           + tcp_line("020011AC:0CEA", "09090909:D431", "01", 999, 204))                 # inbound to :3306
    # pids of one namespace show the same table (whichever is listed first is read, once)
    for pid, tcp in ((20, ctr), (21, ctr), (30, tcp_line("0500000A:9C50", "02020202:01BB", "01", 0, 301))):
        (proc / str(pid) / "net").mkdir()
        (proc / str(pid) / "net" / "tcp").write_text(head + tcp)
        (proc / str(pid) / "net" / "tcp6").write_text(head)
    return proc


def test_container_netns_outbound_root(probe, tmp_path):
    proc = _container_proc(tmp_path)
    run = probe.Run({"indicators": {}}, tmp_path / "state", True, probe.Budget(), proc=str(proc),
                    containers={CID[:12]: "shop-php"})
    res = probe.area_network(run)
    assert run.netns == 2 and "2 container network(s)" in res["reason"]
    rows = {(r["container"], r["ip"], r["port"]) for r in run.outbound}
    assert rows == {("", "8.8.4.4", 443), ("shop-php", "8.8.8.8", 4444), ("shop-php", "1.1.1.1", 443),
                    ("netns 300 (chronyd)", "2.2.2.2", 443)}
    high = [f for f in run.findings if f["rule"] == "network-unusual-outbound"]
    assert [(f["path"], "container shop-php" in f["detail"]) for f in high] == [("8.8.8.8:4444", True)]
    # a container's listener and the connections it accepts are not outbound, not "unexpected listener"
    assert not [f for f in run.findings if f["rule"] == "network-unexpected-listener"]
    assert res["parts"] == []


def test_container_netns_not_visible_as_plain_user(probe, tmp_path):
    proc = _container_proc(tmp_path)
    run = probe.Run({"indicators": {}}, tmp_path / "state", False, probe.Budget(), proc=str(proc))
    res = probe.area_network(run)
    assert run.netns == 0 and all(r["container"] == "" for r in run.outbound)
    assert {"name": "container connections", "status": "needs-root"} in res["parts"]


def test_container_netns_without_host_ns_reads_nothing(probe, tmp_path):
    proc = _container_proc(tmp_path)
    os.unlink(proc / "1" / "ns" / "net")
    run = probe.Run({"indicators": {}}, tmp_path / "state", True, probe.Budget(), proc=str(proc))
    assert probe._netns_sockets(run) == []


def test_outbound_capped(probe, tmp_path):
    run = probe.Run({"indicators": {}}, tmp_path / "state", True, probe.Budget(), proc=str(tmp_path))
    for i in range(probe.OUTBOUND_MAX + 50):
        probe._add_outbound(run, "c", f"8.8.{i // 256}.{i % 256}", 443)
    probe._add_outbound(run, "c", "8.8.0.0", 443)
    assert len(run.outbound) == probe.OUTBOUND_MAX


def test_outbound_in_indicators_payload(probe, tmp_path):
    proc = _container_proc(tmp_path)
    payload = probe.run_indicators({"indicators": {"enabled": True}}, tmp_path / "state", True, probe.Budget(),
                                   [], proc=str(proc), containers={CID[:12]: "shop-php"})
    assert payload["netns"] == 2
    assert {"ip": "8.8.8.8", "port": 4444, "container": "shop-php"} in payload["outbound"]
    # the shape Sentinel's intel matcher reads (sentinel/intel.py _remotes): host rows are not containers
    got = {c["name"]: sorted(c["remote"]) for c in payload["containers"]}
    assert got == {"shop-php": ["1.1.1.1:443", "8.8.8.8:4444"], "netns 300 (chronyd)": ["2.2.2.2:443"]}


# ---------------------------------------------------------------- PolyShell

def test_polyshell_php_in_custom_options_any_extension(probe, tmp_path):
    root = make_site(tmp_path / "site")
    web(probe, tmp_path, root)                                             # baseline run
    d = root / "pub/media/custom_options/quote/a/b"
    d.mkdir(parents=True)
    (d / "abc123.jpg").write_bytes(b"\xff\xd8\xff<?php system($_GET['c']); ?>")
    (d / "clean.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\0" * 64)
    run, _ = web(probe, tmp_path, root)
    hits = [f for f in run.findings if f["rule"] == "polyshell-custom-options"]
    assert [(f["path"].split("/site/")[1], f["severity"], f["baseline"]) for f in hits] == [
        ("pub/media/custom_options/quote/a/b/abc123.jpg", "high", False)]


def test_polyshell_never_baseline(probe, tmp_path):
    root = make_site(tmp_path / "site")
    d = root / "pub/media/custom_options/quote"
    d.mkdir(parents=True)
    (d / "x.gif").write_bytes(b"GIF89a<?= `id` ?>")
    run, _ = web(probe, tmp_path, root)                                    # the first run: still reported
    hits = [f for f in run.findings if f["rule"] == "polyshell-custom-options"]
    assert len(hits) == 1 and hits[0]["baseline"] is False


# ---------------------------------------------------------------- gitleaks rules

def test_gitleaks_rules_match_and_prefilter(probe):
    samples = {
        "gitlab-token": b"token = 'glpat-" + b"Ab3dE6gH9jK2mN5pQ8sT" + b"'\n",
        "shopify-token": b"SHOPIFY=shpat_" + b"0123456789abcdef0123456789abcdef" + b"\n",
        "sendgrid-api-token": b"SG." + b"aB1cD2eF3gH4iJ5kL6mN7o" + b"." + b"pQ8rS9tU0vW1xY2zA3bC4dE5fG6hI7jK8lM9nO0pQ1r" + b"\n",
        "mailgun-api-key": b"$mailgun_key = 'key-" + b"0123456789abcdef0123456789abcdef" + b"';\n",
        "stripe-or-none": b"nothing here\n",
    }
    for rule, data in samples.items():
        got = [r for r, _ in probe.posture_scan_text("x.php", b"<?php\n" + data)]
        assert got == ([] if rule == "stripe-or-none" else [rule]), (rule, got)


def test_gitleaks_entropy_floor_drops_placeholders(probe):
    assert probe.posture_scan_text("x.env", b"GITLAB=glpat-" + b"aaaaaaaaaaaaaaaaaaaa\n") == []
    assert probe.posture_scan_text("x.php", b"$algolia_key = '" + b"0" * 32 + b"';\n") == []
    real = b"$algolia_key = '" + b"k3j5h7g9f2d4s6a8q1w3e5r7t9y2u4i6" + b"';\n"
    assert probe.posture_scan_text("x.php", real) == [("algolia-api-key", 1)]


def test_gitleaks_table_shape(probe):
    names = [r[0] for r in probe.POSTURE_GITLEAKS]
    assert len(names) == len(set(names)) >= 35 and "generic-api-key" not in names
    assert not set(names) & {r[0] for r in probe.POSTURE_RULES}
    for name, words, rx, floor, group in probe.POSTURE_GITLEAKS:
        assert words and all(w == w.lower() for w in words), name
        assert rx.groups >= group


# ---------------------------------------------------------------- protections

def _prot_proc(tmp_path, procs):
    return fake_proc(tmp_path, {pid: {"uid": 0, **p} for pid, p in procs.items()})


def test_protection_procs(probe, tmp_path):
    proc = _prot_proc(tmp_path, {
        10: {"comm": "crowdsec"}, 11: {"comm": "crowdsec-firewa"},
        12: {"comm": "python3", "cmdline": ["/usr/bin/python3", "/usr/bin/fail2ban-server", "-xf", "start"]},
        13: {"comm": "dockerd", "cmdline": ["/usr/bin/dockerd", "-H", "fd://", "-H", "tcp://0.0.0.0:2375",
                                            "--host=unix:///run/docker.sock"]}})
    p = probe.protection_procs(str(proc))
    assert p["crowdsec"] and p["bouncers"] == ["crowdsec-firewa"] and p["fail2ban"] and p["dockerd"]
    assert p["dockerd_hosts"] == ["fd://", "tcp://0.0.0.0:2375", "unix:///run/docker.sock"]
    assert probe.docker_tcp(p, str(tmp_path / "none.json")) == ["tcp://0.0.0.0:2375"]


def test_docker_tcp_from_daemon_json(probe, tmp_path):
    dj = tmp_path / "daemon.json"
    dj.write_text(json.dumps({"hosts": ["unix:///var/run/docker.sock", "tcp://127.0.0.1:2376"]}))
    assert probe.docker_tcp({"dockerd_hosts": []}, str(dj)) == ["tcp://127.0.0.1:2376"]
    dj.write_text("not json")
    assert probe.docker_tcp({"dockerd_hosts": ["-H=tcp://x:1"]}, str(dj)) == []
    assert probe.dockerd_hosts(["dockerd", "-Htcp://1.2.3.4:2375"]) == ["tcp://1.2.3.4:2375"]


def test_protection_bouncers_and_ruleset(probe):
    rows = [{"name": "fw", "type": "crowdsec-firewall-bouncer", "last_pull": "2026-11-26T10:00:00Z", "revoked": False},
            {"name": "old", "type": "x", "last_pull": None, "revoked": True}, "junk"]
    run = lambda cmd, t, l: (0, json.dumps(rows).encode())                                      # noqa: E731
    assert probe.protection_bouncers(run) == [
        {"name": "fw", "type": "crowdsec-firewall-bouncer", "last_pull": "2026-11-26T10:00:00Z", "valid": True},
        {"name": "old", "type": "x", "last_pull": None, "valid": False}]
    assert probe.protection_bouncers(lambda *a: None) is None
    nft = (b"table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n"
           b"\t\tct state established,related accept\n\t\ttcp dport 22 accept\n\t\tip saddr @crowdsec drop\n\t}\n}\n")
    calls = []

    def runner(cmd, t, l):
        calls.append(cmd)
        return (0, nft) if cmd[0] == "nft" else None
    rs = probe.protection_ruleset(runner)
    assert rs["tool"] == "nft" and rs["rules"] == 3 and len(rs["hash"]) == 16
    assert calls == [["nft", "-s", "-t", "list", "ruleset"]]
    ipt = (b"# Generated\n*filter\n:INPUT DROP [10:20]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"
           b"-A INPUT -m conntrack --ctstate ESTABLISHED -j ACCEPT\nCOMMIT\n")
    rs1 = probe.protection_ruleset(lambda cmd, t, l: (0, ipt) if cmd[0] == "iptables-save" else None)
    rs2 = probe.protection_ruleset(lambda cmd, t, l: (0, ipt.replace(b"[10:20]", b"[99:999]"))
                                   if cmd[0] == "iptables-save" else None)
    assert rs1["tool"] == "iptables" and rs1["rules"] == 2 and rs1["hash"] == rs2["hash"]   # counters ignored
    assert probe.protection_ruleset(lambda *a: None) is None


def test_protections_plain_user_is_honest(probe, tmp_path, monkeypatch):
    proc = _prot_proc(tmp_path, {10: {"comm": "fail2ban-server"}})
    monkeypatch.setattr(probe.os, "geteuid", lambda: 1000)
    probe.CAPS.clear()
    called = []
    p = probe.protections({}, tmp_path, proc=str(proc), runner=lambda *a: called.append(a) or None)
    assert p["fail2ban"] and p["bouncers"] is None and p["ruleset"] is None and not p["as_root"]
    assert not [c for c in called if c[0][0] in ("cscli", "nft", "iptables-save")]
    cap = probe.CAPS["protections"]
    assert cap["status"] == "needs-root" and "plain user" in cap["reason"]


def test_protection_timers_systemd_and_cron(probe, monkeypatch, tmp_path):
    t = probe.protection_timers()
    assert t["mode"] in ("systemd", "cron")
    monkeypatch.setattr(probe, "USER_MODE", True)
    assert probe.protection_timers(lambda *a: (0, b"17 * * * * /home/u/.sentinel-probe/sentinel-probe.py collect\n")) \
        == {"mode": "cron", "cron": True}
    assert probe.protection_timers(lambda *a: (1, b"")) == {"mode": "cron", "cron": False}


# ---------------------------------------------------------------- health

def test_health_mem_and_disks(probe, tmp_path):
    proc = tmp_path / "proc"
    (proc / "sys/kernel/random").mkdir(parents=True)
    (proc / "meminfo").write_text("MemTotal:  2048000 kB\nMemFree: 1 kB\nMemAvailable:  512000 kB\nSwapTotal: 0 kB\n")
    (proc / "vmstat").write_text("nr_free_pages 1\noom_kill 3\n")
    (proc / "sys/kernel/random/boot_id").write_text("abc-boot\n")
    m = probe.health_mem(str(proc))
    assert m == {"MemTotal": 2048000 * 1024, "MemAvailable": 512000 * 1024, "SwapTotal": 0, "oom_kill": 3,
                 "boot_id": "abc-boot"}
    d = probe.health_disks([str(tmp_path), str(tmp_path / "proc"), "/nonexistent"])
    assert len(d) == 1 and d[0]["path"] == str(tmp_path) and d[0]["total"] >= d[0]["avail"] > 0


def test_health_backups_stat_only(probe, tmp_path):
    b = tmp_path / "bk"
    b.mkdir()
    old, new = b / "db-1.sql.gz", b / "db-2.sql.gz"
    old.write_bytes(b"x" * 100)
    new.write_bytes(b"y" * 300)
    os.utime(old, (time.time() - 7200, time.time() - 7200))
    (b / "dir.sql.gz").mkdir()
    os.symlink(old, b / "link.sql.gz")
    os.chmod(new, 0)                                    # never opened: an unreadable file still counts
    try:
        got = probe.health_backups([{"name": "db", "glob": str(b / "*.sql.gz")}, {"name": "rel", "glob": "x/*.gz"},
                                    "junk", {"name": "none", "glob": str(b / "*.tar")}])
    finally:
        os.chmod(new, 0o644)
    assert got[0]["count"] == 2 and got[0]["newest_size"] == 300 and got[0]["total_size"] == 400
    assert got[0]["newest"] == int(new.stat().st_mtime)
    assert got[1]["error"] and got[2] == {"name": "none", "glob": str(b / "*.tar"), "count": 0, "newest": None,
                                          "newest_size": None, "total_size": 0}


def test_health_backups_bounded(probe, tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "HEALTH_BACKUP_FILES", 3)
    for i in range(5):
        (tmp_path / f"{i}.bak").write_text("x")
    got = probe.health_backups([{"name": "b", "glob": str(tmp_path / "*.bak")}] * 30)
    assert len(got) == probe.HEALTH_BACKUPS_MAX and got[0]["truncated"] and got[0]["count"] == 3


def test_health_containers(probe):
    line = json.dumps({"name": "/shop-php", "state": "running", "health": "unhealthy", "restarts": 4, "exit": 0,
                       "started": "2026-11-26T08:00:00Z", "image": "php:8.3", "image_id": "sha256:" + "c" * 64,
                       "project": "shop"})

    def runner(cmd, timeout, limit):
        if cmd[:2] == ["docker", "ps"]:
            return 0, CID + "\nnot-an-id\n"
        return 0, line + "\nbroken\n"
    assert probe.health_containers(runner) == [{"name": "shop-php", "state": "running", "health": "unhealthy",
                                                "restarts": 4, "exit": 0, "started": "2026-11-26T08:00:00Z",
                                                "image": "php:8.3", "image_id": "sha256:" + "c" * 64,
                                                "project": "shop"}]
    assert probe.health_containers(lambda *a: (1, "")) is None
    assert probe.health_ntp(lambda *a: (0, b"yes\n")) is True
    assert probe.health_ntp(lambda *a: (0, b"no\n")) is False
    assert probe.health_ntp(lambda *a: None) is None


def test_record_clock_and_health_block(probe, tmp_path):
    now = 1764150000.0
    date = "Wed, 26 Nov 2025 09:38:20 GMT"            # 1764149900 -> this server is 100 s ahead
    assert probe.record_clock(date, tmp_path, now) == 100.0
    assert json.loads((tmp_path / "clock.json").read_text()) == {"skew": 100.0, "at": int(now)}
    assert probe.record_clock("garbage", tmp_path, now) is None and probe.record_clock(None, tmp_path) is None
    probe.CAPS.clear()
    h = probe.health({"backups": []}, {"available": False}, [], tmp_path)
    assert h["clock"]["skew"] == 100.0 and h["containers"] is None and h["backups"] == []
    assert h["disks"] and probe.CAPS["health"]["status"] == "ok"


def test_new_caps_are_known_statuses(probe, tmp_path):
    probe.CAPS.clear()
    probe.protections({}, tmp_path, proc=str(tmp_path / "noproc"), runner=lambda *a: None)
    probe.health({}, {}, [], tmp_path, proc=str(tmp_path / "noproc"))
    assert all(c["status"] in probe.CAP_STATUSES for c in probe.CAPS.values())


def test_example_config_has_backups():
    from pathlib import Path
    cfg = json.loads((Path(__file__).resolve().parents[1] / "probe/config.example.json").read_text())
    assert cfg["backups"] == []
