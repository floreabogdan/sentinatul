"""posture: container settings, secrets in project files (rule + file + line only), Magento hardening."""
import json
import os

from tests.test_probe import probe  # noqa: F401

AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
GH = "ghp_" + "a" * 36


def test_scan_text_rules_and_lines(probe):
    data = f"<?php\n$x = 1;\n$k = '{AWS}';\n".encode()
    assert probe.posture_scan_text("a.php", data) == [("aws-access-key", 3)]
    assert probe.posture_scan_text("b.js", b"\0" + data) == []          # binary
    pem = b"x\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"
    assert probe.posture_scan_text("id", pem) == [("private-key", 2)]
    url = b"DSN=mysql://shop:S3cretPw@db.local/shop\nOK=mysql://shop:${PW}@db/shop\n"
    assert probe.posture_scan_text("app.conf", url) == [("url-credentials", 1)]


def test_compose_inline_secret_only_literal(probe):
    yml = (b"services:\n  db:\n    environment:\n      MYSQL_ROOT_PASSWORD: hunter2\n"
           b"      MYSQL_PASSWORD: ${DB_PW}\n      - REDIS_TOKEN=abc\n      API_KEY_FILE: /run/secrets/k\n")
    assert probe.posture_scan_text("docker-compose.yml", yml) == [("compose-inline-secret", 4),
                                                                  ("compose-inline-secret", 6)]
    assert probe.posture_scan_text("notes.yml", yml) == []


def test_dotenv_only_when_world_readable(probe):
    env = b"APP=x\nDB_PASSWORD=pw\n"
    assert probe.posture_scan_text(".env", env, 0o600) == []
    assert probe.posture_scan_text(".env", env, 0o644) == [("dotenv-world-readable", 2)]
    assert probe.posture_scan_text(".env", b"DB_PASSWORD=$OTHER\n", 0o644) == []


def test_secrets_walk_never_has_value(probe, tmp_path):
    p = tmp_path / "shop"
    (p / "app/etc").mkdir(parents=True)
    (p / "app/etc/env.php").write_text(f"<?php return ['k' => '{AWS}'];")       # skipped on purpose
    (p / "vendor/x").mkdir(parents=True)
    (p / "vendor/x/a.php").write_text(AWS)                                       # pruned
    (p / "src").mkdir()
    (p / "src/conf.php").write_text(f"<?php\n// token\n$t = '{GH}';\n")
    (p / "logo.png").write_bytes(AWS.encode())                                   # not a text file
    os.symlink("/etc", p / "link")
    res = probe.posture_secrets([{"name": "shop", "path": str(p)}])
    assert res["findings"] == [{"rule": "github-token", "project": "shop", "file": "src/conf.php", "line": 3}]
    assert res["truncated"] is False
    blob = json.dumps(res)
    assert GH not in blob and AWS not in blob


def test_secrets_budget_truncates(probe, tmp_path, monkeypatch):
    for i in range(5):
        (tmp_path / f"f{i}.php").write_text(AWS)
    monkeypatch.setattr(probe, "POSTURE_SCAN_MAX_FILES", 2)
    res = probe.posture_secrets([{"name": "p", "path": str(tmp_path)}])
    assert res["truncated"] is True and res["files"] == 2


def test_containers_from_inspect(probe):
    lines = [
        {"name": "/db", "image": "mysql:8.0", "privileged": False, "network": "proj_default", "mounts": ["/data", ""],
         "ports": {"3306/tcp": [{"HostIp": "0.0.0.0", "HostPort": "3306"}], "33060/tcp": None},
         "user": "", "restart": "", "memory": 0, "project": "proj"},
        {"name": "/web", "image": "registry.io:5000/nginx", "privileged": True, "network": "host",
         "mounts": ["/var/run/docker.sock", ""], "ports": {"6379/tcp": [{"HostIp": "127.0.0.1", "HostPort": "6379"}]},
         "user": "www-data", "restart": "always", "memory": 536870912, "project": None},
        {"name": "/pin", "image": "redis@sha256:abc", "ports": None},
    ]
    seen = {}

    def runner(cmd, timeout=0, keep=0):
        seen["cmd"] = cmd
        return 0, "\n".join(json.dumps(x) for x in lines) + "\nnot json\n"
    db, web, pin = probe.posture_containers(["db", "web", "pin"], runner)
    assert seen["cmd"][:3] == ["docker", "inspect", "--format"] and seen["cmd"][-3:] == ["db", "web", "pin"]
    assert db == {"name": "db", "project": "proj", "image": "mysql:8.0", "privileged": False,
                  "network": "proj_default", "docker_sock": False, "public_db_ports": [3306], "user": "",
                  "restart": "no", "memory": 0, "latest": False}
    assert web["privileged"] and web["docker_sock"] and web["network"] == "host"
    assert web["public_db_ports"] == [] and web["latest"] is True and web["memory"] == 536870912
    assert pin["latest"] is False
    assert probe.posture_containers(["x"], lambda *a: (1, "")) == []


def _shop(root, env, config="", mode=0o640):
    (root / "app/etc").mkdir(parents=True)
    (root / "app/etc/env.php").write_text(env)
    os.chmod(root / "app/etc/env.php", mode)
    (root / "app/etc/config.php").write_text(config)
    (root / "var").mkdir()


def test_magento_facts(probe, tmp_path):
    good, bad = tmp_path / "good", tmp_path / "bad"
    _shop(good, "<?php return ['backend' => ['frontName' => 'x7_admin'], 'MAGE_MODE' => 'production'];",
          "<?php return ['modules' => ['Magento_TwoFactorAuth' => 1]];")
    _shop(bad, "<?php return ['backend' => ['frontName' => 'admin'], 'MAGE_MODE' => 'developer'];",
          "<?php return ['modules' => ['Magento_TwoFactorAuth' => 0]];", 0o644)
    os.chmod(bad / "var", 0o777)
    res = {os.path.basename(s["path"]): s for s in probe.posture_magento([str(tmp_path)])}
    assert res["good"] == {"path": str(good), "mode": "production", "admin_default": False,
                           "env_world_readable": False, "tfa_disabled": False, "writable_dirs": []}
    assert res["bad"]["mode"] == "developer" and res["bad"]["admin_default"] is True
    assert res["bad"]["env_world_readable"] is True and res["bad"]["tfa_disabled"] is True
    assert res["bad"]["writable_dirs"] == ["var"]
    assert "x7_admin" not in json.dumps(res)


def test_posture_caches_secret_scan(probe, tmp_path):
    proj = tmp_path / "p"
    proj.mkdir()
    (proj / "a.php").write_text(AWS)
    state = tmp_path / "state"
    state.mkdir()
    projects = [{"name": "p", "path": str(proj)}]
    dock = {"available": False}
    first = probe.posture("audit", dock, projects, [], state)
    assert [f["rule"] for f in first["secrets"]["findings"]] == ["aws-access-key"]
    (proj / "a.php").write_text("clean")
    assert probe.posture("audit", dock, projects, [], state)["secrets"] == first["secrets"]     # cached
    assert probe.posture("inventory", dock, projects, [], state)["secrets"]["findings"] == []   # nightly re-scan
    assert oct((state / "posture-secrets.json").stat().st_mode & 0o777) == "0o600"
