"""Hardening score: controls from the audit + the probe's posture facts."""
from sentinel import posture
from sentinel.config import Settings


def _settings(tmp_path):
    return Settings()


GOOD_CTR = {"name": "web", "image": "nginx:1.27", "privileged": False, "network": "proj_default",
            "docker_sock": False, "public_db_ports": [], "user": "nginx", "restart": "always",
            "memory": 1 << 29, "latest": False}


def _audit(**over):
    d = {"as_root": True, "sshd": {"passwordauthentication": "no", "permitrootlogin": "no", "maxauthtries": "3"},
         "fail2ban": {"jails": [{"jail": "sshd", "banned_now": 0}]}, "firewall": {"ufw": "Status: active"},
         "updates": {"security": 0, "packages": [], "unattended": True, "reboot_required": False},
         "listeners": [], "users": [{"name": "root", "uid": 0}], "compose_files": [],
         "posture": {"containers": [dict(GOOD_CTR)],
                     "magento": [{"path": "/var/www/shop", "mode": "production", "admin_default": False,
                                  "env_world_readable": False, "tfa_disabled": False, "writable_dirs": []}],
                     "secrets": {"files": 10, "findings": []}}}
    d.update(over)
    return d


def _by(cs):
    return {c["key"]: c for c in cs}


def test_all_good(tmp_path):
    cs = posture.controls(_audit(), _settings(tmp_path))
    s = posture.score(cs)
    assert s["failed"] == 0 and s["passed"] == s["total"]
    assert _by(cs)["docker-writable"]["status"] == "na"           # no compose files
    assert _by(cs)["docker-api-tcp"]["status"] == "na"            # no protections block (probe before 1.7)
    assert s["total"] == len(cs) - 2 - 5                              # no composer part (probe before 1.8)
    assert posture.checks(cs) == [("good", "containers", "Docker: all 8 hardening controls met", "", "containers-all"),
                                  ("good", "magento", "Magento: all 5 hardening controls met", "", "magento-all"),
                                  ("good", "secrets", "Secrets: all 3 hardening controls met", "", "secrets-all")]


def test_no_data_all_na(tmp_path):
    cs = posture.controls(None, _settings(tmp_path))
    assert posture.score(cs) == {"passed": 0, "total": 0, "failed": 0}
    assert posture.checks(cs) == []


def test_old_audit_without_posture(tmp_path):
    d = _audit()
    del d["posture"]
    cs = _by(posture.controls(d, _settings(tmp_path)))
    assert all(c["status"] == "na" for c in cs.values() if c["group"] in ("Docker", "Magento", "Secrets"))
    assert cs["ssh-passwords"]["status"] == "pass"


def test_failures(tmp_path):
    bad_ctr = dict(GOOD_CTR, name="db", image="mysql:latest", privileged=True, network="host", docker_sock=True,
                   public_db_ports=[3306], user="", restart="no", memory=0, latest=True)
    proxy = dict(GOOD_CTR, name="proxy", image="nginxproxy/nginx-proxy:1.6", docker_sock=True)
    d = _audit(sshd={"passwordauthentication": "yes", "permitrootlogin": "yes", "maxauthtries": "6"},
               updates={"security": 3, "packages": [], "unattended": False, "reboot_required": True},
               users=[{"name": "root", "uid": 0}, {"name": "toor", "uid": 0}],
               compose_files=[{"path": "/srv/docker-compose.yml", "mode": "0666"}])
    d["posture"]["containers"] = [bad_ctr, proxy]
    d["posture"]["magento"][0].update(mode="developer", admin_default=True, env_world_readable=True,
                                      tfa_disabled=True, writable_dirs=["var"])
    d["posture"]["secrets"]["findings"] = [
        {"rule": "aws-access-key", "project": "shop", "file": "src/a.php", "line": 3},
        {"rule": "compose-inline-secret", "project": "shop", "file": "docker-compose.yml", "line": 9}]
    cs = posture.controls(d, _settings(tmp_path))
    by = _by(cs)
    failed = {k for k, c in by.items() if c["status"] == "fail"}
    assert failed == {"ssh-passwords", "ssh-root-login", "ssh-maxauthtries", "updates-security", "updates-unattended",
                      "updates-reboot", "users-uid0", "docker-writable", "docker-privileged", "docker-host-network",
                      "docker-socket", "docker-db-ports", "docker-root-user", "docker-restart", "docker-latest",
                      "docker-memory", "magento-mode", "magento-admin-path", "magento-env-readable", "magento-2fa",
                      "magento-writable", "secrets-code", "secrets-compose"}
    assert by["docker-socket"]["detail"] == "db, proxy (proxy, expected)"
    assert by["docker-db-ports"]["detail"] == "db:3306"
    assert by["secrets-code"]["detail"] == "shop/src/a.php:3"
    assert by["secrets-dotenv"]["status"] == "pass"
    chk = {c[4]: c for c in posture.checks(cs)}
    assert chk["docker-privileged"][:3] == ("bad", "containers", "Not met: No privileged containers")
    assert chk["secrets-code"][0] == "bad" and chk["magento-mode"][0] == "bad"     # developer mode: bad (1.7)
    assert "ssh-passwords" not in chk                                    # SSH has its own host checks
    s = posture.score(cs)
    assert s["failed"] == len(failed) and s["total"] == s["passed"] + s["failed"]


def test_proxy_socket_only_passes(tmp_path):
    d = _audit()
    d["posture"]["containers"].append(dict(GOOD_CTR, name="proxy", image="jwilder/nginx-proxy", docker_sock=True))
    assert _by(posture.controls(d, _settings(tmp_path)))["docker-socket"]["status"] == "pass"


def test_grouped_and_evidence(tmp_path):
    d = _audit()
    del d["posture"]["magento"]
    g = posture.grouped(posture.controls(d, _settings(tmp_path)))
    assert [x["group"] for x in g] == ["SSH", "System", "Docker", "Secrets", "Magento", "Composer"]
    assert g[-1]["total"] == 0
    d["posture"]["secrets"]["findings"] = [{"rule": "github-token", "project": "p", "file": "a.js", "line": 2}]
    rows = posture.evidence(d, "secrets")
    assert rows[1] == ("p/a.js:2", "GitHub token")
    assert posture.evidence(d, "containers") == [("web (nginx:1.27)", "ok")]


def test_magento_default_mode_warns_and_docker_tcp_fails(tmp_path):
    d = _audit(protections={"dockerd": True, "docker_tcp": ["tcp://0.0.0.0:2375"], "docker_tls": False})
    d["posture"]["magento"][0]["mode"] = "default"
    by = _by(posture.controls(d, _settings(tmp_path)))
    assert by["magento-mode"]["status"] == "fail" and by["magento-mode"]["level"] == "warn"
    assert by["docker-api-tcp"]["status"] == "fail" and by["docker-api-tcp"]["level"] == "bad"
    assert "tcp://0.0.0.0:2375" in by["docker-api-tcp"]["detail"]
    d["protections"]["docker_tcp"] = []
    assert _by(posture.controls(d, _settings(tmp_path)))["docker-api-tcp"]["status"] == "pass"


def test_gitleaks_rules_have_titles():
    for name in posture.GITLEAKS_TITLES:
        assert name in posture.CODE_RULES and posture.RULE_TITLES.get(name)


GOOD_COMPOSER = {"project": "shop", "path": "/var/www/shop", "http_repos": [], "secure_http_off": False,
                 "allow_plugins_all": False, "auth_world_readable": False, "abandoned": [], "abandoned_count": 0,
                 "vendors": 12, "new_vendors": []}


def test_composer_controls(tmp_path):
    d = _audit()
    d["posture"]["composer"] = [dict(GOOD_COMPOSER)]
    cs = posture.controls(d, _settings(tmp_path))
    assert all(c["status"] == "pass" for c in cs if c["group"] == "Composer")
    assert ("good", "composer", "Composer: all 5 hardening controls met", "", "composer-all") in posture.checks(cs)
    assert posture.evidence(d, "composer") == [("/var/www/shop", "ok, 12 vendors")]
    d["posture"]["composer"] = [dict(GOOD_COMPOSER, http_repos=["packages.example.com"], allow_plugins_all=True,
                                     auth_world_readable=True, abandoned=["acme/old"], abandoned_count=1,
                                     new_vendors=["evil"]),
                                dict(GOOD_COMPOSER, path="/var/www/b", secure_http_off=True)]
    by = _by(posture.controls(d, _settings(tmp_path)))
    assert {k for k, c in by.items() if c["group"] == "Composer" and c["status"] == "fail"} == {
        "composer-http", "composer-plugins", "composer-auth", "composer-abandoned", "composer-new-vendor"}
    assert by["composer-http"]["detail"] == "/var/www/shop: packages.example.com, /var/www/b: secure-http false"
    assert by["composer-http"]["level"] == "bad" and by["composer-new-vendor"]["detail"] == "/var/www/shop: evil"
    ev = dict(posture.evidence(d, "composer"))
    assert "allow-plugins true" in ev["/var/www/shop"] and "1 abandoned: acme/old" in ev["/var/www/shop"]
