"""Posture (hardening score): the Hardening page panel, the check pages and the Fleet card tag."""
from tests.test_phase23 import audit, client2, login, write_audit  # noqa: F401  (fixture)

POSTURE = {"v": 1, "collected_at": "2026-11-26T10:00:00+00:00",
           "containers": [{"name": "shop-db", "image": "mysql:latest", "project": "shop", "privileged": True,
                           "network": "bridge", "docker_sock": False, "public_db_ports": [3306], "user": "",
                           "restart": "always", "memory": 0, "latest": True}],
           "secrets": {"scanned_at": "2026-11-26T10:00:00+00:00", "files": 10, "truncated": False,
                       "findings": [{"rule": "aws-access-key", "project": "shop", "file": "src/cfg.js", "line": 3}]},
           "magento": []}


def test_hardening_panel_and_fleet_tag(client2):
    tc, s = client2
    login(tc)
    write_audit(s, audit(posture=POSTURE))
    host = tc.get("/host").text
    assert 'data-panel="hardening"' in host and 'data-control="docker-privileged"' in host
    assert "Hardening" in host and "controls met" in host
    assert "AKIA" not in host                                    # only rule, file, line
    fleet = tc.get("/fleet").text
    assert 'data-test="hardening"' in fleet and "/s/redwood-staging/host#hardening" in fleet
    r = tc.get("/check/docker-privileged")
    assert r.status_code == 200 and "shop-db" in r.text
    sec = tc.get("/check/secrets-code")
    assert sec.status_code == 200 and "src/cfg.js" in sec.text
