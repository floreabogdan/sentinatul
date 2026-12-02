"""logs-part5 Task 5: CrowdSec reads the shipped logs and tags each event with its server."""
import datetime as dt
import fnmatch
from pathlib import Path

import yaml

from sentinel import remotelogs
from sentinel.db import connect
from tests.test_phase23 import settings_for

ROOT = Path(__file__).resolve().parent.parent


def _y(rel):
    return yaml.safe_load((ROOT / rel).read_text())


def test_remote_acquisitions_one_per_type():
    for t in remotelogs.TYPES:
        a = _y(f"crowdsec/acquis.d/remote-{t}.yaml")
        assert a["source"] == "file" and a["filenames"] == [f"/remote-logs/*/{t}/*.log"]
        assert a["labels"] == {"type": t} and a["use_time_machine"] is True


def test_local_server_shipped_copy_not_read_twice():
    """redwood-staging ships proxy-nginx-proxy for the Traffic pages; CrowdSec reads that container directly."""
    import re
    assert _y("crowdsec/acquis.d/nginx-proxy.yaml")["container_name"] == ["proxy-nginx-proxy"]
    (rx,) = _y("crowdsec/acquis.d/remote-nginx.yaml")["exclude_regexps"]
    assert re.search(rx, "/remote-logs/redwood-staging/nginx/proxy-nginx-proxy-2026-11-30.log")
    assert not re.search(rx, "/remote-logs/meridian/nginx/web-2026-11-30.log")


def test_remote_logs_mount_read_only():
    cs = _y("docker-compose.yml")["services"]["crowdsec"]
    assert "./data/remote-logs:/remote-logs:ro" in cs["volumes"]
    assert any(v.endswith("/etc/crowdsec/parsers/s02-enrich/sentinel-server.yaml:ro") for v in cs["volumes"])
    assert "./data/remote-logs" not in str(_y("docker-compose.yml")["services"]["app"].get("volumes"))


def test_apache2_collection_listed():
    assert "crowdsecurity/apache2" in _y("docker-compose.yml")["services"]["crowdsec"]["environment"]["COLLECTIONS"]


def test_archive_not_matched_by_globs():
    for t in remotelogs.TYPES:
        glob = _y(f"crowdsec/acquis.d/remote-{t}.yaml")["filenames"][0]
        assert not fnmatch.fnmatch(f"/remote-logs/meridian/{t}/archive/x-2026-11-01.log.gz", glob)
        assert fnmatch.fnmatch(f"/remote-logs/meridian/{t}/x-2026-11-01.log", glob)


def test_server_tag_expression_matches_storage_path(tmp_path):
    p = _y("crowdsec/parsers/sentinel-server.yaml")
    assert p["statics"][0]["expression"] == "Split(evt.Line.Src, '/')[2]"
    s = settings_for(tmp_path)
    c = connect(s.db_path)
    server = {"id": 1, "slug": "meridian"}
    remotelogs.store(s, c, server, [{"source_id": "web", "type": "nginx", "file": "", "lines": ["x"]}],
                     dt.datetime.now(dt.timezone.utc))
    (f,) = [x for x in remotelogs.logs_dir(s).rglob("*.log")]
    in_container = "/remote-logs/" + str(f.relative_to(remotelogs.logs_dir(s)))
    assert in_container.split("/")[2] == "meridian"
    ctx = _y("crowdsec/contexts/sentinel.yaml")["context"]
    assert ctx["sentinel_server"] == ["evt.Meta.sentinel_server"]
