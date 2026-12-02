import json

import pytest

from . import probeload

P = probeload.load(name="cfg2")
C = P.v2["config2"]


def test_defaults():
    assert C.value({}, "beat", True) is True and C.value({}, "beat", False) is False
    assert C.value({}, "sites", True) == {"enabled": True, "max": 60, "timeout": 5}
    assert C.value({"sites": {"max": 9}}, "sites", True) == {"enabled": True, "max": 9, "timeout": 5}
    assert C.value({}, "project_depth", True) == 3
    assert C.value({}, "datastore", False) == {"exec": False, "projects": []}
    assert [C.value({}, k, True) for k in ("reads", "error_logs", "recipes", "protected_containers")] == [[]] * 4
    assert all(C.value({}, k, False) is True for k in ("docs", "git", "errors", "dict"))
    C.value({}, "datastore", True)["projects"].append("x")
    assert C.value({}, "datastore", True)["projects"] == []
    with pytest.raises(KeyError):
        C.value({}, "nope", True)


@pytest.mark.parametrize("key,bad,msg", [
    ("reads", ["tail", "shell"], "reads must be a list of tail, datastore, collect"),
    ("beat", "yes", "beat must be true or false"),
    ("sites", {"max": 500}, "sites.max must be a whole number from 1 to 200"),
    ("sites", {"timeout": 0}, "sites.timeout must be a number from 1 to 10"),
    ("sites", {"every": 1}, "sites: unknown key 'every'"),
    ("project_depth", 5, "project_depth must be a whole number from 1 to 4"),
    ("project_depth", True, "project_depth must be a whole number from 1 to 4"),
    ("error_logs", ["var/log/x"], "error_logs[0]: path must be absolute and normalised"),
    ("error_logs", ["/var/log/a"] * 17, "error_logs: at most 16 paths"),
    ("datastore", {"exec": "no"}, "datastore.exec must be true or false"),
    ("datastore", {"projects": ["../x"]}, 'datastore.projects must be "*" or a list of project names'),
    ("recipes", {}, "recipes must be a list"),
    ("protected_containers", "x", "protected_containers must be a list"),
])
def test_bad_values_are_refused(key, bad, msg):
    with pytest.raises(P.ProbeError) as e:
        C.check({"server": "t", key: bad}, False)
    assert str(e.value) == msg


def test_good_config_and_unknown_keys():
    cfg = {"server": "t", "reads": ["tail"], "sites": {"enabled": False}, "error_logs": ["/var/log/app/error.log"],
           "datastore": {"exec": True, "projects": "*"}, "recipies": []}
    C.check(cfg, False)
    assert C.unknown_keys(cfg) == ["recipies"]
    assert C.problems(cfg) == ["unknown key 'recipies'"]


def test_configs_sentinel_writes_have_no_unknown_key():
    from sentinel import servers
    for cfg in (json.loads((probeload.ROOT / "probe" / "config.example.json").read_text()),
                json.loads((probeload.ROOT / "tests" / "fixtures" / "probe" / "config.json").read_text()),
                servers.LOCAL_PROBE):
        assert C.unknown_keys(cfg) == []
