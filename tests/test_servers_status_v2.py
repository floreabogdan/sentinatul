from sentinel import servers


def test_meta_word_and_room_for_sixteen():
    assert "meta" in servers.PROBE_FEATURES and servers.COMMANDS_MAX == 16
    words = list(servers.PROBE_FEATURES) * 3 + ["shell", 7]
    assert servers.clean_status({"commands": words})["commands"] == list(servers.PROBE_FEATURES)


def test_mode_kept_only_when_known():
    assert "mode" in servers.STATUS_KEYS
    assert servers.clean_status({"mode": "user"})["mode"] == "user"
    assert servers.clean_status({"mode": "root"})["mode"] == "root"
    for bad in ("admin", "", None, 1, ["root"]):
        assert "mode" not in servers.clean_status({"mode": bad})


def test_a_1_9_status_has_no_mode_and_reads_as_root():
    old = {"version": "1.9.0", "commands": ["pause", "decommission", "set-token", "rescan"], "state": "running"}
    out = servers.clean_status(old)
    assert "mode" not in out and out["commands"] == old["commands"]
    assert servers.probe_info({"probe_info": "{}"}).get("mode", "root") == "root"
