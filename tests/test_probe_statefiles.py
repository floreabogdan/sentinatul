import os
import stat

import pytest

from . import probeload

S = probeload.load(name="statef").v2["statefiles"]


def test_write_read_0600(tmp_path):
    S.write_json(tmp_path, "beat.json", {"a": 1})
    assert S.read_json(tmp_path, "beat.json", None) == {"a": 1}
    assert stat.S_IMODE((tmp_path / "beat.json").stat().st_mode) == 0o600
    assert S.read_json(tmp_path, "errors.json", []) == []
    with pytest.raises(ValueError):
        S.write_json(tmp_path, "../x.json", {})


def test_symlink_and_garbage_give_the_default(tmp_path):
    (tmp_path / "real").write_text("{}")
    os.symlink(tmp_path / "real", tmp_path / "dict.json")
    (tmp_path / "reuse.json").write_text("{not json")
    assert S.read_json(tmp_path, "dict.json", "d") == "d" and S.read_json(tmp_path, "reuse.json", "d") == "d"


def test_runs_keep_twenty_and_update_last(tmp_path):
    S.update_last_run(tmp_path, bytes=5)                       # nothing to update: no error
    for n in range(25):
        S.record_run(tmp_path, {"kind": "audit", "at": f"t{n}", "seconds": n, "rss_kib": 1, "bytes": 0,
                                "error": "", "extra": "dropped"})
    S.update_last_run(tmp_path, bytes=1234, error="HTTP 503", other=1)
    rows = S.read_json(tmp_path, "runs.json", [])
    assert len(rows) == 20 and rows[0]["at"] == "t5" and set(rows[-1]) == set(S.RUN_KEYS)
    assert rows[-1]["bytes"] == 1234 and rows[-1]["error"] == "HTTP 503"


def test_outbox_size(tmp_path):
    assert S.outbox_size(tmp_path) == {"files": 0, "bytes": 0}
    (tmp_path / "outbox").mkdir()
    (tmp_path / "outbox" / "a.tar.gz").write_bytes(b"x" * 10)
    (tmp_path / "outbox" / "sub").mkdir()
    assert S.outbox_size(tmp_path) == {"files": 1, "bytes": 10}
