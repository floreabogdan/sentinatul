import json

import pytest

from sentinel import probeapi
from sentinel.config import Settings
from tests.test_indicators_receiver import write_caps


@pytest.fixture
def settings(tmp_path):
    return Settings(db_path=tmp_path / "data" / "w.db", inbox=tmp_path, secret_key="k" * 40, cookie_secure=False)


def test_partial_is_counted_and_a_gap(settings):
    write_caps(settings, "meridian", {"topology": {"status": "partial", "reason": "budget 30s used up"},
                                  "users": {"status": "ok", "reason": ""}})
    caps = probeapi.capabilities(settings, "meridian")
    assert caps["counts"] == {"ok": 1, "empty": 0, "denied": 0, "missing-tool": 0, "error": 0, "partial": 1}
    assert [(g["name"], g["status"]) for g in caps["gaps"]] == [("topology", "partial")]


def test_partial_with_hostile_reason(settings):
    write_caps(settings, "meridian", {"x": {"status": "partial", "reason": "<script>" * 500}})
    caps = probeapi.capabilities(settings, "meridian")
    assert caps["counts"]["partial"] == 1
    assert len(json.dumps(caps["gaps"])) < 2000
