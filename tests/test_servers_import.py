import json

import pytest

from sentinel import importer, insights
from tests.test_sentinel import conn, vuln, write_run  # noqa: F401 (fixture)

UTC = "20261124T100000Z"


@pytest.fixture
def inbox(conn, tmp_path):
    conn.execute("INSERT INTO servers(id, slug, name) VALUES(2, 'meridian', 'meridian'), (3, 'birch', 'birch')")
    conn.commit()
    insights._cache.clear()     # keys repeat across test DBs (same run ids, same fake timestamps)
    return tmp_path / "inbox"


def run(inbox, name, reports, server=None, under=None):
    """A collector run: local in inbox/<name>, remote in inbox/<under or server>/<name>."""
    base = inbox / (under or server) if (under or server) else inbox
    d = write_run(base, name, reports)
    if server:
        meta = json.loads((d / "meta.json").read_text())
        (d / "meta.json").write_text(json.dumps({**meta, "server": server}))
    return d


def targets(conn):
    return {(r["server_id"], r["name"], r["active"]) for r in conn.execute("SELECT * FROM targets")}


def test_same_image_on_two_servers_is_two_targets(conn, inbox):
    importer.import_run(conn, run(inbox, UTC, {"nginx:1": [vuln("CVE-1")]}))
    res = importer.import_run(conn, run(inbox, UTC, {"nginx:1": [vuln("CVE-1")]}, server="meridian"))
    assert res["new"] == 1
    assert targets(conn) == {(1, "nginx:1", 1), (2, "nginx:1", 1)}
    assert {(r["server_id"], r["dir"]) for r in conn.execute("SELECT * FROM runs")} == {(1, UTC), (2, f"meridian/{UTC}")}


def test_deactivation_stays_within_server(conn, inbox):
    importer.import_run(conn, run(inbox, "20261124T100000Z", {"x": [vuln("CVE-1")]}))
    importer.import_run(conn, run(inbox, "20261124T100000Z", {"x": [vuln("CVE-1")], "y": []}, server="meridian"))
    importer.import_run(conn, run(inbox, "20261124T110000Z", {"y": []}, server="meridian"))
    assert targets(conn) == {(1, "x", 1), (2, "x", 0), (2, "y", 1)}


def test_run_dir_names_do_not_collide(conn, inbox):
    assert not importer.import_run(conn, run(inbox, UTC, {"a": []}))["skipped"]
    assert not importer.import_run(conn, run(inbox, UTC, {"b": []}, server="meridian"))["skipped"]
    assert importer.import_run(conn, inbox / "meridian" / UTC)["skipped"]
    assert importer.import_run(conn, inbox / UTC)["skipped"]
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 2


def test_snapshot_and_trend_per_server(conn, inbox):
    importer.import_run(conn, run(inbox, "20261124T100000Z", {"a": [vuln("CVE-1", sev="CRITICAL")]}))
    local_trend = insights.trend(conn, 1)
    assert insights.snapshot(conn).total.counts == {1: 0, 2: 1, 3: 0, 4: 0}
    importer.import_run(conn, run(inbox, "20261124T100000Z",
                                  {"b": [vuln("CVE-2", fixed=""), vuln("CVE-3", sev="LOW")]}, server="meridian"))
    importer.import_run(conn, run(inbox, "20261124T110000Z", {"b": [vuln("CVE-2", fixed="")]}, server="meridian"))

    meridian = insights.snapshot(conn, 2)
    assert meridian.total.counts == {1: 0, 2: 0, 3: 1, 4: 0}
    assert meridian.run["dir"] == "meridian/20261124T110000Z" and set(meridian.targets) == {2}
    local = insights.snapshot(conn, 1)
    assert local.total.counts == {1: 0, 2: 1, 3: 0, 4: 0} and local.run["dir"] == "20261124T100000Z"
    assert insights.trend(conn, 1) == local_trend
    assert [t["counts"] for t in insights.trend(conn, 2)] == [{1: 0, 2: 0, 3: 1, 4: 1}, {1: 0, 2: 0, 3: 1, 4: 0}]


def test_unknown_or_mismatched_server_refused(conn, inbox):
    with pytest.raises(ValueError, match="unknown server"):
        importer.import_run(conn, run(inbox, UTC, {"a": []}, server="nope"))
    with pytest.raises(ValueError, match="birch"):
        importer.import_run(conn, run(inbox, UTC, {"a": []}, server="birch", under="meridian"))
    with pytest.raises(ValueError):     # a remote run straight in the inbox root is misfiled too
        importer.import_run(conn, run(inbox, "20261124T110000Z", {"a": []}, server="meridian", under="."))
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM targets").fetchone()[0] == 0


def test_latest_runs(conn, inbox):
    assert importer.latest_runs(conn, inbox) == []
    local = run(inbox, "20261124T100000Z", {"a": []})
    run(inbox, "20261124T100000Z", {"a": []}, server="meridian")
    newest = run(inbox, "20261124T110000Z", {"a": []}, server="meridian")
    run(inbox, "20261124T100000Z", {"a": []}, server="birch")
    conn.execute("UPDATE servers SET enabled = 0 WHERE slug = 'birch'")
    assert importer.latest_run_dir(inbox, "meridian") == newest.resolve()
    assert importer.latest_run_dir(inbox) == local.resolve()
    assert importer.latest_runs(conn, inbox) == [local.resolve(), newest.resolve()]
    (inbox / "meridian" / "latest").symlink_to(inbox / "meridian" / "20261124T100000Z")
    assert importer.latest_run_dir(inbox, "meridian") == (inbox / "meridian" / "20261124T100000Z").resolve()


def test_sync_imports_every_server(conn, inbox, tmp_path, monkeypatch, capsys):
    from sentinel import enrich
    from sentinel.__main__ import main
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("SENTINEL_INBOX", str(inbox))
    monkeypatch.setattr(enrich, "enrich", lambda c: 0)
    run(inbox, UTC, {"a": []})
    run(inbox, UTC, {"a": []}, server="meridian")
    run(inbox, UTC, {"a": []}, server="nope")      # not a known server: ignored by sync
    assert main(["sync", "--no-mail"]) == 0
    assert main(["sync", "--no-mail"]) == 0
    out = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{\"")]
    imports = [o for o in out if "skipped" in o]
    assert [o["skipped"] for o in imports] == [False, False, True, True]
    assert {(r["server_id"], r["dir"]) for r in conn.execute("SELECT * FROM runs")} == {(1, UTC), (2, f"meridian/{UTC}")}


def test_run_in_server_dir_must_name_that_server(conn, inbox):
    with pytest.raises(ValueError, match="'meridian'"):     # no `server` key, but filed under meridian
        importer.import_run(conn, run(inbox, UTC, {"a": []}, under="meridian"))
    with pytest.raises(ValueError, match="'meridian'"):     # a local run filed under a remote server
        importer.import_run(conn, run(inbox, "20261124T110000Z", {"a": []}, server="redwood-staging", under="meridian"))
    assert conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0] == 0
    assert importer.import_run(conn, run(inbox, UTC, {"a": []}, server="redwood-staging"))["run"] == UTC


def state(conn):
    return [conn.execute(f"SELECT * FROM {t} ORDER BY 1").fetchall() for t in ("runs", "targets", "findings")]


def test_failed_import_leaves_nothing_behind(conn, inbox):
    importer.import_run(conn, run(inbox, "20261124T100000Z", {"a": [vuln("CVE-1")], "b": [vuln("CVE-2")]}))
    before = [[tuple(r) for r in rows] for rows in state(conn)]
    d = run(inbox, "20261124T110000Z", {"a": [vuln("CVE-3")], "b": [vuln("CVE-4")], "c": []})
    (d / "r1.json").write_text("{not json")     # second of three reports: the first is already written
    with pytest.raises(json.JSONDecodeError):
        importer.import_run(conn, d)
    assert [[tuple(r) for r in rows] for rows in state(conn)] == before
    assert conn.in_transaction is False


def test_sync_goes_on_after_a_bad_run(conn, inbox, tmp_path, monkeypatch, capsys):
    from sentinel import enrich
    from sentinel.__main__ import main
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "t.db"))
    monkeypatch.setenv("SENTINEL_INBOX", str(inbox))
    monkeypatch.setattr(enrich, "enrich", lambda c: 0)
    bad = run(inbox, UTC, {"a": [vuln("CVE-1")]})
    (bad / "r0.json").write_text("{not json")
    run(inbox, UTC, {"a": [vuln("CVE-1")]}, server="meridian")
    assert main(["sync", "--no-mail"]) == 1
    assert "JSONDecodeError" in capsys.readouterr().err
    assert {(r["server_id"], r["dir"]) for r in conn.execute("SELECT * FROM runs")} == {(2, f"meridian/{UTC}")}
    assert {r["server_id"] for r in conn.execute("SELECT * FROM targets")} == {2}
