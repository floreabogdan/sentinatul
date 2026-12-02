"""Probe 1.2.0, the update client: the X-Probe-Release offer, the verified download handed to the updater,
the check-in markers and `selftest`. Keys are throwaway OpenSSL keys made here; nothing is signed with a real key."""
from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import shutil
from pathlib import Path

import pytest

from tests import probeload
from tests.test_probe_actions import FakeHttp, agent_for, Runner, cfg_for
from tests.test_probe_releases import make_files

from .relsig_util import load_relsig, make_key

ROOT = Path(__file__).resolve().parent.parent
PROBE = ROOT / "probe" / "sentinel-probe.py"
NOW = dt.datetime(2026, 11, 24, 12, 0, tzinfo=dt.timezone.utc)
relsig = load_relsig()


@pytest.fixture(scope="module")
def probe():
    mod = probeload.load(PROBE, "sentinel_probe_update")
    return mod


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    pem, n = make_key(tmp_path_factory.mktemp("upd-key"))
    other, _ = make_key(tmp_path_factory.mktemp("upd-other"))
    return {"pem": pem, "n": n, "other": other}


@pytest.fixture
def env(tmp_path, keys):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    (state / "release-seq").write_text("7\n")
    key = tmp_path / "release-key.json"
    key.write_text(relsig.key_json(keys["n"]))
    return state, key


class Get:
    """Serves the three files of a release; records the requested paths."""

    def __init__(self, files, codes=None):
        self.files, self.codes, self.paths = files, codes or {}, []

    def __call__(self, path, limit):
        self.paths.append((path, limit))
        name = path.rsplit("/", 1)[1]
        return self.codes.get(name, 200), self.files.get(name, b"")


def fetch(probe, state, key, files, seq=8, kind="manual", updates="manual", codes=None):
    get = Get(files, codes)
    res = probe.fetch_update(cfg_for(updates=updates), state, seq, kind, get=get, key_path=key, now=NOW)
    return res, get


def test_config_updates_values(probe, tmp_path):
    for value, ok in (("off", True), ("manual", True), ("auto", True), ("yes", False), (True, False), (None, False)):
        p = tmp_path / f"c-{value}.json"
        p.write_text(json.dumps(cfg_for(updates=value)))
        if ok:
            assert probe.load_config(str(p), dry_run=True)["updates"] == value
        else:
            with pytest.raises(probe.ProbeError, match="updates must be off, manual or auto"):
                probe.load_config(str(p), dry_run=True)
    p = tmp_path / "absent.json"
    p.write_text(json.dumps(cfg_for()))
    assert probe.load_config(str(p), dry_run=True)["updates"] == "manual"


@pytest.mark.parametrize("raw, want", [
    ("8; kind=manual", (8, "manual")), ("123456789; kind=auto", (123456789, "auto")),
    ("8", None), ("8; kind=root", None), ("-1; kind=auto", None), ("1234567890; kind=auto", None),
    ("0; kind=auto", None), ("8; kind=manual ", None), (" 8; kind=manual", None), (None, None), ("", None),
])
def test_offer_header_parsing(probe, raw, want):
    assert probe.parse_offer(raw) == want


def test_fetch_downloads_and_hands_over(probe, env, keys):
    state, key = env
    files = make_files(keys, 8, "1.2.8", min_from_seq=7)
    res, get = fetch(probe, state, key, files)
    assert res == "downloaded"
    assert [p for p, _ in get.paths] == [f"/api/probe/v1/releases/8/{n}"
                                          for n in ("manifest.json", "manifest.sig", "sentinel-probe.py")]
    assert [l for _, l in get.paths] == [relsig.MAX_MANIFEST, 1024, relsig.MAX_PROBE]
    cand = state / "update" / "cand-8"
    for name, data in files.items():
        assert (cand / name).read_bytes() == data and (cand / name).stat().st_mode & 0o777 == 0o600
    assert (state / "update" / "ready").read_text() == "8\n"
    st = probe.update_status(state)
    assert st["seq"] == 8 and st["state"] == "downloaded" and st["at"] == "2026-11-24T12:00:00Z"
    assert probe.status(cfg_for(actions=[]), state=state)["update"]["state"] == "downloaded"
    assert probe.status(cfg_for(actions=[]), state=state)["release_seq"] == 7


@pytest.mark.parametrize("updates, kind, taken", [
    ("off", "manual", False), ("off", "auto", False), ("manual", "manual", True), ("manual", "auto", False),
    ("auto", "manual", True), ("auto", "auto", True),
])
def test_fetch_policy(probe, env, keys, updates, kind, taken):
    state, key = env
    res, get = fetch(probe, state, key, make_files(keys, 8, "1.2.8"), kind=kind, updates=updates)
    assert res == ("downloaded" if taken else "skipped")
    assert bool(get.paths) == taken and (state / "update" / "ready").exists() == taken


REFUSALS = [
    ("bad signature", dict(sign_with="other"), {}, "signature check failed"),
    ("seq mismatch", dict(seq_in_manifest=9), {}, "manifest is for seq 9"),
    ("min_from_seq", dict(min_from_seq=8), {}, "updates only from seq 8"),
    ("min_python", dict(min_python="3.99"), {}, "needs Python 3.99"),
    ("needs_reinstall", dict(needs_reinstall=True), {}, "needs a manual reinstall"),
    ("too big", {}, {"sentinel-probe.py": 413}, "larger than"),
]


@pytest.mark.parametrize("label, over, codes, why", REFUSALS, ids=[r[0] for r in REFUSALS])
def test_fetch_refuses(probe, env, keys, label, over, codes, why):
    state, key = env
    over = dict(over)
    seq = over.pop("seq_in_manifest", 8)
    if over.get("sign_with") == "other":
        over["sign_with"] = keys["other"]
    files = make_files(keys, seq, "1.2.8", **over)
    res, _ = fetch(probe, state, key, files, codes=codes)
    assert res == "refused"
    st = probe.update_status(state)
    assert st["state"] == "refused" and st["seq"] == 8 and why in st["reason"]
    assert not (state / "update" / "ready").exists() and not (state / "update" / "cand-8").exists()
    assert probe.bad_seqs(state) == set()               # review I2: nothing the probe refuses is sticky
    assert probe.backed_off(state, 8, NOW) and not probe.backed_off(state, 8, NOW + dt.timedelta(minutes=61))


def test_forged_offer_does_not_block_the_real_release(probe, env, keys):
    """Review I2: a compromised Sentinel offering a forged seq 8 must not stop Alix's real seq 8 later."""
    state, key = env
    forged = make_files(keys, 8, "1.2.8", sign_with=keys["other"], min_from_seq=7)
    assert fetch(probe, state, key, forged)[0] == "refused"
    res, get = fetch(probe, state, key, make_files(keys, 8, "1.2.8", min_from_seq=7))
    assert res == "skipped" and get.paths == []          # backoff: not downloaded at every poll
    good = make_files(keys, 8, "1.2.8", min_from_seq=7)
    get = Get(good)
    res = probe.fetch_update(cfg_for(), state, 8, "manual", get=get, key_path=key, now=NOW + dt.timedelta(hours=2))
    assert res == "downloaded" and (state / "update" / "ready").read_text() == "8\n"


def test_oversize_offers_do_not_touch_bad_seq(probe, env, keys):
    """Review I2: oversize/garbage offers for many seqs neither poison them nor evict real bad-seq entries."""
    state, key = env
    (state / "bad-seq").write_text("8\n")
    for s in range(999_999_000, 999_999_000 + 40):
        files = make_files(keys, s, "1.2.9", min_from_seq=7)
        assert fetch(probe, state, key, files, seq=s, codes={"sentinel-probe.py": 413})[0] == "refused"
    assert probe.bad_seqs(state) == {8}
    assert len(json.loads((state / "update" / "backoff.json").read_text())) == 16


def test_python_compare_is_numeric(probe):
    assert probe.python_ok("3.9", (3, 10)) and probe.python_ok("3.10", (3, 10))
    assert not probe.python_ok("3.10", (3, 9)) and not probe.python_ok("3.x", (3, 13))


def test_fetch_without_key_is_refused_but_not_bad(probe, env, keys, tmp_path):
    state, _ = env
    res, _ = fetch(probe, state, tmp_path / "missing.json", make_files(keys, 8, "1.2.8"))
    assert res == "refused" and "no release key" in probe.update_status(state)["reason"]
    assert probe.bad_seqs(state) == set()


def test_fetch_server_error_is_skipped(probe, env, keys, capsys):
    state, key = env
    res, _ = fetch(probe, state, key, make_files(keys, 8, "1.2.8"), codes={"manifest.sig": 404})
    assert res == "skipped" and probe.update_status(state) is None and probe.bad_seqs(state) == set()
    assert "HTTP 404" in capsys.readouterr().out


def test_fetch_skips_current_and_bad_seq(probe, env, keys, capsys):
    state, key = env
    (state / "bad-seq").write_text("9\n")
    for seq in (7, 6, 9):
        for _ in range(3):
            res, get = fetch(probe, state, key, make_files(keys, seq, "1.2.0"), seq=seq)
            assert res == "skipped" and get.paths == []
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 3                      # one line per seq and day
    probe.fetch_update(cfg_for(), state, 9, "manual", get=Get({}), key_path=key,
                       now=NOW + dt.timedelta(days=1))
    assert len(capsys.readouterr().out.splitlines()) == 1     # the next day: logged again
    assert probe.update_status(state) is None


def test_fetch_skips_when_already_ready_or_pending(probe, env, keys):
    state, key = env
    files = make_files(keys, 8, "1.2.8")
    assert fetch(probe, state, key, files)[0] == "downloaded"
    res, get = fetch(probe, state, key, files)
    assert res == "skipped" and get.paths == []
    (state / "update" / "ready").unlink()
    (state / "pending.json").write_text(json.dumps({"seq": 7, "previous": 6, "deadline": 1}))
    assert fetch(probe, state, key, files)[0] == "skipped"


def test_fetch_replaces_a_symlinked_candidate(probe, env, keys, tmp_path):
    state, key = env
    outside = tmp_path / "outside"
    outside.mkdir()
    (state / "update").mkdir()
    (state / "update" / "cand-8").symlink_to(outside)
    assert fetch(probe, state, key, make_files(keys, 8, "1.2.8"))[0] == "downloaded"
    assert list(outside.iterdir()) == [] and not (state / "update" / "cand-8").is_symlink()


class OfferHttp(FakeHttp):
    def __init__(self, offer=None, three=True):
        super().__init__([])
        self.offer, self.three = offer, three

    def __call__(self, method, path, body=None, headers=None):
        res = super().__call__(method, path, body, headers)
        if not self.three:
            return res
        return (*res, {"x-probe-release": self.offer} if self.offer else {})


def test_poll_accepts_two_and_three_tuple_http(probe, tmp_path):
    seen = []
    fetch_ = lambda cfg, state, seq, kind, now=None: seen.append((seq, kind))   # noqa: E731
    ag = agent_for(probe, tmp_path, Runner())
    assert probe.poll(cfg_for(), state=tmp_path, agent=ag, http=OfferHttp(three=False), now=NOW, fetch=fetch_) == 0
    assert probe.poll(cfg_for(), state=tmp_path, agent=ag, http=OfferHttp("8; kind=auto"), now=NOW, fetch=fetch_) == 0
    assert probe.poll(cfg_for(), state=tmp_path, agent=ag, http=OfferHttp("8; kind=evil"), now=NOW, fetch=fetch_) == 0
    assert seen == [(8, "auto")]


def test_poll_survives_a_failing_fetch(probe, tmp_path, capsys):
    def boom(*a, **kw):
        raise OSError("disk full")
    ag = agent_for(probe, tmp_path, Runner())
    assert probe.poll(cfg_for(), state=tmp_path, agent=ag, http=OfferHttp("8; kind=manual"), now=NOW, fetch=boom) == 0
    assert "update: seq 8: disk full" in capsys.readouterr().out


def test_markers_written_only_for_pending_seq(probe, tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    ag = agent_for(probe, tmp_path, Runner())
    (state / "release-seq").write_text("8\n")
    probe.poll(cfg_for(), state=state, agent=ag, http=OfferHttp(), now=NOW)
    assert not (state / "update").exists()                              # no pending: no marker
    (state / "pending.json").write_text(json.dumps({"seq": 9, "previous": 8, "deadline": 1}))
    probe.poll(cfg_for(), state=state, agent=ag, http=OfferHttp(), now=NOW)
    assert not (state / "update" / "ok-poll-9").exists()               # pending seq is not the installed one
    (state / "pending.json").write_text(json.dumps({"seq": 8, "previous": 7, "deadline": 1}))
    probe.poll(cfg_for(), state=state, agent=ag, http=FakeHttp(body=b"{}"), now=NOW)
    assert not (state / "update" / "ok-poll-8").exists()               # a bad answer is no check-in
    probe.poll(cfg_for(), state=state, agent=ag, http=OfferHttp(), now=NOW)
    assert (state / "update" / "ok-poll-8").exists()
    probe.check_in(state, "upload")
    assert (state / "update" / "ok-upload-8").exists()


def _load_from_current(tmp_path, monkeypatch):
    """The generated probe started as /opt/sentinel-probe/current/sentinel-probe.py with current -> releases/7."""
    opt = tmp_path / "opt"
    for s in ("7", "8"):
        (opt / "releases" / s).mkdir(parents=True)
        shutil.copy(PROBE, opt / "releases" / s / "sentinel-probe.py")
    os.symlink("releases/7", opt / "current")
    mod = probeload.load(opt / "current" / "sentinel-probe.py", "probe_started_on_7")
    return mod, opt


def test_running_seq_is_fixed_at_start(tmp_path, monkeypatch):
    """Review I3: after the updater swaps current to 8, a process started on 7 still knows it is 7."""
    mod, opt = _load_from_current(tmp_path, monkeypatch)
    assert mod.running_seq() == 7
    os.unlink(opt / "current")
    os.symlink("releases/8", opt / "current")
    assert mod.running_seq() == 7


def test_old_process_never_checks_in_for_the_new_release(tmp_path, monkeypatch):
    """Review I3: an hourly collect started on 7 that uploads after the swap writes no ok-upload-8."""
    mod, opt = _load_from_current(tmp_path, monkeypatch)
    state = tmp_path / "state"
    state.mkdir()
    os.unlink(opt / "current")
    os.symlink("releases/8", opt / "current")
    (state / "release-seq").write_text("8\n")
    (state / "pending.json").write_text(json.dumps({"seq": 8, "previous": 7, "deadline": 1}))
    mod.check_in(state, "upload")
    assert not (state / "update" / "ok-upload-8").exists()


def test_status_reports_release_and_policy(probe, tmp_path):
    st = probe.status(cfg_for(actions=[], updates="auto"), state=tmp_path)
    assert st["updates"] == "auto" and "release_seq" not in st and "update" not in st
    (tmp_path / "release-seq").write_text("12\n")
    assert probe.status(cfg_for(actions=[]), state=tmp_path)["release_seq"] == 12
    (tmp_path / "release-seq").write_text("x\n")
    assert "release_seq" not in probe.status(cfg_for(actions=[]), state=tmp_path)


def _selftest_cfg(tmp_path, **kw):
    p = tmp_path / "config.json"
    p.write_text(json.dumps(cfg_for(actions=[], docker=False, ban="none", **kw)))
    p.chmod(0o600)
    return p


def test_selftest_ok_and_failures(probe, tmp_path, capsys):
    cfg = _selftest_cfg(tmp_path)
    ok = lambda method, path: (200, b'{"ok": true}', {})     # noqa: E731
    assert probe.selftest(str(cfg), state=tmp_path / "state", http=ok, root=False) == 0
    assert capsys.readouterr().out.strip().endswith("selftest ok")
    assert list((tmp_path / "state" / "tmp").iterdir()) == []          # cleaned up
    # as root the config must be root's 0600: a user-owned config fails (the test never runs as root)
    if os.geteuid() != 0:
        assert probe.selftest(str(cfg), state=tmp_path / "state", http=ok) == 1
        assert "selftest failed: config: " in capsys.readouterr().out
    down = lambda method, path: (503, b"", {})                # noqa: E731
    assert probe.selftest(str(cfg), state=tmp_path / "state", http=down, root=False) == 1
    assert capsys.readouterr().out.strip().endswith("selftest failed: hello: Sentinel answered HTTP 503")
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    assert probe.selftest(str(bad), state=tmp_path / "state", http=ok, root=False) == 1


def test_main_polls_without_actions_when_updates_allowed(probe, tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(probe, "poll", lambda cfg, state, **k: calls.append(cfg["updates"]) or 0)
    monkeypatch.setattr(probe, "STATE", tmp_path / "state")
    monkeypatch.setattr(probe.os, "geteuid", lambda: 0)
    for updates in ("off", "manual", "auto"):
        cfg = tmp_path / f"{updates}.json"
        cfg.write_text(json.dumps({**cfg_for(actions=[], updates=updates), "beat": False}))   # 1.x pacing
        monkeypatch.setattr(probe, "load_config", lambda path, dry_run=False, _p=cfg: json.loads(_p.read_text()))
        assert probe.main(["--config", str(cfg), "poll"]) == 0
        assert probe.main(["--config", str(cfg), "poll"]) == 0
    # 1.3.0: without actions and updates the probe still polls, once an hour (pause / decommission reach it)
    assert calls == ["off", "manual", "manual", "auto", "auto"]


def test_lock_and_put_never_write_through_links(probe, tmp_path):
    """Review M2: root's lock files and atomic writes do not follow a planted symlink or hard link."""
    victim = tmp_path / "victim"
    victim.write_text("keep")
    (tmp_path / "lock").symlink_to(victim)
    with pytest.raises(OSError):
        probe.lock_file(tmp_path / "lock")
    target = tmp_path / "d" / "ready"
    target.parent.mkdir()
    os.link(victim, target.parent / f".ready.{os.getpid()}")
    probe._put(target, b"8\n")
    assert victim.read_text() == "keep" and target.read_bytes() == b"8\n"


def test_backoff_from_a_wrong_clock_counts_as_expired(probe, env):
    """Re-review N1: a block written with a clock far ahead does not hold the seq until that time."""
    state, _ = env
    p = Path(state) / "update" / "backoff.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"8": NOW.timestamp() + 30 * 86400}))
    assert not probe.backed_off(state, 8, NOW)
    probe.set_backoff(state, 9, NOW)
    assert set(json.loads(p.read_text())) == {"9"}


def test_started_from_is_set_right_after_the_imports():
    """Re-review N3: the running release is resolved before the long module body runs."""
    text = probeload.legacy_source()
    assert text.index("STARTED_FROM = ") < text.index("# >>> probe-shared") < text.index("# >>> probe-body")


def test_selftest_hello_has_a_total_deadline(probe, tmp_path, capsys, monkeypatch):
    """Re-review S1: a Sentinel that trickles the hello answer cannot stretch the selftest; the failure is a hello
    failure (transient for the updater), and every step is announced first."""
    import time
    cfg = _selftest_cfg(tmp_path)
    monkeypatch.setattr(probe, "HELLO_TIMEOUT", 1)
    def trickle(method, path):
        time.sleep(30)
        return 200, b"{}", {}
    t0 = time.monotonic()
    assert probe.selftest(str(cfg), state=tmp_path / "state", http=trickle, root=False) == 1
    assert time.monotonic() - t0 < 25      # well under the 30 s trickle; slack for a loaded CI runner (14 s at -n 10 on 4 CPUs)
    out = capsys.readouterr().out.splitlines()
    assert [l for l in out if l.startswith("selftest step: ")] == [
        "selftest step: config", "selftest step: state", "selftest step: bundle", "selftest step: hello"]
    assert out[-1] == "selftest failed: hello: no answer within 1 s"
