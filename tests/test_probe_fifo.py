"""Probe 1.3 review: the file readers never open a FIFO or a device node (no hang, no side effect)."""
import os
import signal

import pytest

from tests.test_probe import probe  # noqa: F401


@pytest.fixture
def fifo(tmp_path):
    p = tmp_path / "pipe.conf"
    os.mkfifo(p)
    old = signal.signal(signal.SIGALRM, lambda *a: pytest.fail("a reader hung on a FIFO"))
    signal.alarm(5)
    yield p
    signal.alarm(0)
    signal.signal(signal.SIGALRM, old)


@pytest.fixture
def opened(probe, monkeypatch):
    """Names passed to os.open while the test runs."""
    seen, real = [], os.open

    def spy(path, flags, *a, **k):
        if not flags & os.O_PATH:          # an O_PATH lookup opens nothing
            seen.append(os.fspath(path))
        return real(path, flags, *a, **k)
    monkeypatch.setattr(probe.os, "open", spy)
    return seen


def _no_fifo(opened):
    return not any(str(p).endswith("pipe.conf") for p in opened)


def test_read_at_skips_fifo_without_opening(probe, fifo, opened):
    fd = os.open(str(fifo.parent), os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert probe.read_at(fd, "pipe.conf", 1 << 20) is None
    finally:
        os.close(fd)
    assert _no_fifo(opened)


def test_read_nofollow_skips_fifo_without_opening(probe, fifo, opened):
    assert probe.read_nofollow(str(fifo)) is None
    assert _no_fifo(opened)


def test_small_skips_fifo(probe, fifo, opened):
    assert probe._small(fifo, 100) is None
    assert _no_fifo(opened)


def test_load_config_refuses_fifo(probe, fifo, opened):
    with pytest.raises(probe.ProbeError, match="not a regular file"):
        probe.load_config(str(fifo), dry_run=True)
    assert _no_fifo(opened)


def test_container_vhosts_skip_fifo(probe, tmp_path, monkeypatch, fifo, opened):
    monkeypatch.setattr(probe, "ROOT_UID", os.getuid())
    probe.VHOST_INFO.clear()
    d = tmp_path / "proc" / "4979" / "root" / "opt" / "bitnami" / "apache" / "conf" / "vhosts"
    d.mkdir(parents=True)
    os.mkfifo(d / "pipe.conf")
    (d / "ok.conf").write_text("<VirtualHost *:80>\n ServerName ok.example.ro\n</VirtualHost>\n")
    got = probe.container_vhosts(str(tmp_path / "proc" / "4979"), "httpd", "container 1150e7515907")
    assert [v["names"] for v in got] == [["ok.example.ro"]]
    assert _no_fifo(opened)


def test_updater_small_at_skips_fifo(fifo):
    from tests.test_updater import UPDATER
    import importlib.util
    spec = importlib.util.spec_from_file_location("sentinel_probe_updater_fifo", UPDATER)
    upd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(upd)
    assert upd._small_at(fifo, 100) is None


# ---- review I-1: a tty is never opened, even when it replaces a checked regular file (race)

def _ctty_after(fn) -> bool | None:
    """Run fn(pty slave path) in a forked child that leads a new session without a controlling tty;
    whether the child has one afterwards (None: no pty here, or the child got one before fn)."""
    import stat as _stat
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        code = b"?"
        try:
            os.close(r)
            os.setsid()
            m, s = os.openpty()
            name = os.ttyname(s)
            os.close(s)
            if _has_ctty():
                code = b"?"
            else:
                # the race: the name looked like a regular file when it was checked by path
                fake = os.stat_result((_stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                os.stat = lambda *a, **k: fake
                os.lstat = lambda *a, **k: fake
                try:
                    fn(name)
                except Exception:
                    pass
                code = b"1" if _has_ctty() else b"0"
        finally:
            os.write(w, code)
            os._exit(0)
    os.close(w)
    code = os.read(r, 1)
    os.close(r)
    os.waitpid(pid, 0)
    return {b"1": True, b"0": False}.get(code)


def _has_ctty() -> bool:
    try:
        os.close(os.open("/dev/tty", os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK))
        return True
    except OSError:
        return False


def _need_pty():
    try:
        m, s = os.openpty()
    except OSError:
        pytest.skip("no pty here")
    os.close(m)
    os.close(s)


def test_pty_harness_detects_a_ctty():
    _need_pty()
    assert _ctty_after(lambda n: os.open(n, os.O_RDWR)) is True


def _read_at_path(probe, name):
    d = os.open(os.path.dirname(name), os.O_RDONLY | os.O_DIRECTORY)
    try:
        return probe.read_at(d, os.path.basename(name), 100)
    finally:
        os.close(d)


@pytest.mark.parametrize("reader", ["read_at", "read_nofollow", "_small", "load_config"])
def test_probe_readers_never_take_a_ctty(probe, reader):
    from pathlib import Path
    _need_pty()
    fn = {"read_at": lambda n: _read_at_path(probe, n),
          "read_nofollow": lambda n: probe.read_nofollow(n),
          "_small": lambda n: probe._small(Path(n), 100),
          "load_config": lambda n: probe.load_config(n, dry_run=True)}[reader]
    assert _ctty_after(fn) is False


def test_updater_never_takes_a_ctty():
    from pathlib import Path
    from tests.test_updater import UPDATER
    import importlib.util
    _need_pty()
    spec = importlib.util.spec_from_file_location("sentinel_probe_updater_pty", UPDATER)
    upd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(upd)
    assert _ctty_after(lambda n: upd._small_at(Path(n), 100)) is False


def test_remove_key_skips_fifo_authorized_keys(probe, tmp_path):
    """A user's authorized_keys made a FIFO: the key-removal action notes it, never waits on it."""
    import signal as _signal
    ssh = tmp_path / ".ssh"
    ssh.mkdir()
    os.mkfifo(ssh / "authorized_keys")
    old = _signal.signal(_signal.SIGALRM, lambda *a: pytest.fail("remove_key hung on a FIFO"))
    _signal.alarm(5)
    try:
        ok, msg = probe._edit_keys(str(tmp_path), "dev", "SHA256:" + "A" * 43, False, None)[:2]
    finally:
        _signal.alarm(0)
        _signal.signal(_signal.SIGALRM, old)
    assert "authorized_keys: not a regular file" in str(msg)
