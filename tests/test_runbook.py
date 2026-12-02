"""staging-on-probe A10: every `python -m sentinel ...` line of the runbooks parses with the real CLI."""
from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

from sentinel.__main__ import parser

ROOT = Path(__file__).resolve().parent.parent
RUNBOOK = ROOT / "docs" / "runbooks" / "redwood-staging-probe.md"
APP = "/var/www/utils/sentinel"
CMD = re.compile(r"python -m sentinel ([^`#|>)\n]*)")


def commands(path: Path) -> list[list[str]]:
    return [shlex.split(m.group(1)) for m in CMD.finditer(path.read_text())]


def test_runbook_commands_exist():
    found = commands(RUNBOOK)
    assert len(found) >= 10
    used = set()
    for argv in found:
        try:
            args = parser().parse_args(argv)
        except SystemExit:
            pytest.fail(f"not a sentinel command: python -m sentinel {' '.join(argv)}")
        used.add((args.cmd, getattr(args, "action", None)))
    # the steps the runbook stands on
    assert {("server", "add-shadow"), ("server", "use-probe"), ("server", "collector"), ("parity", None),
            ("probe-release", "bundle")} <= used
    assert ["server", "use-probe", "redwood-staging", "--back"] in found


def test_runbook_never_shows_the_key():
    """review R2-1: the commands making a key print only the path of their 600 key file (no --stdout); the block
    copies that file into its private dir and its trap deletes it, even when a later line fails."""
    keyed = 0
    for b in blocks(RUNBOOK):
        for i, ln in enumerate(b):
            if not re.search(r"python -m sentinel server (add-shadow|use-probe redwood-staging|rotate)\b", ln) \
                    or "--back" in ln:
                continue
            keyed += 1
            assert ln.startswith("CFG=$(docker compose exec -T app python -m sentinel server "), ln
            assert "--stdout" not in ln and ">" not in ln.split("#")[0], ln
            # review R3-1: absolute, so the trap still finds the file whatever directory the block is in at exit
            assert b[i + 1] == f'F="{APP}/data/probe-configs/${{CFG##*/}}" && sudo test -f "$F"', b
            assert b[i + 2].startswith('sudo cat "$F" > "$SP/config.json"'), b
            assert "umask 077 && SP=$(mktemp -d) && F=" in b, b
            assert "trap 'rm -rf \"$SP\"; [ -z \"$F\" ] || sudo rm -f \"$F\"' EXIT" in b, b
            # and the block never leaves the app directory: `cd "$SP"` only inside a nested subshell
            assert not any(ln.startswith('cd "$SP"') for ln in b), b
    assert keyed >= 4
    assert "--stdout" not in RUNBOOK.read_text().replace("`--stdout`", "")


def blocks(path: Path) -> list[list[str]]:
    """The ```sh blocks of the runbook, as lists of stripped lines."""
    return [[ln.strip() for ln in b.splitlines() if ln.strip()]
            for b in re.findall(r"```sh\n(.*?)```", path.read_text(), re.S)]


def test_runbook_blocks_stop_at_the_first_failure():
    """Review I4: a block that installs, switches or prints a key is one `( set -eu ... )` subshell, so a failure
    stops it, and its umask/cd/temporary dir stay inside; the old root agent goes off only after the install."""
    risky = re.compile(r"install\.sh|use-probe|add-shadow|server rotate|systemctl (disable|enable)")
    checked = 0
    for b in blocks(RUNBOOK):
        assert "cd /" not in b, b                     # a bare `cd /` broke the later docker compose lines
        if not any(risky.search(ln) for ln in b):
            continue
        checked += 1
        assert b[0] == "(" and b[1] == "set -eu" and b[-1] == ")", b
        if any("umask 077" in ln for ln in b):
            assert any(ln.startswith("trap 'rm -rf \"$SP\"") and ln.endswith("' EXIT") for ln in b), b
        off = [i for i, ln in enumerate(b) if "disable --now sentinel-audit" in ln]
        if off:
            installs = [i for i, ln in enumerate(b) if "install.sh" in ln]
            assert installs and max(installs) < min(off), b
    assert checked >= 4
    # outside the blocks no line leaves umask 077 in the operator's shell
    text = re.sub(r"```sh\n.*?```", "", RUNBOOK.read_text(), flags=re.S)
    assert "umask 077 &&" not in text.replace("`umask 077`", "")


def test_runbook_blocklist_copies_tolerate_a_missing_file():
    """Review M4: no ban list yet is not an error at the switch or at the rollback."""
    for b in blocks(RUNBOOK):
        for i, ln in enumerate(b):
            if "blocklist.json" in ln and ln.startswith("sudo install"):
                assert b[i - 1].startswith("if sudo test -f "), b
