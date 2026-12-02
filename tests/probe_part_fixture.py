"""Run one probe 2.0 part with a fake `kit.sh`, a chosen euid and mode (plan 03 Task 4)."""


def run_probe_part(probe, name, tmp_path, answers, *, euid=1000, mode="dry-run", kind="audit", cfg=None,
                   share=None, monkeypatch):
    """-> (ctx, calls): calls are (tuple(argv), timeout) in order; answers map an argv prefix to (rc, stdout,
    stderr), the longest matching prefix wins, default (127, b"", "not found")."""
    kit = probe.v2["kit"]
    part = kit.registry()["collectors"][name]
    calls = []

    def fake_sh(argv, *, timeout, limit=4 << 20, stdin=None, env=None, user=None, cwd=None):
        cmd = tuple(argv)
        assert any(cmd[:len(c)] == c for c in part.commands), f"{name}: undeclared command {cmd!r}"
        calls.append((cmd, timeout))
        hits = [k for k in answers if cmd[:len(k)] == tuple(k)]
        if not hits:
            return 127, b"", "not found"
        rc, out, err = answers[max(hits, key=len)]
        return rc, out[:limit], err

    monkeypatch.setattr(probe.os, "geteuid", lambda: euid)
    monkeypatch.setattr(kit, "sh", fake_sh)
    ctx = kit.make_ctx(kind, cfg or {"server": "t"}, tmp_path / "staging", tmp_path / "state", mode, probe)
    ctx.share.update(share or {})
    kit.run_part(ctx, part)
    return ctx, calls
