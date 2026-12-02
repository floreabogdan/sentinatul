from tests import probeload

P0 = probeload.load()
PS3, STATS3, INSPECT3 = (P0.v2["stats"].PS[:3], P0.v2["stats"].STATS[:3], P0.v2["stats"].INSPECT[:3])


def fake_sh(outputs, calls=None):
    def sh(argv, **kw):
        if calls is not None:
            calls.append(tuple(argv))
        return 0, outputs[tuple(argv[:3])], ""
    return sh


def ctx(P, tmp_path, mode="collect"):
    return P.v2["kit"].make_ctx("beat", {"server": "t"}, tmp_path, tmp_path, mode, P)


def test_parse_units():
    st = probeload.load().v2["stats"]
    assert st.parse_size("734MiB") == 734 << 20 and st.parse_size("1.5kB") == 1500 and st.parse_size("2GB") == 2 * 10**9
    assert [st.parse_size(x) for x in ("--", "", "12 parsecs", "1e400GB", "-5B")] == [None] * 5
    assert st.parse_pair("1.2MB / 800kB") == (1_200_000, 800_000) and st.parse_pct("12.50%") == 12.5


def test_stats_rows(tmp_path, monkeypatch):
    P = probeload.load(); st = P.v2["stats"]
    ps = b'{"Names":"shop-php","State":"running","Status":"Up 2 hours (healthy)"}\n{"Names":"bad name;rm","State":"x"}\n'
    stats = b'{"Name":"shop-php","CPUPerc":"12.5%","MemUsage":"700MiB / 2GiB","NetIO":"1.2MB / 800kB","PIDs":"14"}\n'
    monkeypatch.setattr(P.v2["kit"], "sh", fake_sh({PS3: ps, STATS3: stats, INSPECT3: b"/shop-php 3\n"}))
    out = st.part_stats(ctx(P, tmp_path))
    row = out["containers"][0]
    assert row == {"name": "shop-php", "state": "running", "health": "healthy", "restarts": 3, "cpu": 12.5,
                   "mem": 700 << 20, "mem_limit": 2 << 30, "rx": 1_200_000, "tx": 800_000, "pids": 14}
    assert len(out["containers"]) == 1


def test_rotating_half_over_150(tmp_path, monkeypatch):
    P = probeload.load(); st = P.v2["stats"]
    names = [f"c{k:03d}" for k in range(200)]
    ps = "".join(f'{{"Names":"{n}","State":"running","Status":"Up"}}\n' for n in names).encode()
    calls = []
    monkeypatch.setattr(P.v2["kit"], "sh", fake_sh({PS3: ps, STATS3: b"", INSPECT3: b""}, calls))
    out = st.part_stats(ctx(P, tmp_path))
    asked = [a for a in calls if a[:2] == ("docker", "stats")][0][5:]
    assert len(asked) == 100 and asked[0] == "c000" and out["_stats_pos"] == 100


def test_dry_run_non_root_never_raises(tmp_path, monkeypatch):
    P = probeload.load(); kit = P.v2["kit"]
    monkeypatch.setattr(kit, "sh", lambda argv, **k: (1, b"", "permission denied while trying to connect"))
    c = ctx(P, tmp_path, mode="dry-run"); c.root = False
    assert kit.run_part(c, kit.registry()["beat"]["stats"]) is None
    assert P.CAPS["beat.stats"]["status"] == "denied"
