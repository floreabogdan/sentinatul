import socketserver
import threading
import time

from tests import probeload


def serve(handler):
    hits = [0]

    class Counted(handler):
        def setup(self):
            hits[0] += 1
            super().setup()
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Counted)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1], hits


def ctx(P, tmp_path, mode="collect", cfg=None):
    return P.v2["kit"].make_ctx("beat", cfg or {"server": "t"}, tmp_path, tmp_path, mode, P)


def test_targets_filter_and_addr():
    st = probeload.load().v2["sites"]
    topo = {"vhosts": [{"names": ["shop.example.ro", "*.x.ro", "_", "localhost", "10.0.0.5", "api.shop.ro"],
                        "listen": ["8080"], "container": "proxy"}],
            "containers": [{"name": "proxy", "networks": [{"ip": "172.18.0.4"}]}]}
    assert st.targets(topo, {443}) == [{"site": "api.shop.ro", "addr": "127.0.0.1:443"},
                                       {"site": "shop.example.ro", "addr": "127.0.0.1:443"}]
    assert st.targets(topo, set())[0]["addr"] == "172.18.0.4:8080"


def test_check_endless_body_and_redirect():
    st = probeload.load().v2["sites"]

    class H(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.recv(4096)
            self.request.sendall(b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/x\r\n\r\n")
            try:
                while True:
                    self.request.sendall(b"x" * 65536)
            except OSError:
                pass
    port, hits = serve(H)
    t = time.monotonic()
    row = st.check_site({"sites": {"timeout": 2}}, "shop.example.ro", f"127.0.0.1:{port}")
    assert row["status"] == 302 and row["location"] == "evil.example" and row["bytes"] <= 65536
    assert time.monotonic() - t < 3 and hits == [1] and row["tls_ok"] is None


def test_check_hang_and_refused():
    st = probeload.load().v2["sites"]

    class Hang(socketserver.BaseRequestHandler):
        def handle(self):
            time.sleep(5)
    port, _ = serve(Hang)
    t = time.monotonic()
    assert st.check_site({"sites": {"timeout": 1}}, "a.ro", f"127.0.0.1:{port}")["error"] == "timeout"
    assert time.monotonic() - t < 2
    assert st.check_site({}, "a.ro", "127.0.0.1:1")["error"] == "refused"


def test_part_rotates_and_respects_max(tmp_path, monkeypatch):
    P = probeload.load(); st = P.v2["sites"]
    P.v2["statefiles"].write_json(tmp_path, "sites.json", {"targets": [{"site": f"s{k}.ro", "addr": "x"} for k in range(5)]})
    monkeypatch.setattr(st, "check_site", lambda cfg, s, addr="": {"site": s})
    c = ctx(P, tmp_path, cfg={"server": "t", "sites": {"max": 2}}); c.share["beat_state"] = {"site_pos": 4}
    out = st.part_sites(c)
    assert [r["site"] for r in out["sites"]] == ["s4.ro", "s0.ro"] and out["_site_pos"] == 1


def test_dry_run_non_root_never_raises(tmp_path):
    P = probeload.load(); kit = P.v2["kit"]
    c = ctx(P, tmp_path, mode="dry-run"); c.root = False
    kit.run_part(c, kit.registry()["beat"]["sites"])            # no sites.json: returns {"sites": []} or None
    kit.run_part(c, kit.registry()["collectors"]["site-targets"])
    assert not (tmp_path / "sites.json").exists()
