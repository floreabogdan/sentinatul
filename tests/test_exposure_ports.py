"""Inside vs outside ports and service fingerprints (sentinel/exposure_ports.py, idea #9, Batch 16 Q2). No network:
the connect and the GET are lambdas."""
from sentinel import exposure, exposure_ports as ep

V4, V6 = "185.15.59.224", "2a02:ec80:300::1"
META = {"listeners": [{"proto": "tcp", "addr": "0.0.0.0", "port": 9200, "public": True, "process": "java"},
                      {"proto": "tcp6", "addr": "::", "port": 8025, "public": True, "process": "mailpit"},
                      {"proto": "tcp", "addr": "127.0.0.1", "port": 6379, "public": False, "process": "redis"},
                      {"proto": "udp", "addr": "0.0.0.0", "port": 53, "public": True}],
        "containers": [{"name": "varnish", "ports": "0.0.0.0:6081->6081/tcp, 127.0.0.1:32770->5432/tcp"}]}


def no_wait():
    pass


def test_addresses_only_near_what_sentinel_knows():
    got = ep.addresses(V4, [V4, "185.15.59.10", V6, "8.8.8.8", "10.0.0.5"], ["2a02:ec80:300::9"])
    assert got == [V4, "185.15.59.10", V6]           # 8.8.8.8 is not near the server: a probe cannot point us there
    assert ep.addresses("10.1.2.3", ["10.1.2.3"], []) == []


def test_targets_from_listeners_docker_and_always_docker_api():
    t = {x["port"]: x for x in ep.targets(META, None, [V4, V6])}
    assert set(t) == {9200, 8025, 6081, 2375, 2376}  # loopback, udp and 127.0.0.1-published never tried
    assert t[9200]["addrs"] == [V4] and t[8025]["addrs"] == [V4, V6] and t[2375]["addrs"] == [V4, V6]
    assert t[6081]["inside"] == ["docker: varnish"]


def test_fingerprints():
    def fp(port, st, body=b"", hd=None):
        s, auth = ep.fingerprint(port, {"status": st, "headers": hd or {}, "body": body})
        return (s.key if s else None, auth)
    assert fp(2375, 200, b"OK", {"api-version": "1.45"}) == ("docker-api", "open")
    assert fp(9200, 200, b'{"cluster_name" : "x", "tagline" : "You Know, for Search"}') == ("elasticsearch", "open")
    assert fp(9200, 401, b'{"error":{"type":"security_exception"}}') == ("elasticsearch", "protected")
    assert fp(8025, 200, b"<title>Mailpit</title>") == ("mailcatcher", "open")
    assert fp(8081, 200, b"<title>phpMyAdmin</title>") == ("phpmyadmin", "protected")
    assert fp(6081, 200, b"", {"x-varnish": "123"}) == ("varnish", "open")
    assert fp(8080, 200, b"OK") == (None, "")        # "OK" alone is no Docker API off 2375/2376


def test_check_connect_one_get_and_severity():
    tgts = ep.targets(META, None, [V4, V6])
    gets = []
    pages = {9200: {"status": 200, "headers": {}, "body": b'{"cluster_name": "es"}'}}

    def getter(u):
        gets.append(u)
        return pages.get(int(u.rsplit(":", 1)[1].split("/")[0]), {"status": 404, "headers": {}, "body": b""})
    rows, got = ep.check(tgts, (), exposure.PORTS, lambda a, p: p in (9200, 2375), getter, no_wait, lambda: "now")
    by = {f["check_key"]: f for f in got}
    assert set(by) == {"port:9200", "port:2375"}
    assert by["port:9200"]["severity"] == "critical" and "no login" in by["port:9200"]["title"]
    assert by["port:2375"]["severity"] == "high"      # reachable but not proven to be Docker
    assert gets == [f"http://{V4}:9200/", f"http://{V4}:2375/_ping"]    # one GET per reachable port, first address
    assert {(r["port"], r["addr"], r["reachable"]) for r in rows} >= {(8025, V6, False), (2376, V6, False)}
    # an expected port is fine, unless what answers there is critical
    _, got = ep.check(tgts, (9200, 2375), exposure.PORTS, lambda a, p: p in (9200, 2375), getter, no_wait,
                      lambda: "now")
    assert [f["check_key"] for f in got] == ["port:9200"]
