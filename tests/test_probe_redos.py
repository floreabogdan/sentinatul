"""Probe 1.3 review I-2: config parsing stays linear on adversarial text (a container user may write it)."""
import time

import pytest

from tests.test_probe import probe  # noqa: F401

MB = 1 << 20


def _fill(unit: str) -> str:
    return unit * (MB // len(unit))


ADVERSARIAL = {
    "include_spaces": "Include a" + " " * 200_000 + "b\n",
    "include_short_lines": _fill("Include a" + " " * 3000 + "b\n"),
    "define_short_lines": _fill("Define A" + " " * 3000 + "x\n"),
    "blank_lines": _fill("\n") + "ServerName x\n",
    "blank_lines_cr": _fill(" \n\t\n"),
    "open_vhosts": _fill("<VirtualHost a>"),
    "vhost_blank": "<VirtualHost a>\n" + _fill("\n \n") + "</VirtualHost>\n",
    "vhost_names": "<VirtualHost a>\n" + _fill("ServerName" + " " * 2000 + "\n") + "</VirtualHost>\n",
    "nginx_open_servers": _fill("server{"),
    "nginx_root_no_semicolon": "server {" + _fill("root a ") + "}",
    "nginx_nested": "server { " * (MB // 20) + "}" * (MB // 20),
}


def _linear(fn, text, *a) -> bool:
    """fn(text, *a) takes under 1 s of CPU, or, on a machine so loaded that even linear work is
    slow, no more than 8x the time of a quarter of the text (quadratic work would be 16x)."""
    took = _fast(fn, text, *a)
    return took < 1 or took < 8 * max(_fast(fn, text[:len(text) // 4], *a), 0.01)


def _fast(fn, *a):
    """CPU seconds of fn(*a) in this thread (not wall time, not the other threads a full test run
    leaves busy in this process: neither makes it flaky). Linear parsing of 1 MB takes ~0.25 s."""
    t = time.thread_time()
    fn(*a)
    return time.thread_time() - t


@pytest.mark.parametrize("name", sorted(ADVERSARIAL))
def test_apache_parsing_is_linear(probe, name):
    text = ADVERSARIAL[name]
    assert _linear(lambda t: probe.apache_vhosts("x", t), text)
    assert _linear(probe._includes, text, "etc/apache2", {})
    assert _linear(probe._defines, text)


@pytest.mark.parametrize("name", sorted(ADVERSARIAL))
def test_nginx_parsing_is_linear(probe, name):
    assert _linear(lambda t: probe.nginx_vhosts("x", t), ADVERSARIAL[name])


def test_parsers_still_read_normal_configs(probe):
    conf = ('# comment\n  Define ROOT "/srv/app"\nInclude "conf/vhosts/*.conf"\nIncludeOptional  extra/x.conf  \n'
            '<VirtualHost *:80 *:443>\n  ServerName a.example.ro\n\tServerAlias b.example.ro c.example.ro\n'
            '  # ServerName no.example.ro\n  DocumentRoot "${ROOT}/public"\n  ProxyPass / http://u:p@back:8080/\n'
            '  ProxyPass /x !\n</VirtualHost>\n<virtualhost [::]:80>\nServerName d.example.ro\n</virtualhost>\n')
    assert probe._defines(conf) == {"ROOT": "/srv/app"}
    assert probe._includes(conf, "etc/apache2", {}) == [("etc/apache2/conf/vhosts", "*.conf"),
                                                        ("etc/apache2/extra", "x.conf")]
    v = probe.apache_vhosts("f", conf)
    assert [x["names"] for x in v] == [["a.example.ro", "b.example.ro", "c.example.ro"], ["d.example.ro"]]
    assert v[0]["listen"] == ["*:80", "*:443"] and v[0]["root"] == "${ROOT}/public"
    assert v[0]["proxy_pass"] == ["http://***@back:8080/"]
    n = probe.nginx_vhosts("f", "http {\n server {\n  listen 80;\n  server_name a.ro b.ro;\n  root /srv/a;\n"
                                "  location / { proxy_pass http://127.0.0.1:81; }\n }\n server { server_name c.ro; }\n}\n")
    assert [x["names"] for x in n] == [["a.ro", "b.ro"], ["c.ro"]]
    assert n[0]["root"] == "/srv/a" and n[0]["proxy_pass"] == ["http://127.0.0.1:81"] and n[0]["listen"] == ["80"]


def test_nginx_root_through_a_set_variable(probe):
    """A Magento server block names no root: it sets $MAGE_ROOT and includes the shop's nginx.conf.sample."""
    conf = ("server {\n listen 443 ssl;\n server_name shop.ro www.shop.ro;\n set $MAGE_ROOT /home/shop/www;\n"
            " set $MAGE_MODE production;\n include /home/shop/www/nginx.conf.sample;\n}\n"
            "server { server_name a.ro; set $base \"/srv/a\"; root $base/public; }\n"
            "server { server_name b.ro; root $unknown/x; }\n"
            "server { server_name c.ro; set $MAGE_ROOT relative; }\n")
    v = probe.nginx_vhosts("f", conf)
    assert [x["root"] for x in v] == ["/home/shop/www/pub", "/srv/a/public", "$unknown/x", None]
    assert _linear(lambda t: probe.nginx_vhosts("x", t), "server { " + "set $a $a$a$a; root $a$a$a$a; " * 400 + "}")


def test_apache_lines_over_4k_are_skipped(probe):
    conf = "<VirtualHost *:80>\nServerName " + "a" * 5000 + ".ro\nServerName ok.example.ro\n</VirtualHost>\n"
    assert probe.apache_vhosts("f", conf)[0]["names"] == ["ok.example.ro"]


def test_vhost_opens_without_gt_linear_in_line_length(probe):
    """Review R2-M1: 1 MB of `<VirtualHost <VirtualHost ...` lines with no `>`. Quadratic matching within
    a line makes 4000-character lines 4x slower than 1000-character ones over the same 1 MB."""
    def text(width):
        return _fill(("<VirtualHost " * 400)[:width] + "\n")
    long_ = _fast(probe.apache_vhosts, "x", text(4000))
    short = _fast(probe.apache_vhosts, "x", text(1000))
    assert long_ < 0.5 or long_ < 2.5 * max(short, 0.01), (long_, short)


def test_nginx_extra_is_linear():
    import time
    from tests.probeload import load
    p = load()
    hostile = "upstream a {" + " server x;" * 50000 + "location {" * 20000 + "fastcgi_pass " + "a" * 200000
    t = time.process_time()
    p.v2["topology"].nginx_extra(p, "/x", "server {" + hostile)
    assert time.process_time() - t < 1.0


def test_compose_reader_is_linear():
    import time
    from tests.probeload import load
    pf = load().v2["projectfacts"]
    hostile = "services:\n" + "  a:\n    environment:\n" + "      - " + "A" * 200000 + "=\n" + ("    ports:\n" + "      - x\n" * 20000)
    t = time.process_time()
    pf.compose_services(hostile[:pf.COMPOSE_MAX])
    pf.dockerfile_facts("FROM " + "\\\n" * 100000)
    assert time.process_time() - t < 1.0


def test_env_php_and_wp_are_linear():
    import time
    from tests.probeload import load
    p = load()
    pf = p.v2["projectfacts"]
    t = time.process_time()
    pf.stores_from_wp("define('DB_HOST', '" + "a" * 500000)
    pf.stores_from_env_php(p, "<?php return [" + "'a' => [" * 50000)
    pf.env_pairs("A=" + "=" * 1000000)
    assert time.process_time() - t < 1.0
