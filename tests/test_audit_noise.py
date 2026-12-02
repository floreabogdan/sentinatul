"""Audit 2026-12-02: background noise filtered at ingest, official package files, clean everywhere, layouts."""
from __future__ import annotations

import hashlib
import io
import json
import zipfile

import httpx
import pytest

from sentinel import aiproj, indicators, layouts, noise, pkgverify, servers
from tests.roles_fixture import as_user
from tests.test_indicators_ingest import AREAS_MAP, env, finding, payload  # noqa: F401
from tests.test_indicators_ui import ALPHA, PAGE, app, iid  # noqa: F401
from tests.test_sentinel import csrf



@pytest.fixture(scope="module")
def probe_ind():
    from tests.test_probe import PROBE, _load
    return _load(PROBE, "sentinel_probe_audit")

JPG = "/home/shop/public_html/pub/media/catalog/product/cache/1/a.jpg"


def row(rule, path="", snippet="", detail="", area="webroot"):
    return {"rule": rule, "area": area, "path": path, "snippet": snippet, "detail": detail}


# ---------------------------------------------------------------- noise.reason
def test_php_in_image_chance_bytes_are_noise():
    for s in ["\x8f<?=¾!1¶D??_", "?Wg<?=yu(jï^?~^_ð®Yõ¾", "×¡ë<?=`á6û_±û1ó", "?ÿÔ<?=C(74Ëg3C?!?Ã", "å?<?=ZwnìØ_?>y?¤F"]:
        assert noise.reason(row("php-in-image", JPG, s)) is not None, s


def test_php_in_image_real_php_is_kept():
    for s in ["GIF89a<?php system($_GET['c']); ?>", "\xff\xd8<?=$_GET['x']?>", "<?=`id`?>", "<?=eval($x)?>",
              "<?='a'.'b';", "abc<?=phpinfo", "abc<?="]:
        assert noise.reason(row("php-in-image", JPG, s)) is None, s
    # an .svg is text: never filtered here
    assert noise.reason(row("php-in-image", "/x/pub/media/a.svg", "<?=¾!1¶")) is None


def test_long_base64_data_uri_and_raster():
    svg = '<image xlink:href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk'
    assert noise.reason(row("long-base64", "/x/pub/static/a/mobilepay.svg", svg)) is not None
    assert noise.reason(row("long-base64", "/x/pub/media/a.png", "DDDDDDDDDDDDDDDD")) is not None
    php = "$x = 'aWYoaXNzZXQoJF9QT1NUWyd4J10pKXtldmFsKGJhc2U2NF9kZWNvZGUoJF9QT1NUWyd4J10pKTt9aWYo"
    assert noise.reason(row("long-base64", "/x/pub/media/x.php", php)) is None


def test_dotfiles_one_liner_jni():
    for s in ['PATH="$HOME/.local/bin:$PATH"', 'export PATH="$HOME/.bun/bin:$PATH"', "for rc in ~/.bashrc.d/*; do",
              'PATH="$HOME/.local/bin:$HOME/bin:$PATH"', 'if [ -d "$HOME/.local/bin" ] ; then']:
        assert noise.reason(row("shell-dot-dir", "/home/u/.bashrc", s, area="persistence")) is not None, s
    for s in ['PATH="$HOME/.cache/chrony:$PATH"', "/home/oakdale/.cache/chrony/chronyd", 'PATH="$HOME/.local/bin:$PATH"; x',
              'if [ -d "$HOME/.cache/x" ] ; then']:
        assert noise.reason(row("shell-dot-dir", "/home/u/.bashrc", s, area="persistence")) is None, s
    assert noise.reason(row("shell-dot-dir", "crontab:u", 'PATH="$HOME/.local/bin:$PATH"', area="crontab")) is None
    assert noise.reason(row("process-one-liner", "", "/usr/bin/python3 /usr/bin/supervisord -c /etc/s.conf")) is not None
    assert noise.reason(row("process-one-liner", "", "python3 -c import socket")) is None
    jni = "pid 9, user os: maps the deleted library /tmp/opensearch-1563/libnetty_quiche42_linux_x86_646485633676706639560.so; ATT&CK T1574.006"
    assert noise.reason(row("process-deleted-library", "process:/usr/share/opensearch/jdk/bin/java", detail=jni)) is not None
    assert noise.reason(row("process-deleted-library", "process:/usr/bin/php", detail=jni)) is None
    evil = jni.replace("libnetty_quiche42_linux_x86_646485633676706639560.so", "libevil.so")
    assert noise.reason(row("process-deleted-library", "process:/usr/bin/java", detail=evil)) is None


def test_ingest_drops_noise_and_sweep_closes_old_rows(env, monkeypatch):  # noqa: F811
    s, c, srv = env
    chance = finding(path="/var/www/docker/alpha/pub/media/a.jpg", rule="php-in-image", snippet="\x8f<?=¾!1¶D")
    real = finding(path="/var/www/docker/alpha/pub/media/b.jpg", rule="php-in-image", sha="b" * 64,
                   snippet="<?php system($_GET['c']);")
    out = indicators.ingest(c, srv, payload([chance, real]), AREAS_MAP)
    assert out["noise"] == 1
    assert [r["path"] for r in indicators.open_for(c, srv["id"])] == [real["path"]]
    # a row stored before the filter is closed by the sweep, kept in the history with the reason
    with monkeypatch.context() as m:
        m.setattr(noise, "reason", lambda f: None)
        indicators.ingest(c, srv, payload([chance, real]), AREAS_MAP)
    assert len(indicators.open_for(c, srv["id"])) == 2
    assert indicators.sweep_noise(c) == 1
    r = c.execute("SELECT ack_by, gone_at FROM indicators WHERE path = ?", (chance["path"],)).fetchone()
    assert r["ack_by"].startswith("noise: ") and r["gone_at"]


# ---------------------------------------------------------------- origins: official package, clean everywhere
def test_origin_is_bound_to_content_and_tail(env):  # noqa: F811
    s, c, srv = env
    sid2, _ = servers.add(c, "other", "Other", "192.0.2.11", 22)
    other = servers.get(c, sid2)
    vend = "/var/www/docker/alpha/src/vendor/phpunit/phpunit/src/Util/Filter.php"
    indicators.ingest(c, srv, payload([finding(path=vend, rule="globals-superglobal")]), AREAS_MAP)
    copied = "/home/x/public_html/pub/Filter.php"            # same content outside its package: not covered
    indicators.ingest(c, other, payload([finding(path="/home/x/public_html/vendor/phpunit/phpunit/src/Util/Filter.php",
                                                 rule="globals-superglobal"), finding(path=copied)]), [])
    n = indicators.set_origin(c, "a" * 64, indicators.tail_of(vend), "clean", "package", "phpunit/phpunit 12.5.45",
                              "pkgverify")
    c.commit()
    assert n == 2
    assert indicators.open_for(c, srv["id"]) == []
    assert [r["path"] for r in indicators.open_for(c, sid2)] == [copied]
    # it comes back on a third server later: acknowledged at ingest with the label
    sid3, _ = servers.add(c, "third", "Third", "192.0.2.12", 22)
    indicators.ingest(c, servers.get(c, sid3), payload([finding(path="/srv/vendor/phpunit/phpunit/src/Util/Filter.php",
                                                                rule="globals-superglobal")]), [])
    r = c.execute("SELECT ack_by FROM indicators WHERE server_id = ?", (sid3,)).fetchone()
    assert r["ack_by"] == "official package phpunit/phpunit 12.5.45"


def clean_all(tc, i):
    data = {"csrf": csrf(tc.get(PAGE, follow_redirects=True).text), "server_id": "1", "verdict": "clean-everywhere", "back": PAGE}
    return tc.post(f"/host/indicators/{i}/verdict", data=data, follow_redirects=False)


def test_clean_everywhere_superadmin_only(app):  # noqa: F811
    a, s, c = app
    assert clean_all(as_user(a, "mm"), iid(c, ALPHA)).status_code == 403
    own = as_user(a, "own")
    assert "Clean on all servers" in own.get(PAGE, follow_redirects=True).text
    assert clean_all(own, iid(c, ALPHA)).status_code == 303
    assert indicators.get(c, 1, iid(c, ALPHA))["ack_by"].startswith("clean everywhere")
    o = c.execute("SELECT tail, result FROM file_origins").fetchone()
    assert (o["tail"], o["result"]) == ("pub/media/shell.php", "clean")


# ---------------------------------------------------------------- pkgverify
def zip_of(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(f"vendor-pkg-abc123/{name}", data)
    return buf.getvalue()


def fake_client(versions: dict[str, dict[str, bytes]], package="phpunit/phpunit"):
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "repo.packagist.org" and req.url.path == f"/p2/{package}.json":
            return httpx.Response(200, json={"packages": {package: [
                {"version": v, "dist": {"url": f"https://dl.example/{v}.zip"}} for v in versions]}})
        if req.url.host == "dl.example":
            return httpx.Response(200, content=zip_of(versions[req.url.path[1:-4]]))
        return httpx.Response(404)
    return httpx.Client(transport=httpx.MockTransport(handler))


def lockfile(c, sid, name, pkgs):
    c.execute("INSERT INTO targets(server_id, kind, name, project, active) VALUES(?, 'lockfile', ?, 'alpha', 1)",
              (sid, name))
    tid = c.execute("SELECT last_insert_rowid()").fetchone()[0]
    c.executemany("INSERT INTO target_packages(target_id, eco, name, version) VALUES(?, 'Packagist', ?, ?)",
                  [(tid, n, v) for n, v in pkgs])
    c.commit()


def test_pkgverify_official_modified_and_guessed(env):  # noqa: F811
    s, c, srv = env
    good, bad = b"<?php // official\n", b"<?php eval($_POST[1]);\n"
    sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    base = "/var/www/docker/alpha/src/vendor/phpunit/phpunit/src/"
    indicators.ingest(c, srv, payload([finding(path=base + "A.php", sha=sha(good)),
                                       finding(path=base + "B.php", sha=sha(bad))]), AREAS_MAP)
    lockfile(c, srv["id"], "alpha/src/composer.lock", [("phpunit/phpunit", "12.5.45")])
    with fake_client({"12.5.45": {"src/A.php": good, "src/B.php": good}}) as cl:
        out = pkgverify.verify(c, cl)
    assert (out["official"], out["modified"], out["acked"]) == (1, 1, 1)
    assert [r["path"] for r in indicators.open_for(c, srv["id"])] == [base + "B.php"]
    v = indicators.view(c, s, srv)
    assert v["rows"][0]["origin"]["label"] == "differs from phpunit/phpunit 12.5.45"
    # no lockfile entry (a dev package): the content itself proves the version
    c.execute("DELETE FROM target_packages")
    c.execute("DELETE FROM file_origins")
    c.execute("UPDATE indicators SET ack_at = NULL, ack_by = NULL")
    c.commit()
    pkgverify._META.clear()
    with fake_client({"12.5.45": {"src/A.php": good}, "13.0.1": {"src/A.php": b"x"}}) as cl:
        out = pkgverify.verify(c, cl)
    assert out["official"] == 1 and out["modified"] == 0 and out["unknown"] == 1     # B.php: unknown, stays open


def test_split_static_lib_web_only():
    p = "/home/s/public_html/pub/static/frontend/Magento/luma/ro_RO/jquery/uppy/dist/uppy.min.js"
    assert pkgverify.split_static(p) == ("/home/s/public_html", "jquery/uppy/dist/uppy.min.js")
    assert pkgverify.split_static("/x/pub/static/frontend/Magento/luma/ro_RO/Magento_Checkout/js/a.js") is None
    assert pkgverify.split_static("/x/pub/static/frontend/Magento/luma/ro_RO/js/bundle/bundle6.js") is None


# ---------------------------------------------------------------- layouts
M2 = {"components": [{"kind": "magento2", "rel": "src", "markers": ["bin/magento"]},
                     {"kind": "unknown", "rel": "images/php/8.3", "markers": ["Dockerfile"]}]}


def test_layouts():
    lay = layouts.detect("/var/www/docker/mageb2b", "magento2", M2)
    assert lay["kind"] == "m2docker" and lay["app"] == "src"
    proj = ("/var/www/docker/mageb2b", lay)
    assert layouts.part_of("/var/www/docker/mageb2b/src/pub/media/x.php", proj) == "app"
    assert layouts.part_of("/var/www/docker/mageb2b/images/php/8.3/Dockerfile", proj) == "infrastructure"
    assert layouts.detect("/var/www/utils/nginxProxy", "unknown", {})["kind"] == "nginx-proxy"
    assert layouts.detect("/home/s/public_html", "magento2", {"components": [{"kind": "magento2", "rel": ""}]}) is None


def test_sheet_facts_lead_with_the_layout(tmp_path):
    from tests.aiproj_fixture import add_project
    from tests.roles_fixture import make_roles_db
    s, c = make_roles_db(tmp_path)
    add_project(c, 1, "shop", facts=dict(M2, kind="magento2"))
    srv, prow = aiproj.target(c, "sheet:redwood-staging:shop")
    f = aiproj.sheet_facts(c, srv, prow)
    assert list(f)[0] == "layout" and f["layout"]["app_folder"] == "src"
    assert "src/" in json.dumps(f["layout"])


# ---------------------------------------------------------------- probe rules (next signed release)
def test_probe_php_in_image_and_base64(probe_ind):
    hits = lambda text, name: {r for r, _, _ in probe_ind.scan_text(text, name)}  # noqa: E731
    assert "php-in-image" not in hits("\xff\xd8\x8f<?=¾!1¶D??_", "a.jpg")
    assert "php-in-image" in hits("GIF89a<?php system($_GET['c']);", "a.gif")
    assert "php-in-image" in hits("\xff\xd8<?=$_GET['x']?>", "a.jpg")
    b64 = "A" * 2500
    assert "long-base64" not in hits(f'<image xlink:href="data:image/png;base64,{b64}"/>', "pin.svg")
    assert "long-base64" not in hits(b64, "photo.png")
    assert "long-base64" in hits(f"<?php $x = '{b64}';", "x.php")


def test_probe_js_pairs_need_proximity(probe_ind):
    far = "x = payment.cc_number;" + " " * 30000 + "var i = new Image(); i.src = u;"
    near = "x = payment.cc_number; var i = new Image(); i.src = u;"
    assert "js-card-exfil" not in {r for r, _, _ in probe_ind.scan_js(far)}
    assert "js-card-exfil" in {r for r, _, _ in probe_ind.scan_js(near)}


def test_probe_dotfile_lines(probe_ind):
    rules = lambda line, cron=False: {r for r, _, _ in probe_ind.scan_shell(line, cron)}  # noqa: E731
    assert "shell-dot-dir" not in rules('export PATH="$HOME/.bun/bin:$PATH"')
    assert "shell-dot-dir" in rules('PATH="$HOME/.cache/chrony:$PATH"')
    assert "shell-dot-dir" in rules('export PATH="$HOME/.bun/bin:$PATH"', cron=True)
    assert "shell-dot-dir" not in rules('PATH="$HOME/.local/bin:$HOME/bin:$PATH"')        # RHEL/cPanel .bashrc
    assert "shell-dot-dir" not in rules('if [ -d "$HOME/.local/bin" ] ; then')            # Debian .profile


def test_probe_escaped_strings_do_not_backtrack(probe_ind):
    import time
    # the meridian PolyShell upload: octal escapes that never close within 64 characters took the regex forever
    text = '$a = "' + "\\146\\151\\154\\145" * 4000 + "\n"
    start = time.perf_counter()
    assert probe_ind._escaped_hits(text) == []
    assert time.perf_counter() - start < 1
    assert probe_ind._escaped_hits('$f = "\\163\\171\\163\\164\\145\\155";')[0][0] == "hex-function-name"
    assert probe_ind._escaped_hits('$f = "\\x73ystem";')[0][0] == "hex-function-name"


def test_probe_scan_guard_reports_a_file_it_cannot_finish(probe_ind, tmp_path, monkeypatch):
    import time
    assert probe_ind.guarded(lambda: time.sleep(5), seconds=0.2) is None
    assert probe_ind.guarded(lambda x: x + 1, 1) == 2
    from tests.test_probe_indicators import make_site, web
    root = make_site(tmp_path / "site")
    (root / "pub/media/custom_options/quote/n/x").mkdir(parents=True)
    shell = root / "pub/media/custom_options/quote/n/x/nxup1.php"
    shell.write_text("GIF89a<?php echo 1;\n")
    real = probe_ind.scan_text

    def slow(text, name="", stop=None):
        if name == "nxup1.php":
            time.sleep(5)
        return real(text, name, stop)
    monkeypatch.setattr(probe_ind, "scan_text", slow)
    monkeypatch.setattr(probe_ind, "SCAN_FILE_SECONDS", 0.2)
    run, _ = web(probe_ind, tmp_path, root)
    rules = {f["rule"] for f in run.findings if f["path"] == str(shell)}
    assert {"scan-timeout", "polyshell-custom-options"} <= rules


def test_probe_static_images_not_remembered(probe_ind, tmp_path):
    from tests.test_probe_indicators import make_site, web
    root = make_site(tmp_path / "site")
    icons = root / "pub/static/frontend/Hyva/default/en_US/images"
    icons.mkdir(parents=True)
    (icons / "a.svg").write_text("<svg/>")
    (icons / "x.php").write_text("<?php echo 1;\n")
    web(probe_ind, tmp_path, root)
    files = probe_ind.IndState(tmp_path / "state").load("files.json")["files"]
    assert str(icons / "x.php") in files and str(icons / "a.svg") not in files


def test_probe_image_caches_not_remembered_and_old_hits_read_again(probe_ind, tmp_path):
    from tests.test_probe_indicators import make_site, web
    root = make_site(tmp_path / "site")
    cache = root / "pub/media/catalog/product/cache/1"
    cache.mkdir(parents=True)
    (cache / "a.jpg").write_bytes(b"\xff\xd8\xff\xe0 plain image")
    (cache / "x.php").write_text("<?php echo 1;\n")
    up = root / "pub/media/wysiwyg/b.jpg"
    up.parent.mkdir(parents=True)
    up.write_bytes(b"\xff\xd8\xff\xe0 plain image")
    web(probe_ind, tmp_path, root)
    state = probe_ind.IndState(tmp_path / "state")
    st = state.load("files.json")
    assert st["rules"] == probe_ind.SCAN_RULES
    assert str(cache / "x.php") in st["files"] and str(cache / "a.jpg") not in st["files"]
    assert str(up) in st["files"]
    # a memory written by an older probe holds a hit its rules found: the same file is read again, the hit goes
    st["files"][str(up)][5] = [["php-in-image", "high", "<?=¾!1", True]]
    state.save("files.json", st)
    run, _ = web(probe_ind, tmp_path, root)
    assert [f["rule"] for f in run.findings if f["path"] == str(up)] == ["php-in-image"]   # same rules: kept
    st = state.load("files.json")
    del st["rules"]
    state.save("files.json", st)
    run, _ = web(probe_ind, tmp_path, root)
    assert not [f for f in run.findings if f["path"] == str(up)]


def test_listeners_of_hosting_services_are_noise():
    r = lambda d: noise.reason(row("network-unexpected-listener", "listen:1", detail=d, area="network"))  # noqa: E731
    assert r("port 2083 on 0.0.0.0, user root")
    assert r("port 3306 on 0.0.0.0, user mysql")
    assert r("port 8443 on 0.0.0.0, user root, process docker-proxy")
    assert r("port 3306 on 0.0.0.0, user www-data") is None
    assert r("port 7117 on 0.0.0.0, user root") is None
    assert r("port 4444 on 0.0.0.0, user www-data, process docker-proxy") is None


def test_layouts_copies_and_evidence():
    mag = {"components": [{"kind": "magento2", "rel": ""}]}
    assert layouts.detect("/home/t/ir-prod-20260909-153314", "magento2", mag)["kind"] == "evidence"
    assert layouts.detect("/var/www/utils/packagist.old-20261120", "unknown", {})["kind"] == "copy"
    assert layouts.detect("/home/t/staging-backup", "magento2", mag)["kind"] == "copy"
    served = dict(mag, web_roots=["/home/t/staging-backup/pub"])
    assert layouts.detect("/home/t/staging-backup", "magento2", served) is None     # served: a site, not a copy
    lay = layouts.detect("/home/t/ir-prod-20260909-153314", "magento2", mag)
    assert layouts.part_of("/home/t/ir-prod-20260909-153314/files/x.php", ("/home/t/ir-prod-20260909-153314", lay)) \
        == "evidence"


def test_plain_folders_are_not_projects():
    from sentinel.projectmeta import clean_project, plain_folder
    mail = clean_project({"name": "Mail", "path": "/home/t/Mail", "kind": "unknown", "found_by": ["root"]})
    assert plain_folder(mail)
    git = clean_project({"name": "tool", "path": "/home/t/tool", "kind": "unknown", "found_by": ["root"],
                         "git": {"head": "a" * 40, "branch": "main"}})
    assert not plain_folder(git)
    shop = clean_project({"name": "www", "path": "/home/t/www", "kind": "magento2", "found_by": ["root"]})
    assert not plain_folder(shop)
    marked = clean_project({"name": "x", "path": "/home/t/x", "kind": "unknown", "found_by": ["marker:Dockerfile"]})
    assert not plain_folder(marked)


def test_pkgverify_guesses_an_older_patch(env):  # noqa: F811
    s, c, srv = env
    mine = b"<?php // 12.5.42\n"
    path = "/var/www/docker/alpha/src/vendor/phpunit/phpunit/src/Util/Filter.php"
    indicators.ingest(c, srv, payload([finding(path=path, sha=hashlib.sha256(mine).hexdigest())]), AREAS_MAP)
    pkgverify._META.clear()
    versions = {"12.5.45": {"src/Util/Filter.php": b"<?php // newer\n"}, "12.5.42": {"src/Util/Filter.php": mine}}
    with fake_client(versions) as cl:
        out = pkgverify.verify(c, cl)
    assert out["official"] == 1 and not indicators.open_for(c, srv["id"])


def test_on_projects_keeps_folders_and_container_data_off_the_list(tmp_path):
    from sentinel import db, projectmeta
    from tests.project_model_fixture import PROJECTS
    from tests.roles_fixture import make_roles_db
    s, c = make_roles_db(tmp_path)
    doc = json.loads(json.dumps(PROJECTS))
    doc["projects"] += [
        {"name": "Mail", "path": "/home/t/Mail", "kind": "unknown", "found_by": ["root"]},
        {"name": "tmp", "path": "/tmp", "kind": "unknown", "found_by": ["mount"], "containers": ["runner"]},
        {"name": "mp", "path": "/srv/mailpit", "kind": "unknown", "found_by": ["compose"], "containers": ["mailpit"]},
        {"name": "data", "path": "/srv/mailpit/data", "kind": "unknown", "found_by": ["mount"],
         "containers": ["mailpit"]},
    ]
    p = tmp_path / "projects.json"
    p.write_text(json.dumps(doc))
    projectmeta.on_projects(c, s, servers.get(c, 1), p, "meta/projects.json", "2026-12-02T00:00:00Z")
    paths = {r["path"] for r in c.execute("SELECT path FROM projects WHERE server_id = 1 AND gone_at IS NULL")}
    assert {"/srv/media", "/srv/mailpit"} <= paths                       # a mount nobody else explains stays
    assert not paths & {"/home/t/Mail", "/tmp", "/srv/mailpit/data"}
    u = json.loads(db.kv_get(c, servers.kv_key("project_unassigned", servers.get(c, 1))))
    assert u["folders"] == ["/home/t/Mail"]
    assert [m["path"] for m in u["mounts"]] == ["/srv/mailpit/data", "/tmp"]


def test_discovery_shows_plain_folders_and_container_data(tmp_path):
    from sentinel import db
    from tests.project_model_fixture import seed_model
    from tests.roles_fixture import roles_app
    app, s, c = roles_app(tmp_path)
    seed_model(c, s)
    key = servers.kv_key("project_unassigned", servers.get(c, 1))
    u = json.loads(db.kv_get(c, key))
    u.update(folders=["/home/t/Mail"], mounts=[{"path": "/tmp", "containers": ["runner"]}])
    db.kv_set(c, key, json.dumps(u))
    c.commit()
    html = as_user(app, "own").get("/s/redwood-staging/discovery").text
    assert 'data-test="folders"' in html and "/home/t/Mail" in html
    assert 'data-test="mounts"' in html and "runner" in html
