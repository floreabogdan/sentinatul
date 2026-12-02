"""Plan 11 Task 5: the install page says in plain words what reads, run_recipe and deploy_commit allow."""
import html
from pathlib import Path

from tests.roles_fixture import as_user
from tests.test_probe_install_tar import https_app, post, with_release

TEMPLATE = Path(__file__).resolve().parents[1] / "sentinel" / "templates" / "_probe_allows.html"

ALLOWS = (
    "A read listed in \"reads\" lets Sentinel ask this server for the last lines of a container log, a fresh audit "
    "or inventory, or the data-store checks, without a 2FA code, to people whose role allows it.",
    "run_recipe runs a command that the server's admin wrote in config.json; whoever controls Sentinel can start it, "
    "so list it in \"actions\" only if you trust Sentinel with that command.",
    "deploy_commit fetches a git checkout and moves it forward to a commit chosen in Sentinel, as the owner of the "
    "directory, and can run one recipe after it; this is code execution on this server for whoever controls "
    "Sentinel.",
)


def _page(tmp_path):
    app, s, c = https_app(tmp_path)
    with_release(s, c, 8)
    own = as_user(app, "own")
    r = post(own, "/admin/servers/add", slug="birch2", name="Redwood Birch", address="66.77.77.14",
             ssh_user="alix", ssh_port="35722", variant="full", ban="none")
    assert r.status_code == 200
    return html.unescape(r.text)


def test_install_page_says_what_each_allows(tmp_path):
    page = _page(tmp_path)
    assert [a for a in ALLOWS if a not in page] == []
    assert "All three stay off until they are listed in config.json on the server." in page


def test_install_page_allows_block_has_no_inline_style():
    text = TEMPLATE.read_text()
    assert "style=" not in text and "<script" not in text and " onclick" not in text
