import re
from pathlib import Path

from tests.roles_fixture import as_user
from tests.seed_rich import rich_app

SRC = Path(__file__).parent.parent / "sentinel"
MODULES = ["today.py", "mapview.py", "bans.py", "timeline.py", "mailer.py", "nudges.py", "routes/search.py"]
HAND = re.compile(r'f"/(vuln|actions|ip|project|triage/event)/\{|f"/findings\?target=\{')


def test_no_hand_built_entity_urls():
    for m in MODULES:
        hits = [ln for ln in (SRC / m).read_text().splitlines() if HAND.search(ln)]
        assert not hits, (m, hits)


def test_map_nodes_open_the_container(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get("/s/redwood-staging/map").text
    assert "/s/redwood-staging/project/alpha/container/alpha-php" in html                     # #56
    assert "/s/redwood-staging/s/" not in html


def test_ban_rows_link_the_action(tmp_path):
    app, s, c = rich_app(tmp_path)
    html = as_user(app, "own").get("/s/redwood-staging/access").text
    assert "/s/redwood-staging/s/redwood-staging" not in html
