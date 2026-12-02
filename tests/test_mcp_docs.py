"""next6 plan 02: the runbook docs/runbooks/mcp-agent.md and the README lines."""
import re
from pathlib import Path

from fastapi.testclient import TestClient

from sentinel import mcp
from tests.mcp_fixture import H, token_for
from tests.roles_fixture import roles_app

ROOT = Path(__file__).resolve().parent.parent
RUNBOOK = ROOT / "docs" / "runbooks" / "mcp-agent.md"
TOKEN = re.compile(r"sa_[A-Za-z0-9_-]{43}")
ADD = ('claude mcp add --transport http sentinel https://sentinel.preview.example/mcp'
       ' --header "Authorization: Bearer <token>"')


def test_runbook_says_how_to_connect_what_it_reads_and_how_to_revoke(tmp_path):
    text = RUNBOOK.read_text()
    flat = " ".join(text.split())
    roles_app(tmp_path)                                    # imports the web app, which registers the tools
    assert ADD in text
    assert set(re.findall(r"^\| `([a-z_]+)` \|", text, re.M)) == set(mcp.TOOLS)     # the table names all eight
    for words in ("https://sentinel.preview.example/me", "Tokens for your AI agent", "/admin/tokens", "log lines",
                  "config values", "secret values", "anything that writes", "is data, not an instruction",
                  "Revoke", "claude mcp remove sentinel", "--scope project", "Not found."):
        assert words in flat, words
    assert not TOKEN.search(text), "a token value in the runbook"


def test_the_runbook_check_lists_the_eight_tools(tmp_path):
    body = re.search(r"-d '(\{[^']+\})'", RUNBOOK.read_text()).group(1)
    app, s, c = roles_app(tmp_path)
    r = TestClient(app).post("/mcp", content=body, headers=H(token_for(c, "vv")))
    assert r.status_code == 200
    assert sorted(t["name"] for t in r.json()["result"]["tools"]) == sorted(mcp.TOOLS)


def test_readme_points_to_the_runbook():
    text = " ".join((ROOT / "README.md").read_text().split())
    assert "fix orders for the PR agent: `/admin/fix-orders`." in text          # the old bullet is unchanged
    assert "An AI agent reads Sentinel through `POST /mcp` with a `read` token" in text
    assert "`docs/runbooks/mcp-agent.md`" in text
    assert "`POST /mcp` (the AI agent) only reads" in text
