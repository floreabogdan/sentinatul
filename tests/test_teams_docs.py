"""next6 plan 01, Task 14: the runbook and the README section."""
from pathlib import Path

ROOT = Path(__file__).parent.parent
RUNBOOK = ROOT / "docs" / "runbooks" / "teams-notifications.md"


def test_the_runbook_says_how_to_make_and_keep_the_link():
    text = RUNBOOK.read_text()
    for words in ('"Send webhook alerts to a channel"', "co-owner", "dies with", "/admin/teams", "Send a test card",
                  "Test card from Sentinel", "New link", "Servers and projects", "[Sentinel] A Teams link stopped working",
                  "HTTP 404", "202", "28 KB", "429", ".powerplatform.com", ".logic.azure.com"):
        assert words in text, words
    assert "sig=" not in text


def test_the_readme_has_a_teams_section():
    text = (ROOT / "README.md").read_text()
    assert "### Microsoft Teams alerts" in text and "docs/runbooks/teams-notifications.md" in text
    assert text.index("### Microsoft Teams alerts") < text.index("## Multi-server")
