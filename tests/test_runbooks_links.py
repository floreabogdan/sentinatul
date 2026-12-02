import re
from pathlib import Path

from tests.links_fixture import links_app

ROOT = Path(__file__).resolve().parent.parent
TOKEN = re.compile(r"sa_[A-Za-z0-9_-]{43}")


def api_paths(text):
    return {p.rstrip("/") for p in re.findall(r"\$SENTINEL_URL(/api/v1/[a-z/-]+)", text)}


def check(tmp_path, name, must):
    text = (ROOT / "docs" / "runbooks" / name).read_text()
    app, s, c = links_app(tmp_path)
    routes = {r.path for r in app.routes}
    used = api_paths(text)
    assert used, name
    for p in used:
        assert p in routes or p + "/{oid}" in routes, p
    assert not TOKEN.search(text), "a token value in a runbook"
    for word in must:
        assert word in text, word
    return text


def test_monthly_links_runbook(tmp_path):
    check(tmp_path, "monthly-links-agent.md",
          ("SENTINEL_API_TOKEN", "BYMONTHDAY=1", "Europe/Bucharest", "/api/v1/links/todo", "/api/v1/links/suggest",
           "`github`", "`jira`", "/admin/links"))


def test_fix_orders_runbook(tmp_path):
    text = check(tmp_path, "fix-orders-agent.md",
                 ("SENTINEL_API_TOKEN", "sentinel/fix-$ID", "## Security review", "cloudflare/security-audit-skill",
                  "Never push to the default branch", "One pull request per order"))
    assert '"state": "merged"' not in text and '\\"state\\": \\"merged\\"' not in text   # only Sentinel sets merged
    for state in ("claimed", "pr_open", "closed"):
        assert f'\\"state\\": \\"{state}\\"' in text, state
