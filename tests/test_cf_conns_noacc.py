"""Adding a connection without an Account ID: Sentinel finds the account the token sees (Alix, 2026-12-01:
the browser blocked the form silently when the Account ID was left empty)."""
import pytest

from sentinel import cloudflare
from tests.cf_fake import ACC, ZONES, err, ok, standard
from tests.test_cf_conns import env  # noqa: F401  (fixture)

OTHER = "b" * 32
USER_TOKEN = "cfut_" + "U" * 40


def user_fake(accounts, zones_by_acc):
    fake = standard().on("GET", "/user/tokens/verify", ok({"id": "u1", "status": "active"}))
    fake.on("GET", "/accounts", ok(accounts))
    for a in accounts:
        fake.on("GET", f"/accounts/{a['id']}", ok(a))
    zones = [{**z, "account": {"id": acc}} for acc, zs in zones_by_acc.items() for z in zs]
    fake.on("GET", "/zones", lambda req, body: ok(
        [z for z in zones if req.url.params.get("account.id") in (None, z["account"]["id"])]))
    return fake


def add(s, c, fake, token=USER_TOKEN):
    return cloudflare.add(c, s, name="Redwood", account_id="", token=token, by="own", transport=fake.transport)


def test_single_account_is_used(env):  # noqa: F811
    s, c = env
    fake = user_fake([{"id": ACC, "name": "Redwood"}], {ACC: ZONES})
    cid = add(s, c, fake)
    assert c.execute("SELECT account_id FROM cf_conns WHERE id = ?", (cid,)).fetchone()[0] == ACC
    assert c.execute("SELECT COUNT(*) FROM cf_zones").fetchone()[0] == 2


def test_the_only_account_with_zones_is_used(env):  # noqa: F811
    s, c = env
    fake = user_fake([{"id": OTHER, "name": "Personal"}, {"id": ACC, "name": "Redwood"}], {ACC: ZONES})
    cid = add(s, c, fake)
    assert c.execute("SELECT account_id FROM cf_conns WHERE id = ?", (cid,)).fetchone()[0] == ACC


def test_several_accounts_with_zones_ask_for_one(env):  # noqa: F811
    s, c = env
    fake = user_fake([{"id": OTHER, "name": "Personal"}, {"id": ACC, "name": "Redwood"}],
                     {ACC: ZONES[:1], OTHER: ZONES[1:]})
    with pytest.raises(cloudflare.CfUserError, match=f"several accounts.*Personal \\({OTHER}\\).*Redwood \\({ACC}\\)"):
        add(s, c, fake)
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 0


def test_no_account_visible(env):  # noqa: F811
    s, c = env
    with pytest.raises(cloudflare.CfUserError, match="sees no Cloudflare account"):
        add(s, c, user_fake([], {}))


def test_refused_token_while_looking(env):  # noqa: F811
    s, c = env
    fake = standard().on("GET", "/accounts", (401, err(1000, "Invalid API Token")))
    with pytest.raises(cloudflare.CfUserError, match="Cloudflare refused the token"):
        add(s, c, fake)


def test_empty_token_has_a_clear_error(env):  # noqa: F811
    s, c = env
    with pytest.raises(cloudflare.CfUserError, match="Paste the Cloudflare API token"):
        add(s, c, standard(), token="  ")


def test_form_does_not_block_in_the_browser():
    from pathlib import Path
    html = Path("sentinel/templates/admin_cloudflare.html").read_text()
    form = html[html.index('<form method="post" action="/admin/cloudflare"'):]
    form = form[:form.index("</form>")]
    assert "novalidate" in form and 'pattern="[0-9a-fA-F]{32}"' not in form
