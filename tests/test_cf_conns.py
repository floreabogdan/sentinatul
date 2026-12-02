"""Cloudflare plan Task 4: connections, sealed tokens, the zone→site map across servers."""
import hashlib

import pytest

from sentinel import cloudflare, exposure, hostaudit, secretbox
from tests.cf_fake import ACC, KEY, TOKEN, WRITE, Z1, Z2, err, ok, standard
from tests.roles_fixture import make_roles_db

SITES1 = {"alpha.example.com": "alpha", "beta.example.com": "beta", "host.example.com": "server"}
SITES2 = {"gamma.example.com": "gamma"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hostaudit, "vhost_scope",
                        lambda conn, sid=1: dict(SITES1) if sid == 1 else dict(SITES2) if sid == 2 else {})
    monkeypatch.setattr(exposure, "sites", lambda conn, srv: sorted(SITES1 if srv["id"] == 1 else SITES2))
    s, c = make_roles_db(tmp_path, cloudflare=True, secrets_key=KEY)
    return s, c


def add(s, c, fake=None, **kw):
    fake = fake or standard()
    return cloudflare.add(c, s, name=kw.get("name", "Redwood"), account_id=kw.get("account_id", ACC),
                          token=kw.get("token", TOKEN), by="own", transport=fake.transport), fake


def test_add_stores_sealed_token_zones_and_map_across_servers(env):
    s, c = env
    cid, fake = add(s, c)
    r = c.execute("SELECT * FROM cf_conns WHERE id = ?", (cid,)).fetchone()
    assert TOKEN not in r["token_enc"] and secretbox.unseal(KEY, r["token_enc"]) == TOKEN
    assert r["token_hint"] == "cfat_…RRRR" and r["token_expires"] == "2027-06-19T00:00:00Z"
    assert {z["name"]: z["plan"] for z in c.execute("SELECT name, plan FROM cf_zones")} == \
        {"example.com": "free", "other.org": "pro"}
    got = {(x["server_id"], x["site"]) for x in c.execute("SELECT * FROM cf_sites")}
    assert got == {(1, "alpha.example.com"), (1, "beta.example.com"), (1, "host.example.com"),
                   (2, "gamma.example.com")}                          # one zone, two servers
    assert cloudflare.zone_for(c, 2, "gamma.example.com")["zone_id"] == Z1
    assert cloudflare.zone_for(c, 1, "nope.example.net") is None
    assert cloudflare.servers_of(c, cid) == {1, 2}


def test_longest_suffix_wins(env, monkeypatch):
    s, c = env
    fake = standard()
    zones = [*__import__("tests.cf_fake", fromlist=["ZONES"]).ZONES,
             {"id": "3" * 32, "name": "alpha.example.com", "status": "active", "plan": {"legacy_id": "free"}}]
    fake.on("GET", "/zones", ok(zones))
    add(s, c, fake)
    assert cloudflare.zone_for(c, 1, "alpha.example.com")["zone_id"] == "3" * 32
    assert cloudflare.zone_for(c, 1, "beta.example.com")["zone_id"] == Z1


@pytest.mark.parametrize("answer, text", [
    ((401, err(1000, "Invalid API Token")), "Cloudflare refused the token"),
    (ok({"id": "t", "status": "disabled"}), "The token is not active"),
])
def test_bad_token_refused_and_nothing_stored(env, answer, text):
    s, c = env
    fake = standard().on("GET", f"/accounts/{ACC}/tokens/verify", answer)
    fake.on("GET", "/user/tokens/verify", answer)
    with pytest.raises(cloudflare.CfUserError, match=text):
        add(s, c, fake)
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 0


def test_no_secrets_key_refuses(tmp_path, monkeypatch):
    s, c = make_roles_db(tmp_path, cloudflare=True, secrets_key="")
    with pytest.raises(cloudflare.CfUserError, match="SENTINEL_SECRETS_KEY"):
        cloudflare.add(c, s, name="x", account_id=ACC, token=TOKEN, by="own", transport=standard().transport)


def test_bad_input_refused(env):
    s, c = env
    for kw, text in (({"account_id": "nope"}, "account ID"), ({"name": ""}, "name"),
                     ({"token": "short"}, "token")):
        with pytest.raises(cloudflare.CfUserError, match=text):
            add(s, c, **kw)
    add(s, c)
    with pytest.raises(cloudflare.CfUserError, match="already"):
        add(s, c)


def test_write_token_hook_secret_and_delete(env):
    s, c = env
    cid, fake = add(s, c)
    cloudflare.set_write(c, s, cid, WRITE, transport=fake.transport)
    assert cloudflare.token(c, s, cid, write=True) == WRITE
    assert c.execute("SELECT write_hint FROM cf_conns").fetchone()[0] == "cfat_…WWWW"
    secret = cloudflare.new_hook_secret(c, cid)
    assert len(secret) >= 40
    assert c.execute("SELECT hook_hash FROM cf_conns").fetchone()[0] == hashlib.sha256(secret.encode()).hexdigest()
    cloudflare.clear_write(c, cid)
    assert tuple(c.execute("SELECT write_enc, write_hint FROM cf_conns").fetchone()) == (None, None)
    c.execute("INSERT INTO cf_events(zone_id, server_id, site, ts) VALUES(?, 1, 'alpha.example.com', 'x')", (Z1,))
    assert cloudflare.delete(c, cid) == "Redwood"
    for t in ("cf_conns", "cf_zones", "cf_sites", "cf_events", "cf_certs", "cf_insights", "cf_counts", "cf_hooks"):
        assert c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] == 0, t


def test_public_row_has_no_secret_columns(env):
    s, c = env
    cid, _ = add(s, c)
    row = cloudflare.public_row(c.execute("SELECT * FROM cf_conns").fetchone())
    assert not {"token_enc", "write_enc", "hook_hash"} & set(row)
    assert TOKEN not in repr(row)


def test_never_expiring_user_token_stores_null_expiry(env):
    s, c = env
    user_token = "cfut_" + "U" * 40
    fake = standard().on("GET", "/user/tokens/verify", ok({"id": "u1", "status": "active"}))
    fake.on("GET", f"/accounts/{ACC}", ok({"id": ACC, "name": "Redwood"}))
    cid, _ = add(s, c, fake, token=user_token)
    r = c.execute("SELECT token_expires, token_hint FROM cf_conns WHERE id = ?", (cid,)).fetchone()
    assert tuple(r) == (None, "cfut_…UUUU")
    assert "/user/tokens/verify" in fake.paths() and f"/accounts/{ACC}/tokens/verify" not in fake.paths()
    assert [x[2]["account.id"] for x in fake.calls if x[1] == "/zones"] == [ACC]   # only this account's zones


@pytest.mark.parametrize("token", ["cfut_" + "U" * 40, "L" * 40])
@pytest.mark.parametrize("status", [403, 404])
def test_user_or_legacy_token_must_see_the_account(env, token, status):
    s, c = env
    fake = standard().on("GET", "/user/tokens/verify", ok({"id": "u1", "status": "active"}))
    fake.on("GET", f"/accounts/{ACC}/tokens/verify", (401, err(1000, "Invalid API Token")))
    fake.on("GET", f"/accounts/{ACC}", (status, err(9109, "Unauthorized to access requested resource")))
    with pytest.raises(cloudflare.CfUserError, match="This token cannot see that Cloudflare account."):
        add(s, c, fake, token=token)
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 0
    assert "/zones" not in fake.paths()


def test_account_token_skips_the_account_check(env):
    s, c = env
    cid, fake = add(s, c)
    assert f"/accounts/{ACC}" not in fake.paths()


def test_zone_list_refused_leaves_nothing(env):
    s, c = env
    fake = standard().on("GET", "/zones", (403, err(9109, "Unauthorized to access requested resource")))
    with pytest.raises(cloudflare.CfUserError, match="cannot list zones"):
        add(s, c, fake)
    assert c.execute("SELECT COUNT(*) FROM cf_conns").fetchone()[0] == 0


def test_delete_drops_blocks_of_the_connection(env):
    s, c = env
    cid, _ = add(s, c)
    c.execute("INSERT INTO cf_blocks(id, conn_id, kind, net, hours, status, proposed_by, proposed_at)"
              " VALUES('b1', ?, 'block', '45.155.205.233', 24, 'active', 'own', 'x')", (cid,))
    c.execute("INSERT INTO cf_blocks(id, conn_id, kind, net, hours, status, proposed_by, proposed_at)"
              " VALUES('b2', ?, 'block', '45.155.205.234', 24, 'active', 'own', 'x')", (cid + 1,))
    cloudflare.delete(c, cid)
    assert [r[0] for r in c.execute("SELECT id FROM cf_blocks")] == ["b2"]
    with pytest.raises(cloudflare.CfUserError, match="No such"):
        cloudflare.delete(c, cid)


def test_conns_for_owner_and_manager(env):
    s, c = env
    cid, _ = add(s, c)
    from tests.roles_fixture import user
    assert [r["id"] for r in cloudflare.conns_for(c, user(c, "own"))] == [cid]
    assert cloudflare.conns_for(c, user(c, "mm")) == []
    c.execute("UPDATE cf_conns SET created_by = 'mm'")
    assert [r["id"] for r in cloudflare.conns_for(c, user(c, "mm"))] == [cid]


def test_write_token_needs_no_account_read(env):
    """Ruling F23: the account check is for the read token only; a minimal write token may not see the account."""
    s, c = env
    cid, fake = add(s, c)
    fake.on("GET", "/user/tokens/verify", ok({"id": "w1", "status": "active"}))
    fake.on("GET", f"/accounts/{ACC}", (403, err(9109, "Unauthorized to access requested resource")))
    cloudflare.set_write(c, s, cid, "cfut_" + "W" * 40, transport=fake.transport)
    assert c.execute("SELECT write_hint FROM cf_conns").fetchone()[0] == "cfut_…WWWW"
    assert f"/accounts/{ACC}" not in fake.paths()
