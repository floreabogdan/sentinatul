"""Roles (part 5): every state change checks the permission on the server it touches, before anything
is written or a code is asked; AI texts follow what the user may see; the AI quota is per role."""
import sqlite3
import threading

import pyotp

from sentinel import access, actions, ai
from tests.roles_fixture import A_CVE, B_CVE, M_CVE, as_user, roles_app, user
from tests.test_sentinel import csrf

TABLES = ("actions", "accepted_risks", "key_notes", "server_key_notes", "key_requests", "ai_usage", "ai_notes", "audit",
          "server_members", "user_projects", "user_scopes")


def counts(c):
    return {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in TABLES}


def tids(c):
    return {r["name"]: r["id"] for r in c.execute("SELECT id, name FROM targets WHERE server_id IN (1, 2)")}


def post(tc, path, **data):
    data["csrf"] = csrf(tc.get("/me").text)
    return tc.post(path, data=data, follow_redirects=False)


def test_post_matrix(tmp_path):
    """Forged POSTs from users without the permission: refused, and not one row written anywhere."""
    app, s, c = roles_app(tmp_path, ai_url="http://127.0.0.1:9")
    t = tids(c)
    acc_b = c.execute("INSERT INTO accepted_risks(server_id, vuln_id, target_id, reason, expires, created_by,"
                      " created_at) VALUES(1, ?, ?, 'r', '2099-01-01', 'mm', '2026-01-01')",
                      (B_CVE, t["beta-php"])).lastrowid
    acc_all = c.execute("INSERT INTO accepted_risks(server_id, vuln_id, target_id, reason, expires, created_by,"
                        " created_at) VALUES(1, ?, NULL, 'r', '2099-01-01', 'mm', '2026-01-01')", (A_CVE,)).lastrowid
    c.commit()
    acc = lambda vid, tid, sid=1: dict(server_id=sid, vuln_id=vid, target_id=tid, reason="because")  # noqa: E731
    forged = {
        # (path, data): users who must be refused
        ("/accepted/add", tuple(acc(A_CVE, t["alpha-php"]).items())): ("vv", "vs", "vh", "v0", "dn", "out"),
        ("/accepted/add", tuple(acc(B_CVE, t["beta-php"]).items())): ("dd", "vv", "out"),
        ("/accepted/add", tuple(acc(A_CVE, "").items())): ("dd", "vv"),                # all targets
        ("/accepted/add", tuple(acc(M_CVE, t["gamma-php"], 2).items())): ("dd", "mm", "vv"),   # not a member
        (f"/accepted/{acc_b}/revoke", ()): ("dd", "vv", "out"),
        (f"/accepted/{acc_all}/revoke", ()): ("dd", "vv"),
        ("/access/keys/note", (("server_id", 1), ("fingerprint", "SHA256:x"), ("note", "n"))): ("dd", "vh", "vv"),
        ("/access/keys/remove", (("server_id", 1), ("fingerprint", "SHA256:x"), ("key_user", "root"))):
            ("dd", "vh", "vv"),
        ("/threats/poll", ()): ("dd", "vh", "vv", "out"),
        ("/actions/propose", (("server_id", 1), ("kind", "ban_ip"), ("ip", "203.0.113.9"))): ("dd", "vh", "vv"),
        ("/actions/propose", (("server_id", 1), ("kind", "restart_container"), ("container", "beta-php"))):
            ("dd", "vv", "vs", "out"),
        ("/actions/propose", (("server_id", 2), ("kind", "restart_container"), ("container", "gamma-php"))):
            ("mm", "dd"),
        ("/ai/request", (("key", f"vuln:{B_CVE}"),)): ("vv", "v0", "out"),
        ("/ai/request", (("key", "project:beta"),)): ("vv", "vh"),
        ("/ai/request", (("key", "host:checks"),)): ("vv", "vs", "v0", "out"),
    }
    clients = {n: as_user(app, n) for n in ("mm", "dd", "dn", "vv", "vs", "vh", "v0", "out")}
    before = counts(c)
    for (path, data), who in forged.items():
        for name in who:
            r = post(clients[name], path, **dict(data))
            assert r.status_code in (403, 404), (name, path, data, r.status_code)
            assert counts(c) == before, (name, path, data)
    # the same requests from someone allowed do go through (the matrix is not just "everything fails")
    assert post(clients["dd"], "/accepted/add", **acc(A_CVE, t["alpha-php"])).status_code == 303
    assert post(clients["mm"], "/accepted/add", **acc(B_CVE, "")).status_code == 303
    assert post(clients["dd"], "/actions/propose", server_id=1, kind="restart_container",
                container="alpha-php").status_code == 303
    assert post(clients["vv"], "/ai/request", key=f"vuln:{A_CVE}").status_code == 303
    assert counts(c)["accepted_risks"] == before["accepted_risks"] + 2 and counts(c)["actions"] == 1


def test_approve_needs_same_permission(tmp_path):
    """Approving or rejecting needs the permission proposing needs; checked before the code."""
    app, s, c = roles_app(tmp_path)
    mm = user(c, "mm")
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    a_beta = actions.propose(c, s, "restart_container", {"container": "beta-php"}, "mm", server=srv)
    a_alpha = actions.propose(c, s, "restart_container", {"container": "alpha-php"}, "mm", server=srv)
    dd = as_user(app, "dd")
    vv = as_user(app, "vv")
    before = counts(c)
    code = pyotp.TOTP(dd.secret).now()
    assert post(vv, f"/actions/{a_alpha}/approve", code=pyotp.TOTP(vv.secret).now()).status_code == 403
    assert post(vv, f"/actions/{a_alpha}/reject").status_code == 403
    assert post(dd, f"/actions/{a_beta}/approve", code=code).status_code == 403       # sees it, may not run it
    assert post(dd, f"/actions/{a_beta}/reject").status_code == 403
    assert counts(c) == before
    assert c.execute("SELECT status FROM actions WHERE id = ?", (a_beta,)).fetchone()[0] == "proposed"
    assert "Approve" not in dd.get(f"/actions/{a_beta}").text and "Approve" in dd.get(f"/actions/{a_alpha}").text
    c.execute("UPDATE users SET totp_last = 0 WHERE username = 'dd'")    # the login used this window's code
    c.commit()
    r = post(dd, f"/actions/{a_alpha}/approve", code=pyotp.TOTP(dd.secret).now())
    assert r.status_code == 303
    assert c.execute("SELECT status, decided_by FROM actions WHERE id = ?", (a_alpha,)).fetchone()[:] == \
        ("queued", "dd")
    # the module checks too, whatever calls it
    try:
        actions.approve(c, s, a_beta, user(c, "dd"), "000000")
        raise AssertionError("approved")
    except actions.ActionError as e:
        assert "may not" in str(e)
    assert mm["id"]


def test_ai_key_ok_scoped(tmp_path):
    app, s, c = roles_app(tmp_path, ai_url="http://127.0.0.1:9")
    keys = {f"vuln:{A_CVE}": {"own", "mm", "dd", "dn", "vv", "vs"},
            f"vuln:{B_CVE}": {"own", "mm", "dd", "dn", "vs"},
            f"vuln:{M_CVE}": {"own", "out"},
            "update:pkg-b": {"own", "mm", "dd", "dn", "vs"},
            "project:alpha": {"own", "mm", "dd", "dn", "vv", "vs"},
            "project:beta": {"own", "mm", "dd", "dn", "vs"},
            "project:meridian:gamma": {"own", "out"},
            "host:checks": {"own", "mm", "dd", "dn", "vh"}}
    for name in ("own", "mm", "dd", "dn", "vv", "vs", "vh", "v0", "out"):
        tc = as_user(app, name)
        for key, ok in keys.items():
            r = tc.get(f"/ai/note?key={key}")
            assert (r.status_code == 200) == (name in ok), (name, key, r.status_code)


def test_ai_quota_by_role(tmp_path):
    _, s, c = roles_app(tmp_path, ai_url="http://127.0.0.1:9")
    for name, limit in (("own", None), ("mm", None), ("dd", 5), ("dn", 5), ("vv", 5), ("v0", 5), ("out", 5)):
        assert ai.quota(c, user(c, name)) == limit, name
    # a viewer somewhere who manages another server is unlimited everywhere
    access.set_member(c, user(c, "out")["id"], 1, "manager", "test")
    assert ai.quota(c, user(c, "out")) is None
    assert ai.QUOTA_BY_ROLE == {"superuser": None, "manager": None, "developer": 5, "viewer": 5}


def test_ai_quota_is_atomic(tmp_path):
    """Parallel requests from one user (separate connections) cannot get past the limit."""
    _, s, c = roles_app(tmp_path, ai_url="http://127.0.0.1:9")
    vs = user(c, "vs")
    keys = [f"vuln:CVE-2099-{n:04d}" for n in range(100, 120)]
    conns = []                                            # like one web worker thread per request
    for _ in keys:
        cn = sqlite3.connect(s.db_path, timeout=30, check_same_thread=False)
        cn.row_factory = sqlite3.Row
        conns.append(cn)
    barrier = threading.Barrier(len(keys), timeout=30)
    results = []

    def one(conn, key):
        try:
            barrier.wait()
            results.append(ai.request_charged(conn, s, key, vs)[1])
        finally:
            conn.close()

    threads = [threading.Thread(target=one, args=(cn, k)) for cn, k in zip(conns, keys)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(60)
    assert len(results) == len(keys)
    assert sum(results) == 5
    assert c.execute("SELECT COUNT(*) FROM ai_usage WHERE user_id = ?", (vs["id"],)).fetchone()[0] == 5
    assert c.execute("SELECT COUNT(*) FROM ai_notes WHERE status = 'pending'").fetchone()[0] == 5
    # refused: nothing written, and the wait is known
    n, charged, wait = ai.request_charged(c, s, "vuln:CVE-2099-0999", vs)
    assert n is None and not charged and 1 <= wait <= 60


def test_project_mails_only_for_members_perm(tmp_path):
    app, s, c = roles_app(tmp_path, mail_to=("ops@example.com",))
    for name in ("vv", "dd"):
        access.set_scopes(c, user(c, name)["id"], 1, {"alpha"})
    c.commit()
    vv = as_user(app, "vv").get("/project/alpha/people").text
    assert "<li>you</li>" in vv and "<li>dd</li>" not in vv and "ops@example.com" not in vv
    assert "other recipient(s)" in vv
    mm = as_user(app, "mm").get("/project/alpha/people").text
    assert "<li>ops@example.com (SENTINEL_MAIL_TO)</li>" in mm and "<li>dd</li>" in mm and "<li>vv</li>" in mm


def test_container_action_page_explains_the_operation(tmp_path):
    """UI v2 review: an update_container proposal shows what will happen step by step, what it fixes
    (the fix-plan remedy of its image) and a centred code box; its AI key follows who sees the action."""
    from sentinel import actplan
    app, s, c = roles_app(tmp_path, ai_url="http://127.0.0.1:9")
    srv = c.execute("SELECT * FROM servers WHERE id = 1").fetchone()
    aid = actions.propose(c, s, "update_container", {"container": "alpha-php"}, "mm", "", srv)
    tcs = {n: as_user(app, n) for n in ("own", "mm", "dd", "vv", "v0", "out")}
    page = tcs["mm"].get(f"/s/redwood-staging/actions/{aid}").text
    assert "What will happen" in page and "Recreates only this container" in page
    assert "What it fixes" in page and "/s/redwood-staging/fixplan/" in page and 'class="act-otp"' in page
    prompt = ai.build_prompt(c, s, actplan.ai_key(aid))
    assert prompt and "alpha-php" in prompt and "What could break" in prompt
    for name, ok in (("own", True), ("mm", True), ("dd", True), ("vv", True), ("v0", False), ("out", False)):
        r = tcs[name].get(f"/ai/note?key=action:{aid}")
        assert (r.status_code == 200) == ok, (name, r.status_code)
    assert ai.build_prompt(c, s, "action:20990101000000-00000000") is None
