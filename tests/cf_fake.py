"""A fake Cloudflare API (httpx.MockTransport) for the Cloudflare plan tests. Routes are (method, path regex) →
answer (dict, (status, dict) or callable(request, body)); later routes win. Every request is kept in .calls as
(method, path, params, json body, Authorization header)."""
import json
import re

import httpx

ACC = "a" * 32
Z1, Z2 = "1" * 32, "2" * 32
TOKEN = "cfat_" + "R" * 40            # the read token
WRITE = "cfat_" + "W" * 40            # the write token
KEY = "k" * 64                         # SENTINEL_SECRETS_KEY of the tests


def ok(result, pages: int = 1):
    return {"success": True, "errors": [], "messages": [], "result": result,
            "result_info": {"page": 1, "total_pages": pages}}


def err(code: int, message: str):
    return {"success": False, "errors": [{"code": code, "message": message}], "messages": [], "result": None}


class FakeCF:
    def __init__(self):
        self.routes: list = []
        self.calls: list = []

    def on(self, method: str, pattern: str, answer, status: int = 200) -> "FakeCF":
        self.routes.insert(0, (method, re.compile(pattern + r"$"), answer, status))
        return self

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/client/v4")
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, path, dict(request.url.params), body,
                           request.headers.get("authorization", "")))
        for method, rx, answer, status in self.routes:
            if method == request.method and rx.match(path):
                a = answer(request, body) if callable(answer) else answer
                if isinstance(a, tuple):
                    status, a = a
                return httpx.Response(status, json=a)
        return httpx.Response(404, json=err(7003, "No route for that URI"))

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def paths(self, method: str = "GET") -> list[str]:
        return [c[1] for c in self.calls if c[0] == method]


ZONES = [{"id": Z1, "name": "example.com", "status": "active", "paused": False,
          "plan": {"name": "Free Website", "legacy_id": "free"}},
         {"id": Z2, "name": "other.org", "status": "active", "paused": False,
          "plan": {"name": "Pro Website", "legacy_id": "pro"}}]
DNS1 = [{"id": "r1", "name": "alpha.example.com", "type": "A", "content": "203.0.113.10", "proxied": True},
        {"id": "r2", "name": "beta.example.com", "type": "CNAME", "content": "alpha.example.com", "proxied": True},
        {"id": "r3", "name": "host.example.com", "type": "A", "content": "203.0.113.10", "proxied": False},
        {"id": "r4", "name": "mail.example.com", "type": "A", "content": "203.0.113.10", "proxied": False},
        {"id": "r5", "name": "gamma.example.com", "type": "A", "content": "198.51.100.7", "proxied": True}]
SETTINGS_GOOD = {"ssl": "strict", "min_tls_version": "1.2", "always_use_https": "on",
                 "security_header": {"strict_transport_security": {"enabled": True, "max_age": 31536000}},
                 "security_level": "medium"}


def standard(plan_groups: bool = False, settings: dict | None = None) -> FakeCF:
    """Account ACC with example.com (Z1, Free) and other.org (Z2, Pro); read token valid until 2027-06-19."""
    f = FakeCF()
    f.on("GET", f"/accounts/{ACC}/tokens/verify",
         ok({"id": "t1", "status": "active", "expires_on": "2027-06-19T00:00:00Z"}))
    f.on("GET", "/zones", ok(ZONES))
    f.on("GET", f"/zones/{Z1}/dns_records", ok(DNS1))
    f.on("GET", f"/zones/{Z2}/dns_records", ok([]))
    for z in (Z1, Z2):
        for k, v in (settings or SETTINGS_GOOD).items():
            f.on("GET", f"/zones/{z}/settings/{k}", ok({"id": k, "value": v, "editable": True}))
        f.on("GET", f"/zones/{z}/ssl/certificate_packs", ok([
            {"id": f"p{z[0]}", "status": "active", "hosts": ["example.com", "*.example.com"],
             "certificates": [{"expires_on": "2027-02-01T00:00:00Z"}]}]))
    f.on("GET", f"/accounts/{ACC}/security-center/insights", ok({"count": 0, "issues": []}))
    f.on("GET", f"/accounts/{ACC}/logs/audit", ok([]))
    f.on("POST", "/graphql", lambda req, body: {"data": {"viewer": {"zones": [
        {"settings": {"firewallEventsAdaptiveGroups": {"enabled": plan_groups}},
         "firewallEventsAdaptive": [], "firewallEventsAdaptiveGroups": []}]}}, "errors": None})
    return f


LIST_ID, RULESET = "b" * 32, "c" * 32


def writable(fake: FakeCF, rules: list | None = None, list_exists: bool = False) -> FakeCF:
    """Write-token routes: verify, lists, items (bulk op completes at once), zone entrypoints (404 = none yet)."""
    items: list = []
    fake.items = items
    fake.on("GET", f"/accounts/{ACC}/rules/lists",
            ok([{"id": LIST_ID, "name": "sentinel_block", "kind": "ip"}] if list_exists else []))
    fake.on("POST", f"/accounts/{ACC}/rules/lists", ok({"id": LIST_ID, "name": "sentinel_block", "kind": "ip"}))

    def add(req, body):
        for b in body:
            items.append({"id": f"i{len(items)}", "ip": b["ip"], "comment": b.get("comment", "")})
        return ok({"operation_id": "op1"})

    def search(req, body):
        q = req.url.params.get("search", "")
        return ok([i for i in items if i["ip"] == q])

    def delete(req, body):
        gone = {x["id"] for x in body["items"]}
        items[:] = [i for i in items if i["id"] not in gone]
        return ok({"operation_id": "op2"})
    fake.on("POST", f"/accounts/{ACC}/rules/lists/{LIST_ID}/items", add)
    fake.on("GET", f"/accounts/{ACC}/rules/lists/{LIST_ID}/items", search)
    fake.on("DELETE", f"/accounts/{ACC}/rules/lists/{LIST_ID}/items", delete)
    fake.on("GET", f"/accounts/{ACC}/rules/lists/bulk_operations/op[12]", ok({"id": "op1", "status": "completed"}))
    for z in (Z1, Z2):
        if rules is None:
            fake.on("GET", f"/zones/{z}/rulesets/phases/http_request_firewall_custom/entrypoint",
                    (404, err(10003, "not found")))
        else:
            fake.on("GET", f"/zones/{z}/rulesets/phases/http_request_firewall_custom/entrypoint",
                    ok({"id": RULESET, "rules": rules}))
        fake.on("PUT", f"/zones/{z}/rulesets/phases/http_request_firewall_custom/entrypoint", ok({"id": RULESET}))
        fake.on("POST", f"/zones/{z}/rulesets/{RULESET}/rules", ok({"id": RULESET}))
    return fake
