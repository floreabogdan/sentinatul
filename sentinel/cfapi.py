"""The only code that talks to the Cloudflare API (Cloudflare plan). One request at a time per process, GAP seconds
apart (REST allows 1,200 / 5 min per token, GraphQL 300 / 5 min); no redirects; answers capped at MAX_BODY; the
token stays inside the Client and is scrubbed from every error text."""
from __future__ import annotations

import json
import re
import threading
import time

import httpx

BASE = "https://api.cloudflare.com/client/v4"
UA = "Sentinel security monitor (Redwood)"
TIMEOUT, MAX_BODY, GAP, MAX_PAGES = 20.0, 5_000_000, 0.3, 20
ID = re.compile(r"^[0-9a-f]{32}\Z")
_lock = threading.Lock()
_last = [0.0]


class CfError(Exception):
    def __init__(self, status: int, text: str, codes: tuple = ()):
        self.status, self.codes = status, codes          # codes: Cloudflare error codes of the answer
        super().__init__(text[:300])


def check_id(value: str) -> str:
    if not ID.match(value or ""):
        raise CfError(0, "bad id")
    return value


def _errors(data) -> str:
    errs = data.get("errors") if isinstance(data, dict) else None
    if not errs:
        return ""
    return "; ".join(f"{e.get('code', '')}: {e.get('message', '')}".strip(": ") for e in errs[:3]
                     if isinstance(e, dict))


def _codes(data) -> tuple:
    errs = data.get("errors") if isinstance(data, dict) else None
    return tuple(e.get("code") for e in errs if isinstance(e, dict)) if isinstance(errs, list) else ()


class _Secret:
    """Holds the token; its repr is masked, so neither repr(client) nor repr(vars(client)) shows it."""
    __slots__ = ("value",)

    def __init__(self, value: str):
        self.value = value

    def __repr__(self) -> str:
        return "<secret>"


class Client:
    def __init__(self, token: str, transport: httpx.BaseTransport | None = None, sleep=time.sleep):
        self._token = _Secret(token)
        self.transport, self.sleep = transport, sleep

    def __repr__(self) -> str:
        return "<cfapi.Client>"

    @property
    def kind(self) -> str:
        """"account" (cfat_), "user" (cfut_, may see several accounts) or "legacy" (issued before the prefixes)."""
        return {"cfat_": "account", "cfut_": "user"}.get((self._token.value or "")[:5], "legacy")

    def _scrub(self, text: str) -> str:
        return text.replace(self._token.value, "[token]") if self._token.value else text

    def _wait(self) -> None:
        if self.transport is not None:          # tests: no pause
            return
        with _lock:
            left = GAP - (time.monotonic() - _last[0])
            if left > 0:
                self.sleep(left)
            _last[0] = time.monotonic()

    def call(self, method: str, path: str, params: dict | None = None, body: dict | list | None = None) -> dict:
        self._wait()
        try:
            with httpx.Client(base_url=BASE, timeout=TIMEOUT, follow_redirects=False, transport=self.transport,
                              headers={"Authorization": f"Bearer {self._token.value}", "User-Agent": UA}) as c:
                with c.stream(method, path, params=params, json=body) as r:
                    raw = b""
                    for chunk in r.iter_bytes():
                        raw += chunk
                        if len(raw) > MAX_BODY:
                            raise CfError(r.status_code, "answer too big")
                    status = r.status_code
        except httpx.HTTPError as e:
            raise CfError(0, self._scrub(f"network: {type(e).__name__}")) from None
        if 300 <= status < 400:
            raise CfError(status, f"HTTP {status} (redirect not followed)")
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            raise CfError(status, f"HTTP {status}, not JSON") from None
        if status >= 400 or (isinstance(data, dict) and data.get("success") is False):
            raise CfError(status, self._scrub(_errors(data) or f"HTTP {status}"), _codes(data))
        return data if isinstance(data, dict) else {}

    def get(self, path: str, params: dict | None = None) -> dict:
        return self.call("GET", path, params=params)

    def pages(self, path: str, params: dict | None = None, per_page: int = 50) -> list:
        out: list = []
        for page in range(1, MAX_PAGES + 1):
            d = self.get(path, {**(params or {}), "per_page": per_page, "page": page})
            res = d.get("result") or []
            out += res if isinstance(res, list) else []
            try:
                total = int((d.get("result_info") or {}).get("total_pages") or 1)
            except (TypeError, ValueError, AttributeError):        # an odd answer is a CfError (final review N4)
                raise CfError(0, "bad result_info.total_pages") from None
            if page >= total:
                break
        return out

    def graphql(self, query: str, variables: dict) -> dict:
        d = self.call("POST", "/graphql", body={"query": query, "variables": variables})
        if d.get("errors"):
            raise CfError(200, self._scrub(_errors(d)))
        return d.get("data") or {}


def verify(client: Client, account_id: str) -> dict:
    """The token's {"id", "status", "expires_on"} (spec R3, ruling F19); expires_on None = no expiry. User tokens
    (cfut_) go to /user/tokens/verify — the account path answers them 401 "1000: Invalid API Token" (seen live
    2026-12-01). Account tokens (cfat_) go to the account path and fall back only on 404; legacy (unprefixed)
    tokens fall back on 404 or on 401 with error code 1000."""
    path = f"/accounts/{check_id(account_id)}/tokens/verify"
    if client.kind != "user":
        try:
            return _verified(client.get(path))
        except CfError as e:
            legacy_user = client.kind == "legacy" and e.status == 401 and 1000 in e.codes
            if e.status != 404 and not legacy_user:
                raise
    return _verified(client.get("/user/tokens/verify"))


def _verified(data: dict) -> dict:
    res = data.get("result")
    res = res if isinstance(res, dict) else {}
    return {**res, "expires_on": res.get("expires_on") or None}
