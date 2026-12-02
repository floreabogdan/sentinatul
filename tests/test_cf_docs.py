"""Cloudflare plan Task 17: the runbook names what the code does (permissions, names, limits, retention)."""
from pathlib import Path

from sentinel import cfblock, cfedge, cfhooks, cloudflare

ROOT = Path(__file__).resolve().parent.parent
RUNBOOK = (ROOT / "docs/runbooks/cloudflare.md").read_text()
README = (ROOT / "README.md").read_text()


def test_runbook_lists_the_permissions_and_names_sentinel_uses():
    for text in ("Zone Read", "DNS Read", "Zone Settings Read", "SSL and Certificates Read", "Analytics Read",
                 "Zone WAF Read", "Security Center Insights Read", "Account Settings Read",
                 "Account Filter Lists Edit", "Zone WAF Edit", "Client IP Address Filtering", "TTL",
                 "Manage account", "Account API tokens", "cfat_", "cfut_",
                 "cf-webhook-auth", "SENTINEL_SECRETS_KEY", "SENTINEL_CLOUDFLARE", "SENTINEL_BASE_URL",
                 "CF-Connecting-IP", "deploy/nginx-proxy-realip-cloudflare.conf", "real_ip_missing",
                 "estimate (sampled)", "list_cloudflare", "/admin/cloudflare-blocks", "/hooks/cloudflare/",
                 cfblock.LIST, cfblock.EXPR, cfblock.RULE["description"]):
        assert text in RUNBOOK, text


def test_runbook_numbers_match_the_code():
    for days in (cloudflare.EVENTS_DAYS, cloudflare.COUNTS_DAYS, cloudflare.HOOKS_DAYS, cloudflare.INSIGHTS_DAYS):
        assert f"{days} days" in RUNBOOK
    assert f"every {cfedge.EVERY.seconds // 60} minutes" in RUNBOOK
    assert f"{cfhooks.MAX_BODY // 1024} KiB" in RUNBOOK
    assert f"{cfhooks.RATE} " in RUNBOOK
    assert f"{cloudflare.HOUR:02d}:00 UTC" in RUNBOOK
    assert f"{cloudflare.EXPIRY_WARN_DAYS} days before" in RUNBOOK


def test_runbook_names_every_finding_key():
    for key in ("cf-dns-only", "cf-origin-leak", "cf-origin-open", "cf-ssl-flexible", "cf-ssl-full", "cf-min-tls",
                "cf-always-https", "cf-hsts", "cf-security-level", "cf-cert", "cf-insight-"):
        assert key in RUNBOOK, key


def test_readme_points_to_the_runbook():
    assert "docs/runbooks/cloudflare.md" in README
