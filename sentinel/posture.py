"""Hardening score of a server: pass / fail / n.a. controls from the host audit (sshd, firewall, updates, ports,
accounts, compose files) and the probe's "posture" facts (containers, secrets in project files, Magento).

"Hardening 23/29" = passed controls of the applicable ones. Our own list of controls, not a CIS benchmark.
The probe never sends secret values or the Magento admin path: findings are rule + file + line, facts yes/no.
"""
from __future__ import annotations

from . import servers
from .config import Settings

GROUPS = ("SSH", "System", "Docker", "Magento", "Composer", "Secrets")
# reverse proxies and dashboards that need the docker socket to work (expected, still listed in the detail)
SOCKET_IMAGES = ("nginx-proxy", "docker-gen", "acme-companion", "letsencrypt-nginx-proxy-companion", "traefik",
                 "portainer", "watchtower", "sentinel-probe")
# probe 1.7: formats adapted from gitleaks (MIT, probe/probe.py POSTURE_GITLEAKS): name -> title
GITLEAKS_TITLES = {
    "github-fine-grained-pat": "GitHub fine-grained token", "gitlab-token": "GitLab token",
    "openai-api-key": "OpenAI API key", "anthropic-api-key": "Anthropic API key",
    "slack-webhook-url": "Slack webhook URL", "sendgrid-api-token": "SendGrid API key",
    "mailgun-api-key": "Mailgun API key", "mailchimp-api-key": "Mailchimp API key", "twilio-api-key": "Twilio API key",
    "shopify-token": "Shopify token", "npm-access-token": "npm token", "pypi-upload-token": "PyPI token",
    "rubygems-api-token": "RubyGems token", "digitalocean-token": "DigitalOcean token",
    "terraform-cloud-token": "Terraform Cloud token", "vault-token": "Vault token", "doppler-api-token": "Doppler token",
    "dynatrace-api-token": "Dynatrace token", "new-relic-api-key": "New Relic API key", "grafana-token": "Grafana token",
    "postman-api-token": "Postman API key", "pulumi-api-token": "Pulumi token", "linear-api-key": "Linear API key",
    "age-secret-key": "age secret key", "telegram-bot-token": "Telegram bot token", "square-token": "Square token",
    "braintree-access-token": "Braintree/PayPal access token", "sentry-token": "Sentry token",
    "huggingface-token": "Hugging Face token", "atlassian-api-token": "Atlassian API token",
    "azure-ad-client-secret": "Azure AD client secret", "databricks-api-token": "Databricks token",
    "alibaba-access-key": "Alibaba Cloud access key", "planetscale-token": "PlanetScale token",
    "shippo-api-token": "Shippo API key", "algolia-api-key": "Algolia API key",
    "sentry-dsn-secret": "Sentry secret", "datadog-api-key": "Datadog API key",
    "cloudflare-api-key": "Cloudflare API key", "facebook-app-secret": "Facebook app secret",
    "heroku-api-key": "Heroku API key", "okta-access-token": "Okta token",
}
CODE_RULES = ("aws-access-key", "private-key", "github-token", "slack-token", "stripe-live-key", "google-api-key",
              "url-credentials") + tuple(GITLEAKS_TITLES)
RULE_TITLES = {"aws-access-key": "AWS access key", "private-key": "private key", "github-token": "GitHub token",
               "slack-token": "Slack token", "stripe-live-key": "Stripe live key", "google-api-key": "Google API key",
               "url-credentials": "password in a URL", "compose-inline-secret": "password in docker-compose",
               "dotenv-world-readable": ".env readable by everyone", **GITLEAKS_TITLES}
# a failed control of these groups is also a host check (area, level); SSH/System already have their checks
CHECK_AREA = {"Docker": "containers", "Magento": "magento", "Composer": "composer", "Secrets": "secrets"}


def _c(key: str, group: str, title: str, ok: bool | None, detail: str = "", level: str = "warn") -> dict:
    return {"key": key, "group": group, "title": title, "status": "na" if ok is None else ("pass" if ok else "fail"),
            "detail": detail, "level": level}


def _names(items, n: int = 4) -> str:
    items = list(items)
    return ", ".join(items[:n]) + (f" +{len(items) - n}" if len(items) > n else "")


def _socket_expected(c: dict) -> bool:
    return any(x in (c.get("image") or "") for x in SOCKET_IMAGES)


def controls(data: dict | None, settings: Settings, server=None) -> list[dict]:
    d = data or {}
    out: list[dict] = []
    sshd = d.get("sshd") or {}
    has = bool(sshd)
    root = sshd.get("permitrootlogin", "")
    try:
        tries = int(sshd.get("maxauthtries", "6"))
    except ValueError:
        tries = 6
    out += [
        _c("ssh-passwords", "SSH", "SSH accepts keys only", sshd.get("passwordauthentication") != "yes" if has else None,
           f"PasswordAuthentication {sshd.get('passwordauthentication', '?')}", "bad"),
        _c("ssh-root-login", "SSH", "Root cannot log in with a password", root != "yes" if has else None,
           f"PermitRootLogin {root or '?'}", "bad"),
        _c("ssh-empty-passwords", "SSH", "No empty passwords", sshd.get("permitemptypasswords") != "yes" if has else None,
           f"PermitEmptyPasswords {sshd.get('permitemptypasswords', 'no')}", "bad"),
        _c("ssh-maxauthtries", "SSH", "MaxAuthTries 4 or less", tries <= 4 if has else None, f"MaxAuthTries {tries}"),
        _c("ssh-x11", "SSH", "X11 forwarding off", sshd.get("x11forwarding") != "yes" if has else None,
           f"X11Forwarding {sshd.get('x11forwarding', 'no')}"),
        _c("ssh-fail2ban", "SSH", "fail2ban is running",
           bool((d.get("fail2ban") or {}).get("jails")) if d.get("as_root") else None),
    ]
    fw = d.get("firewall") or {}
    up = d.get("updates") or {}
    expected = servers.expected_ports(settings, server) if d else []
    unexpected = [l for l in d.get("listeners") or [] if l.get("public") and l.get("port") not in expected]
    uid0 = [u.get("name", "?") for u in d.get("users") or [] if u.get("uid") == 0 and u.get("name") != "root"]
    from .hostaudit import writable_by_others        # local: hostaudit imports this module
    members = ((d.get("sudo") or {}).get("groups") or {}).get("docker") or []
    loose = [f.get("path", "?") for f in d.get("compose_files") or [] if writable_by_others(f, members)]
    out += [
        _c("ports-firewall", "System", "Default-deny host firewall",
           ("Status: active" in (fw.get("ufw") or "") or fw.get("iptables_input_policy") == "DROP"
            or fw.get("nft_input_policy") == "drop") if d.get("as_root") else None),
        _c("updates-security", "System", "No pending security updates",
           None if up.get("security") is None else not up["security"],
           f"{up.get('security')} pending" if up.get("security") else ""),
        _c("updates-unattended", "System", "Automatic security updates on",
           None if up.get("unattended") is None else bool(up["unattended"]), "unattended-upgrades"),
        _c("updates-reboot", "System", "No reboot pending",
           None if up.get("reboot_required") is None or not up else not up["reboot_required"],
           " ".join(up.get("reboot_pkgs") or [])[:120]),
        _c("ports-public", "System", "Only expected ports are public", (not unexpected) if d else None,
           _names(f"{l.get('proto', 'tcp')}/{l.get('port')}" for l in unexpected), "bad"),
        _c("users-uid0", "System", "A single root account", (not uid0) if d.get("users") else None, _names(uid0), "bad"),
        _c("docker-writable", "System", "Compose files writable only by root/docker",
           (not loose) if d.get("compose_files") else None, _names(loose)),
    ]

    pz = d.get("posture") if isinstance(d.get("posture"), dict) else None
    ctrs = [c for c in (pz or {}).get("containers") or [] if isinstance(c, dict)]

    def docker(key, title, bad, level="warn", detail=None):
        out.append(_c(key, "Docker", title, (not bad) if ctrs else None,
                      detail if detail is not None else _names(c.get("name", "?") for c in bad), level))
    prot = d.get("protections") if isinstance(d.get("protections"), dict) else None
    tcp = [h for h in (prot or {}).get("docker_tcp") or [] if isinstance(h, str)]
    # probe 1.7: dockerd -H tcp:// or daemon.json "hosts" (root on the host for anyone who reaches the port)
    out.append(_c("docker-api-tcp", "Docker", "Docker API not open on TCP",
                  (not tcp) if prot is not None and prot.get("dockerd") else None,
                  _names(tcp) + (" (TLS verified)" if tcp and prot.get("docker_tls") else ""), "bad"))
    sock = [c for c in ctrs if c.get("docker_sock")]
    docker("docker-privileged", "No privileged containers", [c for c in ctrs if c.get("privileged")], "bad")
    docker("docker-host-network", "No container on the host network", [c for c in ctrs if c.get("network") == "host"])
    docker("docker-socket", "Docker socket mounted only in proxies", [c for c in sock if not _socket_expected(c)], "bad",
           _names(c.get("name", "?") + ("" if not _socket_expected(c) else " (proxy, expected)") for c in sock))
    db = [c for c in ctrs if c.get("public_db_ports")]
    docker("docker-db-ports", "No database port published on every address", db, "bad",
           _names(f"{c.get('name', '?')}:{'/'.join(map(str, c['public_db_ports']))}" for c in db))
    docker("docker-root-user", "Containers run as a non-root user", [c for c in ctrs if not c.get("user")
                                                                   or c.get("user") in ("0", "root", "0:0")])
    docker("docker-restart", "Every container has a restart policy", [c for c in ctrs if c.get("restart") in ("", "no")])
    docker("docker-latest", "No image on :latest", [c for c in ctrs if c.get("latest")])
    docker("docker-memory", "Every container has a memory limit", [c for c in ctrs if not c.get("memory")])

    shops = [m for m in (pz or {}).get("magento") or [] if isinstance(m, dict)]

    def mage(key, title, bad, level="warn", detail=None):
        out.append(_c(key, "Magento", title, (not bad) if shops else None,
                      detail if detail is not None else _names(m.get("path", "?") for m in bad), level))
    # developer mode shows errors and stack traces to visitors: bad; default mode (never set) is a warning
    notprod = [m for m in shops if m.get("mode") != "production"]
    mage("magento-mode", "Production mode", notprod,
         "bad" if any(m.get("mode") == "developer" for m in notprod) else "warn",
         _names(f"{m.get('path', '?')} ({m.get('mode') or '?'})" for m in notprod))
    mage("magento-admin-path", "Admin not on /admin", [m for m in shops if m.get("admin_default")])
    mage("magento-env-readable", "app/etc/env.php not readable by everyone",
         [m for m in shops if m.get("env_world_readable")], "bad")
    mage("magento-2fa", "Admin 2FA module enabled", [m for m in shops if m.get("tfa_disabled")])
    wd = [m for m in shops if m.get("writable_dirs")]
    mage("magento-writable", "No directory writable by everyone", wd, "bad",
         _names(f"{m.get('path', '?')}: {', '.join(m['writable_dirs'])}" for m in wd))

    # probe 1.8: composer.json / auth.json / composer.lock of each project (no credential or URL path is sent)
    comp = [c for c in (pz or {}).get("composer") or [] if isinstance(c, dict)]

    def composer(key, title, bad, level="warn", detail=None):
        out.append(_c(key, "Composer", title, (not bad) if comp else None,
                      detail if detail is not None else _names(c.get("path", "?") for c in bad), level))
    http = [c for c in comp if c.get("http_repos")]
    composer("composer-http", "Packages only over HTTPS", http + [c for c in comp if c.get("secure_http_off")
                                                                  and c not in http], "bad",
             _names(f"{c.get('path', '?')}: {', '.join(map(str, c.get('http_repos') or []))
                    or 'secure-http false'}" for c in comp if c.get("http_repos") or c.get("secure_http_off")))
    composer("composer-plugins", "Composer plugins allowed by name", [c for c in comp if c.get("allow_plugins_all")])
    composer("composer-auth", "auth.json not readable by everyone", [c for c in comp if c.get("auth_world_readable")],
             "bad")
    ab = [c for c in comp if c.get("abandoned_count")]
    composer("composer-abandoned", "No abandoned packages", ab, "warn",
             _names(f"{c.get('path', '?')}: {_names(c.get('abandoned') or [], 3)}" for c in ab))
    nv = [c for c in comp if c.get("new_vendors")]
    composer("composer-new-vendor", "No new package vendor this week", nv, "warn",
             _names(f"{c.get('path', '?')}: {_names(c.get('new_vendors') or [], 3)}" for c in nv))

    sec = (pz or {}).get("secrets") if isinstance((pz or {}).get("secrets"), dict) else None
    finds = [f for f in (sec or {}).get("findings") or [] if isinstance(f, dict)]

    def secret(key, title, rules, level):
        hit = [f for f in finds if f.get("rule") in rules]
        out.append(_c(key, "Secrets", title, (not hit) if sec else None,
                      _names(f"{f.get('project', '?')}/{f.get('file', '?')}:{f.get('line', '?')}" for f in hit), level))
    secret("secrets-code", "No keys or tokens in project files", CODE_RULES, "bad")
    secret("secrets-compose", "No passwords written in docker-compose", ("compose-inline-secret",), "warn")
    secret("secrets-dotenv", ".env files not readable by everyone", ("dotenv-world-readable",), "warn")
    return out


def score(cs: list[dict]) -> dict:
    """{passed, total, failed}; n.a. controls are not counted."""
    applicable = [c for c in cs if c["status"] != "na"]
    passed = sum(c["status"] == "pass" for c in applicable)
    return {"passed": passed, "total": len(applicable), "failed": len(applicable) - passed}


def grouped(cs: list[dict]) -> list[dict]:
    """[{group, controls, passed, total}] in GROUPS order, groups without an applicable control last."""
    out = []
    for g in GROUPS:
        items = [c for c in cs if c["group"] == g]
        s = score(items)
        out.append({"group": g, "controls": items, **s})
    return sorted(out, key=lambda g: g["total"] == 0)


def checks(cs: list[dict]) -> list[tuple]:
    """(level, area, title, detail, key) host checks for the posture groups: a failed control at its level,
    a group where everything passed as one good check."""
    out = []
    for group, area in CHECK_AREA.items():
        items = [c for c in cs if c["group"] == group and c["status"] != "na"]
        for c in items:
            if c["status"] == "fail":
                out.append((c["level"], area, "Not met: " + c["title"], c["detail"], c["key"]))
        if items and all(c["status"] == "pass" for c in items):
            out.append(("good", area, f"{group}: all {len(items)} hardening controls met", "", f"{area}-all"))
    return out


def evidence(data: dict | None, area: str) -> list[tuple[str, str]]:
    """(label, value) rows of the posture facts behind one area (the /check/<key> page)."""
    pz = (data or {}).get("posture") if isinstance((data or {}).get("posture"), dict) else {}
    rows: list[tuple[str, str]] = []
    if area == "containers":
        for c in pz.get("containers") or []:
            flags = [x for x, on in (("privileged", c.get("privileged")), ("host network", c.get("network") == "host"),
                                     ("docker socket", c.get("docker_sock")), ("as root", not c.get("user")),
                                     ("no restart policy", c.get("restart") in ("", "no")),
                                     (":latest", c.get("latest")), ("no memory limit", not c.get("memory"))) if on]
            if c.get("public_db_ports"):
                flags.insert(0, "public DB port " + "/".join(map(str, c["public_db_ports"])))
            rows.append((f"{c.get('name', '?')} ({c.get('image', '?')})", ", ".join(flags) or "ok"))
    elif area == "magento":
        for m in pz.get("magento") or []:
            rows.append((m.get("path", "?"), f"mode {m.get('mode') or '?'}, admin path "
                         f"{'/admin (default)' if m.get('admin_default') else 'custom'}, env.php "
                         f"{'readable by everyone' if m.get('env_world_readable') else 'restricted'}, 2FA "
                         f"{ {True: 'disabled', False: 'enabled'}.get(m.get('tfa_disabled'), 'not installed') }"
                         + (f", writable by everyone: {', '.join(m['writable_dirs'])}" if m.get("writable_dirs") else "")))
    elif area == "composer":
        for c in pz.get("composer") or []:
            if not isinstance(c, dict):
                continue
            flags = [x for x, on in (("http repositories " + ", ".join(map(str, c.get("http_repos") or [])),
                                      c.get("http_repos")), ("secure-http false", c.get("secure_http_off")),
                                     ("allow-plugins true", c.get("allow_plugins_all")),
                                     ("auth.json readable by everyone", c.get("auth_world_readable")),
                                     (f"{c.get('abandoned_count')} abandoned: {_names(c.get('abandoned') or [], 5)}",
                                      c.get("abandoned_count")),
                                     ("new vendors " + ", ".join(map(str, c.get("new_vendors") or [])),
                                      c.get("new_vendors"))) if on]
            rows.append((str(c.get("path", "?")), "; ".join(flags) or f"ok, {c.get('vendors', 0)} vendors"))
    elif area == "secrets":
        sec = pz.get("secrets") or {}
        rows.append(("Scanned", f"{sec.get('files', 0)} file(s) at {str(sec.get('scanned_at') or '–')[:16]}"
                     + (" (stopped at the limit)" if sec.get("truncated") else "")))
        for f in sec.get("findings") or []:
            rows.append((f"{f.get('project', '?')}/{f.get('file', '?')}:{f.get('line', '?')}",
                         RULE_TITLES.get(f.get("rule"), str(f.get("rule")))))
    return rows[:200]
