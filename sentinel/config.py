"""Settings, read once from the environment."""
from __future__ import annotations

import ipaddress
import os
import re
from typing import NamedTuple
from dataclasses import dataclass, field
from pathlib import Path

from .clientip import DEFAULT_PROXIES, parse_proxies


# The owner's account, fixed in the code (superuser): always admin, sees every server, and nobody else
# can delete it, demote it, reset its password/2FA or change its e-mail, or take this address.
# Override with SENTINEL_SUPERADMIN_EMAIL.
def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


SUPERADMIN_EMAIL = _env("SENTINEL_SUPERADMIN_EMAIL") or "alix.kent@redwood.test"    # empty = the default


@dataclass(frozen=True)
class Settings:
    db_path: Path = field(default_factory=lambda: Path(_env("SENTINEL_DB", "data/sentinel.db")))
    inbox: Path = field(default_factory=lambda: Path(_env("SENTINEL_INBOX", "data/inbox")))
    secret_key: str = field(default_factory=lambda: _env("SENTINEL_SECRET_KEY"))
    base_url: str = field(default_factory=lambda: _env("SENTINEL_BASE_URL", "http://127.0.0.1:8090").rstrip("/"))
    cookie_secure: bool = field(default_factory=lambda: _env("SENTINEL_COOKIE_SECURE", "1") == "1")
    session_hours: int = field(default_factory=lambda: int(_env("SENTINEL_SESSION_HOURS", "8")))
    invite_hours: int = field(default_factory=lambda: int(_env("SENTINEL_INVITE_HOURS", "72")))
    smtp_host: str = field(default_factory=lambda: _env("SMTP_HOST"))
    smtp_port: int = field(default_factory=lambda: int(_env("SMTP_PORT", "587")))
    # how many mails may leave in a day / a month (UTC) before event mails without a critical event wait; 0 = no
    # limit. The defaults fit SMTP2GO's free plan (1,000 a month, 200 a day) with room for digests.
    mail_day_max: int = field(default_factory=lambda: int(_env("SENTINEL_MAIL_DAY_MAX", "30")))
    mail_month_max: int = field(default_factory=lambda: int(_env("SENTINEL_MAIL_MONTH_MAX", "900")))
    smtp_user: str = field(default_factory=lambda: _env("SMTP_USER"))
    smtp_password: str = field(default_factory=lambda: _env("SMTP_PASSWORD"))
    smtp_from: str = field(default_factory=lambda: _env("SMTP_FROM"))
    mail_to: tuple[str, ...] = field(
        default_factory=lambda: tuple(a.strip() for a in _env("SENTINEL_MAIL_TO").split(",") if a.strip()))
    # phase 2: host audit written by collector/sentinel-audit.py (root, hourly)
    host_dir: Path = field(default_factory=lambda: Path(
        _env("SENTINEL_HOST_DIR") or Path(_env("SENTINEL_DB", "data/sentinel.db")).parent / "host"))
    expected_ports: tuple[int, ...] = field(default_factory=lambda: tuple(
        int(p) for p in _env("SENTINEL_EXPECTED_PORTS", "80,443,52723").split(",") if p.strip().isdigit()))
    # phase 3: CrowdSec local API (read alerts as a watcher machine)
    crowdsec_url: str = field(default_factory=lambda: _env("CROWDSEC_URL").rstrip("/"))
    crowdsec_machine: str = field(default_factory=lambda: _env("CROWDSEC_MACHINE", "sentinel"))
    crowdsec_password: str = field(default_factory=lambda: _env("CROWDSEC_PASSWORD"))
    # background watcher (host audit + CrowdSec + alert mails); off in tests
    watch_seconds: int = field(default_factory=lambda: int(_env("SENTINEL_WATCH_SECONDS", "60")))
    # phase 4: local LLM (llama.cpp, OpenAI-compatible API); empty = AI off
    ai_url: str = field(default_factory=lambda: _env("SENTINEL_AI_URL").rstrip("/"))
    ai_lang: str = field(default_factory=lambda: _env("SENTINEL_AI_LANG", "English"))
    ai_timeout: int = field(default_factory=lambda: int(_env("SENTINEL_AI_TIMEOUT", "600")))
    ai_budget: int = field(default_factory=lambda: int(_env("SENTINEL_AI_BUDGET", "40")))   # model calls/hour
    ai_model: str = field(default_factory=lambda: _env("SENTINEL_AI_MODEL", "Qwen3.6-35B-A3B"))  # until /v1/models answers
    # plan 08: the small model (role "small"); empty URL = the small kinds use ai_url
    ai_url_small: str = field(default_factory=lambda: _env("SENTINEL_AI_URL_SMALL").rstrip("/"))
    ai_model_small: str = field(default_factory=lambda: _env("SENTINEL_AI_MODEL_SMALL"))
    # phase 5: proposed actions not approved within this many hours expire
    action_hours: int = field(default_factory=lambda: int(_env("SENTINEL_ACTION_HOURS", "24")))
    # known IPs shown with a name everywhere, "ip=name,ip=name"
    ip_labels: dict = field(default_factory=lambda: _labels(_env("SENTINEL_IP_LABELS", DEFAULT_IP_LABELS)))
    # probe auto-update: off for now (Alix: updates by "Update now"); when on, a release goes to the other servers
    # only 24 h after it was confirmed on the canary server (slug; redwood-staging once it runs the probe)
    probe_auto_update: bool = field(default_factory=lambda: _env("SENTINEL_PROBE_AUTO_UPDATE", "0") == "1")
    probe_canary: str = field(default_factory=lambda: _env("SENTINEL_PROBE_CANARY", "redwood-staging"))
    # reverse proxies whose X-Real-IP names the client (sentinel/clientip.py): IPs, CIDRs or docker DNS names,
    # comma separated; set but empty = trust no proxy (the TCP peer is the client)
    trusted_proxies: tuple[str, ...] = field(default_factory=lambda: parse_proxies(
        _env("SENTINEL_TRUSTED_PROXIES", DEFAULT_PROXIES)))
    # our own networks, "CIDR=Name,…": named for everyone, never banned, never stored as a login IP
    trusted_nets: tuple = field(default_factory=lambda: parse_trusted_nets(
        _env("SENTINEL_TRUSTED_NETS", DEFAULT_TRUSTED_NETS)))

    # Spamhaus Data Query Service key (sentinel/dnsbl.py): the 26-character DQS key; never logged or shown
    spamhaus_dqs_key: str = field(default_factory=lambda: _env("SENTINEL_SPAMHAUS_DQS_KEY"), repr=False)
    abusech_key: str = field(default_factory=lambda: _env("SENTINEL_ABUSECH_KEY"), repr=False)   # URLhaus/ThreatFox
    # leaked-password check (sentinel/pwned.py): "off" on a host with no internet access
    pwned: bool = field(default_factory=lambda: _env("SENTINEL_PWNED", "on").lower() != "off")
    # Certificate Transparency watch (sentinel/ctwatch.py): "off" on a host with no internet access
    ct: bool = field(default_factory=lambda: _env("SENTINEL_CT", "on").lower() != "off")
    # Cloudflare plan: tokens are sealed with this key (sentinel/secretbox.py); never stored in the database
    secrets_key: str = field(default_factory=lambda: _env("SENTINEL_SECRETS_KEY"), repr=False)
    cloudflare: bool = field(default_factory=lambda: _env("SENTINEL_CLOUDFLARE", "on").lower() != "off")

    def __post_init__(self):
        # an exact trusted address is also a plain label, so |ip and label_ips name it
        exact = {str(n.net.network_address): n.name for n in self.trusted_nets
                 if n.net.num_addresses == 1}
        if exact:
            object.__setattr__(self, "ip_labels", {**self.ip_labels, **exact})


DEFAULT_IP_LABELS = ""
DEFAULT_TRUSTED_NETS = ""      # set SENTINEL_TRUSTED_NETS, e.g. "203.0.113.7/32=Office VPN"


class TrustedNet(NamedTuple):
    net: ipaddress.IPv4Network | ipaddress.IPv6Network
    name: str


def parse_trusted_nets(raw: str) -> tuple[TrustedNet, ...]:
    """'203.0.113.7/32=Office VPN,10.8.0.0/24=Office' → nets; a bad entry stops the app at startup."""
    out = []
    for part in (p.strip() for p in raw.split(",")):
        if not part:
            continue
        cidr, _, name = part.partition("=")
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError:
            net = None
        if net is None or not name.strip():
            raise ValueError(f"SENTINEL_TRUSTED_NETS: bad entry '{part}'")
        out.append(TrustedNet(net, name.strip()))
    return tuple(out)


def trusted_name(settings: "Settings", ip: str | None) -> str | None:
    """The name of the trusted net this IP is in (e.g. 'Office VPN'), or None."""
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return next((n.name for n in settings.trusted_nets if a.version == n.net.version and a in n.net), None)


def _labels(raw: str) -> dict:
    return {ip.strip(): name.strip() for ip, _, name in (p.partition("=") for p in raw.split(",")) if ip.strip() and name.strip()}


def label_ips(settings: "Settings", text: str) -> str:
    """Every known IP inside a free text gets its name after it."""
    for ip, name in settings.ip_labels.items():
        text = re.sub(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", f"{ip} ({name})", text)
    return text


def ip_label(settings: "Settings", ip: str | None) -> str:
    """'203.0.113.7 (Office VPN)' for a known IP, the IP itself otherwise (for plain-text titles and mails)."""
    name = settings.ip_labels.get(ip or "") or trusted_name(settings, ip)
    return f"{ip} ({name})" if name else (ip or "")


def get_settings() -> Settings:
    return Settings()
