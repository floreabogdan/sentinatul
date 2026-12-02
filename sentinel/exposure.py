"""Outside-in exposure check (SentinelOne idea F3, Alix batch 14): Sentinel itself looks at every site it knows
from the internet side, once a night, the way an attacker's scanner would — but slowly and only for a few known
paths: exposed .git, env files, backups, setup/phpinfo pages, the Magento admin on its default path, TLS, security
headers, and database ports open on the server's address. No password guessing, no port scan beyond PORTS.

Evidence is the status, the size, a hash of the first bytes and a short REDACTED fingerprint; the body itself is
never stored (an exposed env.php holds the database password). One request at a time across all servers, GAP
seconds apart, TIMEOUT each, a User-Agent naming Sentinel, redirects followed only on the same host.

The vhost list comes from the probe, which a compromised server controls: a name that resolves to a private,
loopback or reserved address is refused (Sentinel must not be turned into a scanner of its own network).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import logging
import re
import secrets
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from . import exposure_ports, hostaudit, inbox, intel, nav, servers, storefront
from . import jobs
from .db import connect, kv_get, kv_set
from .db import now as db_now

log = logging.getLogger("sentinel.exposure")

UA = "Sentinel-ExposureCheck/1.0 (outside-in security check run by the site's owner)"
GAP = 1.0                  # seconds between two requests, across all servers (one request at a time)
TIMEOUT = 8.0              # per request / connection
PORT_TIMEOUT = 3.0
MAX_BYTES = 4096           # read at most this much of a body; the rest is never downloaded
MAX_SITES = 60             # per server and run
MAX_REDIRECTS = 2          # same host only
NIGHT_HOUR = 2             # UTC: the nightly run starts after 02:00
MANUAL_EVERY = 30 * 60     # "Run now": at most once per 30 minutes per server
CERT_WARN, CERT_BAD = 14, 7
PAGE = "/host/exposure"
SEVERITIES = ("critical", "high", "medium", "low")
MAX_TLS_ADDRS = 4          # a site's TLS is checked on each of its first resolved addresses
RECHECK_EVERY = 60         # "Re-check this finding now": at most once a minute per finding

# connect only, never a protocol exchange: (name, severity)
PORTS = {3306: ("MySQL / MariaDB", "high"), 5432: ("PostgreSQL", "high"), 6379: ("Redis", "high"),
         9200: ("Elasticsearch / OpenSearch", "high"), 11211: ("Memcached", "high"), 27017: ("MongoDB", "high"),
         5601: ("Kibana / OpenSearch Dashboards", "medium"), 15672: ("RabbitMQ management", "medium")}


# ---------------------------------------------------------------- matchers: (body, headers) -> fingerprint | None
# A site often answers 200 with its home page for any path (soft 404): every check verifies the content, and the
# fingerprint it returns is all that is kept of the body, with every value redacted.

def _htmlish(body: bytes) -> bool:
    head = body.lstrip()[:200].lower()
    return head.startswith((b"<!doctype", b"<html", b"<head", b"<body", b"<?xml")) or b"<html" in head


def _git_head(body: bytes, _h) -> str | None:
    t = body.strip()
    if t.startswith(b"ref: refs/"):
        return "ref: refs/" + t[10:].split(b"\n")[0][:40].decode("ascii", "replace")
    if re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", t):
        return "a detached commit id"
    return None


def _git_config(body: bytes, _h) -> str | None:
    if _htmlish(body) or b"[core]" not in body:
        return None
    return "[core] section" + (", a remote url (redacted)" if b"url =" in body or b"url=" in body else "")


RE_ENV_LINE = re.compile(rb"(?m)^(?:export\s+)?([A-Z][A-Z0-9_]{1,60})\s*=")


def _dotenv(body: bytes, _h) -> str | None:
    if _htmlish(body):
        return None
    names = list(dict.fromkeys(m.group(1).decode() for m in RE_ENV_LINE.finditer(body)))
    if len(names) < 2:
        return None
    return ", ".join(f"{n}=[redacted]" for n in names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "")


ENV_PHP_KEYS = (b"backend", b"crypt", b"db", b"session", b"cache", b"install", b"queue")


def _env_php(body: bytes, _h) -> str | None:
    if b"<?php" not in body or b"return" not in body:
        return None          # an executed env.php answers an empty 200: not exposed
    keys = [k.decode() for k in ENV_PHP_KEYS if b"'" + k + b"'" in body]
    if not keys:
        return None
    return "PHP source with " + ", ".join(f"'{k}'" for k in keys) + " (values redacted)"


def _config_php(body: bytes, _h) -> str | None:
    return "PHP source with the module list" if b"<?php" in body and b"'modules'" in body else None


def _json(body: bytes):
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


def _auth_json(body: bytes, _h) -> str | None:
    d = _json(body)
    if not isinstance(d, dict):
        return None
    kinds = [k for k in ("http-basic", "github-oauth", "gitlab-token", "gitlab-oauth", "bearer")
             if isinstance(d.get(k), dict)]
    if not kinds:
        return None
    hosts = sorted({str(h)[:60] for k in kinds for h in d[k]})[:4]
    return f"{', '.join(kinds)} for {', '.join(hosts)} (credentials redacted)"


def _composer_json(body: bytes, _h) -> str | None:
    d = _json(body)
    if not isinstance(d, dict) or not isinstance(d.get("require"), dict):
        return None
    return f"composer.json requiring {len(d['require'])} packages"


RE_SQL = re.compile(rb"-- MySQL dump|-- MariaDB dump|PostgreSQL database dump|CREATE TABLE|INSERT INTO", re.I)


def _sql(body: bytes, _h) -> str | None:
    return "an SQL dump (CREATE TABLE / INSERT statements)" if not _htmlish(body) and RE_SQL.search(body) else None


def _zip(body: bytes, _h) -> str | None:
    return "a ZIP archive" if body.startswith(b"PK\x03\x04") else None


def _targz(body: bytes, _h) -> str | None:
    return "a gzip archive" if body.startswith(b"\x1f\x8b") else None


def _setup(body: bytes, _h) -> str | None:
    if b"Setup Wizard" in body or b"magento-setup" in body.lower() or b'ng-app="magento"' in body:
        return "the Magento Setup Wizard"
    return None


RE_PHP_VERSION = re.compile(rb"PHP Version (\d+\.\d+(?:\.\d+)?)")


def _phpinfo(body: bytes, _h) -> str | None:
    if b"phpinfo()" not in body and not (b"PHP Version" in body and b"<table" in body):
        return None
    m = RE_PHP_VERSION.search(body)
    return "a phpinfo() page" + (f", PHP {m.group(1).decode()}" if m else "")


def _server_status(body: bytes, _h) -> str | None:
    return "Apache server-status (live requests and client addresses)" if b"Apache Server Status" in body else None


def _ds_store(body: bytes, _h) -> str | None:
    return "a .DS_Store file (lists the directory)" if body[4:8] == b"Bud1" else None


def _magento_version(body: bytes, _h) -> str | None:
    if _htmlish(body):
        return None
    m = re.match(rb"Magento/\d+\.\d+[0-9.]{0,6}( \([A-Za-z ]{1,20}\))?", body.strip())
    return m.group(0).decode("ascii", "replace") if m else None


def _admin(body: bytes, _h) -> str | None:
    if b"admin__field" in body or b"Magento Admin" in body or b"adminhtml" in body:
        return "the Magento admin sign-in page"
    return None


# ---- phase 2 (research idea #10)

def _resource_config(body: bytes, _h) -> str | None:
    d = _json(body)
    if isinstance(d, dict) and ("media_directory" in d or "allowed_resources" in d):
        return "Magento resource_config.json (media paths)"
    return None


RE_LOG_LINE = re.compile(rb"(?m)^\[\d{4}-\d{2}-\d{2}[T ][0-9:.+-]{5,}\] [a-z_]{1,30}\.(?:DEBUG|INFO|NOTICE|WARNING|ERROR|"
                         rb"CRITICAL|ALERT|EMERGENCY):")


def _magento_log(body: bytes, _h) -> str | None:
    if _htmlish(body):
        return None
    n = len(RE_LOG_LINE.findall(body))
    return f"a Magento log ({n} entr{'y' if n == 1 else 'ies'} in the first {MAX_BYTES} bytes, content redacted)" \
        if n else None


def _credentials_xml(body: bytes, _h) -> str | None:
    if not _htmlish(body) and b"<replace " in body and b"key=" in body:
        return "dev/tests credentials.xml.dist (functional test credentials; values redacted)"
    return None


def _local_xml(body: bytes, _h) -> str | None:
    if b"<config" in body and (b"<crypt>" in body or b"<connection>" in body) and not _htmlish(body):
        return "Magento 1 local.xml with " + ", ".join(
            n for n, k in (("the crypt key", b"<crypt>"), ("database connection", b"<connection>")) if k in body) \
            + " (values redacted)"
    return None


def _downloader(body: bytes, _h) -> str | None:
    return "Magento Connect Manager (/downloader)" if b"Magento Connect Manager" in body \
        or b"Magento Downloader" in body else None


def _compose(body: bytes, _h) -> str | None:
    if _htmlish(body) or not re.search(rb"(?m)^services:\s*$", body) or b"image:" not in body and b"build:" not in body:
        return None
    return "a docker-compose file (services, images, maybe passwords; values redacted)"


def _git_credentials(body: bytes, _h) -> str | None:
    n = len(re.findall(rb"(?m)^https?://[^:/\s]+:[^@\s]+@[^\s]+$", body))
    return f"{n} stored git login{'s' if n > 1 else ''} (user:password@host, redacted)" if n else None


INI_KEYS = (b"auto_prepend_file", b"memory_limit", b"upload_max_filesize", b"display_errors", b"max_execution_time",
            b"post_max_size", b"error_reporting", b"open_basedir")


def _user_ini(body: bytes, _h) -> str | None:
    if _htmlish(body):
        return None
    keys = [k.decode() for k in INI_KEYS if re.search(rb"(?m)^\s*" + re.escape(k) + rb"\s*=", body)]
    return ("PHP settings: " + ", ".join(keys)) if keys else None


def _fpm_status(body: bytes, _h) -> str | None:
    return "php-fpm status (pool, processes)" if b"pool:" in body and b"process manager:" in body else None


def _fpm_ping(body: bytes, _h) -> str | None:
    return "php-fpm ping answers pong" if body.strip() == b"pong" else None


def _nginx_status(body: bytes, _h) -> str | None:
    return "nginx stub_status (connection counters)" if b"Active connections:" in body \
        and b"server accepts handled requests" in body else None


def _adminer(body: bytes, _h) -> str | None:
    return "the Adminer database login" if b"Adminer" in body and b"<form" in body else None


def _phpmyadmin(body: bytes, _h) -> str | None:
    return "the phpMyAdmin login" if b"phpMyAdmin" in body or b"phpmyadmin" in body and b"pma_" in body else None


def _listing(body: bytes, _h) -> str | None:
    if b"<title>Index of /" in body or b"Directory listing for /" in body:
        return "a directory listing (file names visible)"
    return None


def _store_configs(body: bytes, _h) -> str | None:
    d = _json(body)
    if isinstance(d, list) and d and isinstance(d[0], dict) and "base_url" in d[0]:
        return f"{len(d)} store configuration{'s' if len(d) > 1 else ''} (base URLs, locale, currency) without login"
    return None


@dataclass(frozen=True)
class Check:
    key: str
    path: str
    severity: str
    title: str
    match: Callable


CHECKS = (
    Check("git-head", "/.git/HEAD", "high", "Git repository downloadable (.git/HEAD)", _git_head),
    Check("git-config", "/.git/config", "high", "Git configuration downloadable (.git/config)", _git_config),
    Check("dotenv", "/.env", "high", "Environment file downloadable (.env)", _dotenv),
    Check("env-php", "/app/etc/env.php", "high", "Magento env.php readable (database password, crypt key)", _env_php),
    Check("config-php", "/app/etc/config.php", "medium", "Magento config.php readable", _config_php),
    Check("auth-json", "/auth.json", "high", "Composer auth.json downloadable (repository credentials)", _auth_json),
    Check("composer-json", "/composer.json", "low", "composer.json downloadable (package versions)", _composer_json),
    Check("backup-sql", "/backup.sql", "high", "Database dump downloadable (backup.sql)", _sql),
    Check("dump-sql", "/dump.sql", "high", "Database dump downloadable (dump.sql)", _sql),
    Check("db-sql", "/db.sql", "high", "Database dump downloadable (db.sql)", _sql),
    Check("database-sql", "/database.sql", "high", "Database dump downloadable (database.sql)", _sql),
    Check("backup-zip", "/backup.zip", "high", "Backup archive downloadable (backup.zip)", _zip),
    Check("www-zip", "/www.zip", "high", "Backup archive downloadable (www.zip)", _zip),
    Check("backup-targz", "/backup.tar.gz", "high", "Backup archive downloadable (backup.tar.gz)", _targz),
    Check("site-targz", "/site.tar.gz", "high", "Backup archive downloadable (site.tar.gz)", _targz),
    Check("setup", "/setup/", "medium", "Magento Setup Wizard reachable (/setup)", _setup),
    Check("phpinfo", "/phpinfo.php", "medium", "phpinfo() page reachable (/phpinfo.php)", _phpinfo),
    Check("info-php", "/info.php", "medium", "phpinfo() page reachable (/info.php)", _phpinfo),
    Check("server-status", "/server-status", "medium", "Apache server-status reachable", _server_status),
    Check("ds-store", "/.DS_Store", "low", ".DS_Store file downloadable", _ds_store),
    Check("magento-version", "/magento_version", "low", "Magento version shown (/magento_version)", _magento_version),
    Check("admin-default", "/admin", "low", "Magento admin on the default /admin path", _admin),
    # phase 2: nginx "off-by-slash" alias traversal, Magento leftovers, deploy files, status pages, listings
    Check("git-static-slash", "/static../.git/config", "high", "Git configuration readable through /static.. "
          "(nginx alias without a trailing slash)", _git_config),
    Check("git-media-slash", "/media../.git/config", "high", "Git configuration readable through /media.. "
          "(nginx alias without a trailing slash)", _git_config),
    Check("resource-config", "/var/resource_config.json", "low", "Magento var/resource_config.json readable",
          _resource_config),
    Check("log-system", "/var/log/system.log", "high", "Magento system.log downloadable", _magento_log),
    Check("log-exception", "/var/log/exception.log", "high", "Magento exception.log downloadable", _magento_log),
    Check("log-debug", "/var/log/debug.log", "high", "Magento debug.log downloadable", _magento_log),
    Check("dev-tests", "/dev/tests/functional/credentials.xml.dist", "medium",
          "Magento dev/tests deployed (credentials.xml.dist readable)", _credentials_xml),
    Check("local-xml", "/app/etc/local.xml", "high", "Magento 1 local.xml readable (database password, crypt key)",
          _local_xml),
    Check("downloader", "/downloader/", "medium", "Magento Connect Manager reachable (/downloader)", _downloader),
    Check("docker-compose", "/docker-compose.yml", "high", "docker-compose.yml downloadable", _compose),
    Check("git-credentials", "/.git-credentials", "high", "Git credentials downloadable (.git-credentials)",
          _git_credentials),
    Check("user-ini", "/.user.ini", "low", ".user.ini downloadable (PHP settings)", _user_ini),
    Check("fpm-status", "/status", "medium", "php-fpm status page reachable (/status)", _fpm_status),
    Check("fpm-ping", "/ping", "low", "php-fpm ping reachable (/ping)", _fpm_ping),
    Check("nginx-status", "/nginx_status", "low", "nginx status page reachable (/nginx_status)", _nginx_status),
    Check("adminer", "/adminer.php", "high", "Adminer database tool reachable (/adminer.php)", _adminer),
    Check("phpmyadmin", "/phpmyadmin/", "high", "phpMyAdmin reachable (/phpmyadmin/)", _phpmyadmin),
    Check("listing-media", "/media/", "medium", "Directory listing on /media/", _listing),
    Check("listing-pub-media", "/pub/media/", "medium", "Directory listing on /pub/media/", _listing),
    Check("rest-store-config", "/rest/V1/store/storeConfigs", "low", "Store configuration readable without login "
          "(REST storeConfigs)", _store_configs),
)

CHECK_BY_KEY = {c.key: c for c in CHECKS}
_LEAKED = "Delete it from the web root and treat the content as leaked."
WHAT = {   # the evidence page: why it matters and what to do, by check key (or its prefix before - or :)
    "git": "Anyone can download the source code and its history, often with passwords committed by mistake. "
           "Deny /.git in the web server (or deploy without it).",
    "dotenv": "The environment file holds passwords and API keys. Move it out of the web root or deny dotfiles; "
              "then change every secret in it.",
    "env-php": "Magento's env.php holds the database password and the crypt key. The web server must run PHP or "
               "deny /app; change the database password and the crypt key.",
    "config-php": "The module list helps an attacker pick exploits. Deny /app in the web server.",
    "auth-json": "Repository credentials (repo.magento.com, private Composer). Remove the file from the web root "
                 "and regenerate the keys.",
    "composer-json": "Package versions help an attacker pick exploits. Keep the web root at pub/.",
    "backup": "A full copy of the data or the code. " + _LEAKED,
    "dump": "A full copy of the data. " + _LEAKED,
    "db": "A full copy of the data. " + _LEAKED,
    "database": "A full copy of the data. " + _LEAKED,
    "www": "A full copy of the code. " + _LEAKED,
    "site": "A full copy of the code. " + _LEAKED,
    "setup": "The Setup Wizard must not be reachable in production. Remove setup/ from the web root or deny it.",
    "phpinfo": "phpinfo() shows paths, versions and environment variables. Delete the file.",
    "info-php": "phpinfo() shows paths, versions and environment variables. Delete the file.",
    "server-status": "server-status shows live URLs and client addresses. Allow it from localhost only.",
    "ds-store": "A .DS_Store lists the files of a directory. Delete it and deny dotfiles.",
    "magento-version": "The exact version helps an attacker pick exploits. Deny /magento_version.",
    "admin-default": "A hint, not a hole: bots try /admin first. A custom admin path and an IP allow list help.",
    "headers": "Security headers tell browsers to use HTTPS only (HSTS), not to frame the site (clickjacking) "
               "and not to guess content types.",
    "https-missing": "The site answers only over plain HTTP: logins and orders travel unencrypted.",
    "tls-invalid": "Browsers show a warning and customers leave; scripts may refuse to connect.",
    "tls-expiry": "When the certificate expires browsers block the site. Renew it (or fix the auto-renewal).",
    "tls-legacy": "TLS 1.0 and 1.1 are retired and have known weaknesses. Allow TLS 1.2 and 1.3 only.",
    "tls-c2-cert": "abuse.ch lists this exact certificate as used by malware command and control servers: something "
                   "else may answer on this address, or the server is compromised. Check what serves :443 now.",
    "git-credentials": "Logins to the Git server in plain text. Delete the file from the web root and change every "
                       "password or token in it.",
    "resource-config": "A small leak (media paths); it shows var/ is served. Deny /var in the web server.",
    "log": "Logs hold customer emails, paths, SQL and sometimes tokens. Deny /var in the web server (Magento's "
           "nginx sample does).",
    "dev-tests": "dev/ must not be deployed to production; it helps an attacker and may hold test logins.",
    "local-xml": "Magento 1's local.xml holds the database password and the crypt key. Deny /app; change both.",
    "downloader": "The Magento 1 Connect Manager installs code. Remove /downloader.",
    "docker-compose": "Compose files list services and often passwords. Keep them out of the web root.",
    "user-ini": "PHP settings for the folder; an auto_prepend_file line there is a known malware trick. Deny "
                "dotfiles.",
    "fpm-status": "php-fpm's status shows the pool and live requests. Allow it from localhost only.",
    "fpm-ping": "A small leak: it shows php-fpm answers directly. Allow it from localhost only.",
    "nginx-status": "Connection counters for anyone. Allow it from localhost only.",
    "adminer": "A database admin tool on the site: password guessing all day. Delete it.",
    "phpmyadmin": "A database admin tool on the site: password guessing all day. Remove it or allow office IPs only.",
    "listing": "Anybody can list (and download) the folder's files. Turn autoindex / Indexes off.",
    "rest-store-config": "Store settings over the REST API without a login. A small leak; Magento's ACL for "
                         "anonymous API access can turn it off.",
    "http-no-redirect": "The site answers over plain HTTP instead of redirecting to HTTPS: a visitor who types "
                        "the name gets an unencrypted page. Redirect every http:// request to https://.",
    "debug-headers": "Debug headers show cache tags, internal ids or a profiler link. Production mode and the "
                     "web server should strip them.",
    "version-headers": "Exact versions in Server / X-Powered-By help an attacker pick exploits. Turn them off "
                       "(server_tokens off, expose_php = Off).",
    "default-cert": "Anyone who opens https://<address>/ (scanners do it for the whole internet) learns which "
                    "domains this server hosts. Serve a self-signed default certificate on the bare address.",
    "script-magecart": "A script from a host on the Magecart (card skimmer) list runs on the storefront. Treat "
                       "the shop as compromised: find where the tag is injected (CMS blocks, core_config_data, "
                       "theme files), remove it, rotate admin passwords and keys.",
    "form-magecart": "A form posts to a host on the Magecart (card skimmer) list. Treat the shop as compromised.",
    "script-lookalike": "The script host imitates a known one (a classic skimmer trick). Check who added it; "
                        "accept it only if it is really yours.",
    "form-lookalike": "A form posts to a host that imitates a known one. Check who added it.",
    "script-nxdomain": "The domain of a script does not exist: anybody can register it and serve code to every "
                       "customer. Remove the tag.",
    "form-nxdomain": "A form posts to a domain that does not exist: anybody can register it and collect the data. "
                     "Remove the form.",
    "script-new": "A script host the shop did not load before. If your team added it, Accept host; otherwise find "
                  "where it comes from.",
    "form-new": "A form now posts to an outside host. If your team added it, Accept host.",
    "port": "The service is reachable from the internet. Bind it to 127.0.0.1 or a private network, or firewall "
            "the port; bots scan for these all day.",
    # Cloudflare plan: findings of the Cloudflare round (sentinel/cloudflare.py); "cf" covers cf-insight-<type>
    "cf": "Cloudflare reported this for the site's zone; the detail says where to change it in the Cloudflare "
          "dashboard.",
    "cf-ssl-flexible": "Cloudflare sits between visitors and the server; this setting decides how it reaches the "
                       "server: over plain HTTP, so logins and orders cross that leg unencrypted. Install a "
                       "certificate on the origin, then choose Full (strict).",
    "cf-ssl-full": "Cloudflare sits between visitors and the server; this setting decides how it reaches the "
                   "server: over HTTPS, but any certificate is accepted, so whoever sits on that leg can read it. "
                   "Choose Full (strict).",
    "cf-min-tls": "Cloudflare still accepts TLS 1.0 or 1.1 from visitors; both are retired and have known "
                  "weaknesses. Set the minimum to 1.2.",
    "cf-always-https": "A visitor who types the name without https:// gets a plain HTTP page from Cloudflare. Turn "
                       "Always Use HTTPS on.",
    "cf-hsts": "Without HSTS a browser may try plain HTTP first, where anyone on the network can step in. Enable "
               "HSTS at Cloudflare or send the header from the origin.",
    "cf-security-level": "Cloudflare lets visitors with a bad reputation through without a challenge. Set the "
                         "security level to Medium or higher.",
    "cf-cert": "The edge certificate is what visitors' browsers see; when it is not active or expires, they block "
               "the site. Check its validation in Cloudflare.",
    "cf-dns-only": "The name points straight at the server: no Cloudflare firewall, rate limits or DDoS protection, "
                   "and the server's address is public.",
    "cf-origin-leak": "Cloudflare hides the server only while no DNS-only record shows its address; whoever finds "
                      "the address goes around the Cloudflare firewall and its blocks.",
    "cf-origin-open": "The server answers HTTPS for the site on its own address, so anyone who knows it goes around "
                      "Cloudflare. Allow ports 80 and 443 only from Cloudflare's address ranges.",
}


def what(check_key: str) -> str:
    for k in (check_key, check_key.split(":")[0], check_key.split("-")[0]):
        if k in WHAT:
            return WHAT[k]
    return ""


# ---------------------------------------------------------------- rate limit, network seams

class Limiter:
    """One request at a time across all servers, at least `gap` seconds apart."""

    def __init__(self, gap: float = GAP, sleep=time.sleep, clock=time.monotonic):
        self.gap, self.sleep, self.clock = gap, sleep, clock
        self._lock = threading.Lock()
        self._last: float | None = None

    def wait(self) -> None:
        with self._lock:
            if self._last is not None:
                left = self.gap - (self.clock() - self._last)
                if left > 0:
                    self.sleep(left)
            self._last = self.clock()


LIMITER = Limiter()


def public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_global and not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved
                                or a.is_multicast or a.is_unspecified)


def resolve(host: str) -> list[str]:
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)})
    except (OSError, UnicodeError):
        return []


def port_open(ip: str, port: int, timeout: float = PORT_TIMEOUT) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _handshake(ip: str, host: str, ctx: ssl.SSLContext, timeout: float) -> ssl.SSLSocket:
    raw = socket.create_connection((ip, 443), timeout=timeout)
    try:
        return ctx.wrap_socket(raw, server_hostname=host)
    except BaseException:
        raw.close()
        raise


def _sha1(t) -> str:
    der = t.getpeercert(binary_form=True)
    return hashlib.sha1(der).hexdigest() if der else ""


def tls_info(host: str, ip: str, wait=None, timeout: float = TIMEOUT) -> dict:
    """{"connect", "error", "days_left", "not_after", "protocol", "legacy": [versions]} of host's :443.
    Connects to the resolved ip (the address checked as public) with the site name as SNI."""
    wait = wait or LIMITER.wait
    out = {"connect": False, "error": "", "days_left": None, "not_after": "", "protocol": "", "legacy": []}
    wait()
    try:
        with _handshake(ip, host, ssl.create_default_context(), timeout) as t:
            out["connect"], out["protocol"] = True, t.version() or ""
            out["sha1"] = _sha1(t)
            na = (t.getpeercert() or {}).get("notAfter")
            if na:
                exp = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(na), dt.timezone.utc)
                out["not_after"] = exp.isoformat(timespec="seconds")
                out["days_left"] = (exp - dt.datetime.now(dt.timezone.utc)).days
    except ssl.SSLCertVerificationError as e:
        out["connect"], out["error"] = True, (e.verify_message or str(e))[:200]
    except ssl.SSLError as e:
        out["connect"], out["error"] = True, f"TLS handshake failed: {e.reason or e}"[:200]
    except OSError:
        return out           # nothing on :443
    if out["connect"] and not out.get("sha1") and not out["error"].startswith("TLS handshake"):
        # untrusted certificate: one unverified handshake for its SHA1 (SSLBL lists self-signed C2 certificates)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        wait()
        try:
            with _handshake(ip, host, ctx, timeout) as t:
                out["sha1"] = _sha1(t)
        except (OSError, ssl.SSLError):
            pass
    for name, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            ctx.minimum_version = ctx.maximum_version = ver
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            continue          # this OpenSSL cannot speak it: not detectable from here
        wait()
        try:
            with _handshake(ip, host, ctx, timeout):
                out["legacy"].append(name)
        except (OSError, ssl.SSLError):
            pass
    return out


def make_client(transport: httpx.BaseTransport | None = None) -> httpx.Client:
    # verify=False: the certificate is judged by tls_info; the path checks must run on a broken certificate too
    return httpx.Client(transport=transport, timeout=TIMEOUT, follow_redirects=False, verify=False,
                        headers={"User-Agent": UA, "Accept": "*/*"})


def fetch(client: httpx.Client, url: str, wait=None, *, follow: bool = True, html_limit: int = 0) -> dict:
    """GET url, following redirects only on the same host (MAX_REDIRECTS; none when not follow). Reads at most
    MAX_BYTES, or html_limit of an HTML page (the storefront inventory needs the whole page).
    {"url", "status", "size", "body", "headers", "redirect_off", "error"}; the body stays in memory only."""
    wait = wait or LIMITER.wait
    host = (urlsplit(url).hostname or "").lower()
    out = {"url": url, "status": None, "size": 0, "body": b"", "headers": {}, "redirect_off": "", "error": ""}
    for _ in range(MAX_REDIRECTS + 1):
        wait()
        try:
            with client.stream("GET", url) as r:
                body = b""
                cap = html_limit if html_limit and "html" in r.headers.get("content-type", "").lower() else MAX_BYTES
                for chunk in r.iter_bytes():
                    body += chunk
                    if len(body) >= cap:
                        break
                try:
                    size = int(r.headers.get("content-length") or 0)
                except ValueError:
                    size = 0
                out.update(url=url, status=r.status_code, body=body[:cap], size=size or len(body),
                           headers={k.lower(): v for k, v in r.headers.items()})
                loc = r.headers.get("location") if r.is_redirect and follow else None
        except httpx.HTTPError as e:
            out["error"] = type(e).__name__
            return out
        if not loc:
            return out
        nxt = urljoin(url, loc)
        sp = urlsplit(nxt)
        if sp.scheme not in ("http", "https") or (sp.hostname or "").lower() != host:
            out["redirect_off"] = nxt[:300]          # never followed off-site
            return out
        url = nxt
    return out


# ---------------------------------------------------------------- one server

def sites(conn, srv) -> list[str]:
    """The public site names Sentinel knows for srv: the probe inventory's vhosts and the extra domains."""
    from .insights import snapshot     # heavy, and only needed here
    names = {h.strip().lower() for a in snapshot(conn, srv["id"]).areas for h in a.get("vhosts") or []}
    names |= {d.lower() for d in servers.extra_domains(srv)}
    return sorted(n for n in names if servers.RE_DOMAIN.match(n) and not n.startswith("*."))[:MAX_SITES]


def _evidence(res: dict, fingerprint: str) -> dict:
    body = res.get("body") or b""
    return {"url": res["url"], "status": res["status"], "size": res["size"],
            "sha256_first": hashlib.sha256(body).hexdigest() if body else "", "bytes_hashed": len(body),
            "fingerprint": fingerprint[:200], "content_type": (res.get("headers") or {}).get("content-type", "")[:80],
            "checked_at": db_now()}


# ---------------------------------------------------------------- response headers (phase 2)

DEBUG_HEADERS = ("x-magento-debug", "x-magento-tags", "x-debug-token", "x-debug-token-link", "x-magento-cache-control")
# x-magento-cache-debug is NOT one: Magento's Varnish VCL sets it on every response
RE_VERSION = re.compile(r"\d+\.\d+")
SNAP_VALUES = ("server", "x-powered-by", "via", "strict-transport-security", "x-frame-options",
               "x-content-type-options", "referrer-policy")
VOLATILE = {"date", "age", "etag", "x-request-id", "content-length", "last-modified", "expires", "x-runtime",
            "x-amz-cf-id", "x-served-by", "x-timer", "report-to", "nel", "content-type", "location",
            "transfer-encoding", "connection", "keep-alive", "vary", "accept-ranges", "cache-control", "pragma"}


def header_snapshot(hd: dict) -> dict:
    """A sanitised copy of the home page's headers: every name; values only of SNAP_VALUES; CSP as its length
    and frame-ancestors; a cookie as its name and flags (never the value); volatile headers dropped."""
    out = {}
    for k, v in sorted(hd.items()):
        if k in VOLATILE:
            continue
        if k in SNAP_VALUES:
            out[k] = v[:200]
        elif k.startswith("content-security-policy"):
            fa = re.search(r"frame-ancestors[^;]*", v, re.I)
            out[k] = f"{len(v)} chars" + (f"; {fa.group(0).strip()[:100]}" if fa else "")
        elif k == "set-cookie":
            parts = [p.strip() for p in v.split(";")]
            flags = [p.split("=")[0].lower() for p in parts[1:] if p.split("=")[0].lower()
                     in ("secure", "httponly", "samesite")]
            out[k] = parts[0].split("=")[0][:60] + ("; " + "; ".join(flags) if flags else "")
        else:
            out[k] = ""                       # presence only (x-varnish, cf-ray, x-cache, x-magento-*, ...)
    return out


def _family(server: str) -> str:
    return re.split(r"[/ (]", server.strip().lower(), maxsplit=1)[0] if server else ""


def header_drift(old: dict, new: dict) -> list[tuple[str, str]]:
    """(severity, what changed) between two snapshots of the same site."""
    out = []
    if "strict-transport-security" in old and "strict-transport-security" not in new:
        out.append(("medium", "the HSTS header (Strict-Transport-Security) was removed"))
    if "content-security-policy" in old and "content-security-policy" not in new:
        out.append(("medium", "the Content-Security-Policy header was removed"))
    if old.get("server") and new.get("server") and _family(old["server"]) != _family(new["server"]):
        out.append(("low", f"the Server header changed from {old['server'][:40]} to {new['server'][:40]}"))
    if "x-powered-by" in new and "x-powered-by" not in old:
        out.append(("low", f"an X-Powered-By header appeared ({new['x-powered-by'][:40]})"))
    if "x-varnish" in old and "x-varnish" not in new:
        out.append(("low", "Varnish no longer answers in front of the site (x-varnish gone)"))
    if "cf-ray" in old and "cf-ray" not in new:
        out.append(("low", "Cloudflare no longer answers in front of the site (cf-ray gone)"))
    for h in DEBUG_HEADERS:
        if h in new and h not in old:
            out.append(("low", f"a debug header appeared ({h})"))
    return out


def tls_findings(t: dict) -> list[dict]:
    tev = {k: t.get(k) for k in ("error", "days_left", "not_after", "protocol", "legacy")}
    tev["checked_at"] = db_now()
    out = []

    def add(key, sev, title, detail):
        out.append({"check_key": key, "severity": sev, "title": title, "detail": detail, "evidence": {"tls": tev}})

    if not t.get("connect"):
        add("https-missing", "medium", "No HTTPS on this site", "nothing answers on port 443")
        return out
    err = str(t.get("error") or "")
    if err and "expired" in err.lower():
        add("tls-expiry", "high", "TLS certificate expired", err)
    elif err:
        add("tls-invalid", "medium", "TLS certificate not trusted", err)
    elif t.get("days_left") is not None and t["days_left"] < CERT_WARN:
        d = t["days_left"]
        add("tls-expiry", "high" if d < CERT_BAD else "medium",
            f"TLS certificate expires in {d} day{'' if d == 1 else 's'}", f"valid until {t['not_after'][:10]}")
    if t.get("c2"):
        add("tls-c2-cert", "critical", "The site serves a known botnet C2 certificate",
            f"certificate SHA1 {t.get('sha1')} is on the abuse.ch SSL Blacklist ({t['c2']})")
    if t.get("legacy"):
        add("tls-legacy", "medium", "Old TLS versions accepted (" + ", ".join(t["legacy"]) + ")",
            "TLS 1.0 and 1.1 are retired")
    return out


def _rank(sev: str) -> int:
    return SEVERITIES.index(sev) if sev in SEVERITIES else 9


def check_site(site: str, ip, client: httpx.Client, tls=None, wait=None, info: dict | None = None,
               paths=CHECKS, cdn=None) -> tuple[list[dict], str]:
    """(findings, error) of one site. error = the site could not be reached at all (its findings stay open).
    ip: one address or the site's resolved addresses (TLS is checked on each of the first MAX_TLS_ADDRS).
    info (filled in): the home page result, the scheme and the header snapshot. paths: the path checks to run.
    cdn: tells whether an address is a CDN edge; what only the CDN does is the CDN's setting, not the server's."""
    ips = [ip] if isinstance(ip, str) else list(ip)[:MAX_TLS_ADDRS]
    tinfo = [(a, (tls or tls_info)(site, a, wait=wait)) for a in ips]
    out: list[dict] = []

    def add(key, sev, title, detail, ev):
        out.append({"check_key": key, "severity": sev, "title": title, "detail": detail, "evidence": ev})

    good = [t for _, t in tinfo if t.get("connect") and not str(t.get("error") or "").startswith("TLS handshake")]
    scheme = "https" if good else "http"
    home = fetch(client, f"{scheme}://{site}/", wait, html_limit=storefront.PAGE_BYTES)
    if home["status"] is None and scheme == "https":
        scheme, home = "http", fetch(client, f"http://{site}/", wait, html_limit=storefront.PAGE_BYTES)
    if home["status"] is None:
        return [], home["error"] or "no answer"
    merged: dict[str, dict] = {}
    for a, t in tinfo:
        for f in tls_findings(t):
            m = merged.get(f["check_key"])
            if m is None:
                merged[f["check_key"]] = f
                f["evidence"]["addresses"] = [a]
            else:
                m["evidence"]["addresses"].append(a)
                if _rank(f["severity"]) < _rank(m["severity"]):
                    m.update(severity=f["severity"], title=f["title"], detail=f["detail"])
    for f in merged.values():
        addrs = f["evidence"]["addresses"]
        if f["check_key"] == "https-missing" and good:
            continue                     # another address of the site answers on 443 (often: no IPv6 route from here)
        if f["check_key"] == "tls-legacy" and cdn is not None and all(cdn(a) for a in addrs):
            f.update(severity="low", title=f["title"].replace("accepted", "accepted at the CDN"),
                     detail="TLS 1.0 and 1.1 are retired. The CDN answers here, not the server: raise the minimum "
                            "in the CDN (Cloudflare: SSL/TLS > Edge Certificates > Minimum TLS Version).")
            f["evidence"]["cdn"] = True
        if len(ips) > 1 and len(addrs) < len(ips):
            f["detail"] += f" (on {', '.join(addrs)}, not on every address of the site)"
        out.append(f)
    hd = home["headers"]
    if scheme == "https" and home["status"] < 400 and not home["redirect_off"]:
        missing = []
        if "strict-transport-security" not in hd:
            missing.append("Strict-Transport-Security (HSTS)")
        if "x-frame-options" not in hd and "frame-ancestors" not in hd.get("content-security-policy", "").lower():
            missing.append("X-Frame-Options or CSP frame-ancestors")
        if hd.get("x-content-type-options", "").strip().lower() != "nosniff":
            missing.append("X-Content-Type-Options: nosniff")
        if missing:
            add("headers", "low", f"Missing security header{'s' if len(missing) > 1 else ''}", ", ".join(missing),
                {**_evidence(home, ""), "missing": missing})
    debug = [h for h in DEBUG_HEADERS if h in hd]
    if debug:
        add("debug-headers", "medium", "Debug headers sent to visitors", ", ".join(debug),
            {**_evidence(home, ""), "headers": debug})
    versions = [f"{h}: {hd[h][:60]}" for h in ("server", "x-powered-by") if RE_VERSION.search(hd.get(h, ""))]
    if versions:
        add("version-headers", "low", "Software versions in response headers", "; ".join(versions),
            {**_evidence(home, ""), "headers": versions})
    if scheme == "https":
        plain = fetch(client, f"http://{site}/", wait, follow=False)
        if plain["status"] == 200:
            add("http-no-redirect", "medium", "Plain HTTP not redirected to HTTPS",
                f"http://{site}/ answers 200 instead of a redirect to https://", _evidence(plain, ""))
    if info is not None:
        info.update(home=home, scheme=scheme, headers=header_snapshot(hd) if home["status"] < 400 else None)
    base = f"{scheme}://{site}"
    for c in paths:
        res = fetch(client, base + c.path, wait)
        if res["status"] not in (200, 206) or not res["body"]:
            continue
        fp = c.match(res["body"], res["headers"])
        if fp:
            add(c.key, c.severity, c.title, fp, _evidence(res, fp))
    return out, ""


def default_cert_names(ip: str, wait=None, timeout: float = TIMEOUT) -> list[str]:
    """The DNS names of the certificate the bare address serves without SNI (only a trusted one: a self-signed
    default names nothing worth hiding and cannot be read without a parser)."""
    (wait or LIMITER.wait)()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    try:
        raw = socket.create_connection((ip, 443), timeout=timeout)
        try:
            with ctx.wrap_socket(raw) as t:
                cert = t.getpeercert() or {}
        except BaseException:
            raw.close()
            raise
    except (OSError, ssl.SSLError, ValueError):
        return []
    return [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:20]


def cert_finding(addr: str, names: list[str], site_list: list[str]) -> dict | None:
    if not names:
        return None
    regs = {storefront.registrable(x) for x in site_list}
    ours = [n for n in names if storefront.registrable(n.lstrip("*.")) in regs]
    shown = (ours + [n for n in names if n not in ours])[:3]
    return {"check_key": f"default-cert:{addr}", "severity": "low",
            "title": f"The bare address {addr} shows a site's certificate",
            "detail": f"https://{addr}/ without a site name serves a certificate for {', '.join(shown)}"
                      + (f" and {len(names) - 3} more" if len(names) > 3 else ""),
            "evidence": {"address": addr, "names": shown, "checked_at": db_now()}}


STOREFRONT_KEYS = ("script-", "form-")


def sync(conn, srv, found: list[dict], checked: set[str], areas: dict[str, str] | None = None,
         keep: set[str] = frozenset()) -> dict:
    """Store a run's findings (items carry "site"): new or reopened ones get an exposure_found event; open ones
    on a site in `checked` that were not found again are resolved (exposure_resolved). Findings of sites not
    in `checked` (unreachable this time) stay as they are, and so do the storefront findings of sites in `keep`
    (their cart page could not be read)."""
    sid, now, areas = srv["id"], db_now(), areas or {}
    seen, new, resolved = set(), 0, 0
    fresh_found: list[tuple[dict, int]] = []
    for f in found:
        seen.add((f["site"], f["check_key"]))
        ev = json.dumps(f["evidence"], sort_keys=True)
        row = conn.execute("SELECT id, resolved_at FROM exposure_findings WHERE server_id = ? AND site = ?"
                           " AND check_key = ?", (sid, f["site"], f["check_key"])).fetchone()
        if row is None:
            fid = conn.execute("INSERT INTO exposure_findings(server_id, site, check_key, severity, title, detail,"
                               " evidence, first_seen, last_seen) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
                               (sid, f["site"], f["check_key"], f["severity"], f["title"], f["detail"], ev, now,
                                now)).lastrowid
            fresh = True
        else:
            fid, fresh = row["id"], row["resolved_at"] is not None
            conn.execute("UPDATE exposure_findings SET severity = ?, title = ?, detail = ?, evidence = ?,"
                         " last_seen = ?, resolved_at = NULL" + (", first_seen = ?" if fresh else "") + " WHERE id = ?",
                         (f["severity"], f["title"], f["detail"], ev, now, *((now,) if fresh else ()), fid))
        if fresh:
            new += 1
            fresh_found.append((f, fid))
    # one event per fresh finding; the same finding on several sites at once (a CDN zone setting, a shared vhost
    # rule) is one event that names the sites
    groups: dict[tuple, list[tuple[dict, int]]] = {}
    for f, fid in fresh_found:
        groups.setdefault((f["check_key"], f["severity"], f["title"], areas.get(f["site"], "server")),
                          []).append((f, fid))
    for (_, sev, title, scope), items in groups.items():
        f, fid = items[0]
        if len(items) == 1:
            hostaudit.add_event(conn, "exposure", "exposure_found", sev, f"{f['site']}: {title}", f["detail"],
                                f"{PAGE}/{fid}", now, scope, sid)
        else:
            sites_ = ", ".join(x["site"] for x, _ in items)
            hostaudit.add_event(conn, "exposure", "exposure_found", sev, f"{len(items)} sites: {title}",
                                f"{sites_}. {f['detail']}", PAGE, now, scope, sid)
    for r in conn.execute("SELECT * FROM exposure_findings WHERE server_id = ? AND resolved_at IS NULL",
                          (sid,)).fetchall():
        if (r["site"], r["check_key"]) in seen or r["site"] not in checked:
            continue
        if r["check_key"].startswith("cf-"):        # Cloudflare plan: owned by sentinel/cloudflare.py's round
            continue
        if r["site"] in keep and r["check_key"].startswith(STOREFRONT_KEYS):
            continue
        conn.execute("UPDATE exposure_findings SET resolved_at = ? WHERE id = ?", (now, r["id"]))
        resolved += 1
        hostaudit.add_event(conn, "exposure", "exposure_resolved", "low", f"{r['site']}: fixed — {r['title']}",
                            "", f"{PAGE}/{r['id']}", now, areas.get(r["site"], "server"), sid)
    return {"new": new, "resolved": resolved}


def _is_html(res: dict) -> bool:
    return "html" in (res.get("headers") or {}).get("content-type", "").lower() or _htmlish(res.get("body") or b"")


def storefront_check(conn, srv, site: str, info: dict, client, wait, allowed, dns, store: bool = True
                     ) -> tuple[list[dict], bool]:
    """(findings, keep) of the storefront inventory: the home page already read plus ONE cart page. keep = the
    cart page could not be read (the site's storefront findings stay as they are). store=False for a re-check."""
    home, scheme = info.get("home") or {}, info.get("scheme") or "https"
    pages = []
    if home.get("status") == 200 and _is_html(home) and not home.get("redirect_off"):
        pages.append((home["url"], home["body"].decode("utf-8", "replace")))
    cart = fetch(client, f"{scheme}://{site}{storefront.CART_PATH}", wait, html_limit=storefront.PAGE_BYTES)
    keep = cart["status"] is None
    if cart["status"] == 200 and _is_html(cart) and not cart["redirect_off"]:
        pages.append((cart["url"], cart["body"].decode("utf-8", "replace")))
    if not pages:
        return [], True
    inv = storefront.inventory(site, pages)
    found = storefront.judge(site, inv, allowed, storefront.accepted(conn, srv["id"], site), dns)
    if store:
        storefront.store(conn, srv["id"], site, inv, found)
        save_site(conn, srv["id"], site, inventory=storefront.snapshot_json(inv))
    return found, keep


def save_site(conn, sid: int, site: str, inventory: str | None = None, headers: str | None = None) -> None:
    conn.execute("INSERT INTO exposure_sites(server_id, site, checked_at, inventory, headers)"
                 " VALUES(?, ?, ?, coalesce(?, '{}'), coalesce(?, '{}')) ON CONFLICT(server_id, site) DO UPDATE SET"
                 " checked_at = excluded.checked_at, inventory = coalesce(?, inventory), headers = coalesce(?, headers)",
                 (sid, site, db_now(), inventory, headers, inventory, headers))


def site_row(conn, sid: int, site: str) -> dict | None:
    r = conn.execute("SELECT * FROM exposure_sites WHERE server_id = ? AND site = ?", (sid, site)).fetchone()
    if r is None:
        return None
    d = dict(r)
    for k in ("inventory", "headers"):
        try:
            d[k] = json.loads(d[k] or "{}")
        except ValueError:
            d[k] = {}
    return d


def soft404_sites(conn, server_id: int) -> set[str]:
    """The sites of one server that answer 200 for any address (next6 plan 04)."""
    return {r[0] for r in conn.execute("SELECT site FROM exposure_sites WHERE server_id = ? AND soft404 = 1",
                                       (server_id,))}


SOFT404_SUFFIX = "-sentinel-check"


def soft404_path(rand=None) -> str:
    """A path that cannot exist: "/<16 hex>-sentinel-check". rand() returns the 16 hex characters (tests inject it)."""
    return f"/{(rand or (lambda: secrets.token_hex(8)))()}{SOFT404_SUFFIX}"


def soft404_probe(conn, srv, site: str, scheme: str, client: httpx.Client, wait=None, rand=None) -> int | None:
    """One request to a path that cannot exist, redirects not followed. 200 -> 1, any other status -> 0, kept in
    exposure_sites.soft404 with soft404_at. No answer -> None and the stored value stays as it was."""
    got = fetch(client, f"{scheme}://{site}{soft404_path(rand)}", wait, follow=False)
    if got["status"] is None:
        return None
    flag = 1 if got["status"] == 200 else 0
    save_site(conn, srv["id"], site)            # the row exists before the UPDATE
    conn.execute("UPDATE exposure_sites SET soft404 = ?, soft404_at = ? WHERE server_id = ? AND site = ?",
                 (flag, db_now(), srv["id"], site))
    return flag


def headers_check(conn, srv, site: str, snap: dict | None, area: str) -> int:
    """Compare the site's header snapshot with the stored one: one exposure_header_drift event per change."""
    if snap is None:
        return 0
    old = (site_row(conn, srv["id"], site) or {}).get("headers") or {}
    n = 0
    if old:
        for sev, text in header_drift(old, snap):
            hostaudit.add_event(conn, "exposure", "exposure_header_drift", sev, f"{site}: {text}",
                                "seen by the nightly exposure check on the home page", f"{PAGE}/site/{site}",
                                db_now(), area, srv["id"])
            n += 1
    save_site(conn, srv["id"], site, headers=json.dumps(snap, sort_keys=True))
    return n


def port_targets(conn, settings, srv, site_ips) -> tuple[list[str], list[dict]]:
    """(addresses, targets) of the inside-vs-outside port check (sentinel/exposure_ports.py)."""
    from .insights import snapshot
    meta = snapshot(conn, srv["id"]).meta or {}
    addr = (srv["address"] if "address" in srv.keys() else "") or ""
    addrs = exposure_ports.addresses(addr, meta.get("addresses") or [], site_ips)
    return addrs, exposure_ports.targets(meta, hostaudit.load(settings, srv), addrs) if addrs else []


def c2_checked(conn, tls):
    """tls_info that also marks a certificate on the abuse.ch SSL Blacklist (t["c2"] = the listing reason)."""
    from . import intel
    listed = intel.hashes(conn, intel.SSLBL.feed)

    def check(site, ip, wait=None):
        t = tls(site, ip, wait=wait)
        if t.get("sha1") in listed:
            t["c2"] = listed[t["sha1"]] or "listed"
        return t
    return check


def _cdn_test(conn):
    """ip -> True when the address is a CDN edge (asked once per address)."""
    edge: dict[str, bool] = {}

    def cdn(addr: str) -> bool:
        if addr not in edge:
            edge[addr] = intel.cdn(conn, addr) is not None
        return edge[addr]
    return cdn


def run_server(conn, settings, srv, trigger: str = "night", by_user: str | None = None, *, transport=None,
               resolver=None, tls=None, opener=None, wait=None, dns=None, certs=None, rand=None,
               job: int | None = None) -> dict:
    """Check every site of srv and its addresses; store the run and the findings. The seams (transport,
    resolver, tls, opener, wait, dns, certs) are for the tests: none of them touches the network there."""
    resolver, base_wait = resolver or resolve, wait or LIMITER.wait
    dns, certs = dns or storefront.dns_status, certs or default_cert_names
    tls = c2_checked(conn, tls or tls_info)
    cdn = _cdn_test(conn)
    counter = {"n": 0}

    def counted():
        counter["n"] += 1
        if conn.in_transaction:       # never hold the write lock while waiting on the network (one run takes minutes)
            conn.commit()
        base_wait()

    rid = conn.execute("INSERT INTO exposure_runs(server_id, started_at, trigger, by_user) VALUES(?, ?, ?, ?)",
                       (srv["id"], db_now(), trigger, by_user)).lastrowid
    conn.commit()
    names = sites(conn, srv)
    areas = hostaudit.vhost_scope(conn, srv["id"])
    allowed = storefront.allowed_hosts(srv, names)
    found: list[dict] = []
    checked: set[str] = set()
    keep: set[str] = set()
    skipped: dict[str, str] = {}
    site_ips: list[str] = []
    with make_client(transport) as client:
        for nth, site in enumerate(names):
            jobs.safe(jobs.advance, conn, job, done=nth)        # next6-06: one unit per site
            ips = resolver(site)
            if not ips:
                skipped[site] = "does not resolve"
                continue
            bad = [i for i in ips if not public_ip(i)]
            if bad:
                skipped[site] = f"resolves to a non-public address ({bad[0]}): not checked"
                continue
            site_ips += [i for i in ips if i not in site_ips]
            info: dict = {}
            try:
                got, err = check_site(site, ips, client, tls=tls, wait=counted, info=info, cdn=cdn)
                if not err:
                    sf, kept = storefront_check(conn, srv, site, info, client, counted, allowed, dns)
                    got += sf
                    if kept:
                        keep.add(site)
                    headers_check(conn, srv, site, info.get("headers"), areas.get(site, "server"))
                    soft404_probe(conn, srv, site, info.get("scheme") or "https", client, counted, rand)
            except Exception as e:  # noqa: BLE001 - one site never stops the run
                got, err = [], type(e).__name__
            if err:
                skipped[site] = err
                continue
            checked.add(site)
            found += [{**f, "site": site} for f in got]
            conn.commit()
        jobs.safe(jobs.advance, conn, job, done=len(names), step="checking the open ports")
        addrs, tgts = port_targets(conn, settings, srv, site_ips)
        rows: list[dict] = []
        if addrs:
            primary = addrs[0]
            rows, pf = exposure_ports.check(tgts, servers.expected_ports(settings, srv), PORTS, opener or port_open,
                                            lambda u: fetch(client, u, counted, follow=False), counted, db_now)
            for a in addrs:
                f = cert_finding(a, certs(a, counted), names)
                if f:
                    pf.append(f)
            found += [{**f, "site": primary} for f in pf]
            checked.add(primary)
        else:
            addr = (srv["address"] if "address" in srv.keys() else "") or ""
            if addr:
                skipped[addr] = "private address: ports not checked from outside"
    # sites Sentinel no longer knows: their open findings are resolved too
    gone = {r[0] for r in conn.execute("SELECT DISTINCT site FROM exposure_findings WHERE server_id = ?"
                                       " AND resolved_at IS NULL", (srv["id"],))} - set(names) - set(addrs)
    res = sync(conn, srv, found, checked | gone, areas, keep)
    note = "; ".join(f"{k}: {v}" for k, v in list(skipped.items())[:10])
    n_sites = len(checked - set(addrs))
    conn.execute("UPDATE exposure_runs SET finished_at = ?, sites = ?, requests = ?, findings = ?, error = ?, ports = ?"
                 " WHERE id = ?", (db_now(), n_sites, counter["n"], len(found), note[:1000] or None,
                                   json.dumps(rows) if addrs else None, rid))
    conn.commit()
    return {"run": rid, "sites": len(names), "checked": n_sites, "findings": len(found), "requests": counter["n"],
            "skipped": skipped, "ports": rows, **res}


# ---------------------------------------------------------------- "Re-check this finding now"

def recheck(conn, settings, srv, fid: int, username: str, *, now: dt.datetime | None = None, transport=None,
            resolver=None, tls=None, opener=None, wait=None, dns=None, certs=None) -> tuple[str, str]:
    """Check the one target of a finding again, now. (result, message): result fixed | open | unreachable, or
    '' with the reason it was refused (rate limit, a full run going). A fixed finding is resolved at once."""
    f = get(conn, srv["id"], fid)
    if f is None:
        return "", "No such finding."
    if f["resolved_at"]:
        return "", "This finding is already closed."
    if f["check_key"].startswith("cf-"):            # Cloudflare plan
        return "", "Cloudflare findings are checked again by the next Cloudflare round (daily), or with Read zones again."
    if running():
        return "", "The full exposure check is running now; it re-checks this finding too."
    now = now or dt.datetime.now(dt.timezone.utc)
    if f.get("rechecked_at"):
        ago = (now - dt.datetime.fromisoformat(f["rechecked_at"])).total_seconds()
        if ago < RECHECK_EVERY:
            return "", f"Re-checked {int(ago)} s ago; try again in {int(RECHECK_EVERY - ago) + 1} s."
    stamp = now.isoformat(timespec="seconds")
    conn.execute("UPDATE exposure_findings SET rechecked_at = ? WHERE id = ?", (stamp, fid))
    conn.commit()
    resolver, wait = resolver or resolve, wait or LIMITER.wait
    key, site = f["check_key"], f["site"]
    got: list[dict] | None = None
    with make_client(transport) as client:
        if key.startswith(("port:", "default-cert:")):
            names = sites(conn, srv)
            site_ips = [i for n in names[:MAX_TLS_ADDRS] for i in resolver(n) if public_ip(i)]
            addrs, tgts = port_targets(conn, settings, srv, site_ips)
            if key.startswith("port:"):
                port = int(key.split(":", 1)[1])
                tgts = [t for t in tgts if t["port"] == port]
                _, got = exposure_ports.check(tgts, servers.expected_ports(settings, srv), PORTS,
                                              opener or port_open, lambda u: fetch(client, u, wait, follow=False),
                                              wait, db_now)
            else:
                a = key.split(":", 1)[1]
                got = [x for x in [cert_finding(a, (certs or default_cert_names)(a, wait), names)] if x] \
                    if a in addrs else []
        elif key in CHECK_BY_KEY:                  # a path: that one URL again
            c = CHECK_BY_KEY[key]
            u = str(f["ev"].get("url") or "")
            if not u or httpx.URL(u).host != site:
                u = f"https://{site}{c.path}"
            ips = [i for i in resolver(site) if public_ip(i)]
            res = fetch(client, u, wait) if ips else {"status": None}
            if res["status"] is not None:
                fp = c.match(res["body"], res["headers"]) if res["status"] in (200, 206) and res["body"] else None
                got = [{"check_key": key, "severity": c.severity, "title": c.title, "detail": fp,
                        "evidence": _evidence(res, fp)}] if fp else []
        else:
            ips = [i for i in resolver(site) if public_ip(i)]
            if ips:
                info: dict = {}
                got, err = check_site(site, ips, client, tls=tls, wait=wait, info=info, paths=(),
                                      cdn=_cdn_test(conn))
                if err:
                    got = None
                elif key.startswith(STOREFRONT_KEYS):
                    sf, kept = storefront_check(conn, srv, site, info, client, wait,
                                                storefront.allowed_hosts(srv, sites(conn, srv)),
                                                dns or storefront.dns_status, store=False)
                    got = None if kept else got + sf
    if got is None:
        result = "unreachable"
    else:
        hit = next((g for g in got if g["check_key"] == key), None)
        result = "open" if hit else "fixed"
        if hit:
            conn.execute("UPDATE exposure_findings SET severity = ?, title = ?, detail = ?, evidence = ?, last_seen = ?"
                         " WHERE id = ?", (hit["severity"], hit["title"], hit["detail"],
                                           json.dumps(hit["evidence"], sort_keys=True), db_now(), fid))
        else:
            conn.execute("UPDATE exposure_findings SET resolved_at = ? WHERE id = ?", (db_now(), fid))
            area = hostaudit.vhost_scope(conn, srv["id"]).get(site, "server")
            hostaudit.add_event(conn, "exposure", "exposure_resolved", "low", f"{site}: fixed — {f['title']}",
                                f"verified by a re-check requested by {username}", f"{PAGE}/{fid}", db_now(),
                                area, srv["id"])
    conn.execute("UPDATE exposure_findings SET recheck_result = ? WHERE id = ?", (result, fid))
    conn.commit()
    return result, {"fixed": "Verified fixed: the finding is closed.", "open": "Still open: the check found it again.",
                    "unreachable": "The target did not answer; the finding stays open."}[result]


# ---------------------------------------------------------------- scheduling: a daemon thread, one run at a time

_run_lock = threading.Lock()


def running() -> bool:
    return _run_lock.locked()


def run_all(settings, server_ids: list[int] | None = None, trigger: str = "night", by_user: str | None = None,
            **seams) -> list[dict]:
    """Every enabled server with the switch on (or only server_ids). [] when a run is already going."""
    if not _run_lock.acquire(blocking=False):
        return []
    out = []
    try:
        conn = connect(settings.db_path)
        try:
            for srv in servers.enabled(conn):
                if (server_ids is not None and srv["id"] not in server_ids) or not srv["exposure_enabled"]:
                    continue
                job = None
                try:
                    job = jobs.safe(jobs.start, conn, "exposure", srv["id"], total=len(sites(conn, srv)) + 1,
                                    by_user=by_user or "", step="checking the sites")
                    res = run_server(conn, settings, srv, trigger, by_user, job=job, **seams)
                    out.append({"server": srv["slug"], **res})
                    jobs.safe(jobs.finish, conn, job, True, f"{res['checked']} of {res['sites']} sites checked.")
                except Exception as e:  # noqa: BLE001
                    conn.rollback()
                    log.warning("exposure check of %s failed: %s", srv["slug"], e)
                    jobs.safe(jobs.finish, conn, job, False, "The check stopped with an error.")
        finally:
            conn.close()
    finally:
        _run_lock.release()
    return out


def due(conn, now: dt.datetime | None = None) -> bool:
    now = now or dt.datetime.now(dt.timezone.utc)
    return now.hour >= NIGHT_HOUR and kv_get(conn, "exposure_night") != now.date().isoformat()


def start_if_due(settings, now: dt.datetime | None = None, spawn=None) -> bool:
    """Called by the watcher's loop each round: starts the nightly run in its own thread once a day, so the
    watcher's minute rounds never wait for it."""
    now = now or dt.datetime.now(dt.timezone.utc)
    conn = connect(settings.db_path)
    try:
        if not due(conn, now) or running():
            return False
        kv_set(conn, "exposure_night", now.date().isoformat())
        conn.commit()
    finally:
        conn.close()
    (spawn or _spawn)(settings, None, "night", None)
    return True


def _spawn(settings, ids, trigger, by_user) -> None:
    threading.Thread(target=run_all, args=(settings, ids, trigger, by_user), name="sentinel-exposure",
                     daemon=True).start()


def run_now(settings, conn, srv, username: str, spawn=None, now: dt.datetime | None = None) -> str:
    """'' when started, else why not (switched off, already running, rate limit)."""
    if not srv["exposure_enabled"]:
        return "The exposure check is off for this server (Server settings > What we collect)."
    if running():
        return "An exposure check is running now; try again in a few minutes."
    now = now or dt.datetime.now(dt.timezone.utc)
    last = conn.execute("SELECT MAX(started_at) FROM exposure_runs WHERE server_id = ? AND trigger = 'manual'",
                        (srv["id"],)).fetchone()[0]
    if last:
        ago = (now - dt.datetime.fromisoformat(last)).total_seconds()
        if ago < MANUAL_EVERY:
            return (f"Run now is allowed once every {MANUAL_EVERY // 60} minutes; try again in "
                    f"{int((MANUAL_EVERY - ago) // 60) + 1} minutes.")
    # the run row is written by the thread; this one marks the request at once (a double click is refused)
    conn.execute("INSERT INTO exposure_runs(server_id, started_at, finished_at, trigger, by_user, error)"
                 " VALUES(?, ?, ?, 'manual', ?, 'requested')", (srv["id"], now.isoformat(timespec="seconds"),
                                                               now.isoformat(timespec="seconds"), username))
    conn.commit()
    (spawn or _spawn)(settings, [srv["id"]], "manual", username)
    return ""


# ---------------------------------------------------------------- reading

def _order(r: dict):
    return (SEVERITIES.index(r["severity"]) if r["severity"] in SEVERITIES else 9, r["site"], r["check_key"])


def open_findings(conn, sid: int, site_list: set[str] | None = None) -> list[dict]:
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM exposure_findings WHERE server_id = ? AND resolved_at IS NULL", (sid,))]
    if site_list is not None:
        rows = [r for r in rows if r["site"] in site_list]
    return sorted(rows, key=_order)


def resolved_recent(conn, sid: int, limit: int = 20, site_list: set[str] | None = None) -> list[dict]:
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM exposure_findings WHERE server_id = ? AND resolved_at IS NOT NULL"
        " ORDER BY resolved_at DESC LIMIT 200", (sid,))]
    return [r for r in rows if site_list is None or r["site"] in site_list][:limit]


def get(conn, sid: int, fid: int) -> dict | None:
    r = conn.execute("SELECT * FROM exposure_findings WHERE server_id = ? AND id = ?", (sid, fid)).fetchone()
    if r is None:
        return None
    d = dict(r)
    try:
        d["ev"] = json.loads(d["evidence"] or "{}")
    except ValueError:
        d["ev"] = {}
    return d


def last_run(conn, sid: int) -> dict | None:
    r = conn.execute("SELECT * FROM exposure_runs WHERE server_id = ? AND (error IS NULL OR error != 'requested')"
                     " ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
    return dict(r) if r else None


def counts(rows: list[dict]) -> dict:
    return {s: sum(1 for r in rows if r["severity"] == s) for s in SEVERITIES}


def inbox_items(conn, visible: list, scopes: dict) -> list[dict]:
    """Open critical and high findings, one item per server, for users who see its host part (bell and Today)."""
    out = []
    for s in visible:
        if not scopes[s["id"]].host:
            continue
        rows = [r for r in open_findings(conn, s["id"]) if r["severity"] in ("critical", "high")]
        if not rows:
            continue
        name = s["name"] or s["slug"]
        one = len(rows) == 1
        out.append({"key": f"exposure:{s['id']}:" + inbox.short_hash(*sorted(r["id"] for r in rows)), "rank": 0,
                    "tone": "red", "icon": "globe", "why": "open to the internet", "why_c": "c-p1",
                    "title": f"{rows[0]['site']}: {rows[0]['title']}" if one
                    else f"{len(rows)} files or ports open to the internet on {name}",
                    "bits": [name] + sorted({r["site"] for r in rows})[:3], "act": "Look",
                    "url": nav.server_path(s["slug"], f"{PAGE}/{rows[0]['id']}" if one else PAGE)})
    return out


def last_ports(conn, sid: int) -> list[dict]:
    """The inside-vs-outside port rows of the last run that checked ports: {port, addr, inside, reachable}."""
    r = conn.execute("SELECT ports FROM exposure_runs WHERE server_id = ? AND ports IS NOT NULL ORDER BY id DESC"
                     " LIMIT 1", (sid,)).fetchone()
    try:
        return json.loads(r["ports"]) if r else []
    except ValueError:
        return []


def accept_host(conn, srv, site: str, kind: str, host: str, username: str) -> bool:
    """Accept a storefront host for one site: its "new host" and "look-alike" findings close (a Magecart or
    NXDOMAIN finding stays: accepting does not make those safe). False when the host was never seen there."""
    if kind not in storefront.KIND_LABEL or not storefront.accept(conn, srv["id"], site, kind, host, username):
        return False
    area = hostaudit.vhost_scope(conn, srv["id"]).get(site, "server")
    for key in (f"{kind}-new:{host}", f"{kind}-lookalike:{host}"):
        r = conn.execute("SELECT * FROM exposure_findings WHERE server_id = ? AND site = ? AND check_key = ?"
                         " AND resolved_at IS NULL", (srv["id"], site, key)).fetchone()
        if r:
            conn.execute("UPDATE exposure_findings SET resolved_at = ? WHERE id = ?", (db_now(), r["id"]))
            hostaudit.add_event(conn, "exposure", "exposure_resolved", "low", f"{site}: accepted — {r['title']}",
                                f"{host} accepted by {username}", f"{PAGE}/{r['id']}", db_now(), area, srv["id"])
    conn.commit()
    return True
