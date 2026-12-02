"""Background noise of the probe's indicators, recognised by Sentinel when it ingests (audit 2026-12-02).

The probe's rules are changed only by signed releases; until a probe carries the fix, Sentinel drops here the
findings that are known false positives, each for one narrow, named reason:

- php-in-image: `<?=` met by chance in the bytes of a jpg/png/webp (1 in ~16 M three-byte windows: a shop's
  media has thousands). Kept when the image holds `<?php` or `<?=` followed by something that reads as PHP.
- long-base64: a run in a raster image (binary, not text), or the payload of a `data:image/...;base64,` URI (an
  SVG icon embedding a PNG, a template with an inline icon).
- shell-dot-dir: the skeleton dotfile lines of Debian/Ubuntu and of the usual installers (~/.local/bin, bun,
  cargo, deno, ...) and the `for rc in ~/.bashrc.d/*` loop of RHEL/cPanel. Only in dotfiles, never in a crontab.
- process-one-liner: an interpreter that runs a script file (`python3 /usr/bin/supervisord -c conf`): the `-c`
  belongs to the script.
- process-deleted-library: a Java VM that maps the JNI libraries it unpacked in /tmp and deleted (netty,
  zstd-jni: OpenSearch, Elasticsearch, a CI runner).
- network-unexpected-listener: a standard hosting service on its own port under its own user (cPanel/WHM, exim,
  dovecot, pure-ftpd, named, rpcbind, MySQL, RabbitMQ, Zabbix/Nagios/Munin agents), and a port docker publishes
  (docker-proxy). The rule looks for a backdoor listening; these are the panel's services (their exposure is the
  Exposure page's subject, not a compromise).

reason(f) says why a finding is noise (None when it is not). A filtered finding is never stored as open: an open
row of it is closed with ack_by "noise: <reason>", so it stays in the history of the page.
"""
from __future__ import annotations

import re

NOISE_BY = "noise"

RASTER = (".jpg", ".jpeg", ".png", ".gif", ".ico", ".webp", ".bmp", ".avif", ".tif", ".tiff")

RE_PHP_TAG = re.compile(r"<\?php\b", re.I)
RE_SHORT_ECHO = re.compile(r"<\?=(.{0,40})", re.S)
# what `<?=` is followed by in PHP: a variable, a backtick command, a call, a string, a constant expression
RE_PHP_START = re.compile(r"""(?:\$[A-Za-z_]|`|[A-Za-z_\\][\w\\]*\s*(?:\(|::|->|\?>|;)|['"][^'"]*['"]\s*(?:\.|;|\?>))""",
                          re.A)
RE_IDENT_ONLY = re.compile(r"[A-Za-z_\\][\w\\]*\s*", re.A)
PHP_HEAD = 12
RE_DATA_URI = re.compile(r"data:(?:image|font|application/(?:font|x-font))[\w/+.-]*;base64,\s*$", re.I)
RE_B64_RUN = re.compile(r"[A-Za-z0-9+/]{40,}")

# whole lines only: anything else on the line (a command, a second path) keeps the finding
_HOME = r"(?:\$HOME|\$\{HOME\}|~)"
_TOOL_BIN = (r"\.local/bin|\.bun/bin|\.cargo/bin|\.deno/bin|\.yarn/bin|\.volta/bin|\.npm-global/bin"
             r"|\.composer/vendor/bin|\.config/composer/vendor/bin|\.krew/bin|\.dotnet/tools|go/bin")
RE_DOTFILE_OK = [
    re.compile(rf'^\s*(?:export\s+)?PATH="?{_HOME}/(?:{_TOOL_BIN})/?:\$PATH"?\s*;?\s*$'),
    re.compile(rf'^\s*(?:export\s+)?PATH="?\$PATH:{_HOME}/(?:{_TOOL_BIN})/?"?\s*;?\s*$'),
    re.compile(rf'^\s*for\s+rc\s+in\s+{_HOME}/\.bashrc\.d/\*\s*;\s*do\s*$'),
    re.compile(rf'^\s*(?:\.|source)\s+"?{_HOME}/\.cargo/env"?\s*$'),
    # the distributions' skeletons: RHEL/cPanel .bashrc and Debian/Ubuntu .profile
    re.compile(rf'^\s*(?:export\s+)?PATH="?{_HOME}/\.local/bin:{_HOME}/bin:\$PATH"?\s*;?\s*$'),
    re.compile(rf'^\s*if\s+\[\s+-d\s+"?{_HOME}/(?:\.local/)?bin"?\s+\]\s*;\s*then\s*$'),
]

# port -> users a standard service runs under (root: the daemon binds as root, then drops privileges)
KNOWN_LISTENERS = {
    21: {"root"}, 25: {"root", "exim", "mail"}, 465: {"root", "exim", "mail"}, 587: {"root", "exim", "mail"},
    110: {"root", "dovecot"}, 995: {"root", "dovecot"}, 143: {"root", "dovecot"}, 993: {"root", "dovecot"},
    4190: {"root", "dovecot"}, 53: {"named", "bind", "root"}, 111: {"root", "rpc", "_rpc"},
    **{p: {"root", "cpanel"} for p in (2077, 2078, 2079, 2080, 2082, 2083, 2086, 2087, 2091, 2095, 2096)},
    3306: {"mysql"}, 33060: {"mysql"}, 4369: {"rabbitmq"}, 5672: {"rabbitmq"}, 25672: {"rabbitmq"},
    15672: {"rabbitmq"}, 10050: {"zabbix"}, 10055: {"zabbix"}, 5666: {"nagios", "nrpe"}, 4949: {"root", "munin"},
}
RE_LISTENER = re.compile(r"^port (\d+) on \S+, user ([\w.-]+)(?:, process (\S+))?")

RE_JNI_LIB = re.compile(r"^/tmp/(?:[\w.-]+/)?lib[\w.-]*?\d{6,}\.so$")
RE_DELETED_LIBS = re.compile(r"maps the deleted library (.+?)(?:; ATT&CK|$)")


def _ext(path: str) -> str:
    base = (path or "").rsplit("/", 1)[-1].lower()
    return base[base.rfind("."):] if "." in base else ""


def php_in_image(snippet: str) -> str | None:
    """None when the image shows PHP; else why its `<?=` is a chance byte sequence."""
    s = snippet or ""
    if RE_PHP_TAG.search(s):
        return None
    tails = [m.group(1) for m in RE_SHORT_ECHO.finditer(s)]
    if not tails:
        return None                      # the probe's snippet lost the match: keep it
    for tail in tails:
        code = tail.lstrip(" \t\r\n")
        head = re.split(r"\?>|;", code, maxsplit=1)[0][:PHP_HEAD]     # up to the end of the statement
        if not all(" " <= c <= "~" or c in "\t\r\n" for c in head):
            continue                     # PHP source is ASCII here; random bytes almost never give 12 in a row
        if not code or RE_PHP_START.match(code) or RE_IDENT_ONLY.fullmatch(code):
            return None                  # PHP code, or the snippet ends before it can be judged
    return "binary bytes of an image that happen to read <?="


def long_base64(path: str, snippet: str) -> str | None:
    if _ext(path) in RASTER:
        return "a run of base64-looking bytes inside a binary image"
    s = snippet or ""
    m = RE_B64_RUN.search(s)
    before = s[:m.start()] if m else s
    if RE_DATA_URI.search(before):
        return "an image or font embedded as a data: URI"
    return None


def dotfile_line(snippet: str) -> str | None:
    lines = [x for x in (snippet or "").splitlines() if x.strip()]
    if lines and all(any(r.match(x) for r in RE_DOTFILE_OK) for x in lines):
        return "a standard dotfile line (tool directory on PATH, ~/.bashrc.d loop)"
    return None


def one_liner(snippet: str) -> str | None:
    argv = (snippet or "").split()
    if len(argv) >= 2 and argv[1].startswith("/") and not argv[1].startswith("-"):
        return "the interpreter runs a script file; the flag belongs to the script"
    return None


def deleted_library(path: str, detail: str) -> str | None:
    if not (path or "").startswith("process:") or not path.rstrip("/").endswith("/java"):
        return None
    m = RE_DELETED_LIBS.search(detail or "")
    if not m:
        return None
    libs = [x.strip() for x in m.group(1).split(",") if x.strip()]
    if libs and all(RE_JNI_LIB.match(x) for x in libs):
        return "a Java VM mapping the JNI libraries it unpacked in /tmp"
    return None


def listener(detail: str) -> str | None:
    m = RE_LISTENER.match(detail or "")
    if not m:
        return None
    port, user, proc = int(m.group(1)), m.group(2), m.group(3) or ""
    if proc == "docker-proxy" and user == "root":
        return "a port docker publishes for a container (docker-proxy)"
    if user in KNOWN_LISTENERS.get(port, ()):
        return "a standard hosting service on its usual port and user"
    return None


def reason(f) -> str | None:
    """Why the finding (an ingested dict or an indicators row) is known noise, else None."""
    rule, area = f["rule"], f["area"]
    path, snippet, detail = f["path"] or "", f["snippet"] or "", f["detail"] or ""
    if rule == "php-in-image" and _ext(path) in RASTER:
        return php_in_image(snippet)
    if rule == "long-base64":
        return long_base64(path, snippet)
    if rule == "shell-dot-dir" and area == "persistence":
        return dotfile_line(snippet)
    if rule == "process-one-liner":
        return one_liner(snippet)
    if rule == "process-deleted-library":
        return deleted_library(path, detail)
    if rule == "network-unexpected-listener":
        return listener(detail)
    return None


def label(why: str) -> str:
    return f"{NOISE_BY}: {why}"[:200]
