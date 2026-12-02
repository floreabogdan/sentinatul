"""Indicators of compromise, read-only (probe 1.4). A section of the built probe: probe/build.py copies the part between
the markers into sentinel-probe.py, after the shared collector section and before the probe body, so the helpers
used here (open_regular, open_dir, safe_read, note, CMD_ENV, utc_now, key_fingerprint, split_key_line, BASE) exist
when these functions run.

Everything here may run as root over files that site users and containers control: files are opened only with
open_regular (never a FIFO, device or tty, never through a symlink), directories with O_NOFOLLOW, every regex has
bounded repetition only, and every walk has a time, file and finding budget. Nothing here writes outside the probe's
own state directory, runs project code or sends a secret: snippets go through redact(), critical files (env.php)
are hashed only."""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import itertools
import json
import os
import pwd
import re
import select
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time

# >>> indicators
# ---------------------------------------------------------------- indicators (probe 1.4)

IND_AREAS = ("crontab", "persistence", "system", "processes", "network", "webroot", "tmp", "logins", "magento_db",
             "javascript", "integrity")
IND_SCHEMA = 1
IND_DEADLINE = 120.0                 # seconds for all areas together
IND_MAX_FILES = 20000                # files hashed per run
# version of the content rules of the web and .js walks: the hits remembered in files.json / jsfiles.json were
# found by the rules of the probe that wrote them, so a memory written under another version reads its files again
# (within the run budget, over as many runs as it takes). Bump it with every change of scan_text or scan_js.
SCAN_RULES = 4
# the last SCAN_RULES that added a rule (not only fixed one): a memory older than it reads again every PHP file
# outside vendor/, not only the files with hits, so a file that matched nothing before is checked by the new rule
SCAN_RULES_ALL = 4
RESCAN = -1                          # files.json: an entry to read again with this probe's rules (kept until read)
IND_MAX_FINDINGS = 500               # findings per run, the rest only counted
IND_MAX_CRIT = 2000                  # critical hashes per run
IND_MAX_HASHES = 5000                # 1.8: hashes of new or changed web files per run
IND_CRIT_WEB = 1000                  # of them kept for the web roots' critical files
IND_SCAN_BYTES = 512 << 10           # read per file for the pattern scan
IND_JSON_MAX = 1 << 20               # indicators.json in the bundle
IND_STATE_MAX = 64 << 20             # one state file
IND_HASH_FULL = 32 << 20             # bigger files: sha256 of the first 1 MB + the size
PARTIAL = "partial: budget reached, continues next run"
SEVERITIES = ("high", "medium", "low")
IND_ETC = "/etc"                     # tests point it at a fake tree
# statuses an area reports: the capability statuses plus "off" (switched off in Sentinel)
IND_STATUSES = ("ok", "empty", "denied", "missing-tool", "error", "needs-root", "off")


class Budget:
    """Wall time, files hashed and findings kept for one run. spent(kind) is True once the time is over, or once
    the counter `kind` ("files" or "findings") is used up; use(kind) takes one."""

    def __init__(self, deadline: float = IND_DEADLINE, files: int = IND_MAX_FILES,
                 findings: int = IND_MAX_FINDINGS, clock=time.monotonic):
        self.clock = clock
        self.end = clock() + deadline
        self.left = {"files": files, "findings": findings}
        self.hit = False

    def spent(self, kind: str = "time") -> bool:
        if self.clock() >= self.end or (kind in self.left and self.left[kind] <= 0):
            self.hit = self.hit or kind != "findings"
            return True
        return False

    def use(self, kind: str) -> None:
        self.left[kind] -= 1

    def remaining(self) -> float:
        """Seconds of wall time left (never below 0)."""
        return max(0.0, self.end - self.clock())


def area_result(status: str, reason: str = "", scope: str = "all", parts=()) -> dict:
    """One area's entry in indicators.json: status (IND_STATUSES), reason, scope ("all" or "own-user") and the
    parts this privilege level cannot see, [{"name", "status"}]."""
    return {"status": status if status in IND_STATUSES else "error", "reason": str(reason)[:200],
            "scope": scope if scope in ("all", "own-user") else "all",
            "parts": [{"name": str(n)[:80], "status": s if s in IND_STATUSES else "error"} for n, s in parts]}


def finding_key(area: str, path: str, rule: str, sha256: str) -> str:
    """Stable id of a finding: the same file with other content is a new finding."""
    return hashlib.sha256(f"{area}|{path}|{rule}|{sha256}".encode("utf-8", "replace")).hexdigest()[:32]


# ---- secrets never leave the server: every snippet and detail goes through redact()

RE_REDACT = (
    re.compile(r"(?i)(\bbearer\s{1,5})[A-Za-z0-9._~+/=-]{1,500}"),       # first: "Authorization:" would eat "Bearer"
    re.compile(r"(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|auth|key|salt|crypt|private|credential)"
               r"\w{0,30}[\"']?\s{0,5}(?:=>|[=:])\s{0,5}[\"']?)"
               r"[^\s\"',;&]{1,200}"),
    re.compile(r"(?i)(\s-p)[^\s-][^\s]{0,200}"),                     # mysql -pSECRET
    re.compile(r"(?i)(\b[a-z][a-z0-9+.-]{0,20}://[^\s/:@]{1,100}:)[^\s/@]{1,200}(@)"),   # user:pass@host
    re.compile(r"(?i)(--password[= ])[^\s]{1,200}"),
)
PEM_BEGIN = "PRIVATE KEY-----"
PEM_END = "-----END"
REDACT_LINE = 4096                     # a snippet is cut from one line, at most this long around the match


def redact(text: str) -> str:
    if PEM_BEGIN in text:
        return "*** (private key)"
    for rx in RE_REDACT:
        text = rx.sub(lambda m: m.group(1) + "***" + (m.group(2) if m.lastindex and m.lastindex > 1 else ""), text)
    return text


def redact_lines(text: str) -> str:
    """Every line through redact(), and every line of a PEM private key block (BEGIN to END) replaced: for
    samples, where a whole file leaves the server."""
    out, in_key = [], False
    for line in text.splitlines(keepends=True):
        end = line[len(line.rstrip("\r\n")):]
        if PEM_BEGIN in line and PEM_END not in line:
            in_key = True
            out.append("*** (private key)" + end)
            continue
        if in_key:
            if PEM_END in line:
                in_key = False
            out.append("***" + end)
            continue
        out.append(redact(line[:len(line) - len(end)]) + end)
    return "".join(out)


def _in_pem(text: str, offset: int) -> bool:
    before = text[max(0, offset - 8192):offset]
    b = before.rfind(PEM_BEGIN)
    return b >= 0 and before.find(PEM_END, b + len(PEM_BEGIN)) < 0


def snippet(text: str, offset: int, width: int = 200) -> str:
    """At most `width` characters of the line around `offset`, control characters as "?", secrets redacted. The
    whole line is redacted before it is cut, so a cut can never split a secret from the word that marks it."""
    if _in_pem(text, offset):
        return "*** (private key)"
    lo = max(0, offset - REDACT_LINE)
    ls = text.rfind("\n", lo, offset) + 1 or lo
    le = text.find("\n", offset, offset + REDACT_LINE)
    if le < 0:
        le = min(len(text), offset + REDACT_LINE)
    line = redact(text[ls:le])
    start = max(0, min(offset - ls, len(line)) - width // 4)
    part = line[start:start + width]
    return "".join("?" if (ord(ch) < 32 or 127 <= ord(ch) < 160) else ch for ch in part)


# ---- rules: our own patterns after Sansec's public research (docs/ideas/research/sansec-shield-rules.md),
# changed only by signed releases. Bounded repetition only: no rule can backtrack quadratically.

_W = r"\s{0,20}"
RULES = (
    ("eval-decode", "high", re.compile(
        r"\b(?:eval|assert)" + _W + r"\(" + _W + r"(?:@" + _W + r")?"
        r"(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode)" + _W + r"\(",
        re.I)),
    ("decode-chain", "high", re.compile(
        r"\b(?:gzinflate|gzuncompress|gzdecode)" + _W + r"\(" + _W + r"(?:base64_decode|str_rot13)" + _W + r"\(",
        re.I)),
    ("assert-request", "high", re.compile(r"\bassert" + _W + r"\(" + _W + r"\$_", re.I)),
    # 2.0.4 (meridian demo): eval of a request value or header, the one-line webshell
    # @eval($_SERVER["HTTP_E"]);@eval($_REQUEST["E"]); also through one wrapping call (stripslashes, trim ...)
    ("eval-request", "high", re.compile(
        r"\beval" + _W + r"\(" + _W + r"(?:@" + _W + r")?(?:\w{1,20}" + _W + r"\(" + _W + r")?"
        r"\$_(?:POST|GET|REQUEST|COOKIE|SERVER|FILES)\b", re.I)),
    # an upload stored under the name the client sent: move_uploaded_file($_FILES["f"]["tmp_name"],
    # $_FILES["f"]["name"]) writes any file, .php included, next to the script
    ("upload-client-name", "high", re.compile(
        r"\bmove_uploaded_file" + _W + r"\(" + _W + r"\$_FILES" + _W + r"\[[^\]\n]{1,40}\]" + _W +
        r"\[" + _W + r"[\"']tmp_name[\"']" + _W + r"\]" + _W + r"," + _W + r"\$_FILES" + _W +
        r"\[[^\]\n]{1,40}\]" + _W + r"\[" + _W + r"[\"']name[\"']" + _W + r"\]" + _W + r"\)", re.I)),
    ("request-var-call", "high", re.compile(
        r"\$_(?:POST|GET|REQUEST|COOKIE|SERVER|FILES)" + _W + r"\[[^\]\n]{0,100}\]" + _W + r"\(")),
    ("exec-request", "high", re.compile(
        r"\b(?:shell_exec|passthru|system|exec|popen|proc_open|pcntl_exec)" + _W + r"\(" + _W +
        r"(?:@" + _W + r")?\$_(?:POST|GET|REQUEST|COOKIE|SERVER)", re.I)),
    ("preg-replace-e", "high", re.compile(
        r"\bpreg_replace" + _W + r"\(" + _W + r"([\"'])([^\w\s\\])[^\n]{0,300}?\2[a-zA-Z]{0,8}e[a-zA-Z]{0,8}\1",
        re.I)),
    ("create-function", "high", re.compile(r"\bcreate_function" + _W + r"\(", re.I)),
    ("str-rot13", "medium", re.compile(r"\bstr_rot13" + _W + r"\(", re.I)),
    ("backdoored-license", "high", re.compile(r"\badminLoadLicense\b")),
    ("gsocket", "high", re.compile(r"defunct-kernel|\bgs-netcat\b|\bGSOCKET_ARGS\b")),
    # probe 1.8: a superglobal reached through $GLOBALS (hides $_POST from simple searches)
    ("globals-superglobal", "medium", re.compile(
        r"\$GLOBALS" + _W + r"\[" + _W + r"[\"']_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)[\"']")),
    # code pushed off screen: a statement end, then 200+ blanks, then more code on the same line
    ("whitespace-padding", "medium", re.compile(r"[;)}][ \t]{200,}[^\s]")),
)
# probe 1.8: a double-quoted string made of \xHH / \ooo escapes that decodes to a superglobal or to a function
# that runs or decodes code ("\x73\x79\x73\x74\x65\x6d" is "system"). Single quotes do not decode escapes in PHP.
# An octal escape takes every octal digit after it (as PHP does): "\146\151" must split one way only. With
# \\[0-7]{1,3} alone a long escaped string not closed within 64 characters is split every possible way (3^n):
# one 78 KB PolyShell upload on meridian held the probe there until systemd killed it, every run (2026-12-02).
RE_ESC_STR = re.compile(r"\"((?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}|\\[0-7]{1,2}(?![0-7])|[A-Za-z0-9_]){3,64})\"")
RE_ESC_ONE = re.compile(r"\\x([0-9a-fA-F]{2})|\\([0-7]{1,3})")
ESC_SUPERGLOBALS = ("_GET", "_POST", "_REQUEST", "_COOKIE", "_SERVER", "_FILES", "GLOBALS")
ESC_FUNCS = ("system", "exec", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec", "assert",
             "create_function", "base64_decode", "gzinflate", "gzuncompress", "gzdecode", "str_rot13",
             "call_user_func", "call_user_func_array", "file_put_contents", "move_uploaded_file", "curl_exec",
             "file_get_contents", "fsockopen", "preg_replace", "hex2bin", "eval")
ESC_MAX = 2000                         # escaped strings looked at per file
# four or more different command functions in one file: a webshell's menu (PDO's ->exec( is a method, not counted)
RE_EXEC_CALL = re.compile(r"(?<![>:$\w])(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)" + _W + r"\(",
                          re.I)
EXEC_MANY = 4


def _escaped_hits(text: str) -> list[tuple[str, str, int]]:
    out, seen = [], set()
    for i, m in enumerate(RE_ESC_STR.finditer(text)):
        if i >= ESC_MAX or len(seen) == 2:
            break
        raw = m.group(1)
        if "\\" not in raw:
            continue
        word = RE_ESC_ONE.sub(lambda e: chr(int(e.group(1), 16)) if e.group(1) else chr(int(e.group(2), 8) & 0xFF),
                              raw)
        if word in ESC_SUPERGLOBALS and "escaped-superglobal" not in seen:
            seen.add("escaped-superglobal")
            out.append(("escaped-superglobal", "high", m.start()))
        elif word.lower() in ESC_FUNCS and "hex-function-name" not in seen:
            seen.add("hex-function-name")
            out.append(("hex-function-name", "high", m.start()))
    return out


EXEC_WORDS = ("system", "exec", "passthru", "popen", "proc_open")


def _many_exec(text: str) -> tuple[str, str, int] | None:
    # four different names touch at least two of these words (three of them share "exec"): a cheap pre-check,
    # since the case-blind search with its look-behind costs a few ms per file
    low = text.lower()
    if sum(w in low for w in EXEC_WORDS) < 2:
        return None
    names, first = set(), -1
    for i, m in enumerate(RE_EXEC_CALL.finditer(text)):
        if i >= ESC_MAX:
            break
        first = m.start() if first < 0 else first
        names.add(m.group(1).lower())
        if len(names) >= EXEC_MANY:
            return ("many-exec-functions", "high", first)
    return None


RULE_LONG_BASE64 = ("long-base64", "medium")
LONG_BASE64 = 2000
RE_B64_RUN = re.compile(r"[A-Za-z0-9+/]+={0,2}")       # greedy, consumes each run once: linear
RULE_PREPEND = ("auto-prepend", "high", re.compile(r"\bauto_(?:prepend|append)_file\b", re.I))
PREPEND_FILES = (".htaccess", ".user.ini", "php.ini")
IMAGE_EXT = (".jpg", ".jpeg", ".png", ".gif", ".ico", ".webp", ".bmp", ".svg")
RULE_PHP_IN_IMAGE = ("php-in-image", "high")
# `<?=` alone is three bytes that thousands of JPEG/PNG/WebP files hold by chance (audit 2026-12-02: 1634 false
# findings): it counts only when PHP follows it (a variable, a backtick, a call, a string).
RE_PHP_OPEN = re.compile(rb"<\?php\b|<\?=\s{0,5}(?:\$[A-Za-z_]|`|[A-Za-z_\\][A-Za-z0-9_\\]{0,60}\s{0,5}"
                         rb"(?:\(|::|->|;|\?>)|['\"][\x20-\x7e]{0,200}?['\"]\s{0,5}(?:\.|;|\?>))", re.I)
# a base64 run that is an embedded image or font (data:image/png;base64,... in an SVG or CSS), or any run in a
# raster image (binary bytes), is no payload
RASTER_EXT = (".jpg", ".jpeg", ".png", ".gif", ".ico", ".webp", ".bmp")
RE_DATA_URI = re.compile(r"data:(?:image|font|application/(?:x-)?font)[\w.+/-]*(?:;[\w=.-]+)*;base64,\s*$", re.I)
WEBSHELL_RULES = tuple(n for n, sev, _ in RULES if sev == "high") + (
    "auto-prepend", "php-in-image", "escaped-superglobal", "hex-function-name", "many-exec-functions")


SCAN_FILE_SECONDS = 10   # one file's pattern scan; past it the file is reported (scan-timeout) instead
RULE_SCAN_TIMEOUT = ("scan-timeout", "medium")


class _ScanTimeout(Exception):
    pass


def guarded(fn, *args, seconds: float | None = None, **kw):
    """fn(*args, **kw), or None once `seconds` of wall time are over: a file an attacker shaped to make a pattern
    backtrack must not hold the run until systemd kills it (the regex engine checks signals, so SIGALRM cuts it).
    Outside the main thread, or without setitimer, a plain call."""
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "setitimer"):
        return fn(*args, **kw)

    def expired(signum, frame):
        raise _ScanTimeout()
    old = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds or SCAN_FILE_SECONDS)
    try:
        return fn(*args, **kw)
    except _ScanTimeout:
        return None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def scan_text(text: str, name: str = "", stop=None) -> list[tuple[str, str, int]]:
    """[(rule, severity, offset)] of the rules matching `text` (first match of each rule). `name` is the file
    name: auto_prepend_file counts only in .htaccess/.user.ini/php.ini, PHP code only in an image file."""
    out = []
    for rule, sev, rx in RULES:
        if stop is not None and stop():   # the run's deadline is checked between rules, not only between files
            break
        m = rx.search(text)
        if m:
            out.append((rule, sev, m.start()))
    base = name.rsplit("/", 1)[-1].lower()
    for m in RE_B64_RUN.finditer(text) if not base.endswith(RASTER_EXT) else ():
        if m.end() - m.start() >= LONG_BASE64 and not RE_DATA_URI.search(text, max(0, m.start() - 80), m.start()):
            out.append((RULE_LONG_BASE64[0], RULE_LONG_BASE64[1], m.start()))
            break
    if stop is None or not stop():
        out += _escaped_hits(text)
        many = _many_exec(text)
        if many:
            out.append(many)
    if base in PREPEND_FILES:
        m = RULE_PREPEND[2].search(text)
        if m:
            out.append((RULE_PREPEND[0], RULE_PREPEND[1], m.start()))
    if base.endswith(IMAGE_EXT):
        m = RE_PHP_OPEN.search(text.encode("latin-1", "replace"))
        if m:
            out.append((RULE_PHP_IN_IMAGE[0], RULE_PHP_IN_IMAGE[1], m.start()))
    return out


# ---- JavaScript skimmer rules (probe 1.8): our own patterns, for .js files and for scripts kept in the Magento DB.
# Single rules, and pairs that are only high together (a card field read and a way to send it out).
JS_RULES = (
    ("js-encoded-checkout", "high", re.compile(
        r"\\x63\\x68\\x65\\x63\\x6b\\x6f\\x75\\x74|Y2hlY2tv|Q2hlY2tv|ZWNrb3V0|aGVja291"
        r"|99\s{0,3},\s{0,3}104\s{0,3},\s{0,3}101\s{0,3},\s{0,3}99\s{0,3},\s{0,3}107\s{0,3},\s{0,3}111"
        r"\s{0,3},\s{0,3}117\s{0,3},\s{0,3}116", re.I)),
    ("js-fromcharcode-long", "high", re.compile(
        r"fromCharCode\s{0,5}\(\s{0,5}(?:(?:0x[0-9a-fA-F]{1,4}|\d{1,6})\s{0,3},\s{0,3}){39}")),
    ("js-eval-decode", "high", re.compile(
        r"\b(?:eval|Function)\s{0,5}\(\s{0,5}(?:window\s{0,3}\.\s{0,3})?(?:atob|unescape|decodeURIComponent)"
        r"\s{0,5}\(")),
    ("js-devtools-check", "medium", re.compile(
        r"outerWidth\s{0,5}-\s{0,5}(?:window\s{0,3}\.\s{0,3})?innerWidth\s{0,5}>\s{0,5}\d")),
)
RE_JS_WS = re.compile(r"\bnew\s{1,5}WebSocket\s{0,5}\(")
RE_JS_ATOB = re.compile(r"\batob\s{0,5}\(")
RE_JS_CARD = re.compile(r"c(?:c[_-]?(?:number|cid|cvv|exp)|ard[_-]?number|vv2)|payment\[cc_|securitycode", re.I)
RE_JS_EXFIL = re.compile(r"\bsendBeacon\s{0,5}\(|\bnew\s{1,5}Image\s{0,5}\(\s{0,5}\)[^;\n]{0,300}?[;\n][^;\n]{0,200}?"
                         r"\.src\s{0,5}=|\.src\s{0,5}=[^;\n]{0,300}?\b(?:btoa|encodeURIComponent)\s{0,3}\(")
RE_JS_GATE = re.compile(r"(?:location|href|pathname|URL)[^;\n]{0,60}?(?:onepage|checkout|firecheckout|onestep)", re.I)
JS_PAIRS = (("js-websocket-atob", RE_JS_WS, RE_JS_ATOB), ("js-card-exfil", RE_JS_CARD, RE_JS_EXFIL),
            ("js-checkout-gate-exfil", RE_JS_GATE, RE_JS_EXFIL))
# both halves of a pair within 20 KB of each other (audit 2026-12-02): a skimmer is one small script, while a
# Magento JS bundle or uppy.min.js holds unrelated modules (validate-cc-number and an image preloader 850 KB apart)
JS_PAIR_SPAN = 20000
JS_PAIR_TRIES = 200


def scan_js(text: str, stop=None) -> list[tuple[str, str, int]]:
    """[(rule, severity, offset)] of the JS skimmer rules matching `text` (first match of each)."""
    out = []
    for rule, sev, rx in JS_RULES:
        if stop is not None and stop():
            return out
        m = rx.search(text)
        if m:
            out.append((rule, sev, m.start()))
    for rule, a, b in JS_PAIRS:          # the second half (exfiltration, atob) is rare and cheap: first
        for n, mb in enumerate(b.finditer(text)):
            if n >= JS_PAIR_TRIES:
                break
            m = a.search(text, max(0, mb.start() - JS_PAIR_SPAN), mb.end() + JS_PAIR_SPAN)
            if m:
                out.append((rule, "high", m.start()))
                break
    return out


# shell lines: crontab, unit ExecStart, dotfiles
SHELL_RULES = (
    ("shell-base64-decode", "high", re.compile(r"\bbase64\s{1,10}(?:-[a-zA-Z]{0,5}d\b|--decode\b)")),
    ("shell-download-exec", "high", re.compile(r"\b(?:curl|wget|fetch)\b[^|\n]{0,300}\|\s{0,10}(?:sudo\s{1,5})?"
                                               r"(?:ba|da|z|k)?sh\b")),
    ("shell-dev-tcp", "high", re.compile(r"/dev/(?:tcp|udp)/")),
    ("shell-netcat", "high", re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]{0,100}\s-[a-zA-Z]{0,5}[ec]\b|\bsocat\b")),
    ("shell-nohup-hidden", "high", re.compile(r"\bnohup\b[^\n]{0,200}/\.[A-Za-z0-9_]")),
    ("shell-tmp-path", "high", re.compile(r"(?:^|[\s\"'=:;|&(>])/(?:tmp|dev/shm|var/tmp)/")),
    ("shell-dot-dir", "high", re.compile(r"/\.[A-Za-z0-9_][^/\s]{0,100}/")),
    ("gsocket", "high", re.compile(r"defunct-kernel|\bgs-netcat\b|\bGSOCKET_ARGS\b")),
)
RULE_REBOOT = ("cron-reboot", "high", re.compile(r"^\s{0,10}@reboot\b"))
# whole dotfile lines of the distribution skeletons and the usual installers: a tool directory put on PATH, the
# ~/.bashrc.d loop of RHEL/cPanel (audit 2026-12-02). Anything else on the line keeps shell-dot-dir.
_HOME = r"(?:\$HOME|\$\{HOME\}|~)"
_TOOL_BIN = (r"\.local/bin|\.bun/bin|\.cargo/bin|\.deno/bin|\.yarn/bin|\.volta/bin|\.npm-global/bin"
             r"|\.composer/vendor/bin|\.config/composer/vendor/bin|\.krew/bin|\.dotnet/tools|go/bin")
RE_DOTFILE_OK = (
    re.compile(rf'^\s*(?:export\s+)?PATH="?{_HOME}/(?:{_TOOL_BIN})/?:\$PATH"?\s*;?\s*$'),
    re.compile(rf'^\s*(?:export\s+)?PATH="?\$PATH:{_HOME}/(?:{_TOOL_BIN})/?"?\s*;?\s*$'),
    re.compile(rf'^\s*for\s+rc\s+in\s+{_HOME}/\.bashrc\.d/\*\s*;\s*do\s*$'),
    re.compile(rf'^\s*(?:\.|source)\s+"?{_HOME}/\.cargo/env"?\s*$'),
    re.compile(rf'^\s*(?:export\s+)?PATH="?{_HOME}/\.local/bin:{_HOME}/bin:\$PATH"?\s*;?\s*$'),
    re.compile(rf'^\s*if\s+\[\s+-d\s+"?{_HOME}/(?:\.local/)?bin"?\s+\]\s*;\s*then\s*$'),
)
RE_JNI_LIB = re.compile(r"^/tmp/(?:[\w.-]+/)?lib[\w.-]*?\d{6,}\.so$")


def scan_shell(line: str, cron: bool = False) -> list[tuple[str, str, int]]:
    """Rules for one shell line. The probe's own install path is blanked first (~/.sentinel-probe is a dot-dir)."""
    line = line.replace(str(BASE), " " * len(str(BASE)))
    out = [(rule, sev, m.start()) for rule, sev, rx in SHELL_RULES for m in [rx.search(line)] if m]
    if not cron and any(r.match(line) for r in RE_DOTFILE_OK):
        out = [x for x in out if x[0] != "shell-dot-dir"]
    if cron:
        m = RULE_REBOOT[2].search(line)
        if m:
            out.append((RULE_REBOOT[0], RULE_REBOOT[1], m.start()))
    return out


# ---- small helpers

def ind_tool(name: str) -> str | None:
    """Absolute path of `name` in the fixed CMD_ENV PATH, never the caller's PATH (a crontab-set PATH or
    ~/.local/bin cannot slip in a fake mysql or last)."""
    for d in CMD_ENV["PATH"].split(":"):
        p = os.path.join(d, name)
        try:
            st = os.stat(p)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_mode & 0o111:
            return p
    return None


def ind_run(cmd: list[str], timeout: float = 30, limit: int = 4 << 20, stdin: bytes | None = None,
            env: dict | None = None) -> tuple[int, bytes, bytes]:
    """(exit code, stdout up to `limit` bytes, stderr up to 4 KB). The output is read as it comes; past `limit` or
    `timeout` the command is killed (exit 124). Runs with the fixed CMD_ENV (or `env`, built from it), no shell."""
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env or CMD_ENV, close_fds=True)
    except OSError:
        return 127, b"", b"not found"
    if stdin is not None:
        try:
            p.stdin.write(stdin)
            p.stdin.close()
        except OSError:
            pass
    out, err, code = [], [], None
    size, end = 0, time.monotonic() + timeout
    streams = [p.stdout, p.stderr]
    try:
        while streams:
            left = end - time.monotonic()
            if left <= 0:
                code = 124
                break
            ready, _, _ = select.select(streams, [], [], min(left, 1.0))
            for s in ready:
                b = os.read(s.fileno(), 1 << 16)
                if not b:
                    streams.remove(s)
                elif s is p.stdout:
                    size += len(b)
                    out.append(b)
                    if size > limit:
                        code = 124
                elif sum(map(len, err)) < 4096:
                    err.append(b)
            if code is not None:
                break
    finally:
        if code is not None or p.poll() is None and streams:
            p.kill()
        try:
            rc = p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            rc = 124
        for s in (p.stdout, p.stderr):
            s.close()
    return (code if code is not None else rc), b"".join(out)[:limit], b"".join(err)[:4096]


def sha256_fd(fd: int, size: int) -> str:
    """sha256 of an open file; past IND_HASH_FULL only of the first 1 MB, with the size mixed in."""
    h = hashlib.sha256()
    if size > IND_HASH_FULL:
        h.update(f"size:{size}:".encode())
        h.update(os.pread(fd, 1 << 20, 0))
        return h.hexdigest()
    os.lseek(fd, 0, os.SEEK_SET)
    while True:
        b = os.read(fd, 1 << 20)
        if not b:
            return h.hexdigest()
        h.update(b)


def read_head(path: str, limit: int, dir_fd: int | None = None) -> tuple[bytes, os.stat_result] | None:
    """(first `limit` bytes, fstat) of a regular file, never through a symlink at the last component; None when
    it is not a regular file or cannot be opened."""
    try:
        fd = open_regular(path, dir_fd)
    except OSError:
        return None
    if fd is None:
        return None
    try:
        return os.read(fd, limit), os.fstat(fd)
    except OSError:
        return None
    finally:
        os.close(fd)


class IndState:
    """JSON files in <state>/indicators/ (0700). A missing or broken file reads as {} (that run is a baseline)."""

    def __init__(self, state_dir):
        self.dir = os.path.join(str(state_dir), "indicators")

    def load(self, name: str) -> dict:
        try:
            fd = open_regular(os.path.join(self.dir, name))
        except OSError:
            return {}
        if fd is None:
            return {}
        try:
            if os.fstat(fd).st_size > IND_STATE_MAX:
                return {}
            data = json.loads(os.read(fd, IND_STATE_MAX + 1).decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}
        finally:
            os.close(fd)

    def load_checked(self, name: str) -> tuple:
        """(data, problem): a missing file is ({}, None); one that exists but cannot be used gives a problem
        ("too large", "unreadable") instead of reading as a silent new baseline."""
        try:
            fd = open_regular(os.path.join(self.dir, name))
        except FileNotFoundError:
            return {}, None
        except OSError:
            return {}, "unreadable"
        if fd is None:
            return {}, "unreadable"
        try:
            if os.fstat(fd).st_size > IND_STATE_MAX:
                return {}, "too large"
            data = json.loads(os.read(fd, IND_STATE_MAX + 1).decode("utf-8"))
            return (data, None) if isinstance(data, dict) else ({}, "unreadable")
        except (OSError, ValueError):
            return {}, "unreadable"
        finally:
            os.close(fd)

    def save(self, name: str, data: dict) -> None:
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=f".{name}.")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, separators=(",", ":"), sort_keys=True)
            os.replace(tmp, os.path.join(self.dir, name))
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    # Memory of what was already reported (known.json, samples-sent.json) is written as <name>.next and only
    # becomes the memory once Sentinel answered 200 to the upload: a failed upload must not swallow a one-shot
    # finding, nor a sample.
    STAGED = ".next"

    def stage(self, name: str, data: dict) -> None:
        self.save(name + self.STAGED, data)

    def commit(self) -> None:
        try:
            names = os.listdir(self.dir)
        except OSError:
            return
        for n in names:
            if n.endswith(self.STAGED) and not n.startswith("."):
                os.replace(os.path.join(self.dir, n), os.path.join(self.dir, n[:-len(self.STAGED)]))

    def discard(self) -> None:
        try:
            names = os.listdir(self.dir)
        except OSError:
            return
        for n in names:
            if n.endswith(self.STAGED) and not n.startswith("."):
                try:
                    os.unlink(os.path.join(self.dir, n))
                except OSError:
                    pass


def commit_indicator_state(state_dir, reply: dict | None = None) -> bool:
    """Called by collect after HTTP 200. What this bundle reported is remembered only when Sentinel says it stored
    the indicators ("indicators": "stored" in its answer); dropped (switched off there, unreadable) or not said:
    the staged memory is thrown away, so the next bundle reports the same again. True when committed."""
    st = IndState(state_dir)
    if isinstance(reply, dict) and reply.get("indicators") == "stored":
        st.commit()
        return True
    st.discard()
    return False


# Findings that describe a change ("a new line", "a new key"): seen once, they would vanish from the next run even
# if nobody looked. They are re-reported for PENDING_DAYS (Sentinel keeps an acknowledged row acknowledged).
ONE_SHOT_RULES = ("new-authorized-key", "persistence-new", "persistence-changed", "new-at-job", "new-login-user",
                  "new-systemd-unit", "systemd-unit-changed", "new-kernel-module")
PENDING_DAYS = 7 * 86400
PENDING_MAX = 500


def one_shot(rule: str) -> bool:
    return rule in ONE_SHOT_RULES or rule.endswith("-new-line")


class Run:
    """One indicators run: the budget, the findings, the critical hashes and the state. Area functions take it."""

    def __init__(self, cfg: dict, state_dir, as_root: bool, budget: Budget, roots=(), proc: str = "/proc",
                 now: float | None = None, containers=None):
        self.cfg = cfg
        self.containers = dict(containers or {})    # docker id (12 hex) -> name, for container connections
        self.outbound: list[dict] = []              # indicators.json "outbound" (1.7)
        self.netns = 0                              # container network namespaces read
        self.ind = cfg.get("indicators") if isinstance(cfg.get("indicators"), dict) else {}
        self.state = IndState(state_dir)
        self.state_dir = str(state_dir)
        self.as_root = as_root
        self.budget = budget
        self.roots = list(roots)
        self.proc = proc
        self.now = time.time() if now is None else now
        self.uid = os.getuid()
        self.findings: list[dict] = []
        self.critical: list[dict] = []
        self.crit_other = 0
        self.overflow = 0
        self.per_rule: dict[str, int] = {}          # 2.0.4: findings kept per rule (the cap is shared fairly)
        self.known = self.state.load("known.json")
        self.first = not self.known.get("v")       # nothing seen before: this run is the baseline
        self.hashes: list[dict] = []                # 1.8: new or changed web files of this run (Sentinel counts servers)
        self.deploys: list[dict] = []               # 1.8: deploy markers per Magento root

    def find(self, area: str, rule: str, severity: str, path: str, sha256: str = "", snippet: str = "",
             detail: str = "", baseline: bool = False, host: str = "") -> None:
        if self.budget.spent("findings"):
            if not self.make_room(rule, severity):
                self.overflow += 1
                return
        else:
            self.budget.use("findings")
        self.per_rule[rule] = self.per_rule.get(rule, 0) + 1
        f = {"key": finding_key(area, path, rule, sha256), "area": area, "rule": rule,
             "severity": severity if severity in SEVERITIES else "medium",
             "path": str(path)[:500], "sha256": sha256, "snippet": snippet[:200],
             "detail": redact(str(detail))[:500], "baseline": bool(baseline)}
        if host:
            f["host"] = host[:253]         # db-external-script: Sentinel grades it against the server's list
        self.findings.append(f)
        if one_shot(rule) and not baseline:
            pending = self.known.get("pending")
            if not isinstance(pending, dict):
                pending = self.known["pending"] = {}
            if f["key"] not in pending and len(pending) < PENDING_MAX:
                pending[f["key"]] = dict(f, at=self.now)

    def make_room(self, rule: str, severity: str) -> bool:
        """The findings cap is full: drop the last finding of the rule holding the most of them, so one flood
        (1900 uploads of one kind) cannot hide the single file of another rule that comes later in the walk.
        Only a rule with at least two more findings than this one gives way, and never a more severe finding."""
        mine = self.per_rule.get(rule, 0)
        rank = SEVERITIES.index(severity) if severity in SEVERITIES else 1
        for big in sorted((r for r, n in self.per_rule.items() if n > mine + 1), key=lambda r: -self.per_rule[r]):
            for i in range(len(self.findings) - 1, -1, -1):
                f = self.findings[i]
                if f["rule"] == big and SEVERITIES.index(f["severity"]) >= rank:
                    del self.findings[i]
                    self.per_rule[big] -= 1
                    self.overflow += 1
                    return True
        return False

    def replay_pending(self) -> None:
        """One-shot findings of the last PENDING_DAYS that this run did not see again: report them again."""
        pending = self.known.get("pending")
        if not isinstance(pending, dict):
            return
        seen = {f["key"] for f in self.findings}
        for key, p in list(pending.items()):
            if not isinstance(p, dict) or not isinstance(p.get("at"), (int, float)) \
                    or p["at"] < self.now - PENDING_DAYS or p.get("area") not in IND_AREAS:
                del pending[key]
                continue
            if key in seen:
                continue
            try:
                self.find(p["area"], str(p["rule"]), str(p["severity"]), str(p["path"]), str(p.get("sha256", "")),
                          str(p.get("snippet", "")), str(p.get("detail", "")))
            except KeyError:
                del pending[key]

    def crit(self, path: str, sha256: str, size: int, mtime: int = 0, web: bool = False) -> None:
        """A hash Sentinel diffs itself. The web roots run last: half of the room is kept for their critical
        files (env.php, index.php), so many homes or crontabs cannot push them out."""
        if not web and self.crit_other >= IND_MAX_CRIT - IND_CRIT_WEB:
            return
        if len(self.critical) < IND_MAX_CRIT:
            self.crit_other += not web
            self.critical.append({"path": str(path)[:500], "sha256": sha256, "size": int(size), "mtime": int(mtime)})

    def hashed(self, path: str, sha256: str, size: int) -> None:
        """A web or JS file that is new or changed in this run (IND_MAX_HASHES per run, the rest dropped)."""
        if len(self.hashes) < IND_MAX_HASHES:
            self.hashes.append({"path": str(path)[:500], "sha256": sha256, "size": int(size)})

    def user_name(self, uid: int) -> str:
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return str(uid)


AREA_ORDER = ("crontab", "persistence", "system", "processes", "network", "tmp", "logins", "magento_db", "webroot",
              "javascript", "integrity")


def run_indicators(cfg: dict, state_dir, as_root: bool, budget: Budget, roots=(), proc: str = "/proc",
                   now: float | None = None, containers=None) -> dict:
    """indicators.json as a dict. Every area always reports: an area that raises becomes "error" with the exception
    class only (no message: it might quote a file), magento_db is "off" unless switched on, an area the budget
    did not reach is "ok" with the partial reason (it never closes findings on Sentinel's side)."""
    run = Run(cfg, state_dir, as_root, budget, roots, proc, now, containers)
    areas = {}
    for area in AREA_ORDER:
        if area == "magento_db" and not run.ind.get("magento_db"):
            areas[area] = area_result("off", "switched off in Sentinel")
            continue
        if budget.spent():
            areas[area] = area_result("ok", PARTIAL)
            continue
        try:
            areas[area] = AREAS[area](run)
        except Exception as e:          # one broken area never costs the others or the bundle
            areas[area] = area_result("error", type(e).__name__)
    run.replay_pending()
    if run.first:
        run.known["v"] = 1
    try:
        run.state.stage("known.json", run.known)        # becomes the memory only after a 200 (collect)
    except OSError as e:
        for a in areas.values():
            if a["status"] == "ok" and not a["reason"]:
                a["reason"] = f"state not saved ({type(e).__name__})"
    try:
        user = pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        user = str(os.geteuid())
    return {"schema": IND_SCHEMA, "collected_at": utc_now(), "user": user, "as_root": bool(as_root),
            "areas": {a: areas[a] for a in IND_AREAS}, "findings": run.findings, "critical": run.critical,
            "overflow": run.overflow, "outbound": run.outbound[:OUTBOUND_MAX], "netns": run.netns,
            "containers": _container_remotes(run.outbound[:OUTBOUND_MAX]), "hashes": run.hashes,
            "deploys": run.deploys}


def _container_remotes(rows: list[dict]) -> list[dict]:
    """Sentinel's intel matcher reads container sockets as [{"name": "web-1", "remote": ["1.2.3.4:443", ...]}]
    (IPv6 unbracketed, like the host netstat findings). Host rows (container "") stay in "outbound" only."""
    by: dict[str, list[str]] = {}
    for r in rows:
        if r["container"]:
            by.setdefault(r["container"], []).append(f"{r['ip']}:{r['port']}")
    return [{"name": n, "remote": rs} for n, rs in by.items()]


def _not_yet(run: Run) -> dict:
    raise NotImplementedError


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _text(data: bytes) -> str:
    return data.decode("latin-1")         # one char per byte: offsets stay exact, nothing can fail to decode


def _lines(text: str, limit: int = 5000) -> list[str]:
    """Meaningful lines of a crontab/shell file: no blank lines, no comments."""
    out = []
    for line in text.splitlines()[:limit]:
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s[:2000])
    return out


def _list_dir(path: str, limit: int = 300) -> list[str] | None:
    """Names in a directory opened without following symlinks; None when it cannot be opened."""
    try:
        fd = open_dir(path)
    except OSError:
        return None
    try:
        return sorted(os.listdir(fd))[:limit]
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_file(path: str, limit: int = 1 << 20) -> tuple[bytes, os.stat_result] | None:
    """A whole small file (≤ limit) by an absolute path, every component opened without following symlinks
    (only root-made links, as open_dir allows)."""
    d, name = os.path.split(path)
    try:
        fd = open_dir(d or "/")
    except OSError:
        return None
    try:
        got = read_head(name, limit + 1, fd)
    finally:
        os.close(fd)
    if got is None or len(got[0]) > limit:
        return None
    return got


def _shell_findings(run: Run, area: str, path: str, lines: list[str], seen: dict | None, cron: bool) -> list[str]:
    """Rule hits (high) and, when `seen` holds last run's line hashes, new lines (medium) of one source. Returns
    the hashes of this run's lines."""
    hashes = []
    for line in lines:
        h = _sha(line.encode("utf-8", "replace"))
        hashes.append(h)
        hits = scan_shell(line, cron)
        for rule, sev, off in hits:
            run.find(area, rule, sev, path, h, snippet(line, off), baseline=seen is None)
        if seen is not None and h not in seen and not hits:
            run.find(area, f"{area}-new-line", "medium", path, h, snippet(line, 0))
    return hashes


# ---- crontab

SPOOLS = ("/var/spool/cron/crontabs", "/var/spool/cron")


def area_crontab(run: Run) -> dict:
    """The own crontab (`crontab -l`), /etc/crontab and /etc/cron.d/*; as root also every user's spool file.
    Rule hits are high, a line not seen last run medium. The first run only records (rule hits: baseline)."""
    # "seen before" is membership, not "memory not empty": an empty crontab at baseline must not make the first
    # line that appears later a baseline line too
    first = run.first or "crontab" not in run.known
    known = run.known.setdefault("crontab", {})
    sources: dict[str, bytes] = {}
    parts = []
    exe = ind_tool("crontab")
    if exe is None:
        parts.append(("own crontab", "missing-tool"))
    else:
        code, out, err = ind_run([exe, "-l"], timeout=20, limit=1 << 20)
        if code == 0:
            sources[f"crontab:{run.user_name(run.uid)}"] = out
        elif b"no crontab" not in err.lower():
            parts.append(("own crontab", "error"))
    for path in [f"{IND_ETC}/crontab"] + [f"{IND_ETC}/cron.d/{n}" for n in (_list_dir(f"{IND_ETC}/cron.d") or [])
                                    if not n.startswith(".")]:
        got = _read_file(path)
        if got is not None:
            sources[path] = got[0]
    if run.as_root:
        for spool in SPOOLS:
            for n in _list_dir(spool) or []:
                got = _read_file(f"{spool}/{n}")
                if got is not None:
                    sources[f"crontab:{n}"] = got[0]
    else:
        parts.append(("other users' crontabs", "needs-root"))
    new_known = {}
    for path, data in sorted(sources.items()):
        run.crit(path, _sha(data), len(data))
        seen = None if first else set(known.get(path, []))
        new_known[path] = _shell_findings(run, "crontab", path, _lines(_text(data)), seen, cron=True)
    run.known["crontab"] = new_known
    return area_result("ok", f"{len(sources)} crontab file(s)", "all", parts)


# ---- persistence (dotfiles, keys, user units)

PERSIST_FILES = (".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".zshrc", ".ssh/rc",
                 ".ssh/authorized_keys", ".ssh/authorized_keys2")
PERSIST_DIRS = (".config/systemd/user", ".config/autostart", ".local/bin")
MAX_FPS = 300                           # distinct authorized keys fingerprinted per run (one ssh-keygen each)


def _homes(run: Run) -> list[tuple[str, str]]:
    """(user, home) to look at: the own entry of /etc/passwd (never $HOME, which the caller sets); as root every
    login user's."""
    if not run.as_root:
        pw = pwd.getpwuid(run.uid)
        return [(pw.pw_name, pw.pw_dir)]
    out = []
    for pw in pwd.getpwall():
        if (pw.pw_uid == 0 or pw.pw_uid >= 1000) and not NO_SHELL.search(pw.pw_shell or "") \
                and pw.pw_dir.startswith("/") and pw.pw_dir != "/":
            out.append((pw.pw_name, pw.pw_dir))
    return out[:200]


def _home_files(home: str) -> list[str]:
    rels = list(PERSIST_FILES)
    for d in PERSIST_DIRS:
        rels += [f"{d}/{n}" for n in (_list_dir(f"{home}/{d}", 100) or [])]
    return rels


def area_persistence(run: Run) -> dict:
    # membership, not emptiness: an account with no key (or no dotfile) at baseline must alert on its first one
    first = run.first or "persistence" not in run.known
    keys_first = first or "keys" not in run.known
    known = run.known.setdefault("persistence", {})
    keys_known = run.known.setdefault("keys", {})
    files, keys = {}, {}
    fps: dict = {}                       # key blob -> fingerprint: one ssh-keygen per distinct key, at most MAX_FPS
    partial = False
    for user, home in _homes(run):
        if run.budget.spent():
            partial = True
            break
        for rel in _home_files(home):
            path = f"{home.rstrip('/')}/{rel}"
            got = _read_file(path)
            if got is None:
                continue
            data, st = got
            h = _sha(data)
            files[path] = h
            run.crit(path, h, len(data), int(st.st_mtime))
            text = _text(data)
            if rel.startswith(".ssh/authorized_keys"):
                for line in _lines(text, 500):
                    parts = split_key_line(line)
                    if not parts:
                        continue
                    if parts[1] not in fps:
                        fps[parts[1]] = key_fingerprint(parts[1]) if len(fps) < MAX_FPS else None
                    fp = fps[parts[1]]
                    if fp is None:
                        continue
                    keys[f"{path}|{fp[0]}"] = 1
                    detail = f"{fp[1]} {fp[2]} {fp[0]}"
                    kh = _sha(fp[0].encode())
                    if keys_first:
                        run.find("persistence", "authorized-key", "low", path, kh, "", detail, baseline=True)
                    elif f"{path}|{fp[0]}" not in keys_known:
                        run.find("persistence", "new-authorized-key", "high", path, kh, "", detail)
                continue
            hits = []
            for line in _lines(text, 2000):
                for rule, sev, off in scan_shell(line):
                    hits.append(rule)
                    run.find("persistence", rule, sev, path, h, snippet(line, off), baseline=first)
            if not first and not hits and known.get(path) != h:
                run.find("persistence", "persistence-new" if path not in known else "persistence-changed",
                         "medium", path, h, "", f"{len(data)} bytes")
    parts = []
    atq = ind_tool("atq")
    if atq:
        code, out, _ = ind_run([atq], timeout=10, limit=64 << 10)
        jobs = [l.split()[0] for l in _text(out).splitlines() if l.split()] if code == 0 else []
        old = set(run.known.get("at", []))
        for j in jobs:
            if not first and j not in old:
                run.find("persistence", "new-at-job", "medium", f"at:{j}", _sha(j.encode()), "", f"at job {j}")
        run.known["at"] = jobs[:500]
    else:
        parts.append(("at jobs", "missing-tool"))
    if not run.as_root:
        parts.append(("other users' dotfiles and keys", "needs-root"))
    scope = "all" if run.as_root else "own-user"
    if partial:                         # keep last run's memory: the homes not reached are compared next run
        if first:
            run.known.pop("persistence", None)  # a baseline cut short is not a baseline
        if keys_first:
            run.known.pop("keys", None)
        return area_result("ok", PARTIAL, scope, parts)
    run.known["persistence"] = files
    run.known["keys"] = keys
    reason = f"{len(files)} file(s)" + (f"; over {MAX_FPS} distinct keys, the rest not checked"
                                        if len(fps) >= MAX_FPS else "")
    return area_result("ok", reason, scope, parts)


# ---- system

RE_PASSWD = re.compile(r"^([^:\n]{1,64}):[^:\n]{0,200}:(\d{1,10}):(\d{1,10}):[^:\n]{0,300}:([^:\n]{0,300}):([^:\n]{0,300})$")


def area_system(run: Run) -> dict:
    first = run.first or "system" not in run.known
    known = run.known.setdefault("system", {})
    parts = []
    got = _read_file(f"{IND_ETC}/ld.so.preload", 64 << 10)
    if got is not None:
        run.crit(f"{IND_ETC}/ld.so.preload", _sha(got[0]), len(got[0]), int(got[1].st_mtime))
        text = _text(got[0]).strip()
        if text:
            run.find("system", "ld-so-preload", "high", f"{IND_ETC}/ld.so.preload", _sha(got[0]), snippet(text, 0),
                     baseline=first)
    got = _read_file(f"{IND_ETC}/passwd", 4 << 20)
    shells = []
    if got is None:
        parts.append(("/etc/passwd", "denied"))
    else:
        run.crit(f"{IND_ETC}/passwd", _sha(got[0]), len(got[0]), int(got[1].st_mtime))
        for line in _text(got[0]).splitlines():
            m = RE_PASSWD.match(line)
            if not m:
                continue
            name, uid, shell = m.group(1), int(m.group(2)), m.group(5)
            if uid == 0 and name != "root":
                run.find("system", "second-uid0", "high", f"{IND_ETC}/passwd", _sha(line.encode("utf-8", "replace")),
                         "", f"user {name} has uid 0", baseline=first)
            if not NO_SHELL.search(shell or ""):
                shells.append(name)
        for name in shells:
            if not first and name not in known.get("shell_users", []):
                run.find("system", "new-login-user", "medium", f"{IND_ETC}/passwd", _sha(name.encode()), "",
                         f"new user with a login shell: {name}")
        known["shell_users"] = shells[:2000]
    units = {}
    for n in _list_dir(f"{IND_ETC}/systemd/system", 1000) or []:
        if not n.endswith((".service", ".timer")):
            continue
        path = f"{IND_ETC}/systemd/system/{n}"
        got = _read_file(path, 256 << 10)
        if got is None:                 # a symlink (masked, alias) or not a regular file
            continue
        h = _sha(got[0])
        units[n] = h
        run.crit(path, h, len(got[0]), int(got[1].st_mtime))
        hits = []
        for line in _lines(_text(got[0]), 500):
            if line.startswith(("Exec", "Environment")):
                for rule, sev, off in scan_shell(line.split("=", 1)[-1]):
                    hits.append(rule)
                    run.find("system", rule, sev, path, h, snippet(line, off), baseline=first)
        old = known.get("units", {})
        if not first and not hits and old.get(n) != h:
            run.find("system", "new-systemd-unit" if n not in old else "systemd-unit-changed", "medium", path, h,
                     "", f"{len(got[0])} bytes")
    known["units"] = units
    try:
        with open(os.path.join(run.proc, "modules"), "rb") as f:    # procfs, not a user file
            mods = sorted({l.split()[0] for l in _text(f.read(1 << 20)).splitlines() if l.split()})
    except OSError:
        mods = None
        parts.append(("kernel modules", "denied"))
    if mods is not None:
        old = set(known.get("modules", []))
        for m in mods:
            if not first and old and m not in old:
                run.find("system", "new-kernel-module", "medium", f"module:{m}", _sha(m.encode()), "",
                         f"kernel module {m} loaded")
        known["modules"] = sorted(old | set(mods))[:5000]
    if not run.as_root:
        parts += [("/etc/shadow", "needs-root"), ("/etc/sudoers", "needs-root")]
    return area_result("ok", f"{len(units)} unit(s)", "all", parts)


# ---- processes

RE_KTHREAD = re.compile(r"^\[[^\]\n]{1,40}\]$")
RE_INTERP = re.compile(r"^(python|perl|php|ruby|node|bash|zsh)(?:[0-9.]{0,6})(?:-cli)?$")
ONE_LINER = {"python": ("-c",), "perl": ("-e", "-E"), "php": ("-r",), "ruby": ("-e",), "node": ("-e", "--eval"),
             "bash": ("-i",), "zsh": ("-i",)}
TMP_DIRS = ("/tmp", "/dev/shm", "/var/tmp")
MAX_PIDS = 10000


def _proc_read(path: str, limit: int = 64 << 10) -> bytes | None:
    try:
        with open(path, "rb") as f:            # procfs: no FIFOs, no user-made files
            return f.read(limit)
    except OSError:
        return None


def _hidepid(proc: str) -> bool:
    data = _proc_read(os.path.join(proc, "self", "mountinfo"), 1 << 20) or b""
    for line in _text(data).splitlines():
        f = line.split()
        if len(f) > 4 and f[4] == "/proc" and re.search(r"\bhidepid=(?:1|2|invisible|noaccess)\b", line):
            return True
    return False


def _pids(proc: str) -> list[str]:
    try:
        return [n for n in os.listdir(proc) if n.isdigit()][:MAX_PIDS]
    except OSError:
        return []


def _uid_of(proc: str, pid: str) -> int | None:
    for line in _text(_proc_read(f"{proc}/{pid}/status") or b"").splitlines():
        if line.startswith("Uid:"):
            f = line.split()
            return int(f[1]) if len(f) > 1 and f[1].isdigit() else None
    return None


def _link(path: str) -> str | None:
    try:
        return os.readlink(path)
    except OSError:
        return None


def _in_tmp(path: str) -> bool:
    return any(path == d or path.startswith(d + "/") for d in TMP_DIRS)


def _cpu_share(proc: str, pid: str) -> tuple[float, float] | None:
    """(share of one CPU over the process life, age in seconds) from /proc/<pid>/stat."""
    stat_ = _text(_proc_read(f"{proc}/{pid}/stat") or b"")
    up = _text(_proc_read(f"{proc}/uptime") or b"").split()
    if ")" not in stat_ or not up:
        return None
    f = stat_.rsplit(")", 1)[1].split()
    try:
        hz = os.sysconf("SC_CLK_TCK")
        cpu = (int(f[11]) + int(f[12])) / hz
        age = float(up[0]) - int(f[19]) / hz
    except (ValueError, IndexError, OSError):
        return None
    return (cpu / age if age > 0 else 0.0), age


# lineage (probe 1.8): a web/database server parent that starts a shell or a download tool, a shell reading or
# writing a socket (reverse shell), miner command lines, a deleted library still mapped. ATT&CK ids in the detail.
WEB_PARENTS = re.compile(r"^(?:php-fpm[0-9.]{0,5}|php-cgi[0-9.]{0,5}|nginx|apache2|httpd|lsphp|mysqld|mariadbd)$")
SPAWNED = re.compile(r"^(?:sh|bash|dash|zsh|ash|ksh|busybox|curl|wget|nc|ncat|netcat|socat|telnet|python[0-9.]{0,4}"
                     r"|perl|base64)$")
SHELLS = ("sh", "bash", "dash", "zsh", "ash", "ksh", "busybox")
RE_SPAWN_OK = re.compile(r"\b(?:sendmail|msmtp|ssmtp|exim4?|postdrop)\b")      # PHP mail() runs sh -c sendmail
RE_MINER = re.compile(r"stratum\+(?:tcp|ssl|tls)://|--donate-level\b|--cpu-max-threads-hint\b|"
                      r"(?:^|/)(?:xmrig|xmr-stak|cpuminer|minerd|nbminer|t-rex)(?:\s|$)", re.I)
MAPS_LIMIT = 256 << 10


def _stat_fields(proc: str, pid: str) -> list[str]:
    raw = _text(_proc_read(f"{proc}/{pid}/stat") or b"")
    return raw.rsplit(")", 1)[1].split() if ")" in raw else []


def _comm(proc: str, pid: str) -> str:
    return _text(_proc_read(f"{proc}/{pid}/comm", 256) or b"").strip()


def _deleted_libs(proc: str, pid: str) -> list[str]:
    """Libraries mapped from a file that is gone (not an upgrade: the path no longer exists) or from tmp/memfd."""
    out = set()
    for line in _text(_proc_read(f"{proc}/{pid}/maps", MAPS_LIMIT) or b"").splitlines():
        if not line.endswith(" (deleted)") or ".so" not in line:
            continue
        path = line.split(None, 5)[-1][:-len(" (deleted)")] if len(line.split(None, 5)) == 6 else ""
        if path.startswith("/memfd:") or (path.startswith("/") and (_in_tmp(path) or not os.path.lexists(path))):
            out.add(path)
    return sorted(out)[:5]


def area_processes(run: Run) -> dict:
    proc = run.proc
    if not run.as_root and _hidepid(proc):
        return area_result("needs-root", "/proc is mounted with hidepid: other users' processes are hidden")
    others = 0
    tcp = None                          # inodes of TCP connections, read once when a shell needs them
    pids = _pids(proc)
    for pid in pids:
        if run.budget.spent():
            return area_result("ok", PARTIAL)
        uid = _uid_of(proc, pid)
        if uid is None:
            continue
        raw = _proc_read(f"{proc}/{pid}/cmdline", 8192) or b""
        argv = [a for a in _text(raw).split("\0")]
        while argv and argv[-1] == "":
            argv.pop()
        cmd = " ".join(argv)
        user = run.user_name(uid)
        own = run.as_root or uid == run.uid           # root sees every process's exe and cwd
        others += uid != run.uid
        exe = _link(f"{proc}/{pid}/exe") if (own or run.as_root) else None
        label = (exe or (argv[0] if argv else "")).replace(" (deleted)", "")
        h = _sha(raw)

        def flag(rule, sev, why):
            run.find("processes", rule, sev, f"process:{label[:200]}", h, snippet(cmd, 0),
                     f"pid {pid}, user {user}: {why}")
        if argv and RE_KTHREAD.match(argv[0]):
            flag("process-kernel-name", "high", "a kernel thread name on a user process")
        comm = _comm(proc, pid)
        if RE_MINER.search(cmd):
            flag("process-miner", "high", "a crypto miner command line; ATT&CK T1496")
        if SPAWNED.match(comm) and not RE_SPAWN_OK.search(cmd):
            f = _stat_fields(proc, pid)
            parent = _comm(proc, f[1]) if len(f) > 1 and f[1].isdigit() else ""
            if WEB_PARENTS.match(parent):
                flag("process-web-spawn", "high", f"{comm} started by {parent}; ATT&CK T1505.003")
        if not own:
            continue
        if comm in SHELLS:
            # a reverse shell has its input and output on one TCP connection; a journal or pipe on stdout is normal
            fd0, fd1 = (_link(f"{proc}/{pid}/fd/{n}") or "" for n in ("0", "1"))
            if fd0.startswith("socket:[") and fd0 == fd1:
                if tcp is None:
                    tcp = {s["inode"] for s in _sockets(proc) if s["state"] != TCP_LISTEN}
                if fd0[8:-1] in tcp:
                    flag("process-socket-shell", "high", "a shell reading and writing a TCP connection; ATT&CK T1059.004")
        libs = _deleted_libs(proc, pid)
        if libs and comm == "java" and all(RE_JNI_LIB.match(x) for x in libs):
            libs = []                    # a JVM unpacks its JNI libraries (netty, zstd-jni) in /tmp and deletes them
        if libs:
            flag("process-deleted-library", "high", f"maps the deleted library {', '.join(libs)[:200]}; ATT&CK T1574.006")
        if exe and exe.endswith(" (deleted)"):
            real = exe[:-len(" (deleted)")]
            if real.startswith("/memfd:") or not os.path.lexists(real):     # an upgraded binary still exists
                flag("process-deleted-exe", "high", "runs from a deleted file")
        cwd = _link(f"{proc}/{pid}/cwd")
        if cwd and _in_tmp(cwd):
            flag("process-cwd-tmp", "high", f"working directory {cwd[:100]}")
        if argv:
            m = RE_INTERP.match(os.path.basename(argv[0]))
            # the interpreter's own options come before the script: `python3 /usr/bin/supervisord -c x.conf` is not
            # a one-liner (audit 2026-12-02)
            opts = list(itertools.takewhile(lambda a: a.startswith("-"), argv[1:4]))
            if m and any(a in ONE_LINER[m.group(1)] for a in opts):
                flag("process-one-liner", "high", "interpreter one-liner")
        share = _cpu_share(proc, pid)
        if share and share[1] > 3600 and share[0] > 0.8:
            flag("process-high-cpu", "high", f"{int(share[0] * 100)}% CPU for {int(share[1] // 3600)} h")
    parts = ([("other users' exe, cwd, open sockets and mapped libraries", "needs-root")]
             if not run.as_root and others else [])
    return area_result("ok" if pids else "empty", f"{len(pids)} process(es)", "all", parts)


# ---- network

# known outbound ports: a connection to one is not silent either (Alix: known is not necessarily normal), it is a
# low row for the page, one per remote host and port per day; any other port is high
OUT_PORTS = (80, 443, 3306, 6379, 9200, 25, 587, 465, 53, 22, 5672)
EXPECTED_PORTS = (22, 80, 443)
NET_KNOWN_MAX = 50                     # low rows per run (they share the 500-finding budget); the rest is counted
TCP_ESTABLISHED, TCP_SYN_SENT, TCP_LISTEN = "01", "02", "0A"
NETNS_MAX = 200                        # container network namespaces read per run (root only)
OUTBOUND_MAX = 500                     # rows of indicators.json "outbound": remote ip:port per container
# the container id in /proc/<pid>/cgroup: docker (v1 /docker/<id>, v2 docker-<id>.scope), podman, containerd
RE_NETNS_CID = re.compile(r"(?:/docker[/-]|/libpod-|cri-containerd-)([0-9a-f]{64}|[0-9a-f]{12})\b")


def _addr(hexaddr: str) -> tuple[ipaddress._BaseAddress, int] | None:
    try:
        h, port = hexaddr.split(":")
        raw = bytes.fromhex(h)
        if len(raw) == 4:
            ip = ipaddress.IPv4Address(raw[::-1])
        elif len(raw) == 16:
            ip = ipaddress.IPv6Address(b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
            ip = ip.ipv4_mapped or ip
        else:
            return None
        return ip, int(port, 16)
    except ValueError:
        return None


def _sockets(proc: str) -> list[dict]:
    out = []
    for name in ("tcp", "tcp6"):
        data = _proc_read(f"{proc}/net/{name}", 16 << 20) or b""
        for line in _text(data).splitlines()[1:200000]:
            f = line.split()
            if len(f) < 10:
                continue
            local, remote = _addr(f[1]), _addr(f[2])
            if local is None or remote is None or not f[7].isdigit():
                continue
            out.append({"local": local, "remote": remote, "state": f[3].upper(), "uid": int(f[7]), "inode": f[9]})
    return out


def _own_inodes(run: Run) -> dict:
    """socket inode -> process name, for the processes whose fds this user can read."""
    out, fds = {}, 0
    for pid in _pids(run.proc):
        uid = _uid_of(run.proc, pid)
        if uid is None or (uid != run.uid and not run.as_root):
            continue
        comm = _text(_proc_read(f"{run.proc}/{pid}/comm", 256) or b"").strip()
        try:
            names = os.listdir(f"{run.proc}/{pid}/fd")[:1000]
        except OSError:
            continue
        for n in names:
            fds += 1
            if fds > 50000:
                return out
            t = _link(f"{run.proc}/{pid}/fd/{n}") or ""
            if t.startswith("socket:["):
                out[t[8:-1]] = comm[:64]
    return out


def _ports(value, default) -> set:
    if isinstance(value, list) and all(isinstance(p, int) and 0 < p < 65536 for p in value):
        return set(value)
    return set(default)


def _netns_id(path: str) -> str:
    """The inode of a /proc/<pid>/ns/net link ("net:[4026531840]"), '' when unreadable."""
    t = _link(path) or ""
    return t[5:-1] if t.startswith("net:[") and t.endswith("]") and t[5:-1].isdigit() else ""


def _netns_owner(run: Run, pid: str) -> str:
    """The container a process belongs to (docker name when known, else the 12-hex id), '' for none."""
    m = RE_NETNS_CID.search(_text(_proc_read(f"{run.proc}/{pid}/cgroup", 16 << 10) or b""))
    if not m:
        return ""
    cid = m.group(1)[:12]
    return run.containers.get(cid) or cid


def _netns_sockets(run: Run) -> list[tuple[str, list[dict]]]:
    """(container, sockets) of every network namespace other than the host's, its /proc/<pid>/net/tcp{,6} read once
    (first process seen in it). Root only: another user's /proc/<pid>/ns and net are not readable."""
    host = _netns_id(f"{run.proc}/1/ns/net")
    if not host:                        # without the host's namespace every process would look like a container
        return []
    seen, out = {host}, []
    for pid in _pids(run.proc):
        ns = _netns_id(f"{run.proc}/{pid}/ns/net")
        if not ns or ns in seen:
            continue
        seen.add(ns)
        if len(out) >= NETNS_MAX:
            break
        who = _netns_owner(run, pid)
        if not who:                     # a sandboxed service (PrivateNetwork=) or a browser: named by its process
            comm = re.sub(r"[^A-Za-z0-9_.-]", "_", _text(_proc_read(f"{run.proc}/{pid}/comm", 256) or b"").strip()[:32])
            who = f"netns {ns} ({comm or pid})"
        out.append((who, _sockets(f"{run.proc}/{pid}")))
    return out


def _add_outbound(run: Run, container: str, ip, port: int) -> None:
    row = {"ip": str(ip), "port": int(port), "container": container}
    if len(run.outbound) < OUTBOUND_MAX and row not in run.outbound:
        run.outbound.append(row)


def area_network(run: Run) -> dict:
    socks = _sockets(run.proc)
    if not socks and not os.path.exists(f"{run.proc}/net/tcp"):
        return area_result("denied", "/proc/net/tcp not readable")
    names = _own_inodes(run)             # socket inodes are global: also names container processes (root)
    allowed = _ports(run.ind.get("outbound_ports"), OUT_PORTS)
    expected = _ports(run.ind.get("expected_ports"), EXPECTED_PORTS)
    day = time.strftime("%Y-%m-%d", time.gmtime(run.now))
    seen, known = set(), 0
    groups = [("", socks)]
    if run.as_root:
        groups += _netns_sockets(run)
        run.netns = len(groups) - 1
    for container, group in groups:
        # a connection to a port this namespace listens on is inbound (a client of the shop), not outbound
        listen = {s["local"][1] for s in group if s["state"] == TCP_LISTEN}
        for s in group:
            (lip, lport), (rip, rport) = s["local"], s["remote"]
            if s["state"] == TCP_LISTEN:
                # a container's listeners reach the outside only through the host (docker-proxy / iptables)
                if container or lip.is_loopback or lport in expected or ("listen", lport) in seen:
                    continue
                seen.add(("listen", lport))
                path = f"listen:{lport}"
                run.find("network", "network-unexpected-listener", "medium", path, _sha(path.encode()), "",
                         f"port {lport} on {lip}, user {run.user_name(s['uid'])}"
                         + (f", process {names[s['inode']]}" if s["inode"] in names else ""))
            elif s["state"] in (TCP_ESTABLISHED, TCP_SYN_SENT):
                if lport in listen or not rip.is_global:
                    continue
                if not container and s["uid"] != run.uid and not run.as_root:
                    continue
                _add_outbound(run, container, rip, rport)
                path = f"{rip}:{rport}"
                if path in seen:
                    continue
                seen.add(path)
                who = (f"container {container}" if container else f"user {run.user_name(s['uid'])}") \
                    + (f", process {names[s['inode']]}" if s["inode"] in names else "")
                if rport in allowed:
                    known += 1
                    if known <= NET_KNOWN_MAX:
                        # the day is in the key: Sentinel keeps one row per host and port per day, not one per run
                        run.find("network", "network-outbound-known-port", "low", path,
                                 _sha(f"{path}|{day}".encode()), "", f"outbound to known port {rport} on {day}, {who}")
                    continue
                run.find("network", "network-unusual-outbound", "high", path, _sha(path.encode()), "",
                         f"outbound to port {rport}, {who}")
    parts = [] if run.as_root else [("process names of other users' sockets", "needs-root"),
                                    ("container connections", "needs-root")]
    reason = f"{len(socks)} socket(s)"
    if run.netns:
        reason += f", {run.netns} container network(s)"
    if known > NET_KNOWN_MAX:
        reason += f"; {known - NET_KNOWN_MAX} more to known ports not listed"
    return area_result("ok", reason, "all", parts)


# ---- webroot

WEB_SCAN_EXT = (".php", ".phtml", ".phar", ".inc", ".php3", ".php4", ".php5", ".php7", ".phps")
WEB_SCAN_NAMES = (".htaccess", ".user.ini")
# skipped as noise, never inside a public upload folder: node_modules only beside a package.json, .git only below
# its first level (a PHP file directly in .git/ is still read), Magento's own var/ and pub/static/_cache (below)
WEB_PRUNE = (".git", "node_modules")
WEB_ALWAYS = (("pub", "media"), ("pub", "static"), ("pub", "errors"), ("media",), ("uploads",),
              ("wp-content", "uploads"))
# a new PHP file here is high: upload and writable directories, where code never arrives by a deploy. In the
# public upload folders it is high even below a vendor/ or generated/ subfolder (that name proves nothing there)
WEB_PUBLIC_UPLOADS = (("pub", "media"), ("pub", "static"), ("media",), ("uploads",), ("wp-content", "uploads"))
WEB_UPLOADS = WEB_PUBLIC_UPLOADS + (("var",), ("tmp",))
# Magento's custom option file uploads (PolyShell, APSB25-94): PHP saved under any extension, every file is read
WEB_POLYSHELL = (("pub", "media", "custom_options"), ("media", "custom_options"))
# resized copies Magento (and its image optimisers) write from the catalog's own images: hundreds of thousands of
# files that filled the web root memory (webroot-memory-full) and gave every php-in-image false positive. Their
# images are not remembered; a PHP file (or any scannable name) there still is. pub/static too: every deploy
# copies the themes' and modules' icons there once per theme and locale (150 000 svg on one Hyvä shop filled the
# memory on its own); its .js files are read by the JavaScript check, its PHP files still here.
WEB_IMAGE_CACHE = (("catalog", "product", "cache"), ("amasty", "webp"), ("amasty", "amoptimizer"),
                   ("wysiwyg", ".thumbs"), ("pub", "static"))
# Magento var/ is walked (a PHP file there is suspect), but not the subdirectories Magento fills itself with
# data or with code it generates (cache files, sessions, logs). var/view_preprocessed (templates Magento minifies)
# is walked for .phtml only, read for patterns but never "new": it is rebuilt on every cache flush (Alix, batch 13)
WEB_VAR_PRUNE = ("cache", "page_cache", "session", "log", "report", "composer_home")
WEB_VIEW_PRE = ("var", "view_preprocessed")
# code Magento generates: generated/ (2.2+), var/generation and var/di (2.0/2.1). Still hashed and checked for
# patterns, a new file there is not high: it is grouped like a deploy into vendor/
WEB_GENERATED = (("generated",), ("var", "generation"), ("var", "di"))
CRITICAL_PUB = ("index.php", "get.php", "static.php")
# probe 1.8: the PHP files Magento serves from pub/ (and pub/errors/*); any other PHP below pub/ is high
PUB_ENTRY = ("index.php", "get.php", "static.php", "health_check.php", "cron.php")
# rules about where a file is, not what it holds: a new file keeps its own new-php-file row beside them
WEB_PLACE_RULES = ("pub-php-not-allowed",)
RE_HEAD_PHP = re.compile(rb"\A(?:\xef\xbb\xbf)?\s{0,64}<\?(?:php\b|=)", re.I)


def _magic_mismatch(head: bytes) -> str:
    """Why a file named like an image is a program: ELF, a shebang or PHP right at the start ('' when not)."""
    if head.startswith(ELF_MAGIC):
        return "ELF executable named as an image"
    if head.startswith(b"#!"):
        return "script (#!) named as an image"
    if RE_HEAD_PHP.match(head):
        return "PHP file named as an image"
    return ""

WEB_WEEK = 7 * 86400
WEB_NEW_DAYS = 7 * 86400              # a new PHP file stays reported this long (or until acknowledged)
WEB_BULK_MIN = 20                     # this many new PHP files under vendor/ or generated/ in one run: a deploy
WEB_MAX_TRACKED = 300000
WEB_IMAGE_HEAD = 64 << 10


def _under(parts: tuple, prefixes) -> bool:
    """True when the directory parts contain one of the prefixes as consecutive components."""
    for p in prefixes:
        n = len(p)
        if any(parts[i:i + n] == p for i in range(len(parts) - n + 1)):
            return True
    return False


def _critical(parts: tuple, name: str, siblings: set) -> bool:
    """index.php beside app/, pub/{index,get,static}.php, app/etc/*.php — matched by their path tail."""
    if name == "index.php" and "app" in siblings:
        return True
    if parts[-1:] == ("pub",) and name in CRITICAL_PUB:
        return True
    return parts[-2:] == ("app", "etc") and name.endswith(".php")


def _bulk(parts: tuple) -> bool:
    """vendor/ and the code Magento generates (WEB_GENERATED): code that arrives in bulk with a deploy or a
    compile. Never inside a public upload folder."""
    if _under(parts, WEB_PUBLIC_UPLOADS):
        return False
    return "vendor" in parts or _under(parts, WEB_GENERATED)


def _scannable(name: str) -> bool:
    low = name.lower()
    return low.endswith(WEB_SCAN_EXT) or low in WEB_SCAN_NAMES


WEB_MAX_DEPTH = 40                    # deeper than this is not a web site: one finding, not walked further
WEB_PATH_MAX = 1024                   # a longer path is not tracked (it would only inflate the memory)
WEB_STATE_BUDGET = IND_STATE_MAX * 3 // 4   # files.json stays well below the size it can still be read at


def _web_key(parts: tuple, name: str | None = None) -> tuple:
    """Order of the walk: in a directory its files (sorted) come before its subdirectories (sorted)."""
    key = tuple("\x01" + p for p in parts)
    return key + ("\x00" + name,) if name is not None else key


def _entry_size(path: str, entry: list) -> int:
    """Bytes the entry takes in files.json, exactly as IndState.save writes it (json with ensure_ascii, so a
    non-ASCII or undecodable name costs its \\uXXXX escapes): '"path":[...],'."""
    return len(json.dumps(path)) + len(json.dumps(entry, separators=(",", ":"))) + 2


class _WebStop(Exception):
    """The budget ran out in the middle of a walk."""


class _WebStateError(Exception):
    """files.json exists but cannot be used (too large or unreadable)."""


class _Web:
    """One walk over the web roots, with files.json as the memory. A run that the budget stopped leaves a cursor
    (root and position) and the next run carries on from there; files before the cursor are kept as they are."""

    def __init__(self, run: Run):
        self.run = run
        st, problem = run.state.load_checked("files.json")
        if problem:
            raise _WebStateError(problem)
        self.files = st.get("files") if isinstance(st.get("files"), dict) else {}
        # the baseline is per web root: a root that could not be opened (or was added later) has its own first
        # run, instead of every file in it turning up as "new" when it opens again
        done = st.get("baselined")
        if isinstance(done, list):
            self.done = {r for r in done if isinstance(r, str)}
        else:                              # memory written before roots had their own baseline
            self.done = {str(r) for r in run.roots} if st.get("baseline_done") else set()
        self.baseline = True               # of the root being walked (set by walk)
        self.next_root = st.get("next_root", 0) if isinstance(st.get("next_root"), int) else 0
        cur = st.get("cursor")
        self.cursor = tuple(cur) if isinstance(cur, list) and all(isinstance(c, str) for c in cur) else ()
        bulk = st.get("bulk") if isinstance(st.get("bulk"), list) else []
        # [root, at, count, sha, examples]: one low row per deploy, kept WEB_NEW_DAYS
        self.bulk = [b for b in bulk if isinstance(b, list) and len(b) == 5 and isinstance(b[1], (int, float))
                     and run.now - b[1] < WEB_NEW_DAYS][-50:]
        self.bulk_new: dict = {}           # root -> new PHP paths under vendor/ or generated/ in this run
        self.seen: set = set()
        self.denied = 0
        self.untracked = 0
        self.deep: list = []
        self.partial = False
        self.stop_at: tuple = ()
        self.bytes = 0
        # web roots absent from the configuration (a pattern that matched nothing this run): their baseline and
        # memory are kept WEB_NEW_DAYS, so a root renamed away for one run does not come back as a new baseline
        absent = st.get("absent") if isinstance(st.get("absent"), dict) else {}
        self.absent = {r: t for r, t in absent.items() if isinstance(r, str) and isinstance(t, (int, float))}
        self.roots = [str(r).rstrip("/") for r in run.roots]
        self.root_bytes: dict = {}         # per web root: one root cannot take the memory of all the others
        self.full: dict = {}               # root -> files not tracked because the memory is full
        self.magento: set = set()          # directory parts (per walk) that hold a Magento app/
        for p, e in list(self.files.items()):
            if not (isinstance(p, str) and isinstance(e, list) and len(e) == 7 and isinstance(e[5], list)):
                del self.files[p]
                continue
            if st.get("rules") != SCAN_RULES and e[5]:
                e[4] = 0                   # a file with hits is read again with this probe's rules (SCAN_RULES)
            elif st.get("rules") != SCAN_RULES and SCAN_RULES_ALL > (st.get("rules") or 0) \
                    and "/vendor/" not in p and p.lower().endswith(WEB_SCAN_EXT):
                e[4] = RESCAN              # 2.0.4: a new content rule, every PHP file outside vendor/ is read again
            size = _entry_size(p, e)
            self.bytes += size
            r = self.root_of(p)
            self.root_bytes[r] = self.root_bytes.get(r, 0) + size

    def root_of(self, path: str) -> str:
        best = ""
        for r in self.roots:
            if path.startswith(r + "/") and len(r) > len(best):
                best = r
        return best

    def missing(self) -> list:
        """[(root, since)] of known roots not configured this run, kept WEB_NEW_DAYS; their files are kept."""
        current = set(self.roots)
        out = []
        for r in sorted(self.done):
            r = r.rstrip("/")
            if r in current:
                continue
            since = self.absent.get(r, self.run.now)
            if self.run.now - since < WEB_NEW_DAYS:
                out.append((r, since))
        self.absent = dict(out)
        return out

    def save(self, complete: bool, roots: list) -> None:
        if complete:
            self.files = {p: e for p, e in self.files.items() if p in self.seen}
        current = {str(r) for r in roots}
        done = sorted(self.done & (current | set(self.absent)))
        data = {"v": 1, "rules": SCAN_RULES, "files": self.files, "baselined": done, "absent": self.absent,
                "baseline_done": len(self.done & current) == len(current),
                "next_root": 0 if complete else self.next_root % max(len(roots), 1), "bulk": self.bulk,
                "cursor": list(self.stop_at) if not complete else []}
        self.run.state.save("files.json", data)

    def track(self, root: str, path: str, entry: list, old) -> bool:
        """Remember entry unless the memory would grow past what can be read back (then the file is checked
        on every run, never flagged as new, counted as not tracked and reported: webroot-memory-full). Once the
        memory is 90% full a root over its share (budget / roots) gets no new entries, so the others still can."""
        size = _entry_size(path, entry)
        before = _entry_size(path, old) if old is not None else 0
        root = root.rstrip("/")
        mine = self.root_bytes.get(root, 0)
        share = WEB_STATE_BUDGET // max(len(self.roots), 1)
        full = len(path) > WEB_PATH_MAX or self.bytes - before + size > WEB_STATE_BUDGET
        if old is None and not full:
            full = len(self.files) >= WEB_MAX_TRACKED or (
                self.bytes + size > WEB_STATE_BUDGET * 9 // 10 and mine + size > share)
        if full:
            if len(path) <= WEB_PATH_MAX:
                self.full[root] = self.full.get(root, 0) + 1
            return False
        self.bytes += size - before
        self.root_bytes[root] = mine + size - before
        self.files[path] = entry
        return True

    def file(self, root: str, parts: tuple, name: str, dfd: int, siblings: set) -> None:
        run = self.run
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            self.denied += 1
            return
        if not stat.S_ISREG(st.st_mode):
            return
        low = name.lower()
        viewpre = self.view_pre(parts)
        if viewpre and not low.endswith(".phtml"):
            return
        critical = _critical(parts, name, siblings)
        upload = _under(parts, WEB_UPLOADS)
        image = low.endswith(IMAGE_EXT)
        polyshell = _under(parts, WEB_POLYSHELL)
        if image and not polyshell and _under(parts, WEB_IMAGE_CACHE):
            image = False
        # only what can carry code, or must not change, is remembered: PHP and friends, .htaccess/.user.ini,
        # critical files, images in upload folders (PHP hidden in an image) and every file Magento's custom
        # option uploads keep (PolyShell drops PHP there under any extension)
        if not (critical or _scannable(name) or (image and upload) or polyshell):
            return
        path = os.path.join(root, *parts, name)
        self.seen.add(path)
        old = self.files.get(path)
        if not (isinstance(old, list) and len(old) == 7):
            old = None
        sig = [st.st_size, st.st_mtime_ns, st.st_ctime_ns]
        stale = old is None or old[:3] != sig or run.now - old[4] > WEB_WEEK
        vendor = _bulk(parts)
        scan = not critical
        if not stale:
            if critical:
                run.crit(path, old[3], st.st_size, st.st_mtime, web=True)
            return
        if run.budget.spent("files") or run.budget.spent():
            self.partial = True
            self.stop_at = (root,) + _web_key(parts, name)
            raise _WebStop
        run.budget.use("files")
        try:
            fd = open_regular(name, dfd)
        except OSError:
            fd = None
        if fd is None:
            self.denied += 1
            return
        try:
            sha = sha256_fd(fd, st.st_size)          # stale: changed, new, or the weekly full rehash
            # upload folders: only the head (a shell there is small; a big file there costs every change)
            head = os.pread(fd, WEB_IMAGE_HEAD if (image or upload) else IND_SCAN_BYTES, 0) if scan else b""
        except OSError:
            self.denied += 1
            return
        finally:
            os.close(fd)
        if critical:
            run.crit(path, sha, st.st_size, st.st_mtime, web=True)
        changed = old is None or old[3] != sha
        again = old is not None and ((old[4] == 0 and bool(old[5])) or old[4] == RESCAN)  # another probe's rules
        if changed and not self.baseline:
            run.hashed(path, sha, st.st_size)
        hits = old[5] if old is not None and not changed else []
        # patterns are read again only when the content changed (a weekly rehash of the same content keeps the
        # hits); at the baseline vendor/ is only hashed, except in the always-checked folders
        always = _under(parts, WEB_ALWAYS)
        if scan and (changed or again) and (always or not (self.baseline and vendor)):
            text = _text(head)
            was = {h[0]: h[3] for h in hits}          # same content: a rule found before keeps its mark
            found = guarded(scan_text, text, name, stop=run.budget.spent)
            if found is None:                       # kept with the entry: not read again until it changes
                found = [(RULE_SCAN_TIMEOUT[0], RULE_SCAN_TIMEOUT[1], 0)]
            hits = [[r, sev, snippet(text, off), was.get(r, self.baseline)] for r, sev, off in found][:20]
            m = RE_PHP_OPEN.search(head) if polyshell else None
            if m:           # APSB25-94: never a baseline, whatever the run (there is no good PHP in this folder)
                hits.insert(0, ["polyshell-custom-options", "high", snippet(text, m.start()), False])
            if low.endswith(WEB_SCAN_EXT) and self.pub_php(parts, name):
                hits.insert(0, ["pub-php-not-allowed", "high", "",
                                self.baseline and not _under(parts, WEB_PUBLIC_UPLOADS)])
            if image and upload and (why := _magic_mismatch(head)):
                hits.insert(0, ["image-magic-mismatch", "high", why, False])
        new_at = old[6] if old is not None else 0
        if old is None and not self.baseline and low.endswith(WEB_SCAN_EXT) and not viewpre:
            new_at = int(run.now)
        entry = sig + [sha, int(run.now), hits, new_at]
        if not self.track(root, path, entry, old):
            self.untracked += 1
            self.emit(path, sha, hits, 0, parts)      # checked, never flagged as new (it would be, every run)
            return
        if new_at and old is None and vendor:
            self.bulk_new.setdefault(root, []).append(path)

    def emit(self, path: str, sha: str, hits: list, new_at: int, parts: tuple | None = None) -> None:
        run = self.run
        for rule, sev, snip, base in hits:
            run.find("webroot", rule, sev, path, sha, snip, baseline=bool(base))
        if new_at and run.now - new_at < WEB_NEW_DAYS and not any(h[1] == "high" and h[0] not in WEB_PLACE_RULES
                                                                  for h in hits):
            where = self.rel_parts(path)
            bulk = _bulk(where)
            upload = not bulk and _under(where, WEB_UPLOADS)
            run.find("webroot", "new-php-file", "high" if upload else "medium", path, sha, "",
                     "new PHP file in an upload or writable directory" if upload
                     else "new PHP file under vendor/ or generated code" if bulk else "new PHP file")

    def rel_parts(self, path: str) -> tuple:
        """The directory parts of path below its web root (the root's own components must not count)."""
        best = ""
        for r in self.run.roots:
            r = str(r).rstrip("/")
            if path.startswith(r + "/") and len(r) > len(best):
                best = r
        return tuple(path[len(best) + 1:].split("/")[:-1]) if best else tuple(path.split("/")[:-1])

    def close_bulk(self, root: str) -> None:
        """WEB_BULK_MIN or more new PHP files under vendor/ or generated/ of one root in one run: a deploy. They
        become one low row (kept WEB_NEW_DAYS) instead of one medium row each. A grouped file that matches any
        content rule keeps its own new-php-file row (medium) beside the rule's row: decoys cannot hide it."""
        new = self.bulk_new.pop(root, [])
        if len(new) < WEB_BULK_MIN:
            return
        for p in new:
            e = self.files.get(p)
            if e is not None and not e[5]:
                e[6] = 0
        sha = _sha("\n".join(sorted(new)).encode())
        self.bulk.append([root, int(self.run.now), len(new), sha, sorted(new)[:3]])
        self.bulk = self.bulk[-50:]

    def emit_bulk(self) -> None:
        for root, at, n, sha, examples in self.bulk:
            self.run.find("webroot", "new-php-bulk", "low", root, sha, "",
                          f"{n} new PHP files under vendor/ or generated code in one run (a deploy or a compile), "
                          f"for example {', '.join(str(e) for e in examples)}")

    def keep_root(self, root: str) -> None:
        prefix = root.rstrip("/") + "/"
        self.seen.update(p for p in self.files if p.startswith(prefix))

    def keep_before(self, root: str, cursor: tuple) -> None:
        """The run resumed root at cursor: what lies before it was checked by the previous run and is kept."""
        prefix = root.rstrip("/") + "/"
        for p in self.files:
            if p.startswith(prefix):
                rest = p[len(prefix):].split("/")
                if _web_key(tuple(rest[:-1]), rest[-1]) < cursor:
                    self.seen.add(p)

    def pub_php(self, parts: tuple, name: str) -> bool:
        """A PHP file in pub/ of a Magento root that is not one of its entry points (PUB_ENTRY, pub/errors/)."""
        for i, p in enumerate(parts):
            if p == "pub" and parts[:i] in self.magento:
                rest = parts[i + 1:]
                return name not in PUB_ENTRY if not rest else rest[0] != "errors"
        return False

    def view_pre(self, parts: tuple) -> bool:
        """parts is in var/view_preprocessed of a Magento root (Magento's minified templates)."""
        return any(parts[i:i + 2] == WEB_VIEW_PRE and parts[:i] in self.magento for i in range(len(parts) - 1))

    def pruned(self, parts: tuple, d: str, filenames) -> bool:
        """Review R3-I3: names are pruned only where they are what they say. Never inside a public upload
        folder (an attacker can create any name there); var/ and pub/static/_cache only of a Magento root;
        node_modules only beside a package.json; .git is entered one level (its PHP files are read)."""
        if _under(parts + (d,), WEB_PUBLIC_UPLOADS):
            return False
        if parts[-1:] == (".git",):
            return True
        if d == "node_modules":
            return "package.json" in filenames
        if parts[-1:] == ("var",) and d in WEB_VAR_PRUNE:
            return parts[:-1] in self.magento
        if parts[-2:] == ("pub", "static") and d == "_cache":
            return parts[:-2] in self.magento
        return False

    def walk(self, root: str) -> None:
        """os.fwalk below an fd of root opened component by component without following symlinks (a symlink
        swapped in for root, or for any directory under it, is never entered)."""
        def denied(e):
            self.denied += 1
        cursor = self.cursor[1:] if self.cursor[:1] == (root,) else ()
        if cursor:
            self.keep_before(root, cursor)
        self.baseline = root not in self.done
        self.magento = set()
        rfd = open_dir(root)
        try:
            for dirpath, dirnames, filenames, dfd in os.fwalk(".", onerror=denied, follow_symlinks=False,
                                                                dir_fd=rfd):
                rel = os.path.normpath(dirpath)
                parts = () if rel == "." else tuple(rel.split(os.sep))
                magento = "app" in dirnames
                if magento:
                    self.magento.add(parts)
                keep = sorted(d for d in dirnames if not self.pruned(parts, d, filenames))
                if cursor:
                    keep = [d for d in keep if _web_key(parts + (d,)) >= cursor[:len(parts) + 1]]
                if len(parts) >= WEB_MAX_DEPTH and keep:
                    if len(self.deep) < 5:
                        self.deep.append(os.path.join(root, *parts))
                    keep = []
                dirnames[:] = keep
                siblings = set(dirnames) | ({"app"} if magento else set())
                for name in sorted(filenames):
                    if cursor and _web_key(parts, name) < cursor:
                        continue
                    self.file(root, parts, name, dfd, siblings)
        finally:
            os.close(rfd)
        self.done.add(root)                # walked to the end: from now on, what appears in it is new


def area_webroot(run: Run) -> dict:
    roots = [str(r) for r in run.roots]
    if not roots:
        return area_result("empty", "no project roots")
    try:
        web = _Web(run)
    except _WebStateError as e:
        # never a silent new baseline (that would hide every file added meanwhile): say so, keep the file aside
        # and start a new baseline next run
        try:
            os.replace(os.path.join(run.state.dir, "files.json"), os.path.join(run.state.dir, "files.json.bad"))
        except OSError:
            pass
        return area_result("error", f"web root memory {e}: a new baseline starts next run")
    gone = web.missing()
    for r, _ in gone:
        web.keep_root(r)                  # still reported, kept until it is back or WEB_NEW_DAYS passed
    start = web.next_root % len(roots)
    order = roots[start:] + roots[:start]
    failed = 0
    for i, root in enumerate(order):
        try:
            web.walk(root)
        except _WebStop:
            web.next_root = start + i
            break
        except (OSError, RecursionError):
            failed += 1                   # one root that vanished or cannot be opened costs only itself:
            web.keep_root(root)           # what it held is kept (and still reported) until it opens again
        finally:
            web.close_bulk(root)
    stopped = bool(web.stop_at)
    complete = not web.partial
    for path, e in sorted(web.files.items()):
        if path in web.seen or not complete:
            web.emit(path, e[3], e[5], e[6])
    web.emit_bulk()
    for r, since in gone:
        run.find("webroot", "web-root-missing", "low", r, _sha(r.encode()), "",
                 f"a known web root is not configured or not found since {time.strftime('%Y-%m-%d', time.gmtime(since))}:"
                 " its memory is kept a week, files added meanwhile are new when it is back")
    for r, n in sorted(web.full.items()):
        run.find("webroot", "webroot-memory-full", "medium", r or roots[0], _sha(("full " + r).encode()), "",
                 f"{n} file(s) not tracked: the web root memory is full, new PHP files there are not detected")
    for d in web.deep:
        run.find("webroot", "deep-directory", "medium", d, _sha(d.encode()), "",
                 f"directories nested deeper than {WEB_MAX_DEPTH} levels: not checked below")
    try:
        web.save(complete, roots)
    except OSError:
        pass
    parts = []
    if web.denied or failed:
        parts.append(("files or directories not readable", "denied"))
    reason = PARTIAL if stopped else (f"partial: memory full; {len(web.files)} file(s)" if web.full
                                      else f"{len(web.files)} file(s)")
    if failed:
        reason += f"; {failed} web root(s) could not be opened"
    if web.denied:
        reason += f"; {web.denied} not readable"
    if web.untracked:
        reason += f"; {web.untracked} not tracked (over the memory limit), checked on every run"
    scope = "all" if run.as_root else "own-user"
    return area_result("ok", reason, scope, parts)


# ---- javascript (probe 1.8): skimmers in the shop's .js files. Code folders only after the last deploy (what a
# deploy wrote is the shop's own build), pub/media always. jsfiles.json remembers [size, mtime_ns, sha, hits, root]
# so a file is read again only when it changed.
JS_CODE_DIRS = (("pub", "static"), ("app", "design"), ("app", "code"), ("lib", "web"))
JS_MEDIA_DIRS = (("pub", "media"),)
JS_MARKER = "pub/static/deployed_version.txt"
JS_MAX_BYTES = 512 << 10              # a bigger file: its first and last 256 KB (an appended skimmer is at the end)
JS_MAX_TRACKED = 60000
JS_COVERAGE_MIN = 20                  # a drop is reported only from this many .js files per root
JS_COVERAGE_DAYS = 7 * 86400          # a reduced count becomes the new normal after this long
JS_PRUNE = (".git", "node_modules")
RE_JS_PHP = re.compile(r"<\?php\b")


def _js_read(fd: int, size: int) -> bytes:
    if size <= JS_MAX_BYTES:
        return os.pread(fd, JS_MAX_BYTES, 0)
    half = JS_MAX_BYTES // 2
    return os.pread(fd, half, 0) + b"\n" + os.pread(fd, half, size - half)


def _js_marker(shop: str) -> tuple[str, int]:
    """(version, mtime_ns) of pub/static/deployed_version.txt, ("", 0) when there is none."""
    raw = safe_read(shop, JS_MARKER, 256)
    if raw is None:
        return "", 0
    try:
        fd = open_dir(os.path.join(shop, "pub", "static"))
    except OSError:
        return "", 0
    try:
        st = os.stat("deployed_version.txt", dir_fd=fd, follow_symlinks=False)
    except OSError:
        return "", 0
    finally:
        os.close(fd)
    return _text(raw).strip()[:64], st.st_mtime_ns


class _JsStop(Exception):
    pass


class _Js:
    def __init__(self, run: Run):
        self.run = run
        st = run.state.load("jsfiles.json")
        files = st.get("files") if isinstance(st.get("files"), dict) else {}
        self.files = {p: e for p, e in files.items() if isinstance(e, list) and len(e) == 5}
        if st.get("rules") != SCAN_RULES:
            for e in self.files.values():
                if e[3]:
                    e[1] = -1              # a file with hits is read again with this probe's rules (SCAN_RULES)
        counts = st.get("counts") if isinstance(st.get("counts"), dict) else {}
        # root -> [reference count, since]: the count a drop is measured against
        self.counts = {r: c for r, c in counts.items() if isinstance(c, list) and len(c) == 2}
        done = st.get("baselined")
        self.done = {r for r in done if isinstance(r, str)} if isinstance(done, list) else set()
        self.seen: set = set()
        self.n: dict = {}                  # root -> .js files present this run
        self.read = 0
        self.skipped = 0                   # code-folder files from the last deploy, not read
        self.denied = 0
        self.untracked = 0
        self.partial = False

    def file(self, shop: str, path: str, name: str, dfd: int, marker: int, code: bool, baseline: bool) -> None:
        run = self.run
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            self.denied += 1
            return
        if not stat.S_ISREG(st.st_mode):
            return
        self.n[shop] = self.n.get(shop, 0) + 1
        if code and marker and st.st_mtime_ns <= marker:
            self.skipped += 1
            return
        self.seen.add(path)
        old = self.files.get(path)
        if old is not None and old[:2] == [st.st_size, st.st_mtime_ns]:
            self.emit(path, old[2], old[3])
            return
        if run.budget.spent("files") or run.budget.spent():
            self.partial = True
            raise _JsStop
        run.budget.use("files")
        try:
            fd = open_regular(name, dfd)
        except OSError:
            fd = None
        if fd is None:
            self.denied += 1
            return
        try:
            sha = sha256_fd(fd, st.st_size)
            text = _text(_js_read(fd, st.st_size))
        except OSError:
            self.denied += 1
            return
        finally:
            os.close(fd)
        self.read += 1
        if old is None or old[2] != sha or old[1] == -1:
            if not baseline and (old is None or old[2] != sha):
                run.hashed(path, sha, st.st_size)
            was = {h[0]: h[3] for h in (old[3] if old else [])}
            found = guarded(scan_js, text, stop=run.budget.spent)
            if found is None:
                found = [(RULE_SCAN_TIMEOUT[0], RULE_SCAN_TIMEOUT[1], 0)]
            hits = [[r, sev, snippet(text, off), was.get(r, baseline)] for r, sev, off in found]
            m = RE_JS_PHP.search(text)
            if m:
                hits.append(["js-php-tag", "medium", snippet(text, m.start()), was.get("js-php-tag", baseline)])
        else:
            hits = old[3]
        entry = [st.st_size, st.st_mtime_ns, sha, hits[:10], shop]
        if old is not None or len(self.files) < JS_MAX_TRACKED:
            self.files[path] = entry
        else:
            self.untracked += 1
        self.emit(path, sha, entry[3])

    def emit(self, path: str, sha: str, hits: list) -> None:
        for rule, sev, snip, base in hits:
            self.run.find("javascript", rule, sev, path, sha, snip, baseline=bool(base))

    def walk(self, shop: str) -> None:
        version, marker = _js_marker(shop)
        baseline = shop not in self.done
        for dirs, code in [(d, True) for d in JS_CODE_DIRS] + [(d, False) for d in JS_MEDIA_DIRS]:
            top = os.path.join(shop, *dirs)
            try:
                rfd = open_dir(top)
            except OSError:
                continue
            try:
                for dirpath, dirnames, filenames, dfd in os.fwalk(".", follow_symlinks=False, dir_fd=rfd,
                                                                    onerror=lambda e: None):
                    dirnames[:] = sorted(d for d in dirnames if d not in JS_PRUNE)
                    rel = os.path.normpath(dirpath)
                    base = top if rel == "." else os.path.join(top, rel)
                    for name in sorted(filenames):
                        if name.lower().endswith(".js"):
                            self.file(shop, os.path.join(base, name), name, dfd, marker, code, baseline)
            finally:
                os.close(rfd)
        self.done.add(shop)

    def coverage(self, shop: str) -> None:
        """More than half of a root's .js files gone since the reference count: a wiped or unreadable build hides
        whatever is (not) there. The reduced count becomes the reference after JS_COVERAGE_DAYS."""
        n = self.n.get(shop, 0)
        ref, since = self.counts.get(shop, [n, self.run.now])
        if ref >= JS_COVERAGE_MIN and n * 2 < ref:
            if self.run.now - since < JS_COVERAGE_DAYS:
                self.run.find("javascript", "js-coverage-drop", "medium", shop, _sha(f"{shop} {ref}".encode()), "",
                              f"{n} .js files where there were {ref}: more than half are gone or not readable")
                self.counts[shop] = [ref, since]
                return
        self.counts[shop] = [n, self.run.now]

    def save(self, complete: bool, shops: list) -> None:
        if complete:
            self.files = {p: e for p, e in self.files.items() if p in self.seen}
        else:   # what this run did not reach stays as it was
            self.files = {p: e for p, e in self.files.items() if p in self.seen or e[4] in shops}
        self.run.state.save("jsfiles.json", {"v": 1, "rules": SCAN_RULES, "files": self.files, "counts": self.counts,
                                             "baselined": sorted(self.done & set(shops))})


def _mtime_at(shop: str, rel: str) -> str:
    """ISO time (UTC) of shop/rel's mtime, '' when it is not there (opened without following symlinks)."""
    d, name = os.path.split(rel)
    try:
        fd = open_dir(os.path.join(shop, d) if d else shop)
    except OSError:
        return ""
    try:
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except OSError:
        return ""
    finally:
        os.close(fd)
    return dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat(timespec="seconds")


def deploy_markers(shops: list) -> list[dict]:
    """indicators.json "deploys": per Magento root the static deploy version and time (pub/static/
    deployed_version.txt) and when composer.lock last changed. Sentinel labels events near a deploy."""
    out = []
    for shop in shops:
        version, _ = _js_marker(shop)
        at = _mtime_at(shop, JS_MARKER)
        composer_at = _mtime_at(shop, "composer.lock")
        if at or composer_at:
            out.append({"project": shop, "version": "".join(c for c in version if c.isprintable())[:64],
                        "at": at, "composer_at": composer_at})
    return out


def area_javascript(run: Run) -> dict:
    shops = _magento_roots(run.roots)
    run.deploys = deploy_markers(shops)
    if not shops:
        return area_result("empty", "no Magento root in the project roots")
    js = _Js(run)
    stopped = False
    for shop in shops:
        try:
            js.walk(shop)
        except _JsStop:
            stopped = True
            break
        js.coverage(shop)
    for p, e in js.files.items():          # memory of a root the budget did not reach: still reported
        if stopped and p not in js.seen:
            js.emit(p, e[2], e[3])
    try:
        js.save(not stopped, shops)
    except OSError:
        pass
    counts = ", ".join(f"{os.path.basename(s.rstrip('/')) or s}: {js.n.get(s, 0)}" for s in shops[:5])
    reason = PARTIAL if stopped else f"{js.read} read, {js.skipped} from the last deploy not read; .js per root {counts}"
    if js.denied:
        reason += f"; {js.denied} not readable"
    if js.untracked:
        reason += f"; {js.untracked} not tracked"
    scope = "all" if run.as_root else "own-user"
    return area_result("ok", reason, scope, [("files or directories not readable", "denied")] if js.denied else ())


# ---- tmp

IND_TMP_DIRS = TMP_DIRS                # tests point it at fake directories
TMP_MAX_ENTRIES = 2000
ELF_MAGIC = b"\x7fELF"


def _tmp_entries(top: str, depth: int = 2):
    """(path, lstat) of the entries in `top` and, one level down, in its subdirectories; never through a symlink
    (open_dir refuses them) and at most TMP_MAX_ENTRIES per directory."""
    names = _list_dir(top, TMP_MAX_ENTRIES)
    if names is None:
        return
    for n in names:
        path = f"{top.rstrip('/')}/{n}"
        try:
            st = os.lstat(path)
        except OSError:
            continue
        yield path, st
        if depth > 1 and stat.S_ISDIR(st.st_mode):
            yield from _tmp_entries(path, depth - 1)


def area_tmp(run: Run) -> dict:
    """Executables in /tmp, /var/tmp, /dev/shm (two levels): own ones (as root: every one) are opened and an ELF or
    #! file is high; other users' files with an x bit are medium, from their metadata only (never opened)."""
    count, others = 0, 0
    for top in IND_TMP_DIRS:
        for path, st in _tmp_entries(top):
            if run.budget.spent():
                return area_result("ok", PARTIAL)
            if not stat.S_ISREG(st.st_mode):
                continue
            count += 1
            own = run.as_root or st.st_uid == run.uid
            user = run.user_name(st.st_uid)
            if not own:
                if st.st_mode & 0o111:
                    others += 1
                    meta = f"{path}|{st.st_size}|{int(st.st_mtime)}"
                    run.find("tmp", "tmp-executable-other-user", "medium", path, _sha(meta.encode()), "",
                             f"user {user}, {st.st_size} bytes, mode {stat.filemode(st.st_mode)}", baseline=run.first)
                continue
            d, name = os.path.split(path)
            try:
                dfd = open_dir(d)
            except OSError:
                continue
            try:
                fd = open_regular(name, dfd)
            except OSError:
                fd = None
            finally:
                os.close(dfd)
            if fd is None:
                continue
            try:
                head = os.pread(fd, 4, 0)
                if not (head.startswith(ELF_MAGIC) or head.startswith(b"#!")):
                    continue
                sha = sha256_fd(fd, os.fstat(fd).st_size)
            except OSError:
                continue
            finally:
                os.close(fd)
            kind = "ELF binary" if head.startswith(ELF_MAGIC) else "script"
            run.find("tmp", "tmp-executable", "high", path, sha, "",
                     f"{kind}, user {user}, {st.st_size} bytes, mode {stat.filemode(st.st_mode)}", baseline=run.first)
    parts = [] if run.as_root else [("contents of other users' files", "needs-root")]
    return area_result("ok" if count else "empty", f"{count} file(s)", "all", parts)


# ---- logins

LOGIN_NEW_DAYS = 7 * 86400
RE_LAST = re.compile(r"^(\S{1,64})\s{1,40}(\S{1,64})\s{1,40}(\S{1,64})\s")


def _last_ips(out: bytes) -> dict:
    """ip -> user from `last -i` output (only lines whose third column is an IP address)."""
    ips = {}
    for line in _text(out).splitlines()[:5000]:
        m = RE_LAST.match(line)
        if not m or m.group(1) in ("reboot", "shutdown", "wtmp", "btmp"):
            continue
        try:
            ip = ipaddress.ip_address(m.group(3))
        except ValueError:
            continue
        if ip.is_unspecified or ip.is_loopback:
            continue
        ips.setdefault(str(ip), m.group(1))
    return ips


def area_logins(run: Run) -> dict:
    """Login source IPs from `last` (wtmp). The first run only records; an IP not seen before is medium and stays
    reported for a week (or until acknowledged). Failed logins (btmp) are readable only by root."""
    exe = ind_tool("last")
    if exe is None:
        return area_result("missing-tool", "last is not installed")
    code, out, _ = ind_run([exe, "-F", "-w", "-i", "-n", "2000"], timeout=30, limit=4 << 20)
    if code != 0:
        return area_result("denied" if code == 1 else "error", f"last exited with {code}")
    ips = _last_ips(out)
    known = run.known.get("login_ips") if isinstance(run.known.get("login_ips"), dict) else None
    first = run.first or known is None
    known = dict(known or {})
    for ip, user in sorted(ips.items()):
        if ip not in known:
            known[ip] = 0 if first else int(run.now)
        since = known[ip]
        if since and run.now - since < LOGIN_NEW_DAYS:
            run.find("logins", "new-login-ip", "medium", f"login:{ip}", _sha(ip.encode()), "",
                     f"login of {user} from {ip}, not seen before")
    if len(known) > 5000:
        known = dict(sorted(known.items(), key=lambda kv: -kv[1])[:5000])
    run.known["login_ips"] = known
    parts = []
    if run.as_root:
        lastb = ind_tool("lastb")
        if lastb:
            code, out, _ = ind_run([lastb, "-F", "-w", "-i", "-n", "5000"], timeout=30, limit=4 << 20)
            n = len(_text(out).splitlines()) if code == 0 else 0
            parts.append(("failed logins", "ok" if code == 0 else "error"))
            if code == 0:
                return area_result("ok", f"{len(ips)} source IP(s), {n} failed login line(s)", "all", parts)
    else:
        parts.append(("failed logins", "needs-root"))
    return area_result("ok", f"{len(ips)} source IP(s)", "all", parts)


# ---- magento_db (switch)

RE_PHP_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<comment>//[^\n]{0,4000}|\#[^\n]{0,4000}|/\*(?:[^*]|\*(?!/)){0,20000}\*/)
  | (?P<open><\?php\b)
  | (?P<close>\?>)
  | (?P<sq>'(?:[^'\\]|\\.){0,4000}')
  | (?P<dq>"(?:[^"\\$]|\\[\\"nrt$]){0,4000}")
  | (?P<num>-?\d{1,18})
  | (?P<word>[A-Za-z_]{1,20})
  | (?P<arrow>=>)
  | (?P<punct>[\[\](),;])
""", re.X | re.S)
PHP_WORDS = {"return": "return", "array": "array", "true": True, "false": False, "null": None}
DQ_ESC = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "$": "$"}


def _php_tokens(text: str) -> list | None:
    """Tokens of the env.php subset (literals, arrays, `return`); None on anything else (getenv(), constants,
    concatenation, heredoc…): the parser never guesses."""
    out, pos = [], 0
    while pos < len(text):
        m = RE_PHP_TOKEN.match(text, pos)
        if m is None or len(out) > 200000:
            return None
        pos = m.end()
        kind = m.lastgroup
        v = m.group()
        if kind in ("ws", "comment", "open", "close"):
            continue
        if kind == "sq":
            out.append(("str", re.sub(r"\\([\\'])", r"\1", v[1:-1])))
        elif kind == "dq":
            out.append(("str", re.sub(r'\\([\\"nrt$])', lambda e: DQ_ESC[e.group(1)], v[1:-1])))
        elif kind == "num":
            out.append(("val", int(v)))
        elif kind == "word":
            w = v.lower()
            if w not in PHP_WORDS:
                return None
            out.append(("kw", w) if w in ("return", "array") else ("val", PHP_WORDS[w]))
        else:
            out.append((v, v))
    return out


def _php_value(toks: list, i: int, depth: int = 0):
    """(value, next index) for the literal or array at toks[i]; raises ValueError on anything unexpected."""
    if depth > 30 or i >= len(toks):
        raise ValueError
    kind, v = toks[i]
    if kind in ("str", "val"):
        return v, i + 1
    if kind == "[" or (kind == "kw" and v == "array" and i + 1 < len(toks) and toks[i + 1][0] == "("):
        end = "]" if kind == "[" else ")"
        i += 1 if kind == "[" else 2
        out, n = {}, 0
        while True:
            if i >= len(toks):
                raise ValueError
            if toks[i][0] == end:
                return out, i + 1
            first, i = _php_value(toks, i, depth + 1)
            if i < len(toks) and toks[i][0] == "=>":
                if isinstance(first, (dict, list)) or first is None:
                    raise ValueError
                val, i = _php_value(toks, i + 1, depth + 1)
                out[str(first)] = val
            else:
                out[str(n)] = first
                n += 1
            if i < len(toks) and toks[i][0] == ",":
                i += 1
            elif i >= len(toks) or toks[i][0] != end:
                raise ValueError
    raise ValueError


def parse_env_php(text: str) -> dict | None:
    """The default DB connection of a Magento app/etc/env.php, read as text (never run): {host, port, socket,
    dbname, username, password, table_prefix}; None when the file holds anything outside a plain array literal."""
    if len(text) > 1 << 20:
        return None
    toks = _php_tokens(text)
    if not toks or toks[0] != ("kw", "return"):
        return None
    try:
        tree, i = _php_value(toks, 1)
    except (ValueError, RecursionError):
        return None
    if toks[i:] not in ([(";", ";")], []):
        return None
    db = tree.get("db") if isinstance(tree, dict) else None
    conn = db.get("connection", {}).get("default") if isinstance(db, dict) and isinstance(
        db.get("connection"), dict) else None
    if not isinstance(conn, dict):
        return None
    host = str(conn.get("host") or "localhost")
    port, socket_ = str(conn.get("port") or ""), ""
    if host.startswith("/"):
        host, socket_ = "localhost", host
    elif host.startswith("[") and "]" in host:              # [::1] or [::1]:3307
        host, rest = host[1:].split("]", 1)
        if rest.startswith(":"):
            port = rest[1:]
    elif ":" in host:
        host, rest = host.split(":", 1)
        if rest.startswith("/"):
            socket_ = rest
        else:
            port = rest
    return {"host": host, "port": port, "socket": socket_, "dbname": str(conn.get("dbname") or ""),
            "username": str(conn.get("username") or ""), "password": str(conn.get("password") or ""),
            "table_prefix": str(db.get("table_prefix") or "")}


MAGENTO_QUERIES = (
    ("core_config_data",
     "SELECT CONCAT_WS(':', path, scope, scope_id), HEX(LEFT(value, 16384)) FROM {p}core_config_data "
     "WHERE path IN ('design/head/includes', 'design/footer/absolute_footer') OR path LIKE '%/head/%script%' "
     "LIMIT 2000"),
    ("cms_block",
     "SELECT CONCAT_WS(':', block_id, identifier), HEX(LEFT(content, 16384)) FROM {p}cms_block "
     "WHERE content LIKE '%<script%' OR content LIKE '%eval(%' OR content LIKE '%atob(%' "
     "OR content LIKE '%fromCharCode%' LIMIT 2000"),
    ("cms_page",
     "SELECT CONCAT_WS(':', page_id, identifier), HEX(LEFT(content, 16384)) FROM {p}cms_page "
     "WHERE content LIKE '%<script%' OR content LIKE '%eval(%' OR content LIKE '%atob(%' "
     "OR content LIKE '%fromCharCode%' OR content LIKE '%<iframe%' LIMIT 2000"),
    # probe 1.8: the other places a skimmer or a template-filter RCE hides
    ("layout_update",
     "SELECT CONCAT_WS(':', layout_update_id, handle), HEX(LEFT(xml, 16384)) FROM {p}layout_update "
     "WHERE xml LIKE '%<script%' OR xml LIKE '%eval(%' OR xml LIKE '%atob(%' OR xml LIKE '%fromCharCode%' "
     "OR xml LIKE '%<iframe%' OR xml LIKE '%Callback%' OR xml LIKE '%getTemplateFilter%' LIMIT 2000"),
    ("widget_instance",
     "SELECT CONCAT_WS(':', instance_id, instance_type), HEX(LEFT(widget_parameters, 16384)) "
     "FROM {p}widget_instance WHERE widget_parameters LIKE '%<script%' OR widget_parameters LIKE '%eval(%' "
     "OR widget_parameters LIKE '%atob(%' OR widget_parameters LIKE '%fromCharCode%' "
     "OR widget_parameters LIKE '%<iframe%' OR widget_parameters LIKE '%getTemplateFilter%' LIMIT 2000"),
    ("email_template",
     "SELECT CONCAT_WS(':', template_id, template_code), HEX(LEFT(template_text, 16384)) FROM {p}email_template "
     "WHERE template_text LIKE '%<script%' OR template_text LIKE '%getTemplateFilter%' "
     "OR template_text LIKE '%Callback%' OR template_text LIKE '%<iframe%' LIMIT 2000"),
    # an integration made in the last 30 days that may use the whole API: each row is a finding (no content scan)
    ("integration",
     "SELECT CONCAT_WS(':', i.integration_id, i.name), HEX(CONCAT_WS(' ', i.created_at, i.email)) "
     "FROM {p}integration i JOIN {p}authorization_role r ON r.user_id = i.integration_id AND r.user_type = 1 "
     "JOIN {p}authorization_rule a ON a.role_id = r.role_id AND a.resource_id = 'Magento_Backend::all' "
     "AND a.permission = 'allow' WHERE i.created_at > NOW() - INTERVAL 30 DAY LIMIT 100"),
)
# tables whose every returned row is the finding itself
DB_ROW_RULES = {"integration": ("db-integration-all-resources",
                                "integration made in the last 30 days with access to all API resources")}
# tables a site may not have (older Magento, module removed): failing them alone is not an error
DB_OPTIONAL = ("layout_update", "widget_instance", "email_template", "integration")
READ_ONLY = "SET SESSION TRANSACTION READ ONLY;\n"
RE_DB_NAME = re.compile(r"^[A-Za-z0-9_$-]{1,64}$")
RE_DB_PREFIX = re.compile(r"^[A-Za-z0-9_]{0,32}$")
RE_DB_HOST = re.compile(r"[a-z0-9][a-z0-9.-]{0,252}|[0-9a-f:]{2,39}")       # fullmatch, lower case
# env.php belongs to the site: its host must be this machine (or listed in config.json indicators.db_hosts), so
# the root client never connects anywhere a tenant chose
DB_LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
DB_SOCKET_DIRS = ("/run/", "/var/lib/mysql/")             # after realpath (/var/run is a link to /run)
DB_SOCKETS = ("/run/mysqld/mysqld.sock", "/var/run/mysqld/mysqld.sock", "/var/lib/mysql/mysql.sock",
              "/run/mysql/mysql.sock")


def _db_uids() -> set:
    """Owners a MySQL socket and its directories may have: root and the mysql user."""
    uids = {0}
    try:
        uids.add(pwd.getpwnam("mysql").pw_uid)
    except KeyError:
        pass
    return uids


def trusted_socket(path: str) -> str | None:
    """The real path of a MySQL socket the probe may connect to: absolute, under DB_SOCKET_DIRS, a socket owned by
    root or mysql in directories that only root or mysql own and no group or other can write. None otherwise."""
    if not path.startswith("/") or "\0" in path or len(path) > 200:
        return None
    real = os.path.realpath(path)
    if not real.startswith(DB_SOCKET_DIRS):
        return None
    uids = _db_uids()
    try:
        st = os.lstat(real)
        if not stat.S_ISSOCK(st.st_mode) or st.st_uid not in uids:
            return None
        d = os.path.dirname(real)
        while True:
            st = os.lstat(d)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid not in uids or st.st_mode & 0o022:
                return None
            if d == "/":
                return real
            d = os.path.dirname(d)
    except OSError:
        return None


def trusted_listener(host: str, port: int, proc: str = "/proc") -> bool:
    """A local TCP port is a database the probe may log in to only when it is listened on, and only by root or the
    mysql user (any user can listen on 127.0.0.1:3307, or on 3306 while MySQL is down, and collect the shop's
    password from the root client). Listeners on the address itself or on the wildcard count.
    Root here includes docker-proxy: a port published by Docker is listened on by root, so whoever can start
    containers (the docker group, root in all but name) can pass this check; such users are trusted anyway."""
    ip = ipaddress.ip_address(host)
    uids = _db_uids()
    found = [x for x in _sockets(proc) if x["state"] == TCP_LISTEN and x["local"][1] == port
             and (x["local"][0] == ip or x["local"][0].is_unspecified)]
    return bool(found) and all(x["uid"] in uids for x in found)


def db_target(db: dict, allowed=(), proc: str = "/proc") -> tuple[dict | None, str]:
    """({"socket": path} or {"host", "port"}, "") for a local database, or (None, reason). "localhost" means the
    default socket when one is trusted, else TCP to 127.0.0.1. A local TCP port must be listened on by root or
    mysql (trusted_listener); a host listed by hand in config.json (indicators.db_hosts) is taken as it is."""
    port = db["port"] or "3306"
    if not (port.isdigit() and 0 < int(port) < 65536):
        return None, "unexpected database port"
    if db["socket"]:
        real = trusted_socket(db["socket"])
        return ({"socket": real}, "") if real else (None, "database socket not trusted")
    host = db["host"].lower().rstrip(".")
    extra = [h.lower() for h in allowed if isinstance(h, str) and RE_DB_HOST.fullmatch(h.lower())]
    if not RE_DB_HOST.fullmatch(host) or (host not in DB_LOCAL_HOSTS and host not in extra):
        return None, "database host not local"
    if host == "localhost":
        for s in DB_SOCKETS:
            real = trusted_socket(s)
            if real:
                return {"socket": real}, ""
        host = "127.0.0.1"
    if host in DB_LOCAL_HOSTS and not trusted_listener(host, int(port), proc):
        return None, f"no database of root or mysql listens on port {int(port)}"
    return {"host": host, "port": str(int(port))}, ""
RE_SCRIPT_SRC = re.compile(r"<script\b[^>]{0,500}?\bsrc\s{0,5}=\s{0,5}\\?[\"']?\s{0,5}(?:https?:)?//([A-Za-z0-9.-]{1,253})",
                           re.I)
DB_JS_RULES = (("db-eval", re.compile(r"\beval\s{0,5}\(")), ("db-atob", re.compile(r"\batob\s{0,5}\(")),
               ("db-fromcharcode", re.compile(r"String\s{0,5}\.\s{0,5}fromCharCode", re.I)),
               # CVE-2022-24086 style: a template directive that reaches the filter's callbacks
               ("db-template-callback", re.compile(r"getTemplateFilter|addAfterFilterCallback|filter\.callback",
                                                   re.I)))
RE_IFRAME_SRC = re.compile(r"<iframe\b[^>]{0,500}?\bsrc\s{0,5}=\s{0,5}\\?[\"']?\s{0,5}(?:https?:)?//([A-Za-z0-9.-]{1,253})",
                           re.I)
DB_HOST_RULES = ("db-external-script", "db-external-iframe")
DB_SEVERITY = {"db-devtools-check": "medium"}
# any eval( or fromCharCode in the DB is already a row of its own (db-eval, db-fromcharcode)
DB_JS_COVERED = ("js-eval-decode", "js-fromcharcode-long")
# Hosts that serve only their owner's code. Multi-tenant hosts (storage.googleapis.com, cdn.jsdelivr.net, unpkg.com:
# anybody's files) are not here: a shop that loads from them allows them per server in Sentinel, knowingly.
SCRIPT_HOSTS = ("google-analytics.com", "googletagmanager.com", "www.google.com", "apis.google.com", "www.gstatic.com",
                "gstatic.com", "ajax.googleapis.com",
                "maps.googleapis.com", "fonts.googleapis.com",
                "googleadservices.com", "doubleclick.net", "facebook.net", "hotjar.com", "stripe.com", "paypal.com",
                "paypalobjects.com", "braintreegateway.com", "klarna.com", "cookiebot.com", "cookielaw.org",
                "onetrust.com", "trustpilot.com", "bing.com", "clarity.ms", "tiktok.com", "pinterest.com",
                "cdnjs.cloudflare.com", "challenges.cloudflare.com", "code.jquery.com", "youtube.com", "vimeo.com",
                "recaptcha.net", "hcaptcha.com", "adobe.com", "typekit.net", "fontawesome.com", "zendesk.com",
                "tawk.to", "mollie.com", "adyen.com", "checkout.com", "sentry.io", "newrelic.com", "nr-data.net")


def _allowed_host(host: str, extra) -> bool:
    host = host.lower().rstrip(".")
    allowed = list(SCRIPT_HOSTS) + [h.lower() for h in extra if isinstance(h, str)]
    return any(host == a or host.endswith("." + a) for a in allowed)


def _opt_value(v: str) -> str | None:
    """A value for the [client] option file, double-quoted; None when it holds a character that file format
    cannot carry safely (newline, quote)."""
    if any(c in v for c in '\n\r"\0'):
        return None
    return '"' + v.replace("\\", "\\\\") + '"'


def _scrub(text: str, secret: str) -> str:
    """The DB password itself never leaves, even when a CMS block happens to quote it."""
    return text.replace(secret, "***") if len(secret) >= 4 else text


def db_scan(text: str, where: str, extra_hosts=()) -> list[tuple[str, str, int, str]]:
    """(rule, detail, offset, host) for one CMS/config value; host only for db-external-script, one per host.
    The global allow-list is applied here; the server's own list is applied by Sentinel when it ingests."""
    out = []
    for rule, rx, what in (("db-external-script", RE_SCRIPT_SRC, "script"),
                           ("db-external-iframe", RE_IFRAME_SRC, "iframe")):
        hosts = set()
        for m in rx.finditer(text):
            host = m.group(1).lower().rstrip(".")
            if host in hosts or _allowed_host(host, extra_hosts):
                continue
            hosts.add(host)
            out.append((rule, f"{where}: {what} from {host}", m.start(), host))
            if len(hosts) >= 5:
                break
    for rule, rx in DB_JS_RULES:
        m = rx.search(text)
        if m:
            out.append((rule, where, m.start(), ""))
    for rule, _sev, off in scan_js(text):          # the skimmer rules of .js files, named db-<rule> here
        if rule not in DB_JS_COVERED:
            out.append(("db-" + rule[3:], where, off, ""))
    return out


def magento_db(root: str, budget: Budget, tmp_dir: str, extra_hosts=(), db_hosts=(),
               proc: str = "/proc") -> tuple[dict, list[dict]]:
    """Read-only check of one Magento DB: (area_result, findings as dicts without key).

    The client reads only the option file written here: --defaults-file comes first (no /etc/mysql/my.cnf, no
    root's ~/.my.cnf), HOME is an empty directory and MYSQL_TEST_LOGIN_FILE is /dev/null (no ~/.mylogin.cnf),
    user and password are always written (nothing falls through from elsewhere), and the target is a trusted
    local socket or a local address (db_target), so root's or the shop's credentials never go to another host."""
    raw = safe_read(root, "app/etc/env.php", 1 << 20)
    if raw is None:
        return area_result("empty", "no app/etc/env.php"), []
    db = parse_env_php(_text(raw))
    if db is None:
        return area_result("error", "app/etc/env.php is not a plain array (not parsed)"), []
    if not (RE_DB_NAME.match(db["dbname"]) and RE_DB_PREFIX.match(db["table_prefix"])):
        return area_result("error", "unexpected database name or prefix"), []
    target, why = db_target(db, db_hosts, proc)
    if target is None:
        return area_result("error", why), []
    exe = ind_tool("mysql") or ind_tool("mariadb")
    if exe is None:
        return area_result("missing-tool", "mysql client not installed"), []
    values = {"user": db["username"], "password": db["password"]}
    values.update(target)
    lines = ["[client]"]
    for k, v in values.items():
        q = _opt_value(v)
        if q is None:
            return area_result("error", "unsupported character in the database settings"), []
        lines.append(f"{k}={q}")
    protocol = "--protocol=SOCKET" if "socket" in target else "--protocol=TCP"
    os.makedirs(tmp_dir, mode=0o700, exist_ok=True)
    fd, opt = tempfile.mkstemp(prefix=".my-", suffix=".cnf", dir=tmp_dir)        # 0600
    home = None
    findings, failed = [], []
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(lines) + "\n")
        home = tempfile.mkdtemp(prefix=".home-", dir=tmp_dir)                   # 0700, empty
        env = dict(CMD_ENV, HOME=home, MYSQL_TEST_LOGIN_FILE="/dev/null")
        for table, sql in MAGENTO_QUERIES:
            left = min(60.0, budget.remaining())
            if budget.spent() or left < 5:
                return area_result("ok", PARTIAL), findings
            # --local-infile=0: the server must never be able to ask this (root) client for a local file
            code, out, err = ind_run([exe, f"--defaults-file={opt}", protocol, "--local-infile=0", "--batch",
                                      "--raw", "--skip-column-names", "--connect-timeout=3", db["dbname"]],
                                     timeout=left, limit=16 << 20, env=env,
                                     stdin=(READ_ONLY + sql.format(p=db["table_prefix"]) + ";\n").encode())
            if code != 0:
                failed.append(table)
                continue
            for line in _text(out).splitlines():
                ident, _, hexed = line.partition("\t")
                try:
                    text = _text(bytes.fromhex(hexed))
                except ValueError:
                    continue
                where = _scrub(f"{table}:{ident[:200]}", db["password"])
                sha = _sha(text.encode("latin-1"))
                text = _scrub(text, db["password"])
                if table in DB_ROW_RULES:
                    rule, why = DB_ROW_RULES[table]
                    findings.append({"rule": rule, "severity": "high", "path": f"db:{db['dbname']}:{where}",
                                     "sha256": sha, "snippet": "", "detail": f"{where}: {why}, {text[:100]}",
                                     "host": ""})
                    continue
                for rule, detail, off, host in db_scan(text, where, extra_hosts):
                    # one row per host: the path names it, so two hosts in one block are two keys
                    kind = " iframe " if rule == "db-external-iframe" else " script "
                    path = f"db:{db['dbname']}:{where}" + (kind + host if host else "")
                    findings.append({"rule": rule, "severity": DB_SEVERITY.get(rule, "high"), "path": path,
                                     "sha256": sha, "snippet": snippet(text, off), "detail": detail, "host": host})
    finally:
        try:
            os.unlink(opt)
        except OSError:
            pass
        if home:
            shutil.rmtree(home, ignore_errors=True)
    core = [t for t, _ in MAGENTO_QUERIES if t not in DB_OPTIONAL]
    if all(t in failed for t in core):
        return area_result("error", "the database could not be queried"), findings
    reason = f"database {db['dbname']} checked" + (f"; failed: {', '.join(failed)}" if failed else "")
    return area_result("ok", reason), findings


def _magento_roots(roots: list) -> list[str]:
    """The roots themselves and their direct subdirectories (~/www holding several shops) that have
    app/etc/env.php."""
    out = []
    for r in roots:
        r = str(r)
        cands = [r] + [f"{r.rstrip('/')}/{n}" for n in (_list_dir(r, 200) or []) if not n.startswith(".")]
        for c in cands:
            try:
                fd = open_dir(c)
            except OSError:
                continue
            try:
                os.stat("app/etc/env.php", dir_fd=fd, follow_symlinks=False)
                out.append(c)
            except OSError:
                pass
            finally:
                os.close(fd)
            if len(out) >= 20:
                return out
    return out


def area_magento_db(run: Run) -> dict:
    shops = _magento_roots(run.roots)
    if not shops:
        return area_result("empty", "no Magento app/etc/env.php in the project roots")
    tmp_dir = os.path.join(run.state.dir, "tmp")
    extra = run.ind.get("script_hosts") if isinstance(run.ind.get("script_hosts"), list) else ()
    db_hosts = run.ind.get("db_hosts") if isinstance(run.ind.get("db_hosts"), list) else ()
    parts, statuses, reasons = [], [], []
    for shop in shops:
        res, found = magento_db(shop, run.budget, tmp_dir, extra, db_hosts, run.proc)
        parts.append((shop, res["status"]))
        statuses.append(res["status"])
        if res["status"] not in ("ok", "empty"):
            reasons.append(res["reason"])
        for f in found:
            run.find("magento_db", f["rule"], f["severity"], f["path"], f["sha256"], f["snippet"], f["detail"],
                     baseline=run.first, host=f.get("host", ""))
        if res["reason"] == PARTIAL:
            return area_result("ok", PARTIAL, "all", parts)
    status = "ok" if "ok" in statuses else statuses[0]
    reason = f"{statuses.count('ok')} of {len(shops)} shop database(s) checked"
    if reasons:
        reason += f"; {reasons[0]}"
    return area_result(status, reason, "all", parts)


# ---- integrity (probe 1.8): package checksums of the binaries backdoors replace (Ebury: sshd, libkeyutils; xz:
# liblzma) and a catalogue of the places persistence hides that the other areas do not read. Package checksums and
# the SUID walk are heavy: once a week (INTEG_HEAVY_DAYS), their findings repeated from the memory in between.
INTEG_PKGS = ("openssh-server", "openssh-client", "openssh-sftp-server", "sudo", "libpam-modules",
              "libpam-modules-bin", "libpam0g", "libpam-runtime", "libkeyutils1", "libc6", "libc-bin", "liblzma5",
              "libsystemd0", "libselinux1", "passwd", "login", "util-linux", "procps", "coreutils")
INTEG_RPMS = ("openssh-server", "openssh-clients", "sudo", "pam", "keyutils-libs", "glibc", "xz-libs",
              "systemd-libs", "shadow-utils", "util-linux", "procps-ng", "coreutils")
INTEG_DPKG = "/var/lib/dpkg/info"
INTEG_FS = "/"                         # package paths are relative to it (tests point it at a fake tree)
INTEG_SKIP = ("usr/share/doc/", "usr/share/man/", "usr/share/locale/", "usr/share/info/", "usr/share/lintian/")
INTEG_MAX_BYTES = 256 << 20            # read per weekly package check
INTEG_FILE_MAX = 64 << 20
INTEG_HEAVY_DAYS = 7 * 86400
INTEG_NEW_DAYS = 7 * 86400             # a new catalogue item stays reported this long (or until acknowledged)
INTEG_LINGER = "/var/lib/systemd/linger"
INTEG_PROC_CORE = "sys/kernel/core_pattern"
INTEG_USR_LOCAL = "/usr/local/lib/systemd"
INTEG_HOME = "/home"
INTEG_SUID_MAX = 200000                # entries looked at per weekly SUID walk
CORE_HANDLERS = ("systemd-coredump", "apport", "abrt-hook-ccpp", "core_handler", "sbd-coredump")
# rule -> (severity when new, ATT&CK id)
INTEG_RULES = {
    "pam-exec": ("high", "T1556.003"), "sshd-authorized-keys-command": ("high", "T1098.004"),
    "sshd-force-command": ("medium", "T1098.004"), "udev-run": ("high", "T1546.017"),
    "modprobe-install": ("high", "T1547.006"), "apt-hook": ("medium", "T1546.016"),
    "ld-so-conf-dir": ("medium", "T1574.006"), "systemd-generator": ("high", "T1543.002"),
    "user-linger": ("medium", "T1543.002"), "core-pattern-pipe": ("high", "T1546"),
    "suid-file": ("high", "T1548.001"), "file-capabilities": ("medium", "T1548"),
    "git-hook": ("medium", "T1546"), "package-file-changed": ("high", "T1554"),
}
INTEG_ALWAYS = ("core-pattern-pipe", "suid-file", "package-file-changed")    # reported whether new or not
RE_LDSO_DIR = re.compile(r"^/[^\s]{1,500}$")


def _integ_lines(path: str, limit: int = 256 << 10) -> list[str]:
    got = _read_file(path, limit)
    return _lines(_text(got[0]), 2000) if got else []


def _integ_dir(path: str, suffix: str = "", limit: int = 300) -> list[str]:
    return [f"{path}/{n}" for n in (_list_dir(path, limit) or []) if not n.startswith(".") and n.endswith(suffix)]


def integ_catalogue(run: Run, parts: list) -> list[tuple[str, str, str]]:
    """(rule, path, item) of the persistence places. item is what makes the entry (a line, a file name)."""
    etc = IND_ETC
    out = []
    for path in _integ_dir(f"{etc}/pam.d"):
        for line in _integ_lines(path):
            if "pam_exec" in line:
                out.append(("pam-exec", path, line))
    if os.path.isdir(f"{etc}/pam.d") and _list_dir(f"{etc}/pam.d") is None:
        parts.append(("PAM configuration", "denied"))
    sshd = [f"{etc}/ssh/sshd_config"] + _integ_dir(f"{etc}/ssh/sshd_config.d", ".conf")
    if _read_file(sshd[0], 256 << 10) is None and os.path.exists(sshd[0]):
        parts.append(("sshd_config", "needs-root" if not run.as_root else "denied"))
    for path in sshd:
        for line in _integ_lines(path):
            word = line.split(None, 1)
            if len(word) == 2 and word[0].lower() == "authorizedkeyscommand" and word[1].strip().lower() != "none":
                out.append(("sshd-authorized-keys-command", path, line))
            elif len(word) == 2 and word[0].lower() == "forcecommand" and word[1].strip().lower() != "internal-sftp":
                out.append(("sshd-force-command", path, line))
    for d in (f"{etc}/udev/rules.d",):
        for path in _integ_dir(d, ".rules"):
            for line in _integ_lines(path):
                if re.search(r"\b(?:RUN|PROGRAM)\s{0,3}\+?=", line):
                    out.append(("udev-run", path, line))
    for path in _integ_dir(f"{etc}/modprobe.d", ".conf"):
        for line in _integ_lines(path):
            if line.startswith("install ") and not re.fullmatch(r"install\s+\S+\s+/bin/(?:true|false)", line):
                out.append(("modprobe-install", path, line))
    for path in _integ_dir(f"{etc}/apt/apt.conf.d"):
        for line in _integ_lines(path):
            if re.search(r"(?:Pre|Post)-Invoke(?:-Success)?", line, re.I):
                out.append(("apt-hook", path, line))
    for path in [f"{etc}/ld.so.conf"] + _integ_dir(f"{etc}/ld.so.conf.d", ".conf"):
        for line in _integ_lines(path):
            if RE_LDSO_DIR.match(line):
                out.append(("ld-so-conf-dir", path, line))
    for d in (f"{etc}/systemd/system-generators", f"{etc}/systemd/user-generators",
              f"{INTEG_USR_LOCAL}/system-generators", f"{INTEG_USR_LOCAL}/user-generators"):
        for path in _integ_dir(d):
            out.append(("systemd-generator", path, os.path.basename(path)))
    for path in _integ_dir(INTEG_LINGER):
        out.append(("user-linger", path, os.path.basename(path)))
    for root in _magento_roots(run.roots) + [str(r) for r in run.roots]:
        for path in _integ_dir(f"{root.rstrip('/')}/.git/hooks", limit=100):
            if not path.endswith(".sample"):
                out.append(("git-hook", path, os.path.basename(path)))
    return sorted(set(out))


def integ_core_pattern(run: Run) -> list[tuple[str, str, str]]:
    raw = _proc_read(os.path.join(run.proc, INTEG_PROC_CORE), 4096)
    text = _text(raw or b"").strip()
    if not text.startswith("|"):
        return []
    prog = os.path.basename(text[1:].split()[0]) if text[1:].split() else ""
    if prog in CORE_HANDLERS:
        return []
    return [("core-pattern-pipe", "/proc/sys/kernel/core_pattern", text[:300])]


def _md5_file(path: str) -> tuple[str, int] | None:
    fd = None
    try:
        fd = open_regular(path)
        if fd is None:
            return None
        st = os.fstat(fd)
        if st.st_size > INTEG_FILE_MAX:
            return None
        h = hashlib.md5(usedforsecurity=False)
        while chunk := os.read(fd, 1 << 20):
            h.update(chunk)
        return h.hexdigest(), st.st_size
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)


def integ_packages(run: Run) -> tuple[list[tuple[str, str, str]], str, str]:
    """(changed files as (rule, path, detail), status, reason): dpkg md5sums, else rpm -V, else missing-tool."""
    try:
        names = os.listdir(INTEG_DPKG)
    except OSError:
        names = None
    out = []
    if names is not None:
        want = {}
        for n in names:
            if n.endswith(".md5sums"):
                pkg = n[:-8].split(":", 1)[0]
                if pkg in INTEG_PKGS:
                    want[n] = pkg
        read, checked, unread = 0, 0, 0
        for n, pkg in sorted(want.items()):
            got = _read_file(f"{INTEG_DPKG}/{n}", 4 << 20)
            for line in _text(got[0]).splitlines() if got else []:
                md5, _, rel = line.partition("  ")
                if len(md5) != 32 or not rel or rel.startswith(INTEG_SKIP):
                    continue
                if read > INTEG_MAX_BYTES or run.budget.spent():
                    return out, "ok", f"partial: {checked} package file(s) checked"
                path = os.path.join(INTEG_FS, rel)
                got_md5 = _md5_file(path)
                if got_md5 is None:
                    unread += os.path.lexists(path)
                    continue
                checked += 1
                read += got_md5[1]
                if got_md5[0] != md5.lower():
                    out.append(("package-file-changed", "/" + rel.lstrip("/"),
                                f"{pkg}: the file differs from the installed package (dpkg md5sums)"))
        reason = f"{checked} file(s) of {len(want)} package(s) checked against dpkg md5sums"
        if unread:
            reason += f"; {unread} not readable"
        return out, "ok", reason
    rpm = ind_tool("rpm")
    if rpm is None:
        return [], "missing-tool", "no dpkg or rpm database: package files not checked"
    code, raw, _ = ind_run([rpm, "-V", "--nomtime", *INTEG_RPMS], timeout=min(120.0, run.budget.remaining()),
                           limit=1 << 20)
    for line in _text(raw).splitlines():
        flags, _, rest = line.partition(" ")
        rest = rest.strip()
        if len(flags) >= 9 and flags[2] == "5" and not rest.startswith("c ") and rest.split()[-1:]:
            out.append(("package-file-changed", rest.split()[-1], "the file differs from the installed package (rpm -V)"))
    return out[:200], "ok", "package files checked with rpm -V"


def integ_suid(run: Run, notes: list) -> list[tuple[str, str, str]]:
    """SUID/SGID files and files with capabilities under the web roots, the tmp folders and /home."""
    out, seen = [], [0]
    tops = [str(r) for r in run.roots] + list(IND_TMP_DIRS) + [INTEG_HOME]
    for top in tops:
        try:
            rfd = open_dir(top)
        except OSError:
            continue
        try:
            for dirpath, dirnames, filenames, dfd in os.fwalk(".", follow_symlinks=False, dir_fd=rfd,
                                                                onerror=lambda e: None):
                dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", ".cache", "proc")]
                for name in filenames:
                    seen[0] += 1
                    if seen[0] > INTEG_SUID_MAX or run.budget.spent():
                        notes.append(f"SUID walk stopped after {seen[0] - 1} files")
                        return out
                    try:
                        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    path = os.path.normpath(os.path.join(top, dirpath, name))
                    if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                        out.append(("suid-file", path, f"mode {oct(st.st_mode & 0o7777)} owner uid {st.st_uid}"))
                    elif st.st_size and st.st_mode & 0o111:
                        try:
                            os.getxattr(f"/proc/self/fd/{dfd}/{name}", "security.capability", follow_symlinks=False)
                            out.append(("file-capabilities", path, "file capabilities set"))
                        except OSError:
                            pass
        finally:
            os.close(rfd)
    return out


def area_integrity(run: Run) -> dict:
    first = run.first or "integrity" not in run.known
    known = run.known.setdefault("integrity", {})
    items = known.get("items") if isinstance(known.get("items"), dict) else {}
    parts: list = []
    heavy_due = run.now - (known.get("heavy_at") or 0) >= INTEG_HEAVY_DAYS
    found = integ_catalogue(run, parts) + integ_core_pattern(run)
    if heavy_due:
        pkgs, status, preason = integ_packages(run)
        notes: list = []
        heavy = pkgs + integ_suid(run, notes)
        preason = "; ".join([preason] + notes)
        known["heavy"] = [list(h) for h in heavy[:500]]
        known["heavy_reason"] = [status, preason]
        if not run.budget.spent():
            known["heavy_at"] = run.now
    else:
        heavy = [tuple(h) for h in known.get("heavy", []) if isinstance(h, list) and len(h) == 3]
        status, preason = (known.get("heavy_reason") or ["ok", ""])[:2]
    if status != "ok":
        parts.append(("package checksums", status))
    if not run.as_root:
        parts += [("other users' homes (SUID walk)", "needs-root"), ("root-only configuration", "needs-root")]
    new_items = {}
    for rule, path, item in found + heavy:
        sev, attack = INTEG_RULES.get(rule, ("medium", "T1546"))
        h = _sha(f"{rule}|{path}|{item}".encode("utf-8", "replace"))
        since = items.get(h)
        if not isinstance(since, (int, float)):
            since = 0 if first else run.now           # 0: there at the baseline
        new_items[h] = since
        always = rule in INTEG_ALWAYS
        recent = since and run.now - since < INTEG_NEW_DAYS
        if not (always or recent):
            continue
        detail = item if rule in ("package-file-changed", "suid-file", "file-capabilities") else ""
        run.find("integrity", rule, sev, path, h, "" if detail else snippet(item, 0),
                 f"{detail + '; ' if detail else ''}ATT&CK {attack}", baseline=always and not since)
    known["items"] = dict(list(new_items.items())[:5000])
    reason = f"{len(found) + len(heavy)} item(s)"
    if preason:
        reason += f"; {preason}"
    if not heavy_due:
        reason += "; package checksums and SUID walk weekly"
    return area_result("ok", reason, "all" if run.as_root else "own-user", parts)


AREAS = {a: _not_yet for a in IND_AREAS}
AREAS.update(crontab=area_crontab, persistence=area_persistence, system=area_system, processes=area_processes,
             network=area_network, webroot=area_webroot, tmp=area_tmp, logins=area_logins,
             magento_db=area_magento_db, javascript=area_javascript, integrity=area_integrity)


# ---- into the bundle

SEV_RANK = {"high": 0, "medium": 1, "low": 2}


def fit_payload(payload: dict, limit: int = IND_JSON_MAX) -> bytes:
    """indicators.json no bigger than `limit`: findings kept by severity (high first, new before baseline), the
    ones dropped added to "overflow"."""
    payload = dict(payload)
    findings = sorted(payload["findings"], key=lambda f: (SEV_RANK.get(f["severity"], 3), f["baseline"]))
    data = json.dumps(dict(payload, findings=findings), separators=(",", ":")).encode()
    if len(data) <= limit:
        return data
    if len(payload.get("hashes") or []) > 500:      # the file hashes give way before any finding does
        payload["hashes"] = payload["hashes"][:500]
        data = json.dumps(dict(payload, findings=findings), separators=(",", ":")).encode()
        if len(data) <= limit:
            return data
    keep, lo, hi = 0, 0, len(findings)
    while lo <= hi:                 # the most findings that fit
        mid = (lo + hi) // 2
        size = len(json.dumps(dict(payload, findings=findings[:mid],
                                   overflow=payload["overflow"] + len(findings) - mid), separators=(",", ":")))
        if size <= limit:
            keep, lo = mid, mid + 1
        else:
            hi = mid - 1
    out = dict(payload, findings=findings[:keep], overflow=payload["overflow"] + len(findings) - keep)
    data = json.dumps(out, separators=(",", ":")).encode()
    if len(data) > limit:           # the critical list alone is too big: keep what fits of it
        out["critical"] = out["critical"][:200]
        data = json.dumps(out, separators=(",", ":")).encode()
    return data


SAMPLE_BYTES = 64 << 10
SAMPLE_TEXT_CHECK = 8 << 10
SAMPLES_PER_BUNDLE = 20
SAMPLES_REMEMBERED = 5000


# a sample is never taken from a file whose name says it holds configuration or secrets: those stay hash-only
SAMPLE_DENY = ("wp-config*.php", "env.php*", "config.php", "config.inc.php", ".env*", "local.xml", "*.ini", "*.cnf",
               "*.conf", "settings.php", "settings.local.php", "parameters.yml", "parameters.yaml", "configuration.php",
               "*.pem", "*.key", "*.crt", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*", "id_ecdsa*", ".htpasswd",
               "auth.json", ".git-credentials", "*.sql", "*.sql.gz", "*.bak")


def sample_denied(name: str) -> bool:
    low = name.lower()
    return any(fnmatch.fnmatchcase(low, pat) for pat in SAMPLE_DENY)


def pick_samples(findings: list, state: IndState) -> dict:
    """sha256 -> first 64 KB of files a webshell rule flagged high (webroot only, text only: no NUL in the first
    8 KB), each content once ever (samples-sent.json), at most 20 per bundle. Opened like every other file:
    no symlink, regular files only. Each finding on such a file gets "sample": the sha256 of its sample (not the
    file's sha256 when the file is over 64 KB), so Sentinel can link the two."""
    sent = state.load("samples-sent.json")
    done = sent.get("sent") if isinstance(sent.get("sent"), dict) else {}
    out, tried, linked = {}, set(), {}
    for f in findings:
        if len(out) >= SAMPLES_PER_BUNDLE:
            break
        if f["area"] != "webroot" or f["severity"] != "high" or f["rule"] not in WEBSHELL_RULES:
            continue
        path = f["path"]
        if path in tried or not path.startswith("/"):
            continue
        tried.add(path)
        d, name = os.path.split(path)
        if sample_denied(name):
            continue
        try:
            dfd = open_dir(d)
        except OSError:
            continue
        try:
            head = _sample_head(name, dfd, f.get("sha256", ""))
        finally:
            os.close(dfd)
        if head is None:
            continue
        sha = _sha(head)
        linked[path] = sha              # Sentinel keeps samples 30 days: link earlier ones too
        if sha in done or sha in out:
            continue
        out[sha] = head
    for f in findings:
        if f["area"] == "webroot" and f["path"] in linked:
            f["sample"] = linked[f["path"]]
    if out:
        now = int(time.time())
        done.update({sha: now for sha in out})
        if len(done) > SAMPLES_REMEMBERED:
            done = dict(sorted(done.items(), key=lambda kv: -kv[1])[:SAMPLES_REMEMBERED])
        state.stage("samples-sent.json", {"sent": done})   # "sent" only once Sentinel answered 200
    return out


def _sample_head(name: str, dfd: int, want_sha: str) -> bytes | None:
    """First SAMPLE_BYTES of the file, secrets masked line by line, only when it is still the content the finding
    was about (its sha256 matches: a file swapped since the scan is not sent) and it is text."""
    try:
        fd = open_regular(name, dfd)
    except OSError:
        return None
    if fd is None:
        return None
    try:
        st = os.fstat(fd)
        if not want_sha or sha256_fd(fd, st.st_size) != want_sha:
            return None
        data = os.pread(fd, SAMPLE_BYTES, 0)
    except OSError:
        return None
    finally:
        os.close(fd)
    if not data or b"\0" in data[:SAMPLE_TEXT_CHECK]:
        return None
    return redact_lines(data.decode("latin-1")).encode("latin-1")[:SAMPLE_BYTES]


def indicator_bundle(cfg: dict, staging, state, roots, containers=None) -> dict | None:
    """When Sentinel switched indicators on: run them, write indicators.json (and samples/) into the bundle being
    built and one capability entry ind.<area> per area. Never fails the bundle. `containers` maps docker ids
    (12 hex) to names, to name the container behind a connection."""
    ind = cfg.get("indicators") if isinstance(cfg.get("indicators"), dict) else {}
    IndState(state).discard()           # memory staged by a bundle that never reached Sentinel (also when switched
    if not ind.get("enabled"):          # off since: a later switch-on must not commit it with another bundle)
        return None
    as_root = os.geteuid() == 0
    try:
        payload = run_indicators(cfg, state, as_root, Budget(), roots, containers=containers)
    except Exception as e:
        note("indicators", "error", type(e).__name__)
        return None
    staging = str(staging)
    samples = {}
    if ind.get("send_samples"):
        try:
            samples = pick_samples(payload["findings"], IndState(state))
        except Exception as e:
            note("ind.samples", "error", type(e).__name__)
    with open(os.path.join(staging, "indicators.json"), "wb") as f:
        f.write(fit_payload(payload))
    if samples:
        os.makedirs(os.path.join(staging, "samples"), mode=0o700, exist_ok=True)
        for sha, data in samples.items():
            with open(os.path.join(staging, "samples", sha), "wb") as f:
                f.write(data)
    for area, r in payload["areas"].items():
        if r["status"] != "off":
            note(f"ind.{area}", r["status"], r["reason"])
    if as_root:
        note("ind.containers", "ok", f"{payload['netns']} container network(s), {len(payload['outbound'])} peer(s)")
    else:
        note("ind.containers", "needs-root", "container connections are not visible as a plain user")
    return payload
# <<< indicators
