# Probe signing Implementation Plan

> **Change after review (2026-11-24, Alix):** releases reach Sentinel **only through git**. `sign` writes
> `probe/releases/<seq>/{manifest.json,manifest.sig,sentinel-probe.py}` in the repo (no `.tar`); it is committed
> and pushed; the image copies `probe/releases/`; Sentinel imports new ones at startup (`create_app`) and on
> `sync` / `python -m sentinel probe-release import` (`probereleases.import_releases`, `read_release_dir`,
> `add_files`), invalid ones logged and skipped, a known seq with other bytes refused. The web upload route,
> the `probe-release add` CLI and `read_tar` are gone; `/admin/probe-releases` is a read-only list + yank.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Signed probe releases: a stdlib-only RSA verifier, Alix's laptop tool that prepares and signs a release, and Sentinel storing/verifying/listing releases (upload page + CLI, changelog view, yank). No probe self-update yet (that is `probe-updater`).

**Architecture:** One stdlib-only module `probe/relsig.py` holds the trust logic (key parsing, PKCS#1 v1.5 verify by full-encoding compare, manifest schema). The laptop tool `tools/probe_release.py` calls `openssl` for key generation and signing, and `relsig` to double-check. Sentinel loads the same `probe/relsig.py` (copied into the image) and the public key `probe/release-key.json` from the repo; releases are stored as files under `data/probe-releases/<seq>/` plus a `probe_releases` table.

**Tech Stack:** Python 3.9+ stdlib (probe side), Python 3.13 + FastAPI + Jinja + SQLite (Sentinel), OpenSSL CLI (laptop only), pytest.

**Spec:** `docs/superpowers/specs/2026-11-24-probe-management-part5-design.md` §1, §3 (3.1–3.4), §4.5 "Probe releases", §11 decisions 1.

**Base:** `main` after `probe-1.1` is merged (`PROBE_VERSION = "1.1.0"`). Do not touch the `probe-1.1` worktree.

## Global Constraints

- Algorithm: RSA-3072, PKCS#1 v1.5, SHA-256, `e = 65537`; alg id string `rsa-pkcs1v15-sha256`.
- Verification builds the full expected encoding `00 01 FF…FF 00 || DigestInfo(SHA-256) || sha256(msg)` (length 384) and compares with `hmac.compare_digest`; it never parses padding.
- `probe/relsig.py` is stdlib only and runs on Python 3.9 (`vermin --target=3.9` clean, same as the probe).
- Public key file format: `{"alg": "rsa-pkcs1v15-sha256", "n": "<lowercase hex, no 0x>", "e": 65537, "id": "<sha256 hex of n as 384 big-endian bytes>"}`.
- Manifest keys exactly: `format` (1), `version` (`^\d+\.\d+\.\d+$`), `seq` (int ≥ 1), `sha256` (64 lowercase hex), `size` (int, 1..2 097 152), `min_python` (`^3\.\d+$`), `min_from_seq` (int ≥ 0), `needs_reinstall` (bool), `released_at` (`YYYY-MM-DDTHH:MM:SSZ`), `changelog` (str ≤ 16 384 chars). Extra or missing keys are refused. Raw manifest ≤ 64 KB.
- Signing key lives only on Alix's laptop: `~/.ssh/sentinel/release-key.pem` (dir 0700, file 0600, passphrase, `-aes-256-cbc`); public half `~/.ssh/sentinel/release-key.pub.pem`. The tool never writes the private key anywhere else and never takes the passphrase as an argument (OpenSSL prompts on the tty).
- Only Alix signs. The tool's `sign` asks `Sign probe <version> (seq <seq>)? Type the version to confirm:`; anything but the exact version aborts with nothing written.
- Release tar: plain (uncompressed) tar with exactly three regular members at top level: `manifest.json`, `manifest.sig`, `sentinel-probe.py`; ≤ 3 MB.
- Sentinel: upload and yank are superuser only (`auth.is_superadmin`) and need a TOTP code (`auth.verify_totp`); every change writes an `audit` row. When `probe/release-key.json` is missing, uploads are refused with "no release key configured" and the page says so.
- Sentinel refuses: bad signature, schema errors, sha256/size mismatch, `seq` ≤ highest stored seq, duplicate `version`.

## Review Focus

- Truncated, empty or over-long signatures (383/385 bytes, 0 bytes) must raise `SigError`, never `ValueError`/`OverflowError` → test in Task 1.
- A signature value ≥ n (or a key file with a 2048-bit or 4096-bit n, `e` = 3, wrong `id`) must be refused → Task 1.
- A tar with a symlink, a directory, a fourth member, `../manifest.json`, or a duplicate member name must be refused before anything is written to disk → Task 4.
- `prepare` on a dirty tree, with `PROBE_VERSION` not equal to the requested version, or with a version not greater than the last one in `probe/releases.txt` must stop without writing → Task 3.
- `sign` when the rebuilt `sentinel-probe.py` hash differs from the prepared manifest (someone committed after `prepare`) must stop before asking for the passphrase → Task 3.

---

### Task 1: `probe/relsig.py` — key, verify, manifest

**Files:**
- Create: `probe/relsig.py`
- Create: `tests/test_relsig.py`
- Create: `tests/fixtures/relsig/` (generated in the test at runtime; no committed private keys)

**Interfaces:**
- Produces:
  - `ALG: str = "rsa-pkcs1v15-sha256"`, `KEY_BITS = 3072`, `SIG_LEN = 384`, `MAX_PROBE = 2 << 20`, `MAX_MANIFEST = 64 << 10`
  - `class SigError(Exception)`
  - `key_id(n: int) -> str`
  - `load_key(data: bytes) -> dict` → `{"alg", "n": int, "e": int, "id": str}`; raises `SigError`
  - `key_json(n: int, e: int = 65537) -> str` (the file text, `indent=1`, trailing newline)
  - `verify(key: dict, message: bytes, sig: bytes) -> None`; raises `SigError`
  - `parse_manifest(raw: bytes) -> dict`; raises `SigError`
  - `check_release(key: dict, manifest_raw: bytes, sig: bytes, payload: bytes) -> dict` (verify, parse, then sha256 + size of payload; returns the manifest)

- [ ] **Step 1: Write the failing tests** (`tests/test_relsig.py`). A module-scoped fixture makes a throwaway unencrypted 3072-bit key with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072` in `tmp_path_factory`, reads `n` from `openssl rsa -in k.pem -noout -modulus` (`Modulus=HEX`), and signs with `openssl dgst -sha256 -sign k.pem -out s m`. `pytest.skip` when `openssl` is not on PATH. Tests:
  - `test_verify_accepts_openssl_signature`
  - `test_verify_refuses_tampered_message` (one byte flipped)
  - `test_verify_refuses_bad_lengths` for `sig[:-1]`, `sig + b"\0"`, `b""` → `SigError`
  - `test_verify_refuses_sig_ge_modulus` (`(n).to_bytes(384, "big")` → `SigError`)
  - `test_verify_refuses_sha1_signature` (`openssl dgst -sha1 -sign` → `SigError`)
  - `test_load_key_refuses` each of: alg other, `e` = 3, 2048-bit n (from a second openssl key), wrong `id`, non-hex n, not JSON, extra key → `SigError`
  - `test_key_json_roundtrip`: `load_key(key_json(n).encode())["id"] == key_id(n)`
  - `test_parse_manifest_ok` with the exact example of spec §3.2 (sha256 = 64 × "a", size 81234, seq 7)
  - `test_parse_manifest_refuses` (parametrized): missing key, extra key, `format` 2, `seq` 0, `seq` True (bool is not int), version "1.2", size 0, size `MAX_PROBE + 1`, `min_python` "2.7", changelog 16 385 chars, raw > 64 KB, not UTF-8 → `SigError`
  - `test_check_release_size_and_hash` → mismatch in either raises `SigError`; match returns the manifest dict
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_relsig.py` → FAIL (module missing).
- [ ] **Step 3: Implement `probe/relsig.py`.** Verify algorithm (this is the decision, keep it exactly):
  ```python
  DIGESTINFO = bytes.fromhex("3031300d060960864801650304020105000420")
  def verify(key, message, sig):
      if not isinstance(sig, bytes) or len(sig) != SIG_LEN: raise SigError("signature length")
      s = int.from_bytes(sig, "big")
      if s >= key["n"]: raise SigError("signature out of range")
      em = pow(s, key["e"], key["n"]).to_bytes(SIG_LEN, "big")
      t = DIGESTINFO + hashlib.sha256(message).digest()
      expected = b"\x00\x01" + b"\xff" * (SIG_LEN - len(t) - 3) + b"\x00" + t
      if not hmac.compare_digest(em, expected): raise SigError("bad signature")
  ```
  `load_key` requires exactly the four keys, `n.bit_length() == 3072`, `e == 65537`, `id == key_id(n)`. Module docstring states: stdlib only, inlined by `probe/build.py` later, changing it changes the trust anchor.
- [ ] **Step 4: Run** the test file → PASS; run `vermin --target=3.9 --no-tips probe/relsig.py` (or `.venv/bin/vermin` if installed; if not, `pipx run vermin`) → minimum 3.9 or lower.
- [ ] **Step 5: Commit** `git add probe/relsig.py tests/test_relsig.py && git commit -m "probe: stdlib RSA release signature verifier (relsig)"`

### Task 2: build and image carry `relsig.py` and the public key

**Files:**
- Modify: `Dockerfile` (after `COPY probe/sentinel-probe.py …`)
- Create: `probe/CHANGELOG.md` (header + `## 1.1.0` section with the 1.1 changes from `git log --oneline probe/` since 1.0, plain sentences, and `## 1.0.0` "First release (part 1).")
- Create: `probe/releases.txt` (header comment only: `# seq version sha256 — one line per signed release, written by tools/probe_release.py prepare`)
- Modify: `probe/README.md` (short "Releases" section: where the key lives, `prepare`/`sign`, upload)
- Test: `tests/test_relsig.py`

**Interfaces:**
- Produces: in the image, `/app/probe/relsig.py` and `/app/probe/release-key.json` when it exists (path resolved like `servers.RELEASE`: `Path(sentinel/__file__).parent.parent / "probe"`).

- [ ] **Step 1: Failing test** `test_dockerfile_copies_relsig`: the Dockerfile contains `COPY probe/relsig.py ./probe/relsig.py` and a `COPY` line for `probe/release-key.json` that does not fail when the file is absent (use `COPY probe/relsig.py probe/release-key.jso[n] ./probe/` — the glob makes the key optional; assert that exact line).
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Edit** `Dockerfile`, add `probe/CHANGELOG.md`, `probe/releases.txt`, README section.
- [ ] **Step 4: Run** test → PASS; `docker build -t sentinel-test .` succeeds without a `probe/release-key.json`.
- [ ] **Step 5: Commit** `"probe: changelog, releases list, image carries relsig + release key"`

### Task 3: `tools/probe_release.py` — keygen, fingerprint, prepare, sign (Alix's laptop)

**Files:**
- Create: `tools/probe_release.py` (stdlib; imports `probe/relsig.py` via `importlib.util.spec_from_file_location`)
- Create: `tests/test_probe_release_tool.py`

**Interfaces:**
- Consumes: `relsig.key_json`, `relsig.load_key`, `relsig.check_release`, `relsig.key_id`, `relsig.parse_manifest`.
- Produces (functions take `root: Path` so tests run on a temp git repo; `openssl`/`input`/`build` injectable):
  - `KEY_DIR = Path(os.environ.get("SENTINEL_RELEASE_KEY_DIR", "~/.ssh/sentinel")).expanduser()`
  - `read_releases(root) -> list[tuple[int, str, str]]` (seq, version, sha256) from `probe/releases.txt`
  - `changelog_section(root, version) -> str | None` (text under `## <version>` up to the next `## `)
  - `draft_changelog(root, prev_tag: str | None) -> str` (`- <subject>` lines from `git log --format=%s <prev_tag>..HEAD -- probe/ collector/sentinel-audit.py`)
  - `make_manifest(version, seq, payload: bytes, changelog, min_from_seq, needs_reinstall, now) -> bytes` (`json.dumps(..., indent=1, sort_keys=True) + "\n"`)
  - `prepare(root, version, min_from_seq=1, needs_reinstall=False, run_tests=True, build=None, now=None) -> Path` (the `dist/probe-release-<seq>/` dir)
  - `summary(manifest: dict, commits: str) -> str`
  - `sign(root, version, ask=input, openssl="openssl", build=None) -> Path` (the `.tar`)
  - CLI: `python3 tools/probe_release.py {keygen|fingerprint|prepare VERSION [--min-from-seq N] [--needs-reinstall]|sign VERSION}`

Behaviour decided here:
- `keygen`: refuses if `KEY_DIR/release-key.pem` exists. `mkdir` 0700, `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -aes-256-cbc -out KEY_DIR/release-key.pem` (OpenSSL prompts), chmod 0600, `openssl rsa -in … -pubout -out KEY_DIR/release-key.pub.pem`, modulus via `openssl rsa -pubin -in pub -noout -modulus`, writes `probe/release-key.json` with `relsig.key_json`, prints the fingerprint (`id` in groups of 4) and: "Copy ~/.ssh/sentinel/release-key.pem to your USB stick now; keep the passphrase in your password manager."
- `fingerprint`: prints the `id` of `probe/release-key.json` and of `KEY_DIR/release-key.pub.pem` (if present) and `match`/`MISMATCH`.
- `prepare` (no key needed): refuses on a dirty tree (`git status --porcelain`), when `PROBE_VERSION` in `probe/probe.py` ≠ version, when version ≤ last version in `releases.txt` (compare as int tuples), when `python3 probe/build.py --check` fails. When `CHANGELOG.md` has no `## <version>` section: inserts one with `draft_changelog(root, "probe-v<last>")` (or no range on the first release), prints "edit probe/CHANGELOG.md into plain sentences, commit, run prepare again", exits 1. Otherwise: runs `sys.executable -m pytest -q` (unless `run_tests=False`), seq = last seq + 1, writes `dist/probe-release-<seq>/{sentinel-probe.py,manifest.json}`, appends `<seq> <version> <sha256>` to `releases.txt`, commits `releases.txt` with message `probe: release <version> (seq <seq>)`. `dist/` is gitignored (add to `.gitignore`).
- `sign`: HEAD subject must be `probe: release <version> (seq <seq>)` and the tree clean; rebuild with `probe/build.py --out <tmp>` and refuse when its sha256 ≠ manifest `sha256` ≠ the `releases.txt` line ("the code changed after prepare: run prepare again"); print `summary()` (version, seq, sha256, size, min_from_seq, needs_reinstall, the changelog, `git log --oneline probe-v<prev>..HEAD -- probe/`); ask the confirm question; then `openssl dgst -sha256 -sign KEY_DIR/release-key.pem -out manifest.sig manifest.json` (passphrase prompted by OpenSSL), `openssl dgst -sha256 -verify KEY_DIR/release-key.pub.pem -signature …` must print `Verified OK`, `relsig.check_release` with `probe/release-key.json` must pass; `git tag probe-v<version>`; write `dist/probe-release-<seq>.tar` (members in order manifest.json, manifest.sig, sentinel-probe.py; mode 0644, uid/gid 0, mtime = manifest time); print the path and "upload it on Sentinel → Probe releases".

- [ ] **Step 1: Failing tests** on a temp git repo fixture (copy of `probe/relsig.py`, a fake `probe/probe.py` with `PROBE_VERSION = "1.2.0"`, `probe/CHANGELOG.md`, `probe/releases.txt` with `6 1.1.0 <hash>`, `build` stub writing fixed bytes, unencrypted throwaway key in `SENTINEL_RELEASE_KEY_DIR`):
  - `test_prepare_refuses_dirty_tree`, `test_prepare_refuses_version_mismatch`, `test_prepare_refuses_not_newer` (1.1.0 again) — nothing written (`git status` unchanged, no `dist/`)
  - `test_prepare_drafts_changelog_then_stops` (exit 1, section inserted with `- <subject>` lines)
  - `test_prepare_writes_manifest` (seq 7, `parse_manifest` OK, `releases.txt` last line `7 1.2.0 <sha>`, commit subject exact)
  - `test_sign_refuses_wrong_confirmation` (`ask` returns `"yes"` → no `.sig`, no tag, no tar)
  - `test_sign_refuses_changed_code` (stub build returns other bytes → error before `ask` is called)
  - `test_sign_makes_verifiable_tar` (`ask` returns `"1.2.0"`; tar has exactly the 3 members; `relsig.check_release` passes; tag `probe-v1.2.0` exists)
  - `test_keygen_refuses_existing_key`
- [ ] **Step 2: Run** `.venv/bin/python -m pytest -q tests/test_probe_release_tool.py` → FAIL.
- [ ] **Step 3: Implement** `tools/probe_release.py` with the signatures above (subprocess with list args, never `shell=True`).
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `"tools: probe_release keygen/fingerprint/prepare/sign"`

### Task 4: Sentinel stores releases — `probe_releases` table, `sentinel/probereleases.py`, CLI

**Files:**
- Modify: `sentinel/db.py` (new table in `SCHEMA`)
- Create: `sentinel/probereleases.py`
- Modify: `sentinel/__main__.py` (subcommand `probe-release` with `add FILE`, `list`, `yank SEQ`)
- Create: `tests/test_probe_releases.py`

**Interfaces:**
- Consumes: `relsig` loaded from `PROBE_DIR / "relsig.py"` with `importlib` (one module-level loader `_relsig()` cached), `db.audit`.
- Produces:
  - Table: `CREATE TABLE IF NOT EXISTS probe_releases(seq INTEGER PRIMARY KEY, version TEXT UNIQUE NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL, manifest TEXT NOT NULL, min_from_seq INTEGER NOT NULL, needs_reinstall INTEGER NOT NULL, min_python TEXT NOT NULL, released_at TEXT NOT NULL, changelog TEXT NOT NULL, uploaded_at TEXT NOT NULL, uploaded_by TEXT, yanked_at TEXT, yanked_by TEXT)`
  - `PROBE_DIR = Path(__file__).resolve().parent.parent / "probe"`; `KEY_FILE = PROBE_DIR / "release-key.json"`
  - `class ReleaseError(Exception)`
  - `release_key() -> dict | None` (None when the file is missing; `ReleaseError` when it is invalid)
  - `releases_dir(settings) -> Path` = `settings.db_path.parent / "probe-releases"`
  - `read_tar(data: bytes) -> dict[str, bytes]` (exactly the 3 names, regular files, no dup, ≤ 3 MB total; `ReleaseError` otherwise; uses `tarfile.open(fileobj=…, mode="r:")` and `extractfile`, never `extractall`)
  - `add(conn, settings, data: bytes, by: str, ip: str | None) -> int` (seq): key present, `check_release`, seq > max(seq), version unique; writes `<dir>/<seq>/{manifest.json,manifest.sig,sentinel-probe.py}` (0640, dir 0750) via temp dir + rename, then inserts the row, audit `probe release added` `"<version> (seq <seq>) sha256 <first 12>"`
  - `listing(conn) -> list[sqlite3.Row]` newest first, with `servers_on` = count of `servers.probe_sha256 = sha256`
  - `get(conn, seq) -> sqlite3.Row | None`
  - `yank(conn, seq, by, ip) -> None` (sets `yanked_at/by`, audit `probe release yanked`; yanking twice is a no-op)
  - `file_path(settings, seq, name) -> Path` (name in `("manifest.json", "manifest.sig", "sentinel-probe.py")`, else `ReleaseError`) — used by `probe-updater`.

- [ ] **Step 1: Failing tests** (`tests/test_probe_releases.py`; fixture: throwaway openssl key, `monkeypatch` `probereleases.KEY_FILE` to a temp `release-key.json`, a helper `make_tar(seq, version, payload, sign_with=key)`):
  - `test_add_ok_stores_files_and_row` (files byte-identical, row fields, audit row)
  - `test_add_refuses_without_key` (message contains "no release key configured")
  - `test_add_refuses_bad_signature`, `test_add_refuses_lower_or_equal_seq`, `test_add_refuses_duplicate_version`
  - `test_read_tar_refuses` (parametrized: symlink member, directory member, 4 members, `../manifest.json`, duplicate name, gzip-compressed tar, > 3 MB) — and `releases_dir` stays empty
  - `test_yank_marks_and_audits`
  - `test_cli_add_list_yank` (run `sentinel.__main__.main(["probe-release", "add", path])` style as other CLI tests do)
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new tests and the full suite `.venv/bin/python -m pytest -q` → PASS.
- [ ] **Step 5: Commit** `"sentinel: probe_releases store with signature check, CLI"`

### Task 5: "Probe releases" page (superuser)

**Files:**
- Modify: `sentinel/web.py` (routes next to `/admin/servers`)
- Create: `sentinel/templates/probe_releases.html`
- Modify: `sentinel/templates/_macros.html` or the admin nav template (link "Probe releases", superuser only)
- Create: `tests/test_probe_releases_web.py`

**Interfaces:**
- Consumes: `probereleases.listing/add/yank/release_key`, `auth.is_superadmin`, `auth.verify_totp`, `check_csrf`, `flash`, `render`.
- Produces routes:
  - `GET /admin/probe-releases` — superuser only (others 403): key fingerprint (id grouped by 4) or "No release key configured: run `python3 tools/probe_release.py keygen` on your laptop and commit `probe/release-key.json`"; table seq, version, released, uploaded, servers on it, yanked; each row expands (`<details>`, no JS) to the changelog as preformatted text; upload form (file, TOTP code, CSRF); yank form per non-yanked row (TOTP, CSRF, `data-confirm`).
  - `POST /admin/probe-releases/upload` (multipart `file: UploadFile`, `code`, `csrf`) — reads at most 3 MB + 1 byte (more → flash "too large"), TOTP checked before parsing.
  - `POST /admin/probe-releases/{seq}/yank` (`code`, `csrf`).
  - The page says: "The probe accepts only releases signed by Alix's key; Sentinel cannot change the code."

- [ ] **Step 1: Failing tests:** non-superuser admin gets 403 on all three routes; superuser GET shows fingerprint/"No release key configured"; upload with wrong TOTP → nothing stored, flash "Wrong code"; upload OK → row listed with changelog text escaped (a changelog containing `<script>` renders as text); yank with TOTP → "yanked" shown; missing CSRF → 403/400 as the other admin forms do.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** routes + template (no inline JS/CSS; existing CSP rules).
- [ ] **Step 4: Run** new tests + full suite → PASS; run `/tmp/smoke/smoke.py` (if present) against a DB copy → `/admin/probe-releases` 200.
- [ ] **Step 5: Commit** `"web: Probe releases page (superuser, TOTP upload/yank)"`

## After the branch (controller, not a task)

- Alix, on his laptop: `python3 tools/probe_release.py keygen` → commit `probe/release-key.json`; copy the key to USB.
- Deploy Sentinel (image now carries `relsig.py` + key). No release is signed in this branch: the first signed release is probe 1.2.0 from `probe-updater`.
