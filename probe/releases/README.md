# Signed probe releases

One directory per release, named by its `seq`: `manifest.json`, `manifest.sig`, `sentinel-probe.py`.
They are written by `python3 tools/probe_release.py sign VERSION` on Alix's laptop and committed as they are;
never edit them (the signature covers the manifest, the manifest covers the probe file).

Sentinel imports new ones at startup and on `python -m sentinel sync` (or `python -m sentinel probe-release
import`), checking each with `probe/relsig.py` and `probe/release-key.json`. An invalid one is logged and
skipped; a known seq with other bytes is refused and the stored release kept.

Yanks (and restores) are recorded only in Sentinel's database. After restoring the database from a backup
older than a yank or a restore, yank or restore that release again on /admin/probe-releases.
