# YARA rules for captured samples (sentinel/yarascan.py)

A small subset for PHP / ASP / JSP webshells and obfuscated JavaScript (skimmers), used only on the samples the
probe sends when "samples" is on for a server. Unchanged copies of the upstream files.

| Directory | Upstream | Commit | Licence |
|---|---|---|---|
| `signature-base/` | https://github.com/Neo23x0/signature-base (yara/) | `fffcaa4d3931d791a2553f01457966144418a316` (2026-11-22) | Detection Rule License 1.1 (`signature-base/LICENSE`, https://github.com/Neo23x0/signature-base/blob/master/LICENSE) |
| `bartblaze/` | https://github.com/bartblaze/Yara-rules (rules/generic/) | `5cc871d82361de8a80d387ec8bbd01fe4258b4a9` (2026-01-28) | MIT (`bartblaze/LICENSE`) |

Files: signature-base `gen_webshells.yar` (Arnim Rupp), `apt_laudanum_webshells.yar`, `apt_webshell_chinachopper.yar`,
`vul_php_zlib_backdoor.yar` (Florian Roth, Nextron Systems), `gen_susp_js_obfuscatorio.yar` (@imp0rtp3); bartblaze
`Webshell_in_image.yar` (@bartblaze).

DRL 1.1 asks that messages based on a match keep the rule's author: Sentinel's event names every matching rule
with its `author` (read from these files) and the rule set and licence.

Not taken: `gen_webshells_ext_vars.yar` (needs the file name as an external variable), `thor-webshells.yar`
(old, 390 KB of mostly hash-like strings), everything not about web code.

Update: quarterly, by hand — fetch the same files at a newer commit, update the table and `RULESET` in
sentinel/yarascan.py (a new rule set rescans the kept samples).
