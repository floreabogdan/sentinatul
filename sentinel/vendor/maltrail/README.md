# Vendored: maltrail Trails `malicious/magentocore.txt`

- Source: https://github.com/stamparm/trails, file `malicious/magentocore.txt`
- Commit: `e7d704c8c18f31eed28645cccb40fc53705f94be` (2026-09-04), the last commit of the Trails content
  under the MIT licence (the "MIT baseline"; see the Trails `LICENSE.md` §8).
- sha256 of `magentocore.txt`: `0f558a98ba1d3f078e08c1486969a9b196745b7ebab65589c6315ead96cc7f0f`
- Licence: MIT, `LICENSE` in this folder (Maltrail developers). The file's `# Reference:` lines are kept as they
  are (provenance).

Used by `sentinel/storefront.py`: a storefront `<script src>` whose host (or a parent domain) or URL prefix is on
this list is a critical exposure finding.

**Do not update this file past `e7d704c`.** Later Trails content is under the "Maltrail Trails Community Data
License" (TCDL), which needs written permission from Sekuripy for monitoring third-party (client) servers as a
service (Sentinel decision Batch 16 Q1). Sentinel never downloads Trails content by itself, and the list content
is not copied into client reports (a finding names the matched host only).
