#!/usr/bin/env python3
"""Real Sentinel mails → build/mails/<id>.html, ready to sit in an <iframe srcdoc> on a slide.

    python docs/presentation/scripts/export_mails.py [--mbox-dir DIR]

Reads docs/presentation/src/mails.json ([{id, message_id, folder}]) and the Thunderbird mbox files.
For each mail it keeps the text/html part and:
  - turns cid: images (the logo, the Redwood footer) into data: URLs, so the deck needs no attachments;
  - drops <script>, <link>, and every remote src / url(): the deck must not touch the network;
  - puts a small mail-client header on top (De la, Către, Subiect, Data in Romanian time), as its own
    HTML before the mail body, so the audience sees it is a real message in a real inbox.
Links (<a href>) stay: they are not loaded, only shown.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import email
import html
import json
import mailbox
import re
import sys
from email import policy
from email.utils import parsedate_to_datetime
from pathlib import Path
from zoneinfo import ZoneInfo

HERE = Path(__file__).resolve().parent
DOCS = HERE.parent
THUNDERBIRD = Path.home() / ".config/thunderbird/9r4s47yw.default-release/Mail/graph.microsoft.com"
MONTHS = ["ianuarie", "februarie", "martie", "aprilie", "mai", "iunie", "iulie", "august", "septembrie",
          "octombrie", "noiembrie", "decembrie"]
RO = ZoneInfo("Europe/Bucharest")

HEADER = """<div style="font:15px/1.5 -apple-system,'Segoe UI',Inter,Arial,sans-serif;color:#1f2937;background:#f3f4f6;\
border-bottom:1px solid #d1d5db;padding:14px 20px">\
<div style="font-size:18px;font-weight:700;margin-bottom:6px">{subject}</div>\
<div><b>De la:</b> {sender}</div><div><b>Către:</b> {to}</div><div><b>Data:</b> {date}</div></div>"""


def romanian_time(value: str) -> str:
    t = parsedate_to_datetime(value).astimezone(RO)
    return f"{t.day} {MONTHS[t.month - 1]} {t.year}, {t:%H:%M}"


def _find(mbox_dir: Path, folder: str, message_id: str):
    box = mailbox.mbox(mbox_dir / folder, factory=lambda f: email.message_from_binary_file(f, policy=policy.default),
                       create=False)
    try:
        for msg in box:
            if msg and (msg["Message-ID"] or "").strip() == message_id:
                return msg
    finally:
        box.close()
    raise LookupError(f"mail {message_id} not found in {mbox_dir / folder}")


def _clean(body: str, images: dict[str, str]) -> str:
    body = re.sub(r"<script\b.*?</script\s*>", "", body, flags=re.I | re.S)
    body = re.sub(r"<link\b[^>]*>", "", body, flags=re.I)
    body = re.sub(r"""\bsrc\s*=\s*(["'])cid:([^"']+)\1""",
                  lambda m: f'src="{images.get(m.group(2), "")}"', body, flags=re.I)
    body = re.sub(r"""\s\bsrc\s*=\s*(["'])(?:https?:)?//[^"']*\1""", "", body, flags=re.I)
    body = re.sub(r"""url\(\s*(["']?)(?:https?:)?//[^)]*\)""", "none", body, flags=re.I)
    return body


def render(msg) -> str:
    images = {}
    for part in msg.walk():
        cid = (part["Content-ID"] or "").strip("<> ")
        if cid and part.get_content_maintype() == "image":
            data = base64.b64encode(part.get_payload(decode=True)).decode()
            images[cid] = f"data:{part.get_content_type()};base64,{data}"
    body = _clean(msg.get_body(("html",)).get_content(), images)
    head = HEADER.format(subject=html.escape(str(msg["Subject"] or "")), sender=html.escape(str(msg["From"] or "")),
                         to=html.escape(str(msg["To"] or "")), date=html.escape(romanian_time(msg["Date"])))
    page = '<!doctype html><html><head><meta charset="utf-8"><base target="_blank"></head><body style="margin:0;background:#fff">'
    return page + head + body + "</body></html>"


def export(mbox_dir: Path, manifest: list[dict], out_dir: Path) -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for item in manifest:
        msg = _find(Path(mbox_dir), item["folder"], item["message_id"])
        (out_dir / f"{item['id']}.html").write_text(render(msg), encoding="utf-8")
        written.append(item["id"])
    return written


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--mbox-dir", type=Path, default=THUNDERBIRD)
    a = ap.parse_args()
    manifest = json.loads((DOCS / "src/mails.json").read_text())
    try:
        ids = export(a.mbox_dir, manifest, DOCS / "build/mails")
    except LookupError as e:
        print(e, file=sys.stderr)
        return 1
    print(f"{len(ids)} mails → {DOCS / 'build/mails'}: {', '.join(ids)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
