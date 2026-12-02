"""Real Sentinel mails for the slides: docs/presentation/scripts/export_mails.py. Hermetic: the mbox is built in tmp_path."""
import mailbox
import sys
from email.message import EmailMessage
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import export_mails  # noqa: E402

PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 16
MID = "<1.2.3@sentinel.example>"


def make_mbox(tmp_path: Path) -> Path:
    msg = EmailMessage()
    msg["From"] = "Sentinel <alerts@sentinel.example>"
    msg["To"] = "dev@example.com"
    msg["Subject"] = "[srv] CVE-2025-0001 on srv (P1)"
    msg["Date"] = "Fri, 27 Nov 2026 03:46:35 +0000"
    msg["Message-ID"] = MID
    msg.set_content("plain text")
    msg.add_alternative(
        '<html><head><link rel="stylesheet" href="https://x/a.css"><script>alert(1)</script></head>'
        '<body style="background:url(https://x/bg.png)"><img src="cid:logo"><img src="https://x/y.png">'
        '<a href="https://sentinel.example/s/srv/">Deschide</a></body></html>', subtype="html")
    msg.get_payload()[1].add_related(PNG, maintype="image", subtype="png", cid="<logo>")
    box = tmp_path / "Redwood"
    mb = mailbox.mbox(box)
    mb.add(msg)
    mb.flush()
    return tmp_path


def run(tmp_path):
    out = tmp_path / "out"
    ids = export_mails.export(make_mbox(tmp_path), [{"id": "p1", "message_id": MID, "folder": "Redwood"}], out)
    return ids, (out / "p1.html").read_text()


def test_export_inlines_cid_images(tmp_path):
    ids, html = run(tmp_path)
    assert ids == ["p1"]
    assert "data:image/png;base64," in html
    assert "cid:" not in html


def test_export_strips_remote_resources(tmp_path):
    _, html = run(tmp_path)
    assert "https://x/y.png" not in html
    assert "https://x/bg.png" not in html
    assert "https://x/a.css" not in html
    assert "<script" not in html
    assert '<a href="https://sentinel.example/s/srv/"' in html


def test_export_adds_client_header_in_romanian_time(tmp_path):
    _, html = run(tmp_path)
    assert "[srv] CVE-2025-0001 on srv (P1)" in html
    assert "alerts@sentinel.example" in html
    assert "27 noiembrie 2026, 05:46" in html   # 03:46 UTC = 05:46 in Bucharest (EET)


def test_export_missing_message_id_names_it(tmp_path):
    with pytest.raises(LookupError, match="nope@x"):
        export_mails.export(make_mbox(tmp_path), [{"id": "x", "message_id": "<nope@x>", "folder": "Redwood"}], tmp_path / "o")
