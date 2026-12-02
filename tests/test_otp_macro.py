from pathlib import Path

import jinja2

TEMPLATES = Path(__file__).resolve().parents[1] / "sentinel" / "templates"
LOGIN = {"totp.html", "totp_setup.html", "_otp.html"}


def _otp(**ctx):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(TEMPLATES)), autoescape=True)
    return env.get_template("_otp.html").make_module(ctx).otp


def test_one_otp_macro():
    copies = [p.name for p in TEMPLATES.rglob("*.html")
              if 'autocomplete="one-time-code"' in p.read_text() and p.name not in LOGIN]
    assert copies == []
    for name in ("action.html", "ip.html", "settings.html", "probe_releases.html", "user.html"):
        text = (TEMPLATES / name).read_text()
        assert '{% from "_otp.html" import otp with context %}' in text, name
        assert "{% set otp %}" not in text, name


def test_otp_macro_markup():
    big = str(_otp(stepup_fresh=False)(id="act-code", big=True))
    assert '<label for="act-code">Authenticator code</label>' in big
    assert 'id="act-code" class="inp otp big mono"' in big and " required" in big and "••••••" in big
    fresh = str(_otp(stepup_fresh=True)(id="act-code", big=True))
    assert " required" not in fresh and 'placeholder="confirmed"' in fresh
    small = str(_otp(stepup_fresh=False)())
    assert 'class="inp otp"' in small and 'aria-label="Authenticator code"' in small
    assert 'placeholder="2FA code"' in small and " id=" not in small
    assert 'placeholder="2FA confirmed"' in str(_otp(stepup_fresh=True)())
