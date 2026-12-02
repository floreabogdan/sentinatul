"""Cloudflare plan Task 1: secrets at rest, the settings, the AI redaction of Cloudflare token shapes."""
import pytest

from sentinel import ai, secretbox
from sentinel.config import Settings

KEY = "k" * 64
TOKEN = "cfat_" + "R" * 40


def test_round_trip_and_fresh_nonce():
    a, b = secretbox.seal(KEY, TOKEN), secretbox.seal(KEY, TOKEN)
    assert a.startswith("v1:") and a != b and TOKEN not in a
    assert secretbox.unseal(KEY, a) == secretbox.unseal(KEY, b) == TOKEN
    assert secretbox.unseal(KEY, secretbox.seal(KEY, "ăîș")) == "ăîș"


@pytest.mark.parametrize("mangle", [
    lambda s: s[:-2] + ("A" if s[-2] != "A" else "B") + s[-1],     # changed tag
    lambda s: s[:10] + ("A" if s[10] != "A" else "B") + s[11:],    # changed nonce/ciphertext
    lambda s: "v2:" + s[3:], lambda s: "v1:%%%", lambda s: "v1:" + "A" * 8])
def test_tampered_values_refused(mangle):
    with pytest.raises(secretbox.SecretError):
        secretbox.unseal(KEY, mangle(secretbox.seal(KEY, TOKEN)))


def test_wrong_or_missing_key():
    s = secretbox.seal(KEY, TOKEN)
    with pytest.raises(secretbox.SecretError, match="cannot decrypt"):
        secretbox.unseal("x" * 64, s)
    for bad in ("", "short"):
        assert not secretbox.ready(bad)
        with pytest.raises(secretbox.SecretError, match="SENTINEL_SECRETS_KEY"):
            secretbox.seal(bad, TOKEN)
    assert secretbox.ready(KEY)


def test_hint_shows_kind_and_last_four_only():
    assert secretbox.hint(TOKEN) == "cfat_…RRRR"
    assert secretbox.hint("x" * 40 + "abcd") == "…abcd"
    assert secretbox.hint("short") == "…"


def test_settings_and_repr(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_SECRETS_KEY", KEY)
    s = Settings(db_path=tmp_path / "w.db", secret_key="k" * 40)
    assert s.secrets_key == KEY and KEY not in repr(s)
    assert s.cloudflare is False                     # tests/conftest.py: off unless a test asks
    monkeypatch.setenv("SENTINEL_CLOUDFLARE", "on")
    assert Settings(db_path=tmp_path / "w.db", secret_key="k" * 40).cloudflare is True


def test_ai_redacts_cloudflare_tokens():
    text = ai.clean(f"token {TOKEN} and cfut_{'u' * 40}")
    assert TOKEN not in text and "cfut_uuuu" not in text and "[cloudflare token redacted]" in text
