import pytest

from sentinel import teams

GOOD = "https://prod-12.westeurope.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?sig=S3cr3tSigValue9"


@pytest.mark.parametrize("url", [
    GOOD,
    "https://e1.02.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/x/invoke?sig=abcd",
    "https://PROD-1.Logic.Azure.com/workflows/x",
    "https://a.logic.azure.com:/x",                       # an empty port is the default port
    "https://a.logic.azure.com/" + "x" * (2000 - len("https://a.logic.azure.com/")),
])
def test_accepted_links(url):
    assert teams.valid_url(url) is True


@pytest.mark.parametrize("url", [
    "http://prod-12.westeurope.logic.azure.com/workflows/abc",            # not https
    "https://user:pw@prod-12.westeurope.logic.azure.com/workflows/abc",   # user-info
    "https://user@prod-12.westeurope.logic.azure.com/workflows/abc",
    "https://10.0.0.5/workflows/abc",                                     # an IP host
    "https://[::1]/workflows/abc",
    "https://127.0.0.1.logic.azure.com.evil.example/x",
    "https://api.powerplatform.com.evil.example/workflows/abc",           # only CONTAINS the name
    "https://evilpowerplatform.com/workflows/abc",
    "https://powerplatform.com/workflows/abc",                            # the bare name, no sub-domain
    "https://evil.example/?x=.logic.azure.com",
    "https://evil.example/.powerplatform.com",
    "https://evil.example#.logic.azure.com",
    "https://evil.example\\@a.logic.azure.com/x",                         # backslash trick
    "https://a.logic.azure.com:8443/workflows/abc",                       # a port
    "https://a.logic.azure.com:80/workflows/abc",
    "https://a.logic.azure.com:x/workflows/abc",
    "https://a.logic.azure.com./workflows/abc",                           # trailing dot
    "https://a.logic.azure.com/ x",                                       # a space
    "https://a.logic.azure.com/x\n",
    " https://a.logic.azure.com/x",
    "https://a.lógic.azure.com/x",                                        # not ASCII
    "https://a.logic.azure.com/" + "x" * (2001 - len("https://a.logic.azure.com/")),   # 2,001 characters
    "ftp://a.logic.azure.com/x", "//a.logic.azure.com/x", "a.logic.azure.com/x", "https://", "", None, 5, b"x",
])
def test_refused_links(url):
    assert teams.valid_url(url) is False


def test_mask_shows_host_and_last_four():
    assert teams.mask(GOOD) == "prod-12.westeurope.logic.azure.com…lue9"
    assert "S3cr3t" not in teams.mask(GOOD) and "workflows" not in teams.mask(GOOD)
    assert teams.mask("not a link") == "…link"
    assert teams.mask("") == "…"
