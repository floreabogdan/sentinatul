"""Helpers of the Teams tests: a roles database without events, links, events, a recording post, a fake sleep."""
import datetime as dt

from sentinel import teams
from tests.roles_fixture import make_roles_db

URL = ("https://prod-12.westeurope.logic.azure.com:443/workflows/abc123/triggers/manual/paths/invoke"
       "?api-version=2016-06-01&sig=S3cr3tSigValue9")
URL2 = ("https://e1.02.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/def456"
        "/triggers/manual/paths/invoke?api-version=1&sig=OtherSecretSig77")
NOW = dt.datetime(2026, 11, 30, 12, 0, tzinfo=dt.timezone.utc)


def teams_db(tmp_path):
    """(settings, conn): servers 1 redwood-staging (projects alpha, beta) and 2 meridian (gamma); no event, no action."""
    s, c = make_roles_db(tmp_path)
    c.execute("DELETE FROM events")
    c.execute("DELETE FROM actions")
    c.commit()
    return s, c


def hook(c, name="ops", url=URL, min_severity="high", approvals=0, all_servers=0, routes=()) -> int:
    hid = teams.add(c, name, url, min_severity, approvals, all_servers, "own")
    for sid, key in routes:
        c.execute("INSERT INTO teams_routes(hook_id, server_id, project_key) VALUES(?, ?, ?)", (hid, sid, key))
    c.commit()
    return hid


def event(c, title="disk full", severity="high", scope="server", server_id=1, kind="test", minutes_ago=5,
          detail="") -> int:
    ts = (NOW - dt.timedelta(minutes=minutes_ago)).isoformat(timespec="seconds")
    cur = c.execute("INSERT INTO events(ts, source, kind, severity, title, detail, server_id, scope)"
                    " VALUES(?, 'host', ?, ?, ?, ?, ?, ?)", (ts, kind, severity, title, detail, server_id, scope))
    c.commit()
    return cur.lastrowid


class Post:
    """Stands in for teams.post: records (url, card); answers come from `answers` first, then `default`."""

    def __init__(self, default=(202, ""), answers=None):
        self.default, self.answers, self.calls = default, list(answers or []), []

    def __call__(self, url, card):
        self.calls.append((url, card))
        return self.answers.pop(0) if self.answers else self.default

    def titles(self, url=None):
        return [card["body"][0]["text"] for u, card in self.calls if url in (None, u)]


class Clock:
    """Stands in for time.sleep: records the seconds, waits for nothing."""

    def __init__(self):
        self.sleeps = []

    def __call__(self, seconds):
        self.sleeps.append(seconds)


def run(c, s, post=None, sleep=None):
    """One round at NOW. Returns (result, post, sleep)."""
    post, sleep = post or Post(), sleep or Clock()
    return teams.send_pending(c, s, post=post, sleep=sleep, now=NOW), post, sleep
