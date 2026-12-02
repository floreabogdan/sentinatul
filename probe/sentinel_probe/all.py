"""Wiring: imports the 1.x module and every 2.0 module, then fills legacy.HOOKS."""
from __future__ import annotations

from . import legacy  # noqa: F401
from . import kit  # noqa: F401
from . import config2  # noqa: F401
from . import statefiles  # noqa: F401
from . import probe_self  # noqa: F401
from . import topology  # noqa: F401
from . import discovery  # noqa: F401
from . import gitfacts  # noqa: F401
from . import projectfacts  # noqa: F401
from . import recipes  # noqa: F401
from . import actions2  # noqa: F401

actions2.install(legacy)

legacy.HOOKS["config"] = config2.check
legacy.HOOKS["collect"] = probe_self.collect
legacy.HOOKS["status"] = probe_self.status
legacy.HOOKS["action"] = kit.action_lookup
from . import explain  # noqa: F401
from . import cli2  # noqa: F401

legacy.HOOKS["cli_args"] = cli2.cli_args
legacy.HOOKS["cli"] = cli2.cli
legacy.HOOKS["cli_late"] = cli2.cli_late
from . import livecfg  # noqa: F401

legacy.HOOKS["poll_now"] = livecfg.poll_now
from . import stats  # noqa: F401
from . import sites  # noqa: F401
from . import dockerevents  # noqa: F401
from . import live, beat  # noqa: F401,E401

legacy.HOOKS["poll_main"] = live.poll_main
legacy.HOOKS["poll_answer"] = live.poll_answer
_status = legacy.HOOKS["status"]
legacy.HOOKS["status"] = lambda out, cfg, state: (_status(out, cfg, state), beat.add_word(out, cfg, state))
from . import errors  # noqa: F401
from . import disk  # noqa: F401
from . import outbox  # noqa: F401

legacy.HOOKS["upload_failed"] = outbox.spool
legacy.HOOKS["pre_upload"] = outbox.pre_upload
from . import reads  # noqa: F401
from . import tail  # noqa: F401
from . import redisproto  # noqa: F401
from . import datastore  # noqa: F401

_status_r = legacy.HOOKS["status"]
legacy.HOOKS["status"] = lambda out, cfg, state: (_status_r(out, cfg, state), reads.status_extra(out, cfg, state))
from . import configfacts  # noqa: F401
from . import dictsync  # noqa: F401  (plan 09: poll step "dict")

_status_d = legacy.HOOKS["status"]
legacy.HOOKS["status"] = lambda out, cfg, state: (_status_d(out, cfg, state), dictsync.status_extra(out, cfg, state))
from . import dictmatch  # noqa: F401  (plan 09: part dict-match)
