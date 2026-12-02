"""Imports every meta/ handler module so it registers itself; one line per module."""
from . import metaprobe  # noqa: F401  meta/probe.json
from . import projectmeta  # noqa: F401  meta/topology.json, meta/projects.json, meta/docs/
from . import liveerrors  # noqa: F401  plan 04: errors, disk
from . import configfacts  # noqa: F401  meta/configs.json
from . import dicthits  # noqa: F401  plan 09: meta/dicthits.json
