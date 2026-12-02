"""Entry point of the zipapp: python3 sentinel-probe.py [--base B] [--config F] <subcommand>."""
import sys

from sentinel_probe import all as _all  # noqa: F401  (fills legacy.HOOKS)
from sentinel_probe import legacy

sys.exit(legacy.main())
