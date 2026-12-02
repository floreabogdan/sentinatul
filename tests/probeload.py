"""Load a probe payload in tests: a plain-file module (1.x) or the 2.0 zipapp. One helper for every probe test."""
from __future__ import annotations

import importlib.abc
import importlib.util
import itertools
import re
import sys
import types
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROBE = ROOT / "probe" / "sentinel-probe.py"
VERSION = re.search(r'^PROBE_VERSION = "([^"]+)"$', (ROOT / "probe" / "probe.py").read_text(), re.M)[1]   # this checkout's probe

_seq = itertools.count(1)


def members(payload: Path = PROBE) -> dict[str, bytes]:
    if not zipfile.is_zipfile(payload):
        return {}
    with zipfile.ZipFile(payload) as z:
        return {i.filename: z.read(i) for i in z.infolist()}


def legacy_source(payload: Path = PROBE) -> str:
    m = members(payload)
    return m["sentinel_probe/legacy.py"].decode() if m else Path(payload).read_text()


class _ZipFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Serves `<pkg>` and `<pkg>.<module>` from the members `sentinel_probe/...` of one zip."""

    def __init__(self, pkg: str, payload: Path):
        self.pkg, self.payload, self.files = pkg, Path(payload), members(payload)

    def _member(self, fullname: str) -> tuple[str, bool] | None:
        if fullname == self.pkg:
            return "sentinel_probe/__init__.py", True
        if not fullname.startswith(self.pkg + "."):
            return None
        rest = fullname[len(self.pkg) + 1:].replace(".", "/")
        if f"sentinel_probe/{rest}/__init__.py" in self.files:
            return f"sentinel_probe/{rest}/__init__.py", True
        if f"sentinel_probe/{rest}.py" in self.files:
            return f"sentinel_probe/{rest}.py", False
        return None

    def find_spec(self, fullname, path=None, target=None):
        found = self._member(fullname)
        if found is None:
            return None
        member, is_pkg = found
        spec = importlib.util.spec_from_loader(fullname, self, origin=f"{self.payload}/{member}", is_package=is_pkg)
        spec.has_location = True
        if is_pkg:
            spec.submodule_search_locations = [f"{self.payload}/{member.rsplit('/', 1)[0]}"]
        return spec

    def exec_module(self, module):
        member = self._member(module.__name__)[0]
        module.__file__ = f"{self.payload}/{member}"
        exec(compile(self.files[member], module.__file__, "exec"), module.__dict__)

    def get_data(self, path):                     # pkgutil.get_data (kit.data) lands here
        rel = str(path)[len(str(self.payload)) + 1:]
        if rel not in self.files:
            raise OSError(f"no member {rel}")
        return self.files[rel]


def _forget(pkg: str) -> None:
    for k in [k for k in sys.modules if k == pkg or k.startswith(pkg + ".")]:
        del sys.modules[k]
    sys.meta_path[:] = [f for f in sys.meta_path if not (isinstance(f, _ZipFinder) and f.pkg == pkg)]


def load(payload: Path = PROBE, name: str | None = None, hooks: bool = True) -> types.ModuleType:
    name = name or f"sentinel_probe_t{next(_seq)}"
    if not zipfile.is_zipfile(payload):
        spec = importlib.util.spec_from_file_location(name, payload)
        mod = importlib.util.module_from_spec(spec)
        saved, sys.dont_write_bytecode = sys.dont_write_bytecode, True   # no __pycache__ beside a release payload
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.dont_write_bytecode = saved
        mod.v2 = {}
        return mod
    _forget(name)
    sys.meta_path.insert(0, _ZipFinder(name, payload))
    importlib.import_module(f"{name}.all" if hooks else f"{name}.legacy")
    legacy = sys.modules[f"{name}.legacy"]
    legacy.v2 = {k[len(name) + 1:]: m for k, m in sys.modules.items() if k.startswith(name + ".")}
    return legacy
