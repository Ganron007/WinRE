#!/usr/bin/env python3
"""winre.orchestrator — slim compatibility facade over `winre.orch` (v2.0.0)."""
from __future__ import annotations

if __package__ in (None, ""):
    import sys as _boot_sys
    from pathlib import Path as _BootPath
    _boot_root = str(_BootPath(__file__).resolve().parents[1])
    if _boot_root not in _boot_sys.path:
        _boot_sys.path.insert(0, _boot_root)
    del _boot_sys, _BootPath, _boot_root

from winre.orch import _shared as _shared
from winre.orch import helpers as _helpers
from winre.orch import runners as _runners

_MODULES = (_shared, _helpers, _runners)
_NS: dict = {}
for _m in _MODULES:
    for _k, _v in vars(_m).items():
        if _k.startswith("__"):
            continue
        _NS[_k] = _v
        globals().setdefault(_k, _v)

# Wire cross-submodule symbol bindings cleanly without circular imports
for _m in (_helpers, _runners):
    _md = _m.__dict__
    for _k, _v in _NS.items():
        _md.setdefault(_k, _v)
del _m, _md, _k, _v, _NS, _MODULES


def _sync_patch(name: str, value) -> None:
    """Propagate monkeypatched attribute updates into every submodule namespace."""
    globals()[name] = value
    for _m in (_shared, _helpers, _runners):
        if name in _m.__dict__:
            _m.__dict__[name] = value




import sys as _sys
import types as _types


class _FacadeModule(_types.ModuleType):
    """Mirror attribute mutations (e.g. monkeypatch.setattr) into submodules."""

    def __setattr__(self, name, value):
        super().__setattr__(name, value)
        for _m in (_shared, _helpers, _runners):
            if name in _m.__dict__:
                _m.__dict__[name] = value

    def __delattr__(self, name):
        super().__delattr__(name)
        for _m in (_shared, _helpers, _runners):
            if name in _m.__dict__:
                _m.__dict__.pop(name, None)


_sys.modules[__name__].__class__ = _FacadeModule


if __name__ == "__main__":
    raise SystemExit(_runners.main())
