import re as _re
import sys as _sys
from pathlib import Path as _Path

# Windows consoles default to cp1252 - any help/print containing non-ASCII
# (arrows, em dashes) raises UnicodeEncodeError and can crash --help.
# Harden stdout/stderr for every winre entry point.
for _stream in (_sys.stdout, _sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass


def _read_version() -> str:
    """Single-source version from pyproject.toml with safe fallback."""
    pyproject = _Path(__file__).resolve().parent.parent / "pyproject.toml"
    if pyproject.is_file():
        text = pyproject.read_text(encoding="utf-8", errors="replace")
        m_proj = _re.search(r"(?ms)^\[project\]\s*(.*?)(?=^\[|\Z)", text)
        if m_proj:
            m = _re.search(r'(?m)^version\s*=\s*"([^"]+)"', m_proj.group(1))
            if m:
                return m.group(1)
    return "2.0.0"


__version__ = _read_version()
__all__ = ["__version__"]
