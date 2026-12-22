"""Bundle source helper for WinRE facade/subpackage layout (v2.0.0)."""
from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

_SPLIT_PACKAGES: dict[str, str] = {
    "remote_driver.py": "transport",
    "agentic.py": "tools_agent",
    "reporting.py": "report",
    "debug_loops.py": "debug",
    "findings.py": "finding_parts",
    "orchestrator.py": "orch",
}


def read_module_source(rel_or_path: str | Path) -> str:
    """Return a module's source, expanding decomposed v2.0.0 facades to include submodules."""
    p = Path(rel_or_path)
    if not p.is_absolute():
        p = REPO / p
    text = p.read_text(encoding="utf-8-sig")
    pkg_name = _SPLIT_PACKAGES.get(p.name)
    if pkg_name and p.parent.name == "winre":
        pkg_dir = p.parent / pkg_name
        if pkg_dir.is_dir():
            parts = [text]
            for sub in sorted(pkg_dir.glob("*.py")):
                if sub.name == "__init__.py":
                    continue
                parts.append(sub.read_text(encoding="utf-8-sig"))
            return "\n\n".join(parts)
    return text
