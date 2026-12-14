from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Dict

from gatepost.match import Context, StaticUserDatabase, parse_context

GROUPS = {"backup": ["backup", "wheel"], "alice": ["ssh-users"]}


def write_tree(files: Dict[str, str]) -> Path:
    """Materialise a config tree in a temp directory."""
    root = Path(tempfile.mkdtemp(prefix="gatepost-test-"))
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


def context(spec: str = "") -> Context:
    return parse_context(spec) if spec else Context()


__all__ = ["GROUPS", "write_tree", "context", "StaticUserDatabase"]
