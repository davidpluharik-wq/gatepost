#!/usr/bin/env python3
"""Verify that every console block in README.md matches real output.

The README's examples are captured output, not sketches. This script re-runs each
documented command and fails when the text has drifted. A block whose last line is
``...`` is compared as a prefix, so a long report can be abbreviated honestly.

Usage:
    python scripts/check_readme.py
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"


def console_blocks(text: str) -> List[str]:
    parts = text.split("```console\n")
    return [part.split("```")[0] for part in parts[1:]]


def main() -> int:
    blocks = console_blocks(README.read_text(encoding="utf-8"))
    if not blocks:
        print("no console blocks found")
        return 1
    env = dict(os.environ)
    env["NO_COLOR"] = "1"
    failures = 0
    checked = 0
    for block in blocks:
        lines = block.rstrip("\n").splitlines()
        if not lines or not lines[0].startswith("$ "):
            continue
        command = lines[0][2:]
        expected = lines[1:]
        checked += 1
        argv = shlex.split(command)
        if argv and argv[0] == "gatepost":
            # Run from the source tree when the entry point is not installed.
            argv = [sys.executable, "-m", "gatepost"] + argv[1:]
        proc = subprocess.run(
            argv,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            env=env,
        )
        actual = proc.stdout.rstrip("\n").splitlines()
        prefix = bool(expected) and expected[-1].strip() == "..."
        wanted = expected[:-1] if prefix else expected
        ok = actual[: len(wanted)] == wanted if prefix else actual == wanted
        if not ok or (proc.returncode not in (0, 1) and not prefix):
            failures += 1
            print(
                "MISMATCH {}\n  command: {}\n  exit: {}".format(checked, command, proc.returncode)
            )
            for index in range(max(len(wanted), len(actual))):
                want = wanted[index] if index < len(wanted) else "<missing>"
                have = actual[index] if index < len(actual) else "<missing>"
                if want != have:
                    print(
                        "  line {}:\n    want: {!r}\n    have: {!r}".format(index + 1, want, have)
                    )
                    break
    if failures:
        print("{} of {} console blocks drifted".format(failures, checked))
        return 1
    print("{} of {} console blocks match".format(checked, checked))
    return 0


if __name__ == "__main__":
    sys.exit(main())
