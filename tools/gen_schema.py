#!/usr/bin/env python3
"""Regenerate gatepost/_schema_data.py from the OpenSSH installed on this machine.

The directive table is data, so it should be reproducible rather than hand-edited:

    python tools/gen_schema.py            # rewrite gatepost/_schema_data.py
    python tools/gen_schema.py --check    # exit 1 when the file is out of date

Two sources are used, both from the target system: the keyword headings in
``man 5 sshd_config`` and the defaults printed by ``sshd -T``. ``sshd -T`` will not run
without a host key, so a throwaway one is generated in a temporary directory.

Directives that only exist in downstream builds are excluded here and added back in
``gatepost/schema.py`` with a comment, so a Debian host and a Fedora host can be compared
without quietly accepting each other's extensions.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "gatepost" / "_schema_data.py"

HEADER = '''"""Generated directive table. Do not edit by hand.

Regenerate with ``python tools/gen_schema.py`` against the OpenSSH you target.

Source: ``man 5 sshd_config`` and ``sshd -T`` on {version} (portable), with the
directives that only exist in downstream builds removed -- those are added back in
:mod:`gatepost.schema` so they can be reviewed separately.
"""

from __future__ import annotations

from typing import Dict, Optional, Tuple

# The release this table was generated from. Equality checks against a live daemon only
# make sense on this version; other releases are handled by the caller.
SSHD_VERSION = {version!r}

SCHEMA: Dict[str, Tuple[Optional[str], str, bool]] = {{'''

FOOTER = "}\n"

# Present in Debian/Ubuntu builds only. Kept out of the generated file; schema.py adds
# them back so they can be reviewed and removed in one place.
DOWNSTREAM = {
    "agentsocketpath",
    "debianbanner",
    "hostkeyagent",
    "logverbose",
    "persourcemaxstartups",
    "persourcenetblocksize",
    "persourcepenalties",
    "persourcepenaltyexemptlist",
    "sshdauthpath",
    "sshdsessionpath",
}

ALGORITHMS = {
    "casignaturealgorithms",
    "ciphers",
    "hostbasedacceptedalgorithms",
    "hostkeyalgorithms",
    "kexalgorithms",
    "macs",
    "pubkeyacceptedalgorithms",
}
ENUMS = {"permitrootlogin"}
TIMES = {"channeltimeout", "clientaliveinterval", "logingracetime", "unusedconnectiontimeout"}
SKIP = {"match"}

# sshd -T echoes these back as configured rather than reporting a default, so the value it
# prints describes the machine that ran the generator. They have no default.
NO_DEFAULT = {"hostkey", "listenaddress"}

# SetEnv's man heading sits on the same line as its description, which the heading scan
# cannot see, and sshd -T leaves it out because it has no default value. It is part of the
# documented Match keyword set, so it is named here rather than patched in by hand.
HEADING_EXCEPTIONS = {"setenv"}


def man_text() -> str:
    proc = subprocess.run(
        ["bash", "-lc", "man 5 sshd_config | col -b"], capture_output=True, text=True
    )
    if proc.returncode != 0 or not proc.stdout:
        raise SystemExit("cannot read man 5 sshd_config")
    return proc.stdout


def man_keywords(text: str) -> Set[str]:
    return {
        line.strip().lower()
        for line in text.splitlines()
        if re.fullmatch(r" {2,6}[A-Z][A-Za-z0-9]+", line)
    }


def allowed_in_match(text: str, names: Sequence[str]) -> Set[str]:
    index = text.find("Only a subset of keywords")
    if index < 0:
        raise SystemExit("cannot find the Match subsection in man 5 sshd_config")
    paragraph = text[index:].split("\n\n")[0]
    words = {word.lower() for word in re.findall(r"[A-Za-z][A-Za-z0-9]+", paragraph)}
    return words & set(names)


def sshd_version() -> str:
    proc = subprocess.run(["sshd", "-V"], capture_output=True, text=True)
    lines = (proc.stderr or proc.stdout).strip().splitlines()
    if not lines:
        raise SystemExit("sshd -V printed nothing")
    match = re.search(r"OpenSSH_[\w.]+", lines[0])
    return match.group(0) if match else lines[0]


def defaults() -> Dict[str, str]:
    workdir = Path(tempfile.mkdtemp(prefix="gatepost-gen-"))
    try:
        hostkey = workdir / "hostkey"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(hostkey)],
            check=True,
        )
        config = workdir / "sshd_config"
        config.write_text("HostKey {}\n".format(hostkey), encoding="utf-8")
        proc = subprocess.run(["sshd", "-T", "-f", str(config)], capture_output=True, text=True)
        if proc.returncode != 0:
            raise SystemExit("sshd -T failed: " + proc.stderr.strip())
        values: Dict[str, str] = {}
        for line in proc.stdout.splitlines():
            keyword, _, value = line.partition(" ")
            values.setdefault(keyword.lower(), value)
        return values
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def kind_of(name: str, default: Optional[str]) -> str:
    if name in ENUMS:
        return "enum"
    if name in ALGORITHMS:
        return "algorithms"
    if name in TIMES:
        return "time"
    if default in ("yes", "no"):
        return "bool"
    if default is not None and re.fullmatch(r"\d+", default):
        return "count"
    return "text"


def build(version: str) -> str:
    text = man_text()
    values = defaults()
    names = sorted((man_keywords(text) | set(values) | HEADING_EXCEPTIONS) - DOWNSTREAM - SKIP)
    allowed = allowed_in_match(text, names)
    lines = [HEADER.format(version=version)]
    for name in names:
        default = None if name in NO_DEFAULT else values.get(name)
        lines.append(
            "    {!r}: ({!r}, {!r}, {}),".format(
                name, default, kind_of(name, default), name in allowed
            )
        )
    lines.append(FOOTER)
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail when the file is stale")
    args = parser.parse_args(argv)

    for binary in ("sshd", "ssh-keygen"):
        if not shutil.which(binary):
            raise SystemExit("{} is not installed".format(binary))

    version = sshd_version()
    text = build(version)
    count = sum(1 for line in text.splitlines() if line.startswith("    '"))

    if args.check:
        current = TARGET.read_text(encoding="utf-8") if TARGET.exists() else ""
        if current != text:
            print("{} is out of date; run python tools/gen_schema.py".format(TARGET))
            return 1
        print("{} is up to date ({} directives)".format(TARGET, count))
        return 0

    TARGET.write_text(text, encoding="utf-8")
    print("wrote {} ({} directives, {})".format(TARGET, count, version))
    return 0


if __name__ == "__main__":
    sys.exit(main())
