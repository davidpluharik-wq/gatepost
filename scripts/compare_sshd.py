#!/usr/bin/env python3
"""Compare gatepost against the installed sshd.

`sshd -T -f <config> -C user=...,host=...,addr=...,lport=...` prints the configuration a
connection would actually get. That makes it a free oracle: for every corpus config and
connection, gatepost's resolved values must equal sshd's, keyword by keyword.

The corpus deliberately covers the three rules that static checkers usually get wrong:
first-wins ordering, Match blocks overriding later global lines, and Include expansion in
lexical order. Configurations that sshd rejects must produce a HIGH finding here too.

Usage:
    python scripts/compare_sshd.py            # full corpus
    python scripts/compare_sshd.py --verbose  # also print every config pair
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gatepost import parse, schema  # noqa: E402
from gatepost.effective import resolve  # noqa: E402
from gatepost.match import Context, EmptyUserDatabase  # noqa: E402

# -T rewrites these into forms that are not the configured text: listen addresses gain a
# port, HostKey is the injected test key, and the algorithm lists are expanded.
SKIP = {
    "port",
    "listenaddress",
    "hostkey",
    "hostcertificate",
    "ciphers",
    "macs",
    "kexalgorithms",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "casignaturealgorithms",
    "hostbasedacceptedalgorithms",
    "modulifile",
    "authorizedkeysfile",
    "authorizedprincipalsfile",
    "channeltimeout",
    "rekeylimit",
    "authenticationmethods",
    "setenv",
    "acceptenv",
    "allowusers",
    "allowgroups",
    "denyusers",
    "denygroups",
    "subsystem",
}


def normalise(keyword: str, value: str) -> object:
    kind = schema.kind_of(keyword) if schema.is_known(keyword) else "text"
    text = " ".join(value.split())
    if kind == "bool":
        return schema.parse_bool(text)
    if kind == "time":
        return schema.parse_time(text)
    if kind == "count":
        return int(text) if text.isdigit() else text
    return text.casefold()


def sshd_effective(config_path: Path, context: Optional[Context]) -> Optional[Dict[str, str]]:
    command = ["sshd", "-T", "-f", str(config_path)]
    if context is not None and context.has_facts:
        parts = []
        if context.user is not None:
            parts.append("user=" + context.user)
        if context.host is not None:
            parts.append("host=" + context.host)
        if context.addr is not None:
            parts.append("addr=" + context.addr)
        if context.lport is not None:
            parts.append("lport={}".format(context.lport))
        command.extend(["-C", ",".join(parts)])
    proc = subprocess.run(command, capture_output=True, text=True)
    if proc.returncode != 0:
        return None
    values: Dict[str, str] = {}
    for line in proc.stdout.splitlines():
        keyword, _, value = line.partition(" ")
        values.setdefault(keyword.lower(), value)
    return values


CONFIGS: List[Tuple[str, str]] = [
    (
        "defaults only",
        "",
    ),
    (
        "global scalars",
        """PermitRootLogin no
PasswordAuthentication no
X11Forwarding yes
MaxAuthTries 3
MaxSessions 4
LoginGraceTime 45
ClientAliveInterval 120
GatewayPorts yes
PermitTunnel point-to-point
UsePAM yes
""",
    ),
    (
        "duplicate global keeps the first",
        """PasswordAuthentication no
PasswordAuthentication yes
MaxAuthTries 2
MaxAuthTries 9
""",
    ),
    (
        "match overrides a later global line",
        """Match User backup
    PasswordAuthentication no
PasswordAuthentication yes
""",
    ),
    (
        "match all is an override block",
        """PasswordAuthentication yes
Match all
    PasswordAuthentication no
""",
    ),
    (
        "global before match loses inside the block",
        """PasswordAuthentication no
Match User alice
    PasswordAuthentication yes
""",
    ),
    (
        "unmatched block leaves the global value alone",
        """Match User nobody
    PasswordAuthentication no
PasswordAuthentication no
""",
    ),
    (
        "two matching blocks, first value wins",
        """Match User alice
    MaxAuthTries 3
Match User alice
    MaxAuthTries 8
    MaxSessions 2
""",
    ),
    (
        "address cidr and negation",
        """PasswordAuthentication yes
Match Address 10.0.0.0/8,!10.9.0.0/16
    PasswordAuthentication no
""",
    ),
    (
        "user wildcards and negation",
        """PasswordAuthentication yes
Match User b?b,*min,!admin
    PasswordAuthentication no
""",
    ),
    (
        "comma is or, space is and",
        """PasswordAuthentication yes
Match User alice,bob LocalPort 2222
    PasswordAuthentication no
""",
    ),
    (
        "keyword case and equals form",
        """passwordAUTHENTICATION = no
MAXAUTHTRIES=5
logLevel VERBOSE
""",
    ),
    (
        "quotes and trailing comments",
        """Banner "/etc/ssh/banner file"
PasswordAuthentication no # disabled after the key rollout
ForceCommand echo hello
""",
    ),
    (
        "time suffixes",
        """LoginGraceTime 2m
ClientAliveInterval 1h30m
UnusedConnectionTimeout 30s
""",
    ),
    (
        "address that sshd accepts but never matches",
        """PasswordAuthentication yes
Match Address 10.0.0.999/8
    PasswordAuthentication no
""",
    ),
    (
        "match all with several settings",
        """Match all
    PasswordAuthentication no
    MaxAuthTries 2
    X11Forwarding yes
""",
    ),
]

CONTEXTS: List[Tuple[str, Optional[Context]]] = [
    ("no connection facts", None),
    ("alice", Context(user="alice", host="web01", addr="10.1.2.3", lport=22)),
    ("bob", Context(user="bob", host="web01", addr="10.9.4.5", lport=2222)),
    ("admin", Context(user="admin", host="web01", addr="10.0.0.9", lport=22)),
    ("root", Context(user="root", host="db01", addr="192.168.1.10", lport=22)),
    ("external", Context(user="deploy", host="edge", addr="203.0.113.7", lport=22)),
]

INCLUDES: List[Tuple[str, Dict[str, str]]] = [
    (
        "include order decides the winner",
        {
            "main.conf": """Include {base}/conf.d/*.conf
PasswordAuthentication no
MaxAuthTries 6
""",
            "conf.d/10-first.conf": "PasswordAuthentication yes\nMaxAuthTries 2\n",
            "conf.d/20-second.conf": "PasswordAuthentication no\nX11Forwarding yes\n",
        },
    ),
    (
        "include inside a match block",
        {
            "main.conf": """PasswordAuthentication yes
Match User backup
    Include {base}/match.d/*.conf
""",
            "match.d/password.conf": "PasswordAuthentication no\n",
        },
    ),
    (
        "match block inside an included file",
        {
            "main.conf": """Include {base}/conf.d/*.conf
PasswordAuthentication yes
""",
            "conf.d/10-users.conf": """Match User alice
    PasswordAuthentication no
""",
        },
    ),
    (
        "missing include without a wildcard is ignored",
        {
            "main.conf": """Include {base}/not-there.conf
PasswordAuthentication no
""",
        },
    ),
]

REJECTED: List[Tuple[str, str]] = [
    ("directive inside match", "Match User bob\n    Port 2222\n"),
    ("unknown directive", "PermitRootLogins no\n"),
    ("bad boolean", "PasswordAuthentication maybe\n"),
    ("bad integer", "MaxAuthTries two\n"),
    ("bad enum", "PermitRootLogin sometimes\n"),
    ("bare match", "Match\n    PasswordAuthentication no\n"),
    ("all combined with user", "Match All User bob\n    PasswordAuthentication no\n"),
]


def fixture_root(hostkey: str) -> Path:
    return Path(hostkey).parent


def run_config(
    text: str,
    hostkey: str,
    base: Path,
    name: str,
    context: Optional[Context],
    check_defaults: bool = True,
) -> Tuple[int, int]:
    """Return (compared, mismatched) for one config/context pair."""
    config_path = base / "sshd_config"
    config_path.write_text("HostKey {}\n{}".format(hostkey, text), encoding="utf-8")
    used = context
    oracle = sshd_effective(config_path, context)
    if oracle is None and context is None:
        # sshd insists on lport in -C whenever the file contains Match LocalPort, so a
        # truly empty -C is only possible for files without one.
        used = Context(lport=22)
        oracle = sshd_effective(config_path, used)
    if oracle is None:
        raise SystemExit("sshd rejected the corpus config {!r}".format(name))
    config = parse.load(str(config_path), root=Path("/"))
    resolution = resolve(config, used or Context(), EmptyUserDatabase())
    compared = 0
    mismatched = 0
    for keyword, entry in resolution.values.items():
        if keyword in SKIP or not entry.configured:
            continue
        if keyword not in oracle:
            continue
        compared += 1
        ours = normalise(keyword, entry.value)
        theirs = normalise(keyword, oracle[keyword])
        if ours != theirs:
            mismatched += 1
            print(
                "  MISMATCH {:<24} {:<20} gatepost={!r} sshd={!r}".format(
                    keyword, name, ours, theirs
                )
            )
    # Defaults are part of the claim, but only against the release the table came from.
    if not check_defaults:
        return compared, mismatched
    for keyword, entry in resolution.values.items():
        if entry.scope != "default" or keyword in SKIP or keyword not in oracle:
            continue
        compared += 1
        ours = normalise(keyword, entry.value)
        theirs = normalise(keyword, oracle[keyword])
        if ours != theirs:
            mismatched += 1
            print(
                "  MISMATCH default {:<18} {:<20} gatepost={!r} sshd={!r}".format(
                    keyword, name, ours, theirs
                )
            )
    return compared, mismatched


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--sshd", default=shutil.which("sshd") or "/usr/sbin/sshd")
    args = parser.parse_args(argv)

    if not Path(args.sshd).exists():
        print("sshd not found at {}; this check needs the daemon".format(args.sshd))
        return 2
    version = subprocess.run([args.sshd, "-V"], capture_output=True, text=True)
    banner = (version.stderr or version.stdout).strip().splitlines()[0]
    found = re.search(r"OpenSSH_[\w.]+", banner)
    installed = found.group(0) if found else banner
    check_defaults = installed == schema.SSHD_VERSION
    print("oracle  {}".format(banner))
    print("schema  {} in gatepost/_schema_data.py".format(schema.SSHD_VERSION))
    if not check_defaults:
        print(
            "note    defaults are only compared against the release the table came from; "
            "configured values are compared anyway"
        )

    workdir = Path(tempfile.mkdtemp(prefix="gatepost-oracle-"))
    try:
        hostkey = workdir / "hostkey"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(hostkey)],
            check=True,
        )
        compared = 0
        mismatched = 0

        for name, text in CONFIGS:
            for label, context in CONTEXTS:
                pair = "{} / {}".format(name, label)
                if args.verbose:
                    print("checking {}".format(pair))
                count, bad = run_config(text, str(hostkey), workdir, pair, context, check_defaults)
                compared += count
                mismatched += bad

        for name, files in INCLUDES:
            for filename, content in files.items():
                target = workdir / filename
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content.format(base=workdir), encoding="utf-8")
            for label, context in CONTEXTS:
                pair = "{} / {}".format(name, label)
                count, bad = run_config(
                    (workdir / "main.conf").read_text(),
                    str(hostkey),
                    workdir,
                    pair,
                    context,
                    check_defaults,
                )
                compared += count
                mismatched += bad
            shutil.rmtree(workdir / "conf.d", ignore_errors=True)
            shutil.rmtree(workdir / "match.d", ignore_errors=True)

        # Configurations sshd refuses must be refused here too, at HIGH or above.
        rejected = 0
        for name, text in REJECTED:
            path = workdir / "sshd_config"
            path.write_text("HostKey {}\n{}".format(hostkey, text), encoding="utf-8")
            oracle = sshd_effective(path, None)
            config = parse.load(str(path), root=Path("/"))
            high = [d for d in config.diagnostics if d.severity >= 40]
            ok = oracle is None and bool(high)
            if not ok:
                mismatched += 1
                print(
                    "  MISMATCH reject {:<22} sshd_ok={} gatepost_high={}".format(
                        name, oracle is not None, bool(high)
                    )
                )
            rejected += 1

        print(
            "\n{} config/context pairs, {} value comparisons, {} mismatched, "
            "{} rejected configs checked".format(
                len(CONFIGS) * len(CONTEXTS) + len(INCLUDES) * len(CONTEXTS),
                compared,
                mismatched,
                rejected,
            )
        )
        if mismatched:
            print("FAIL")
            return 1
        print("OK")
        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
