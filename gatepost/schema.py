"""What OpenSSH 10.6p2 accepts, as data.

The directive table itself lives in :mod:`gatepost._schema_data`, which is generated from
the installed ``man 5 sshd_config`` and ``sshd -T``. Each entry is
``(default, kind, allowed_in_match)``. This module adds the hand-written layers on top:
value kinds that need judgement, the weak algorithm lists, the downstream-build
directives, and the parsing helpers.

``default`` is the value sshd reports when the keyword is absent, or ``None`` when the
keyword has no default (an unset list or command). ``kind`` drives value validation:
``bool`` accepts ``yes``/``no`` only, ``count`` and ``time`` accept integers (``time``
also accepts ``1h30m`` suffix notation), ``enum`` has a closed set of words, and
``algorithms`` is a comma-separated list where ``+``, ``-`` and ``^`` prefixes modify
the default set instead of replacing it.

Regenerate with ``python tools/gen_schema.py`` against another OpenSSH release. A keyword
missing from this table is reported as an unknown directive, which is what sshd does with
it: it refuses to start.
"""

from __future__ import annotations

import re
from typing import Dict, FrozenSet, Optional, Tuple

from ._schema_data import SCHEMA, SSHD_VERSION

__all__ = [
    "ACCUMULATING",
    "ALLOWED_IN_MATCH",
    "ALGORITHM_KEYWORDS",
    "DISTRO_KEYWORDS",
    "ENUMS",
    "KNOWN",
    "LOG_LEVELS",
    "PERMIT_ROOT_LOGIN",
    "SCHEMA",
    "SSHD_VERSION",
    "WEAK_ALGORITHMS",
    "algorithm_entries",
    "default_for",
    "is_allowed_in_match",
    "is_known",
    "kind_of",
    "parse_bool",
    "parse_time",
]

# Generated from OpenSSH 10.6p2 portable directives; see tools/gen_schema.py.

# Directives added by downstream OpenSSH builds (Debian and Ubuntu here). They are
# accepted so a Debian host does not look broken, but they carry no default and no policy
# rule. A build that does not know them rejects the line, which is the safer failure.
DISTRO_KEYWORDS = {
    "agentsocketpath": (None, "text", False),
    "debianbanner": (None, "text", False),
    "hostkeyagent": (None, "text", False),
    "logverbose": (None, "text", False),
    "persourcemaxstartups": (None, "text", False),
    "persourcenetblocksize": (None, "text", False),
    "persourcepenalties": (None, "text", False),
    "persourcepenaltyexemptlist": (None, "text", False),
    "sshdauthpath": (None, "text", False),
    "sshdsessionpath": (None, "text", False),
}
SCHEMA.update(DISTRO_KEYWORDS)

KNOWN: FrozenSet[str] = frozenset(SCHEMA)
ALLOWED_IN_MATCH: FrozenSet[str] = frozenset(k for k, v in SCHEMA.items() if v[2])

PERMIT_ROOT_LOGIN = ("yes", "prohibit-password", "without-password", "forced-commands-only", "no")
LOG_LEVELS = (
    "QUIET",
    "FATAL",
    "ERROR",
    "INFO",
    "VERBOSE",
    "DEBUG",
    "DEBUG1",
    "DEBUG2",
    "DEBUG3",
)
ENUMS: Dict[str, Tuple[str, ...]] = {
    "permitrootlogin": PERMIT_ROOT_LOGIN,
    "loglevel": LOG_LEVELS,
    "addressfamily": ("any", "inet", "inet6"),
    "fingerprinthash": ("md5", "sha256"),
    "compression": ("yes", "no", "delayed"),
    "gatewayports": ("yes", "no", "clientspecified"),
    "permittunnel": ("yes", "no", "point-to-point", "ethernet"),
}

ALGORITHM_KEYWORDS = (
    "ciphers",
    "macs",
    "kexalgorithms",
    "hostkeyalgorithms",
    "pubkeyacceptedalgorithms",
    "casignaturealgorithms",
    "hostbasedacceptedalgorithms",
)

# Primitives with a broken or obsolete foundation: 3DES/CAST/Blowfish/RC4 ciphers,
# CBC-mode AES, MD5 and SHA-1 MACs, SHA-1 key exchange including group1, DSA keys,
# and the SHA-1 "ssh-rsa" signature algorithm. Names are matched case-insensitively.
WEAK_ALGORITHMS: Dict[str, FrozenSet[str]] = {
    "ciphers": frozenset(
        {
            "3des-cbc",
            "arcfour",
            "arcfour128",
            "arcfour256",
            "blowfish-cbc",
            "cast128-cbc",
            "aes128-cbc",
            "aes192-cbc",
            "aes256-cbc",
            "rijndael-cbc@lysator.liu.se",
            "none",
        }
    ),
    "macs": frozenset(
        {
            "hmac-md5",
            "hmac-md5-96",
            "hmac-md5-etm@openssh.com",
            "hmac-md5-96-etm@openssh.com",
            "hmac-sha1",
            "hmac-sha1-96",
            "hmac-sha1-etm@openssh.com",
            "hmac-sha1-96-etm@openssh.com",
            "umac-64@openssh.com",
            "umac-64-etm@openssh.com",
        }
    ),
    "kexalgorithms": frozenset(
        {
            "diffie-hellman-group1-sha1",
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1",
        }
    ),
    "hostkeyalgorithms": frozenset(
        {
            "ssh-dss",
            "ssh-dss-cert-v01@openssh.com",
            "ssh-rsa",
            "ssh-rsa-cert-v01@openssh.com",
        }
    ),
    "pubkeyacceptedalgorithms": frozenset(
        {
            "ssh-dss",
            "ssh-dss-cert-v01@openssh.com",
            "ssh-rsa",
            "ssh-rsa-cert-v01@openssh.com",
        }
    ),
    "casignaturealgorithms": frozenset({"ssh-dss", "ssh-dss-cert-v01@openssh.com", "ssh-rsa"}),
    "hostbasedacceptedalgorithms": frozenset(
        {
            "ssh-dss",
            "ssh-dss-cert-v01@openssh.com",
            "ssh-rsa",
            "ssh-rsa-cert-v01@openssh.com",
        }
    ),
}

_TIME_RE = re.compile(r"^(?:(\d+)([smhdw])?)+$", re.IGNORECASE)
_TIME_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def default_for(keyword: str) -> Optional[str]:
    """The sshd default for a keyword, or None when it has no default value."""
    entry = SCHEMA.get(keyword.lower())
    return None if entry is None else entry[0]


def kind_of(keyword: str) -> str:
    entry = SCHEMA.get(keyword.lower())
    return "text" if entry is None else entry[1]


def is_known(keyword: str) -> bool:
    return keyword.lower() in KNOWN


def is_allowed_in_match(keyword: str) -> bool:
    return keyword.lower() in ALLOWED_IN_MATCH


def parse_bool(value: str) -> Optional[bool]:
    """True/False for yes/no, None for anything else. sshd accepts nothing else."""
    lowered = value.strip().lower()
    if lowered == "yes":
        return True
    if lowered == "no":
        return False
    return None


def parse_time(value: str) -> Optional[int]:
    """Seconds from ``120``, ``2m`` or ``1h30m``. None when the syntax is invalid."""
    text = value.strip().lower()
    if not text or not _TIME_RE.match(text):
        return None
    total = 0
    pos = 0
    for match in re.finditer(r"(\d+)([smhdw]?)", text):
        if match.start() != pos:
            return None
        total += int(match.group(1)) * _TIME_UNITS[match.group(2)]
        pos = match.end()
    return total if pos == len(text) else None


def algorithm_entries(value: str) -> Tuple[str, ...]:
    """Split an algorithm list into entries, ignoring a leading +, - or ^ modifier."""
    text = value.strip()
    if text[:1] in ("+", "-", "^"):
        text = text[1:]
    return tuple(part.strip().lower() for part in text.split(",") if part.strip())


# Keywords that may appear more than once and whose occurrences all stay in effect.
# Verified against sshd -T: two Port, ListenAddress, HostKey, HostCertificate,
# AllowUsers, AllowGroups, DenyUsers, DenyGroups, AcceptEnv and SetEnv lines all survive.
# Inside a Match block the block's list replaces the global list rather than extending it.
ACCUMULATING: FrozenSet[str] = frozenset(
    {
        "port",
        "listenaddress",
        "hostkey",
        "hostcertificate",
        "allowusers",
        "allowgroups",
        "denyusers",
        "denygroups",
        "acceptenv",
        "setenv",
    }
)
