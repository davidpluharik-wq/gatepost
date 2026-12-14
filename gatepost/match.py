"""Match criteria: parsing, user lookup and evaluation.

OpenSSH evaluates a ``Match`` line as a conjunction of criteria; within one criterion a
comma-separated list is a disjunction, and a ``!`` pattern vetoes the criterion outright
no matter where it appears in the list. Wildcards are ``*`` and ``?`` only, not the
``[...]`` classes that :mod:`fnmatch` would accept, so the matching is done with a small
translation instead of :mod:`fnmatch`.
"""

from __future__ import annotations

import grp
import ipaddress
import os
import pwd
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

from .model import Criterion, Origin, Pattern

CRITERIA = ("user", "group", "host", "address", "localport", "all")
NUMERIC_CRITERIA = ("localport",)

UNKNOWN = "unknown"


class MatchError(ValueError):
    """A Match line that sshd would refuse."""


@lru_cache(maxsize=512)
def _compile(pattern: str, ignore_case: bool = False) -> "re.Pattern[str]":
    body = []
    for char in pattern:
        if char == "*":
            body.append(".*")
        elif char == "?":
            body.append(".")
        else:
            body.append(re.escape(char))
    flags = re.IGNORECASE if ignore_case else 0
    return re.compile("^" + "".join(body) + "$", flags)


def glob_match(pattern: str, value: str, ignore_case: bool = False) -> bool:
    """``*`` and ``?`` matching, the two wildcards OpenSSH implements."""
    return _compile(pattern, ignore_case).match(value) is not None


def _network(pattern: str) -> Optional["ipaddress._BaseNetwork"]:
    try:
        return ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return None


def address_match(patterns: Sequence[Pattern], value: Optional[str]) -> Optional[bool]:
    """True/False, or None when no address is available to test."""
    if value is None:
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    matched = False
    for pattern in patterns:
        if pattern.text == "*":
            hit = True
        else:
            network = _network(pattern.text)
            if network is None:
                continue
            hit = address.version == network.version and address in network
        if hit and pattern.negated:
            return False
        if hit:
            matched = True
    return matched


def name_match(
    patterns: Sequence[Pattern], value: Optional[str], ignore_case: bool = False
) -> bool:
    if value is None:
        return False
    matched = False
    for pattern in patterns:
        if glob_match(pattern.text, value, ignore_case):
            if pattern.negated:
                return False
            matched = True
    return matched


@dataclass(frozen=True)
class Context:
    """The connection facts a ``Match`` line can be tested against."""

    user: Optional[str] = None
    host: Optional[str] = None
    addr: Optional[str] = None
    lport: Optional[int] = None
    groups: Optional[FrozenSet[str]] = None
    label: str = ""

    @property
    def has_facts(self) -> bool:
        return any(value is not None for value in (self.user, self.host, self.addr, self.lport))

    @property
    def name(self) -> str:
        return self.label or render_context(self)

    def as_json(self) -> Dict[str, object]:
        entry: Dict[str, object] = {"label": self.name}
        for key in ("user", "host", "addr", "lport"):
            value = getattr(self, key)
            if value is not None:
                entry[key] = value
        if self.groups:
            entry["groups"] = sorted(self.groups)
        return entry


def render_context(context: Context) -> str:
    if not context.has_facts:
        return "global"
    parts = []
    if context.user:
        parts.append(context.user)
    if context.addr:
        parts.append("@" + context.addr)
    if context.host:
        parts.append("host=" + context.host)
    if context.lport is not None:
        parts.append("port={}".format(context.lport))
    return " ".join(parts)


def parse_context(spec: str) -> Context:
    """Parse ``user=bob,host=web01,addr=10.0.0.5,lport=2222`` the way ``sshd -C`` does."""
    fields: Dict[str, str] = {}
    last: Optional[str] = None
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        key, sep, value = chunk.partition("=")
        if not sep:
            if last is None:
                raise MatchError("context needs key=value pairs, got {!r}".format(chunk))
            fields[last] = fields[last] + "," + chunk
            continue
        key = key.strip().lower()
        if key not in ("user", "host", "addr", "lport", "groups"):
            raise MatchError("unknown context key {!r}".format(key))
        fields[key] = value.strip()
        last = key
    lport: Optional[int] = None
    if "lport" in fields:
        try:
            lport = int(fields["lport"])
        except ValueError as exc:
            raise MatchError("lport must be a number, got {!r}".format(fields["lport"])) from exc
    addr = fields.get("addr")
    if addr is not None:
        try:
            ipaddress.ip_address(addr)
        except ValueError as exc:
            raise MatchError("addr must be an IP address, got {!r}".format(addr)) from exc
    groups: Optional[FrozenSet[str]] = None
    if "groups" in fields:
        groups = frozenset(item.strip() for item in fields["groups"].split(",") if item.strip())
    return Context(
        user=fields.get("user"),
        host=fields.get("host"),
        addr=addr,
        lport=lport,
        groups=groups,
    )


class UserDatabase:
    """Group membership lookup. ``None`` means "cannot be determined offline"."""

    def groups_for(self, user: str) -> Optional[FrozenSet[str]]:
        raise NotImplementedError


class SystemUserDatabase(UserDatabase):
    """Reads /etc/passwd and /etc/group through the standard library."""

    def __init__(self) -> None:
        self._cache: Dict[str, Optional[FrozenSet[str]]] = {}

    def groups_for(self, user: str) -> Optional[FrozenSet[str]]:
        if user in self._cache:
            return self._cache[user]
        try:
            entry = pwd.getpwnam(user)
        except KeyError:
            self._cache[user] = None
            return None
        names = set()
        try:
            names.add(grp.getgrgid(entry.pw_gid).gr_name)
        except KeyError:
            pass
        try:
            all_groups: Iterable[grp.struct_group] = grp.getgrall()
        except OSError:
            all_groups = []
        for group in all_groups:
            if user in group.gr_mem and group.gr_name not in names:
                names.add(group.gr_name)
        result = frozenset(names) if names else frozenset()
        self._cache[user] = result
        return result


class StaticUserDatabase(UserDatabase):
    """Membership from a JSON mapping, so a CI run does not depend on the build host."""

    def __init__(self, mapping: Dict[str, Iterable[str]]) -> None:
        self._mapping = {
            str(user): frozenset(str(g) for g in groups) for user, groups in mapping.items()
        }

    def groups_for(self, user: str) -> Optional[FrozenSet[str]]:
        return self._mapping.get(user)


class EmptyUserDatabase(UserDatabase):
    """Never resolves anything; every ``Group`` criterion stays undecided."""

    def groups_for(self, user: str) -> Optional[FrozenSet[str]]:
        return None


def default_user_database() -> UserDatabase:
    if os.path.isdir("/etc") and os.path.exists("/etc/passwd"):
        return SystemUserDatabase()
    return EmptyUserDatabase()


def parse_criteria(tokens: Sequence[str], origin: Origin) -> Tuple[Criterion, ...]:
    """Turn the tokens after ``Match`` into criteria. Raises MatchError like sshd."""
    if not tokens:
        raise MatchError('no argument after keyword "Match"')
    criteria: List[Criterion] = []
    current: Optional[str] = None
    patterns: List[Pattern] = []
    raw: List[str] = []

    def flush() -> None:
        nonlocal current, patterns, raw
        if current is None:
            return
        if current in NUMERIC_CRITERIA:
            for pattern in patterns:
                if pattern.text != "*" and not pattern.text.isdigit():
                    raise MatchError(
                        "{} needs a port number, got {!r}".format(current, pattern.text)
                    )
        if current == "address" and not patterns:
            raise MatchError("Address needs at least one network")
        criteria.append(
            Criterion(
                kind=current,
                patterns=tuple(patterns),
                text="{} {}".format(current.capitalize(), ",".join(raw)),
                origin=origin,
            )
        )
        current, patterns, raw = None, [], []

    for token in tokens:
        lowered = token.lower()
        if lowered in CRITERIA:
            flush()
            current = lowered
            continue
        if current is None:
            raise MatchError("unsupported Match attribute {!r}".format(token))
        for piece in token.split(","):
            if not piece:
                raise MatchError("empty pattern in Match criteria")
            negated = piece.startswith("!")
            text = piece[1:] if negated else piece
            if not text:
                raise MatchError("empty pattern after '!' in Match criteria")
            patterns.append(Pattern(text=text, negated=negated))
            raw.append(piece)
    flush()

    kinds = [c.kind for c in criteria]
    if "all" in kinds and len(criteria) > 1:
        raise MatchError("All cannot be combined with other Match criteria")
    if "all" in kinds and criteria[0].patterns:
        raise MatchError("All does not take a pattern")
    return tuple(criteria)


def evaluate_criterion(criterion: Criterion, context: Context, users: UserDatabase) -> str:
    """Return ``yes``, ``no`` or ``unknown`` for one criterion."""
    kind = criterion.kind
    if kind == "all":
        return "yes"
    if not context.has_facts:
        return "no"
    if kind == "user":
        return "yes" if name_match(criterion.patterns, context.user) else "no"
    if kind == "host":
        if name_match(criterion.patterns, context.host, ignore_case=True):
            return "yes"
        if address_match(criterion.patterns, context.addr):
            return "yes"
        return "no"
    if kind == "address":
        verdict = address_match(criterion.patterns, context.addr)
        if verdict is None:
            return "unknown"
        return "yes" if verdict else "no"
    if kind == "localport":
        if context.lport is None:
            return "no"
        matched = False
        for pattern in criterion.patterns:
            hit = pattern.text == "*" or (
                pattern.text.isdigit() and int(pattern.text) == context.lport
            )
            if hit and pattern.negated:
                return "no"
            if hit:
                matched = True
        return "yes" if matched else "no"
    if kind == "group":
        if context.user is None:
            return "no"
        groups = context.groups
        if groups is None:
            groups = users.groups_for(context.user)
        if groups is None:
            return "unknown"
        matched = False
        for pattern in criterion.patterns:
            if any(glob_match(pattern.text, group) for group in groups):
                if pattern.negated:
                    return "no"
                matched = True
        return "yes" if matched else "no"
    return "unknown"


def evaluate_block(criteria: Sequence[Criterion], context: Context, users: UserDatabase) -> str:
    """A Match line is a conjunction. One decisive ``no`` beats any ``unknown``."""
    undecided = False
    for criterion in criteria:
        verdict = evaluate_criterion(criterion, context, users)
        if verdict == "no":
            return "no"
        if verdict == "unknown":
            undecided = True
    return "unknown" if undecided else "yes"


@dataclass
class BlockVerdict:
    index: int
    outcome: str
    undecided: List[str] = field(default_factory=list)
