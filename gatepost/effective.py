"""Resolve the effective configuration for one connection context.

OpenSSH applies values in this order, and no other:

1. the first occurrence of a keyword outside any Match block, and
2. the first occurrence inside a Match block that matches the connection, which beats
   the global value even when the global line comes later in the file.

``Match all`` is an ordinary block that happens to match everything, so it overrides the
global value just like any other block; it does not reset the file to global scope. With
no connection facts (the daemon's ``sshd -T`` without ``-C``), only ``Match all`` applies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from . import schema
from .match import Context, UserDatabase, evaluate_block
from .model import Config, Directive, Origin


@dataclass(frozen=True)
class EffectiveValue:
    keyword: str
    value: str
    scope: str  # "match", "global", "default" or "unset"
    origin: Optional[Origin] = None

    @property
    def configured(self) -> bool:
        return self.scope in ("global", "match")

    @property
    def boolean(self) -> Optional[bool]:
        return schema.parse_bool(self.value) if self.value else None

    def as_json(self) -> Dict[str, object]:
        entry: Dict[str, object] = {"value": self.value, "scope": self.scope}
        if self.origin is not None:
            entry["origin"] = self.origin.as_json()
        return entry


@dataclass
class Resolution:
    context: Context
    values: Dict[str, EffectiveValue] = field(default_factory=dict)
    matched_blocks: List[int] = field(default_factory=list)
    undecided_blocks: List[int] = field(default_factory=list)

    def get(self, keyword: str) -> str:
        entry = self.values.get(keyword)
        return "" if entry is None else entry.value

    def setting(self, keyword: str) -> EffectiveValue:
        entry = self.values.get(keyword)
        if entry is not None:
            return entry
        return EffectiveValue(keyword, "", "unset", None)

    def flag(self, keyword: str) -> Optional[bool]:
        return self.setting(keyword).boolean

    def changed(self) -> List[EffectiveValue]:
        return [
            value
            for value in sorted(self.values.values(), key=lambda v: v.keyword)
            if value.configured
        ]

    def as_json(self) -> Dict[str, object]:
        return {
            "context": self.context.as_json(),
            "matched_blocks": list(self.matched_blocks),
            "undecided_blocks": list(self.undecided_blocks),
            "values": {
                keyword: value.as_json()
                for keyword, value in sorted(self.values.items())
                if value.configured
            },
        }


@dataclass(frozen=True)
class Duplicate:
    """A line that is silently ignored because the same keyword came first."""

    keyword: str
    written: str
    winner: Origin
    loser: Origin


def collect(
    directives: Sequence[Directive],
) -> Tuple[Dict[str, List[Directive]], List[Duplicate]]:
    """Group occurrences per keyword.

    Accumulating keywords keep every occurrence. Everything else is first-wins, and the
    lines that lose are returned so the report can name them.
    """
    occurrences: Dict[str, List[Directive]] = {}
    duplicates: List[Duplicate] = []
    for directive in directives:
        seen = occurrences.get(directive.keyword)
        if seen is None:
            occurrences[directive.keyword] = [directive]
            continue
        if directive.keyword in schema.ACCUMULATING:
            seen.append(directive)
            continue
        duplicates.append(
            Duplicate(directive.keyword, directive.written, seen[0].origin, directive.origin)
        )
    return occurrences, duplicates


def combine(entries: Sequence[Directive]) -> str:
    """The effective value for a keyword that may have several occurrences."""
    if len(entries) == 1:
        return entries[0].value
    values: List[str] = []
    for entry in entries:
        if entry.value not in values:
            values.append(entry.value)
    return " ".join(values)


def resolve(config: Config, context: Context, users: UserDatabase) -> Resolution:
    global_entries, _ = collect(config.globals)
    match_entries: Dict[str, List[Directive]] = {}
    matched: List[int] = []
    undecided: List[int] = []

    for block in config.blocks:
        outcome = evaluate_block(block.criteria, context, users)
        if outcome == "unknown":
            undecided.append(block.index)
            continue
        if outcome != "yes":
            continue
        matched.append(block.index)
        inner, _ = collect(list(block.directives))
        for keyword, entries in inner.items():
            if keyword in schema.ACCUMULATING:
                match_entries.setdefault(keyword, []).extend(entries)
            elif keyword not in match_entries:
                match_entries[keyword] = entries

    resolution = Resolution(context=context, matched_blocks=matched, undecided_blocks=undecided)
    for keyword in sorted(set(schema.KNOWN) | set(global_entries) | set(match_entries)):
        entries = match_entries.get(keyword)
        if entries:
            resolution.values[keyword] = EffectiveValue(
                keyword=keyword,
                value=combine(entries),
                scope="match",
                origin=entries[0].origin,
            )
            continue
        entries = global_entries.get(keyword)
        if entries:
            resolution.values[keyword] = EffectiveValue(
                keyword=keyword,
                value=combine(entries),
                scope="global",
                origin=entries[0].origin,
            )
            continue
        default = schema.default_for(keyword)
        resolution.values[keyword] = EffectiveValue(
            keyword=keyword,
            value="" if default is None else default,
            scope="unset" if default is None else "default",
        )
    return resolution


def effective_difference(
    left: Resolution, right: Resolution
) -> List[Tuple[str, EffectiveValue, EffectiveValue]]:
    """Keywords whose effective value differs between two resolutions."""
    changes = []
    for keyword in sorted(set(left.values) | set(right.values)):
        before = left.setting(keyword)
        after = right.setting(keyword)
        if before.value != after.value:
            changes.append((keyword, before, after))
    return changes
