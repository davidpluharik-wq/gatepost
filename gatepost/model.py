"""Data types shared by the parser, the resolver and the reports."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


class Severity(enum.IntEnum):
    """Ordered so findings can be sorted and thresholded with plain comparisons."""

    INFO = 10
    LOW = 20
    MEDIUM = 30
    HIGH = 40
    CRITICAL = 50

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def tag(self) -> str:
        return LEVEL_TAGS[self]

    @classmethod
    def parse(cls, text: str) -> "Severity":
        name = text.strip().upper()
        if name not in cls.__members__:
            raise ValueError("unknown severity {!r}".format(text))
        return cls[name]


LEVEL_TAGS: Dict[Severity, str] = {
    Severity.INFO: "INFO",
    Severity.LOW: "LOW",
    Severity.MEDIUM: "MED",
    Severity.HIGH: "HIGH",
    Severity.CRITICAL: "CRIT",
}

SEVERITY_ORDER: Tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


@dataclass(frozen=True)
class Origin:
    """Where a line came from. ``path`` is the path as it was opened."""

    path: str
    line: int
    text: str = ""

    @property
    def where(self) -> str:
        return "{}:{}".format(self.path, self.line)

    def as_json(self) -> Dict[str, object]:
        return {"path": self.path, "line": self.line}


@dataclass(frozen=True)
class Pattern:
    """One entry of a Match criterion. A leading ``!`` turns it into an exclusion."""

    text: str
    negated: bool = False

    def as_json(self) -> Dict[str, object]:
        return {"text": self.text, "negated": self.negated}


@dataclass(frozen=True)
class Criterion:
    """One ``User``/``Group``/``Host``/``Address``/``LocalPort``/``All`` clause."""

    kind: str
    patterns: Tuple[Pattern, ...]
    text: str
    origin: Origin

    def as_json(self) -> Dict[str, object]:
        return {
            "kind": self.kind,
            "text": self.text,
            "patterns": [p.as_json() for p in self.patterns],
        }


@dataclass(frozen=True)
class Directive:
    """A single keyword line, with the spelling that was actually used."""

    keyword: str
    written: str
    value: str
    args: Tuple[str, ...]
    raw: str
    origin: Origin
    block: Optional[int] = None

    @property
    def scope(self) -> str:
        return "global" if self.block is None else "match"

    def as_json(self) -> Dict[str, object]:
        return {
            "keyword": self.keyword,
            "value": self.value,
            "scope": self.scope,
            "origin": self.origin.as_json(),
        }


@dataclass(frozen=True)
class MatchBlock:
    index: int
    criteria: Tuple[Criterion, ...]
    origin: Origin
    directives: Tuple[Directive, ...] = ()

    def with_directives(self, directives: Sequence[Directive]) -> "MatchBlock":
        return MatchBlock(self.index, self.criteria, self.origin, tuple(directives))

    @property
    def text(self) -> str:
        return " ".join(c.text for c in self.criteria)

    def as_json(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "criteria": [c.as_json() for c in self.criteria],
            "origin": self.origin.as_json(),
            "directives": len(self.directives),
        }


@dataclass(frozen=True)
class Diagnostic:
    """A problem with the file itself, before any policy is applied."""

    code: str
    severity: Severity
    message: str
    origin: Optional[Origin] = None

    def as_json(self) -> Dict[str, object]:
        entry: Dict[str, object] = {
            "code": self.code,
            "severity": self.severity.label,
            "message": self.message,
        }
        if self.origin is not None:
            entry["origin"] = self.origin.as_json()
        return entry


@dataclass(frozen=True)
class Finding:
    """A security or correctness problem with a specific effective value."""

    rule: str
    severity: Severity
    title: str
    detail: str
    remediation: str
    keyword: Optional[str] = None
    origin: Optional[Origin] = None
    context: Optional[str] = None

    @property
    def sort_key(self) -> Tuple[int, str, str, int]:
        line = -1 if self.origin is None else self.origin.line
        return (-int(self.severity), self.context or "", self.rule, line)

    def as_json(self) -> Dict[str, object]:
        entry: Dict[str, object] = {
            "rule": self.rule,
            "severity": self.severity.label,
            "title": self.title,
            "detail": self.detail,
            "remediation": self.remediation,
        }
        if self.keyword is not None:
            entry["keyword"] = self.keyword
        if self.origin is not None:
            entry["origin"] = self.origin.as_json()
        if self.context is not None:
            entry["context"] = self.context
        return entry


@dataclass
class Config:
    """A parsed sshd_config: global lines, Match blocks, and file diagnostics."""

    path: str
    globals: List[Directive] = field(default_factory=list)
    blocks: List[MatchBlock] = field(default_factory=list)
    diagnostics: List[Diagnostic] = field(default_factory=list)
    includes: List[str] = field(default_factory=list)
    lines: int = 0

    def all_directives(self) -> List[Directive]:
        out = list(self.globals)
        for block in self.blocks:
            out.extend(block.directives)
        return out

    def block(self, index: int) -> MatchBlock:
        return self.blocks[index]

    def errors(self) -> List[Diagnostic]:
        return [d for d in self.diagnostics if d.severity >= Severity.MEDIUM]

    def as_json(self) -> Dict[str, object]:
        return {
            "path": self.path,
            "lines": self.lines,
            "directives": len(self.all_directives()),
            "match_blocks": len(self.blocks),
            "includes": list(self.includes),
            "diagnostics": [d.as_json() for d in self.diagnostics],
        }
