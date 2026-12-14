"""Read an sshd_config the way sshd reads it.

Three details decide whether a static reading matches the daemon:

* ``Include`` is textual and expanded in place, in lexical order of the glob matches.
  A relative path is taken to be under ``/etc/ssh`` (``man 5 sshd_config``), not under the
  directory of the including file.
* ``#`` starts a comment at the beginning of a line or after whitespace, so ``no#x`` is
  part of the value and sshd rejects it.
* Everything is first-wins inside its scope. The parser keeps every line so the report
  can name the winner and the shadowed loser.
"""

from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import schema
from .match import MatchError, parse_criteria
from .model import Config, Diagnostic, Directive, MatchBlock, Origin, Severity

DEFAULT_INCLUDE_BASE = "/etc/ssh"
MAX_INCLUDE_DEPTH = 16


class ParseError(Exception):
    """The file could not be read at all."""


def strip_comment(line: str) -> str:
    """Remove a comment, honouring quotes and the whitespace rule sshd uses."""
    quote = ""
    index = 0
    length = len(line)
    while index < length:
        char = line[index]
        if quote:
            if char == "\\" and quote == '"' and index + 1 < length:
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
        index += 1
    return line


def split_keyword(text: str) -> Tuple[str, str]:
    """Split ``Keyword value``, ``Keyword=value`` and ``Keyword = value``."""
    text = text.strip()
    index = 0
    while index < len(text) and not text[index].isspace() and text[index] != "=":
        index += 1
    keyword = text[:index]
    rest = text[index:].lstrip()
    if rest.startswith("="):
        rest = rest[1:].lstrip()
    return keyword, rest


def split_args(text: str) -> Tuple[str, ...]:
    """Split the argument list on whitespace, honouring single and double quotes."""
    tokens: List[str] = []
    current: List[str] = []
    started = False
    quote = ""
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if quote:
            if char == "\\" and quote == '"' and index + 1 < length:
                current.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                quote = ""
                index += 1
                continue
            current.append(char)
            index += 1
            continue
        if char in "\"'":
            quote = char
            started = True
            index += 1
            continue
        if char.isspace():
            if started or current:
                tokens.append("".join(current))
                current = []
                started = False
            index += 1
            continue
        if char == "\\" and index + 1 < length:
            current.append(text[index + 1])
            started = True
            index += 2
            continue
        current.append(char)
        started = True
        index += 1
    if quote:
        raise ValueError("unbalanced quote")
    if started or current:
        tokens.append("".join(current))
    return tuple(tokens)


@dataclass
class _State:
    config: Config
    block_directives: List[List[Directive]] = field(default_factory=list)
    current: Optional[int] = None

    def add(self, directive: Directive) -> None:
        if self.current is None:
            self.config.globals.append(directive)
        else:
            self.block_directives[self.current].append(directive)


@dataclass
class Loader:
    """Reads a config, optionally rooted inside a staged image."""

    root: Path = Path("/")
    include_base: str = DEFAULT_INCLUDE_BASE
    max_depth: int = MAX_INCLUDE_DEPTH
    follow_symlinks: bool = True

    def __post_init__(self) -> None:
        self.root = Path(self.root)
        self._seen: Dict[Path, str] = {}

    def resolve(self, path: str, include: bool = False) -> Path:
        """Map a path from the config onto the filesystem we are reading.

        Every absolute path, including the config named on the command line, is taken
        inside ``root``. That is what makes auditing a staged image safe: nothing outside
        the image is ever opened.
        """
        if not include:
            if path.startswith("/"):
                return self.root / path.lstrip("/")
            return Path(path)
        if path.startswith("/"):
            relative = path.lstrip("/")
        else:
            relative = os.path.join(self.include_base.lstrip("/"), path)
        if relative in ("", "."):
            return self.root
        return self.root / relative

    def load(self, path: str) -> Config:
        config = Config(path=path)
        state = _State(config)
        actual = self.resolve(path)
        try:
            self._read(actual, path, state, depth=0)
        except OSError as exc:
            message = "cannot read {}: {}".format(path, exc.strerror or exc)
            if str(actual) != path:
                message += " (looked for {} under --root)".format(actual)
            raise ParseError(message) from exc
        blocks = []
        for index, block in enumerate(config.blocks):
            blocks.append(block.with_directives(state.block_directives[index]))
        config.blocks = blocks
        return config

    def _read(self, actual: Path, display: str, state: _State, depth: int) -> None:
        if depth > self.max_depth:
            state.config.diagnostics.append(
                Diagnostic(
                    "include-depth",
                    Severity.MEDIUM,
                    "Include nesting deeper than {} levels was not followed".format(self.max_depth),
                    Origin(display, 1),
                )
            )
            return
        key = actual.resolve()
        if key in self._seen:
            state.config.diagnostics.append(
                Diagnostic(
                    "include-cycle",
                    Severity.MEDIUM,
                    "{} is already being read; sshd expands includes once per occurrence".format(
                        display
                    ),
                    Origin(display, 1),
                )
            )
            return
        self._seen[key] = display
        try:
            with open(str(actual), "r", encoding="utf-8", errors="replace") as handle:
                lines = handle.read().splitlines()
        except OSError as exc:
            if depth == 0:
                raise
            raise ParseError("cannot read {}: {}".format(display, exc.strerror or exc)) from exc

        state.config.lines += len(lines)
        for number, raw in enumerate(lines, start=1):
            self._line(raw, number, display, state, depth)
        del self._seen[key]

    def _line(self, raw: str, number: int, display: str, state: _State, depth: int) -> None:
        text = strip_comment(raw)
        if not text.strip():
            return
        origin = Origin(display, number, raw.strip())
        keyword, rest = split_keyword(text)
        if not keyword:
            return
        lowered = keyword.lower()

        if lowered == "include":
            self._include(rest, origin, state, depth)
            return

        if lowered == "match":
            self._match(rest, origin, state)
            return

        try:
            args = split_args(rest)
        except ValueError as exc:
            state.config.diagnostics.append(
                Diagnostic("bad-value", Severity.HIGH, str(exc), origin)
            )
            return
        value = " ".join(args)
        directive = Directive(
            keyword=lowered,
            written=keyword,
            value=value,
            args=args,
            raw=raw.strip(),
            origin=origin,
            block=state.current,
        )
        state.add(directive)
        for problem in self._validate(directive):
            state.config.diagnostics.append(problem)

    def _match(self, rest: str, origin: Origin, state: _State) -> None:
        try:
            tokens = split_args(rest)
            criteria = parse_criteria(tokens, origin)
        except (MatchError, ValueError) as exc:
            state.config.diagnostics.append(
                Diagnostic("match-error", Severity.HIGH, str(exc), origin)
            )
            return
        for criterion in criteria:
            for pattern in criterion.patterns:
                if criterion.kind == "address" and pattern.text != "*":
                    if _invalid_network(pattern.text):
                        state.config.diagnostics.append(
                            Diagnostic(
                                "bad-address",
                                Severity.MEDIUM,
                                "{} is not a network; sshd accepts the line but never matches "
                                "it".format(pattern.text),
                                criterion.origin,
                            )
                        )
        index = len(state.config.blocks)
        state.config.blocks.append(MatchBlock(index=index, criteria=criteria, origin=origin))
        state.block_directives.append([])
        state.current = index

    def _include(self, rest: str, origin: Origin, state: _State, depth: int) -> None:
        try:
            tokens = split_args(rest)
        except ValueError as exc:
            state.config.diagnostics.append(
                Diagnostic("bad-value", Severity.HIGH, str(exc), origin)
            )
            return
        if not tokens:
            state.config.diagnostics.append(
                Diagnostic(
                    "missing-argument",
                    Severity.HIGH,
                    "Include needs at least one path",
                    origin,
                )
            )
            return
        for token in tokens:
            pattern = self.resolve(token, include=True)
            matches = sorted(glob.glob(str(pattern)))
            if not matches:
                if not glob.has_magic(token):
                    state.config.diagnostics.append(
                        Diagnostic(
                            "include-missing",
                            Severity.LOW,
                            "{} does not exist; sshd ignores a missing Include without "
                            "wildcards".format(pattern),
                            origin,
                        )
                    )
                continue
            for match in matches:
                display = self._display(Path(match))
                state.config.includes.append(display)
                try:
                    self._read(Path(match), display, state, depth + 1)
                except ParseError as exc:
                    state.config.diagnostics.append(
                        Diagnostic("unreadable", Severity.MEDIUM, str(exc), origin)
                    )

    def _display(self, actual: Path) -> str:
        root = str(self.root)
        text = str(actual)
        if root not in ("", "/") and text.startswith(root):
            return text[len(root) :] or "/"
        return text

    def _validate(self, directive: Directive) -> List[Diagnostic]:
        out: List[Diagnostic] = []
        keyword = directive.keyword
        origin = directive.origin
        if not schema.is_known(keyword):
            out.append(
                Diagnostic(
                    "unknown-directive",
                    Severity.HIGH,
                    "{} is not a directive in the OpenSSH 10.6 schema; sshd refuses to "
                    "start on an unknown option".format(directive.written),
                    origin,
                )
            )
            return out
        if directive.block is not None and not schema.is_allowed_in_match(keyword):
            out.append(
                Diagnostic(
                    "directive-not-in-match",
                    Severity.HIGH,
                    "{} is not allowed inside a Match block; sshd refuses to start".format(
                        directive.written
                    ),
                    origin,
                )
            )
        if not directive.args:
            out.append(
                Diagnostic(
                    "missing-argument",
                    Severity.HIGH,
                    "{} needs an argument".format(directive.written),
                    origin,
                )
            )
            return out
        value = directive.value
        lowered = value.lower()
        if keyword in schema.ENUMS:
            allowed = schema.ENUMS[keyword]
            if allowed and lowered not in [item.lower() for item in allowed]:
                out.append(
                    Diagnostic(
                        "bad-value",
                        Severity.HIGH,
                        "{} does not accept {!r}; supported values are {}".format(
                            directive.written, value, ", ".join(allowed)
                        ),
                        origin,
                    )
                )
            return out
        kind = schema.kind_of(keyword)
        if kind == "bool" and schema.parse_bool(value) is None:
            out.append(
                Diagnostic(
                    "bad-value",
                    Severity.HIGH,
                    "{} takes yes or no, not {!r}".format(directive.written, value),
                    origin,
                )
            )
        elif kind == "count" and not value.isdigit():
            out.append(
                Diagnostic(
                    "bad-value",
                    Severity.HIGH,
                    "{} takes an integer, not {!r}".format(directive.written, value),
                    origin,
                )
            )
        elif kind == "time" and schema.parse_time(value) is None:
            out.append(
                Diagnostic(
                    "bad-value",
                    Severity.HIGH,
                    "{} takes seconds or a value like 2m or 1h30m, not {!r}".format(
                        directive.written, value
                    ),
                    origin,
                )
            )
        return out


def _invalid_network(text: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        return True
    return False


def load(path: str, root: Path = Path("/"), include_base: str = DEFAULT_INCLUDE_BASE) -> Config:
    return Loader(root=root, include_base=include_base).load(path)


def parse_text(text: str, path: str = "<config>") -> Config:
    """Parse a string with the same rules as a file. Used by the tests."""
    config = Config(path=path)
    state = _State(config)
    loader = Loader(root=Path("/"))
    for number, raw in enumerate(text.splitlines(), start=1):
        loader._line(raw, number, path, state, 0)
    blocks = [
        block.with_directives(state.block_directives[index])
        for index, block in enumerate(config.blocks)
    ]
    config.blocks = blocks
    config.lines = len(text.splitlines())
    return config
