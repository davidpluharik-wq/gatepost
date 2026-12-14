"""Terminal and JSON output.

Plain text first: severity tag, rule name, location, then the sentence that explains the
risk and the one line fix. Colour is used for the tag only, and only when stdout is a
terminal.
"""

from __future__ import annotations

import json
import textwrap
from typing import Dict, List, Optional, Sequence, Tuple

from . import __version__, schema
from .effective import EffectiveValue, Resolution
from .model import SEVERITY_ORDER, Config, Finding, Severity

STYLES = {
    Severity.CRITICAL: "boldred",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "",
    Severity.INFO: "dim",
}
ANSI = {
    "reset": "\033[0m",
    "dim": "\033[2m",
    "bold": "\033[1m",
    "red": "\033[31m",
    "boldred": "\033[1;31m",
    "yellow": "\033[33m",
    "green": "\033[32m",
}


class Palette:
    def __init__(self, enabled: bool = True) -> None:
        self.enabled = enabled

    def paint(self, text: str, style: str = "") -> str:
        if not self.enabled or not style:
            return text
        return "{}{}{}".format(ANSI[style], text, ANSI["reset"])

    def dim(self, text: str) -> str:
        return self.paint(text, "dim")

    def bold(self, text: str) -> str:
        return self.paint(text, "bold")

    def severity(self, severity: Severity) -> str:
        return self.paint(severity.tag, STYLES[severity])


def _short(value: str, width: int = 46) -> str:
    """Keep long algorithm lists and paths readable in a table."""
    text = " ".join(value.split())
    if len(text) <= width:
        return text
    return text[: width - 3] + "..."


def _wrap(text: str, indent: str, width: int = 86) -> List[str]:
    body = textwrap.wrap(
        text,
        width=width,
        initial_indent=indent,
        subsequent_indent=indent,
        break_on_hyphens=False,
        break_long_words=False,
    )
    return body or [indent.rstrip()]


def header(
    config: Config, resolutions: Sequence[Resolution], root: str, palette: Palette
) -> List[str]:
    label = palette.dim
    lines = [
        "{} {}  {}".format(palette.bold("gatepost"), __version__, label("sshd_config audit")),
        "{:<8}{}".format(label("config"), config.path),
        "{:<8}{}".format(label("root"), root),
        "{:<8}{}".format(
            label("schema"),
            "OpenSSH 10.6p2, {} directives, {} allowed inside Match".format(
                len(schema.KNOWN), len(schema.ALLOWED_IN_MATCH)
            ),
        ),
        "{:<8}{} lines, {} include(s), {} Match block(s)".format(
            label("read"), config.lines, len(config.includes), len(config.blocks)
        ),
        "{:<8}{}".format(
            label("scope"), ", ".join(r.context.name for r in resolutions) or "global"
        ),
    ]
    return lines


def finding_block(finding: Finding, palette: Palette) -> List[str]:
    where = finding.origin.where if finding.origin is not None else "-"
    scope = finding.context or "config"
    first = "{}  {:<24} {}  {}".format(
        palette.severity(finding.severity),
        finding.rule,
        where,
        palette.dim(scope),
    )
    lines = [first]
    lines.extend(_wrap(finding.title, "      "))
    lines.extend(_wrap(finding.detail, "      "))
    lines.append("      {} {}".format(palette.dim("fix"), finding.remediation))
    return lines


def summary(findings: Sequence[Finding], palette: Palette) -> List[str]:
    if not findings:
        return ["", palette.paint("no findings", "green")]
    counts: Dict[Severity, int] = {severity: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity] += 1
    parts = []
    for severity in SEVERITY_ORDER:
        if counts[severity]:
            parts.append("{} {}".format(counts[severity], palette.severity(severity).lower()))
    total = len(findings)
    head = "{} finding{}".format(total, "" if total == 1 else "s")
    return ["", palette.bold(head) + "   " + ", ".join(parts)]


def notes(config: Config, resolutions: Sequence[Resolution], palette: Palette) -> List[str]:
    messages: List[str] = []
    undecided = sorted({index for r in resolutions for index in r.undecided_blocks})
    if undecided:
        blocks = ", ".join(str(config.blocks[i].origin.line) for i in undecided)
        messages.append(
            "{} Match block(s) on line {} depend on facts that are not available offline "
            "(group membership); pass --user-db or --context groups= to evaluate "
            "them".format(len(undecided), blocks)
        )
    if config.blocks and not any(r.context.has_facts for r in resolutions):
        messages.append(
            "{} Match block(s) were not evaluated because no --context was given; only "
            "Match all applies without connection facts".format(len(config.blocks))
        )
    return [palette.dim("note  " + message) for message in messages]


def values_section(resolutions: Sequence[Resolution], palette: Palette) -> List[str]:
    lines: List[str] = [""]
    for resolution in resolutions:
        lines.append(palette.bold("effective values  " + resolution.context.name))
        for entry in resolution.changed():
            origin = entry.origin.where if entry.origin is not None else ""
            lines.append(
                "  {:<32} {:<28} {}".format(
                    entry.keyword,
                    _short(entry.value, 28),
                    palette.dim("{} {}".format(entry.scope, origin)),
                )
            )
        if not resolution.changed():
            lines.append("  " + palette.dim("nothing set; every value is the OpenSSH default"))
    return lines


def audit_text(
    config: Config,
    resolutions: Sequence[Resolution],
    findings: Sequence[Finding],
    root: str,
    palette: Palette,
    show_values: bool = False,
) -> str:
    lines = header(config, resolutions, root, palette)
    if show_values:
        lines.extend(values_section(resolutions, palette))
    if findings:
        lines.append("")
        for index, finding in enumerate(findings):
            if index:
                lines.append("")
            lines.extend(finding_block(finding, palette))
    lines.extend(summary(findings, palette))
    extra = notes(config, resolutions, palette)
    if extra:
        lines.append("")
        lines.extend(extra)
    return "\n".join(lines)


def audit_json(
    config: Config,
    resolutions: Sequence[Resolution],
    findings: Sequence[Finding],
    root: str,
) -> str:
    counts = {severity.label: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity.label] += 1
    payload = {
        "tool": "gatepost",
        "version": __version__,
        "root": root,
        "config": config.as_json(),
        "contexts": [resolution.as_json() for resolution in resolutions],
        "findings": [finding.as_json() for finding in findings],
        "counts": counts,
    }
    return json.dumps(payload, indent=2, sort_keys=False)


def diff_text(
    old: Config,
    new: Config,
    changes: Sequence[Tuple[str, Resolution, List[Tuple[str, EffectiveValue, EffectiveValue]]]],
    new_findings: Sequence[Finding],
    root: str,
    palette: Palette,
) -> str:
    lines = [
        "{} {}  {}".format(palette.bold("gatepost"), __version__, palette.dim("config diff")),
        "{:<6}{}".format(palette.dim("old"), old.path),
        "{:<6}{}".format(palette.dim("new"), new.path),
    ]
    if root != "/":
        lines.append("{:<6}{}".format(palette.dim("root"), root))
    for name, _resolution, items in changes:
        lines.append("")
        lines.append(palette.bold("context  " + name))
        if not items:
            lines.append("  " + palette.dim("no effective value changed"))
            continue
        for keyword, before, after in items:
            lines.append(
                "  {:<32} {} {} {}".format(
                    keyword,
                    _short(before.value) or '""',
                    palette.dim("->"),
                    _short(after.value) or '""',
                )
            )
            for label, entry in (("old", before), ("new", after)):
                where = entry.origin.where if entry.origin is not None else entry.scope
                lines.append("      {:<4} {}  {}".format(label, palette.dim(where), entry.scope))
    lines.append("")
    if new_findings:
        lines.append(palette.bold("{} new finding(s)".format(len(new_findings))))
        for finding in new_findings:
            where = finding.origin.where if finding.origin is not None else "-"
            lines.append(
                "  {}  {:<24} {}  {}".format(
                    palette.severity(finding.severity), finding.rule, where, finding.title
                )
            )
    else:
        lines.append(palette.paint("no new findings", "green"))
    return "\n".join(lines)


def diff_json(
    old: Config,
    new: Config,
    changes: Sequence[Tuple[str, Resolution, List[Tuple[str, EffectiveValue, EffectiveValue]]]],
    new_findings: Sequence[Finding],
) -> str:
    payload = {
        "tool": "gatepost",
        "version": __version__,
        "old": old.path,
        "new": new.path,
        "contexts": [
            {
                "context": name,
                "changes": [
                    {
                        "keyword": keyword,
                        "old": before.value,
                        "new": after.value,
                        "old_scope": before.scope,
                        "new_scope": after.scope,
                    }
                    for keyword, before, after in items
                ],
            }
            for name, _resolution, items in changes
        ],
        "new_findings": [finding.as_json() for finding in new_findings],
    }
    return json.dumps(payload, indent=2)


def schema_text(keyword: Optional[str] = None) -> str:
    if keyword is not None:
        name = keyword.lower()
        entry = schema.SCHEMA.get(name)
        if entry is None:
            return "{}: not a directive in this schema".format(keyword)
        default, kind, allowed = entry
        return "\n".join(
            [
                name,
                "  default      {}".format("(unset)" if default is None else default),
                "  kind         {}".format(kind),
                "  inside Match {}".format("yes" if allowed else "no"),
            ]
        )
    lines = ["{:<34} {:<10} {:<8} {}".format("directive", "kind", "match", "default")]
    for name in sorted(schema.SCHEMA):
        default, kind, allowed = schema.SCHEMA[name]
        lines.append(
            "{:<34} {:<10} {:<8} {}".format(
                name,
                kind,
                "yes" if allowed else "no",
                "(unset)" if default is None else default,
            )
        )
    return "\n".join(lines)
