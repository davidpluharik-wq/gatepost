"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from . import __version__, parse, render, rules
from .effective import effective_difference, resolve
from .match import (
    Context,
    MatchError,
    StaticUserDatabase,
    UserDatabase,
    default_user_database,
    parse_context,
)
from .model import Finding, Severity

DEFAULT_CONFIG = "/etc/ssh/sshd_config"
EXIT_OK = 0
EXIT_THRESHOLD = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gatepost",
        description=(
            "Audit an OpenSSH sshd_config with the semantics sshd itself uses: first-wins "
            "values, Match blocks resolved per connection, and Include expanded like the "
            "daemon does."
        ),
    )
    parser.add_argument("--version", action="version", version="gatepost " + __version__)
    subparsers = parser.add_subparsers(dest="command")

    audit = subparsers.add_parser("audit", help="check a configuration and report findings")
    audit.add_argument("config", nargs="?", default=DEFAULT_CONFIG, help="path to sshd_config")
    _common(audit)
    audit.add_argument(
        "--fail-on",
        default="high",
        choices=["never", "info", "low", "medium", "high", "critical"],
        help="exit 1 when a finding at or above this severity exists (default: high)",
    )
    audit.add_argument(
        "--ignore", action="append", default=[], metavar="RULE", help="skip a rule id"
    )
    audit.add_argument(
        "--values", action="store_true", help="print the effective values before findings"
    )
    audit.set_defaults(handler=_audit)

    diff = subparsers.add_parser("diff", help="compare the effective configuration of two files")
    diff.add_argument("old", help="baseline sshd_config")
    diff.add_argument("new", help="candidate sshd_config")
    _common(diff)
    diff.add_argument(
        "--fail-on-new",
        action="store_true",
        help="exit 1 when the candidate introduces a finding that the baseline did not have",
    )
    diff.set_defaults(handler=_diff)

    schema_parser = subparsers.add_parser(
        "schema", help="show the directive table this build was generated from"
    )
    schema_parser.add_argument("keyword", nargs="?", help="one directive to describe")
    schema_parser.set_defaults(handler=_schema)

    return parser


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--root",
        default="/",
        help=(
            "read the config and every path inside it from this directory, for auditing "
            "a staged image without touching the host"
        ),
    )
    parser.add_argument(
        "--include-base",
        default=parse.DEFAULT_INCLUDE_BASE,
        help="directory that relative Include paths are resolved against (default: /etc/ssh)",
    )
    parser.add_argument(
        "--context",
        action="append",
        default=[],
        metavar="user=NAME,host=NAME,addr=IP,lport=N",
        help="connection to resolve Match blocks for; repeatable",
    )
    parser.add_argument(
        "--user-db",
        metavar="FILE",
        help="JSON mapping of user to group list, so Group criteria resolve offline",
    )
    parser.add_argument("--json", action="store_true", help="machine readable output")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colour")


def _palette(args: argparse.Namespace) -> render.Palette:
    if args.no_color or os.environ.get("NO_COLOR"):
        return render.Palette(False)
    return render.Palette(sys.stdout.isatty())


def _contexts(args: argparse.Namespace) -> List[Context]:
    if not args.context:
        return [Context()]
    return [parse_context(spec) for spec in args.context]


def _user_db(args: argparse.Namespace) -> UserDatabase:
    if not args.user_db:
        return default_user_database()
    try:
        with open(args.user_db, "r", encoding="utf-8") as handle:
            mapping = json.load(handle)
    except (OSError, ValueError) as exc:
        raise MatchError("cannot read {}: {}".format(args.user_db, exc)) from exc
    if not isinstance(mapping, dict):
        raise MatchError("{} must contain a JSON object of user to group list".format(args.user_db))
    cleaned: Dict[str, Sequence[str]] = {}
    for user, groups in mapping.items():
        if not isinstance(groups, list):
            raise MatchError("groups for {!r} must be a list".format(user))
        cleaned[str(user)] = [str(group) for group in groups]
    return StaticUserDatabase(cleaned)


def _load(path: str, args: argparse.Namespace) -> parse.Config:
    try:
        return parse.load(path, root=Path(args.root), include_base=args.include_base)
    except parse.ParseError as exc:
        raise MatchError(str(exc)) from exc


def _threshold(value: str) -> Optional[Severity]:
    return None if value == "never" else Severity.parse(value)


def _audit(args: argparse.Namespace) -> int:
    config = _load(args.config, args)
    users = _user_db(args)
    contexts = _contexts(args)
    resolutions = [resolve(config, context, users) for context in contexts]
    findings = rules.all_findings(config, resolutions, args.ignore)

    if args.json:
        print(render.audit_json(config, resolutions, findings, args.root))
    else:
        print(
            render.audit_text(config, resolutions, findings, args.root, _palette(args), args.values)
        )

    limit = _threshold(args.fail_on)
    worst = rules.worst(findings)
    if limit is not None and worst is not None and worst >= limit:
        return EXIT_THRESHOLD
    return EXIT_OK


def _diff(args: argparse.Namespace) -> int:
    old = _load(args.old, args)
    new = _load(args.new, args)
    users = _user_db(args)
    contexts = _contexts(args)
    changes = []
    old_findings: List[Finding] = []
    new_findings: List[Finding] = []
    for context in contexts:
        old_resolution = resolve(old, context, users)
        new_resolution = resolve(new, context, users)
        changes.append(
            (context.name, new_resolution, effective_difference(old_resolution, new_resolution))
        )
        old_findings.extend(rules.context_findings(old_resolution))
        new_findings.extend(rules.context_findings(new_resolution))
    old_findings.extend(rules.config_findings(old))
    new_findings.extend(rules.config_findings(new))
    known = {(finding.rule, finding.context) for finding in old_findings}
    introduced = [
        finding for finding in new_findings if (finding.rule, finding.context) not in known
    ]

    if args.json:
        print(render.diff_json(old, new, changes, introduced))
    else:
        print(render.diff_text(old, new, changes, introduced, args.root, _palette(args)))

    if args.fail_on_new and introduced:
        return EXIT_THRESHOLD
    return EXIT_OK


def _schema(args: argparse.Namespace) -> int:
    print(render.schema_text(args.keyword))
    return EXIT_OK


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return EXIT_ERROR
    try:
        return int(args.handler(args))
    except MatchError as exc:
        print("gatepost: {}".format(exc), file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
