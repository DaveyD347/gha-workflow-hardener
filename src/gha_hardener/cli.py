"""Command line interface."""

from __future__ import annotations

import argparse
import difflib
import json
import os
import sys
from pathlib import Path

from . import __version__
from .engine import Config, discover, parse_file, scan
from .fixer import FIXABLE, fix_workflow
from .model import Severity
from .report import RENDERERS, render_markdown, render_text
from .resolver import ResolveError, Resolver
from .rules import all_rules, get_rule

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
CONFIG_NAMES = (".gha-harden.toml", "gha-harden.toml")
_SUBCOMMANDS = {"scan", "fix", "rules", "explain"}


def _split(values: list[str]) -> set[str]:
    return {part.strip().upper() for v in values for part in v.split(",") if part.strip()}


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("paths", nargs="*", default=["."], help="repositories, directories or workflow files (default: .)")
    p.add_argument(
        "--skip", action="append", default=[], metavar="RULE", help="skip rules (repeatable or comma separated)"
    )
    p.add_argument("--only", action="append", default=[], metavar="RULE", help="run only these rules")
    p.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip matching paths")
    p.add_argument("--config", help=f"config file (default: {CONFIG_NAMES[0]} in the current directory)")
    p.add_argument("--no-config", action="store_true", help="ignore config files")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gha-harden",
        description="Find and fix security problems in GitHub Actions workflows.",
    )
    parser.add_argument("--version", action="version", version=f"gha-harden {__version__}")
    sub = parser.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="report problems (default command)")
    _add_common(s)
    s.add_argument("-f", "--format", choices=["text", "json", "sarif", "markdown"], default="text")
    s.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    s.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        type=str.lower,
        help="exit 1 if findings at or above this severity remain (default: low)",
    )
    s.add_argument("--show-suppressed", action="store_true", help="list suppressed findings in text output")
    s.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    s.add_argument("--sarif-file", metavar="PATH", help="also write SARIF to PATH")
    s.add_argument("--github", action="store_true", help="emit annotations, a job summary and step outputs")

    x = sub.add_parser("fix", help="rewrite workflows to fix what can be fixed automatically")
    _add_common(x)
    x.add_argument("-w", "--write", action="store_true", help="apply the changes (default: print a diff)")
    x.add_argument("--check", action="store_true", help="exit 1 if any file would change (for CI)")
    x.add_argument("--no-pin", action="store_true", help="do not pin actions to commit SHAs")
    x.add_argument("--offline", action="store_true", help="only pin from --pin-file, never contact GitHub")
    x.add_argument("--pin-file", metavar="JSON", help='JSON map of "owner/repo@ref" to commit SHA')
    x.add_argument("--server", default="https://github.com", help="Git server for SHA lookups (GHES)")
    x.add_argument("--no-color", action="store_true")

    r = sub.add_parser("rules", help="list the rules")
    r.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")

    e = sub.add_parser("explain", help="show details and the fix for one rule")
    e.add_argument("rule_id")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] not in _SUBCOMMANDS and argv[0] not in ("-h", "--help", "--version")):
        argv.insert(0, "scan")
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        # Reports contain emoji and "›"; don't crash on legacy Windows code pages.
        if (getattr(stream, "encoding", "") or "").lower().replace("-", "") != "utf8":
            try:
                stream.reconfigure(errors="replace")
            except (AttributeError, ValueError):
                pass
    try:
        if args.command == "rules":
            return _cmd_rules(args)
        if args.command == "explain":
            return _cmd_explain(args)
        if args.command == "fix":
            return _cmd_fix(args)
        return _cmd_scan(args)
    except (ValueError, OSError, ResolveError) as exc:
        print(f"gha-harden: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _load_config(args) -> Config:
    config = Config()
    if args.config:
        config = Config.load(args.config)
    elif not args.no_config:
        for name in CONFIG_NAMES:
            if Path(name).is_file():
                config = Config.load(name)
                break
    config.skip |= _split(args.skip)
    if args.only:
        config.only = _split(args.only)
    config.exclude += args.exclude
    known = {r.id for r in all_rules()}
    unknown = (config.skip | config.only) - known
    if unknown:
        raise ValueError(f"unknown rule id(s): {', '.join(sorted(unknown))}")
    return config


def _use_color(args, to_file: bool = False) -> bool:
    return not args.no_color and not to_file and sys.stdout.isatty() and "NO_COLOR" not in os.environ


def _cmd_scan(args) -> int:
    config = _load_config(args)
    fail_on = (
        config.fail_on if args.fail_on is None else (None if args.fail_on == "none" else Severity.parse(args.fail_on))
    )
    if args.fail_on is None and config.fail_on is None:
        fail_on = Severity.LOW
    result = scan(args.paths, config)

    if args.format == "text":
        report = render_text(result, color=_use_color(args, bool(args.output)), show_suppressed=args.show_suppressed)
    else:
        report = RENDERERS[args.format](result)
    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)
    if args.sarif_file:
        Path(args.sarif_file).write_text(RENDERERS["sarif"](result), encoding="utf-8")
    if args.github:
        _github(result)

    worst = result.max_severity()
    if fail_on is not None and worst is not None and worst >= fail_on:
        return EXIT_FINDINGS
    if result.errors:
        return EXIT_ERROR
    return EXIT_OK


def _color_diff(text: str, color: bool) -> str:
    if not color:
        return text
    out = []
    for line in text.splitlines(keepends=True):
        if line.startswith(("+++", "---")):
            out.append(f"\033[1m{line}\033[0m" if line.endswith("\n") else line)
        elif line.startswith("+"):
            out.append(f"\033[32m{line.rstrip(chr(10))}\033[0m\n")
        elif line.startswith("-"):
            out.append(f"\033[31m{line.rstrip(chr(10))}\033[0m\n")
        elif line.startswith("@@"):
            out.append(f"\033[36m{line.rstrip(chr(10))}\033[0m\n")
        else:
            out.append(line)
    return "".join(out)


def _cmd_fix(args) -> int:
    config = _load_config(args)
    rules = set(FIXABLE)
    if config.only:
        rules &= config.only
    rules -= config.skip
    resolver = None
    if not args.no_pin:
        if args.pin_file:
            resolver = Resolver.from_pin_file(args.pin_file, offline=args.offline, server=args.server)
        else:
            resolver = Resolver(offline=args.offline, server=args.server)
    else:
        rules.discard("GHA-PIN-001")

    files, errors = discover(args.paths, config.exclude)
    explicit = {Path(p).resolve() for p in args.paths if Path(p).is_file()}
    color = _use_color(args)
    changed = applied = skipped = 0
    status = EXIT_OK
    for err in errors:
        print(f"error: {err.file}: {err.message}", file=sys.stderr)
        status = EXIT_ERROR
    for path in files:
        wf, err = parse_file(path, explicit=path.resolve() in explicit)
        if err:
            print(f"error: {err.file}{':' + str(err.line) if err.line else ''}: {err.message}", file=sys.stderr)
            status = EXIT_ERROR
        if wf is None:
            continue
        res = fix_workflow(wf, config, resolver, rules)
        if res.error:
            print(f"error: {res.path}: {res.error}", file=sys.stderr)
            status = EXIT_ERROR
        for rule_id, line, why in res.skipped:
            print(f"skip:  {res.path}:{line or '-'}  {rule_id}  {why}", file=sys.stderr)
            skipped += 1
        if not res.changed:
            continue
        changed += 1
        applied += len(res.applied)
        for rule_id, line, note in res.applied:
            print(f"fixed: {res.path}:{line}  {rule_id}  {note}", file=sys.stderr)
        if args.write:
            newline = "\r\n" if "\r\n" in res.original else "\n"
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(res.fixed.replace("\r\n", "\n").replace("\n", newline))
        else:
            diff = difflib.unified_diff(
                res.original.splitlines(keepends=True),
                res.fixed.splitlines(keepends=True),
                fromfile=f"a/{res.path}",
                tofile=f"b/{res.path}",
            )
            sys.stdout.write(_color_diff("".join(diff), color))
    verb = "Fixed" if args.write else "Would fix"
    print(
        f"\n{verb} {applied} issue(s) in {changed} file(s); {skipped} need manual attention."
        + ("" if args.write or not changed else " Re-run with --write to apply."),
        file=sys.stderr,
    )
    if args.check and changed:
        return EXIT_FINDINGS
    return status


def _cmd_rules(args) -> int:
    rules = all_rules()
    if args.format == "json":
        data = [
            {
                "id": r.id,
                "title": r.title,
                "severity": str(r.severity),
                "category": r.category,
                "autofix": r.autofix,
                "description": r.description,
                "remediation": r.remediation,
                "references": list(r.references),
            }
            for r in rules
        ]
        print(json.dumps(data, indent=2))
    elif args.format == "markdown":
        print("| ID | Default severity | Title | Auto-fix |")
        print("|---|---|---|:---:|")
        for r in rules:
            print(
                f"| [{r.id}](docs/rules.md#{r.id.lower()}) | {r.severity} | {r.title} | {'✅' if r.autofix else ''} |"
            )
    else:
        for r in rules:
            print(f"{r.id:<13} {str(r.severity):<9} {'fix' if r.autofix else '   '}  {r.title}")
        print(f"\n{len(rules)} rules, {sum(r.autofix for r in rules)} with automatic fixes")
    return EXIT_OK


def _cmd_explain(args) -> int:
    rule = get_rule(args.rule_id)
    if rule is None:
        print(f"gha-harden: unknown rule {args.rule_id!r}; run `gha-harden rules` to list them", file=sys.stderr)
        return EXIT_ERROR
    print(f"{rule.id}: {rule.title}")
    print(
        f"Default severity: {rule.severity}    Category: {rule.category}    Auto-fix: {'yes' if rule.autofix else 'no'}"
    )
    print()
    print(rule.description)
    print()
    print("Fix:")
    print(f"  {rule.remediation}")
    if rule.fix_example:
        print()
        for line in rule.fix_example.splitlines():
            print(f"    {line}")
    if rule.references:
        print()
        print("References:")
        for ref in rule.references:
            print(f"  {ref}")
    print()
    print(f"Suppress with a comment on or above the line:  # gha-harden: ignore {rule.id} <reason>")
    return EXIT_OK


def _github(result) -> None:
    """Workflow commands, job summary and step outputs for GitHub Actions."""
    level = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "notice"}

    def esc(text: str) -> str:
        return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

    def esc_prop(text: str) -> str:
        return esc(text).replace(":", "%3A").replace(",", "%2C")

    for f in result.active:
        props = [f"file={esc_prop(f.file)}"]
        if f.line:
            props.append(f"line={f.line}")
        props.append(f"title={esc_prop(f'{f.rule.id} {f.rule.title}')}")
        print(f"::{level[f.severity]} {','.join(props)}::{esc(f'{f.where}: {f.message}')}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(render_markdown(result) + "\n")
    outputs = os.environ.get("GITHUB_OUTPUT")
    if outputs:
        with open(outputs, "a", encoding="utf-8") as fh:
            fh.write(f"findings={len(result.active)}\n")
            for sev, n in result.counts().items():
                fh.write(f"{sev}={n}\n")
