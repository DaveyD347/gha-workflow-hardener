"""File discovery, configuration, suppressions and the scan loop."""

from __future__ import annotations

import fnmatch
import os
import re
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .model import Finding, Rule, Severity, Workflow, build_workflow, looks_like_workflow
from .rules import REGISTRY, all_rules
from .yamlsrc import YamlError, load

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build"}

_IGNORE_RE = re.compile(
    r"#.*?gha-harden\s*:\s*ignore(?:[\s=:]+((?:GHA-[A-Z]+-\d+)(?:\s*,\s*GHA-[A-Z]+-\d+)*))?(.*)$",
    re.IGNORECASE,
)


@dataclass
class ScanError:
    file: str
    message: str
    line: int | None = None


@dataclass
class Config:
    skip: set[str] = field(default_factory=set)
    only: set[str] = field(default_factory=set)
    exclude: list[str] = field(default_factory=list)
    severity: dict[str, Severity] = field(default_factory=dict)
    allow_unpinned: list[str] = field(default_factory=list)
    fail_on: Severity | None = None

    @classmethod
    def load(cls, path: str | os.PathLike) -> Config:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        cfg = cls()
        cfg.skip = {s.upper() for s in data.get("skip", [])}
        cfg.only = {s.upper() for s in data.get("only", [])}
        cfg.exclude = list(data.get("exclude", []))
        cfg.severity = {k.upper(): Severity.parse(v) for k, v in data.get("severity", {}).items()}
        cfg.allow_unpinned = [a.lower() for a in data.get("pinning", {}).get("allow", [])]
        if "fail-on" in data and str(data["fail-on"]).lower() != "none":
            cfg.fail_on = Severity.parse(data["fail-on"])
        unknown = (cfg.skip | cfg.only | set(cfg.severity)) - {r.id for r in all_rules()}
        if unknown:
            raise ValueError(f"unknown rule id(s) in {path}: {', '.join(sorted(unknown))}")
        return cfg


@dataclass
class ScanResult:
    workflows: list[Workflow] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    rules: list[Rule] = field(default_factory=list)

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed]

    @property
    def suppressed(self) -> list[Finding]:
        return [f for f in self.findings if f.suppressed]

    def counts(self) -> dict[str, int]:
        c = Counter(str(f.severity) for f in self.active)
        return {str(s): c.get(str(s), 0) for s in sorted(Severity, reverse=True)}

    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.active), default=None)


def _is_yaml(name: str) -> bool:
    return name.lower().endswith((".yml", ".yaml"))


def _excluded(rel: str, patterns: list[str]) -> bool:
    rel = rel.replace(os.sep, "/")
    parts = rel.split("/")
    for pat in patterns:
        pat = pat.strip().rstrip("/")
        if not pat:
            continue
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat + "/*") or pat in parts:
            return True
    return False


def discover(paths: list[str], exclude: list[str] | None = None) -> tuple[list[Path], list[ScanError]]:
    """Find workflow and action files.

    In a directory: every YAML file under ``.github/workflows/`` plus every
    ``action.yml``/``action.yaml``. If a directory has neither, all YAML files
    in it are candidates (useful for a folder of example workflows); those that
    do not look like workflows are skipped.
    """
    exclude = exclude or []
    files: list[Path] = []
    errors: list[ScanError] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            files.append(p)
            continue
        if not p.is_dir():
            errors.append(ScanError(raw, "no such file or directory"))
            continue
        found: list[Path] = []
        loose: list[Path] = []
        for root, dirs, names in os.walk(p):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            rel_root = Path(root).relative_to(p).as_posix()
            in_workflows = rel_root.endswith(".github/workflows") or "/.github/workflows/" in f"/{rel_root}/"
            for name in sorted(names):
                if not _is_yaml(name):
                    continue
                full = Path(root) / name
                rel = full.relative_to(p).as_posix()
                if _excluded(rel, exclude):
                    continue
                if in_workflows or name.lower() in ("action.yml", "action.yaml"):
                    found.append(full)
                else:
                    loose.append(full)
        files.extend(found if found else loose)
    seen: set[Path] = set()
    unique = []
    for f in files:
        key = f.resolve()
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique, errors


def display_path(path: Path) -> str:
    try:
        rel = path.resolve().relative_to(Path.cwd().resolve())
        return rel.as_posix()
    except ValueError:
        return path.as_posix()


def parse_file(path: Path, explicit: bool = False) -> tuple[Workflow | None, ScanError | None]:
    shown = display_path(path)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return None, ScanError(shown, f"cannot read file: {exc}")
    try:
        doc = load(text)
    except YamlError as exc:
        return None, ScanError(shown, exc.message, exc.line)
    if not looks_like_workflow(doc):
        if explicit:
            return None, ScanError(shown, "not a GitHub Actions workflow or action (no `jobs:` or `runs:`)")
        return None, None
    return build_workflow(shown, text, doc), None


def _suppression_for(lines: list[str], line: int | None, rule_id: str) -> tuple[bool, str]:
    if not line:
        return False, ""
    for idx in (line - 1, line - 2):
        if 0 <= idx < len(lines):
            text = lines[idx]
            if idx == line - 2 and not text.strip().startswith("#"):
                continue
            m = _IGNORE_RE.search(text)
            if m:
                ids = {s.strip().upper() for s in m.group(1).split(",")} if m.group(1) else None
                if ids is None or rule_id in ids:
                    reason = m.group(2).strip().lstrip("-—:").strip()
                    return True, reason
    return False, ""


def selected_rules(config: Config) -> list[tuple[Rule, object]]:
    out = []
    for rule, check in sorted(REGISTRY, key=lambda rc: rc[0].id):
        if config.only and rule.id not in config.only:
            continue
        if rule.id in config.skip:
            continue
        out.append((rule, check))
    return out


def scan_workflow(wf: Workflow, config: Config) -> list[Finding]:
    findings: list[Finding] = []
    lines = wf.lines
    for rule, check in selected_rules(config):
        for hit in check(wf):
            if (
                rule.id == "GHA-PIN-001"
                and hit.subject
                and any(fnmatch.fnmatch(hit.subject, pat) for pat in config.allow_unpinned)
            ):
                continue
            sev = config.severity.get(rule.id, hit.severity or rule.severity)
            f = Finding(
                rule=rule,
                severity=sev,
                file=wf.path,
                line=hit.line,
                message=hit.message,
                job=hit.job.id if hit.job else None,
                step=hit.step.label if hit.step else None,
                subject=hit.subject,
            )
            f.suppressed, f.suppression_reason = _suppression_for(lines, hit.line, rule.id)
            findings.append(f)
    findings.sort(key=lambda f: (f.line or 0, -int(f.severity), f.rule.id))
    return findings


def scan(paths: list[str], config: Config | None = None) -> ScanResult:
    config = config or Config()
    result = ScanResult(rules=[r for r, _ in selected_rules(config)])
    files, errors = discover(paths, config.exclude)
    result.errors.extend(errors)
    explicit = {Path(p).resolve() for p in paths if Path(p).is_file()}
    for path in files:
        wf, err = parse_file(path, explicit=path.resolve() in explicit)
        if err:
            result.errors.append(err)
        if wf is None:
            continue
        result.workflows.append(wf)
        result.findings.extend(scan_workflow(wf, config))
    return result
