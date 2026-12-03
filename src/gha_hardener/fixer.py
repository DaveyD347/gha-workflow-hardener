"""Automatic, comment-preserving fixes.

Fixes are planned as line edits against the original text (never by
re-serialising YAML), so comments, key order, quoting and blank lines all
survive. Every fixed file is parsed and scanned again before it is accepted;
if the result is not valid YAML or the targeted findings are still present,
the file is left untouched.

Supported fixes:

* GHA-PIN-001 — pin ``uses:`` to the commit SHA, keeping the tag as a comment
* GHA-INJ-001/002/003 — move ``${{ }}`` out of ``run:``/``script:`` into ``env:``
* GHA-PERM-001 — add a read-only ``permissions:`` default
* GHA-CRED-001 — add ``persist-credentials: false`` to checkout
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from .engine import Config, scan_workflow
from .expressions import env_name_for, find_expressions, input_refs, untrusted_refs
from .model import Finding, Step, Workflow, build_workflow, looks_like_workflow
from .resolver import ResolveError, Resolver
from .rules.pinning import parse_uses
from .yamlsrc import YamlError, YMap, YStr, load

FIXABLE = ("GHA-PIN-001", "GHA-INJ-001", "GHA-INJ-002", "GHA-INJ-003", "GHA-PERM-001", "GHA-CRED-001")
_RESERVED_ENV = re.compile(r"^(GITHUB_|RUNNER_|ACTIONS_|CI$|HOME$|PATH$)")


@dataclass
class Edit:
    start: int  # zero-based first line replaced
    end: int  # zero-based exclusive end; == start for a pure insertion
    lines: list[str]
    rule_id: str
    note: str
    seq: int = 0


@dataclass
class FixResult:
    path: str
    original: str
    fixed: str
    applied: list[tuple[str, int, str]] = field(default_factory=list)  # (rule, line, note)
    skipped: list[tuple[str, int | None, str]] = field(default_factory=list)
    error: str | None = None

    @property
    def changed(self) -> bool:
        return self.fixed != self.original


# ---------------------------------------------------------------------------
# Source position helpers
# ---------------------------------------------------------------------------


def last_line(node, lines: list[str]) -> int:
    """Zero-based last source line that holds content of ``node``."""
    if isinstance(node, YStr):
        span = node.span
        end = span.end_line
        if node.style in ("|", ">"):
            if span.end_col == 0:
                end -= 1
            while end > span.line and not lines[min(end, len(lines) - 1)].strip():
                end -= 1
        return min(end, len(lines) - 1)
    best = node.span.line
    if isinstance(node, YMap):
        for key, value in node.items():
            best = max(best, node.key_span(key).line, last_line(value, lines))
    elif isinstance(node, list):
        for value in node:
            best = max(best, last_line(value, lines))
    return best


def key_indent(mapping: YMap) -> int | None:
    """Column shared by a block mapping's keys, or None for flow mappings."""
    if not mapping.key_spans:
        return None
    first = min(mapping.key_spans.values(), key=lambda s: (s.line, s.col))
    return first.col


def is_block_map(mapping, parent_key_line: int) -> bool:
    return (
        isinstance(mapping, YMap)
        and bool(mapping)
        and min(s.line for s in mapping.key_spans.values()) > parent_key_line
    )


_PLAIN_UNSAFE = re.compile(r"(:\s|\s#|^[\s\-?:,\[\]{}#&*!|>'\"%@`])|[\s]$|^$")


def yaml_scalar(text: str) -> str:
    """Render ``text`` as a single-line YAML scalar, quoting only when needed."""
    if (
        "\n" in text
        or _PLAIN_UNSAFE.search(text)
        or text.lower() in ("true", "false", "null", "yes", "no", "on", "off")
    ):
        return json.dumps(text, ensure_ascii=False)
    return text


# ---------------------------------------------------------------------------
# Rewriting expressions for each language
# ---------------------------------------------------------------------------


def _shell_state(text: str, pos: int) -> str | None:
    """Quote state (None, "'" or '"') of a POSIX shell line at ``pos``."""
    state: str | None = None
    i = 0
    while i < pos:
        ch = text[i]
        if state is None:
            if ch == "\\":
                i += 1
            elif ch in ("'", '"'):
                state = ch
            elif ch == "#" and (i == 0 or text[i - 1].isspace()):
                return "#"
        elif state == "'":
            if ch == "'":
                state = None
        else:
            if ch == "\\":
                i += 1
            elif ch == '"':
                state = None
        i += 1
    return state


def _js_state(text: str, pos: int) -> str | None:
    state: str | None = None
    i = 0
    while i < pos:
        ch = text[i]
        if state is None:
            if ch in ("'", '"', "`"):
                state = ch
            elif text.startswith("//", i):
                return "#"
        elif ch == "\\":
            i += 1
        elif ch == state:
            state = None
        i += 1
    return state


def rewrite_code(text: str, names: dict[str, str], lang: str) -> str | None:
    """Replace tainted expressions in one line of code. ``None`` means "can't do it safely"."""
    exprs = [e for e in find_expressions(text) if e.inner in names]
    for e in reversed(exprs):
        var = names[e.inner]
        before, after = text[: e.start], text[e.end :]
        if lang == "sh":
            state = _shell_state(text, e.start)
            if state == "#":
                continue  # inside a comment, harmless
            if state == "'":
                # Close the single-quoted string, splice in a double-quoted
                # variable, reopen it. Drop empty '' pairs at either end.
                opens, closes = not before.endswith("'"), not after.startswith("'")
                before = before if opens else before[:-1]
                after = after if closes else after[1:]
                new = ("'" if opens else "") + f'"${{{var}}}"' + ("'" if closes else "")
            elif state == '"':
                new = f"${{{var}}}"
            else:
                new = f'"${{{var}}}"'
        elif lang == "pwsh":
            state = _shell_state(text, e.start)
            if state == "'":
                return None
            new = f"$env:{var}"
        else:  # js
            state = _js_state(text, e.start)
            if state == "#":
                continue
            if state == "`":
                new = f"${{process.env.{var}}}"
            elif state in ("'", '"'):
                opens, closes = not before.endswith(state), not after.startswith(state)
                before = before if opens else before[:-1]
                after = after if closes else after[1:]
                new = (f"{state} + " if opens else "") + f"process.env.{var}" + (f" + {state}" if closes else "")
            else:
                new = f"process.env.{var}"
        text = before + new + after
    return text


def _lang_for(step: Step, field_name: str) -> str | None:
    if field_name == "script":
        return "js"
    shell = step.shell()
    if shell in ("bash", "sh", "zsh", "dash", "ksh"):
        return "sh"
    if shell in ("pwsh", "powershell"):
        return "pwsh"
    return None


# ---------------------------------------------------------------------------
# Planner
# ---------------------------------------------------------------------------


class _Planner:
    def __init__(self, wf: Workflow, findings: list[Finding], resolver: Resolver | None, rules: set[str]):
        self.wf = wf
        self.lines = wf.text.splitlines()
        self.resolver = resolver
        self.rules = rules
        self.active: dict[str, set[int]] = {}
        for f in findings:
            if not f.suppressed and f.line:
                self.active.setdefault(f.rule.id, set()).add(f.line)
        self.edits: list[Edit] = []
        self.skipped: list[tuple[str, int | None, str]] = []
        self._seq = 0

    def want(self, rule_id: str, line: int | None = None) -> bool:
        if rule_id not in self.rules or rule_id not in self.active:
            return False
        return line is None or line in self.active[rule_id]

    def add(self, start: int, end: int, lines: list[str], rule_id: str, note: str) -> None:
        self._seq += 1
        self.edits.append(Edit(start, end, lines, rule_id, note, self._seq))

    def skip(self, rule_id: str, line: int | None, why: str) -> None:
        self.skipped.append((rule_id, line, why))

    # -- GHA-PIN-001 -------------------------------------------------------

    def pin(self) -> None:
        if not self.want("GHA-PIN-001"):
            return
        targets: list[YStr] = []
        for job in self.wf.jobs:
            if job.uses:
                targets.append(job.uses)
            targets.extend(s.uses for s in job.steps if s.uses)
        for uses in targets:
            line = uses.span.lineno
            if not self.want("GHA-PIN-001", line):
                continue
            name, ref = parse_uses(uses)
            if ref is None:
                self.skip("GHA-PIN-001", line, f"`{name}` has no ref to resolve; choose a release and pin it")
                continue
            if self.resolver is None:
                self.skip("GHA-PIN-001", line, "SHA resolution disabled")
                continue
            try:
                sha = self.resolver.resolve(name, ref)
            except ResolveError as exc:
                self.skip("GHA-PIN-001", line, str(exc))
                continue
            if not sha:
                self.skip("GHA-PIN-001", line, f"could not resolve `{name}@{ref}`")
                continue
            span = uses.span
            if span.line != span.end_line:
                self.skip("GHA-PIN-001", line, "multi-line `uses:` value")
                continue
            src = self.lines[span.line]
            quote = src[span.col] if uses.style in ("'", '"') else ""
            new = src[: span.col] + f"{quote}{name}@{sha}{quote}" + src[span.end_col :]
            if "#" not in src[span.end_col :]:
                new = new.rstrip() + f" # {ref}"
            self.add(span.line, span.line + 1, [new], "GHA-PIN-001", f"pinned `{name}@{ref}` to {sha[:12]}")

    # -- GHA-INJ-001/002/003 ----------------------------------------------

    def _taken_env_names(self, step: Step, code: str) -> set[str]:
        taken: set[str] = set()
        for env in (self.wf.doc.get("env"), step.job.data.get("env"), step.data.get("env")):
            if isinstance(env, YMap):
                taken.update(k.upper() for k in env)
        taken.update(m.upper() for m in re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", code))
        taken.update(m.upper() for m in re.findall(r"process\.env\.([A-Za-z_][A-Za-z0-9_]*)", code))
        return taken

    def inject(self) -> None:
        for step in self.wf.all_steps():
            fields: list[tuple[YStr, str, str]] = []  # (scalar, field name, rule)
            if step.run:
                fields.append((step.run, "run", "GHA-INJ-001"))
            if step.action_name() == "actions/github-script" and isinstance(step.with_.get("script"), YStr):
                fields.append((step.with_["script"], "script", "GHA-INJ-002"))
            for scalar, field_name, untrusted_rule in fields:
                self._inject_field(step, scalar, field_name, untrusted_rule)

    def _inject_field(self, step: Step, scalar: YStr, field_name: str, untrusted_rule: str) -> None:
        wanted: dict[str, str] = {}  # inner -> rule id
        for expr in find_expressions(scalar):
            if untrusted_refs(expr.inner):
                rule_id = untrusted_rule
            elif input_refs(expr.inner):
                rule_id = "GHA-INJ-003"
            else:
                continue
            if self.want(rule_id):
                wanted.setdefault(expr.inner, rule_id)
        if not wanted:
            return
        line = scalar.span.lineno
        rule_ids = sorted(set(wanted.values()))
        lang = _lang_for(step, field_name)
        if lang is None:
            for r in rule_ids:
                self.skip(r, line, f"`{step.shell()}` steps are not rewritten automatically")
            return
        if scalar.style == ">":
            for r in rule_ids:
                self.skip(r, line, "folded (`>`) scalars are not rewritten automatically")
            return

        # Choose environment variable names.
        existing = step.data.get("env")
        if existing is not None and not is_block_map(existing, step.data.key_span("env").line):
            for r in rule_ids:
                self.skip(r, line, "step `env:` is not a block mapping")
            return
        taken = self._taken_env_names(step, str(scalar))
        names: dict[str, str] = {}
        reuse: set[str] = set()
        if isinstance(existing, YMap):
            for k, v in existing.items():
                for inner in wanted:
                    if isinstance(v, str) and v.strip() == f"${{{{ {inner} }}}}":
                        names[inner] = k
                        reuse.add(k)
        counter = 1
        for inner in wanted:
            if inner in names:
                continue
            base = env_name_for(inner) or "UNTRUSTED_VALUE"
            if _RESERVED_ENV.match(base):
                base = f"EVENT_{base}"
            cand = base
            while cand.upper() in taken or cand in names.values():
                counter += 1
                cand = f"{base}_{counter}"
            names[inner] = cand
            taken.add(cand.upper())

        # Rewrite the code.
        if scalar.style == "|":
            first, last = scalar.span.line + 1, last_line(scalar, self.lines)
            content = [ln for ln in self.lines[first : last + 1] if ln.strip()]
            indent = min(len(ln) - len(ln.lstrip()) for ln in content) if content else 0
            new_lines = []
            for src in self.lines[first : last + 1]:
                if not src.strip():
                    new_lines.append(src)
                    continue
                code = rewrite_code(src[indent:], names, lang)
                if code is None:
                    for r in rule_ids:
                        self.skip(r, line, "expression inside a single-quoted PowerShell string")
                    return
                new_lines.append(src[:indent] + code)
            self.add(first, last + 1, new_lines, rule_ids[0], "")
        else:
            span = scalar.span
            if span.line != span.end_line:
                for r in rule_ids:
                    self.skip(r, line, "multi-line flow scalar")
                return
            code = rewrite_code(str(scalar), names, lang)
            if code is None:
                for r in rule_ids:
                    self.skip(r, line, "expression inside a single-quoted PowerShell string")
                return
            src = self.lines[span.line]
            self.add(
                span.line, span.line + 1, [src[: span.col] + yaml_scalar(code) + src[span.end_col :]], rule_ids[0], ""
            )

        # Add the env entries.
        entries = [(names[inner], inner) for inner in wanted if names[inner] not in reuse]
        if entries:
            self._add_to_step_map(
                step,
                "env",
                [f"{k}: {yaml_scalar('${{ ' + inner + ' }}')}" for k, inner in entries],
                rule_ids[0],
            )
        for inner, rule_id in wanted.items():
            self.applied_notes.append((rule_id, line, f"moved `${{{{ {inner} }}}}` into env `{names[inner]}`"))

    # -- generic "add key under step" helper -------------------------------

    def _add_to_step_map(self, step: Step, parent: str, entries: list[str], rule_id: str) -> bool:
        existing = step.data.get(parent)
        if isinstance(existing, YMap) and is_block_map(existing, step.data.key_span(parent).line):
            ind = " " * key_indent(existing)
            at = last_line(existing, self.lines) + 1
            self.add(at, at, [ind + e for e in entries], rule_id, "")
            return True
        if existing is not None:
            return False
        col = key_indent(step.data)
        if col is None:
            return False
        at = last_line(step.data, self.lines) + 1
        ind = " " * col
        self.add(at, at, [f"{ind}{parent}:", *[f"{ind}  {e}" for e in entries]], rule_id, "")
        return True

    # -- GHA-PERM-001 -------------------------------------------------------

    def permissions(self) -> None:
        if self.wf.kind != "workflow" or "jobs" not in self.wf.doc:
            return
        span = self.wf.doc.key_span("jobs")
        if not self.want("GHA-PERM-001", span.lineno):
            return
        ind = " " * span.col
        at = span.line
        # Keep comments that sit directly above `jobs:` attached to it.
        while at > 0 and self.lines[at - 1].strip().startswith("#"):
            at -= 1
        self.add(at, at, [f"{ind}permissions:", f"{ind}  contents: read", ""], "GHA-PERM-001", "")
        self.applied_notes.append(("GHA-PERM-001", span.lineno, "added read-only `permissions:` default"))

    # -- GHA-CRED-001 -------------------------------------------------------

    def credentials(self) -> None:
        for step in self.wf.all_steps():
            if step.action_name() != "actions/checkout" or not step.uses:
                continue
            line = step.uses.span.lineno
            if not self.want("GHA-CRED-001", line):
                continue
            if self._add_to_step_map(step, "with", ["persist-credentials: false"], "GHA-CRED-001"):
                self.applied_notes.append(("GHA-CRED-001", line, "set `persist-credentials: false`"))
            else:
                self.skip("GHA-CRED-001", line, "checkout `with:` is not a block mapping")

    def plan(self) -> None:
        self.applied_notes: list[tuple[str, int, str]] = []
        self.pin()
        for e in self.edits:
            self.applied_notes.append((e.rule_id, e.start + 1, e.note))
        if any(r in self.rules for r in ("GHA-INJ-001", "GHA-INJ-002", "GHA-INJ-003")):
            self.inject()
        self.permissions()
        if "GHA-CRED-001" in self.rules:
            self.credentials()


def apply_edits(text: str, edits: list[Edit]) -> str:
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.splitlines()
    trailing = text.endswith(("\n", "\r"))
    taken: list[tuple[int, int]] = []
    accepted = []
    for e in sorted(edits, key=lambda e: e.seq):
        if e.end > e.start and any(e.start < b and a < e.end for a, b in taken if b > a):
            continue
        taken.append((e.start, e.end))
        accepted.append(e)
    # Bottom-up so earlier line numbers stay valid. At the same line, replace
    # first: an insertion at line N means "before the (possibly new) line N".
    for e in sorted(accepted, key=lambda e: (e.start, e.end > e.start, e.seq), reverse=True):
        lines[e.start : e.end] = e.lines
    out = newline.join(lines)
    return out + newline if trailing or not out else out


def fix_workflow(
    wf: Workflow,
    config: Config | None = None,
    resolver: Resolver | None = None,
    rules: set[str] | None = None,
) -> FixResult:
    config = config or Config()
    rules = set(rules or FIXABLE) & set(FIXABLE)
    findings = scan_workflow(wf, config)
    planner = _Planner(wf, findings, resolver, rules)
    planner.plan()
    result = FixResult(wf.path, wf.text, wf.text, skipped=planner.skipped)
    if not planner.edits:
        return result
    fixed = apply_edits(wf.text, planner.edits)
    # Verify: still valid YAML, still a workflow, and fewer targeted findings.
    try:
        doc = load(fixed)
    except YamlError as exc:
        result.error = f"fix produced invalid YAML ({exc.message}); file left unchanged"
        return result
    if not looks_like_workflow(doc):
        result.error = "fix produced an unexpected document; file left unchanged"
        return result
    after = scan_workflow(build_workflow(wf.path, fixed, doc), config)

    def count(fs: list[Finding]) -> int:
        return sum(1 for f in fs if f.rule.id in rules and not f.suppressed)

    if count(after) >= count(findings):
        result.error = "fix did not reduce findings; file left unchanged"
        return result
    result.fixed = fixed
    result.applied = [n for n in planner.applied_notes if n[2]]
    return result
