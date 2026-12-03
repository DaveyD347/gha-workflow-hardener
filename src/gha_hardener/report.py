"""Output formats: text, JSON, SARIF 2.1.0 and Markdown."""

from __future__ import annotations

import json
from collections import defaultdict

from . import __version__
from .engine import ScanResult
from .model import Finding, Rule, Severity

REPO_URL = "https://github.com/DaveyD347/gha-workflow-hardener"

_COLORS = {
    Severity.CRITICAL: "\033[1;35m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
}
_DIM, _BOLD, _GREEN, _RESET = "\033[2m", "\033[1m", "\033[32m", "\033[0m"


def _location(f: Finding) -> str:
    return f"{f.file}:{f.line}" if f.line else f.file


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


# ---------------------------------------------------------------------------
# Text
# ---------------------------------------------------------------------------


def render_text(result: ScanResult, color: bool = False, show_suppressed: bool = False) -> str:
    def c(code: str, text: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    lines: list[str] = []
    shown = result.findings if show_suppressed else result.active
    by_file: dict[str, list[Finding]] = defaultdict(list)
    for f in shown:
        by_file[f.file].append(f)
    for file in sorted(by_file):
        lines.append(c(_BOLD, file))
        for f in by_file[file]:
            sev = f"{str(f.severity).upper():<8}"
            where = f"{f.line}" if f.line else "-"
            tag = c(_DIM, " (suppressed)") if f.suppressed else ""
            fix = c(_GREEN, " [fixable]") if f.rule.autofix else ""
            lines.append(f"  {where:>4}  {c(_COLORS[f.severity], sev)} {f.rule.id:<12} {f.rule.title}{fix}{tag}")
            lines.append(c(_DIM, f"        {f.where}"))
            lines.append(f"        {f.message}")
        lines.append("")
    for err in result.errors:
        where = f"{err.file}:{err.line}" if err.line else err.file
        lines.append(c(_COLORS[Severity.HIGH], f"error: {where}: {err.message}"))
    if result.errors:
        lines.append("")
    counts = result.counts()
    total = len(result.active)
    parts = [f"{n} {sev}" for sev, n in counts.items() if n]
    summary = _plural(total, "finding")
    if parts:
        summary += f" ({', '.join(parts)})"
    summary += f" in {_plural(len(result.workflows), 'file')}"
    if result.suppressed:
        summary += f", {len(result.suppressed)} suppressed"
    lines.append(c(_BOLD, summary))
    fixable = sum(1 for f in result.active if f.rule.autofix)
    if fixable:
        lines.append(c(_GREEN, f"{fixable} have automatic fixes: run `gha-harden fix` to preview them."))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def finding_dict(f: Finding) -> dict:
    return {
        "rule_id": f.rule.id,
        "title": f.rule.title,
        "severity": str(f.severity),
        "category": f.rule.category,
        "file": f.file,
        "line": f.line,
        "job": f.job,
        "step": f.step,
        "message": f.message,
        "remediation": f.rule.remediation,
        "autofix": f.rule.autofix,
        "suppressed": f.suppressed,
        "suppression_reason": f.suppression_reason or None,
    }


def render_json(result: ScanResult) -> str:
    doc = {
        "tool": "gha-harden",
        "version": __version__,
        "summary": {
            "files": len(result.workflows),
            "rules": len(result.rules),
            "findings": len(result.active),
            "suppressed": len(result.suppressed),
            "by_severity": result.counts(),
        },
        "findings": [finding_dict(f) for f in result.findings],
        "errors": [{"file": e.file, "line": e.line, "message": e.message} for e in result.errors],
    }
    return json.dumps(doc, indent=2) + "\n"


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------

_SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note"}
_SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0"}


def _md_fix(rule: Rule) -> str:
    parts = [rule.remediation]
    if rule.fix_example:
        parts.append(f"```yaml\n{rule.fix_example}\n```")
    return "\n\n".join(parts)


def _sarif_rule(rule: Rule) -> dict:
    refs = "".join(f"\n- {r}" for r in rule.references)
    return {
        "id": rule.id,
        "name": "".join(w.capitalize() for w in rule.title.replace("-", " ").split() if w.isalnum()),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {
            "text": f"{rule.description}\n\nRemediation:\n{rule.remediation}",
            "markdown": f"{rule.description}\n\n**Remediation**\n\n{_md_fix(rule)}"
            + (f"\n\n**References**\n{refs}" if refs else ""),
        },
        "helpUri": f"{REPO_URL}/blob/main/docs/rules.md#{rule.id.lower()}",
        "defaultConfiguration": {"level": _SARIF_LEVEL[rule.severity]},
        "properties": {
            "security-severity": _SECURITY_SEVERITY[rule.severity],
            "tags": ["security", "github-actions", rule.category],
            "precision": "high",
        },
    }


def render_sarif(result: ScanResult) -> str:
    index = {r.id: i for i, r in enumerate(result.rules)}
    results = []
    for f in result.findings:
        location: dict = {"physicalLocation": {"artifactLocation": {"uri": f.file}}}
        if f.line:
            location["physicalLocation"]["region"] = {"startLine": f.line}
        entry = {
            "ruleId": f.rule.id,
            "ruleIndex": index[f.rule.id],
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.where}: {f.message}"},
            "locations": [location],
            "partialFingerprints": {"gha-harden/v1": f"{f.rule.id}:{f.file}:{f.where}:{f.message}"},
            "properties": {"severity": str(f.severity), "security-severity": _SECURITY_SEVERITY[f.severity]},
        }
        if f.suppressed:
            entry["suppressions"] = [{"kind": "inSource", "justification": f.suppression_reason or ""}]
        results.append(entry)
    notifications = []
    for e in result.errors:
        loc: dict = {"physicalLocation": {"artifactLocation": {"uri": e.file}}}
        if e.line:
            loc["physicalLocation"]["region"] = {"startLine": e.line}
        notifications.append({"level": "error", "message": {"text": e.message}, "locations": [loc]})
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "gha-harden",
                        "version": __version__,
                        "informationUri": REPO_URL,
                        "rules": [_sarif_rule(r) for r in result.rules],
                    }
                },
                "results": results,
                "invocations": [
                    {"executionSuccessful": not result.errors, "toolExecutionNotifications": notifications}
                ],
            }
        ],
    }
    return json.dumps(doc, indent=2) + "\n"


# ---------------------------------------------------------------------------
# Markdown (PR comments, GitHub job summaries)
# ---------------------------------------------------------------------------

_EMOJI = {Severity.CRITICAL: "🟣", Severity.HIGH: "🔴", Severity.MEDIUM: "🟠", Severity.LOW: "🔵"}


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(result: ScanResult) -> str:
    out = ["## GitHub Actions workflow security report", ""]
    counts = result.counts()
    out += ["| Severity | Findings |", "|---|---:|"]
    for sev in sorted(Severity, reverse=True):
        out.append(f"| {_EMOJI[sev]} {str(sev).capitalize()} | {counts[str(sev)]} |")
    out.append("")
    fixable = sum(1 for f in result.active if f.rule.autofix)
    out.append(
        f"Scanned **{len(result.workflows)}** workflow/action file(s) with **{len(result.rules)}** rules. "
        f"{len(result.active)} finding(s), {len(result.suppressed)} suppressed"
        + (f", **{fixable}** fixable with `gha-harden fix`." if fixable else ".")
    )
    out.append("")
    if result.active:
        out += ["| Severity | Rule | Location | Job / step | Issue |", "|---|---|---|---|---|"]
        for f in result.active:
            out.append(
                f"| {_EMOJI[f.severity]} {f.severity} | `{f.rule.id}` | `{_location(f)}` | "
                f"{_md_escape(f.where)} | **{_md_escape(f.rule.title)}**: {_md_escape(f.message)} |"
            )
        out += ["", "<details><summary>How to fix</summary>", ""]
        for rule in sorted({f.rule.id: f.rule for f in result.active}.values(), key=lambda r: r.id):
            out += [f"#### {rule.id}: {rule.title}", "", rule.description, "", _md_fix(rule), ""]
        out += ["</details>", ""]
    else:
        out += ["No workflow security issues found. ✅", ""]
    if result.suppressed:
        out += ["<details><summary>Suppressed findings</summary>", "", "| Rule | Location | Reason |", "|---|---|---|"]
        for f in result.suppressed:
            reason = _md_escape(f.suppression_reason) or "_none given_"
            out.append(f"| `{f.rule.id}` | `{_location(f)}` | {reason} |")
        out += ["", "</details>", ""]
    if result.errors:
        out += ["**Errors**", ""]
        for e in result.errors:
            out.append(f"- `{e.file}{':' + str(e.line) if e.line else ''}`: {_md_escape(e.message)}")
        out.append("")
    return "\n".join(out)


RENDERERS = {"json": render_json, "sarif": render_sarif, "markdown": render_markdown}
