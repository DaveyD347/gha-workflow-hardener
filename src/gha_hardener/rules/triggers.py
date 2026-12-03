"""Dangerous trigger patterns: pwn requests, artifact poisoning, self-hosted runners."""

from __future__ import annotations

import re

from ..expressions import find_expressions, normalize_ref
from ..model import PR_TRIGGERS, Severity, Workflow
from ..yamlsrc import YStr
from . import Hit, rule
from ._common import line_of_text

# Triggers that run in the base repository's privileged context but are
# commonly used to build fork code.
PWN_TRIGGERS = ("pull_request_target", "workflow_run", "issue_comment")

# Expressions that resolve to the fork's code.
_UNTRUSTED_REF_EXPRS = (
    "github.event.pull_request.head.sha",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.repo.full_name",
    "github.event.pull_request.merge_commit_sha",
    "github.head_ref",
    "github.event.workflow_run.head_sha",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_repository.full_name",
    "github.event.workflow_run.pull_requests.*.head.sha",
    "github.event.workflow_run.pull_requests.*.head.ref",
    "github.event.issue.number",  # issue_comment on a PR: refs/pull/<n>/head
    "github.event.number",
    "github.event.pull_request.number",
)

_RUN_CHECKOUT_RE = re.compile(
    r"gh\s+pr\s+checkout|git\s+fetch\b[^\n]*\bpull/|refs/pull/|git\s+(?:checkout|switch|reset)\b[^\n]*\$\{\{",
    re.IGNORECASE,
)


def _untrusted_ref_in(value: str) -> str | None:
    if "refs/pull/" in value:
        return "refs/pull/…"
    for expr in find_expressions(value):
        ref = normalize_ref(expr.inner)
        for candidate in _UNTRUSTED_REF_EXPRS:
            if candidate.replace(".*", "") in ref.replace(".*", ""):
                return expr.text
    return None


@rule(
    id="GHA-PRT-001",
    title="Privileged workflow checks out pull request code",
    severity=Severity.CRITICAL,
    category="triggers",
    description=(
        "`pull_request_target`, `workflow_run` and `issue_comment` run with a write-capable token and access "
        "to secrets, because they are meant to run trusted code from the base branch. Checking out the PR's "
        "head and then building, testing or installing it hands that token and those secrets to anyone who "
        'opens a pull request (a "pwn request").'
    ),
    remediation=(
        "Build untrusted code in a `pull_request` workflow, which has no secrets and a read-only token. If a "
        "privileged follow-up is needed, pass plain data (not code) through an artifact to a separate "
        "`workflow_run` job and treat it as untrusted. If you must check out the PR here, never execute "
        "anything from it and set `persist-credentials: false`."
    ),
    fix_example="""\
on: pull_request            # not pull_request_target
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - run: npm ci && npm test""",
    references=(
        "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/",
        "https://docs.github.com/en/actions/writing-workflows/choosing-when-your-workflow-runs/events-that-trigger-workflows#pull_request_target",
    ),
)
def pwn_request(wf: Workflow):
    triggers = [t for t in PWN_TRIGGERS if t in wf.triggers]
    if not triggers:
        return
    trig = triggers[0]
    for job in wf.jobs:
        for step in job.steps:
            hit = None
            if step.action_name() == "actions/checkout":
                for key in ("ref", "repository"):
                    value = step.with_.get(key)
                    if isinstance(value, YStr):
                        found = _untrusted_ref_in(value)
                        if found:
                            hit = (value.span.lineno, f"checks out `{found}`")
                            break
            elif step.run:
                m = _RUN_CHECKOUT_RE.search(step.run)
                if m and (_untrusted_ref_in(step.run) or "pr checkout" in m.group(0).lower() or "pull/" in m.group(0)):
                    hit = (line_of_text(wf, step.run, m.group(0)), "fetches the PR head")
            if hit:
                later = len(job.steps) - step.index - 1
                tail = f" and {later} more step(s) run after it" if later else ""
                yield Hit(
                    hit[0],
                    f"`{trig}` workflow {hit[1]}{tail}, giving fork code the base repository's token and secrets.",
                    job,
                    step,
                )


_ARTIFACT_ACTIONS = ("dawidd6/action-download-artifact", "actions/download-artifact")


@rule(
    id="GHA-ART-001",
    title="workflow_run consumes artifacts from an untrusted run",
    severity=Severity.HIGH,
    category="triggers",
    description=(
        "A `workflow_run` workflow is privileged even when the triggering run came from a fork. Artifacts "
        "uploaded by that run are attacker-controlled: extracting them over the workspace, sourcing them, or "
        "passing their contents to a script lets a fork PR run code with secrets (artifact poisoning)."
    ),
    remediation=(
        "Download artifacts into a dedicated directory (e.g. `${{ runner.temp }}/artifacts`), treat every "
        "byte as untrusted data, validate it (e.g. a number with `^[0-9]+$`), and never execute it."
    ),
    fix_example="""\
- uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
  with:
    run-id: ${{ github.event.workflow_run.id }}
    github-token: ${{ github.token }}
    path: ${{ runner.temp }}/artifacts
- run: |
    pr=$(cat "$RUNNER_TEMP/artifacts/pr-number")
    [[ "$pr" =~ ^[0-9]+$ ]] || exit 1""",
    references=("https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/",),
)
def artifact_poisoning(wf: Workflow):
    if "workflow_run" not in wf.triggers:
        return
    for step in wf.all_steps():
        name = step.action_name()
        if name == "dawidd6/action-download-artifact" or (
            name == "actions/download-artifact" and ("run-id" in step.with_ or "github-token" in step.with_)
        ):
            yield Hit(step.line("uses"), f"Downloads artifacts from the triggering run with `{name}`.", step.job, step)
        elif step.run and re.search(r"gh\s+run\s+download|/actions/runs/[^\n]*/artifacts", step.run):
            yield Hit(step.line("run"), "Downloads artifacts from the triggering run in a script.", step.job, step)
        elif name == "actions/github-script" and "listWorkflowRunArtifacts" in str(step.with_.get("script", "")):
            yield Hit(
                step.line("uses"), "Downloads artifacts from the triggering run with github-script.", step.job, step
            )


@rule(
    id="GHA-RUN-001",
    title="Self-hosted runner reachable from pull requests",
    severity=Severity.MEDIUM,
    category="triggers",
    description=(
        "Fork pull requests can run arbitrary code on the runner. On a self-hosted runner that code can "
        "persist between jobs, read other jobs' files and credentials, and reach your internal network."
    ),
    remediation=(
        "Use GitHub-hosted runners for pull request workflows, or ephemeral (`--ephemeral`), isolated "
        "self-hosted runners, and require approval for fork PR workflows."
    ),
    fix_example="runs-on: ubuntu-latest   # instead of self-hosted for PR builds",
    references=(
        "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#hardening-for-self-hosted-runners",
    ),
)
def self_hosted_on_pr(wf: Workflow):
    trig = next((t for t in wf.triggers if t in PR_TRIGGERS), None)
    if not trig:
        return
    for job in wf.jobs:
        labels = [lbl.lower() for lbl in job.runs_on]
        if "self-hosted" in labels:
            yield Hit(job.line("runs-on"), f"Job `{job.id}` runs `{trig}` builds on a self-hosted runner.", job)
