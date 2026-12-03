"""GITHUB_TOKEN permissions."""

from __future__ import annotations

from ..model import Severity, Workflow
from ..yamlsrc import YMap, YStr
from . import Hit, rule

_REFS = (
    "https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/controlling-permissions-for-github_token",
)


def write_scopes(perms) -> list[str]:
    if isinstance(perms, YMap):
        return [k for k, v in perms.items() if isinstance(v, str) and v.strip().lower() == "write"]
    return []


@rule(
    id="GHA-PERM-001",
    title="No explicit GITHUB_TOKEN permissions",
    severity=Severity.MEDIUM,
    category="permissions",
    description=(
        "Without a `permissions:` block the token gets the repository or organization default, which is "
        "read/write to almost every scope on older repositories and organizations. Any compromised step "
        "(a poisoned action, an injected script) can then push code, publish releases or approve PRs."
    ),
    remediation=(
        "Declare `permissions: contents: read` at the top of the workflow and grant extra scopes only to the "
        "jobs that need them. `gha-harden fix` adds the read-only default."
    ),
    fix_example="""\
permissions:
  contents: read

jobs:
  release:
    permissions:
      contents: write   # only this job can push tags""",
    autofix=True,
    references=_REFS,
)
def missing_permissions(wf: Workflow):
    if wf.kind != "workflow" or wf.permissions is not None or not wf.jobs:
        return
    missing = [job for job in wf.jobs if job.permissions is None]
    if not missing:
        return
    names = ", ".join(f"`{j.id}`" for j in missing[:5]) + (" …" if len(missing) > 5 else "")
    sev = Severity.HIGH if wf.privileged_triggers else Severity.MEDIUM
    extra = (
        f" It runs on `{wf.privileged_triggers[0]}`, where the token is write-capable."
        if wf.privileged_triggers
        else ""
    )
    jobs_line = wf.doc.line_of("jobs")
    yield Hit(jobs_line, f"Job(s) {names} run with the default token permissions.{extra}", severity=sev)


@rule(
    id="GHA-PERM-002",
    title="GITHUB_TOKEN granted write-all",
    severity=Severity.HIGH,
    category="permissions",
    description="`permissions: write-all` gives the token write access to every scope, including `contents`, "
    "`actions`, `packages`, `id-token` and `pull-requests`.",
    remediation="List only the scopes the job needs, each at the lowest level that works.",
    fix_example="permissions:\n  contents: read\n  pull-requests: write",
    references=_REFS,
)
def write_all(wf: Workflow):
    if isinstance(wf.permissions, YStr) and wf.permissions.strip().lower() == "write-all":
        yield Hit(wf.doc.line_of("permissions"), "The workflow grants `write-all` to every job.")
    for job in wf.jobs:
        if isinstance(job.permissions, YStr) and job.permissions.strip().lower() == "write-all":
            yield Hit(job.line("permissions"), f"Job `{job.id}` grants `write-all`.", job)


@rule(
    id="GHA-PERM-003",
    title="Write permissions granted at workflow level",
    severity=Severity.MEDIUM,
    category="permissions",
    description=(
        "Scopes in the top-level `permissions:` block apply to every job, including ones that only run tests "
        "or third-party actions. Least privilege means granting write scopes per job."
    ),
    remediation="Set the workflow default to read-only and move each write scope to the job that needs it.",
    fix_example="""\
permissions:
  contents: read
jobs:
  publish:
    permissions:
      packages: write""",
    references=_REFS,
)
def workflow_level_write(wf: Workflow):
    scopes = write_scopes(wf.permissions)
    if not scopes:
        return
    inheriting = [j for j in wf.jobs if j.permissions is None]
    if not inheriting:
        return
    sev = Severity.MEDIUM if len(inheriting) > 1 else Severity.LOW
    if "id-token" in scopes and len(inheriting) > 1:
        sev = Severity.HIGH
    listed = ", ".join(f"`{s}: write`" for s in scopes)
    yield Hit(
        wf.doc.line_of("permissions"),
        f"{listed} applies to {len(inheriting)} job(s) that do not set their own permissions.",
        severity=sev,
    )
