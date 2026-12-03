"""The workflow model that rules run against."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import IntEnum

from .yamlsrc import YList, YMap, YStr, get_map, get_str


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, text: str) -> Severity:
        try:
            return cls[text.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity {text!r} (use low, medium, high or critical)") from None


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity  # default; individual findings may raise or lower it
    category: str
    description: str
    remediation: str
    fix_example: str = ""
    autofix: bool = False
    references: tuple[str, ...] = ()


@dataclass
class Finding:
    rule: Rule
    severity: Severity
    file: str
    line: int | None
    message: str
    job: str | None = None
    step: str | None = None
    subject: str | None = None
    suppressed: bool = False
    suppression_reason: str = ""

    @property
    def where(self) -> str:
        parts = []
        if self.job:
            parts.append(f"jobs.{self.job}")
        if self.step:
            parts.append(self.step)
        return " › ".join(parts) if parts else "workflow"


# Triggers where an outside contributor can start a run that holds a
# write-capable GITHUB_TOKEN and repository secrets.
PRIVILEGED_TRIGGERS = frozenset(
    {
        "pull_request_target",
        "workflow_run",
        "issue_comment",
        "issues",
        "discussion",
        "discussion_comment",
        "pull_request_review",
        "pull_request_review_comment",
        "fork",
        "watch",
    }
)

# Triggers that run code or data from a fork pull request.
PR_TRIGGERS = frozenset({"pull_request", "pull_request_target"})


@dataclass
class Step:
    data: YMap
    index: int
    job: Job

    @property
    def label(self) -> str:
        name = get_str(self.data, "name")
        if name:
            return f'step "{name}"'
        sid = get_str(self.data, "id")
        if sid:
            return f"step {sid}"
        if self.uses:
            return f"step {self.index + 1} ({self.uses.split('@')[0]})"
        return f"step {self.index + 1}"

    @property
    def uses(self) -> YStr | None:
        return get_str(self.data, "uses")

    @property
    def run(self) -> YStr | None:
        return get_str(self.data, "run")

    @property
    def with_(self) -> YMap:
        return get_map(self.data, "with") or YMap()

    @property
    def env(self) -> YMap:
        return get_map(self.data, "env") or YMap()

    def action_name(self) -> str:
        """``owner/repo[/path]`` of a ``uses:`` reference, lowercased, without the ref."""
        return (self.uses or "").split("@", 1)[0].strip().lower()

    def line(self, key: str | None = None) -> int:
        if key and key in self.data:
            return self.data.line_of(key)
        return self.data.span.lineno

    def shell(self) -> str:
        """Best guess at the shell a ``run:`` step uses."""
        for source in (self.data, self.job.defaults_run, self.job.workflow.defaults_run):
            shell = get_str(source, "shell") if source else None
            if shell:
                return shell.strip().split()[0].lower()
        runs_on = " ".join(self.job.runs_on).lower()
        return "pwsh" if "windows" in runs_on else "bash"


@dataclass
class Job:
    id: str
    data: YMap
    workflow: Workflow
    steps: list[Step] = field(default_factory=list)

    @property
    def uses(self) -> YStr | None:
        """Reusable workflow reference (``jobs.<id>.uses``)."""
        return get_str(self.data, "uses")

    @property
    def permissions(self):
        return self.data.get("permissions")

    @property
    def defaults_run(self) -> YMap | None:
        return get_map(get_map(self.data, "defaults"), "run")

    @property
    def runs_on(self) -> list[str]:
        value = self.data.get("runs-on")
        if isinstance(value, str):
            return [value]
        if isinstance(value, list):
            return [v for v in value if isinstance(v, str)]
        if isinstance(value, dict):
            labels = value.get("labels")
            group = value.get("group")
            out = [labels] if isinstance(labels, str) else [v for v in labels or [] if isinstance(v, str)]
            if isinstance(group, str):
                out.append(group)
            return out
        return []

    def line(self, key: str | None = None) -> int:
        if key and key in self.data:
            return self.data.line_of(key)
        jobs = self.workflow.doc.get("jobs")
        if isinstance(jobs, YMap):
            return jobs.line_of(self.id)
        return self.data.span.lineno


@dataclass
class Workflow:
    path: str
    text: str
    doc: YMap
    kind: str = "workflow"  # "workflow" or "action"
    triggers: dict[str, object] = field(default_factory=dict)
    jobs: list[Job] = field(default_factory=list)

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()

    @property
    def permissions(self):
        return self.doc.get("permissions")

    @property
    def defaults_run(self) -> YMap | None:
        return get_map(get_map(self.doc, "defaults"), "run")

    @property
    def privileged_triggers(self) -> list[str]:
        return [t for t in self.triggers if t in PRIVILEGED_TRIGGERS]

    def has_trigger(self, *names: str) -> bool:
        return any(n in self.triggers for n in names)

    def all_steps(self):
        for job in self.jobs:
            yield from job.steps

    def trigger_line(self) -> int:
        for key in ("on", "true"):
            if key in self.doc:
                return self.doc.line_of(key)
        return 1


def _parse_triggers(doc: YMap) -> dict[str, object]:
    on = doc.get("on", doc.get("true"))
    if isinstance(on, str):
        return {on.strip(): None}
    if isinstance(on, list):
        return {str(t).strip(): None for t in on if isinstance(t, str)}
    if isinstance(on, dict):
        return dict(on)
    return {}


def _steps_of(job: Job, steps) -> list[Step]:
    if not isinstance(steps, YList):
        return []
    return [Step(s, i, job) for i, s in enumerate(steps) if isinstance(s, YMap)]


def build_workflow(path: str, text: str, doc: YMap) -> Workflow:
    wf = Workflow(path=path, text=text, doc=doc)
    if "runs" in doc and "jobs" not in doc:
        # action.yml: model a composite action as one pseudo-job
        wf.kind = "action"
        runs = get_map(doc, "runs") or YMap()
        job = Job("(composite)", runs, wf)
        job.steps = _steps_of(job, runs.get("steps"))
        wf.jobs.append(job)
        return wf
    wf.triggers = _parse_triggers(doc)
    jobs = get_map(doc, "jobs") or {}
    for job_id, job_data in jobs.items():
        if not isinstance(job_data, YMap):
            continue
        job = Job(job_id, job_data, wf)
        job.steps = _steps_of(job, job_data.get("steps"))
        wf.jobs.append(job)
    return wf


def looks_like_workflow(doc) -> bool:
    return isinstance(doc, dict) and ("jobs" in doc or ("runs" in doc and isinstance(doc.get("runs"), dict)))


_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def is_full_sha(ref: str) -> bool:
    return bool(_SHA_RE.match(ref.strip().lower()))
