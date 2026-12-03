"""GitHub Actions ``${{ }}`` expressions and attacker-controlled contexts."""

from __future__ import annotations

import re
from dataclasses import dataclass

_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
# A context reference: name, then any mix of .prop, .*, ['prop'] and [0]
_REF_RE = re.compile(r"(?<![\w.'\"-])([A-Za-z_][\w-]*(?:\s*(?:\.\s*(?:\*|[A-Za-z_][\w-]*)|\[[^\]]*\]))*)")
_STRING_RE = re.compile(r"'(?:[^']|'')*'")
_BRACKET_STR_RE = re.compile(r"""(?<=[\w\]*])\s*\[\s*['"]([A-Za-z_][\w-]*)['"]\s*\]""")
_FUNCTIONS = {
    "contains",
    "startswith",
    "endswith",
    "format",
    "join",
    "tojson",
    "fromjson",
    "hashfiles",
    "success",
    "always",
    "cancelled",
    "failure",
    "true",
    "false",
    "null",
}

# Fields an outside contributor can set to arbitrary text. Patterns use "*"
# for one path segment. Sources: GitHub Security Lab "Keeping your GitHub
# Actions and workflows secure" and the GitHub docs on script injection.
UNTRUSTED_PATTERNS: tuple[str, ...] = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch",
    "github.event.pull_request.head.repo.description",
    "github.event.pull_request.head.repo.homepage",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.pages.*.page_name",
    "github.event.commits.*.message",
    "github.event.commits.*.author.email",
    "github.event.commits.*.author.name",
    "github.event.commits.*.committer.email",
    "github.event.commits.*.committer.name",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
    "github.event.head_commit.committer.email",
    "github.event.head_commit.committer.name",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.display_title",
    "github.event.workflow_run.head_commit.message",
    "github.event.workflow_run.head_commit.author.email",
    "github.event.workflow_run.head_commit.author.name",
    "github.event.workflow_run.head_repository.description",
    "github.event.workflow_run.pull_requests.*.head.ref",
    "github.event.check_suite.head_branch",
    "github.event.check_run.check_suite.head_branch",
    "github.event.merge_group.head_commit.message",
    "github.head_ref",
)

# Values set by whoever dispatches or calls the workflow. Usually a
# collaborator, so lower risk, but still shell-injectable.
INPUT_PATTERNS: tuple[str, ...] = ("inputs.*", "github.event.inputs.*", "github.event.client_payload.*")


@dataclass(frozen=True)
class Expression:
    text: str  # the full "${{ ... }}" source
    inner: str  # what is between the braces, stripped
    start: int  # offset into the scanned string
    end: int


def find_expressions(value: str) -> list[Expression]:
    return [Expression(m.group(0), m.group(1).strip(), m.start(), m.end()) for m in _EXPR_RE.finditer(value)]


def normalize_ref(ref: str) -> str:
    """``github.event['issue'].title`` -> ``github.event.issue.title`` (lowercase)."""
    ref = re.sub(r"\s+", "", ref)
    ref = re.sub(r"\[\s*'([^']*)'\s*\]", r".\1", ref)
    ref = re.sub(r'\[\s*"([^"]*)"\s*\]', r".\1", ref)
    ref = re.sub(r"\[\s*\d+\s*\]", ".*", ref)
    ref = re.sub(r"\[[^\]]*\]", ".*", ref)
    return ref.lower()


def context_refs(inner: str) -> list[str]:
    """Context references used by an expression, normalised."""
    # Turn ['prop'] accessors into .prop before blanking string literals.
    inner = _BRACKET_STR_RE.sub(r".\1", inner)
    stripped = _STRING_RE.sub("''", inner)
    refs = []
    for m in _REF_RE.finditer(stripped):
        ref = normalize_ref(m.group(1))
        if ref.split(".")[0] in _FUNCTIONS and "." not in ref:
            continue
        refs.append(ref)
    return refs


def _segments_match(pattern: list[str], ref: list[str]) -> bool:
    return all(p == "*" or r == "*" or p == r for p, r in zip(pattern, ref, strict=False))


def _taints(ref: str, patterns: tuple[str, ...]) -> str | None:
    rs = ref.split(".")
    for pat in patterns:
        ps = pat.split(".")
        # ref reads the field (or something inside it), or ref is a parent
        # object that contains the field (e.g. toJSON(github.event)).
        if _segments_match(ps, rs) and (len(rs) >= len(ps) or len(rs) >= 2):
            return pat
    return None


def untrusted_refs(inner: str) -> list[str]:
    return [r for r in context_refs(inner) if _taints(r, UNTRUSTED_PATTERNS)]


def input_refs(inner: str) -> list[str]:
    return [r for r in context_refs(inner) if _taints(r, INPUT_PATTERNS) and not _taints(r, UNTRUSTED_PATTERNS)]


def env_name_for(inner: str) -> str | None:
    """A readable environment variable name for a simple reference expression."""
    refs = context_refs(inner)
    if len(refs) != 1 or normalize_ref(inner) != refs[0]:
        return None
    parts = refs[0].split(".")
    if parts[:2] == ["github", "event"]:
        parts = parts[2:]
    elif parts[0] == "github":
        parts = parts[1:]
    elif parts[0] == "inputs":
        parts = ["input", *parts[1:]]
    parts = ["pr" if p == "pull_request" else p for p in parts if p != "*"]
    name = re.sub(r"[^A-Za-z0-9]+", "_", "_".join(parts)).strip("_").upper()
    return name or None
