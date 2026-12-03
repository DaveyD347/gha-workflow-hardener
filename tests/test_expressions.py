import pytest

from gha_hardener.expressions import (
    context_refs,
    env_name_for,
    find_expressions,
    input_refs,
    normalize_ref,
    untrusted_refs,
)


def test_find_expressions_offsets():
    text = 'echo "${{ github.event.issue.title }}" and ${{inputs.x}}'
    exprs = find_expressions(text)
    assert [e.inner for e in exprs] == ["github.event.issue.title", "inputs.x"]
    assert text[exprs[0].start : exprs[0].end] == "${{ github.event.issue.title }}"


def test_multiline_expression():
    exprs = find_expressions("${{\n  github.head_ref\n}}")
    assert exprs[0].inner == "github.head_ref"


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("github.event['issue'].title", "github.event.issue.title"),
        ('github.event["pull_request"]["head"]["ref"]', "github.event.pull_request.head.ref"),
        ("github.event.commits[0].message", "github.event.commits.*.message"),
        ("GITHUB.HEAD_REF", "github.head_ref"),
    ],
)
def test_normalize_ref(raw, expected):
    assert normalize_ref(raw) == expected


def test_context_refs_skip_functions_and_literals():
    refs = context_refs("contains(github.event.issue.labels.*.name, 'github.head_ref') && true")
    assert refs == ["github.event.issue.labels.*.name"]


@pytest.mark.parametrize(
    "expr",
    [
        "github.event.issue.title",
        "github.event.issue.body",
        "github.event.pull_request.title",
        "github.event.pull_request.body",
        "github.event.pull_request.head.ref",
        "github.event.pull_request.head.label",
        "github.event.comment.body",
        "github.event.review.body",
        "github.event.review_comment.body",
        "github.event.discussion.title",
        "github.event.pages[0].page_name",
        "github.event.commits[0].message",
        "github.event.commits.*.author.email",
        "github.event.head_commit.message",
        "github.event.head_commit.author.name",
        "github.event.workflow_run.head_branch",
        "github.event.workflow_run.head_commit.message",
        "github.event.workflow_run.display_title",
        "github.head_ref",
        "github.event['issue']['title']",
        "toJSON(github.event)",
        "toJSON(github.event.pull_request)",
        "format('{0}', github.event.issue.body)",
        "github.event.issue.title || 'none'",
    ],
)
def test_untrusted(expr):
    assert untrusted_refs(expr), expr


@pytest.mark.parametrize(
    "expr",
    [
        "github.event.issue.number",
        "github.event.pull_request.number",
        "github.event.pull_request.head.sha",
        "github.sha",
        "github.ref",
        "github.ref_name",
        "github.event_name",
        "github.repository",
        "github.actor",
        "secrets.TOKEN",
        "matrix.os",
        "steps.build.outputs.version",
        "runner.temp",
        "toJSON(github)",
        "'github.event.issue.title'",
    ],
)
def test_trusted(expr):
    assert not untrusted_refs(expr), expr


def test_input_refs():
    assert input_refs("inputs.version") == ["inputs.version"]
    assert input_refs("github.event.inputs.tag") == ["github.event.inputs.tag"]
    assert input_refs("github.event.issue.title") == []


@pytest.mark.parametrize(
    "inner,name",
    [
        ("github.event.issue.title", "ISSUE_TITLE"),
        ("github.event.pull_request.head.ref", "PR_HEAD_REF"),
        ("github.head_ref", "HEAD_REF"),
        ("github.event.comment.body", "COMMENT_BODY"),
        ("inputs.release-tag", "INPUT_RELEASE_TAG"),
        ("github.event.workflow_run.head_branch", "WORKFLOW_RUN_HEAD_BRANCH"),
        ("github.event.commits[0].message", "COMMITS_MESSAGE"),
        ("toJSON(github.event)", None),
        ("github.event.issue.title || 'x'", None),
    ],
)
def test_env_name_for(inner, name):
    assert env_name_for(inner) == name
