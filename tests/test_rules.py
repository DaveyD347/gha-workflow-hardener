"""Positive and negative cases for every rule."""

from gha_hardener.engine import Config
from gha_hardener.model import Severity
from gha_hardener.rules import all_rules

SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"


def test_rule_metadata_is_complete():
    rules = all_rules()
    assert len(rules) == 17
    assert len({r.id for r in rules}) == len(rules)
    for r in rules:
        assert r.id.startswith("GHA-") and r.title and r.description and r.remediation, r.id
        assert r.fix_example, r.id


# ---------------------------------------------------------------------------
# GHA-PIN-001
# ---------------------------------------------------------------------------

PIN_WF = f"""
on: push
permissions: {{}}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA} # v4.2.2
        with:
          persist-credentials: false
      - uses: actions/setup-node@v4
      - uses: some-org/deploy-action@v2.1.0
      - uses: some-org/thing@main
      - uses: some-org/nover
      - uses: ./local-action
      - uses: docker://alpine:3.20
      - uses: github/codeql-action/upload-sarif@v3
  reuse:
    uses: other-org/workflows/.github/workflows/ci.yml@v1
"""


def test_pin_flags_tags_branches_and_missing_refs(run_rules):
    found = run_rules(PIN_WF, "GHA-PIN-001")
    by_subject = {f.subject: f for f in found}
    assert set(by_subject) == {
        "actions/setup-node",
        "some-org/deploy-action",
        "some-org/thing",
        "some-org/nover",
        "github/codeql-action/upload-sarif",
        "other-org/workflows/.github/workflows/ci.yml",
    }
    assert by_subject["actions/setup-node"].severity == Severity.MEDIUM  # GitHub-owned
    assert by_subject["some-org/deploy-action"].severity == Severity.HIGH
    assert "branch `main`" in by_subject["some-org/thing"].message
    assert "no version" in by_subject["some-org/nover"].message
    assert by_subject["other-org/workflows/.github/workflows/ci.yml"].job == "reuse"
    assert by_subject["actions/setup-node"].line == 10


def test_pin_allowlist_from_config(run_rules):
    cfg = Config(allow_unpinned=["actions/*", "some-org/deploy-action"])
    subjects = {f.subject for f in run_rules(PIN_WF, "GHA-PIN-001", cfg)}
    assert "actions/setup-node" not in subjects
    assert "some-org/deploy-action" not in subjects
    assert "some-org/thing" in subjects


def test_pin_ignores_full_sha_case_insensitive(run_rules):
    wf = f"""
    on: push
    jobs:
      a:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@{SHA.upper()}
    """
    assert run_rules(wf, "GHA-PIN-001") == []


def test_pin_in_composite_action(run_rules):
    action = """
    name: My action
    description: x
    runs:
      using: composite
      steps:
        - uses: actions/setup-python@v5
        - run: echo hi
          shell: bash
    """
    found = run_rules(action, "GHA-PIN-001", name="action.yml")
    assert len(found) == 1 and found[0].job == "(composite)"


# ---------------------------------------------------------------------------
# GHA-PIN-002
# ---------------------------------------------------------------------------


def test_unpinned_images(run_rules):
    wf = """
    on: push
    jobs:
      a:
        runs-on: ubuntu-latest
        container:
          image: node:22
        services:
          db:
            image: postgres:16
          cache: redis@sha256:abcd
        steps:
          - uses: docker://alpine:3.20
          - uses: docker://alpine@sha256:0123
      b:
        runs-on: ubuntu-latest
        container: ${{ matrix.image }}
        steps: []
    """
    found = run_rules(wf, "GHA-PIN-002")
    msgs = sorted(f.message for f in found)
    assert len(found) == 3
    assert any("alpine:3.20" in m for m in msgs)
    assert any("postgres:16" in m for m in msgs)
    assert any("node:22" in m for m in msgs)
    docker = next(f for f in found if "alpine" in f.message)
    assert docker.severity == Severity.MEDIUM
    assert next(f for f in found if "node:22" in f.message).severity == Severity.LOW


def test_docker_action_image(run_rules):
    action = """
    name: x
    runs:
      using: docker
      image: docker://ghcr.io/me/tool:1
    """
    assert len(run_rules(action, "GHA-PIN-002", name="action.yml")) == 1


# ---------------------------------------------------------------------------
# GHA-INJ-001 / 002 / 003
# ---------------------------------------------------------------------------


def test_injection_in_run_critical_on_privileged_trigger(run_rules):
    wf = """
    on: pull_request_target
    jobs:
      a:
        runs-on: ubuntu-latest
        steps:
          - run: |
              echo "start"
              echo "${{ github.event.pull_request.title }}"
              echo "${{ github.event.pull_request.number }}"
    """
    found = run_rules(wf, "GHA-INJ-001")
    assert len(found) == 1
    assert found[0].severity == Severity.CRITICAL
    assert found[0].line == 8
    assert "pull_request_target" in found[0].message


def test_injection_high_on_normal_trigger(run_rules):
    wf = """
    on: push
    jobs:
      a:
        runs-on: ubuntu-latest
        steps:
          - run: echo "${{ github.event.head_commit.message }}"
    """
    found = run_rules(wf, "GHA-INJ-001")
    assert [f.severity for f in found] == [Severity.HIGH]


def test_injection_each_occurrence_gets_its_own_line(run_rules):
    wf = """
    on: issues
    jobs:
      a:
        runs-on: ubuntu-latest
        steps:
          - run: |
              echo "${{ github.event.issue.title }}"
              echo "${{ github.event.issue.title }}"
    """
    assert [f.line for f in run_rules(wf, "GHA-INJ-001")] == [7, 8]


def test_no_injection_through_env(run_rules):
    wf = """
    on: issues
    jobs:
      a:
        runs-on: ubuntu-latest
        steps:
          - env:
              TITLE: ${{ github.event.issue.title }}
            run: echo "$TITLE"
          - if: contains(github.event.issue.title, 'bug')
            run: echo bug
          - uses: some/action@0123456789012345678901234567890123456789
            with:
              title: ${{ github.event.issue.title }}
    """
    assert run_rules(wf, "GHA-INJ-001") == []


def test_github_script_injection(run_rules):
    wf = """
    on: issue_comment
    jobs:
      a:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/github-script@v7
            with:
              script: |
                const c = "${{ github.event.comment.body }}"
    """
    found = run_rules(wf, "GHA-INJ-002")
    assert len(found) == 1 and found[0].severity == Severity.CRITICAL and found[0].line == 9


def test_inputs_injection_is_low_and_separate(run_rules):
    wf = """
    on:
      workflow_dispatch:
        inputs:
          tag: {}
    jobs:
      a:
        runs-on: ubuntu-latest
        steps:
          - run: git tag ${{ inputs.tag }} && echo ${{ github.event.inputs.tag }}
    """
    found = run_rules(wf, "GHA-INJ-003")
    assert len(found) == 2 and all(f.severity == Severity.LOW for f in found)
    assert run_rules(wf, "GHA-INJ-001") == []


def test_composite_action_injection(run_rules):
    action = """
    name: x
    runs:
      using: composite
      steps:
        - run: echo "${{ github.event.pull_request.head.ref }}" "${{ inputs.name }}"
          shell: bash
    """
    assert len(run_rules(action, "GHA-INJ-001", name="action.yml")) == 1
    assert len(run_rules(action, "GHA-INJ-003", name="action.yml")) == 1


# ---------------------------------------------------------------------------
# GHA-PERM-*
# ---------------------------------------------------------------------------


def test_missing_permissions(run_rules):
    wf = """
    on: push
    jobs:
      a:
        runs-on: ubuntu-latest
        steps: []
      b:
        runs-on: ubuntu-latest
        permissions:
          contents: read
        steps: []
    """
    found = run_rules(wf, "GHA-PERM-001")
    assert len(found) == 1 and "`a`" in found[0].message and "`b`" not in found[0].message
    assert found[0].severity == Severity.MEDIUM
    assert found[0].line == 2


def test_missing_permissions_high_on_privileged_trigger(run_rules):
    wf = """
    on: [pull_request_target]
    jobs:
      a:
        runs-on: ubuntu-latest
        steps: []
    """
    assert run_rules(wf, "GHA-PERM-001")[0].severity == Severity.HIGH


def test_permissions_present_or_all_jobs_set(run_rules):
    wf1 = "on: push\npermissions: read-all\njobs:\n  a:\n    runs-on: x\n    steps: []\n"
    wf2 = "on: push\njobs:\n  a:\n    runs-on: x\n    permissions: {}\n    steps: []\n"
    assert run_rules(wf1, "GHA-PERM-001") == []
    assert run_rules(wf2, "GHA-PERM-001") == []


def test_write_all(run_rules):
    wf = """
    on: push
    permissions: write-all
    jobs:
      a:
        runs-on: x
        permissions: write-all
        steps: []
    """
    assert len(run_rules(wf, "GHA-PERM-002")) == 2


def test_workflow_level_write(run_rules):
    wf = """
    on: push
    permissions:
      contents: write
      pull-requests: read
    jobs:
      a:
        runs-on: x
        steps: []
      b:
        runs-on: x
        steps: []
    """
    found = run_rules(wf, "GHA-PERM-003")
    assert len(found) == 1 and "`contents: write`" in found[0].message and "2 job(s)" in found[0].message
    assert found[0].severity == Severity.MEDIUM


def test_workflow_level_id_token_is_high_and_single_job_low(run_rules):
    multi = "on: push\npermissions:\n  id-token: write\njobs:\n  a: {runs-on: x}\n  b: {runs-on: x}\n"
    single = "on: push\npermissions:\n  contents: write\njobs:\n  a: {runs-on: x}\n"
    overridden = "on: push\npermissions:\n  contents: write\njobs:\n  a:\n    runs-on: x\n    permissions: {}\n"
    assert run_rules(multi, "GHA-PERM-003")[0].severity == Severity.HIGH
    assert run_rules(single, "GHA-PERM-003")[0].severity == Severity.LOW
    assert run_rules(overridden, "GHA-PERM-003") == []


# ---------------------------------------------------------------------------
# GHA-PRT-001
# ---------------------------------------------------------------------------


def test_pwn_request_checkout_head(run_rules):
    wf = """
    on: pull_request_target
    jobs:
      build:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
            with:
              ref: ${{ github.event.pull_request.head.sha }}
          - run: npm install
    """
    found = run_rules(wf, "GHA-PRT-001")
    assert len(found) == 1
    assert found[0].severity == Severity.CRITICAL
    assert found[0].line == 8
    assert "1 more step" in found[0].message


def test_pwn_request_variants(run_rules):
    for ref in (
        "${{ github.head_ref }}",
        "refs/pull/${{ github.event.number }}/merge",
        "${{ github.event.pull_request.head.ref }}",
    ):
        wf = f"""
        on: pull_request_target
        jobs:
          a:
            runs-on: x
            steps:
              - uses: actions/checkout@v4
                with:
                  ref: "{ref}"
        """
        assert run_rules(wf, "GHA-PRT-001"), ref


def test_pwn_request_fork_repository(run_rules):
    wf = """
    on: pull_request_target
    jobs:
      a:
        runs-on: x
        steps:
          - uses: actions/checkout@v4
            with:
              repository: ${{ github.event.pull_request.head.repo.full_name }}
    """
    assert run_rules(wf, "GHA-PRT-001")


def test_pwn_request_via_gh_cli_on_issue_comment(run_rules):
    wf = """
    on: issue_comment
    jobs:
      a:
        runs-on: x
        steps:
          - uses: actions/checkout@v4
          - run: |
              gh pr checkout ${{ github.event.issue.number }}
              make test
    """
    found = run_rules(wf, "GHA-PRT-001")
    assert len(found) == 1 and found[0].line == 8 and "issue_comment" in found[0].message


def test_workflow_run_checkout(run_rules):
    wf = """
    on:
      workflow_run:
        workflows: [CI]
        types: [completed]
    jobs:
      a:
        runs-on: x
        steps:
          - uses: actions/checkout@v4
            with:
              ref: ${{ github.event.workflow_run.head_sha }}
    """
    assert run_rules(wf, "GHA-PRT-001")


def test_safe_pull_request_target_and_plain_pull_request(run_rules):
    safe_prt = """
    on: pull_request_target
    jobs:
      label:
        runs-on: x
        steps:
          - uses: actions/checkout@v4
          - uses: actions/labeler@v5
    """
    pr = """
    on: pull_request
    jobs:
      a:
        runs-on: x
        steps:
          - uses: actions/checkout@v4
            with:
              ref: ${{ github.event.pull_request.head.sha }}
    """
    assert run_rules(safe_prt, "GHA-PRT-001") == []
    assert run_rules(pr, "GHA-PRT-001") == []


# ---------------------------------------------------------------------------
# GHA-ART-001 / GHA-RUN-001
# ---------------------------------------------------------------------------


def test_artifact_poisoning(run_rules):
    wf = """
    on:
      workflow_run:
        workflows: [CI]
    jobs:
      a:
        runs-on: x
        steps:
          - uses: dawidd6/action-download-artifact@v6
          - uses: actions/download-artifact@v4
            with:
              run-id: ${{ github.event.workflow_run.id }}
              github-token: ${{ github.token }}
          - uses: actions/download-artifact@v4
          - run: gh run download ${{ github.event.workflow_run.id }}
    """
    assert len(run_rules(wf, "GHA-ART-001")) == 3


def test_artifact_download_outside_workflow_run(run_rules):
    wf = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: dawidd6/action-download-artifact@v6\n"
    assert run_rules(wf, "GHA-ART-001") == []


def test_self_hosted_on_pull_request(run_rules):
    wf = """
    on: [push, pull_request]
    jobs:
      a:
        runs-on: [self-hosted, linux]
        steps: []
      b:
        runs-on: ubuntu-latest
        steps: []
      c:
        runs-on:
          labels: [self-hosted, gpu]
        steps: []
    """
    found = run_rules(wf, "GHA-RUN-001")
    assert sorted(f.job for f in found) == ["a", "c"]


def test_self_hosted_on_push_only_is_fine(run_rules):
    wf = "on: push\njobs:\n  a:\n    runs-on: self-hosted\n    steps: []\n"
    assert run_rules(wf, "GHA-RUN-001") == []


# ---------------------------------------------------------------------------
# Secrets, credentials and misc
# ---------------------------------------------------------------------------


def test_secrets_inherit(run_rules):
    wf = """
    on: push
    jobs:
      a:
        uses: ./.github/workflows/x.yml
        secrets: inherit
      b:
        uses: ./.github/workflows/x.yml
        secrets:
          TOKEN: ${{ secrets.TOKEN }}
    """
    found = run_rules(wf, "GHA-SEC-001")
    assert [f.job for f in found] == ["a"]


def test_hardcoded_secrets(run_rules):
    wf = """
    on: push
    env:
      GH: ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ
      AWS: AKIAIOSFODNN7EXAMPLE
      OK: ${{ secrets.GH }}
    jobs:
      a:
        runs-on: x
        steps:
          - run: 'curl -H "Authorization: Bearer xoxb-1234567890-abcdefghij" https://slack.com'
    """
    found = run_rules(wf, "GHA-SEC-002")
    assert [f.line for f in found] == [3, 4, 10]
    assert all(f.severity == Severity.CRITICAL for f in found)
    assert "ghp_abcd…" in found[0].message  # never print the whole secret


def test_tojson_secrets(run_rules):
    wf = """
    on: push
    jobs:
      a:
        runs-on: x
        steps:
          - run: echo '${{ toJSON(secrets) }}' | jq .
            env:
              ALL: ${{ tojson( secrets ) }}
    """
    assert len(run_rules(wf, "GHA-SEC-003")) == 2


def test_persist_credentials(run_rules):
    wf = """
    on: push
    jobs:
      a:
        runs-on: x
        steps:
          - uses: actions/checkout@v4
          - uses: actions/checkout@v4
            with:
              persist-credentials: false
      release:
        runs-on: x
        steps:
          - uses: actions/checkout@v4
          - run: git push origin HEAD:main
    """
    found = run_rules(wf, "GHA-CRED-001")
    assert len(found) == 1 and found[0].job == "a" and found[0].line == 6


def test_unsecure_commands(run_rules):
    wf = """
    on: push
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: true
    jobs:
      a:
        runs-on: x
        env:
          ACTIONS_ALLOW_UNSECURE_COMMANDS: 'false'
        steps:
          - run: echo
            env:
              ACTIONS_ALLOW_UNSECURE_COMMANDS: "1"
    """
    assert [f.line for f in run_rules(wf, "GHA-ENV-001")] == [3, 12]


def test_curl_pipe_shell(run_rules):
    wf = """
    on: push
    jobs:
      a:
        runs-on: x
        steps:
          - run: curl -fsSL https://get.example.com | sudo -E bash -
          - run: wget -qO- https://x.example | sh
          - run: iwr https://x.example/i.ps1 | iex
          - run: curl -fsSLo install.sh https://x.example && sha256sum -c sums && sh install.sh
    """
    assert len(run_rules(wf, "GHA-RUN-002")) == 3
