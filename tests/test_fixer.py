import shutil
import subprocess
import sys
import textwrap

import pytest

from gha_hardener.engine import Config, scan_workflow
from gha_hardener.fixer import Edit, apply_edits, fix_workflow, rewrite_code, yaml_scalar
from gha_hardener.model import build_workflow
from gha_hardener.resolver import Resolver
from gha_hardener.yamlsrc import load

SHA_A = "a" * 40
SHA_B = "b" * 40
PINS = {"actions/checkout@v4": SHA_A, "some-org/deploy@v2": SHA_B, "github/codeql-action@v3": SHA_B}


def fix(load_wf, text, rules=None, pins=PINS):
    wf = load_wf(text)
    return fix_workflow(wf, Config(), Resolver(pins=pins, offline=True), rules)


def dedent(text: str) -> str:
    return textwrap.dedent(text).lstrip("\n")


def rule_ids(text: str) -> list[str]:
    wf = build_workflow("x.yml", text, load(text))
    return [f.rule.id for f in scan_workflow(wf, Config())]


# ---------------------------------------------------------------------------
# Pinning
# ---------------------------------------------------------------------------


def test_pin_keeps_tag_comment_and_quotes(load_wf):
    res = fix(
        load_wf,
        """
        on: push
        permissions: {}
        jobs:
          a:
            runs-on: x
            steps:
              - uses: actions/checkout@v4
                with:
                  persist-credentials: false
              - name: Deploy
                uses: "some-org/deploy@v2"   # deploys
              - uses: github/codeql-action/upload-sarif@v3
        """,
        rules={"GHA-PIN-001"},
    )
    assert res.error is None
    assert f"- uses: actions/checkout@{SHA_A} # v4" in res.fixed
    assert f'uses: "some-org/deploy@{SHA_B}"   # deploys' in res.fixed
    assert f"uses: github/codeql-action/upload-sarif@{SHA_B} # v3" in res.fixed
    assert "GHA-PIN-001" not in rule_ids(res.fixed)
    assert [a[0] for a in res.applied] == ["GHA-PIN-001"] * 3


def test_pin_skips_unresolvable_and_refless(load_wf):
    res = fix(
        load_wf,
        """
        on: push
        jobs:
          a:
            runs-on: x
            steps:
              - uses: unknown/action@v1
              - uses: unknown/norev
        """,
        rules={"GHA-PIN-001"},
    )
    assert not res.changed
    reasons = " ".join(s[2] for s in res.skipped)
    assert "could not resolve" in reasons and "no ref" in reasons


def test_pin_reusable_workflow(load_wf):
    res = fix(
        load_wf,
        """
        on: push
        jobs:
          call:
            uses: some-org/deploy/.github/workflows/d.yml@v2
        """,
        rules={"GHA-PIN-001"},
    )
    assert f"uses: some-org/deploy/.github/workflows/d.yml@{SHA_B} # v2" in res.fixed


# ---------------------------------------------------------------------------
# Injection rewrites
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "line,expected",
    [
        ('echo "Title: ${{ x.y }}"', 'echo "Title: ${V}"'),
        ("echo ${{ x.y }}", 'echo "${V}"'),
        ("echo '${{ x.y }}'", 'echo "${V}"'),
        ("echo 'Title: ${{ x.y }}'", "echo 'Title: '\"${V}\""),
        ("echo '${{ x.y }} done'", "echo \"${V}\"' done'"),
        ("echo 'a ${{ x.y }} b'", "echo 'a '\"${V}\"' b'"),
        ("git tag v${{ x.y }}", 'git tag v"${V}"'),
        ("echo hi # ${{ x.y }}", "echo hi # ${{ x.y }}"),
        ('echo "it\'s ${{ x.y }}"', 'echo "it\'s ${V}"'),
    ],
)
def test_rewrite_shell(line, expected):
    assert rewrite_code(line, {"x.y": "V"}, "sh") == expected


@pytest.mark.parametrize(
    "line,expected",
    [
        ('const t = "${{ x.y }}";', "const t = process.env.V;"),
        ("const t = '${{ x.y }}';", "const t = process.env.V;"),
        ("const t = `PR: ${{ x.y }}`;", "const t = `PR: ${process.env.V}`;"),
        ('const t = "PR: ${{ x.y }}!";', 'const t = "PR: " + process.env.V + "!";'),
        ("f(${{ x.y }})", "f(process.env.V)"),
        ("// ${{ x.y }}", "// ${{ x.y }}"),
    ],
)
def test_rewrite_js(line, expected):
    assert rewrite_code(line, {"x.y": "V"}, "js") == expected


def test_rewrite_pwsh():
    assert rewrite_code('Write-Host "T: ${{ x.y }}"', {"x.y": "V"}, "pwsh") == 'Write-Host "T: $env:V"'
    assert rewrite_code("Write-Host '${{ x.y }}'", {"x.y": "V"}, "pwsh") is None


@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize(
    "line",
    [
        'echo "Title: ${{ x.y }}"',
        "echo ${{ x.y }}",
        "echo '${{ x.y }}'",
        "echo 'Title: ${{ x.y }} end'",
        "printf '%s\\n' v${{ x.y }}",
    ],
)
def test_rewritten_shell_is_not_injectable(line, tmp_path):
    """Run the rewritten line with a malicious value: it must be printed, never executed."""
    payload = "a\"; touch pwned; echo '$(touch pwned2)` touch pwned3`"
    code = rewrite_code(line, {"x.y": "V"}, "sh")
    proc = subprocess.run(
        ["bash", "-c", code], cwd=tmp_path, env={"V": payload, "PATH": "/usr/bin:/bin"}, capture_output=True, text=True
    )
    assert proc.returncode == 0, proc.stderr
    assert payload in proc.stdout
    assert not list(tmp_path.iterdir())


INJ_WF = """
on: pull_request_target
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    env:
      PR_TITLE: something else
    steps:
      - name: Greet
        run: |
          echo "Title: ${{ github.event.pull_request.title }}"
          echo "Again: ${{ github.event.pull_request.title }}"
          echo "Branch: ${{ github.head_ref }}"

      - run: echo "${{ github.event.pull_request.body }}"
        env:
          OTHER: x

      - uses: actions/github-script@0123456789abcdef0123456789abcdef01234567
        with:
          script: |
            const body = "${{ github.event.pull_request.body }}";
"""


def test_injection_fix_end_to_end(load_wf):
    res = fix(load_wf, INJ_WF, rules={"GHA-INJ-001", "GHA-INJ-002"})
    assert res.error is None
    out = res.fixed
    # job env already has PR_TITLE, so the new variable gets a suffix
    assert 'echo "Title: ${PR_TITLE_2}"' in out
    assert 'echo "Again: ${PR_TITLE_2}"' in out
    assert 'echo "Branch: ${HEAD_REF}"' in out
    assert "PR_TITLE_2: ${{ github.event.pull_request.title }}" in out
    assert out.count("PR_TITLE_2: ") == 1
    # appended to the existing env block
    assert "          OTHER: x\n          PR_BODY: ${{ github.event.pull_request.body }}" in out
    assert "const body = process.env.PR_BODY;" in out
    remaining = rule_ids(out)
    assert "GHA-INJ-001" not in remaining and "GHA-INJ-002" not in remaining
    doc = load(out)
    greet = doc["jobs"]["a"]["steps"][0]
    assert greet["env"] == {
        "PR_TITLE_2": "${{ github.event.pull_request.title }}",
        "HEAD_REF": "${{ github.head_ref }}",
    }


def test_injection_fix_reuses_existing_env_entry(load_wf):
    res = fix(
        load_wf,
        """
        on: issues
        permissions: {}
        jobs:
          a:
            runs-on: x
            steps:
              - env:
                  T: ${{ github.event.issue.title }}
                run: echo "${{ github.event.issue.title }} $T"
        """,
        rules={"GHA-INJ-001"},
    )
    assert 'run: echo "${T} $T"' in res.fixed
    assert res.fixed.count("github.event.issue.title") == 1


def test_injection_fix_single_line_run_requotes_when_needed(load_wf):
    res = fix(
        load_wf,
        """
        on: issues
        permissions: {}
        jobs:
          a:
            runs-on: x
            steps:
              - run: 'echo "x: ${{ github.event.issue.title }}"'
        """,
        rules={"GHA-INJ-001"},
    )
    assert res.error is None
    doc = load(res.fixed)
    assert doc["jobs"]["a"]["steps"][0]["run"] == 'echo "x: ${ISSUE_TITLE}"'


def test_injection_fix_windows_runner_uses_pwsh(load_wf):
    res = fix(
        load_wf,
        """
        on: issues
        permissions: {}
        jobs:
          a:
            runs-on: windows-latest
            steps:
              - run: Write-Host "${{ github.event.issue.title }}"
        """,
        rules={"GHA-INJ-001"},
    )
    assert 'Write-Host "$env:ISSUE_TITLE"' in res.fixed


@pytest.mark.parametrize(
    "shell_line,why",
    [("shell: python", "not rewritten"), ("shell: cmd", "not rewritten")],
)
def test_injection_fix_skips_unknown_shells(load_wf, shell_line, why):
    res = fix(
        load_wf,
        f"""
        on: issues
        permissions: {{}}
        jobs:
          a:
            runs-on: x
            steps:
              - {shell_line}
                run: print("${{{{ github.event.issue.title }}}}")
        """,
        rules={"GHA-INJ-001"},
    )
    assert not res.changed
    assert why in res.skipped[0][2]


def test_injection_fix_skips_folded_scalars(load_wf):
    res = fix(
        load_wf,
        """
        on: issues
        permissions: {}
        jobs:
          a:
            runs-on: x
            steps:
              - run: >
                  echo "${{ github.event.issue.title }}"
        """,
        rules={"GHA-INJ-001"},
    )
    assert not res.changed and "folded" in res.skipped[0][2]


def test_injection_fix_respects_suppression(load_wf):
    res = fix(
        load_wf,
        """
        on: issues
        permissions: {}
        jobs:
          a:
            runs-on: x
            steps:
              - run: echo "${{ github.event.issue.title }}"  # gha-harden: ignore GHA-INJ-001 sanitized upstream
        """,
        rules={"GHA-INJ-001"},
    )
    assert not res.changed


# ---------------------------------------------------------------------------
# Permissions and credentials
# ---------------------------------------------------------------------------


def test_permissions_inserted_above_jobs_and_its_comment(load_wf):
    res = fix(
        load_wf,
        """
        name: x
        on: push

        # The jobs
        jobs:
          a:
            runs-on: x
            steps: []
        """,
        rules={"GHA-PERM-001"},
    )
    assert "on: push\n\npermissions:\n  contents: read\n\n# The jobs\njobs:" in res.fixed
    assert "GHA-PERM-001" not in rule_ids(res.fixed)


def test_persist_credentials_added(load_wf):
    res = fix(
        load_wf,
        """
        on: push
        permissions: {}
        jobs:
          a:
            runs-on: x
            steps:
              - uses: actions/checkout@v4
              - uses: actions/checkout@v4
                with:
                  fetch-depth: 0

              - run: make
        """,
        rules={"GHA-CRED-001"},
    )
    expected = dedent(
        """
        on: push
        permissions: {}
        jobs:
          a:
            runs-on: x
            steps:
              - uses: actions/checkout@v4
                with:
                  persist-credentials: false
              - uses: actions/checkout@v4
                with:
                  fetch-depth: 0
                  persist-credentials: false

              - run: make
        """
    )
    assert res.fixed == expected


def test_everything_together_and_idempotent(load_wf):
    res = fix(
        load_wf, INJ_WF.replace("permissions: {}\n", "").replace("0123456789abcdef0123456789abcdef01234567", "v7")
    )
    assert res.error is None
    second = fix(load_wf, res.fixed)
    assert not second.changed


def test_crlf_and_trailing_newline_preserved(load_wf):
    text = "on: push\r\njobs:\r\n  a:\r\n    runs-on: x\r\n    steps:\r\n      - uses: actions/checkout@v4\r\n"
    wf = build_workflow("x.yml", text, load(text))
    res = fix_workflow(wf, Config(), Resolver(pins=PINS, offline=True))
    assert "\r\n" in res.fixed and "\n" not in res.fixed.replace("\r\n", "")
    assert res.fixed.endswith("\r\n")


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def test_apply_edits_replace_then_insert_at_same_line():
    text = "a\nb\nc\n"
    edits = [Edit(1, 2, ["B"], "R", "", seq=1), Edit(1, 1, ["inserted"], "R", "", seq=2)]
    assert apply_edits(text, edits) == "a\ninserted\nB\nc\n"


def test_apply_edits_drops_overlapping_replacements():
    edits = [Edit(0, 2, ["X"], "R", "", seq=1), Edit(1, 3, ["Y"], "R", "", seq=2)]
    assert apply_edits("a\nb\nc\n", edits) == "X\nc\n"


@pytest.mark.parametrize(
    "value,expected",
    [
        ("${{ github.head_ref }}", "${{ github.head_ref }}"),
        ("a: b", '"a: b"'),
        ("true", '"true"'),
        ("x # y", '"x # y"'),
        ("'quoted'", "\"'quoted'\""),
    ],
)
def test_yaml_scalar(value, expected):
    assert yaml_scalar(value) == expected
    assert load(f"k: {yaml_scalar(value)}")["k"] == value
