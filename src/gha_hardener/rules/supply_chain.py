"""Secrets and credential hygiene, and risky script patterns."""

from __future__ import annotations

import re

from ..expressions import find_expressions
from ..model import Severity, Workflow
from ..yamlsrc import YMap, YStr, get_map
from . import Hit, rule
from ._common import is_falsy, is_truthy, iter_scalars, line_of_text


@rule(
    id="GHA-SEC-001",
    title="Reusable workflow inherits every secret",
    severity=Severity.MEDIUM,
    category="secrets",
    description=(
        "`secrets: inherit` passes every repository, environment and organization secret to the called "
        "workflow, including ones it never uses. If that workflow (or an action it calls) is compromised, "
        "all of them leak."
    ),
    remediation="Pass only the secrets the called workflow declares, by name.",
    fix_example="""\
jobs:
  deploy:
    uses: ./.github/workflows/deploy.yml
    secrets:
      DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}""",
)
def secrets_inherit(wf: Workflow):
    for job in wf.jobs:
        value = job.data.get("secrets")
        if job.uses and isinstance(value, YStr) and value.strip().lower() == "inherit":
            yield Hit(job.line("secrets"), f"Job `{job.id}` passes every secret to `{job.uses.strip()}`.", job)


_TOKEN_PATTERNS = (
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b"), "GitHub fine-grained token"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS access key ID"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    (re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b"), "Stripe live key"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "npm token"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API key"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"), "private key"),
)


@rule(
    id="GHA-SEC-002",
    title="Hardcoded credential in workflow",
    severity=Severity.CRITICAL,
    category="secrets",
    description=(
        "Workflow files are readable by everyone who can read the repository, and stay in git history "
        "forever. A token written into one is already leaked."
    ),
    remediation="Revoke the credential now, store the replacement as an encrypted secret, and use OIDC where the "
    "provider supports it.",
    fix_example="env:\n  NPM_TOKEN: ${{ secrets.NPM_TOKEN }}",
)
def hardcoded_secret(wf: Workflow):
    for _path, value in iter_scalars(wf.doc):
        text = re.sub(r"\$\{\{.*?\}\}", "", str(value), flags=re.DOTALL)
        for pattern, label in _TOKEN_PATTERNS:
            m = pattern.search(text)
            if m:
                shown = m.group(0)[:8] + "…"
                yield Hit(line_of_text(wf, value, m.group(0)), f"Looks like a {label} (`{shown}`).")
                break


@rule(
    id="GHA-SEC-003",
    title="All secrets serialized with toJSON(secrets)",
    severity=Severity.HIGH,
    category="secrets",
    description=(
        "`toJSON(secrets)` puts every secret available to the job into one value. Log masking only works "
        "on exact matches, so any transformation of that blob (base64, a substring, a typo in a jq filter) "
        "prints secrets in clear text."
    ),
    remediation="Reference each secret by name where it is needed.",
    fix_example="env:\n  API_KEY: ${{ secrets.API_KEY }}",
)
def tojson_secrets(wf: Workflow):
    for _path, value in iter_scalars(wf.doc):
        for expr in find_expressions(value):
            if re.search(r"tojson\s*\(\s*secrets\s*\)", expr.inner, re.IGNORECASE):
                yield Hit(line_of_text(wf, value, expr.text), f"`{expr.text}` exposes every secret at once.")


@rule(
    id="GHA-CRED-001",
    title="actions/checkout persists the token to disk",
    severity=Severity.LOW,
    category="credentials",
    description=(
        "By default `actions/checkout` writes the GITHUB_TOKEN into `.git/config` so later git commands can "
        "push. Every later step, and anything that uploads the workspace as an artifact, can read it "
        '("ArtiPACKED"). Most jobs never push.'
    ),
    remediation="Set `persist-credentials: false` unless a later step in the job runs `git push`. "
    "`gha-harden fix` adds it when no step in the job pushes.",
    fix_example="""\
- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
  with:
    persist-credentials: false""",
    autofix=True,
    references=("https://unit42.paloaltonetworks.com/github-repo-artifacts-leak-tokens/",),
)
def persisted_credentials(wf: Workflow):
    for step in wf.all_steps():
        if step.action_name() != "actions/checkout":
            continue
        if is_falsy(step.with_.get("persist-credentials")):
            continue
        if job_pushes(step):
            continue  # the job needs the credentials
        yield Hit(
            step.line("uses"), "Checkout leaves the GITHUB_TOKEN in `.git/config` for later steps.", step.job, step
        )


_PUSH_RE = re.compile(
    r"\bgit\s+(?:-\S+\s+)*push\b|git-auto-commit-action|create-pull-request|\bgh\s+(?:pr\s+create|release)"
)


def job_pushes(step) -> bool:
    """Whether a step after ``step`` in the same job pushes with git credentials."""
    for later in step.job.steps[step.index + 1 :]:
        if later.run and _PUSH_RE.search(later.run):
            return True
        if later.uses and _PUSH_RE.search(later.uses):
            return True
    return False


def _env_blocks(wf: Workflow):
    yield get_map(wf.doc, "env"), None, None
    for job in wf.jobs:
        yield get_map(job.data, "env"), job, None
        for step in job.steps:
            yield get_map(step.data, "env"), job, step


@rule(
    id="GHA-ENV-001",
    title="Insecure workflow commands re-enabled",
    severity=Severity.HIGH,
    category="injection",
    description=(
        "`ACTIONS_ALLOW_UNSECURE_COMMANDS` re-enables the deprecated `::set-env` and `::add-path` commands. "
        "Any process that can print to the log (including a test printing a PR title) can then set "
        "environment variables such as `LD_PRELOAD` or `NODE_OPTIONS` for later steps (CVE-2020-15228)."
    ),
    remediation="Remove the variable and write to `$GITHUB_ENV` / `$GITHUB_PATH` instead.",
    fix_example='echo "MY_VAR=value" >> "$GITHUB_ENV"',
    references=("https://github.com/advisories/GHSA-mfwh-5m23-j46w",),
)
def unsecure_commands(wf: Workflow):
    for env, job, step in _env_blocks(wf):
        if isinstance(env, YMap) and is_truthy(env.get("ACTIONS_ALLOW_UNSECURE_COMMANDS")):
            yield Hit(
                env.line_of("ACTIONS_ALLOW_UNSECURE_COMMANDS"),
                "`ACTIONS_ALLOW_UNSECURE_COMMANDS` is enabled.",
                job,
                step,
            )


_PIPE_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k)?sh\b|"
    r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*iex\b",
    re.IGNORECASE,
)


@rule(
    id="GHA-RUN-002",
    title="Remote script piped straight into a shell",
    severity=Severity.LOW,
    category="supply-chain",
    description=(
        "`curl … | sh` runs whatever the server returns at that moment, with the job's token and secrets in "
        "the environment, and leaves no record of what ran. It bypasses every pinning control."
    ),
    remediation="Download to a file, verify a pinned checksum or signature, then run it, or use a pinned action.",
    fix_example="""\
curl -fsSLo install.sh https://example.com/install.sh
echo "<sha256>  install.sh" | sha256sum -c -
sh install.sh""",
)
def curl_pipe_shell(wf: Workflow):
    for step in wf.all_steps():
        if not step.run:
            continue
        m = _PIPE_SHELL_RE.search(step.run)
        if m:
            yield Hit(
                line_of_text(wf, step.run, m.group(0)), "Downloads a script and pipes it into a shell.", step.job, step
            )
