"""Supply chain: third-party actions and images that are not pinned immutably."""

from __future__ import annotations

from ..model import Severity, Workflow, is_full_sha
from ..yamlsrc import YStr, get_map, get_str
from . import Hit, rule

GITHUB_OWNED = ("actions/", "github/")


def parse_uses(uses: str) -> tuple[str, str | None]:
    """Split ``owner/repo/path@ref`` into ``("owner/repo/path", "ref")``."""
    if "@" not in uses:
        return uses.strip(), None
    name, ref = uses.strip().rsplit("@", 1)
    return name, ref


def _uses_refs(wf: Workflow):
    for job in wf.jobs:
        if job.uses:
            yield job.uses, job, None, job.line("uses")
        for step in job.steps:
            if step.uses:
                yield step.uses, job, step, step.line("uses")


@rule(
    id="GHA-PIN-001",
    title="Action not pinned to a commit SHA",
    severity=Severity.HIGH,
    category="supply-chain",
    description=(
        "Tags and branches are mutable. Whoever controls the action's repository (or steals its maintainer's "
        "token) can move `v4` to malicious code, and every workflow that references it runs that code with "
        "your secrets and GITHUB_TOKEN. This is how the March 2025 tj-actions/changed-files compromise leaked "
        "CI secrets from thousands of repositories. Only a full 40-character commit SHA is immutable."
    ),
    remediation=(
        "Pin to the full commit SHA of the release you reviewed and keep the tag in a comment so Dependabot "
        "and Renovate can still raise update PRs. `gha-harden fix` does this automatically."
    ),
    fix_example="- uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2",
    autofix=True,
    references=(
        "https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions",
        "https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction-setup-cve-2025-30154",
    ),
)
def unpinned_action(wf: Workflow):
    for uses, job, step, line in _uses_refs(wf):
        text = uses.strip()
        if text.startswith((".", "docker://")):
            continue
        name, ref = parse_uses(text)
        if ref is not None and is_full_sha(ref):
            continue
        owned = name.lower().startswith(GITHUB_OWNED)
        sev = Severity.MEDIUM if owned else Severity.HIGH
        what = "Reusable workflow" if step is None else "Action"
        if ref is None:
            msg = f"{what} `{name}` has no version at all and follows the default branch."
            sev = Severity.HIGH
        elif "." not in ref and ref.lower() in ("main", "master", "dev", "develop", "trunk", "latest", "head"):
            msg = f"{what} `{name}` follows branch `{ref}`, so every push to it runs in your workflow."
            sev = Severity.HIGH
        else:
            owner = "GitHub-owned " if owned else "third-party "
            msg = f"{owner}{what.lower()} `{name}` is referenced by mutable ref `{ref}`."
            msg = msg[0].upper() + msg[1:]
        yield Hit(line, msg, job, step, sev, subject=name.lower())


def _image_ref(image: str) -> tuple[str, bool]:
    image = image.strip()
    image = image.removeprefix("docker://")
    return image, "@sha256:" in image


@rule(
    id="GHA-PIN-002",
    title="Container image not pinned by digest",
    severity=Severity.MEDIUM,
    category="supply-chain",
    description=(
        "Docker tags can be re-pushed. A `docker://` action, job container or service image referenced by tag "
        "runs whatever the registry serves at that moment."
    ),
    remediation="Reference the image by digest, e.g. `alpine:3.20@sha256:<digest>`, and update it deliberately.",
    fix_example="container: node:22-bookworm@sha256:1a2b3c...",
)
def unpinned_image(wf: Workflow):
    for job in wf.jobs:
        for step in job.steps:
            if step.uses and step.uses.strip().startswith("docker://"):
                image, pinned = _image_ref(step.uses)
                if not pinned:
                    yield Hit(step.line("uses"), f"Docker action `{image}` is not pinned by digest.", job, step)
        if wf.kind == "action":
            img = get_str(job.data, "image")
            if img and img.strip().startswith("docker://"):
                image, pinned = _image_ref(img)
                if not pinned:
                    yield Hit(job.line("image"), f"Action image `{image}` is not pinned by digest.", job)
            continue
        container = job.data.get("container")
        images: list[tuple[YStr, str]] = []
        if isinstance(container, YStr):
            images.append((container, "Job container"))
        elif get_str(container, "image"):
            images.append((get_str(container, "image"), "Job container"))
        for name, svc in (get_map(job.data, "services") or {}).items():
            img = svc if isinstance(svc, YStr) else get_str(svc, "image")
            if img:
                images.append((img, f"Service `{name}`"))
        for img, label in images:
            if "${{" in img:
                continue
            image, pinned = _image_ref(img)
            if not pinned:
                yield Hit(img.span.lineno, f"{label} image `{image}` is not pinned by digest.", job, None, Severity.LOW)
