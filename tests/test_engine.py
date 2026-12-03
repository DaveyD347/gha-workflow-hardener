"""Discovery, configuration and suppressions."""

from pathlib import Path

import pytest

from conftest import write_workflow
from gha_hardener.engine import Config, discover, scan
from gha_hardener.model import Severity

BAD = """
on: issues
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
"""


def _tree(tmp_path: Path) -> Path:
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    write_workflow(tmp_path / ".github" / "workflows", BAD, "a.yml")
    write_workflow(tmp_path / ".github" / "workflows", BAD, "b.yaml")
    (tmp_path / "actions" / "setup").mkdir(parents=True)
    write_workflow(tmp_path / "actions" / "setup", "name: x\nruns:\n  using: composite\n  steps: []\n", "action.yml")
    write_workflow(tmp_path, "key: value\n", "docker-compose.yml")
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    write_workflow(tmp_path / "node_modules" / "pkg", "name: x\nruns:\n  using: node20\n", "action.yml")
    return tmp_path


def test_discover_repository(tmp_path):
    root = _tree(tmp_path)
    files, errors = discover([str(root)])
    names = sorted(p.relative_to(root).as_posix() for p in files)
    assert names == [".github/workflows/a.yml", ".github/workflows/b.yaml", "actions/setup/action.yml"]
    assert errors == []


def test_discover_loose_folder_falls_back_to_all_yaml(tmp_path):
    write_workflow(tmp_path, BAD, "x.yml")
    write_workflow(tmp_path, "not: a workflow\n", "y.yml")
    result = scan([str(tmp_path)])
    assert len(result.workflows) == 1 and result.errors == []


def test_exclude(tmp_path):
    root = _tree(tmp_path)
    files, _ = discover([str(root)], exclude=["actions"])
    assert all("actions/setup" not in p.as_posix() for p in files)
    files, _ = discover([str(root)], exclude=[".github/workflows/b.yaml"])
    assert len(files) == 2


def test_duplicate_paths_scanned_once(tmp_path):
    root = _tree(tmp_path)
    files, _ = discover([str(root), str(root / ".github" / "workflows" / "a.yml")])
    assert len(files) == 3


@pytest.mark.parametrize(
    "comment,suppressed",
    [
        ("  # gha-harden: ignore GHA-INJ-001 title is validated upstream", True),
        ("  # gha-harden:ignore", True),
        ("  # gha-harden: ignore GHA-PIN-001", False),
        ("  # GHA-HARDEN: IGNORE gha-inj-001, GHA-PIN-001", True),
    ],
)
def test_inline_suppression(tmp_path, comment, suppressed):
    text = BAD.rstrip("\n") + comment + "\n"
    write_workflow(tmp_path, text)
    result = scan([str(tmp_path)])
    inj = [f for f in result.findings if f.rule.id == "GHA-INJ-001"]
    assert inj[0].suppressed is suppressed
    if suppressed and "validated" in comment:
        assert inj[0].suppression_reason == "title is validated upstream"


def test_suppression_on_line_above(tmp_path):
    text = BAD.replace(
        '      - run: echo "${{', '      # gha-harden: ignore GHA-INJ-001 reviewed\n      - run: echo "${{'
    )
    write_workflow(tmp_path, text)
    result = scan([str(tmp_path)])
    assert all(f.suppressed for f in result.findings if f.rule.id == "GHA-INJ-001")
    assert result.suppressed


def test_config_file(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text(
        'fail-on = "medium"\nskip = ["gha-perm-001"]\nexclude = ["vendor"]\n'
        '[severity]\n"GHA-INJ-001" = "low"\n[pinning]\nallow = ["Actions/*"]\n'
    )
    c = Config.load(cfg)
    assert c.fail_on == Severity.MEDIUM and c.skip == {"GHA-PERM-001"}
    assert c.severity["GHA-INJ-001"] == Severity.LOW and c.allow_unpinned == ["actions/*"]
    write_workflow(tmp_path, BAD)
    result = scan([str(tmp_path / "wf.yml")], c)
    assert [f.severity for f in result.findings if f.rule.id == "GHA-INJ-001"] == [Severity.LOW]
    assert not [f for f in result.findings if f.rule.id == "GHA-PERM-001"]


def test_config_rejects_unknown_rules_and_severities(tmp_path):
    cfg = tmp_path / "c.toml"
    cfg.write_text('skip = ["GHA-XXX-001"]\n')
    with pytest.raises(ValueError):
        Config.load(cfg)
    cfg.write_text('[severity]\n"GHA-INJ-001" = "huge"\n')
    with pytest.raises(ValueError):
        Config.load(cfg)


def test_bom_and_empty_files(tmp_path):
    (tmp_path / "bom.yml").write_bytes("\ufeff".encode() + BAD.lstrip().encode())
    (tmp_path / "empty.yml").write_text("")
    result = scan([str(tmp_path)])
    assert len(result.workflows) == 1 and not result.errors
