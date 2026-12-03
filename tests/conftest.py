from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from gha_hardener.engine import Config, parse_file, scan_workflow

ROOT = Path(__file__).resolve().parent.parent


def write_workflow(tmp_path: Path, text: str, name: str = "wf.yml") -> Path:
    path = tmp_path / name
    path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
    return path


@pytest.fixture
def run_rules(tmp_path):
    """Scan an inline workflow and return its findings (optionally one rule only)."""

    def _run(text: str, rule: str | None = None, config: Config | None = None, name: str = "wf.yml"):
        path = write_workflow(tmp_path, text, name)
        wf, err = parse_file(path, explicit=True)
        assert err is None, err
        findings = scan_workflow(wf, config or Config())
        if rule:
            findings = [f for f in findings if f.rule.id == rule]
        return findings

    return _run


@pytest.fixture
def load_wf(tmp_path):
    def _load(text: str, name: str = "wf.yml"):
        path = write_workflow(tmp_path, text, name)
        wf, err = parse_file(path, explicit=True)
        assert err is None, err
        return wf

    return _load
