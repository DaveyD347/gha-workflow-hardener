import json
import os

import pytest

from conftest import ROOT, write_workflow
from gha_hardener.cli import main

INSECURE = str(ROOT / "examples" / "insecure")
HARDENED = str(ROOT / "examples" / "hardened")

BAD = """
on: issues
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.issue.title }}"
"""


@pytest.fixture(autouse=True)
def _isolated_cwd(tmp_path, monkeypatch):
    # Never pick up the repository's own .gha-harden.toml.
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)


def test_scan_exit_codes(capsys):
    assert main([HARDENED]) == 0
    assert main([INSECURE]) == 1
    assert main([INSECURE, "--fail-on", "none"]) == 0
    capsys.readouterr()


def test_default_command_is_scan_and_text_output(capsys):
    main([INSECURE, "--no-color"])
    out = capsys.readouterr().out
    assert "GHA-PRT-001" in out and "CRITICAL" in out
    assert "have automatic fixes" in out
    assert "\033[" not in out


def test_fail_on_threshold(tmp_path, capsys):
    path = write_workflow(
        tmp_path,
        "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n",
    )
    # only medium + low findings here
    assert main(["scan", str(path), "--fail-on", "high"]) == 0
    assert main(["scan", str(path), "--fail-on", "medium"]) == 1
    capsys.readouterr()


def test_json_output(capsys):
    main([INSECURE, "-f", "json", "--fail-on", "none"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["tool"] == "gha-harden"
    assert doc["summary"]["findings"] == len([f for f in doc["findings"] if not f["suppressed"]])
    assert doc["summary"]["by_severity"]["critical"] >= 5
    first = doc["findings"][0]
    assert {"rule_id", "severity", "file", "line", "job", "step", "message", "autofix"} <= set(first)


def test_sarif_output(capsys, tmp_path):
    sarif = tmp_path / "out.sarif"
    main([INSECURE, "-f", "sarif", "--fail-on", "none", "--sarif-file", str(sarif)])
    doc = json.loads(capsys.readouterr().out)
    assert doc == json.loads(sarif.read_text())
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "gha-harden"
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    for res in run["results"]:
        assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        assert res["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
        assert float(res["properties"]["security-severity"]) > 0


def test_markdown_output(capsys):
    main([INSECURE, "-f", "markdown", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert out.startswith("## GitHub Actions workflow security report")
    assert "| 🟣 Critical |" in out and "<details><summary>How to fix</summary>" in out


def test_output_file(tmp_path, capsys):
    out = tmp_path / "r.md"
    main([INSECURE, "-f", "markdown", "-o", str(out), "--fail-on", "none"])
    assert capsys.readouterr().out == ""
    assert out.read_text().startswith("## GitHub")


def test_github_mode(tmp_path, monkeypatch, capsys):
    outputs, summary = tmp_path / "out", tmp_path / "summary"
    monkeypatch.setenv("GITHUB_OUTPUT", str(outputs))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    main([INSECURE, "--github", "--no-color", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert "::error file=" in out and ",line=" in out and "title=GHA-" in out
    values = dict(line.split("=", 1) for line in outputs.read_text().splitlines())
    assert int(values["findings"]) > 0 and int(values["critical"]) >= 5
    assert "workflow security report" in summary.read_text()


def test_skip_and_only(capsys):
    main([INSECURE, "-f", "json", "--fail-on", "none", "--only", "GHA-PRT-001"])
    ids = {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert ids == {"GHA-PRT-001"}
    main([INSECURE, "-f", "json", "--fail-on", "none", "--skip", "GHA-PIN-001,GHA-CRED-001"])
    ids = {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert "GHA-PIN-001" not in ids and "GHA-CRED-001" not in ids and ids


def test_unknown_rule_is_an_error(capsys):
    assert main([INSECURE, "--skip", "GHA-NOPE-999"]) == 2
    assert "unknown rule" in capsys.readouterr().err


def test_missing_path_and_parse_errors(tmp_path, capsys):
    assert main([str(tmp_path / "nope")]) == 2
    broken = write_workflow(tmp_path, "jobs:\n  a: [\n", "broken.yml")
    assert main([str(broken)]) == 2
    err_out = capsys.readouterr().out
    assert "invalid YAML" in err_out


def test_explicit_non_workflow_file(tmp_path, capsys):
    path = write_workflow(tmp_path, "name: just config\n", "other.yml")
    assert main([str(path)]) == 2
    assert "not a GitHub Actions workflow" in capsys.readouterr().out


def test_rules_and_explain(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "GHA-INJ-001" in out and "17 rules" in out
    assert main(["rules", "-f", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 17
    assert main(["rules", "-f", "markdown"]) == 0
    assert "| [GHA-PRT-001]" in capsys.readouterr().out
    assert main(["explain", "gha-prt-001"]) == 0
    out = capsys.readouterr().out
    assert "pwn request" in out and "References:" in out
    assert main(["explain", "NOPE"]) == 2


def test_fix_diff_then_write(tmp_path, capsys):
    path = write_workflow(tmp_path, BAD)
    original = path.read_text()
    pins = tmp_path / "pins.json"
    pins.write_text(json.dumps({"actions/checkout@v4": "c" * 40}))
    assert main(["fix", str(path), "--pin-file", str(pins), "--offline", "--no-color"]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("--- a/")
    assert "+      - uses: actions/checkout@" + "c" * 40 + " # v4" in captured.out
    assert "Re-run with --write" in captured.err
    assert path.read_text() == original  # dry run

    assert main(["fix", str(path), "--pin-file", str(pins), "--offline", "--check"]) == 1
    capsys.readouterr()
    assert main(["fix", str(path), "--pin-file", str(pins), "--offline", "--write"]) == 0
    capsys.readouterr()
    assert path.read_text() != original
    assert main(["scan", str(path), "--fail-on", "low"]) == 0
    capsys.readouterr()
    assert main(["fix", str(path), "--offline", "--check"]) == 0


def test_fix_no_pin(tmp_path, capsys):
    path = write_workflow(tmp_path, BAD)
    main(["fix", str(path), "--no-pin", "--write"])
    capsys.readouterr()
    text = path.read_text()
    assert "actions/checkout@v4" in text and "ISSUE_TITLE" in text


def test_config_file_is_loaded_from_cwd(tmp_path, capsys):
    path = write_workflow(tmp_path, BAD)
    (tmp_path / ".gha-harden.toml").write_text('skip = ["GHA-INJ-001"]\nfail-on = "critical"\n')
    assert main([str(path), "-f", "json"]) == 0  # INJ-001 was the only critical
    ids = {f["rule_id"] for f in json.loads(capsys.readouterr().out)["findings"]}
    assert "GHA-INJ-001" not in ids
    assert main([str(path), "--no-config", "-f", "json"]) == 1
    capsys.readouterr()


def test_no_color_env(monkeypatch, capsys):
    monkeypatch.setenv("NO_COLOR", "1")
    main([INSECURE, "--fail-on", "none"])
    assert "\033[" not in capsys.readouterr().out


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "gha-harden" in capsys.readouterr().out
    assert os.environ.get("GITHUB_OUTPUT") is None
