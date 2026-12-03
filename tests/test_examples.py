"""The shipped examples double as regression tests."""

from collections import Counter

from conftest import ROOT
from gha_hardener.engine import Config, parse_file, scan, scan_workflow
from gha_hardener.fixer import fix_workflow
from gha_hardener.model import build_workflow
from gha_hardener.resolver import Resolver
from gha_hardener.yamlsrc import load


def test_hardened_examples_are_clean():
    result = scan([str(ROOT / "examples" / "hardened")])
    assert result.errors == []
    assert len(result.workflows) == 3
    assert result.findings == []


def test_insecure_examples_hit_every_rule_category():
    result = scan([str(ROOT / "examples" / "insecure")])
    assert result.errors == []
    ids = Counter(f.rule.id for f in result.findings)
    for rule_id in (
        "GHA-PIN-001",
        "GHA-PIN-002",
        "GHA-INJ-001",
        "GHA-INJ-002",
        "GHA-INJ-003",
        "GHA-PERM-001",
        "GHA-PERM-002",
        "GHA-PERM-003",
        "GHA-PRT-001",
        "GHA-ART-001",
        "GHA-RUN-001",
        "GHA-RUN-002",
        "GHA-SEC-001",
        "GHA-SEC-002",
        "GHA-SEC-003",
        "GHA-CRED-001",
        "GHA-ENV-001",
    ):
        assert ids[rule_id] >= 1, rule_id
    assert result.counts()["critical"] >= 5


def test_this_repository_scans_clean(monkeypatch):
    monkeypatch.chdir(ROOT)
    config = Config.load(ROOT / ".gha-harden.toml")
    result = scan(["."], config)
    assert {w.path for w in result.workflows} == {"action.yml", ".github/workflows/ci.yml"}
    assert result.active == []


def test_fixing_the_insecure_examples_offline():
    pins = {
        "actions/checkout@v4": "1" * 40,
        "actions/setup-node@main": "2" * 40,
        "actions/github-script@v7": "3" * 40,
        "dawidd6/action-download-artifact@v6": "4" * 40,
        "amondnet/vercel-action@v25": "5" * 40,
        "example-org/shared-workflows@v2": "6" * 40,
    }
    resolver = Resolver(pins=pins, offline=True)
    fixable = {"GHA-PIN-001", "GHA-INJ-001", "GHA-INJ-002", "GHA-INJ-003", "GHA-PERM-001", "GHA-CRED-001"}
    for path in sorted((ROOT / "examples" / "insecure" / ".github" / "workflows").glob("*.yml")):
        wf, _ = parse_file(path)
        res = fix_workflow(wf, Config(), resolver)
        assert res.error is None, (path.name, res.error)
        assert res.skipped == [], (path.name, res.skipped)
        after = scan_workflow(build_workflow(wf.path, res.fixed, load(res.fixed)), Config())
        assert not [f for f in after if f.rule.id in fixable], (path.name, [f.rule.id for f in after])
