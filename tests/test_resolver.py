import json
import subprocess

import pytest

from gha_hardener.resolver import ResolveError, Resolver, pick_sha, repo_of

A, B, C = "a" * 40, "b" * 40, "c" * 40


def test_pick_sha_prefers_peeled_tag_then_tag_then_branch():
    out = f"{A}\trefs/tags/v4\n{B}\trefs/tags/v4^{{}}\n{C}\trefs/heads/v4\n"
    assert pick_sha(out, "v4") == B
    assert pick_sha(f"{A}\trefs/tags/v4\n{C}\trefs/heads/v4\n", "v4") == A
    assert pick_sha(f"{C}\trefs/heads/main\n", "main") == C
    assert pick_sha("", "v1") is None
    assert pick_sha(f"{A}\trefs/tags/v4.1\n", "v4") is None


def test_repo_of_strips_subpaths():
    assert repo_of("github/codeql-action/upload-sarif") == "github/codeql-action"
    assert repo_of("actions/checkout") == "actions/checkout"


def test_pins_are_case_insensitive_and_offline_never_runs_git(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("git must not run offline")

    monkeypatch.setattr(subprocess, "run", boom)
    r = Resolver(pins={"Actions/Checkout@v4": A}, offline=True)
    assert r.resolve("actions/checkout", "v4") == A
    assert r.resolve("actions/setup-node", "v4") is None


def test_ls_remote_call_and_cache(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=f"{A}\trefs/tags/v2\n{B}\trefs/tags/v2^{{}}\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    r = Resolver()
    assert r.resolve("org/action/sub", "v2") == B
    assert r.resolve("org/action", "v2") == B
    assert len(calls) == 1
    assert calls[0][:4] == ["git", "ls-remote", "--quiet", "https://github.com/org/action"]
    assert "refs/tags/v2^{}" in calls[0]


@pytest.mark.parametrize("action,ref", [("-oops/x", "v1"), ("a/b", "--upload-pack=evil"), ("a/b c", "v1")])
def test_rejects_unsafe_names_without_running_git(monkeypatch, action, ref):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("ran git")))
    assert Resolver().resolve(action, ref) is None


def test_git_failure_is_reported(monkeypatch):
    def fake_run(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, 1)

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(ResolveError):
        Resolver().resolve("a/b", "v1")


def test_pin_file(tmp_path):
    good = tmp_path / "pins.json"
    good.write_text(json.dumps({"actions/checkout@v4": A}))
    assert Resolver.from_pin_file(good, offline=True).resolve("actions/checkout", "v4") == A
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"actions/checkout@v4": "abc"}))
    with pytest.raises(ResolveError):
        Resolver.from_pin_file(bad)
