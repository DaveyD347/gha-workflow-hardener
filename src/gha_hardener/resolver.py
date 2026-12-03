"""Resolve action tags and branches to commit SHAs.

Uses ``git ls-remote`` against the action's public repository, so it needs no
token and is not subject to the REST API rate limit. A JSON pin file
(``{"actions/checkout@v4": "<sha>"}``) can be used instead for offline or
air-gapped runs.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from .model import is_full_sha

_REPO_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$")
_REF_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./+-]*$")


class ResolveError(Exception):
    pass


def repo_of(action: str) -> str:
    """``github/codeql-action/upload-sarif`` -> ``github/codeql-action``."""
    return "/".join(action.split("/")[:2])


class Resolver:
    def __init__(
        self,
        pins: dict[str, str] | None = None,
        offline: bool = False,
        server: str = "https://github.com",
        timeout: float = 30.0,
    ):
        self.pins = {k.lower(): v for k, v in (pins or {}).items()}
        self.offline = offline
        self.server = server.rstrip("/")
        self.timeout = timeout
        self._cache: dict[tuple[str, str], str | None] = {}

    @classmethod
    def from_pin_file(cls, path: str | Path, **kwargs) -> Resolver:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
            raise ResolveError(f'{path}: expected a JSON object of "owner/repo@ref": "sha"')
        bad = [k for k, v in data.items() if not is_full_sha(v)]
        if bad:
            raise ResolveError(f"{path}: not a 40-character SHA for {', '.join(bad)}")
        return cls(pins=data, **kwargs)

    def resolve(self, action: str, ref: str) -> str | None:
        repo = repo_of(action)
        key = (repo.lower(), ref)
        if key in self._cache:
            return self._cache[key]
        sha = self.pins.get(f"{repo.lower()}@{ref.lower()}") or self.pins.get(f"{action.lower()}@{ref.lower()}")
        if sha is None and not self.offline:
            sha = self._ls_remote(repo, ref)
        self._cache[key] = sha
        return sha

    def _ls_remote(self, repo: str, ref: str) -> str | None:
        if not _REPO_RE.match(repo) or not _REF_RE.match(ref):
            return None
        url = f"{self.server}/{repo}"
        cmd = [
            "git",
            "ls-remote",
            "--quiet",
            url,
            f"refs/tags/{ref}",
            f"refs/tags/{ref}^{{}}",
            f"refs/heads/{ref}",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                env={"GIT_TERMINAL_PROMPT": "0", **_passthrough_env()},
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ResolveError(f"git ls-remote {url} failed: {exc}") from None
        if proc.returncode != 0:
            return None
        return pick_sha(proc.stdout, ref)


def pick_sha(ls_remote_output: str, ref: str) -> str | None:
    """Choose the commit a ref points at: peeled tag, then tag, then branch."""
    refs: dict[str, str] = {}
    for line in ls_remote_output.splitlines():
        parts = line.split()
        if len(parts) == 2 and is_full_sha(parts[0]):
            refs[parts[1]] = parts[0]
    for name in (f"refs/tags/{ref}^{{}}", f"refs/tags/{ref}", f"refs/heads/{ref}"):
        if name in refs:
            return refs[name]
    return None


def _passthrough_env() -> dict[str, str]:
    import os

    keep = ("PATH", "HOME", "SYSTEMROOT", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    for k, v in os.environ.items():
        if k.startswith(("GIT_SSL", "SSL_CERT", "REQUESTS_CA", "CURL_CA")):
            env[k] = v
    return env
