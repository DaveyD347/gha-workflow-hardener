"""Rule registry.

A rule is a :class:`~gha_hardener.model.Rule` (metadata) plus a generator
that yields :class:`Hit` objects for one workflow. Each module in this
package registers its rules with :func:`rule` at import time.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from ..model import Job, Rule, Severity, Step, Workflow


@dataclass
class Hit:
    line: int | None
    message: str
    job: Job | None = None
    step: Step | None = None
    severity: Severity | None = None  # None keeps the rule's default
    subject: str | None = None  # e.g. the action reference, used by allowlists


Check = Callable[[Workflow], Iterator[Hit]]
REGISTRY: list[tuple[Rule, Check]] = []


def rule(**meta) -> Callable[[Check], Check]:
    def register(fn: Check) -> Check:
        REGISTRY.append((Rule(**meta), fn))
        return fn

    return register


def all_rules() -> list[Rule]:
    return sorted((r for r, _ in REGISTRY), key=lambda r: r.id)


def get_rule(rule_id: str) -> Rule | None:
    for r, _ in REGISTRY:
        if r.id == rule_id.upper():
            return r
    return None


# Import rule modules so they register themselves.
from . import injection, permissions, pinning, supply_chain, triggers  # noqa: E402,F401
