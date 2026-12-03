"""Helpers shared by rule modules."""

from __future__ import annotations

from ..model import Workflow
from ..yamlsrc import YStr


def line_of_text(wf: Workflow, scalar: YStr, needle: str) -> int:
    """One-based line inside ``scalar``'s source where ``needle`` first appears."""
    lines = wf.lines
    first, last = scalar.span.line, min(scalar.span.end_line, len(lines) - 1)
    probe = needle.split("\n", 1)[0].strip() or needle
    for i in range(first, last + 1):
        if probe in lines[i]:
            return i + 1
    # Folded or escaped scalars may not contain the text verbatim.
    compact = "".join(probe.split())
    for i in range(first, last + 1):
        if compact and compact in "".join(lines[i].split()):
            return i + 1
    return scalar.span.lineno if scalar.style not in ("|", ">") else scalar.span.lineno + 1


def expr_line(wf: Workflow, scalar: YStr, start: int, text: str) -> int:
    """One-based source line of the substring ``scalar[start:]`` beginning with ``text``.

    Literal block scalars (``|``) map value lines 1:1 to source lines, so the
    position is exact. Other styles fold lines, so fall back to searching for
    the n-th occurrence of the text.
    """
    if scalar.style == "|":
        return scalar.span.lineno + 1 + scalar.count("\n", 0, start)
    occurrence = scalar.count(text, 0, start)
    lines = wf.lines
    seen = 0
    for i in range(scalar.span.line, min(scalar.span.end_line, len(lines) - 1) + 1):
        seen += lines[i].count(text)
        if seen > occurrence:
            return i + 1
    return line_of_text(wf, scalar, text)


def is_truthy(value) -> bool:
    return isinstance(value, str) and value.strip().lower() in ("true", "yes", "on", "1")


def is_falsy(value) -> bool:
    return isinstance(value, str) and value.strip().lower() in ("false", "no", "off", "0")


def iter_scalars(value, path: str = ""):
    """Yield ``(path, YStr)`` for every scalar under ``value``."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from iter_scalars(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from iter_scalars(v, f"{path}[{i}]")
    elif isinstance(value, YStr):
        yield path, value
