"""YAML loading that keeps source positions.

Rules need line numbers and the autofixer needs exact character spans, so
instead of ``yaml.safe_load`` we use PyYAML's composer and convert the node
graph into small ``dict``/``list``/``str`` subclasses that remember where each
value came from.

Every scalar becomes a :class:`YStr` (never a bool or int). That sidesteps the
YAML 1.1 trap where the workflow key ``on`` is loaded as ``True``, and keeps
rule code simple: compare against lowercase strings.
"""

from __future__ import annotations

from dataclasses import dataclass

import yaml


@dataclass(frozen=True)
class Span:
    """Zero-based start/end positions, as PyYAML marks report them."""

    line: int
    col: int
    end_line: int
    end_col: int

    @property
    def lineno(self) -> int:
        """One-based line number for reports."""
        return self.line + 1


def _span(node: yaml.Node) -> Span:
    return Span(node.start_mark.line, node.start_mark.column, node.end_mark.line, node.end_mark.column)


class YStr(str):
    span: Span
    style: str | None  # None (plain), "'", '"', "|" or ">"

    def __new__(cls, value: str, span: Span, style: str | None = None):
        obj = super().__new__(cls, value)
        obj.span = span
        obj.style = style
        return obj


class YMap(dict):
    """A mapping that also records the span of every key."""

    span: Span
    key_spans: dict[str, Span]

    def key_span(self, key: str) -> Span:
        return self.key_spans.get(key, self.span)

    def line_of(self, key: str) -> int:
        """One-based line of ``key`` (or of the mapping when absent)."""
        return self.key_span(key).lineno


class YList(list):
    span: Span


def _convert(node: yaml.Node, memo: dict[int, object]):
    if id(node) in memo:  # aliases share nodes; keep the shared value
        return memo[id(node)]
    if isinstance(node, yaml.ScalarNode):
        value = YStr(node.value, _span(node), node.style)
    elif isinstance(node, yaml.SequenceNode):
        value = YList()
        value.span = _span(node)
        memo[id(node)] = value
        value.extend(_convert(child, memo) for child in node.value)
    elif isinstance(node, yaml.MappingNode):
        value = YMap()
        value.span = _span(node)
        value.key_spans = {}
        memo[id(node)] = value
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                merged = _convert(value_node, memo)
                for part in merged if isinstance(merged, list) else [merged]:
                    if isinstance(part, YMap):
                        for k, v in part.items():
                            value.setdefault(k, v)
                            value.key_spans.setdefault(k, part.key_spans.get(k, part.span))
                continue
            key = str(key_node.value) if isinstance(key_node, yaml.ScalarNode) else repr(key_node.value)
            value[key] = _convert(value_node, memo)
            value.key_spans[key] = _span(key_node)
    else:  # pragma: no cover - PyYAML only produces the three node kinds
        raise TypeError(f"unexpected node {node!r}")
    memo[id(node)] = value
    return value


class YamlError(Exception):
    def __init__(self, message: str, line: int | None = None):
        super().__init__(message)
        self.message = message
        self.line = line


def load(text: str):
    """Parse one YAML document into positioned values (``None`` when empty)."""
    try:
        node = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark or exc.context_mark
        line = mark.line + 1 if mark else None
        problem = exc.problem or exc.context or str(exc)
        raise YamlError(f"invalid YAML: {problem}", line) from None
    except yaml.YAMLError as exc:
        raise YamlError(f"invalid YAML: {exc}") from None
    if node is None:
        return None
    return _convert(node, {})


def get_map(value, key: str) -> YMap | None:
    if isinstance(value, dict):
        found = value.get(key)
        if isinstance(found, dict):
            return found
    return None


def get_str(value, key: str) -> YStr | None:
    if isinstance(value, dict):
        found = value.get(key)
        if isinstance(found, str):
            return found
    return None
