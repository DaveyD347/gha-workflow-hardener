import pytest

from gha_hardener.yamlsrc import YamlError, YList, YMap, YStr, load


def test_scalars_are_strings_with_positions():
    doc = load("on: push\ncount: 3\nflag: true\n")
    assert isinstance(doc, YMap)
    assert doc["on"] == "push"  # not True, unlike yaml.safe_load
    assert doc["count"] == "3" and doc["flag"] == "true"
    assert isinstance(doc["count"], YStr)
    assert doc["count"].span.lineno == 2
    assert doc.line_of("flag") == 3


def test_block_scalar_style_and_span():
    doc = load("run: |\n  echo one\n  echo two\nnext: x\n")
    run = doc["run"]
    assert run.style == "|"
    assert run == "echo one\necho two\n"
    assert run.span.line == 0
    assert run.span.end_line == 3  # PyYAML ends block scalars at the next token


def test_quoted_styles_and_columns():
    doc = load("a: 'single'\nb: \"double\"\nc: plain\n")
    assert doc["a"].style == "'" and doc["b"].style == '"' and doc["c"].style is None
    assert doc["a"].span.col == 3
    assert doc["a"].span.end_col == len("a: 'single'")


def test_sequences_and_nested_maps():
    doc = load("steps:\n  - uses: a/b@v1\n  - run: echo\n")
    steps = doc["steps"]
    assert isinstance(steps, YList)
    assert steps[1]["run"] == "echo"
    assert steps[0].line_of("uses") == 2


def test_aliases_and_merge_keys():
    doc = load("base: &b\n  x: '1'\n  y: '2'\nderived:\n  <<: *b\n  y: '3'\n")
    assert doc["derived"]["x"] == "1"
    assert doc["derived"]["y"] == "3"


def test_empty_document_is_none():
    assert load("") is None
    assert load("# only a comment\n") is None


def test_invalid_yaml_reports_line():
    with pytest.raises(YamlError) as exc:
        load("jobs:\n  build:\n    steps: [\n")
    assert exc.value.line is not None
    assert "invalid YAML" in exc.value.message


def test_multiple_documents_are_rejected():
    with pytest.raises(YamlError):
        load("a: 1\n---\nb: 2\n")
