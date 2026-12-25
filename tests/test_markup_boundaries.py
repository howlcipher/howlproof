"""Nearby escape calls cannot sanitize a different HTML construction statement."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from howlproof.cli import main
from howlproof.evaluators.markup import _unescaped_sinks

CONFIG = SimpleNamespace(sink_functions=["setHTML", "innerHTML"], escape_functions=["esc"])

_JS_CALL = 'const row = "<a onclick=\\"pick(\'" + esc(name) + "\')\\">x</a>";\n'
_HOWL_CALL = '(set h (str_join (list "<a onclick=\\"pick(\'" (call esc id) "\')\\">") ""))\n'
_STRONG = 'function esc(s) {\n  return s.split("\'").join("&#39;");\n}\n'
_WEAK = 'function esc(s) {\n  return s.split("&").join("&amp;");\n}\n'
_PY_CALL = 'row = "<a onclick=\\"pick(\'" + esc(name) + "\')\\">x</a>"\n'
_PY_DOCSTRING = 'def esc(s):\n    """Turns \' into "&#39;"."""\n    # "&#39;"\n    return s\n\n'
_PY_CONSTANT = 'MAP = {\n    "\'": "&#39;",\n}\n\ndef esc(s):\n    return s.translate(MAP)\n\n'


def _evaluate(
    tmp_path: Path,
    capsys: Any,
    files: dict[str, str],
    *,
    functions: str = "[esc]",
    sources: str = "['view*', 'lib*']",
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    root = tmp_path / "artifact"
    root.mkdir()
    (root / "howlproof.yaml").write_text(
        "schema_version: 1\nartifact: m\nprofiles: [markup.escaping]\n"
        f"markup:\n  sources: {sources}\n  escape_functions: {functions}\n"
        "  sink_functions: [innerHTML]\n",
        encoding="utf-8",
    )
    for name, content in files.items():
        (root / name).write_text(content, encoding="utf-8")
    main(["evaluate", str(root), "--evidence-root", str(tmp_path / "proof"), "--json"])
    result = json.loads(capsys.readouterr().out)
    [check] = [row for row in result["checks"] if row["check_id"] == "markup.escaping"]
    return check, result["findings"]


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("view.js", 'function esc(s) {\n  // "&#39;"\n  return s;\n}\n' + _JS_CALL),
        ("view.js", 'function esc(s) {\n  /* "&#39;"\n  "&apos;" */\n  return s;\n}\n' + _JS_CALL),
        ("view.js", 'function esc(s) {\n  return s.replace(/"&#39;"/g, "");\n}\n' + _JS_CALL),
        ("view.js", _WEAK + 'function cell(s) {\n  return "&#39;";\n}\n' + _JS_CALL),
        (
            "view.js",
            'function esc(s) { return s; } function cell(s) { return "&#39;"; }\n' + _JS_CALL,
        ),
        ("view.js", 'const esc = (s) => s; const q = "&#39;";\n' + _JS_CALL),
        ("view.js", '// function esc(s) { "&#39;" }\n' + _WEAK + _JS_CALL),
        ("view.js", 'const s = "&#39;";\n' + _WEAK.replace("return s", "return s ") + _JS_CALL),
        (
            "view.howl",
            "(export\n  (defun esc (s)\n    (do\n"
            '      ; removed: (set out (str_join (str_split out "\'") "&#39;"))\n'
            '      (return (str_join (str_split s "&") "&amp;"))))\n)\n' + _HOWL_CALL,
        ),
        (
            "view.howl",
            '(defun esc (s)\n  (return s))\n(defun cell (s)\n  (return "&#39;"))\n' + _HOWL_CALL,
        ),
        ("view.py", _PY_DOCSTRING + _PY_CALL),
        (
            "view.js",
            'function esc(s)\n{\n  return s;\n}\nfunction cell(s)\n{\n  return "&#39;";\n}\n'
            + _JS_CALL,
        ),
        (
            "view.js",
            "function esc(s) {\n  if (test(s)) /'&#39;'/.test(s);\n  return s;\n}\n" + _JS_CALL,
        ),
        (
            "view.js",
            "function esc(s) {\n  if (s) s = 1; else /'&#39;'/.test(s);\n  return s;\n}\n"
            + _JS_CALL,
        ),
        (
            "view.js",
            "function esc(s) {\n  for (;;) {\n    break\n /'&#39;'/.test(s);\n  }\n  return s;\n}\n"
            + _JS_CALL,
        ),
        (
            "view.py",
            'MAP = {}; OTHER = "&#39;"\n\ndef esc(s):\n    return s.translate(MAP)\n\n' + _PY_CALL,
        ),
        (
            "view.py",
            'MAP = {\n    "a": "b"}; OTHER = "&#39;"\n\n'
            "def esc(s):\n    return s.translate(MAP)\n\n" + _PY_CALL,
        ),
        (
            "view.js",
            "function esc(s) {\n  return s;\n} function cell(s) {\n"
            '  return "&#39;";\n}\n' + _JS_CALL,
        ),
        (
            "view.js",
            'function esc(s)\n{ return s; } function cell(s) { return "&#39;"; }\n' + _JS_CALL,
        ),
        (
            "view.js",
            "function esc(s) {\n  return s; } function cell(s) {\n"
            '    return "&#39;";\n  }\n' + _JS_CALL,
        ),
        (
            "view.js",
            'const esc = (s) => {\n  return s; }; const q = "&#39;";\n' + _JS_CALL,
        ),
        ("view.howl", '(defun esc (s)\n  (return s)) (define q "&#39;")\n' + _HOWL_CALL),
    ],
    ids=[
        "line-comment",
        "block-comment",
        "regex",
        "next-function",
        "same-line",
        "same-line-const",
        "commented-definition",
        "parameter-is-not-a-constant",
        "lisp-comment",
        "lisp-next-defun",
        "python",
        "next-function-with-its-brace-below",
        "regex-after-condition",
        "regex-after-else",
        "regex-after-break",
        "python-statement-after-constant",
        "python-statement-after-constant-lines",
        "statement-on-the-closing-line",
        "statement-after-body-with-brace-below",
        "statement-after-deeper-closing-brace",
        "statement-after-arrow-body",
        "lisp-form-on-the-closing-line",
    ],
)
def test_text_outside_the_escaper_strings_does_not_escape(tmp_path, capsys, name, source):
    check, findings = _evaluate(tmp_path, capsys, {name: source})

    assert check["status"] == "FAILED"
    assert [row["rule"] for row in findings] == ["markup.escaper_context_mismatch"]


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("view.js", _STRONG + _JS_CALL),
        (
            "view.js",
            'const MAP = {"\'": "&#39;"};\n'
            "function esc(s) {\n  return s.replace(/'/g, (c) => MAP[c]);\n}\n" + _JS_CALL,
        ),
        (
            "view.js",
            "const esc = (s) => s.replace(/'/g, (c) => MAP[c]);\n"
            + _JS_CALL
            + 'const MAP = {\n  "\'": "&#39;",\n};\n',
        ),
        ("view.js", 'const esc = (s) =>\n  s.replace(/[\']/g, "&#39;");\n' + _JS_CALL),
        ("view.js", "function esc(s) {\n  return `${s.replace(/'/g, `&#39;`)}`;\n}\n" + _JS_CALL),
        ("view.py", _PY_CONSTANT + _PY_CALL),
        (
            "view.js",
            'function esc(s) { return s.replace(/>/g, "&gt;").replace(/\'/g, "&#39;"); }\n'
            + _JS_CALL,
        ),
        (
            "view.js",
            "function esc(s)\n{\n  return s.replace(/'/g, '&#039;');\n}\n" + _JS_CALL,
        ),
        (
            "view.js",
            "function esc(s) {\n  return half(s) / 2 + s.replace(/'/g, '&#39;') / 1;\n}\n"
            + _JS_CALL,
        ),
        (
            "view.ts",
            "function esc(\n  s: string,\n): string {\n  return s.replace(/'/g, '&#39;');\n}\n"
            + _JS_CALL,
        ),
        (
            "view.py",
            'def esc(\n    s: str,\n) -> str:\n    return s.replace("\'", "&#39;")\n\n\n'
            + _PY_CALL,
        ),
        (
            "view.ts",
            "function esc(s: string): { html: string } {\n"
            "  return { html: s.replace(/'/g, '&#39;') };\n}\n" + _JS_CALL,
        ),
        (
            "view.ts",
            "function esc<T extends { id: string }>(\n  s: T,\n): string {\n"
            "  return String(s).replace(/'/g, '&#39;');\n}\n" + _JS_CALL,
        ),
    ],
    ids=[
        "plain",
        "constant",
        "constant-after",
        "continued",
        "template",
        "python-constant",
        "regex-of-angle-bracket",
        "brace-below-and-leading-zero",
        "division-after-a-call",
        "typescript-head-over-lines",
        "python-head-over-lines",
        "typescript-object-return-type",
        "typescript-object-constraint",
    ],
)
def test_entities_in_the_escaper_and_its_constants_count(tmp_path, capsys, name, source):
    check, findings = _evaluate(tmp_path, capsys, {name: source})

    assert (check["status"], findings) == ("VERIFIED", [])


@pytest.mark.parametrize("functions", ["[view/esc]", "[esc, view/esc]"])
def test_qualified_escaper_is_looked_up_by_its_last_part(tmp_path, capsys, functions):
    files = {
        "view.howl": _HOWL_CALL.replace("call esc", "call view/esc"),
        "lib.howl": "(defun esc (s)\n  (return s))\n",
    }

    check, findings = _evaluate(tmp_path, capsys, files, functions=functions)

    assert check["status"] == "FAILED"
    [finding] = findings
    assert "esc` does not escape the single quote" in finding["title"]


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"view.js": _JS_CALL, "lib_a.js": _STRONG, "lib_b.js": _WEAK}, "FAILED"),
        ({"view.js": _JS_CALL, "lib_a.js": _STRONG, "lib_b.js": _STRONG}, "VERIFIED"),
        ({"view.js": _STRONG + _JS_CALL, "lib.js": _WEAK}, "VERIFIED"),
        ({"view.js": _WEAK + _JS_CALL, "lib.js": _STRONG}, "FAILED"),
        ({"view.js": _STRONG + _WEAK + _JS_CALL}, "FAILED"),
    ],
    ids=["any-weak", "all-strong", "local-strong", "local-weak", "two-local"],
)
def test_every_applicable_definition_must_escape(tmp_path, capsys, files, expected):
    check, _ = _evaluate(tmp_path, capsys, files)

    assert check["status"] == expected


def test_undeclared_escaper_is_unavailable(tmp_path, capsys):
    check, findings = _evaluate(tmp_path, capsys, {"view.js": _JS_CALL, "other.js": _WEAK})

    assert (check["status"], findings) == ("UNAVAILABLE", [])
    assert "`esc`" in check["reason"]
    assert "view.js:1" in check["reason"]


def test_undeclared_escaper_beside_another_issue_is_named(tmp_path, capsys):
    sink = 'panel.innerHTML = "<b>" + user + "</b>";\n'

    check, findings = _evaluate(tmp_path, capsys, {"view.js": _JS_CALL + sink})

    assert check["status"] == "FAILED"
    assert [row["rule"] for row in findings] == ["markup.sink_without_escaping"]
    assert "`esc`" in check["limitation"]
    assert "view.js:1" in check["limitation"]


def test_unrelated_escape_after_unsafe_sink_does_not_hide_defect():
    source = 'setHTML("<b>" + user + "</b>");\nconst other = esc(otherInput);'
    assert len(_unescaped_sinks("view.js", source, CONFIG)) == 1


def test_unrelated_markup_after_plain_sink_does_not_create_defect():
    source = 'setHTML("static text");\nconst other = "<b>" + user + "</b>";'
    assert _unescaped_sinks("view.js", source, CONFIG) == []


def test_semicolon_inside_literal_does_not_truncate_expression():
    source = 'setHTML("<b>prefix;" + user + "</b>");'
    assert len(_unescaped_sinks("view.js", source, CONFIG)) == 1


def test_escaped_sink_is_clean():
    source = 'setHTML("<b>" + esc(user) + "</b>");'
    assert _unescaped_sinks("view.js", source, CONFIG) == []


def test_assignment_ignores_later_escape_statement():
    source = 'element.innerHTML = "<b>" + user + "</b>";\nconst other = esc(otherInput);'
    assert len(_unescaped_sinks("view.js", source, CONFIG)) == 1


def test_quoted_escaped_quote_does_not_end_literal():
    source = 'setHTML("<b>quoted\\";" + user + "</b>");'
    assert len(_unescaped_sinks("view.js", source, CONFIG)) == 1
