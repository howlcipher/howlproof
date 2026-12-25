"""Nearby escape calls cannot sanitize a different HTML construction statement."""

import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from howlproof.cli import main
from howlproof.evaluators.markup import _definitions, _lex, _unescaped_sinks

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


#: What a handler shows about the escaper: whether it was read as handling the quote.
_ENTITY = "writes the single quote as an HTML entity"
_MISSING = "does not escape the single quote"


def _assert_quote(check: dict[str, Any], findings: list[dict[str, Any]], reading: str) -> None:
    """One finding, whose title says how the escaper was read."""
    assert check["status"] == "FAILED"
    assert [row["rule"] for row in findings] == ["markup.escaper_context_mismatch"]
    assert reading in findings[0]["title"]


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

    _assert_quote(check, findings, _MISSING)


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

    _assert_quote(check, findings, _ENTITY)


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
        ({"view.js": _JS_CALL, "lib_a.js": _STRONG, "lib_b.js": _WEAK}, _MISSING),
        ({"view.js": _JS_CALL, "lib_a.js": _STRONG, "lib_b.js": _STRONG}, _ENTITY),
        ({"view.js": _STRONG + _JS_CALL, "lib.js": _WEAK}, _ENTITY),
        ({"view.js": _WEAK + _JS_CALL, "lib.js": _STRONG}, _MISSING),
        ({"view.js": _STRONG + _WEAK + _JS_CALL}, _MISSING),
    ],
    ids=["any-weak", "all-strong", "local-strong", "local-weak", "two-local"],
)
def test_every_applicable_definition_must_escape(tmp_path, capsys, files, expected):
    check, findings = _evaluate(tmp_path, capsys, files)

    _assert_quote(check, findings, expected)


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


_USE = "const h = `<a onclick=\"pick('${esc(name)}')\">x</a>`;\n"
_SQ = '"\'":"&#39;"'
_LOOKUP = "function esc(s){return s.replace(/'/g,m=>entityMap[m])}\n"
_HELPED = 'const esc = v => escapeHtml(v ?? "");\n'
_HELPER = "function escapeHtml(s){return s.replace(/'/g,'&#39;')}\n"
_HANDLEBARS = (
    'const escape = {"\'": "&#x27;"};\nconst badChars = /[&<>"\'`=]/g;\n'
    "function escapeChar(chr){return escape[chr];}\n"
    "function esc(s){return s.replace(badChars, escapeChar)}\n"
)
_NARROW = "const M={" + _SQ + '};function esc(s){return s.replace(/[&<>"]/g,c=>M[c])}\n'
_WIDE = _NARROW.replace('[&<>"]', "[&<>\"']")
_PY_HELPED = (
    "def esc(s):\n    return _quote(s)\n\ndef _quote(s):\n    return s.replace(\"'\", '&#39;')\n"
)
_HOWL_HELPED = '(defun esc (s) (quote_it s))\n(defun quote_it (s) (str_replace s "\'" "&#39;"))\n'


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("view.js", "var entityMap={" + _SQ + "}; " + _LOOKUP + _USE),
        ("view.js", "let entityMap={" + _SQ + "}; " + _LOOKUP + _USE),
        ("view.js", _HELPED + _HELPER + _USE),
        ("view.js", _HANDLEBARS + _USE),
        (
            "view.js",
            _HELPED
            + "const escapeHtml = s => deep(s);\n"
            + _HELPER.replace("escapeHtml", "deep")
            + _USE,
        ),
        (
            "view.js",
            "function a(s){return b(s)}\nfunction b(s){return s ? a(s) : c(s)}\n"
            "function c(s){return s.replace(/'/g,'&#39;')}\nconst esc = v => a(v);\n" + _USE,
        ),
        ("view.py", _PY_HELPED + _PY_CALL),
        ("view.howl", _HOWL_HELPED + _HOWL_CALL),
        (
            "view.js",
            "const t={" + _SQ + "};function esc(e){return e.replace(/'/g,r=>t[r])}"
            "function b(){const t=1;return t}\n" + _USE,
        ),
        (
            "view.js",
            "const t=1;\nfunction wrap(){\n  const t={" + _SQ + "};\n"
            "  function esc(e){return e.replace(/'/g,r=>t[r])}\n}\n" + _USE,
        ),
        (
            "view.ts",
            "export const esc = <T,>(s: T): string => String(s).replace(/'/g, '&#39;');\n" + _USE,
        ),
        (
            "view.ts",
            "export const esc = <T, U extends string>(a: T, b: U): string => "
            "String(a).replace(/'/g, '&#39;');\n" + _USE,
        ),
        ("view.js", _WIDE + _USE),
        (
            "view.js",
            "const M={" + _SQ + "};const re=/['<]/g;\n"
            "function esc(s){return s.replaceAll(re,c=>M[c])}\n" + _USE,
        ),
        (
            "view.js",
            "const M={" + _SQ + "};\n"
            "function esc(s){return [...s.replace(/x/g, '')].map(c=>M[c] ?? c).join('')}\n" + _USE,
        ),
        (
            "view.js",
            "const APOS = '&#39;';\n"
            'function esc(s){return s.replace(/[&<>"]/g, amp).split("\'").join(APOS)}\n' + _USE,
        ),
        (
            "view.js",
            "const M={" + _SQ + "};\n"
            "function esc(s){return s.replace(/(?<n>')/g,c=>M[c])}\n" + _USE,
        ),
    ],
    ids=[
        "var-map",
        "let-map",
        "helper",
        "handlebars",
        "helper-of-helper",
        "cyclic-helpers",
        "python-helper",
        "lisp-helper",
        "unrelated-local-of-the-same-name",
        "inner-block-wins",
        "generic-arrow",
        "generic-arrow-two-parameters",
        "map-the-pattern-reaches",
        "map-reached-by-a-named-pattern",
        "map-used-without-a-pattern",
        "string-constant-beside-a-narrow-pattern",
        "pattern-python-cannot-compile",
    ],
)
def test_what_the_escaper_reaches_counts(tmp_path, capsys, name, source):
    check, findings = _evaluate(tmp_path, capsys, {name: source})

    _assert_quote(check, findings, _ENTITY)


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("view.js", 'var entityMap={"a":"b"}; ' + _LOOKUP + _USE),
        ("view.js", _HELPED + _HELPER.replace("'&#39;'", "'x'") + _USE),
        ("view.js", _HANDLEBARS.replace("&#x27;", "x") + _USE),
        ("view.js", _HANDLEBARS.replace("\"'`=]", '"`=]') + _USE),
        ("view.js", "const esc = v => window.util.escapeHtml(v);\n" + _HELPER + _USE),
        ("view.js", "function esc(s, escapeHtml){return escapeHtml(s)}\n" + _HELPER + _USE),
        ("view.ts", "const esc = (escapeHtml: F): string => escapeHtml(name);\n" + _HELPER + _USE),
        (
            "view.js",
            "function a(s){return b(s)}\nfunction b(s){return a(s)}\n"
            "const esc = v => a(v);\n" + _USE,
        ),
        ("view.js", _HELPED + "function other(){\n" + _HELPER + "}\n" + _USE),
        (
            "view.js",
            "const t={" + _SQ + "};\nfunction wrap(){\n  const t=1;\n"
            "  function esc(e){return e.replace(/'/g,r=>t[r])}\n}\n" + _USE,
        ),
        (
            "view.js",
            "const t={"
            + _SQ
            + "};const t=1;function esc(e){return e.replace(/'/g,r=>t[r])}\n"
            + _USE,
        ),
        ("view.ts", "export const esc = <T,>(s: T): string => String(s), q = '&#39;';\n" + _USE),
        ("view.js", _NARROW + _USE),
        ("view.js", _NARROW.replace("{" + _SQ + "}", 'new Map([["\'","&#39;"]])') + _USE),
        (
            "view.js",
            "const M={" + _SQ + "};const re=/[&<>]/g;\n"
            "function esc(s){return s.replace(re,c=>M[c])}\n" + _USE,
        ),
        (
            "view.js",
            "const M={" + _SQ + "};\n"
            "const look = s => s.replace(/[&<>]/g,c=>M[c]);\nconst esc = s => look(s);\n" + _USE,
        ),
    ],
    ids=[
        "var-map",
        "helper",
        "handlebars",
        "handlebars-pattern",
        "property-of-a-library",
        "parameter-hides-helper",
        "typed-arrow-parameter-hides-helper",
        "cyclic-helpers",
        "helper-in-another-block",
        "inner-block-wins",
        "two-in-one-block",
        "after-a-generic-arrow",
        "map-the-pattern-misses",
        "new-map-the-pattern-misses",
        "named-pattern-misses",
        "helper-pattern-misses",
    ],
)
def test_what_the_escaper_does_not_reach_does_not_count(tmp_path, capsys, name, source):
    check, findings = _evaluate(tmp_path, capsys, {name: source})

    _assert_quote(check, findings, _MISSING)


def test_a_large_minified_file_is_read_in_linear_time():
    def seconds(count: int) -> float:
        source = "".join(f"const t={{a:{i}}};" for i in range(count)) + "".join(
            "function esc(s){return t[s]}" for _ in range(count * 2 // 5)
        )
        source += 'x="padding";' * (count * 25)
        started = time.process_time()
        assert len(_definitions(_lex("a.js", source), "esc")) == count * 2 // 5
        return time.process_time() - started

    small, large = seconds(1250), seconds(5000)

    assert large < 8 * small + 1


_ENTRIES = '{"&":"&amp;","\'":"&#39;"}'
_LOCAL = "function esc(s){const map=%s; return s.replace(%s,m=>map[m])}\n"
_NAMELESS = "function esc(s){return s.replace(%s, c => (%s[c]))}\n"
_BREAKS = (
    "const M=" + _ENTRIES + ";\n%sconst esc=s=>[...s].map(c=>M[c]||c).join('').replace(/\\n/g,%s)\n"
)
_PY_TAKEN = 'text = "it&#39;s"\n\ndef esc(s):\n%s\n    return text\n\n'
_PY_MAP = "import re\n_M=" + _ENTRIES + "\n\n"
_PY_COMPILED = '_R=re.compile("%s")\ndef esc(s):\n    return _R.sub(lambda m:_M[m[0]], s)\n\n'
_PY_SUB = 'def esc(s):\n    return re.sub("%s", lambda m: _M[m[0]], s)\n\n'
_PY_NAMED = (
    'def _one(m):\n    return _M[m[0]]\n\ndef esc(s):\n    return re.sub(r"%s", _one, s)\n\n'
)
_PY_INSIDE = (
    "import re\ndef esc(s):\n    table = " + _ENTRIES + "\n"
    '    return re.sub("%s", lambda m: table[m[0]], s)\n\n'
)


@pytest.mark.parametrize(
    ("name", "source", "expected"),
    [
        ("view.js", _LOCAL % (_ENTRIES, '/[&<>"]/g'), _MISSING),
        ("view.js", _LOCAL % (_ENTRIES, "/[&<>\"']/g"), _ENTITY),
        ("view.js", _LOCAL.replace(";", "\n") % (_ENTRIES, "/[&']/g"), _ENTITY),
        ("view.js", _NAMELESS % ('/[&<>"]/g', _ENTRIES), _MISSING),
        ("view.js", _NAMELESS % ("/[&<>\"']/g", _ENTRIES), _ENTITY),
        ("view.js", _BREAKS % ("", '()=>"<br>"'), _ENTITY),
        ("view.js", _BREAKS % ('const BR="<br>";\n', "BR"), _ENTITY),
        ("view.js", _BREAKS.replace("M[c]||c", "c") % ("", '()=>"<br>"'), _MISSING),
        ("view.py", _PY_TAKEN % '    text = s.replace("&","&amp;")' + _PY_CALL, _MISSING),
        ("view.py", _PY_TAKEN % "    for text in s:\n        pass" + _PY_CALL, _MISSING),
        ("view.py", _PY_TAKEN % "    with s as text:\n        pass" + _PY_CALL, _MISSING),
        ("view.py", _PY_TAKEN % "    if (text := s):\n        pass" + _PY_CALL, _MISSING),
        ("view.py", _PY_TAKEN % "    other = s" + _PY_CALL, _ENTITY),
        ("view.py", _PY_MAP + _PY_COMPILED % "[&<]" + _PY_CALL, _MISSING),
        ("view.py", _PY_MAP + _PY_COMPILED % "[&']" + _PY_CALL, _ENTITY),
        ("view.py", _PY_MAP + _PY_SUB % "[&<]" + _PY_CALL, _MISSING),
        ("view.py", _PY_MAP + _PY_SUB % "[&']" + _PY_CALL, _ENTITY),
        ("view.py", _PY_MAP + _PY_NAMED % "[&<]" + _PY_CALL, _MISSING),
        ("view.py", _PY_MAP + _PY_NAMED % "[&']" + _PY_CALL, _ENTITY),
        ("view.py", _PY_INSIDE % "[&<]" + _PY_CALL, _MISSING),
        ("view.py", _PY_INSIDE % "[&']" + _PY_CALL, _ENTITY),
    ],
    ids=[
        "local-map-missed",
        "local-map-reached",
        "local-map-without-semicolon",
        "nameless-map-missed",
        "nameless-map-reached",
        "unrelated-replace",
        "unrelated-replace-named",
        "unrelated-replace-without-the-map",
        "python-local",
        "python-loop-name",
        "python-with-name",
        "python-walrus",
        "python-module-value",
        "compiled-sub-missed",
        "compiled-sub-reached",
        "re-sub-missed",
        "re-sub-reached",
        "named-replacement-missed",
        "named-replacement-reached",
        "python-local-map-missed",
        "python-local-map-reached",
    ],
)
def test_an_entry_counts_only_where_it_can_be_reached(tmp_path, capsys, name, source, expected):
    call = "" if name.endswith(".py") else _USE

    check, findings = _evaluate(tmp_path, capsys, {name: source + call})

    _assert_quote(check, findings, expected)


@pytest.mark.parametrize(
    "alias",
    [
        "window.util.esc",
        "util.escapeHtml",
        'require("./util").esc',
        "escapeHtml",
    ],
)
@pytest.mark.parametrize(("quote", "expected"), [("'", _ENTITY), ("&", _MISSING)])
def test_an_alias_stands_for_what_it_names(tmp_path, capsys, alias, quote, expected):
    function = alias.rsplit(".", 1)[-1]
    library = f"function {function}(s){{return s.replace(/{quote}/g,'&#39;')}}\n"
    files = {"view.js": f"const esc = {alias};\n" + _USE, "lib.js": library}

    check, findings = _evaluate(tmp_path, capsys, files)

    _assert_quote(check, findings, expected)


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"lib.js": "const esc = window.util.esc;\n"}, _MISSING),
        ({"lib.js": "const esc = a.other;\n", "lib2.js": "const other = b.esc;\n"}, _MISSING),
        (
            {
                "lib.js": "const esc = a.other;\n",
                "lib2.js": "const other = b.esc;\n",
                "lib3.js": _STRONG,
            },
            _ENTITY,
        ),
        ({"lib.js": _STRONG, "lib2.js": _WEAK}, _MISSING),
        ({"lib.js": "function esc(s){return s}\n", "lib2.js": _STRONG}, _MISSING),
    ],
    ids=["nothing-named", "circle", "circle-with-an-end", "one-weak", "one-empty"],
)
def test_aliases_are_followed_to_every_definition(tmp_path, capsys, files, expected):
    view = "const esc = window.util.esc;\n" + _USE

    check, findings = _evaluate(tmp_path, capsys, {"view.js": view, **files})

    _assert_quote(check, findings, expected)
