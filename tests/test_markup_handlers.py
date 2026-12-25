"""What a value needs inside an inline event handler, and where the handler ends.

The browser decodes the entities of an attribute before the script in it runs, so an entity
does not keep a value inside a JavaScript string there. A JavaScript escape does.
"""

import json
import time
from pathlib import Path
from typing import Any

import pytest

from howlproof.cli import main
from howlproof.evaluators.markup import _js_string_contexts, _lex

MISMATCH = "markup.escaper_context_mismatch"
UNESCAPED = "markup.unescaped_js_string"
RECORDED = Path(__file__).parents[1] / "dogfood/howlboard/hp-20260911-133826-ddbaef4e94e2"

#: Handles all five characters for HTML, the quote as an entity.
_ESC = (
    'function esc(s) { return s.replace(/&/g, "&amp;").replace(/</g, "&lt;")'
    '.replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/\'/g, "&#39;"); }\n'
)
#: Handles HTML except for the single quote.
_WEAK = (
    'function weak(s) { return s.replace(/&/g, "&amp;").replace(/</g, "&lt;")'
    '.replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }\n'
)
#: Handles what ends a JavaScript string, and nothing for HTML.
_JS = 'function js(s) { return s.replace(/\\\\/g, "\\\\\\\\").replace(/\'/g, "\\\\\'"); }\n'
#: Handles both languages with JavaScript escapes only.
_BOTH = (
    'function both(s) { return s.replace(/\\\\/g, "\\\\\\\\").replace(/\'/g, "\\\\x27")'
    '.replace(/"/g, "\\\\x22").replace(/&/g, "\\\\u0026"); }\n'
)
_ALL = _ESC + _WEAK + _JS + _BOTH

_HOWL = (
    "(defun esc (s)\n  (let (out s)\n    (do\n"
    '      (set out (str_join (str_split out "&") "&amp;"))\n'
    '      (set out (str_join (str_split out "\\"") "&quot;"))\n'
    '      (set out (str_join (str_split out "\'") "&#39;"))\n      (return out))))\n'
    "(defun js (s)\n  (let (out s)\n    (do\n"
    '      (set out (str_join (str_split out "\\\\") "\\\\\\\\"))\n'
    '      (set out (str_join (str_split out "\'") "\\\\\'"))\n      (return out))))\n'
)
_PY = (
    'def esc(s):\n    return s.replace("&", "&amp;").replace(\'"\', "&quot;")'
    '.replace("\'", "&#39;")\n\n\n'
    'def js(s):\n    return s.replace("\\\\", "\\\\\\\\").replace("\'", "\\\\\'")\n\n\n'
)


def _evaluate(
    tmp_path: Path, capsys: Any, files: dict[str, str], functions: str = "[esc, weak, js, both]"
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    root = tmp_path / "artifact"
    for name, content in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(content, encoding="utf-8")
    (root / "howlproof.yaml").write_text(
        "schema_version: 1\nartifact: m\nprofiles: [markup.escaping]\n"
        f"markup:\n  sources: ['**/*.*']\n  escape_functions: {functions}\n",
        encoding="utf-8",
    )
    main(["evaluate", str(root), "--evidence-root", str(tmp_path / "proof"), "--json"])
    result = json.loads(capsys.readouterr().out)
    [check] = [row for row in result["checks"] if row["check_id"] == "markup.escaping"]
    return check, result["findings"]


def _handler(value: str) -> str:
    """A template literal with one handler that takes one string argument."""
    return f"h = `<a onclick=\"pick('{value}')\">x</a>`;\n"


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("view.js", _ALL + _handler("${esc(id)}")),
        ("view.js", _ALL + 'h = "<a onclick=\\"pick(\'" + esc(id) + "\')\\">x</a>";\n'),
        ("view.howl", _HOWL + '(set h (list "<a onclick=\\"pick(\'" (call esc id) "\')\\">"))\n'),
        ("view.py", _PY + 'h = "<a onclick=\\"pick(\'" + esc(id) + "\')\\">x</a>"\n'),
    ],
    ids=["template", "joined", "lisp", "python"],
)
def test_an_entity_does_not_protect_a_string_in_a_handler(tmp_path, capsys, name, source):
    check, findings = _evaluate(tmp_path, capsys, {name: source})

    assert check["status"] == "FAILED"
    [finding] = findings
    assert (finding["rule"], finding["severity"]) == (MISMATCH, "HIGH")
    assert "`esc` writes the single quote as an HTML entity" in finding["title"]
    assert "not the single quote" not in finding["summary"]
    assert "data-" in finding["recommended_remediation"]
    assert "'" in check["detail"]["escape_coverage"]["esc"]["escapes"]


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("view.js", _ALL + _handler("${esc(js(id))}")),
        ("view.js", _ALL + _handler("${weak(js(id))}")),
        ("view.js", _ALL + _handler("${js(weak(id))}")),
        ("view.js", _ALL + _handler("${both(id)}")),
        ("view.js", _ALL + 'h = "<a onclick=\\"pick(\'" + esc(js(id)) + "\')\\">x</a>";\n'),
        (
            "view.howl",
            _HOWL + '(set h (list "<a onclick=\\"pick(\'" (call esc (call js id)) "\')\\">"))\n',
        ),
        ("view.py", _PY + 'h = "<a onclick=\\"pick(\'" + esc(js(id)) + "\')\\">x</a>"\n'),
    ],
    ids=["entity-last", "weak-last", "weak-first", "one-for-both", "joined", "lisp", "python"],
)
def test_a_script_escape_then_an_entity_protects_it(tmp_path, capsys, name, source):
    check, findings = _evaluate(tmp_path, capsys, {name: source})

    assert (check["status"], findings) == ("VERIFIED", [])


@pytest.mark.parametrize(
    ("value", "title"),
    [
        # The entity hides the quote from the script escape and turns back into one later.
        ("${js(esc(id))}", "`esc` writes the single quote as an HTML entity"),
        # An ampersand or a double quote in the value still reaches the attribute.
        ("${js(id)}", "`js` does not escape"),
        ("${weak(id)}", "`weak` does not escape the single quote"),
    ],
    ids=["entity-first", "script-escape-alone", "html-without-the-quote"],
)
def test_half_an_escape_is_reported_for_what_it_leaves(tmp_path, capsys, value, title):
    check, findings = _evaluate(tmp_path, capsys, {"view.js": _ALL + _handler(value)})

    assert check["status"] == "FAILED"
    assert [row["rule"] for row in findings] == [MISMATCH]
    assert title in findings[0]["title"]


def test_a_script_escape_must_cover_the_backslash_too(tmp_path, capsys):
    source = "function js(s) { return s.replace(/'/g, \"\\\\'\"); }\n"

    check, findings = _evaluate(
        tmp_path, capsys, {"view.js": _ESC + source + _handler("${esc(js(id))}")}
    )

    assert check["status"] == "FAILED"
    [finding] = findings
    assert finding["rule"] == MISMATCH
    assert "`js`" in finding["title"] and "backslash" in finding["title"]


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ('return s.replace(/[\\\\\'"]/g, "\\\\$&");', "VERIFIED"),
        ("return s.replace(/(['\\\\])/g, '\\\\$1');", "VERIFIED"),
        ('return s.replace(/[\'\\\\]/g, (c) => "\\\\" + c);', "VERIFIED"),
        ("return s.replace(/['\\\\]/g, (c) => `\\\\${c}`);", "VERIFIED"),
        ("return s.replace(/['\\\\]/g, (c) => MAP[c]);", "VERIFIED"),
        ('return s.split("\\\\").join("\\\\x5c").split("\'").join("\\\\u0027");', "VERIFIED"),
        ('return s.replace(/["&]/g, "\\\\$&");', "FAILED"),
        ('return s.replace(/\\\\/g, "\\\\\\\\").replace(/"/g, "\\x27");', "FAILED"),
        ('return s.replace(/\\\\/g, "/");', "FAILED"),
        ("return s;", "FAILED"),
    ],
    ids=[
        "matched-text",
        "matched-group",
        "callback-joined",
        "callback-template",
        "callback-map",
        "split-and-join",
        "pattern-misses-the-quote",
        "an-escape-in-the-source-is-a-plain-quote",
        "backslash-removed-quote-kept",
        "nothing",
    ],
)
def test_common_ways_to_write_a_script_escape(tmp_path, capsys, body, expected):
    source = (
        'const MAP = {"\'": "\\\\\'", "\\\\": "\\\\\\\\"};\n'
        f"function js(s) {{ {body} }}\n" + _ESC + _handler("${esc(js(id))}")
    )

    check, _ = _evaluate(tmp_path, capsys, {"view.js": source})

    assert check["status"] == expected


@pytest.mark.parametrize(
    "source",
    [
        _handler("mission','${id}"),
        _handler("${both(kind)}','${id}"),
        _handler("${both(kind)}-${id}"),
        _handler("${id}-${both(kind)}"),
        'h = "<a onclick=\\"pick(\'" + both(kind) + "\',\'" + id + "\')\\">x</a>";\n',
        'h = "<a onclick=\\"pick(\'mission\',\'" + id + "\')\\">x</a>";\n',
        "h = `<a onclick=\"if (ok('a')) { pick('${id}') }\">x</a>`;\n",
        _handler("${both(kind) + id}"),
        _handler("${id + '-' + both(kind)}"),
        'h = "<a onclick=\\"pick(\'" + both(kind) + id + "\')\\">x</a>";\n',
        'h = ["<a onclick=\\"pick(\'", both(kind), id, "\')\\">x</a>"].join("");\n',
        _handler("${both(kind) + (open ? id : '')}"),
        _handler("${open && kind ? both(kind) : id}"),
        _handler("${both(kind) || id}"),
        _handler("${both(kind) + `-${id}`}"),
        _handler("${both(kind) + (open && id)}"),
    ],
    ids=[
        "after-a-constant",
        "after-an-escaped-one",
        "beside-an-escaped-one",
        "before-an-escaped-one",
        "joined-after-an-escaped-one",
        "joined-after-a-constant",
        "in-a-later-statement",
        "added-to-an-escaped-one",
        "before-the-sum",
        "joined-to-an-escaped-one",
        "listed-beside-an-escaped-one",
        "in-one-branch-of-a-term",
        "in-the-other-branch",
        "as-the-fallback",
        "in-a-nested-template",
        "after-a-guard",
    ],
)
def test_every_value_of_a_handler_is_judged(tmp_path, capsys, source):
    check, findings = _evaluate(tmp_path, capsys, {"view.js": _ALL + source})

    assert check["status"] == "FAILED"
    assert [row["rule"] for row in findings] == [UNESCAPED]


@pytest.mark.parametrize(
    ("filters", "title"),
    [
        ("js|esc", None),
        ("js | esc", None),
        ("esc|js", "`esc` writes the single quote as an HTML entity"),
        ("esc", "`esc` writes the single quote as an HTML entity"),
        ("js", "`js` does not escape the ampersand or the double quote"),
    ],
)
def test_template_filters_are_applied_from_left_to_right(tmp_path, capsys, filters, title):
    page = f"<a onclick=\"pick('{{{{ id|{filters} }}}}')\">x</a>\n"

    _, findings = _evaluate(tmp_path, capsys, {"view.html": page, "filters.py": _PY})

    assert [row["title"].startswith(title or "") for row in findings] == [True] * bool(title)


@pytest.mark.parametrize(
    "values",
    [
        "id",
        "(call esc (call js kind)) id",
        "id (call esc (call js kind))",
        '(str_join (list (call esc (call js kind)) id) "-")',
        "(if open (call esc (call js kind)) id)",
    ],
)
def test_a_bare_name_in_a_lisp_list_is_a_value(tmp_path, capsys, values):
    source = _HOWL + f'(set h (list "<a onclick=\\"pick(\'" {values} "\')\\">"))\n'

    check, findings = _evaluate(tmp_path, capsys, {"view.howl": source})

    assert check["status"] == "FAILED"
    assert [row["rule"] for row in findings] == [UNESCAPED]


@pytest.mark.parametrize(
    ("name", "source"),
    [
        (
            "view.js",
            "h = `<a onclick=\"pick(this.dataset.id)\">Don't open ${weak(name)}, it's gone</a>`;\n",
        ),
        ("view.js", "h = `<a onclick=\"pick(this.dataset.id)\">Don't open ${n}, it's gone</a>`;\n"),
        (
            "view.js",
            'h = "<a onclick=\\"pick(this.dataset.id)\\">Don\'t open " + weak(name) + ", it\'s";\n',
        ),
        (
            "view.howl",
            (
                '(set h (list "<a onclick=\\"pick(this.dataset.id)\\">" "Don\'t open " '
                '(call esc name) ", it\'s gone"))\n'
            ),
        ),
        (
            "view.html",
            "<a onclick=\"pick(this.dataset.id)\">Don't open</a> <b>{{ name }}, it's gone</b>\n",
        ),
    ],
    ids=["escaped-later", "plain-later", "joined", "lisp", "html"],
)
def test_text_after_the_handler_is_not_part_of_it(tmp_path, capsys, name, source):
    extra = {"view.js": _ALL, "view.howl": _HOWL}.get(name, "")

    check, findings = _evaluate(tmp_path, capsys, {name: extra + source})

    assert (check["status"], findings) == ("VERIFIED", [])


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("view.js", _handler("${both(kind)}-${open ? 'on' : 'off'}")),
        ("view.js", _handler("${both(kind) + (open ? '-on' : '')}")),
        ("view.js", _handler("${open ? both(id) : null}")),
        ("view.js", _handler("${size > 1 && kind ? both(id) : both(kind)}")),
        ("view.js", _handler("${wide ? (tall ? both(id) : 'tall') : both(kind)}")),
        ("view.js", _handler("${open && both(id)}")),
        ("view.js", _handler("${both(id) || 'none'}")),
        ("view.js", _handler("${both(row?.id ?? '')}")),
        ("view.js", _handler("${both(kind) + `-row`}")),
        ("view.js", _handler("${both(kind) + (open && '-on')}")),
        (
            "view.py",
            _PY + 'h = "<a onclick=\\"pick(\'" + (esc(js(i)) if wide and i else "") + "\')\\">"\n',
        ),
        (
            "view.howl",
            _HOWL + '(set h (list "<a onclick=\\"pick(\'" '
            '(if open (call esc (call js id)) "") "\')\\">"))\n',
        ),
        (
            "view.howl",
            _HOWL + '(set h (list "<a onclick=\\"pick(\'" (if open "on" "off") "\')\\">"))\n',
        ),
    ],
    ids=[
        "constant-beside",
        "constant-in-a-term",
        "null",
        "compound-condition",
        "nested-condition",
        "and",
        "constant-fallback",
        "optional-chaining",
        "constant-template",
        "guarded-constant",
        "python-condition",
        "lisp-condition",
        "lisp-constant",
    ],
)
def test_a_condition_or_a_constant_is_not_a_value(tmp_path, capsys, name, source):
    source = (_ALL if name == "view.js" else "") + source

    check, findings = _evaluate(tmp_path, capsys, {name: source})

    assert (check["status"], findings) == ("VERIFIED", [])


@pytest.mark.parametrize(
    "source",
    [
        _handler("${both(row['id'])}"),
        _handler('${both(row["id"])}'),
        _handler("${both(row['id'] + suffix)}"),
        _handler("${both({ id: row['a'], b: `${kind}` })}"),
        _handler("${both(kind) + '-' + both(id)}"),
        _handler('${both(kind) + "-row" + 1}'),
        _handler("${open ? both(id) : ''}"),
        _handler("${ids.map((id) => both(id)).join(', ')}"),
        'h = "<a onclick=\\"pick(\'" + both(kind) + "-" + both(id) + "\')\\">x</a>";\n',
        'h = "<a onclick=\\"pick(\'" + both(row[\'id\'] + suffix) + "\')\\">x</a>";\n',
        'h = "<a onclick=\\"pick(\'" + both(row["id"] + suffix) + "\')\\">x</a>";\n',
        "h = `<a onclick=\"pick('mission')\">x</a>`;\n",
        'h = "<a onclick=\\"pick(\'one\'," +\n  "\'two\')\\">x</a>";\n',
        'h = "<a onclick=\\"pick(\'one" + // why it\'s split\n  "two\')\\">x</a>";\n',
    ],
    ids=[
        "quoted-key",
        "double-quoted-key",
        "sum-with-a-quoted-key",
        "nested-braces",
        "sum-of-escaped-ones",
        "sum-with-constants",
        "escaped-in-one-branch",
        "escaped-in-a-callback",
        "joined-escaped-ones",
        "joined-quoted-key",
        "joined-double-quoted-key",
        "constant-only",
        "constants-on-two-lines",
        "one-constant-on-two-lines",
    ],
)
def test_quotes_in_the_code_around_a_value_do_not_start_a_string(tmp_path, capsys, source):
    check, findings = _evaluate(tmp_path, capsys, {"view.js": _ALL + source})

    assert (check["status"], findings) == ("VERIFIED", [])


@pytest.mark.parametrize(
    ("name", "source", "rule"),
    [
        (
            "view.js",
            _ALL + 'let h = "<a onclick=\\"pick(\'" + weak(id);\nh += "\')\\">x</a>";\n',
            MISMATCH,
        ),
        (
            "view.js",
            _ALL + 'let h = "<a onclick=\\"pick(\'" + id;\nh += "\')\\">x</a>";\n',
            UNESCAPED,
        ),
        (
            "view.py",
            _PY + 'h = """<a onclick="pick(\'""" + esc(id) + """\')">x</a>"""\n',
            MISMATCH,
        ),
        ("view.html", "<a onclick=\"pick('{{ id }}')\">x</a>\n", UNESCAPED),
        ("view.py", 'h = "<a onclick=\\"pick(\'%s\')\\">x</a>" % id\n', UNESCAPED),
    ],
    ids=["ends-in-the-next-statement", "same-unescaped", "triple-quoted", "jinja", "percent"],
)
def test_other_ways_to_build_a_handler_are_still_read(tmp_path, capsys, name, source, rule):
    check, findings = _evaluate(tmp_path, capsys, {name: source})

    assert check["status"] == "FAILED"
    assert [row["rule"] for row in findings] == [rule]


def test_the_recorded_finding_keeps_its_identity(tmp_path, capsys):
    """HP-SEC-0006 is recognised by its fingerprint, which includes rule, file and summary."""
    recorded = json.loads((RECORDED / "findings/HP-SEC-0006.json").read_text(encoding="utf-8"))
    source = (
        "(defun esc (s)\n  (let (out s)\n    (do\n"
        '      (set out (str_join (str_split out "&") "&amp;"))\n'
        '      (set out (str_join (str_split out "<") "&lt;"))\n'
        '      (set out (str_join (str_split out ">") "&gt;"))\n'
        '      (set out (str_join (str_split out "\\"") "&quot;"))\n      (return out))))\n'
        '(set h (list "<button type=\\"button\\" class=\\"mission-row s-" (call esc st) "\\""\n'
        '  " onclick=\\"window.open_mission(\'" (call esc id) "\')\\">"))\n'
    )

    _, findings = _evaluate(
        tmp_path, capsys, {"frontend/mission_view.howl": source}, functions="[esc, view/esc]"
    )

    assert [row["title"] for row in findings] == [recorded["title"]]
    assert findings[0]["fingerprint"] == recorded["fingerprint"]


def test_many_handlers_are_read_in_linear_time():
    def seconds(count: int) -> float:
        row = "h=`<a onclick=\"pick('${esc(id)}','${id}')\" title=\"it's\">Don't</a>`;"
        source = _lex("a.js", row * count)
        started = time.process_time()
        issues, _ = _js_string_contexts(source, ["esc"], {"esc": []})
        assert len(issues) == count
        return time.process_time() - started

    small, large = seconds(500), seconds(2000)

    assert large < 8 * small + 1


@pytest.mark.parametrize(
    "value",
    ["(id + " * 300, "(" * 1800, "open ? " * 250, "(list " * 300],
    ids=["sums", "brackets", "conditions", "lists"],
)
@pytest.mark.parametrize("name", ["a.js", "a.howl"])
def test_a_deeply_nested_value_is_read_quickly(name, value):
    if name == "a.js":
        row = "h=`<a onclick=\"pick('${" + value + "}')\">x</a>`;"
    else:
        row = '(set h "<a onclick=\\"pick(\'" ' + value + ' "\')\\">")'
    source = _lex(name, row * 20)

    started = time.process_time()
    _js_string_contexts(source, ["esc"], {"esc": []})

    assert time.process_time() - started < 5
