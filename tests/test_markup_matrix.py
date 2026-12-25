"""Every way to build a handler, with every kind of value: unsafe ones are found, safe ones not.

A handler is followed through the code of its host language. Where the reading loses its way,
an unsafe value must not pass unseen.
"""

import time

import pytest

from howlproof.evaluators.markup import _definitions, _js_string_contexts, _lex

ESCAPERS = ["esc", "weak", "js", "both"]
_JS = (
    'function weak(s) { return s.replace(/&/g, "&amp;").replace(/"/g, "&quot;"); }\n'
    'function esc(s) { return weak(s).replace(/\'/g, "&#39;"); }\n'
    'function js(s) { return s.replace(/\\\\/g, "\\\\\\\\").replace(/\'/g, "\\\\\'"); }\n'
    'function both(s) { return s.replace(/\\\\/g, "\\\\\\\\").replace(/\'/g, "\\\\x27")'
    '.replace(/"/g, "\\\\x22").replace(/&/g, "\\\\u0026"); }\n'
)

#: Where a value can stand in code; `@` is the value.
CODE = {
    "template": ("a.js", "h = `<a onclick=\"pick('${@}')\">it's</a>`;\n"),
    "template-second-string": ("a.js", "h = `<a onclick=\"pick('x', '${@}')\">it's</a>`;\n"),
    "template-after-prose": ("a.js", "h = `<li>it's</li><a onclick=\"pick('${@}')\">x</a>`;\n"),
    "after-a-comment": ("a.js", "// don't\nh = `<a onclick=\"pick('${@}')\">x</a>`;\n"),
    "joined": ("a.js", 'h = "<a onclick=\\"pick(\'" + @ + "\')\\">x</a>";\n'),
    "joined-single-quotes": ("a.js", "h = '<a onclick=\"pick(\\'' + @ + '\\')\">x</a>';\n"),
    "operator-first": ("a.js", 'h = "<a onclick=\\"pick(\'"\n  + @\n  + "\')\\">x</a>";\n'),
    "operator-last": ("a.js", 'h = "<a onclick=\\"pick(\'" +\n  @ +\n  "\')\\">x</a>";\n'),
    "in-brackets": ("a.js", 'f(1, ("<a onclick=\\"pick(\'" + @ + "\')\\">x</a>"));\n'),
    "after-a-call": ("a.js", 'h = wrap("<a onclick=\\"pick(\'") + @ + "\')\\">x</a>";\n'),
    "call-on-two-lines": ("a.js", 'h = f(wrap("<a onclick=\\"pick(\'")\n  + @\n  + "\')\\">");\n'),
    "listed": ("a.js", 'h = ["<a onclick=\\"pick(\'", @, "\')\\">x</a>"].join("");\n'),
    "listed-on-lines": (
        "a.js",
        'h = [\n  "<a onclick=\\"pick(\'",\n  @,\n  "\')\\">"\n].join("");\n',
    ),
    "concat-chain": (
        "a.js",
        'h = "<a onclick=\\"pick(\'".concat(both(kind)).concat(@, "\')\\">x</a>");\n',
    ),
    "concat-chain-in-code": (
        "a.js",
        'h = "<a onclick=\\"pick(\'" + both(kind).concat(@) + "\')\\">x</a>";\n',
    ),
    "python": ("a.py", 'h = "<a onclick=\\"pick(\'" + @ + "\')\\">x</a>"\n'),
    "python-continued": (
        "a.py",
        'h = "<a onclick=\\"pick(\'" \\\n    + @ \\\n    + "\')\\">x</a>"\n',
    ),
    "typed": ("a.ts", 'const h: string = "<a onclick=\\"pick(\'" + @ + "\')\\">x</a>";\n'),
    "go": ("a.go", 'h := "<a onclick=\\"pick(\'" + @ + "\')\\">x</a>"\n'),
    "go-raw": ("a.go", "h := `<a onclick=\"pick('` + @ + `')\">x</a>`\n"),
    "page-script": (
        "a.html",
        '<p>it\'s</p><script>const h = "<a onclick=\\"pick(\'" + @ + "\')\\">x</a>";</script>\n',
    ),
    "page-script-template": (
        "a.html",
        "<p>it's</p>\n<script>\nh = `<a onclick=\"pick('${@}')\">x</a>`;\n</script>\n<p>it's</p>\n",
    ),
    "component": (
        "a.vue",
        (
            "<template><p>it's</p></template>\n<script>\nexport default { f() {\n"
            '  return "<a onclick=\\"pick(\'" + @ + "\')\\">x</a>";\n} };\n</script>\n'
        ),
    ),
}
#: Where a value can stand in the text of a page.
TEXT = {
    "page": ("a.html", "<p>it's <a onclick=\"pick('{{ @ }}')\">Bob's</a>\n"),
    "jinja": ("a.j2", "{% if x %}it's{% endif %}<a onclick=\"pick('{{ @ }}')\">Bob's</a>\n"),
    "go-page": ("a.gohtml", "<p>it's <a onclick=\"pick('{{ @ }}')\">Bob's</a>\n"),
    "go-define": ("a.tmpl", '{{ define "x" }}<p>it\'s <a onclick="pick(\'{{ @ }}\')">x</a>\n'),
    "unquoted-link": ("a.ejs", "<a href=//x.io onclick=\"pick('{{ @ }}')\">x</a>\n"),
    "ejs": ("a.ejs", "<p>it's <a onclick=\"pick('<%= @ %>')\">Bob's</a>\n"),
    "ejs-raw": ("a.ejs", "<p>it's <a onclick=\"pick('<%- @ %>')\">Bob's</a>\n"),
    "ejs-in-code": ("a.js", 't = _.template("<a onclick=\\"pick(\'<%= @ %>\')\\">x</a>");\n'),
    "after-a-tag": (
        "a.html",
        '<a onclick="pick(\'{% if a == "b" %}x{% endif %}{{ @ }}\')">x</a>\n',
    ),
    "after-a-tag-with-an-apostrophe": (
        "a.html",
        "<a onclick=\"{# don't #}{% if a == 'b' %}pick('{{ @ }}'){% endif %}\">x</a>\n",
    ),
    "after-an-ejs-tag": (
        "a.ejs",
        '<a onclick="pick(\'<% if (a == "b") { %>x<% } %><%= @ %>\')">x</a>\n',
    ),
    "quotes-as-entities": ("a.html", '<a onclick="pick(&#39;{{ @ }}&#39;)">x</a>\n'),
    "after-a-double-quoted-string": (
        "a.html",
        "<a onclick=\"alert(&quot;Don't&quot;); pick('{{ @ }}')\">x</a>\n",
    ),
    "after-a-comment": ("a.html", "<a onclick=\"/* don't */ pick('{{ @ }}')\">x</a>\n"),
    "after-a-line-comment": (
        "a.html",
        "<a onclick=\"\n  // don't\n  pick('{{ @ }}')\n\">x</a>\n",
    ),
    "after-an-address": ("a.html", "<a onclick=\"go('http://x.io'); pick('{{ @ }}')\">x</a>\n"),
    "after-a-script": (
        "a.html",
        "<script>const x = 'a';</script><p>it's <a onclick=\"pick('{{ @ }}')\">x</a>\n",
    ),
}
UNSAFE = [
    "id",
    "weak(id)",
    "esc(id)",
    "js(id)",
    "js(esc(id))",
    "both(kind) + id",
    "id + both(kind)",
    "both(kind) + (open ? id : '')",
    "row.id",
]
UNSAFE_CODE = [
    "(open ? both(id) : id)",
    "(id || 'none')",
    "`${both(kind)}-${id}`",
    "(open ? `${both(kind)}-${id}` : '')",
]
SAFE = ["both(id)", "esc(js(id))", "both(kind) + both(id)", "both(row['id'])", "both(kind) + '-x'"]
SAFE_CODE = [
    "(open ? both(id) : 'none')",
    "(open ? 'on' : \"off\")",
    "`${both(kind)}-${esc(js(id))}`",
    "ids.map((id) => both(id)).join(',')",
]


def _found(name: str, source: str) -> list[str]:
    definitions = _lex("escapers.js", _JS)
    issues, _ = _js_string_contexts(
        _lex(name, source), ESCAPERS, {item: _definitions(definitions, item) for item in ESCAPERS}
    )
    return [issue["title"] for issue in issues]


@pytest.mark.parametrize("value", UNSAFE + UNSAFE_CODE)
@pytest.mark.parametrize("place", CODE)
def test_an_unsafe_value_is_found_wherever_code_puts_it(place, value):
    name, source = CODE[place]

    assert _found(name, source.replace("@", value))


@pytest.mark.parametrize("value", SAFE + SAFE_CODE)
@pytest.mark.parametrize("place", CODE)
def test_a_safe_value_is_not_reported_wherever_code_puts_it(place, value):
    name, source = CODE[place]

    assert _found(name, source.replace("@", value)) == []


@pytest.mark.parametrize("value", UNSAFE)
@pytest.mark.parametrize("place", TEXT)
def test_an_unsafe_value_is_found_in_the_text_of_a_page(place, value):
    name, source = TEXT[place]

    assert _found(name, source.replace("@", value))


@pytest.mark.parametrize(
    ("value", "found"),
    [
        ("open ? both(id) : id", True),
        ("(open ? both(kind).concat(id) : '')", True),
        ("`${both(kind)}-${id}`", True),
        ("open ? both(id) : 'none'", False),
        ("`${both(kind)}-${both(id)}`", False),
    ],
)
@pytest.mark.parametrize("marks", ["{{ @ }}", "<%= @ %>", "<%- @ %>", "${@}"])
def test_an_expression_in_a_placeholder_is_taken_apart(marks, value, found):
    source = f"<a onclick=\"pick('{marks.replace('@', value)}')\">x</a>\n"

    assert bool(_found("a.html", source)) is found


@pytest.mark.parametrize("value", SAFE)
@pytest.mark.parametrize("place", TEXT)
def test_a_safe_value_is_not_reported_in_the_text_of_a_page(place, value):
    name, source = TEXT[place]

    assert _found(name, source.replace("@", value)) == []


@pytest.mark.parametrize(
    "source",
    [
        "h = \"<a onclick=\\\"pick('\" + open ?\n  id : '';\n",
        'h = kind && "<a onclick=\\"pick(\'" + (kind ||\n  id) + "\')\\">";\n',
        'h = "<a onclick=\\"pick(\'" + both(kind)\n  .concat(id) + id + "\')\\">";\n',
    ],
    ids=["question-mark", "or", "method"],
)
def test_a_line_break_inside_an_expression_does_not_end_it(source):
    assert _found("a.js", source)


@pytest.mark.parametrize(
    ("value", "found"),
    [
        ("both(kind) ~ id", True),
        ("id ~ both(kind)", True),
        ("both(kind) ~ '-' ~ both(id)", False),
    ],
)
def test_the_terms_that_a_template_joins_are_judged_one_by_one(value, found):
    source = f"<a onclick=\"pick('{{{{ {value} }}}}')\">x</a>\n"

    assert bool(_found("a.j2", source)) is found


@pytest.mark.parametrize(
    "source",
    [
        ("a.js", "h = `<a onclick=\"f('a') /* don't */; g(${n})\">x</a>`;\n"),
        ("a.js", "h = `<a onclick=\"\nf('a'); // don't\ng(${n})\">x</a>`;\n"),
        ("a.js", 'h = "<a onclick=\\"f(\'a\'); // don\'t\\ng(" + n + ")\\">x</a>";\n'),
        ("a.html", '<a onclick="alert(&quot;Don\'t&quot;); g({{ n }})">x</a>\n'),
        ("a.html", '<a onclick="f(`it\'s`); g({{ n }})">x</a>\n'),
        ("a.html", "<a onclick=\"f('a', {% url 'b' %}, {{ n }})\">x</a>\n"),
        ("a.html", "<a onclick=\"f('a{# don't #}'); g({{ n }})\">x</a>\n"),
    ],
    ids=["comment", "line-comment", "joined", "double-quoted", "backquoted", "tag", "tag-comment"],
)
def test_an_apostrophe_that_is_no_quote_opens_no_string(source):
    assert _found(*source) == []


@pytest.mark.parametrize(
    ("value", "found"),
    [
        ('"-".join(both(x) for x in ids) + id', True),
        ('"-".join(ids)', True),
        ('"-".join(both(x) for x in ids)', False),
        ('"-".join(both(x) for x in ids) + both(id)', False),
    ],
)
def test_a_separator_is_not_text_of_the_handler(value, found):
    source = 'h = "<a onclick=\\"pick(\'" + ' + value + ' + "\')\\">x</a>"\n'

    assert bool(_found("a.py", source)) is found


@pytest.mark.parametrize(("value", "found"), [("id", True), ("both(id)", False)])
@pytest.mark.parametrize("method", [".strip()", ".format(name)", ".replace('a', str(b))"])
def test_a_method_of_a_literal_does_not_end_the_handler(method, value, found):
    start = 'h = "<a onclick=\\"pick(\'"' + method

    assert bool(_found("a.py", f'{start} + {value} + "\')\\">{{}}</a>".format(x)\n')) is found


@pytest.mark.parametrize(
    "source",
    [
        "h = `<a onclick=\"pick()\">x</a>`;\nlabel = 'it' + id;\n",
        'if (h.includes("<a onclick=\\"pick()")) { x = "it\'s" + id; }\n',
        'h = "<a onclick=\\"go(1)\\">Don\'t " + id + " it\'s</a>";\n',
    ],
    ids=["next-statement", "next-block", "text-after"],
)
def test_code_after_the_handler_is_not_part_of_it(source):
    assert _found("a.js", source) == []


@pytest.mark.parametrize(
    ("kind", "found"),
    [
        ("", True),
        (' type="module"', True),
        (' type="text/html"', False),
        (' type="text/x-t"', False),
    ],
)
def test_only_script_blocks_with_code_are_read_as_code(kind, found):
    source = f'<p>it\'s</p><script{kind}>h = "<a onclick=\\"pick(\'" + id + "\')\\">";</script>\n'

    assert bool(_found("a.html", source)) is found


@pytest.mark.parametrize(
    "piece",
    ["<script ", "<script>", "<script>'</script>", "<a onclick=\"pick('{{", '<a onclick="\'" + '],
    ids=["unclosed-tag", "unclosed-block", "blocks", "unclosed-value", "unclosed-sum"],
)
@pytest.mark.parametrize("name", ["a.html", "a.js"])
def test_a_large_hostile_page_is_read_quickly(name, piece):
    started = time.process_time()
    _found(name, piece * (100_000 // len(piece)))

    assert time.process_time() - started < 10
