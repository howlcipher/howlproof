"""The security adversary asks whether escaping matches the context it lands in.

Most escaping bugs are not missing escaping. They are escaping that is correct for
one context and applied in another: an HTML-entity escaper is sufficient for element
text and attribute values, and insufficient inside a JavaScript string literal in an
event-handler attribute, where a single quote ends the string and the rest is code.

This check reads the artifact's own escape function to learn which characters it
actually handles, and whether as HTML entities or as JavaScript escapes, then finds
interpolations whose context needs more than that. The browser decodes the entities of an
attribute before its script runs, so only a JavaScript escape keeps a quote in a string there.
"""

from __future__ import annotations

import ast
import re
import warnings
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, replace
from functools import cached_property
from typing import Any, NamedTuple

from howlproof.model import (
    Adversary,
    Confidence,
    Finding,
    Reproduction,
    ReproductionStep,
    Severity,
)
from howlproof.registry import Context, Evaluator, Outcome

#: The entity forms that prove a character is handled, per character.
ENTITY_FORMS: dict[str, tuple[str, ...]] = {
    "&": ("&amp;", "&#38;", "&#x26;"),
    "<": ("&lt;", "&#60;", "&#x3c;"),
    ">": ("&gt;", "&#62;", "&#x3e;"),
    '"': ("&quot;", "&#34;", "&#034;", "&#x22;"),
    "'": ("&#39;", "&#039;", "&apos;", "&#x27;"),
}
#: The JavaScript escapes that do the same inside a string in an event handler, compared with
#: the value of a literal. `\\"` is not one for the double quote, which still ends the attribute.
SCRIPT_FORMS: dict[str, tuple[str, ...]] = {
    "'": ("\\'", "\\x27", "\\u0027"),
    "\\": ("\\\\", "\\x5c", "\\u005c"),
    '"': ("\\x22", "\\u0022"),
    "&": ("\\x26", "\\u0026"),
}
#: Put before a character, it stands for that character's JavaScript escape, so that both
#: kinds of escape are followed through constants, maps and helpers as one set.
SCRIPT = "js"
CHARACTERS = frozenset(ENTITY_FORMS) | frozenset(SCRIPT_FORMS)
EVERY = CHARACTERS | {SCRIPT + character for character in CHARACTERS}
#: One escape in a string literal.
LITERAL_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))", re.DOTALL)
#: What puts a backslash in front of the match: in a JavaScript replacement string, and in
#: the value of a Python one.
BACKSLASHED_MATCH = {
    "c": re.compile(r"\\\$[&1-9<]"),
    "python": re.compile(r"(?<!\\)\\\\\\(?:[1-9]|g<)"),
}

EVENT_ATTRIBUTE = re.compile(r"\bon[a-z]{3,15}\s*=\s*\\?\"", re.IGNORECASE)
INTERPOLATION = re.compile(r"\$\{|\(call\s+|\"\s*\(|\+\s*[A-Za-z_]|%s|\{\{")
DEFINITION_FORMS = (
    "(defun {name}",
    "function {name}",
    "const {name}",
    "let {name}",
    "var {name}",
    "def {name}",
)
#: Files whose comments start with ";" and whose strings use only double quotes.
LISP_SUFFIXES = (".howl", ".lisp", ".lsp", ".cl", ".el", ".clj", ".cljs", ".scm", ".rkt")
BODY_WINDOW = 2000
STRING_WINDOW = 300
#: Pages: text, except for their scripts. A file that starts like one is one, whatever its name.
PAGE_SUFFIXES = (
    *(".html", ".htm", ".xhtml", ".xml", ".svg", ".vue", ".svelte"),
    *(".j2", ".jinja", ".hbs", ".mustache", ".njk", ".twig", ".liquid", ".gohtml", ".tmpl"),
    *(".ejs", ".erb"),
)
PAGE_START = re.compile(r"\s*(?:<(?!\?(?:php|=))|\{[{%])")
SCRIPT_BLOCK = re.compile(r"<script\b([^>]{0,500})>(.*?)(?=</script|\Z)", re.IGNORECASE | re.DOTALL)
#: The type of a script block that holds text or data and no code.
TEXT_TYPE = re.compile(
    r"""\btype\s*=\s*["']?(?!module|(?:text|application)/(?:java|ecma|type)script|text/babel)\w""",
    re.IGNORECASE,
)
#: What matters in the text of a handler: placeholders, tags that print nothing, comments, and
#: quotes, which the browser also reads where they are written as entities.
TEXT_MARK = re.compile(
    r"""(?P<value>\$\{|\{\{|<%[=-]|%s)|(?P<tag>\{[%#]|<%)|(?P<comment>/[/*]|\*/|\n|(?<!\\)\\n)"""
    r"""|(?<!\\)(?P<slashes>\\*)(?:(?P<quote>["'`])|&(?i:(?P<double>quot|#0*34|#x0*22)"""
    r"""|apos|#0*39|#x0*27);)"""
)
CLOSERS = {"{{": "}}", "{%": "%}", "{#": "#}", "<%": "%>", "<%=": "%>", "<%-": "%>"}
#: How each comment in a script ends.
COMMENTS = {"/*": "*/", "//": "\n"}
#: What joins the literal before it to more text. A comma does so only in a list of literals.
JOIN = re.compile(r"""["'`)\]\s]*(?:\+|(?P<comma>,)|\.concat\()|\$\{""")
#: A method called on the literal before it, and the one that makes that literal a separator.
METHOD = re.compile(r"""["'`)\]\s]*\.\w+\(""")
SEPARATOR = re.compile(r"""["']+\s*\.join\(""")
#: What at the end of a line, or at the start of the next, shows that the statement goes on.
OPERATORS = "+-*/%=&|^?:<>,."
#: What matters in the code between the literals that make up a handler.
CODE_MARK = re.compile(r"[()\[\]{};\n]")
#: A name in that code, which the prefix of a Python string and a constant are not.
CODE_NAME = re.compile(
    r"""(?<![\w$])(?![rRbBfFuU]{1,2}["']|(?:true|false|null|undefined|True|False|None)\b)"""
    r"[A-Za-z_$]"
)
#: A quoted constant, for text that was not read as code.
CONSTANT = re.compile(r"""'[^'\n]*'|"[^"\n]*"|`[^`$]*`""")
#: What separates the parts of an expression, and what becomes of the parts before it: the
#: terms of a sum all reach the result, a condition does not. Templates join with `~`.
PART_MARK = re.compile(
    r"\.concat\(|[()\[\]{}]|\?\?|\?(?!\.)|\|\||&&|[+,:~]|(?<![\w$.])(?:if|else|or|and)(?![\w$])"
)
ENDS_BRANCH = (",", ":", "if")
ENDS_CONDITION = ("?", "else")
ENDS_ALTERNATIVE = ("||", "??", "or")
ENDS_GUARD = ("&&", "and")
#: How deep parts are read inside parts, which bounds the work for a hostile file.
PART_LEVELS = 12
#: The Lisp functions whose arguments all reach the result.
LISP_JOINS = ("list", "str_join", "str", "concat", "string-append", "+")
#: What declares a name, per dialect. Lisp definitions and Python module names are global.
DECLARATIONS = {
    "c": re.compile(
        r"(?<![\w$.])(?:(?P<value>const|let|var)\s+|function(?:\s*\*\s*|\s+))"
        r"(?P<name>[A-Za-z_$][\w$]*)"
    ),
    "python": re.compile(
        r"(?m)^[ \t]*(?:(?:async[ \t]+)?def[ \t]+(?=[A-Za-z_])|(?P<value>(?=[A-Za-z_])))"
        r"(?P<name>\w+)(?(value)[ \t]*(?::[^=\n]+)?=(?!=))"
    ),
    "lisp": re.compile(
        r"\((?:(?P<value>def|defconst|defconstant|defvar|defparameter|const)|defun)\s+"
        r"(?P<name>[^\s()]+)"
    ),
}
#: A constant holding an object, an array or a Map, from right after its name to its bracket.
MAP_VALUE = re.compile(
    r"[^=;]*=\s*(?:Object\.freeze\s*)?(?:\(\s*)?(?:(?=[{\[])|(?:new\s+(?:Weak)?Map|dict)\s*(?=\())"
)
#: A first argument that is a name.
NAMED_ARGUMENT = re.compile(r"([A-Za-z_$][\w$]*)\s*,")
#: A constant holding a regular expression, up to where that is written.
PATTERN_VALUE = re.compile(r"[^=;\n]*=\s*(?:re\.compile\(\s*)?")
STRING_LITERAL = re.compile(r"""[rR]?(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')""")
REPLACE_CALL = {
    "c": re.compile(r"\.\s*replace(?:All)?\s*\(\s*"),
    "python": re.compile(r"(?<![\w.])(?P<object>[A-Za-z_]\w*)\.subn?\(\s*"),
}
#: The names a Python function binds other than as parameters.
PYTHON_LOCALS = (
    (
        r"(?:^|[;:])[ \t]*([A-Za-z_]\w*(?:[ \t]*,[ \t]*\w+)*)[ \t]*(?::[^=\n]+)?"
        r"(?:[-+*/|&^%@]|//|\*\*|<<|>>)?=(?!=)"
    ),
    r"\bfor\s+([\w \t,()]+?)\s+in\b",
    r"\bas\s+([A-Za-z_]\w*)",
    r"\b([A-Za-z_]\w*)\s*:=",
)
#: A definition whose whole value is another name, captured by its last part.
ALIAS = re.compile(
    r"\s*(?::[^=;\n]+)?=\s*(?:require\s*\([^()\n]*\)\s*\.\s*|(?:[A-Za-z_$][\w$]*\s*\??\.\s*)*)"
    r"(?P<last>[A-Za-z_$][\w$]*)[ \t]*(?=;|,|\}|$|\n(?!\s*[.(\[?:&|+*/=-]))"
)
#: The bracket of a block that the definition of a name may follow on the same line.
NEXT_STATEMENT = re.compile(r"\s*[A-Za-z_$]")


class MarkupEscaping(Evaluator):
    """Check that the artifact's escaping is adequate for the context each value lands in."""

    id = "markup.escaping"
    version = "4"
    adversary = Adversary.SECURITY

    def applicable(self, context: Context) -> tuple[bool, str]:
        if context.config.markup and context.config.markup.sources:
            return True, ""
        return False, "the artifact declares no markup sources to analyse"

    def evaluate(self, context: Context) -> Outcome:
        markup = context.config.markup
        assert markup is not None
        sources = _resolve(context, markup.sources)
        if not sources:
            return Outcome(
                checks=[
                    self.unavailable(
                        "the declared markup sources match no file in this checkout: "
                        + ", ".join(markup.sources)
                    )
                ]
            )

        lexed = [_lex(name, context.target.read_text(name)) for name in sources]
        definitions = {
            function: [item for source in lexed for item in _definitions(source, function)]
            for function in markup.escape_functions
        }
        definitions = _follow_aliases(lexed, definitions)
        coverage = {name: _coverage(found) for name, found in definitions.items() if found}
        issues: list[dict[str, Any]] = []
        unread: list[str] = []
        for source in lexed:
            found, undefined = _js_string_contexts(source, markup.escape_functions, definitions)
            issues.extend(found)
            unread.extend(undefined)
            issues.extend(_unescaped_sinks(source.name, source.content, markup))

        ref = context.save_evidence_json(
            self.id,
            "analysis.json",
            {
                "sources": sources,
                "escape_coverage": coverage,
                "undefined_escapers": unread,
                "issues": issues,
            },
        )
        not_read = (
            "no declared source defines an escaper used inside a JavaScript string, so what it "
            f"escapes was not read: {', '.join(unread)}"
        )
        limitation = (
            "static reading of HTML construction sites and the artifact's own escape function; "
            "it shows that an escaper's character set is insufficient for a context, not that a "
            "particular input reaches that context at runtime; sink scanning is a bounded "
            "lexical heuristic, not inter-statement dataflow or a JavaScript parser"
        )
        if unread and not issues:
            return Outcome(checks=[self.unavailable(not_read)])
        if unread:
            limitation += f"; {not_read}"
        # replay-fixed reads this key: a check that left something unread cannot show a fix holds.
        missing = [f"no declared source defines the escaper {use}" for use in unread]
        partly = {"unread": missing} if missing else {}
        if not issues:
            return Outcome(
                checks=[
                    self.verified(
                        f"{len(sources)} markup sources escape every interpolation adequately "
                        "for the context it lands in",
                        limitation,
                        evidence_refs=[ref],
                        detail={"escape_coverage": coverage},
                    )
                ]
            )
        return Outcome(
            checks=[
                self.failed(
                    f"{len(issues)} interpolations are escaped inadequately for their context",
                    limitation,
                    evidence_refs=[ref],
                    detail={"escape_coverage": coverage, "issues": len(issues), **partly},
                )
            ],
            findings=[self._finding(issue) for issue in issues],
        )

    def _finding(self, issue: dict[str, Any]) -> Finding:
        return self.finding(
            title=str(issue["title"]),
            category="security",
            severity=Severity[str(issue["severity"])],
            confidence=Confidence.HIGH,
            summary=str(issue["summary"]),
            evidence=str(issue["evidence"]),
            remediation=str(issue["remediation"]),
            location=f"{issue['file']}:{issue['line']}",
            rule=str(issue["rule"]),
            reproduction=Reproduction(
                summary="Re-read the source and match the same construction.",
                steps=[
                    ReproductionStep(
                        description=f"Inspect {issue['file']} around line {issue['line']}.",
                        kind="file_probe",
                        payload={"path": issue["file"], "pattern": str(issue["pattern"])},
                        expect={"matches": True},
                    )
                ],
            ),
            detail=dict(issue),
        )


def _resolve(context: Context, patterns: list[str]) -> list[str]:
    resolved: list[str] = []
    for pattern in patterns:
        for name in context.target.glob(pattern):
            if name not in resolved and context.target.exists(name):
                resolved.append(name)
    return sorted(resolved)


@dataclass(frozen=True)
class _Source:
    """One source file, with a copy that holds only its code.

    ``code`` is as long as ``content``, with comments and the insides of string and regular
    expression literals blanked. ``strings`` spans the insides of the string literals, in order,
    and ``patterns`` maps the opening slash of each regular expression to its closing one.
    A page is read as one literal between its scripts; ``texts`` holds where those start.

    The cached indexes are built once, so reading a large file stays linear.
    """

    name: str
    content: str
    dialect: str
    code: str
    strings: list[tuple[int, int]]
    patterns: dict[int, int]
    texts: frozenset[int] = frozenset()

    @cached_property
    def newlines(self) -> list[int]:
        return [match.start() for match in re.finditer("\n", self.content)]

    @cached_property
    def string_starts(self) -> list[int]:
        return [start for start, _ in self.strings]

    @cached_property
    def string_ends(self) -> list[int]:
        return [end for _, end in self.strings]

    @cached_property
    def blocks(self) -> tuple[list[int], list[int], dict[int, int]]:
        """Where the innermost brace block changes, which it then is, and each one's parent.

        A block is named by the position of its opening brace, or of its `def` or `class` in
        Python; -1 is the whole file, the only block of Lisp definitions.
        """
        changes, inner = [0], [-1]
        parents: dict[int, int] = {}
        if self.dialect == "python":
            # A def or class body is a block, told by its indentation.
            open_blocks = [(-1, -1)]
            for match in re.finditer(r"(?m)^([ \t]*)(?=[^\s)\]}])", self.code):
                indent = len(match[1])
                while indent <= open_blocks[-1][0]:
                    open_blocks.pop()
                changes.append(match.start())
                inner.append(open_blocks[-1][1])
                head = re.compile(r"(?:async[ \t]+)?(?:def|class)\b").match(self.code, match.end())
                if head:
                    parents[match.start()] = open_blocks[-1][1]
                    open_blocks.append((indent, match.start()))
                    changes.append(head.end())
                    inner.append(match.start())
        elif self.dialect == "c":
            stack = [-1]
            for match in re.finditer(r"[{}]", self.code):
                if match.group() == "{":
                    parents[match.start()] = stack[-1]
                    stack.append(match.start())
                elif len(stack) > 1:
                    stack.pop()
                changes.append(match.start() + 1)
                inner.append(stack[-1])
        return changes, inner, parents

    def block_at(self, position: int) -> int:
        changes, inner, _ = self.blocks
        return inner[bisect_right(changes, position) - 1]

    @cached_property
    def declarations(self) -> dict[str, dict[int, list[tuple[int, int, str]]]]:
        """Per name and block, where it is declared, where the name ends and how it ends."""
        found: dict[str, dict[int, list[tuple[int, int, str]]]] = {}
        for match in DECLARATIONS[self.dialect].finditer(self.code):
            if self.dialect == "lisp":
                kind = "lisp"
            elif self.dialect == "python":
                kind = "indented" if match["value"] is None else "assignment"
            else:
                kind = "block" if match["value"] is None else "statement"
            places = found.setdefault(match["name"], {})
            entry = (match.start(), match.end("name"), kind)
            places.setdefault(self.block_at(match.start()), []).append(entry)
        return found

    def visible(self, name: str, position: int) -> tuple[str, int] | None:
        """The name and the innermost block around position that declares it."""
        places = self.declarations.get(name)
        if not places:
            return None
        block = self.block_at(position)
        while block not in places:
            if block < 0:
                return None
            block = self.blocks[2][block]
        return name, block

    @cached_property
    def maps(self) -> list[tuple[int, int, int]]:
        """Each declared map: where it is declared and where its literal opens and closes."""
        found = []
        for places in self.declarations.values():
            for start, after, kind in (item for items in places.values() for item in items):
                value = kind in ("statement", "assignment") and MAP_VALUE.match(self.code, after)
                if value:
                    found.append((start, value.end(), _until(self.code, value.end() + 1)))
        return sorted(found)

    @cached_property
    def replacements(self) -> list[tuple[int, int, frozenset[str]]]:
        """The replacement argument of each replace call, with what its pattern can match.

        Only calls with a pattern that this file shows are listed.
        """
        found: list[tuple[int, int, frozenset[str]]] = []
        calls = REPLACE_CALL.get(self.dialect)
        for call in calls.finditer(self.code) if calls else ():
            position = call.end()
            # `re.sub(pattern, new, s)`; otherwise `s.replace(pattern, new)`.
            if self.dialect == "c" or call["object"] == "re":
                first = _until(self.code, position, ",")
                pattern = _pattern_at(self, position)
                position = first + 1
            else:
                pattern = _named_pattern(self, self.visible(call["object"], call.start()))
            if pattern is not None:
                end = _until(self.code, position, ",")
                found.append((position, end, _matched(pattern)))
        return sorted(found)

    @cached_property
    def named_patterns(self) -> dict[tuple[str, int], str | None]:
        return {}

    @cached_property
    def reached(self) -> dict[tuple[str, int], frozenset[str]]:
        """What each name solved so far stands for."""
        return {}


#: One reading of a definition: the characters it holds itself, and the names it refers to,
#: each with the characters that can be reached through that use.
_Node = tuple[frozenset[str], list[tuple[tuple[str, int], frozenset[str]]]]


@dataclass(frozen=True)
class _Definition:
    """One definition of an escaper and the characters its string literals handle.

    ``escapes`` are those written as entities and ``script_escapes`` as JavaScript escapes.
    ``alias`` is the name it stands for when it only names something else.
    """

    defined_in: str
    line: int
    escapes: frozenset[str]
    alias: str | None = None
    script_escapes: frozenset[str] = frozenset()


def _lex(name: str, content: str) -> _Source:
    """Separate code from comments and literals. A lexical reading, not a parser."""
    lowered = name.lower()
    if lowered.endswith(PAGE_SUFFIXES) or PAGE_START.match(content):
        return _lex_page(name, content)
    if lowered.endswith(LISP_SUFFIXES):
        return _lex_code(name, content, "lisp")
    return _lex_code(name, content, "python" if lowered.endswith(".py") else "c")


def _lex_code(name: str, content: str, dialect: str) -> _Source:
    """Read a file, or the script block of a page, as code of one dialect."""
    line_comment = {"lisp": ";", "python": "#", "c": "//"}[dialect]
    code = list(content)
    strings: list[tuple[int, int]] = []
    patterns: dict[int, int] = {}
    #: For each open template interpolation, how many braces are open inside it.
    templates: list[int] = []
    #: For each open round bracket, whether it heads an if, while, for or with.
    brackets: list[bool] = []
    after_condition = False

    def blank(start: int, end: int) -> None:
        for position in range(start, end):
            if code[position] != "\n":
                code[position] = " "

    index, size = 0, len(content)
    while index < size:
        char = content[index]
        if content.startswith(line_comment, index):
            end = content.find("\n", index)
            end = size if end < 0 else end
            blank(index, end)
            index = end
        elif dialect == "python" and content.startswith("\\\n", index):
            # The statement goes on in the next line, so to the code this is one line.
            code[index : index + 2] = "  "
            index += 2
        elif dialect == "c" and content.startswith("/*", index):
            end = content.find("*/", index + 2)
            end = size if end < 0 else end + 2
            blank(index, end)
            index = end
        elif (
            dialect == "c"
            and char == "/"
            and _regex_may_start(content, code, index, after_condition)
        ):
            closing = _closing(content, index + 1, "/", multiline=False, classes=True)
            if closing is None:
                index += 1
                continue
            patterns[index] = closing
            blank(index + 1, closing)
            index = closing + 1
        elif char == '"' or (char == "'" and dialect != "lisp"):
            triple = dialect == "python" and content.startswith(char * 3, index)
            quote = char * 3 if triple else char
            start = index + len(quote)
            multiline = triple or dialect == "lisp"
            closing = _closing(content, start, quote, multiline=multiline)
            if closing is None:
                if not multiline:
                    # An apostrophe in prose, not the start of a string.
                    index += 1
                    continue
                closing = size
            # A docstring describes the code, as a comment does.
            before = "".join(code[max(0, index - 500) : index])
            if not (triple and re.search(r":[ \t]*\n\s*[rRuU]?$", before)):
                strings.append((start, closing))
            blank(start, closing)
            index = closing + len(quote)
        elif dialect == "c" and (char == "`" or (char == "}" and templates[-1:] == [0])):
            if char == "}":
                templates.pop()
            end = index + 1
            while end < size and content[end] != "`" and not content.startswith("${", end):
                end += 2 if content[end] == "\\" else 1
            end = min(end, size)
            strings.append((index + 1, end))
            blank(index + 1, end)
            if content.startswith("${", end):
                templates.append(0)
                index = end + 2
            else:
                index = end + 1
        else:
            if templates and char in "{}":
                templates[-1] += 1 if char == "{" else -1
            elif char == "(":
                brackets.append(_opens_condition(code, index))
            elif char == ")":
                after_condition = brackets.pop() if brackets else False
            index += 1
    return _Source(name, content, dialect, "".join(code), strings, patterns)


def _lex_page(name: str, content: str) -> _Source:
    """Read a page as one long literal, except for the code in its script blocks."""
    code = "\n".join(" " * len(line) for line in content.split("\n"))
    pieces: list[str] = []
    strings: list[tuple[int, int]] = []
    patterns: dict[int, int] = {}
    texts: set[int] = set()
    position = 0
    for block in SCRIPT_BLOCK.finditer(content):
        if TEXT_TYPE.search(block[1]):
            continue
        start, end = block.span(2)
        script = _lex_code(name, content[start:end], "c")
        texts.add(position)
        strings.append((position, start))
        strings += [(first + start, last + start) for first, last in script.strings]
        patterns |= {first + start: last + start for first, last in script.patterns.items()}
        pieces += [code[position:start], script.code]
        position = end
    texts.add(position)
    strings.append((position, len(content)))
    pieces.append(code[position:])
    return _Source(name, content, "c", "".join(pieces), strings, patterns, frozenset(texts))


def _regex_may_start(content: str, code: list[str], index: int, after_condition: bool) -> bool:
    """Whether a slash here opens a JavaScript regular expression rather than divides.

    ``after_condition`` tells whether the last round bracket to close ended the head of an if,
    while, for or with.
    """
    before = index - 1
    while before >= 0 and code[before].isspace():
        before -= 1
    # `{value} />` closes a JSX tag, while `(/>/g` is a regular expression.
    if before >= 0 and code[before] == "}" and content.startswith("/>", index):
        return False
    if before < 0 or code[before] in "(,=:[!&|?{};+-*%^~>}":
        return True
    # A statement follows the condition of `if (x)`, while `half(x) / 2` divides.
    if code[before] == ")":
        return after_condition
    word = "".join(code[max(0, before - 10) : before + 1])
    keywords = (
        "return|typeof|case|of|in|throw|else|do|yield|await|void|delete|new|instanceof"
        "|break|continue|debugger"
    )
    return re.search(rf"(?<![\w$.])(?:{keywords})$", word) is not None


def _opens_condition(code: list[str], index: int) -> bool:
    """Whether the bracket at index opens the head of an if, while, for or with."""
    head = "".join(code[max(0, index - 20) : index]).rstrip()
    return re.search(r"(?<![\w$.])(?:if|while|for|with|await)$", head) is not None


def _closing(
    content: str, start: int, quote: str, *, multiline: bool, classes: bool = False
) -> int | None:
    """Where the literal opened before start closes, or None when it does not."""
    index = start
    in_class = False
    while index < len(content):
        char = content[index]
        if char == "\\":
            index += 2
            continue
        if char == "\n" and not multiline:
            return None
        if classes and char in "[]":
            in_class = char == "["
        elif not in_class and content.startswith(quote, index):
            return index
        index += 1
    return None


def _until(code: str, start: int, stop: str = "") -> int:
    """The first stop character or unmatched closing bracket from start, within the window."""
    depth = 0
    end = min(len(code), start + BODY_WINDOW)
    for index in range(start, end):
        char = code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if not depth:
                return index
            depth -= 1
        elif not depth and char in stop:
            return index
    return end


def _boundary(code: str, start: int, end: int, kind: str) -> int | None:
    """Where the definition's own brackets or statement close before end, or None."""
    depth = angle = 0
    body = assigned = False
    for index in range(start, end):
        char = code[index]
        if char in "([{":
            if char == "{" and depth == 0:
                # `): {a} {` and `<T extends {a}>` hold types in braces, not the body.
                body = body or not _in_type(code, start, index)
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                return index
            if depth:
                continue
            if kind == "lisp" or (kind == "block" and char == "}" and body):
                return index + 1
            # `} function cell` starts another statement without a semicolon.
            if kind == "statement" and char == "}" and NEXT_STATEMENT.match(code, index + 1, end):
                return index + 1
        elif depth == 0 and kind == "statement":
            assigned = assigned or char == "="
            # `= <T, U>(a: T) =>` separates type parameters, not statements.
            if char == "<" and (angle or _last_before(code, start, index) == "="):
                angle += 1
            elif char == ">" and angle and code[index - 1] != "=":
                angle -= 1
            if char == ";" or (char == "," and assigned and not angle):
                return index + 1
        elif depth == 0 and kind == "assignment" and char == ";":
            return index + 1
    return None


def _last_before(code: str, start: int, index: int) -> str:
    """The last character before index that is not a space, or "" when there is none."""
    index -= 1
    while index >= start and code[index].isspace():
        index -= 1
    return code[index] if index >= start else ""


def _in_type(code: str, start: int, index: int) -> bool:
    """Whether a brace at index opens a type rather than a body."""
    index -= 1
    while index >= start and code[index].isspace():
        index -= 1
    if index < start:
        return False
    return code[index] in ":<|&=," or code[max(start, index - 7) : index + 1].endswith("extends")


def _extent(source: _Source, start: int, kind: str) -> int:
    """Where the definition that starts here ends.

    It is its first line and the following lines that are blank, indented deeper, hold only
    closing brackets or start with `{`, `)` or `]`, at most BODY_WINDOW characters. It ends
    sooner where its body or statement closes, whatever else stands on that line.
    """
    content = source.content
    limit = min(len(content), start + BODY_WINDOW)
    newlines = source.newlines
    number = bisect_left(newlines, start)
    position = newlines[number - 1] + 1 if number else 0
    indent = 0
    while content[position + indent : position + indent + 1] in (" ", "\t"):
        indent += 1
    end = newlines[number] if number < len(newlines) else len(content)
    while end < limit:
        number += 1
        following = newlines[number] if number < len(newlines) else len(content)
        # Only the part inside the window is read, so one long line is not copied each time.
        line = content[end + 1 : min(following, end + 1 + BODY_WINDOW)]
        deeper = len(line) - len(line.lstrip(" \t")) > indent
        rest = source.code[end + 1 : end + 1 + len(line)].strip()
        # `{`, `) -> str:` and `): string {` on a line of their own belong to the head.
        if not deeper and rest[:1] not in (")", "]", "{") and rest.strip(")]};,"):
            break
        end = following
    end = min(end, limit)
    closed = _boundary(source.code, start, end, kind)
    return end if closed is None else closed


def _literal_value(source: _Source, first: int, text: str) -> str:
    """What the literal text that starts at first stands for, once its escapes are read."""
    python = source.dialect == "python"
    if python and re.search(
        r"""[rR][bBfF]?["']{1,3}$""", source.content[max(0, first - 5) : first]
    ):
        return text

    def read(match: re.Match[str]) -> str:
        number = match[1] or match[2]
        if number:
            return chr(int(number, 16))
        # Python keeps the backslash of an escape it does not know.
        return match[0] if python and match[3] not in "\\'\"" else str(match[3])

    return LITERAL_ESCAPE.sub(read, text)


def _script_escapes(source: _Source, first: int, last: int) -> set[str]:
    """The characters that the literal between first and last writes as JavaScript escapes."""
    before = source.code[max(0, first - 30) : first]
    if source.dialect == "python" and re.search(
        r"""\bre\.(?:subn?|compile)\(\s*[rRbB]*["']+$""", before
    ):
        # A regular expression says what to look for, not what to write.
        return set()
    value = _literal_value(source, first, source.content[first:last]).lower()
    found = {
        character
        for character, forms in SCRIPT_FORMS.items()
        if any(form in value for form in forms)
    }
    index = bisect_right(source.replacements, first, key=lambda call: call[0]) - 1
    if index >= 0 and first < source.replacements[index][1]:
        # `"\\$&"`, or a callback's `"\\" + c` and `\\${c}`.
        backslashed = BACKSLASHED_MATCH.get(source.dialect)
        joined = value.endswith("\\") and not value.endswith("\\\\")
        if (backslashed and backslashed.search(value)) or (
            joined and re.match(r"""["'`]?\s*\+|\$\{""", source.content[last : last + 20])
        ):
            found |= {"'", "\\"}
    return found


def _entities(source: _Source, start: int, end: int) -> list[tuple[int, str]]:
    """Each escape in a string literal between start and end: where it is, and what it handles.

    An entity handles its character, a JavaScript escape its character after ``SCRIPT``.
    """
    found: list[tuple[int, str]] = []
    for index in range(bisect_right(source.string_ends, start), len(source.strings)):
        first, last = source.strings[index]
        if first >= end:
            break
        first, last = max(first, start), min(last, end)
        text = source.content[first:last].lower()
        found.extend(
            (first, character)
            for character, forms in ENTITY_FORMS.items()
            if any(form in text for form in forms)
        )
        found.extend((first, SCRIPT + item) for item in _script_escapes(source, first, last))
    return found


def _bound_names(code: str, dialect: str) -> set[str]:
    """Names a definition binds itself, which therefore do not refer to a constant."""
    if dialect == "lisp":
        bound = set(re.findall(r"\(let\s*\(\s*([^\s()]+)", code))
        for group in re.findall(r"\((?:defun\s+[^\s()]+|lambda|fn)\s*\(([^()]*)\)", code):
            bound.update(group.split())
        return bound
    bound = set(re.findall(r"(?<![\w$.])(?:const|let|var)\s+([A-Za-z_$][\w$]*)", code))
    bound.update(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=>", code))
    groups = re.findall(r"(?:\bfunction\b|\bdef\b)[^()]*\(([^()]*(?:\([^()]*\)[^()]*)*)\)", code)
    groups += re.findall(r"\(([^()]*)\)\s*(?::[^=()]*)?=>", code)
    groups += re.findall(r"\blambda\b([^:]*):", code)
    if dialect == "python":
        for pattern in PYTHON_LOCALS:
            for names in re.findall(pattern, code, re.MULTILINE):
                bound.update(re.findall(r"[A-Za-z_]\w*", names))
    for group in groups:
        bound.update(re.findall(r"(?:^|[,{\[])\s*[*.]*([A-Za-z_$][\w$]*)", group.strip()))
    return bound


def _matched(pattern: str) -> frozenset[str]:
    """The characters that a regular expression can match, all of them if it cannot be told."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            compiled = re.compile(pattern)
    except (re.error, OverflowError, RecursionError):
        return EVERY
    matched = [character for character in CHARACTERS if compiled.search(character)]
    return frozenset(matched) | {SCRIPT + character for character in matched}


def _literal_pattern(source: _Source, position: int) -> str | None:
    """The regular expression written at position: a JavaScript literal or a Python string."""
    closing = source.patterns.get(position)
    if closing is not None:
        return source.content[position + 1 : closing]
    literal = source.dialect == "python" and STRING_LITERAL.match(source.content, position)
    if not literal:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return str(ast.literal_eval(literal.group()))
    except (SyntaxError, ValueError):
        return None


def _named_pattern(source: _Source, key: tuple[str, int] | None) -> str | None:
    """The regular expression that a declared name holds, looked up once."""
    if key is None:
        return None
    if key not in source.named_patterns:
        written = (
            _literal_pattern(source, value.end())
            for _, after, _ in source.declarations[key[0]][key[1]]
            if (value := PATTERN_VALUE.match(source.code, after))
        )
        source.named_patterns[key] = next((item for item in written if item is not None), None)
    return source.named_patterns[key]


def _pattern_at(source: _Source, position: int) -> str | None:
    """The regular expression written or named at position, if this file shows it."""
    written = _literal_pattern(source, position)
    named = written is None and NAMED_ARGUMENT.match(source.code, position)
    if not named:
        return written
    return _named_pattern(source, source.visible(named[1], position))


def _node(source: _Source, start: int, end: int) -> _Node:
    """Read the definition between start and end.

    A local map counts only where its name is used. What stands in a replacement argument
    counts only for the characters that the call's pattern can match.
    """
    identifier = (
        r"[^\s()\[\]{}\"';`,]+" if source.dialect == "lisp" else r"(?<![\w$])[A-Za-z_$][\w$]*"
    )
    body = source.code[start:end]
    bound = _bound_names(body, source.dialect)
    first = bisect_left(source.replacements, (start,))
    calls = source.replacements[first : bisect_left(source.replacements, (end,))]
    maps = source.maps[bisect_right(source.maps, (start, end)) : bisect_left(source.maps, (end,))]

    def reachable(position: int) -> frozenset[str] | None:
        """What can be reached through position, or None inside a local map."""
        if any(opening <= position <= closing for at, opening, closing in maps if at > start):
            return None
        found = EVERY
        for first, last, characters in calls:
            if first <= position < last:
                found &= characters
        return found

    own = frozenset(
        character
        for position, character in _entities(source, start, end)
        if character in (reachable(position) or ())
    )
    used: dict[tuple[str, int], frozenset[str]] = {}
    for match in re.compile(identifier).finditer(body):
        name = match.group()
        if name not in source.declarations:
            continue
        # A property is not a name of this file; a spread of one is.
        dot = match.start() - 1
        if dot >= 0 and body[dot] == "\n":
            dot -= 1
        if dot >= 0 and body[dot] == "." and body[max(0, dot - 2) : dot] != "..":
            continue
        position = start + match.start()
        key = source.visible(name, position)
        through = reachable(position)
        if key is None or through is None:
            continue
        places = source.declarations[name][key[1]]
        before = bisect_left(places, (position + 1,)) - 1
        if before >= 0 and places[before][1] == position + len(name):
            # Declaring a name is not using it.
            continue
        # A declaration inside this definition is its own local, whatever else binds the name.
        later = bisect_left(places, (start + 1,))
        local = later < len(places) and places[later][0] < end
        if local or name not in bound:
            used[key] = used.get(key, frozenset()) | through
    return own, sorted(used.items())


def _declared(source: _Source, key: tuple[str, int]) -> list[_Node]:
    """Read every declaration of a name that stands in one block."""
    return [
        _node(source, start, _extent(source, start, kind))
        for start, _, kind in source.declarations[key[0]][key[1]]
    ]


def _value(source: _Source, node: _Node) -> frozenset[str]:
    own, used = node
    for key, through in used:
        own |= source.reached.get(key, frozenset()) & through
    return own


def _solve(source: _Source, names: list[tuple[str, int]]) -> None:
    """Work out what these names, and all they refer to in turn, stand for.

    Every declaration in one block has to handle a character. The values only grow until none
    changes, so names that refer to each other in a circle add nothing of their own.
    """
    nodes: dict[tuple[str, int], list[_Node]] = {}
    users: dict[tuple[str, int], set[tuple[str, int]]] = {}
    unread = list(names)
    while unread:
        key = unread.pop()
        if key in nodes or key in source.reached:
            continue
        nodes[key] = _declared(source, key)
        for _, used in nodes[key]:
            for other, _ in used:
                users.setdefault(other, set()).add(key)
                unread.append(other)
    source.reached.update(dict.fromkeys(nodes, frozenset()))
    pending = dict.fromkeys(nodes)
    while pending:
        key = pending.popitem()[0]
        value = frozenset.intersection(*(_value(source, node) for node in nodes[key]))
        if value != source.reached[key]:
            source.reached[key] = value
            pending.update(dict.fromkeys(user for user in users.get(key, ()) if user in nodes))


def _alias(source: _Source, position: int, after: int) -> str | None:
    """The last part of the name that a definition only names, unless this file declares it."""
    value = source.dialect == "c" and ALIAS.match(source.code, after)
    if not value:
        return None
    plain = "." not in source.code[after : value.start("last")]
    return None if plain and source.visible(value["last"], position) else value["last"]


def _definitions(source: _Source, function: str) -> list[_Definition]:
    """Every definition of an escaper in one file, looked up by the last part of its name."""
    name = re.split(r"[/.]", function)[-1] or function
    found: dict[int, _Node] = {}
    aliases: dict[int, str | None] = {}
    for form in DEFINITION_FORMS:
        keyword = form.removesuffix("{name}").strip()
        before = "" if keyword.startswith("(") else r"(?<![\w$.\-])"
        pattern = (
            rf"{before}{re.escape(keyword)}\s+(?:[\w$\-]+[/.])*{re.escape(name)}(?![\w$\-?!*/.])"
        )
        for match in re.finditer(pattern, source.code):
            start = match.start()
            if source.dialect == "lisp" or keyword.startswith("("):
                kind = "lisp"
                if source.code[start - 1 : start] == "(":
                    start -= 1
            elif keyword == "def":
                kind = "indented"
            else:
                kind = "block" if keyword == "function" else "statement"
            found[start] = _node(source, start, _extent(source, start, kind))
            if kind == "statement":
                aliases[start] = _alias(source, start, match.end())
    _solve(source, [key for _, used in found.values() for key, _ in used])
    result = []
    for start in sorted(found):
        handled = _value(source, found[start])
        result.append(
            _Definition(
                source.name,
                bisect_left(source.newlines, start) + 1,
                handled & frozenset(ENTITY_FORMS),
                aliases.get(start),
                frozenset(item[len(SCRIPT) :] for item in handled if item.startswith(SCRIPT)),
            )
        )
    return result


def _follow_aliases(
    lexed: list[_Source], definitions: dict[str, list[_Definition]]
) -> dict[str, list[_Definition]]:
    """Give each alias what the definitions it stands for handle, each of them.

    One that leads to no definition keeps what its own text shows.
    """
    named: dict[str, list[_Definition]] = {}

    def follow(item: _Definition) -> _Definition:
        if item.alias is None:
            return item
        unread, seen, ends = [item.alias], set(), []
        while unread:
            name = unread.pop()
            if name in seen:
                continue
            seen.add(name)
            if name not in named:
                named[name] = [end for source in lexed for end in _definitions(source, name)]
            unread += [end.alias for end in named[name] if end.alias]
            ends += [end for end in named[name] if not end.alias]
        if not ends:
            return item
        escapes, scripts = _handled(ends)
        return replace(item, escapes=escapes, script_escapes=scripts)

    return {name: [follow(item) for item in found] for name, found in definitions.items()}


def _handled(definitions: list[_Definition]) -> tuple[frozenset[str], frozenset[str]]:
    """The entity and the script escapes that every one of these definitions writes."""
    return (
        frozenset.intersection(*(item.escapes for item in definitions)),
        frozenset.intersection(*(item.script_escapes for item in definitions)),
    )


def _coverage(definitions: list[_Definition]) -> dict[str, Any]:
    """Evidence for one escaper: a character counts only if every definition handles it."""
    handled, scripts = _handled(definitions)
    return {
        "escapes": sorted(handled),
        "script_escapes": sorted(scripts),
        "missing": sorted(set(ENTITY_FORMS) - handled),
        "definitions": [
            {
                "defined_in": item.defined_in,
                "line": item.line,
                "escapes": sorted(item.escapes),
                "script_escapes": sorted(item.script_escapes),
            }
            for item in definitions
        ],
    }


def _handler_values(source: _Source, attribute: re.Match[str]) -> Iterator[tuple[int, str]]:
    """Each value inside a single-quoted string of one handler: where it ends, and its code.

    The constants in that code are blank. The handler is read through the literals and the
    code that build it, to the quote that closes its attribute, and no further than
    BODY_WINDOW characters.
    """
    content = source.content
    escaped = attribute.group().endswith('\\"')
    #: What ends the string or comment that is open in the script.
    inside = ""
    for kind, position, end in _segments(source, attribute.end()):
        if kind == "code":
            code = source.code[position:end]
            if inside == "'" and CODE_NAME.search(code):
                yield end, code
            continue
        while found := TEXT_MARK.search(content, position, end):
            position = found.end()
            if found["value"] or found["tag"]:
                position, value = _placeholder(content, found, end)
                if found["value"] and inside == "'":
                    yield position, CONSTANT.sub("''", value)
                continue
            mark = found["comment"] or found["quote"] or ('"' if found["double"] else "'")
            slashes = len(found["slashes"] or "")
            if found["quote"] == '"':
                if slashes == int(escaped):
                    return
            elif mark == "\\n":
                # The line end that a literal writes. In a page these are two characters.
                inside = "" if inside == "\n" and kind == "literal" else inside
            # A backslash that reaches the script keeps the quote in its string.
            elif not (slashes if kind == "text" else slashes // 2) % 2:
                if inside:
                    inside = "" if mark == inside else inside
                elif mark not in ("*/", "\n"):
                    inside = COMMENTS.get(mark, mark)


def _placeholder(content: str, found: re.Match[str], end: int) -> tuple[int, str]:
    """Where a placeholder or a tag ends, and what stands in it.

    A placeholder that does not close holds all that follows, a tag nothing.
    """
    token, start = found.group(), found.end()
    if token == "%s":
        return start, token
    if token == "${":
        closing = min(_until(content, start), end)
        return min(closing + 1, end), content[start:closing]
    closing = content.find(CLOSERS[token], start, end)
    if closing < 0:
        closing = end if found["value"] else start
        return closing, content[start:closing]
    return closing + 2, content[start:closing]


def _segments(source: _Source, start: int) -> Iterator[tuple[str, int, int]]:
    """What builds the text from start on, in order: literals, and the code that joins them.

    Text that no host language escapes comes as "text": that of a page, the value of an
    attribute that is a literal itself, and all where the reading found no literal.
    """
    limit = min(len(source.content), start + BODY_WINDOW)
    index = bisect_left(source.string_ends, start)
    first, last = source.strings[index] if index < len(source.strings) else (limit, limit)
    if first >= start or first in source.texts:
        yield "text", start, limit if first > start else min(last, limit)
        return
    position = start
    while True:
        yield "literal", position, min(last, limit)
        if last >= limit:
            return
        end, index = _code_end(source, last, index + 1, limit)
        joined = index < len(source.strings) and end < limit and source.strings[index][0] == end
        code = source.code[last:end]
        while not JOIN.match(code) and (method := METHOD.match(code)):
            code = code[_until(code, method.end()) + 1 :]
        join = source.dialect == "lisp" or JOIN.match(code)
        if not join and (not joined or CODE_NAME.search(code)):
            return
        if joined or join is True or (join and not join["comma"]):
            yield "code", end - len(code), end
        if not joined:
            return
        position, last = source.strings[index]


def _code_end(source: _Source, start: int, index: int, limit: int) -> tuple[int, int]:
    """Where the code from start ends, and the first literal from index on that is not in it.

    It ends at a literal outside its brackets, or with its statement. A bracket that closes
    around the literal before, as in `wrap("...") + id`, does not end it.
    """
    depth = 0
    position = start
    while True:
        first, last = source.strings[index] if index < len(source.strings) else (limit, limit)
        for mark in CODE_MARK.finditer(source.code, position, min(first, limit)):
            char, at = mark.group(), mark.start()
            if char in "([{":
                if char == "(" and not depth and source.code.endswith(".concat", start, at):
                    continue
                if char == "{" and not depth and not source.code.endswith("$", start, at):
                    return at, index
                depth += 1
            elif depth:
                depth -= char in ")]}"
            elif char == "\n":
                if _line_ends_statement(source, at):
                    return at, index
            elif char not in ")]" or source.dialect == "lisp":
                return at, index
        if first >= limit:
            return limit, index
        if not depth and not SEPARATOR.match(source.code, last):
            return first, index
        position, index = last, index + 1


def _line_ends_statement(source: _Source, position: int) -> bool:
    """Whether the line end at position, outside every bracket, ends the statement."""
    if source.dialect == "lisp":
        return False
    before = source.code[max(0, position - 200) : position].rstrip()
    after = source.code[position : position + 200].lstrip()
    return before[-1:] not in tuple(OPERATORS + "([{\\") and after[:1] not in tuple(
        OPERATORS + ")]\"'`"
    )


def _parts(code: str, dialect: str) -> list[str]:
    """The parts of an expression that can each be its result or be joined into it.

    They are the terms of a sum and the results of a condition, not the condition itself.
    What is given to any other call belongs to that call.
    """
    code = code.strip()
    if dialect == "lisp":
        return _lisp_parts(code)
    if code.startswith("${"):
        code = code[2:].removesuffix("}").strip()
    while code.startswith("(") and _until(code, 1) == len(code) - 1:
        code = code[1:-1].strip()
    results: list[str] = []
    branch: list[str] = []
    operands: list[str] = []
    start = depth = 0
    for mark in PART_MARK.finditer(code):
        token = mark.group()
        if token in tuple("([{") or (depth and token == ".concat("):
            depth += 1
        elif depth:
            depth -= token in tuple(")]}")
        else:
            operands.append(code[start : mark.start()])
            start = mark.end()
            if token in ENDS_GUARD:
                operands = []
            elif token in ENDS_ALTERNATIVE:
                branch, operands = branch + operands, []
            elif token in ENDS_CONDITION:
                branch, operands = [], []
            elif token in ENDS_BRANCH:
                results, branch, operands = results + branch + operands, [], []
    if not start and code[:1] == code[-1:] == "`":
        while (start := code.find("${", start)) >= 0:
            end = _until(code, start + 2)
            results.append(code[start + 2 : end])
            start = end
        return results
    return [*results, *branch, *operands, code[start:]]


def _lisp_parts(code: str) -> list[str]:
    """The same for the forms in a stretch of Lisp code."""
    head = re.match(r"\(\s*([^\s()]+)", code)
    joined = head is not None and _until(code, 1) == len(code) - 1
    if head and joined and (head[1] in LISP_JOINS or head[1] == "if"):
        code = code[head.end() : -1]
    elif joined:
        return [code]
    forms: list[str] = []
    start = depth = 0
    for mark in re.finditer(r"[()]|[^\s()]+", code):
        if not depth:
            start = mark.start()
        depth += {"(": 1, ")": -1}.get(mark.group(), 0)
        if not depth:
            forms.append(code[start : mark.end()])
    return forms[1:] if head and joined and head[1] == "if" else forms


def _unescaped(code: str, dialect: str, functions: list[str]) -> bool:
    """Whether part of a value reaches its string without passing through an escaper."""
    waiting = [(code.strip(), 0)]
    while waiting:
        code, level = waiting.pop()
        parts = [part.strip() for part in _parts(code, dialect)] if level < PART_LEVELS else [code]
        if parts != [code]:
            waiting += [(part, level + 1) for part in parts]
        elif CODE_NAME.search(code) and not any(
            re.search(rf"\b{re.escape(name)}\b", code) for name in functions
        ):
            return True
    return False


class _Use(NamedTuple):
    """One escaper named in a value, what it is applied to, and what its definitions handle."""

    function: str
    at: int
    start: int
    end: int
    definitions: list[_Definition]
    escapes: frozenset[str]
    scripts: frozenset[str]


def _chains(
    source: _Source,
    value: str,
    functions: list[str],
    definitions: dict[str, list[_Definition]],
) -> list[tuple[list[_Use], list[str]]]:
    """The escapers in a value, grouped by the outermost call.

    Each group comes with the names in it that no declared source defines.
    """
    named: dict[int, tuple[int, str]] = {}
    for function in functions:
        for match in re.finditer(rf"\b{re.escape(function)}\b", value):
            # `esc` and `view/esc` name one escaper, so they end at one place.
            named.setdefault(match.end(), (match.start(), function))
    chains: list[tuple[list[_Use], list[str]]] = []
    reach = -1
    for after, (start, function) in sorted(named.items()):
        at = start
        if source.dialect != "lisp" and re.search(r"(?<!\|)\|\s*$", value[:start]):
            # A template filter is applied to everything before it.
            start, end = 0, after
        else:
            opening = source.dialect != "lisp" and re.compile(r"\s*\(").match(value, after)
            end = _until(value, opening.end() if opening else after)
        if start >= reach:
            chains.append(([], []))
        reach = max(reach, end)
        uses, unread = chains[-1]
        everywhere = definitions.get(function)
        if not everywhere:
            unread.append(function)
            continue
        applicable = [item for item in everywhere if item.defined_in == source.name] or everywhere
        uses.append(_Use(function, at, start, end, applicable, *_handled(applicable)))
    return chains


def _faults(uses: list[_Use], unread: bool) -> list[tuple[str, _Use, list[str]]]:
    """Why one value can leave its string: the reason, the escaper and what it leaves.

    The order of the replacements inside one escaper is not read, so one that writes a
    character both ways is taken to write it correctly.
    """
    scripted = [use for use in uses if "'" in use.scripts]
    entities = [use for use in uses if "'" in use.escapes and "'" not in use.scripts]
    if not scripted:
        if entities and not unread:
            return [("entity", entities[0], [])]
        return [("quote", use, []) for use in uses if "'" not in use.escapes]
    if unread:
        # What is not read may supply what is missing.
        return []
    full = [use for use in scripted if "\\" in use.scripts]
    if not full:
        return [("backslash", scripted[0], [])]
    first = min(full, key=lambda use: use.end - use.start)
    # An entity written before the script escape hides the quote from it.
    hidden = [use for use in entities if first.start <= use.at < first.end]
    if hidden:
        return [("entity", hidden[0], [])]
    left = [
        name
        for character, name in (("&", "ampersand"), ('"', "double quote"))
        if not any(character in use.escapes | use.scripts for use in uses)
    ]
    return [("others", first, left)] if left else []


def _mismatch(reason: str, use: _Use, left: list[str], where: str) -> tuple[str, str]:
    """The title and summary of one escaper that does not fit a script string."""
    function = use.function
    defined = next(
        (item for item in use.definitions if "'" not in item.escapes), use.definitions[0]
    )
    origin = f"(defined at {defined.defined_in}:{defined.line})"
    placed = (
        f"At {where} its output is placed inside a single-quoted JavaScript string in an "
        "event-handler attribute."
    )
    if reason == "quote":
        # A recorded finding is recognised by this summary, so it must not change.
        return (
            (
                f"`{function}` does not escape the single quote but is used inside a JavaScript "
                "string literal"
            ),
            (
                f"`{function}` escapes {', '.join(sorted(use.escapes))} and not the single "
                f"quote {origin}. {placed} The HTML parser decodes the "
                "attribute before JavaScript parses it, so a single quote in the value "
                "terminates the string literal and everything after it becomes code. "
                "Escaping the double quote prevents breaking out of the attribute; it "
                "does not prevent breaking out of the string."
            ),
        )
    if reason == "entity":
        return (
            (
                f"`{function}` writes the single quote as an HTML entity, which does not "
                "protect a JavaScript string in an event handler"
            ),
            (
                f"`{function}` writes the single quote as an HTML entity {origin}. {placed} The "
                "browser decodes the attribute before the script runs, so the entity turns back "
                "into a quote: a quote in an attacker's value ends the string and the rest runs "
                "as code."
            ),
        )
    if reason == "backslash":
        return (
            (
                f"`{function}` escapes the single quote but not the backslash, so a value can "
                "still "
                "end a JavaScript string"
            ),
            (
                f"`{function}` writes a JavaScript escape for the single quote and none for the "
                f"backslash {origin}. {placed} A backslash in an attacker's value, put before a "
                "quote, cancels the escape of that quote: the string ends and the rest runs as "
                "code."
            ),
        )
    effects = {
        "ampersand": (
            "The browser decodes entities before the script runs, so `&#39;` typed by an "
            "attacker becomes a quote that ends the string, and the rest runs as code."
        ),
        "double quote": (
            "A double quote in an attacker's value ends the attribute, and the rest is read as "
            "markup, which can add a handler of its own."
        ),
    }
    which = " or ".join(f"the {name}" for name in left)
    return (
        (
            f"`{function}` does not escape {which} for a value inside a JavaScript string in an "
            "event handler"
        ),
        (
            f"`{function}` keeps the single quote in the string but nothing around this value "
            f"escapes {which} {origin}. {placed} " + " ".join(effects[name] for name in left)
        ),
    )


def _js_string_contexts(
    source: _Source,
    functions: list[str],
    definitions: dict[str, list[_Definition]],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Find values that land inside a JavaScript string in an event attribute.

    Also returns each use there of an escaper that no declared source defines.
    """
    name, content = source.name, source.content
    issues: list[dict[str, Any]] = []
    unread: list[str] = []
    for attribute in EVENT_ATTRIBUTE.finditer(content):
        line = bisect_left(source.newlines, attribute.start()) + 1
        seen: set[tuple[str, str]] = set()
        for end, value in _handler_values(source, attribute):
            issue: dict[str, Any] = {
                "file": name,
                "line": line,
                "severity": "HIGH",
                "evidence": content[max(0, attribute.start() - 80) : end + 20].strip(),
                "pattern": attribute.group(0),
            }
            chains = _chains(source, value, functions, definitions)
            if ("", "unescaped") not in seen and _unescaped(value, source.dialect, functions):
                seen.add(("", "unescaped"))
                issues.append(
                    issue
                    | {
                        "rule": "markup.unescaped_js_string",
                        "title": f"Unescaped interpolation inside a JavaScript string in {name}",
                        "summary": (
                            "A value is interpolated into a single-quoted JavaScript string inside "
                            "an event-handler attribute without passing through any escape "
                            "function. A single quote in that value ends the string and the "
                            "remainder is parsed as code."
                        ),
                        "remediation": (
                            "Stop building handlers as markup. Attach the listener in code and "
                            "pass the value as data, or JSON-encode and escape it for both the "
                            "JavaScript and HTML-attribute contexts."
                        ),
                    }
                )
            for uses, missing in chains:
                unread.extend(f"`{function}` at {name}:{line}" for function in missing)
                for reason, use, left in _faults(uses, bool(missing)):
                    last = re.split(r"[/.]", use.function)[-1]
                    if (last, reason) in seen:
                        continue
                    seen.add((last, reason))
                    title, summary = _mismatch(reason, use, left, f"{name}:{line}")
                    issues.append(
                        issue
                        | {
                            "rule": "markup.escaper_context_mismatch",
                            "title": title,
                            "summary": summary,
                            "remediation": (
                                "Move the value to a `data-` attribute, escaped for HTML, and "
                                "read it in the handler with `this.dataset`. If it has to stay in "
                                "the script string, escape the backslash and the quote for "
                                "JavaScript first and then the result for the HTML attribute."
                            ),
                        }
                    )
    return issues, list(dict.fromkeys(unread))


def _javascript_sink_expression(tail: str) -> str:
    """Bound the lexical heuristic to one sink call or assignment statement.

    Quote/escape and bracket tracking prevents a semicolon inside a literal or a
    nested expression from terminating the sink. This is not a JavaScript parser
    or inter-statement taint analysis; the existing bounded lookahead still applies.
    """
    quote = ""
    escaped = False
    depth = 0
    call = tail.lstrip().startswith("(")
    for index, char in enumerate(tail):
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
            continue
        if char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0 or (call and depth == 0):
                return tail[: index + 1]
        elif char == ";" and depth == 0:
            return tail[: index + 1]
    return tail


def _unescaped_sinks(name: str, content: str, markup: Any) -> list[dict[str, Any]]:
    """Interpolation into an HTML sink with no escape function anywhere in the expression."""
    sinks: list[str] = list(getattr(markup, "sink_functions", []))
    escapes: list[str] = list(getattr(markup, "escape_functions", []))
    issues: list[dict[str, Any]] = []
    for sink in sinks:
        for match in re.finditer(rf"\b{re.escape(sink)}\b", content):
            window = content[match.start() : match.start() + STRING_WINDOW]
            if name.lower().endswith((".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx")):
                tail = window[len(match.group(0)) :]
                window = match.group(0) + _javascript_sink_expression(tail)
            if not INTERPOLATION.search(window):
                continue
            if any(re.search(rf"\b{re.escape(f)}\b", window) for f in escapes):
                continue
            if not re.search(r"[\"'`]\s*<[a-z/]", window, re.IGNORECASE):
                continue
            issues.append(
                {
                    "file": name,
                    "line": content.count("\n", 0, match.start()) + 1,
                    "rule": "markup.sink_without_escaping",
                    "severity": "MEDIUM",
                    "title": f"`{sink}` builds markup from an interpolated value in {name}",
                    "summary": (
                        f"A call to `{sink}` assembles HTML containing an interpolated value and "
                        "no escape function appears in the surrounding expression."
                    ),
                    "evidence": window.strip()[:400],
                    "pattern": match.group(0),
                    "remediation": (
                        "Route every interpolated value through the artifact's escape function, "
                        "or set text content instead of markup."
                    ),
                }
            )
    return issues


EVALUATORS: list[Evaluator] = [MarkupEscaping()]
