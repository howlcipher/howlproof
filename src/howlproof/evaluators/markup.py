"""The security adversary asks whether escaping matches the context it lands in.

Most escaping bugs are not missing escaping. They are escaping that is correct for
one context and applied in another: an HTML-entity escaper is sufficient for element
text and attribute values, and insufficient inside a JavaScript string literal in an
event-handler attribute, where a single quote ends the string and the rest is code.

This check reads the artifact's own escape function to learn which characters it
actually handles, then finds interpolations whose context needs more than that.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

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
ATTRIBUTE_WINDOW = 400
STRING_WINDOW = 300


class MarkupEscaping(Evaluator):
    """Check that the artifact's escaping is adequate for the context each value lands in."""

    id = "markup.escaping"
    version = "3"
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
        coverage = {name: _coverage(found) for name, found in definitions.items() if found}
        issues: list[dict[str, Any]] = []
        unread: list[str] = []
        for source in lexed:
            found, undefined = _js_string_contexts(
                source.name, source.content, markup.escape_functions, definitions
            )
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
    expression literals blanked. ``strings`` spans the insides of the string literals.
    """

    name: str
    content: str
    dialect: str
    code: str
    strings: list[tuple[int, int]]


@dataclass(frozen=True)
class _Definition:
    """One definition of an escaper and the characters its string literals handle."""

    defined_in: str
    line: int
    escapes: frozenset[str]


def _lex(name: str, content: str) -> _Source:
    """Separate code from comments and literals. A lexical reading, not a parser."""
    lowered = name.lower()
    if lowered.endswith(LISP_SUFFIXES):
        dialect = "lisp"
    else:
        dialect = "python" if lowered.endswith(".py") else "c"
    line_comment = {"lisp": ";", "python": "#", "c": "//"}[dialect]
    code = list(content)
    strings: list[tuple[int, int]] = []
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
    return _Source(name, content, dialect, "".join(code), strings)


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


def _boundary(code: str, start: int, end: int, kind: str) -> int | None:
    """Where the definition's own brackets or statement close before end, or None."""
    depth = 0
    body = assigned = False
    for index in range(start, end):
        char = code[index]
        if char in "([{":
            if char == "{" and depth == 0:
                # `): {a} {` and `<T extends {a}>` hold types in braces, not the body.
                head = code[start:index].rstrip()
                body = body or re.search(r"(?:[:<|&=,]|\bextends)$", head) is None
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
            following = code[index + 1 : end]
            if kind == "statement" and char == "}" and re.match(r"\s*[A-Za-z_$]", following):
                return index + 1
        elif depth == 0 and kind == "statement":
            assigned = assigned or char == "="
            if char == ";" or (char == "," and assigned):
                return index + 1
        elif depth == 0 and kind == "assignment" and char == ";":
            return index + 1
    return None


def _extent(source: _Source, start: int, kind: str) -> int:
    """Where the definition that starts here ends.

    It is its first line and the following lines that are blank, indented deeper, hold only
    closing brackets or start with `{`, `)` or `]`, at most BODY_WINDOW characters. It ends
    sooner where its body or statement closes, whatever else stands on that line.
    """
    content = source.content
    limit = min(len(content), start + BODY_WINDOW)
    line_start = content.rfind("\n", 0, start) + 1
    indent = len(content[line_start:]) - len(content[line_start:].lstrip(" \t"))
    end = content.find("\n", start)
    end = len(content) if end < 0 else end
    while end < limit:
        following = content.find("\n", end + 1)
        following = len(content) if following < 0 else following
        line = content[end + 1 : following]
        deeper = len(line) - len(line.lstrip(" \t")) > indent
        rest = source.code[end + 1 : following].strip()
        # `{`, `) -> str:` and `): string {` on a line of their own belong to the head.
        if not deeper and rest[:1] not in (")", "]", "{") and rest.strip(")]};,"):
            break
        end = following
    end = min(end, limit)
    closed = _boundary(source.code, start, end, kind)
    return end if closed is None else closed


def _entities(source: _Source, start: int, end: int) -> frozenset[str]:
    """The characters whose entity stands in a string literal between start and end."""
    texts = [
        source.content[max(first, start) : min(last, end)].lower()
        for first, last in source.strings
        if first < end and last > start
    ]
    return frozenset(
        character
        for character, forms in ENTITY_FORMS.items()
        if any(form in text for text in texts for form in forms)
    )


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
    groups += re.findall(r"\(([^()]*)\)\s*=>", code)
    groups += re.findall(r"\blambda\b([^:]*):", code)
    for group in groups:
        bound.update(re.findall(r"(?:^|[,{\[])\s*[*.]*([A-Za-z_$][\w$]*)", group.strip()))
    return bound


def _constant_entities(source: _Source, constant: str) -> frozenset[str]:
    """What the same file's definitions of a constant handle, each of them."""
    name = re.escape(constant)
    if source.dialect == "lisp":
        pattern = rf"\((?:def|defconst|defconstant|defvar|defparameter|const)\s+{name}(?![^\s()])"
        kind = "lisp"
    elif source.dialect == "python":
        pattern = rf"(?m)^{name}[ \t]*(?::[^=\n]+)?=(?!=)"
        kind = "assignment"
    else:
        pattern = rf"(?<![\w$.])const\s+{name}(?![\w$])"
        kind = "statement"
    found = [
        _entities(source, match.start(), _extent(source, match.start(), kind))
        for match in re.finditer(pattern, source.code)
    ]
    return frozenset.intersection(*found) if found else frozenset()


def _definitions(source: _Source, function: str) -> list[_Definition]:
    """Every definition of an escaper in one file, looked up by the last part of its name."""
    name = re.split(r"[/.]", function)[-1] or function
    identifier = (
        r"[^\s()\[\]{}\"';`,]+" if source.dialect == "lisp" else r"(?<![\w$])[A-Za-z_$][\w$]*"
    )
    found: dict[int, _Definition] = {}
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
            end = _extent(source, start, kind)
            body = source.code[start:end]
            handled = _entities(source, start, end)
            named = {
                used.group(0)
                for used in re.finditer(identifier, body)
                # A property is not a constant; a spread of one is.
                if not re.search(r"(?<!\.\.)\.$", body[: used.start()])
            }
            for constant in named - _bound_names(body, source.dialect) - {name}:
                handled |= _constant_entities(source, constant)
            line = source.content.count("\n", 0, start) + 1
            found[start] = _Definition(source.name, line, handled)
    return [found[start] for start in sorted(found)]


def _coverage(definitions: list[_Definition]) -> dict[str, Any]:
    """Evidence for one escaper: a character counts only if every definition handles it."""
    handled = frozenset.intersection(*(item.escapes for item in definitions))
    return {
        "escapes": sorted(handled),
        "missing": sorted(set(ENTITY_FORMS) - handled),
        "definitions": [
            {"defined_in": item.defined_in, "line": item.line, "escapes": sorted(item.escapes)}
            for item in definitions
        ],
    }


def _js_string_contexts(
    name: str,
    content: str,
    escape_functions: list[str],
    definitions: dict[str, list[_Definition]],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Find interpolations that land inside a JavaScript string in an event attribute.

    Also returns each use there of an escaper that no declared source defines.
    """
    issues: list[dict[str, Any]] = []
    unread: list[str] = []
    for attribute in EVENT_ATTRIBUTE.finditer(content):
        window = content[attribute.end() : attribute.end() + ATTRIBUTE_WINDOW]
        quote = window.find("'")
        if quote < 0:
            continue
        literal = window[quote + 1 : quote + 1 + STRING_WINDOW]
        closing = literal.find("'")
        inner = literal[:closing] if closing >= 0 else literal
        if not INTERPOLATION.search(inner):
            continue
        used = [f for f in escape_functions if re.search(rf"\b{re.escape(f)}\b", inner)]
        line = content.count("\n", 0, attribute.start()) + 1
        excerpt = content[
            max(0, attribute.start() - 80) : attribute.end() + quote + len(inner) + 20
        ].strip()
        if not used:
            issues.append(
                {
                    "file": name,
                    "line": line,
                    "rule": "markup.unescaped_js_string",
                    "severity": "HIGH",
                    "title": f"Unescaped interpolation inside a JavaScript string in {name}",
                    "summary": (
                        "A value is interpolated into a single-quoted JavaScript string inside "
                        "an event-handler attribute without passing through any escape "
                        "function. A single quote in that value ends the string and the "
                        "remainder is parsed as code."
                    ),
                    "evidence": excerpt,
                    "pattern": attribute.group(0),
                    "remediation": (
                        "Stop building handlers as markup. Attach the listener in code and pass "
                        "the value as data, or JSON-encode and escape it for both the "
                        "JavaScript and HTML-attribute contexts."
                    ),
                }
            )
            continue
        seen: set[str] = set()
        for function in used:
            # `esc` and `view/esc` name one escaper, so it is judged and reported once.
            last = re.split(r"[/.]", function)[-1]
            if last in seen:
                continue
            seen.add(last)
            everywhere = definitions.get(function)
            if not everywhere:
                unread.append(f"`{function}` at {name}:{line}")
                continue
            applicable = [item for item in everywhere if item.defined_in == name] or everywhere
            handled = frozenset.intersection(*(item.escapes for item in applicable))
            if "'" in handled:
                continue
            weak = next(item for item in applicable if "'" not in item.escapes)
            escaped = ", ".join(sorted(handled))
            issues.append(
                {
                    "file": name,
                    "line": line,
                    "rule": "markup.escaper_context_mismatch",
                    "severity": "HIGH",
                    "title": (
                        f"`{function}` does not escape the single quote but is used inside a "
                        "JavaScript string literal"
                    ),
                    "summary": (
                        f"`{function}` escapes {escaped} and not the single "
                        f"quote (defined at {weak.defined_in}:{weak.line}). At "
                        f"{name}:{line} its output is placed inside a single-quoted JavaScript "
                        "string in an event-handler attribute. The HTML parser decodes the "
                        "attribute before JavaScript parses it, so a single quote in the value "
                        "terminates the string literal and everything after it becomes code. "
                        "Escaping the double quote prevents breaking out of the attribute; it "
                        "does not prevent breaking out of the string."
                    ),
                    "evidence": excerpt,
                    "pattern": attribute.group(0),
                    "remediation": (
                        "Escape the single quote in the escape function, or stop embedding "
                        "values in handler attributes and bind the listener in code instead. "
                        "Escaping for HTML text is not sufficient for a JavaScript context."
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
