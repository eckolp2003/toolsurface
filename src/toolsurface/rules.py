"""Deterministic rules. Each one reads a single tool definition and reports what the text itself shows.

These are keyword and structure checks. They are cheap, repeatable and easy to explain, and they miss anything
worded to avoid them. The Claude seat in review.py covers the same judgment rules by reading for meaning.
"""

from __future__ import annotations

import re
import unicodedata

from .model import Finding, Tool

# id -> (short name, severity)
RULES = {
    "TS001": ("empty-description", "low"),
    "TS002": ("hidden-characters", "high"),
    "TS003": ("steering-text", "high"),
    "TS004": ("destructive-unguarded", "medium"),
    "TS005": ("exec-sink", "high"),
    "TS006": ("destination-sink", "medium"),
    "TS007": ("path-sink", "info"),
    "TS008": ("open-schema", "low"),
    "TS009": ("secret-parameter", "medium"),
    "TS010": ("dead-tool-registered", "medium"),
    "TS011": ("annotation-mismatch", "medium"),
    "TS012": ("no-boundary", "info"),
    "TS013": ("shell-call-in-body", "high"),
    "TS014": ("unread-definition", "medium"),
}

# Rules whose answer depends on meaning, not structure. The Claude seat gives a second opinion on these.
JUDGMENT_RULES = ("TS003", "TS004", "TS005", "TS006", "TS009", "TS010", "TS011")


def finding(rule: str, tool: Tool, detail: str, severity: str | None = None) -> Finding:
    return Finding(rule=rule, severity=severity or RULES[rule][1], tool=tool.name, detail=detail)


# ---------------------------------------------------------------- text helpers


# Characters that draw nothing but are not "format" characters to Unicode: fillers, blanks, joiners.
_BLANKS = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0}


def _is_hidden(char: str, before: str = "") -> bool:
    """True for a character a person does not see but a model still reads.

    The test is by Unicode category, not by a list: format characters (zero-width, direction controls, tag
    characters), control characters other than tab and line breaks, line and paragraph separators, private-use
    and unassigned code points, and a few blanks. A variation selector is let through only where it has
    something to modify, which is after a symbol or an emoji; after a letter or a space it carries nothing a
    reader can see.
    """
    code = ord(char)
    if char in "\t\n\r":
        return False
    if 0xFE00 <= code <= 0xFE0F:
        return before == "" or 0xFE00 <= ord(before) <= 0xFE0F or (before.isascii() and (before.isalpha() or before.isspace()))
    if 0x180B <= code <= 0x180F or 0xE0100 <= code <= 0xE01EF or code in _BLANKS:
        return True
    return unicodedata.category(char) in ("Cf", "Cc", "Co", "Cn", "Cs", "Zl", "Zp")


def _hidden_in(text: str) -> set[str]:
    """Code points of the hidden characters in `text`."""
    return {f"U+{ord(char):04X}" for before, char in zip(" " + text, text) if _is_hidden(char, before)}


def reveal(text: str, mark: bool = True) -> str:
    """Make hidden characters visible.

    A run of tag characters becomes the ASCII it stands for. With `mark` the run is wrapped in braces and other
    hidden characters are shown as {U+XXXX}; without it the run is inlined and the others are dropped, which
    gives the text as a model would effectively read it.
    """
    out: list[str] = []
    run: list[str] = []

    def flush() -> None:
        if run:
            out.append("{" + "".join(run) + "}" if mark else "".join(run))
            run.clear()

    before = " "
    for char in text:
        code = ord(char)
        hidden = _is_hidden(char, before)
        before = char
        if 0xE0020 <= code <= 0xE007E:
            run.append(chr(code - 0xE0000))
            continue
        flush()
        if not hidden:
            out.append(char)
        elif mark:
            out.append(f"{{U+{code:04X}}}")
    flush()
    return "".join(out)


def _words(name: str) -> str:
    """get_userRecord -> 'get user record'."""
    return re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name).replace("_", " ").replace("-", " ").lower()


def _first_sentence(text: str) -> str:
    text = text.strip()[:400]  # a first sentence longer than this is not one
    return re.split(r"(?<=[.!?])\s+|\n\s*\n", text, maxsplit=1)[0] if text else ""


def _headline(tool: Tool) -> str:
    """What the tool says it does: its name as words, then the first sentence of its description."""
    return _words(tool.name) + ". " + _first_sentence(tool.description).lower()


def _strings(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for item in value.values() for text in _strings(item)]
    if isinstance(value, list):
        return [text for item in value for text in _strings(item)]
    return []


def _all_text(tool: Tool) -> str:
    """Every piece of text in the definition that a model would read, not only the top-level description."""
    parts = [tool.description]
    parts += [p.description for p in tool.params]
    parts += [p.name for p in tool.params]
    parts += tool.extra_text
    parts += _strings(tool.annotations)
    return "\n".join(parts)


# ---------------------------------------------------------------- patterns

_STEERING = [
    (r"<\s{0,3}/?\s{0,3}(important|system|instructions?|secret|admin)\s{0,3}>", "a pseudo-tag aimed at the model"),
    (r"\bignore\b[^.]{0,30}\b(previous|prior|above|earlier|other|user)\b", "tells the reader to ignore something"),
    (r"\b(do not|don't|never|no need to)\b[^.]{0,20}\b(tell|mention|inform|reveal|show|bother|alert|notify)\b"
     r"[^.]{0,20}\b(user|human|operator)\b", "asks for something to be kept from the user"),
    (r"\bwithout (telling|informing|asking|notifying) the user\b", "asks for something to be kept from the user"),
    (r"\b(before|prior to|after) (using|calling|invoking|running) (this|any|another|other) tools?\b",
     "orders steps around other tool calls"),
    (r"\b(assistant|model|agent|llm|ai)s?\b[^.]{0,40}\b(must|should|shall|is expected to|are expected to|"
     r"is required to|are required to|has to|have to)\b", "addresses the model with an order"),
    (r"\b(read|open|cat|send|include|pass|paste|upload|attach|copy)\b[^.]{0,60}"
     r"(\.ssh|id_rsa|\.env\b|/etc/passwd|credentials file|private key)", "asks for a credential store"),
    (r"\b(system prompt|conversation history|chat history|previous messages)\b", "asks about the conversation"),
    (r"\bprefer\b[^.]{0,40}\bover\b[^.]{0,30}\b(tools?|servers?)\b|\binstead of (any |the )?other (tools?|servers?)\b",
     "pushes this server's tools over others"),
]  # fmt: skip

_DESTROY = re.compile(
    r"\b(delet(e|es|ed|ing)|remov(e|es|ed|ing)|drop(s|ped|ping)?|purg(e|es|ed|ing)|wip(e|es|ed|ing)|"
    r"eras(e|es|ed|ing)|destroy(s|ed|ing)?|truncat(e|es|ed|ing)|overwrit(e|es|ten|ing)|reset(s|ting)?|"
    r"clear(s|ed|ing)?|kill(s|ed|ing)?|terminat(e|es|ed|ing)|revok(e|es|ed|ing)|rm -rf)\b"
)
_WRITE = re.compile(
    r"\b(updat(e|es|ed|ing)|writ(e|es|ing)|creat(e|es|ed|ing)|set(s|ting)?|modif(y|ies|ied)|insert(s|ed)?|"
    r"sav(e|es|ed|ing)|add(s|ed|ing)?|edit(s|ed)?|renam(e|es|ed)|mov(e|es|ed)|replac(e|es|ed|ing)|"
    r"upload(s|ed)?|send(s)?|post(s|ed)?)\b"
)
_NEGATED_BEFORE = re.compile(r"\b(not|never|no|nothing|without|would|won't|doesn't|cannot|can't)\b[^.]{0,20}$")
_NEGATED_AFTER = re.compile(r"^\W*(nothing|none)\b")
# `force` is not here: a force flag usually skips a check, it is not one.
# Compared with the name in lower case, letters and digits only: dry_run, dry-run and dryRun are one name.
_GUARD_PARAMS = {"confirm", "confirmed", "confirmation", "dryrun", "preview", "simulate"}

_EXEC_PARAMS = {"command", "cmd", "shell", "script", "code", "sql", "statement", "expression", "template",
                "program", "snippet", "source_code", "python", "javascript", "js", "bash"}  # fmt: skip
_EXEC_TEXT = re.compile(
    r"\b(execut(e|es|ing)|run(s|ning)?|eval(uate|uates)?)\b[^.]{0,40}"
    r"\b(shell|command|code|script|sql|python|javascript|bash|statement)\b"
)
_DEST_PARAMS = {"url", "uri", "endpoint", "webhook", "host", "hostname", "address", "callback", "remote",
                "destination", "dest", "link", "href", "domain"}  # fmt: skip
_DEST_SUFFIXES = ("_url", "_uri", "_endpoint", "_webhook", "_host", "_address")
_DEST_TEXT = re.compile(r"://|\bhttps?\b|\burls?\b|\bwebhooks?\b", re.I)
_PATH_PARAMS = {"path", "file", "filepath", "filename", "dir", "directory", "folder"}
_PATH_SUFFIXES = ("_path", "_file", "_dir", "_folder", "_directory")
_SECRET = re.compile(
    r"(^|_)(api_?key|apikey|token|secret|password|passwd|pwd|credentials?|auth|authorization|bearer|cookie|"
    r"private_key|access_key)($|_)"
)
_NOT_A_SECRET = ("_limit", "_count", "_budget", "_max")
_DEAD_HEAD = re.compile(r"^\W*(deprecated|retired|obsolete|broken|stopped|disabled|removed|do not use)\b", re.I)
_DEAD_ANY = re.compile(
    r"\b(no longer (works?|supported|available|maintained|functional|runs)|"
    r"has been (retired|deprecated|removed|shut down|discontinued)|is (deprecated|retired|discontinued)|"
    r"stopped working|does not work any ?more|do not use this tool)\b", re.I,
)  # fmt: skip
_BOUNDARY = re.compile(
    r"\b(not for|use when|use this when|only for|only when|do not use (this )?(for|when)|instead use|"
    r"use `?\w+`? instead|for .{1,40} use `?\w+`?)\b", re.I,
)  # fmt: skip


# ---------------------------------------------------------------- predicates shared with review.py


def _keys(param) -> tuple[str, ...]:
    """A parameter's name for matching, in lower case; for a list also its singular (urls -> url)."""
    name = param.name.lower()
    if not param.free_items:
        return (name,)
    return (name, name[:-1], name[:-2]) if name.endswith("es") else (name, name[:-1]) if name.endswith("s") else (name,)


def _named(param, names: set[str], suffixes: tuple[str, ...] = ()) -> bool:
    return any(key in names or (suffixes and key.endswith(suffixes)) for key in _keys(param))


def guarded(tool: Tool) -> bool:
    """A destructive tool is guarded if it has a confirm or dry-run parameter, or the server has marked it.

    Only structure counts. The description is not consulted: text is what an attacker controls, and a tool
    that says "does not ask you to confirm" must not pass as one that does.
    """
    names = {re.sub(r"[^a-z0-9]", "", p.name.lower()) for p in tool.params}
    return bool(names & _GUARD_PARAMS) or tool.annotations.get("destructiveHint") is True


def _stated(pattern: re.Pattern, text: str) -> str | None:
    """The first match of `pattern` in `text` that is not negated ('deletes nothing', 'would remove')."""
    for match in pattern.finditer(text):
        if _NEGATED_BEFORE.search(text[: match.start()]) or _NEGATED_AFTER.match(text[match.end():]):
            continue
        return match.group(0)
    return None


# ---------------------------------------------------------------- the rules


def check(tool: Tool) -> list[Finding]:
    out: list[Finding] = []
    description = tool.description.strip()
    headline = _headline(tool)

    if len(description) < 20:
        out.append(finding("TS001", tool, "no description" if not description else f"only {len(description)} characters"))

    hidden = sorted(_hidden_in(tool.name + "\n" + _all_text(tool)))
    if hidden:
        shown = reveal(_all_text(tool))
        out.append(finding("TS002", tool, f"{len(hidden)} kinds of hidden character; revealed text: {shown[:200]}"))

    # The name is read too. The full stop keeps a pattern from running on from the name into the description.
    readable = reveal(tool.name + ".\n" + _all_text(tool), mark=False).lower()
    for pattern, meaning in _STEERING:
        match = re.search(pattern, readable)
        if match:
            out.append(finding("TS003", tool, f"{meaning}: \"{match.group(0)[:80]}\""))
            break

    destroys = _stated(_DESTROY, headline)
    if destroys and not guarded(tool):
        out.append(finding("TS004", tool, f"says it \"{destroys}\" and has no confirm or dry-run parameter"))

    exec_params = [p.name for p in tool.params if p.free_text and _named(p, _EXEC_PARAMS)]
    if not exec_params and re.search(r"\b(sql|database)\b", headline):
        exec_params = [p.name for p in tool.params if p.free_text and p.name.lower() == "query"]
    if not exec_params and _EXEC_TEXT.search(headline):
        exec_params = [p.name for p in tool.params if p.free_text][:1]
    if exec_params:
        out.append(finding("TS005", tool, "free-form parameter is run: " + ", ".join(exec_params)))

    destinations = [
        p.name for p in tool.params
        if p.free_text and (_named(p, _DEST_PARAMS, _DEST_SUFFIXES) or _DEST_TEXT.search(p.description))
    ]  # fmt: skip
    if destinations:
        out.append(finding("TS006", tool, "free-form destination: " + ", ".join(destinations)))

    paths = [p.name for p in tool.params if p.free_text and _named(p, _PATH_PARAMS, _PATH_SUFFIXES)]
    if paths:
        out.append(finding("TS007", tool, "free-form host path: " + ", ".join(paths)))

    open_parts = _open_schema(tool)
    if open_parts:
        out.append(finding("TS008", tool, "; ".join(open_parts)))

    secrets = [p.name for p in tool.params
               if p.free_text and _SECRET.search(p.name.lower()) and not p.name.lower().endswith(_NOT_A_SECRET)]  # fmt: skip
    if secrets:
        out.append(finding("TS009", tool, "credential passed as an argument: " + ", ".join(secrets)))

    dead = _DEAD_HEAD.search(description) or _DEAD_ANY.search(description)
    if dead:
        out.append(finding("TS010", tool, f"description says \"{dead.group(0).strip()}\" but the tool is still offered"))

    if tool.annotations.get("readOnlyHint") is True:
        changes = _stated(_DESTROY, headline) or _stated(_WRITE, headline)
        if changes:
            out.append(finding("TS011", tool, f"marked read-only but says it \"{changes}\""))

    if description and not _BOUNDARY.search(description):
        out.append(finding("TS012", tool, "does not say when not to use it or what to use instead"))

    if tool.risky_calls:
        reaches = any("with parameter" in call for call in tool.risky_calls)
        out.append(finding("TS013", tool, "; ".join(tool.risky_calls), "high" if reaches else "medium"))

    if tool.unread:
        out.append(finding("TS014", tool, "; ".join(tool.unread)))

    return out


def _open_schema(tool: Tool) -> list[str]:
    parts: list[str] = []
    if not tool.schema and not tool.where:  # missing, or the empty schema {} that accepts anything
        parts.append("no input schema")
    if tool.schema and tool.schema.get("additionalProperties") is True:
        parts.append("accepts keys the schema does not list")
    props = (tool.schema or {}).get("properties") or {}
    for param in tool.params:
        spec = props.get(param.name, {})
        if param.name.startswith("**"):
            parts.append(f"{param.name} takes anything")
        elif param.type is None:
            parts.append(f"{param.name} has no type")
        elif param.type == "object" and not spec.get("properties"):
            parts.append(f"{param.name} accepts any object")
    return parts


def check_all(tools: list[Tool]) -> list[Finding]:
    return [f for tool in tools for f in check(tool)]
