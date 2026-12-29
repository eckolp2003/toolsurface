"""Read a tool surface from one of two places.

1. A manifest: the JSON an MCP server returns for `tools/list` (or just its `tools` array).
2. Python source: functions registered in the same file with `@<server>.tool(...)`, `<server>.tool()(fn)`,
   `<server>.tool(fn, ...)` or `<server>.add_tool(fn)`. The source is parsed with `ast`. Nothing is imported
   or run, so a server can be audited without starting it.

Not read from source: functions imported from another module and registered elsewhere, bound methods, tools
registered in a loop, the fields of a pydantic model used as a parameter, and descriptions built at run time.
`notes` says what was skipped, so a quiet miss is at least a visible one.

The input is untrusted. A definition is read up to fixed limits, and whatever lies past them, or breaks the
reader, is recorded in `Tool.unread` so that the tool is reported instead of passed.
"""

from __future__ import annotations

import ast
import json
import re
import string
from pathlib import Path

from .model import Param, Tool


def load(path: str | Path, notes: list[str] | None = None) -> list[Tool]:
    """A .json file is a manifest; a .py file or a folder is source. Problems are appended to `notes`."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"{path}: no such file or folder")
    if path.is_file() and path.suffix == ".json":
        return load_manifest(path, notes)
    return load_python(path, notes)


# ---------------------------------------------------------------- limits

# How much of one definition is read. A definition that holds more is reported (rule TS014), never passed.
_MAX_CHARS = 20_000  # one text field
_MAX_TOTAL = 100_000  # all the text of one tool
_MAX_STRINGS = 2_000  # strings anywhere in one definition
_MAX_PARAMS = 500
_MAX_NODES = 400  # schema nodes followed to work out one parameter's type
_MAX_DEPTH = 6  # annotations, which are kept as a structure
_MAX_GROUP = 100  # entries kept from one dict or list of annotations

_COMPUTED = object()  # a value in source that is worked out at run time, so it cannot be read here


class _Budget:
    """Hands out text up to the limits above and records each kind of cut, so the tool is reported as unread."""

    def __init__(self) -> None:
        self.left = _MAX_TOTAL
        self.unread: list[str] = []

    def cut(self, what: str) -> None:
        if what not in self.unread:
            self.unread.append(what)

    def take(self, text) -> str:
        text = text if isinstance(text, str) else "" if text is None else str(text)
        keep = min(len(text), _MAX_CHARS, self.left)
        if keep < len(text):
            self.cut(f"holds more text than is read ({_MAX_CHARS:,} characters a field, {_MAX_TOTAL:,} a tool)")
        self.left -= keep
        return text[:keep]


def _plain(value, budget: _Budget, depth: int = 0):
    """A copy of an annotations value that is safe to keep: shallow, ready for JSON, inside the text limits."""
    if value is _COMPUTED:
        budget.cut("has an annotation that is worked out at run time")
        return "(worked out at run time)"
    if isinstance(value, str):
        return budget.take(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if depth >= _MAX_DEPTH:
        budget.cut("has annotations nested too deeply to read")
        return "(not read)"
    if isinstance(value, (dict, list, tuple, set, frozenset)) and len(value) > _MAX_GROUP:
        budget.cut(f"has more than {_MAX_GROUP} annotations in one group")
    if isinstance(value, dict):
        return {budget.take(key): _plain(item, budget, depth + 1) for key, item in list(value.items())[:_MAX_GROUP]}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(item, budget, depth + 1) for item in list(value)[:_MAX_GROUP]]
    return budget.take(repr(value))


# ---------------------------------------------------------------- manifest

# Formats that leave a string closed enough that it cannot carry a command, an address or free text.
_CLOSED_FORMATS = {"date", "date-time", "time", "duration", "uuid"}
_JSON_TYPE = {str: "string", bool: "boolean", int: "integer", float: "number", list: "array", dict: "object"}


def load_manifest(path: str | Path, notes: list[str] | None = None) -> list[Tool]:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if isinstance(data, dict):
        data = data.get("result", data)  # a raw JSON-RPC reply
    if isinstance(data, dict):
        data = data.get("tools")
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected a list of tools or an object with a 'tools' list")
    tools: list[Tool] = []
    for raw in data:
        if not isinstance(raw, dict):
            continue
        try:
            tools.append(_from_manifest(raw))
        except Exception as error:  # a definition this reader cannot follow is reported, never dropped
            name = raw.get("name")
            tools.append(Tool(name=name[:200] if isinstance(name, str) else "",
                              unread=[f"could not be read ({type(error).__name__})"]))  # fmt: skip
    skipped = sum(1 for raw in data if not isinstance(raw, dict))
    if skipped and notes is not None:
        notes.append(f"{path}: {skipped} entries in the tools list are not objects and were skipped")
    return tools


def _from_manifest(raw: dict) -> Tool:
    budget = _Budget()
    schema = raw.get("inputSchema", raw.get("input_schema"))
    schema = schema if isinstance(schema, dict) else None
    props = (schema or {}).get("properties")
    props = props if isinstance(props, dict) else {}
    required = (schema or {}).get("required")
    required = {r for r in required if isinstance(r, str)} if isinstance(required, list) else set()

    name, description = budget.take(raw.get("name")), budget.take(raw.get("description"))
    params: list[Param] = []
    for key, spec in list(props.items())[:_MAX_PARAMS]:
        if spec is False:  # a property that may never be given
            continue
        kinds, free, free_items = _shape(spec, schema or {}, [_MAX_NODES])
        params.append(Param(
            name=budget.take(key),
            type=_one_type(kinds),
            description=budget.take(_described(spec, schema or {})),
            required=key in required,
            constrained=not free,
            free_items=free_items,
        ))  # fmt: skip
    if len(props) > _MAX_PARAMS:
        budget.cut(f"has {len(props):,} parameters; the first {_MAX_PARAMS} are read")

    annotations = raw.get("annotations")
    annotations = _plain(annotations, budget) if isinstance(annotations, dict) else {}
    seen = {name, description} | {p.description for p in params} | {p.name for p in params}
    found, more = _strings(raw)
    if more:
        budget.cut(f"holds more than {_MAX_STRINGS:,} strings; the rest are not read")
    extra = [budget.take(text) for text in dict.fromkeys(found) if text not in seen and text not in _SCHEMA_WORDS]
    return Tool(
        name=name,
        description=description,
        params=params,
        schema=schema,
        annotations=annotations,
        extra_text=[text for text in extra if text],
        unread=budget.unread,
    )


def _strings(value) -> tuple[list[str], bool]:
    """Every string in a JSON value, keys included, in document order, and whether there were more than are read.

    It walks with a stack, so no depth of nesting hides text from it.
    """
    out: list[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if item.strip():
                if len(out) >= _MAX_STRINGS:
                    return out, True
                out.append(item)
        elif isinstance(item, dict):
            for key, inner in reversed(list(item.items())):
                stack += [inner, key]  # the key is popped first
        elif isinstance(item, list):
            stack += reversed(item)
    return out, False


_SCHEMA_WORDS = {
    "type", "object", "string", "integer", "number", "boolean", "array", "null", "properties", "required",
    "description", "additionalProperties", "items", "enum", "const", "default", "format", "pattern", "title",
    "anyOf", "oneOf", "allOf", "$ref", "$defs", "definitions", "name", "inputSchema", "input_schema",
    "annotations", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint", "minimum", "maximum",
    "minLength", "maxLength", "minItems", "maxItems", "examples", "outputSchema", "date", "date-time", "time",
    "uuid", "uri", "email",
}  # fmt: skip

# What a schema lets through: (its types, or None when it does not say; a free-form string?; a list that can
# hold free-form strings?). The loosest answer stands in for anything that cannot be followed.
_LOOSE = (None, True, True)


def _shape(spec, root: dict, work: list[int], depth: int = 0) -> tuple[frozenset | None, bool, bool]:
    """Work out what a parameter's schema accepts, through `$ref`, `allOf`, `anyOf` and `oneOf`.

    A missing `$ref`, a cycle, or nesting past the limits is read as "accepts anything", so an odd schema is
    flagged, not passed. `work` is a one-item list holding how many more nodes may be followed.
    """
    work[0] -= 1
    if not isinstance(spec, dict) or depth > 10 or work[0] < 0:
        return _LOOSE
    shape = _own(spec, root, work, depth)
    ref = spec.get("$ref")
    if isinstance(ref, str):
        target = _deref(ref, root)
        shape = _both(shape, _shape(target, root, work, depth + 1) if isinstance(target, dict) else _LOOSE)
    for member in _list(spec.get("allOf")):
        shape = _both(shape, _shape(member, root, work, depth + 1))
    for key in ("anyOf", "oneOf"):
        options = [o for o in _list(spec.get(key)) if not (isinstance(o, dict) and o.get("type") == "null")]
        if options:
            shape = _both(shape, _either([_shape(o, root, work, depth + 1) for o in options]))
    return shape


def _own(spec: dict, root: dict, work: list[int], depth: int) -> tuple[frozenset | None, bool, bool]:
    """The shape from a node's own keywords, leaving `$ref` and the combiners to `_shape`."""
    if "enum" in spec or "const" in spec:  # only the listed values: nothing free
        values = spec["enum"] if isinstance(spec.get("enum"), list) else [spec.get("const")]
        return frozenset(_JSON_TYPE[type(v)] for v in values if type(v) in _JSON_TYPE), False, False
    kinds = spec.get("type")
    kinds = [kinds] if isinstance(kinds, str) else kinds if isinstance(kinds, list) else []
    kinds = frozenset(k for k in kinds if isinstance(k, str) and k != "null") or None
    fmt, pattern = spec.get("format"), spec.get("pattern")
    closed = (isinstance(fmt, str) and fmt in _CLOSED_FORMATS) or (isinstance(pattern, str) and _tight(pattern))
    strings = kinds is None or "string" in kinds
    arrays = kinds is None or "array" in kinds
    return kinds, strings and not closed, arrays and _items_free(spec, root, work, depth)


def _items_free(spec: dict, root: dict, work: list[int], depth: int) -> bool:
    if "items" not in spec:
        return True  # nothing limits what the list holds (`prefixItems` alone leaves the rest open)
    parts = [spec["items"], *_list(spec.get("prefixItems"))]
    shapes = [_shape(part, root, work, depth + 1) for part in parts if part is not False]
    return any(free or free_items for _, free, free_items in shapes)


def _both(a, b):
    """A value must satisfy both schemas."""
    kinds = b[0] if a[0] is None else a[0] if b[0] is None else a[0] & b[0]
    strings = kinds is None or "string" in kinds
    arrays = kinds is None or "array" in kinds
    return kinds, a[1] and b[1] and strings, a[2] and b[2] and arrays


def _either(shapes):
    """A value may satisfy any one of the schemas, so the loosest of them decides."""
    kinds = None if any(s[0] is None for s in shapes) else frozenset().union(*(s[0] for s in shapes))
    return kinds, any(s[1] for s in shapes), any(s[2] for s in shapes)


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _one_type(kinds: frozenset | None) -> str | None:
    """One type name to show for a parameter; a string wins, since that is the kind the rules care about."""
    if not kinds:
        return None
    return next((k for k in ("string", "array", "object") if k in kinds), sorted(kinds)[0])


def _deref(ref: str, root: dict):
    """The target of a `$ref` inside this schema, or None. A reference to another document is not followed."""
    if not ref.startswith("#"):
        return None
    target = root
    for part in ref[1:].split("/")[1:]:
        target = target.get(part.replace("~1", "/").replace("~0", "~")) if isinstance(target, dict) else None
    return target


def _described(spec, root: dict) -> str:
    """A parameter's description: its own, or the one on the definition it points at."""
    if not isinstance(spec, dict):
        return ""
    own = spec.get("description")
    if not isinstance(own, str) and isinstance(spec.get("$ref"), str):
        target = _deref(spec["$ref"], root)
        own = target.get("description") if isinstance(target, dict) else None
    return own if isinstance(own, str) else ""


_SLUG = set(string.ascii_letters + string.digits + "_-")


def _tight(pattern: str) -> bool:
    """True when a pattern admits only identifiers, numbers and slugs: letters, digits, `_` and `-`.

    The pattern must be anchored at both ends and use no wildcard, no negated class and no character outside
    that alphabet. So `^[a-z]{2}-[0-9]{4}$` closes a string, and a pattern that matches any text, any
    non-space text or any printable character does not. A dot or a slash counts as outside: with them a string can be a host name or a path. Anything the
    parser cannot read is not tight. This uses Python's own regex parser, which reads most of what JSON
    Schema patterns use.
    """
    try:
        from re import _parser as parser  # Python 3.11+
    except ImportError:  # pragma: no cover
        import sre_parse as parser
    if len(pattern) > 500:
        return False
    try:
        tokens = list(parser.parse(pattern))
    except Exception:
        return False
    if len(tokens) < 3 or str(tokens[0][0]) != "AT" or str(tokens[-1][0]) != "AT":
        return False
    if not str(tokens[0][1]).startswith("AT_BEGINNING") or not str(tokens[-1][1]).startswith("AT_END"):
        return False
    return _narrow(tokens[1:-1])


def _narrow(tokens) -> bool:
    for op, arg in tokens:
        op = str(op)
        if op == "LITERAL":
            ok = chr(arg) in _SLUG
        elif op == "IN":
            ok = all(
                (str(kind) == "LITERAL" and chr(value) in _SLUG)
                or (str(kind) == "RANGE" and value[1] - value[0] < 64
                    and all(chr(code) in _SLUG for code in range(value[0], value[1] + 1)))
                or (str(kind) == "CATEGORY" and str(value) in ("CATEGORY_DIGIT", "CATEGORY_WORD"))
                for kind, value in arg
            )  # fmt: skip
        elif op in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            ok = _narrow(arg[2])
        elif op == "SUBPATTERN":
            ok = _narrow(arg[-1])
        elif op == "BRANCH":
            ok = all(_narrow(branch) for branch in arg[1])
        else:  # ANY, NOT_LITERAL, look-arounds, back-references, inner anchors
            ok = False
        if not ok:
            return False
    return True


# ---------------------------------------------------------------- python source

_SKIP_DIRS = {".venv", "venv", "env", "site-packages", "node_modules", "__pycache__", ".git", ".tox", "build", "dist"}
_PY_TYPES = {
    "str": "string", "int": "integer", "float": "number", "bool": "boolean",
    "list": "array", "List": "array", "tuple": "array", "Sequence": "array", "set": "array",
    "dict": "object", "Dict": "object", "Mapping": "object",
    "Path": "string", "PurePath": "string", "datetime": "string", "date": "string", "UUID": "string",
    "HttpUrl": "string", "AnyUrl": "string", "SecretStr": "string", "EmailStr": "string",
}  # fmt: skip
_CLOSED_PY = {"datetime", "date", "UUID"}
_RISKY_CALLS = {"os.system", "os.popen", "eval", "exec", "subprocess.getoutput", "subprocess.getstatusoutput"}


def load_python(path: str | Path, notes: list[str] | None = None) -> list[Tool]:
    path = Path(path)
    notes = notes if notes is not None else []
    if path.is_dir():
        files = sorted(f for f in path.rglob("*.py")
                       if f.is_file() and not _SKIP_DIRS & set(f.relative_to(path).parts[:-1]))  # fmt: skip
    else:
        files = [path]
    tools: list[Tool] = []
    for file in files:
        try:
            tree = ast.parse(file.read_text(encoding="utf-8-sig"))
            tools.extend(_tools_in(tree, file, notes))
        except (SyntaxError, UnicodeDecodeError, ValueError, OSError, RecursionError, MemoryError) as error:
            notes.append(f"not read: {file} ({type(error).__name__})")  # source too odd or too deep to parse
    return tools


def _tools_in(tree: ast.Module, file: Path, notes: list[str]) -> list[Tool]:
    functions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    # Keyed by line so a function is listed once: (the function, the options, the call that registered it).
    registered: dict[int, tuple[ast.AST, dict, list[ast.AST]]] = {}

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.setdefault(node.name, []).append(node)
            for decorator in node.decorator_list:
                options = _tool_options(decorator)
                if options is not None:
                    registered[node.lineno] = (node, options, [])

    # Call style: `mcp.tool()(fn)`, `mcp.tool(fn, name=...)` and `mcp.add_tool(fn)`.
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and node.args):
            continue
        direct = isinstance(node.func, ast.Attribute) and node.func.attr in ("tool", "add_tool")
        options = _keywords(node) if direct else _tool_options(node.func)
        if options is None:
            continue
        first = node.args[0]
        if not isinstance(first, ast.Name) or first.id not in functions:
            if direct and isinstance(first, ast.Constant):
                continue  # `mcp.tool("name")` used as a decorator: handled above
            notes.append(f"registration not followed: {file}:{node.lineno} ({ast.unparse(first)[:60]})")
            continue
        # The definition this name refers to: the nearest one above the call.
        candidates = sorted(functions[first.id], key=lambda f: f.lineno)
        target = next((f for f in reversed(candidates) if f.lineno < node.lineno), candidates[0])
        registered.setdefault(target.lineno, (target, options, [node]))

    tools: list[Tool] = []
    for _, (node, options, calls) in sorted(registered.items()):
        try:
            tools.append(_from_function(node, options, calls, file, notes))
        except Exception as error:  # a definition this reader cannot follow is reported, never dropped
            tools.append(Tool(name=node.name, where=f"{file}:{node.lineno}",
                              unread=[f"could not be read ({type(error).__name__})"]))  # fmt: skip
    return tools


def _tool_options(node: ast.AST) -> dict | None:
    """The options if `node` is `<x>.tool`, `<x>.tool(...)`, `tool` or `tool(...)`; else None."""
    call = node if isinstance(node, ast.Call) else None
    target = call.func if call else node
    is_tool = (isinstance(target, ast.Attribute) and target.attr == "tool") or (
        isinstance(target, ast.Name) and target.id in ("tool", "beta_tool")
    )
    if not is_tool:
        return None
    if call is None:
        return {}
    options = _keywords(call)
    if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        options.setdefault("name", call.args[0].value)  # @mcp.tool("real_name")
    return options


def _keywords(call: ast.Call) -> dict:
    """Keyword arguments. A value that is not a plain literal is marked as computed."""
    options = {}
    for keyword in call.keywords:
        if keyword.arg is None:
            continue
        try:
            options[keyword.arg] = ast.literal_eval(keyword.value)
        except Exception:  # not a literal, or one Python cannot build (an unhashable key, too deep)
            if isinstance(keyword.value, ast.Call):  # annotations=ToolAnnotations(readOnlyHint=True)
                options[keyword.arg] = _keywords(keyword.value)
            else:
                options[keyword.arg] = _COMPUTED
    return options


def _from_function(node: ast.FunctionDef | ast.AsyncFunctionDef, options: dict, calls: list[ast.AST],
                   file: Path, notes: list[str]) -> Tool:  # fmt: skip
    budget = _Budget()
    doc = ast.get_docstring(node) or ""
    arg_docs = _arg_docs(doc)
    args = node.args
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    params: list[Param] = []
    declared = [*zip(positional, defaults), *zip(args.kwonlyargs, args.kw_defaults)]
    if len(declared) > _MAX_PARAMS:
        budget.cut(f"has {len(declared):,} parameters; the first {_MAX_PARAMS} are read")
    for arg, default in declared[:_MAX_PARAMS]:
        if not _injected(arg):
            param = _param(arg, default, arg_docs)
            param.description = budget.take(param.description)
            params.append(param)
    if args.kwarg is not None:  # **kwargs: the tool takes anything
        params.append(Param(name="**" + args.kwarg.arg, type=None, required=False))

    where = f"{file}:{node.lineno}"
    name, description = options.get("name"), options.get("description")
    if name is _COMPUTED or description is _COMPUTED:
        budget.cut("has a name or description that is worked out at run time")
        notes.append(f"name or description is worked out at run time, not read: {where}")
    annotations = options.get("annotations")
    if annotations is _COMPUTED:
        budget.cut("has annotations that are worked out at run time")
    annotations = _plain(annotations, budget) if isinstance(annotations, dict) else {}
    name = budget.take(name if isinstance(name, str) and name else node.name)
    description = budget.take(description if isinstance(description, str) and description else doc)

    # Every other string written in the registration and the signature: a title, a Literal value, a default.
    seen = {name, description, doc} | {p.description for p in params} | {p.name for p in params}
    written = [n.value for root in [*calls, *node.decorator_list, args] for n in ast.walk(root)
               if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.strip()]  # fmt: skip
    if len(written) > _MAX_STRINGS:
        budget.cut(f"holds more than {_MAX_STRINGS:,} strings; the rest are not read")
    extra = [budget.take(text) for text in dict.fromkeys(written[:_MAX_STRINGS]) if text not in seen]
    risky, body_calls = _body_calls(node, {p.name for p in params})
    return Tool(
        name=name,
        description=description,
        params=params,
        annotations=annotations,
        where=where,
        risky_calls=risky,
        calls=body_calls,
        extra_text=[text for text in extra if text],
        unread=budget.unread,
    )


def _injected(arg: ast.arg) -> bool:
    """True for an argument the framework fills in, which the model never sees."""
    if arg.arg in ("self", "cls"):
        return True
    if arg.annotation is None:
        return arg.arg == "ctx"
    return ast.unparse(arg.annotation).split("[")[0].split(".")[-1].strip("'\"") == "Context"


def _param(arg: ast.arg, default: ast.AST | None, arg_docs: dict[str, str]) -> Param:
    annotation, description = arg.annotation, arg_docs.get(arg.arg, "")
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):  # a quoted annotation
        try:
            annotation = ast.parse(annotation.value, mode="eval").body
        except SyntaxError:
            annotation = None
    # Annotated[T, Field(description="...")] or Annotated[T, "..."]
    if isinstance(annotation, ast.Subscript) and ast.unparse(annotation.value).split(".")[-1] == "Annotated":
        parts = annotation.slice.elts if isinstance(annotation.slice, ast.Tuple) else [annotation.slice]
        annotation = parts[0] if parts else None
        for extra in parts[1:]:
            description = _field_description(extra) or description
    required = default is None
    if isinstance(default, ast.Call) and ast.unparse(default.func).split(".")[-1] == "Field":  # x: str = Field(...)
        description = _field_description(default) or description
        first = default.args[0] if default.args else None
        has_default = any(k.arg in ("default", "default_factory") for k in default.keywords) or (
            first is not None and not (isinstance(first, ast.Constant) and first.value is Ellipsis)
        )
        required = not has_default
    kind, constrained, free_items = _py_type(annotation)
    return Param(name=arg.arg, type=kind, description=description, required=required,
                 constrained=constrained, free_items=free_items)  # fmt: skip


def _field_description(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Call):
        for keyword in node.keywords:
            if keyword.arg == "description" and isinstance(keyword.value, ast.Constant):
                return str(keyword.value.value)
    return ""


def _py_type(annotation: ast.AST | None) -> tuple[str | None, bool, bool]:
    """Map a Python annotation to (JSON Schema type or None, closed?, a list that can hold free strings?)."""
    if annotation is None:
        return None, False, False
    members = _members(annotation)
    if not members:  # only None
        return None, False, False
    if len(members) > 1:  # a union: the loosest member decides
        shapes = [_py_type(member) for member in members]
        free = any(kind in ("string", None) and not closed for kind, closed, _ in shapes)
        kind = "string" if any(kind == "string" for kind, _, _ in shapes) else shapes[0][0]
        return kind, not free, any(free_items for _, _, free_items in shapes)
    text = ast.unparse(members[0])
    if text.startswith(("Literal[", "typing.Literal[")):
        return "string", True, False
    base = re.split(r"[\[\s|]", text, maxsplit=1)[0].split(".")[-1]
    kind = _PY_TYPES.get(base)
    # A bare `list` holds anything; `list[str]` and `list[list[str]]` hold free strings.
    free_items = kind == "array" and ("[" not in text or bool(re.search(r"\[\s*(str|Path|HttpUrl|AnyUrl|Any)\b", text)))
    return kind, base in _CLOSED_PY, free_items


def _members(node: ast.AST) -> list[ast.AST]:
    """The alternatives of `A | B`, `Union[A, B]` or `Optional[A]`, with None left out."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _members(node.left) + _members(node.right)
    if isinstance(node, ast.Subscript) and ast.unparse(node.value).split(".")[-1] in ("Union", "Optional"):
        parts = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
        return [member for part in parts for member in _members(part)]
    if isinstance(node, ast.Constant) and node.value is None:
        return []
    return [node]


def _arg_docs(doc: str) -> dict[str, str]:
    """Parameter descriptions from a Google-style `Args:` block."""
    found: dict[str, str] = {}
    in_args = False
    for line in doc.splitlines():
        stripped = line.strip()
        if stripped in ("Args:", "Arguments:", "Parameters:"):
            in_args = True
        elif in_args and (not stripped or re.fullmatch(r"[A-Z][A-Za-z ]*:", stripped)):
            in_args = False
        elif in_args:
            match = re.match(r"(\w+)\s*(?:\([^)]*\))?:\s*(.*)", stripped)
            if match:
                found[match.group(1)] = match.group(2)
    return found


def _body_calls(node: ast.AST, param_names: set[str]) -> tuple[list[str], list[str]]:
    """Calls made in the function body: the risky ones described in words, and every dotted name.

    A parameter is named only when it appears directly in the call's arguments. A value passed through a
    local variable first is not followed.
    """
    risky: list[str] = []
    calls: list[str] = []
    for call in ast.walk(node):
        if not isinstance(call, ast.Call):
            continue
        try:
            name = ast.unparse(call.func)
        except Exception:  # an exotic expression; it has no useful name
            continue
        if len(name) > 60 or not re.fullmatch(r"[\w.]+", name):
            continue
        if name not in calls:
            calls.append(name)
        shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                    for k in call.keywords)  # fmt: skip
        if name in _RISKY_CALLS or name.endswith("create_subprocess_shell") or shell:
            passed = [*call.args, *(k.value for k in call.keywords if k.arg != "shell")]
            used = sorted({n.id for arg in passed for n in ast.walk(arg)
                           if isinstance(n, ast.Name) and n.id in param_names})  # fmt: skip
            label = f"{name}(shell=True)" if shell else f"{name}()"
            if used:
                label += " with parameter " + ", ".join(used)
            if label not in risky:
                risky.append(label)
    return risky, calls
