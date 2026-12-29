import json
import textwrap

import pytest

from toolsurface.load import load, load_manifest, load_python

TOOL = {"name": "t", "description": "d", "inputSchema": {"type": "object", "properties": {}}}


@pytest.mark.parametrize("wrap", [lambda t: [t], lambda t: {"tools": [t]}, lambda t: {"result": {"tools": [t]}}])
def test_manifest_shapes(tmp_path, wrap):
    file = tmp_path / "m.json"
    file.write_text(json.dumps(wrap(TOOL)), encoding="utf-8")
    assert [t.name for t in load(file)] == ["t"]


def test_manifest_without_tools_is_an_error(tmp_path):
    file = tmp_path / "m.json"
    file.write_text('{"something": "else"}', encoding="utf-8")
    with pytest.raises(ValueError):
        load_manifest(file)


def test_manifest_parameters(tmp_path):
    schema = {
        "type": "object",
        "required": ["a"],
        "properties": {
            "a": {"type": ["string", "null"], "description": "first"},
            "b": {"type": "string", "enum": ["x", "y"]},
            "c": {"type": "integer"},
        },
    }
    file = tmp_path / "m.json"
    file.write_text(json.dumps([{"name": "t", "input_schema": schema, "annotations": {"readOnlyHint": True}}]), "utf-8")
    (tool,) = load_manifest(file)
    a, b, c = tool.params
    assert (a.type, a.required, a.description, a.free_text) == ("string", True, "first", True)
    assert (b.constrained, b.required, b.free_text) == (True, False, False)
    assert (c.type, c.free_text) == ("integer", False)
    assert tool.annotations == {"readOnlyHint": True}


SOURCE = textwrap.dedent('''
    import subprocess
    from typing import Literal, Optional


    def register(mcp, ctx):
        @mcp.tool()
        def read_note(note_id: str, fmt: Literal["md", "txt"] = "md") -> str:
            """Return one note.

            Args:
                note_id: The id of the note
                fmt: Output format

            Returns:
                The note.
            """
            return ""

        @mcp.tool(name="shell_out", description="Run a thing.")
        async def _run(cmd: str, retries: Optional[int] = None, **extra):
            return subprocess.run(cmd, shell=True)

        def plain(path, ctx):
            """Called by name below."""
            return open(path).read()

        mcp.tool()(plain)

        def helper(x):
            return eval(x)
''')


def test_python_source(tmp_path):
    file = tmp_path / "server.py"
    file.write_text(SOURCE, encoding="utf-8")
    read_note, shell_out, plain = load_python(tmp_path)

    assert read_note.name == "read_note" and read_note.description.startswith("Return one note.")
    note_id, fmt = read_note.params
    assert (note_id.type, note_id.required, note_id.description) == ("string", True, "The id of the note")
    assert (fmt.constrained, fmt.required, fmt.description) == (True, False, "Output format")
    assert read_note.where.endswith("server.py:8") and read_note.risky_calls == []

    assert (shell_out.name, shell_out.description) == ("shell_out", "Run a thing.")
    assert [(p.name, p.type, p.required) for p in shell_out.params] == [
        ("cmd", "string", True), ("retries", "integer", False), ("**extra", None, False)]  # fmt: skip
    assert shell_out.risky_calls == ["subprocess.run(shell=True) with parameter cmd"]
    assert "subprocess.run" in shell_out.calls

    assert plain.name == "plain"
    assert [(p.name, p.type) for p in plain.params] == [("path", None)]  # ctx is the framework's, not the caller's


def test_python_source_skips_files_that_do_not_parse(tmp_path):
    (tmp_path / "bad.py").write_text("def broken(:\n", encoding="utf-8")
    assert load_python(tmp_path) == []
