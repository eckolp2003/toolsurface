import pytest

from toolsurface.load import _from_manifest


@pytest.fixture
def make():
    """Build a Tool the way a manifest would: make(name, description, {param: schema}, annotations=..., schema=...)."""

    def build(name, description="A tool that does one plain thing.", props=None, annotations=None, schema="closed"):
        props = props or {}
        if schema == "closed":
            schema = {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}
        raw = {"name": name, "description": description, "inputSchema": schema}
        if annotations:
            raw["annotations"] = annotations
        return _from_manifest(raw)

    return build


S = {"type": "string"}
I = {"type": "integer"}
