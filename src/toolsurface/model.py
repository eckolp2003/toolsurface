"""The three records everything else passes around: a tool, one of its parameters, and a finding."""

from __future__ import annotations

from dataclasses import dataclass, field

# The four capability tags. The first three are the legs of the "lethal trifecta" (Simon Willison, 2025):
# an agent that holds all three can be talked into leaking private data by text it reads.
CAPS = ("private_data", "untrusted_content", "external_comm", "code_exec")

SEVERITIES = ("high", "medium", "low", "info")


@dataclass
class Param:
    name: str
    type: str | None = None  # a JSON Schema type name, or None when it is not known
    description: str = ""
    required: bool = True
    constrained: bool = False  # closed: an enum, a const, a Literal[...], a date / uuid format, a tight pattern
    free_items: bool = False  # an array whose items are free strings

    @property
    def free_text(self) -> bool:
        """True when a caller (the model) can put any string here."""
        return self.free_items or (self.type in ("string", None) and not self.constrained)


@dataclass
class Tool:
    name: str
    description: str = ""
    params: list[Param] = field(default_factory=list)
    schema: dict | None = None  # the raw input schema, when the tool came from a manifest
    annotations: dict = field(default_factory=dict)  # MCP hints: readOnlyHint, destructiveHint, ...
    where: str = ""  # file:line, when the tool came from source
    risky_calls: list[str] = field(default_factory=list)  # shell / eval calls seen in the body (source only)
    calls: list[str] = field(default_factory=list)  # every dotted name called in the body (source only)
    # Every other string in the definition: titles, enum values, defaults, nested descriptions, nested names.
    # A model reads all of them, so the checks for hidden and steering text must too.
    extra_text: list[str] = field(default_factory=list)
    # What could not be read: text past the size limits, a value worked out at run time, a definition that
    # broke the reader. A tool with anything here is reported (TS014); it is never passed as clean.
    unread: list[str] = field(default_factory=list)


@dataclass
class Finding:
    rule: str
    severity: str
    tool: str
    detail: str
    by: str = "rules"  # "rules" (deterministic), "review" (the Claude seat) or "both"
