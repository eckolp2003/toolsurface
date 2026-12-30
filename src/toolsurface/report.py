"""Write a scan as Markdown for people or JSON for programs."""

from __future__ import annotations

import json
from dataclasses import asdict

from .model import CAPS, SEVERITIES
from .rules import RULES, reveal
from .scan import Scan

_LISTED = 12  # tools named per rule before the list is cut


_ENTITIES = {"&": "&amp;", "<": "&lt;", ">": "&gt;", "|": "&#124;", "`": "&#96;"}
_MARKUP = set("\\*_[]()#!~")


def _one_line(text: str, limit: int) -> str:
    return " ".join("".join(ch if ch.isprintable() else " " for ch in str(text)).split())[:limit]


def _safe(text: str, limit: int = 400) -> str:
    """Untrusted text made safe to put inside a Markdown line.

    It is cut to one line, control characters go, and every character Markdown or HTML gives a meaning to is
    escaped, the backslash included, so the text cannot open a link, a heading, emphasis, a code fence or a
    tag, and a bare address is not turned into a link. The cut comes first, so an escape is never left half written.
    """
    escaped = "".join(_ENTITIES.get(ch) or ("\\" + ch if ch in _MARKUP else ch) for ch in _one_line(text, limit))
    return escaped.replace("://", "\\://").replace("www.", "www\\.")  # keep a renderer from making bare links


def _code(name: str, limit: int = 120) -> str:
    """A tool name as a code span, where nothing is markup. Hidden characters are spelled out first."""
    name = _one_line(reveal(str(name)), limit).replace("`", "'")
    return f"`{name}`" if name else "(no name)"


def to_json(result: Scan) -> str:
    return json.dumps(
        {
            "tools": len(result.tools),
            "notes": result.notes,
            "risks": result.risks,
            "findings": [asdict(f) for f in result.findings],
            "capabilities": result.caps,
            "unreviewed": result.review.unreviewed if result.review else None,
            "review": {"backend": result.review.backend, "reviewer": result.review.reviewer,
                       "model": result.review.model, "served": result.review.served,
                       "calls": result.review.calls} if result.review else None,
        },
        indent=2,
    )


def to_markdown(result: Scan, title: str = "Tool surface audit") -> str:
    lines = [f"# {title}", ""]
    reviewed = "deterministic rules only"
    if result.review:
        done = len(result.review.labels)
        # The name of the model that answered comes from the API's reply, so it is escaped like any other text.
        served = ", ".join(_safe(name, 80) for name in result.review.served)
        answered = f", answered by {served}" if served else ""
        who = result.review.reviewer
        reviewed = (f"deterministic rules, plus {'an' if who[:1] in 'AEIOU' else 'a'} {who} review of "
                    f"{done} of {len(result.tools)} tool names "
                    f"(asked {result.review.model} through {result.review.backend}{answered}, "
                    f"{result.review.calls} calls)")  # fmt: skip
    lines += [f"{len(result.tools)} tools read. Checked with {reviewed}.", ""]
    lines += ["| Severity | Count |", "|---|---|"]
    lines += [f"| {severity} | {result.count(severity)} |" for severity in SEVERITIES]
    lines.append("")

    if result.review and result.review.unreviewed:
        lines += ["## Not reviewed", "",
                  "The reviewer gave no answer for these tools. They are not clean; they are unread.", ""]  # fmt: skip
        lines += [f"- {_code(name)}: {_safe(reason)}" for name, reason in sorted(result.review.unreviewed.items())]
        lines.append("")

    if result.notes:
        lines += ["## Not read", "", "Parts of the input the loader could not follow. Tools may be missing.", ""]
        lines += [f"- {_safe(note)}" for note in result.notes[:40]]
        lines.append("")

    lines += ["## Risks across the surface", ""]
    if result.risks:
        lines += [f"- **{risk['id']} ({risk['severity']}): {risk['title']}.** {_safe(risk['detail'], 900)}"
                  for risk in result.risks]
    elif result.review and result.review.unreviewed:
        lines.append("None found among the tools that were read. Some tools were not reviewed (see above).")
    else:
        lines.append("None found.")
    lines.append("")

    lines += ["## Capabilities", "", "| Capability | Tools |", "|---|---|"]
    for cap in CAPS:
        lines.append(f"| {cap} | {sum(1 for caps in result.caps.values() if cap in caps)} |")
    lines.append("")

    lines += ["## Findings by rule", ""]
    for rule, (name, _) in RULES.items():
        found = [f for f in result.findings if f.rule == rule]
        if not found:
            continue
        lines += [f"### {rule} {name}: {len(found)} ({found[0].severity})", ""]
        for item in found[:_LISTED]:
            source = "" if item.by == "rules" else f" [{item.by}]"
            lines.append(f"- {_code(item.tool)}{source}: {_safe(item.detail)}")
        if len(found) > _LISTED:
            lines.append(f"- and {len(found) - _LISTED} more (see the JSON report)")
        lines.append("")
    return "\n".join(lines)
