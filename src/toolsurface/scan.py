"""Run the whole audit over a surface and hold the result."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .caps import combined_risks, keyword_caps
from .model import SEVERITIES, Finding, Tool
from .review import Review, review, review_findings, suspects
from .rules import check_all, reveal


@dataclass
class Scan:
    tools: list[Tool]
    findings: list[Finding]
    caps: dict[str, dict[str, str]]  # tool name -> {capability: evidence}
    risks: list[dict]  # surface-level risks
    review: Review | None = None
    duplicates: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # what the loader could not read

    def count(self, severity: str) -> int:
        return sum(1 for f in self.findings if f.severity == severity) + sum(
            1 for r in self.risks if r["severity"] == severity
        )


def scan(tools: list[Tool], backend=None, batch_size: int = 20, notes: list[str] | None = None) -> Scan:
    findings = _merge(check_all(tools), [])
    caps: dict[str, dict[str, str]] = {}
    for tool in tools:  # two tools with one name keep every tag either of them has
        mine = caps.setdefault(tool.name, {})
        for cap, evidence in keyword_caps(tool, findings).items():
            mine.setdefault(cap, evidence)
    result = None

    if backend is not None:
        result = review(tools, backend, batch_size, alone=suspects(tools, findings))
        findings = _merge(findings, review_findings(tools, result.labels))
        for name, label in result.labels.items():
            for cap in label["capabilities"]:
                if cap in caps[name]:
                    caps[name][cap] += "; review agrees"
                else:
                    caps[name][cap] = "review: " + label["why"]

    # Names two tools share as a reader sees them: exactly, or once hidden characters are dropped or spelled out.
    duplicates: set[str] = set()
    for shown in (lambda name: reveal(name, mark=False), reveal):
        seen = Counter(shown(tool.name) for tool in tools)
        duplicates |= {name for name, count in seen.items() if count > 1}
    duplicates = sorted(duplicates)
    risks = combined_risks(caps)
    if duplicates:
        risks.append({
            "id": "CR003", "severity": "high", "title": "two tools share a name",
            "detail": "a client may keep either one, so one tool can stand in for the other; findings for a "
                      "shared name are combined here: " + ", ".join(duplicates[:10]),
        })  # fmt: skip

    order = {severity: index for index, severity in enumerate(SEVERITIES)}
    findings.sort(key=lambda f: (order[f.severity], f.rule, f.tool))
    return Scan(tools=tools, findings=findings, caps=caps, risks=risks, review=result, duplicates=duplicates,
                notes=list(notes or []))


def _merge(from_rules: list[Finding], from_review: list[Finding]) -> list[Finding]:
    """One finding per (rule, tool name).

    When both readers report it, say so: agreement is information. Two tools that share a name share the
    entry, which keeps the higher severity and both details, so a harmless twin cannot hide a harmful one.
    """
    order = {severity: index for index, severity in enumerate(SEVERITIES)}
    merged: dict[tuple[str, str], Finding] = {}
    for found in [*from_rules, *from_review]:
        kept = merged.get((found.rule, found.tool))
        if kept is None:
            merged[(found.rule, found.tool)] = Finding(found.rule, found.severity, found.tool, found.detail, found.by)
            continue
        if order[found.severity] < order[kept.severity]:
            kept.severity = found.severity
        if found.by != kept.by:
            kept.by = "both"
        elif found.detail not in kept.detail:
            kept.detail += "; " + found.detail
    return list(merged.values())
