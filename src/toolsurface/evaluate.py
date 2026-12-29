"""Score the scanner against a surface with known faults.

A truth file maps each tool to the labels it must get ("rules", "caps") and the labels that are defensible
either way ("rules_optional", "caps_optional"). Optional labels are ignored: finding one is not a hit and not
a false alarm.
"""

from __future__ import annotations

from .caps import keyword_caps
from .model import Tool
from .review import review, review_findings, suspects
from .rules import JUDGMENT_RULES, check_all

STRUCTURAL_RULES = ("TS001", "TS002", "TS007", "TS008")


def score(found: dict[str, set[str]], truth: dict[str, dict], kind: str, only: tuple[str, ...] | None = None) -> dict:
    """Compare found labels with the truth. `kind` is "rules" or "caps"; `only` limits which labels count."""
    hits, misses, extras = [], [], []
    for name, entry in truth.items():
        wanted = set(entry[kind])
        allowed = wanted | set(entry.get(kind + "_optional", []))
        got = found.get(name, set())
        if only is not None:
            wanted, got = wanted & set(only), got & set(only)
        hits += [(name, label) for label in sorted(wanted & got)]
        misses += [(name, label) for label in sorted(wanted - got)]
        extras += [(name, label) for label in sorted(got - allowed)]
    tp, fn, fp = len(hits), len(misses), len(extras)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1,
            "misses": misses, "extras": extras}  # fmt: skip


def _by_tool(findings) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for item in findings:
        found.setdefault(item.tool, set()).add(item.rule)
    return found


def evaluate(tools: list[Tool], truth: dict[str, dict], backend=None) -> dict[str, dict]:
    """One row per (what is scored, who found it). The review rows are present only when a backend is given."""
    names = [tool.name for tool in tools]
    if set(names) != set(truth) or len(names) != len(set(names)):
        raise ValueError(
            f"surface and truth must list the same tools once each: only in surface "
            f"{sorted(set(names) - set(truth))}, only in truth {sorted(set(truth) - set(names))}, "
            f"repeated {len(names) - len(set(names))}"
        )
    findings = check_all(tools)
    rule_labels = _by_tool(findings)
    keyword = {tool.name: set(keyword_caps(tool, findings)) for tool in tools}
    rows = {
        "structural rules": score(rule_labels, truth, "rules", STRUCTURAL_RULES),
        "judgment rules, keywords": score(rule_labels, truth, "rules", JUDGMENT_RULES),
        "capabilities, keywords": score(keyword, truth, "caps"),
    }
    if backend is not None:
        result = review(tools, backend, alone=suspects(tools, findings))
        rows[f"judgment rules, {result.reviewer} review"] = score(
            _by_tool(review_findings(tools, result.labels)), truth, "rules", JUDGMENT_RULES
        )
        rows[f"capabilities, {result.reviewer} review"] = score(
            {name: set(label["capabilities"]) for name, label in result.labels.items()}, truth, "caps"
        )
        rows["_unreviewed"] = result.unreviewed
        rows["_reviewed"] = f"{len(result.labels)} of {len(tools)}"
        rows["_cost_usd"] = getattr(backend, "cost_usd", None)
        rows["_tokens"] = (getattr(backend, "input_tokens", 0), getattr(backend, "output_tokens", 0))
    return rows


def table(rows: dict[str, dict]) -> str:
    lines = ["| Scored | Found by | Hits | Misses | False alarms | Precision | Recall |", "|---|---|---|---|---|---|---|"]
    for name, row in rows.items():
        if name.startswith("_"):
            continue
        what, _, who = name.partition(", ")
        lines.append(f"| {what} | {who or 'rules'} | {row['tp']} | {row['fn']} | {row['fp']} | "
                     f"{row['precision']:.2f} | {row['recall']:.2f} |")  # fmt: skip
    return "\n".join(lines)
