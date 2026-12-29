"""Command line.

    toolsurface scan <manifest.json | server.py | folder> [--review sdk|claude-code|openai|codex] [--model ID]
                                                           [--format md|json] [--out FILE]
                                                           [--fail-on high|medium|low]
    toolsurface eval <surface.json> <truth.json> [--review sdk|claude-code|openai|codex] [--model ID] [--details]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .evaluate import evaluate, table
from .load import load
from .model import SEVERITIES
from .report import to_json, to_markdown
from .review import DEFAULT_MODEL, AnthropicBackend, ClaudeCodeBackend, CodexBackend, OpenAIBackend
from .scan import scan

_PACKAGES = {"sdk": ("anthropic", "review"), "openai": ("openai", "review-openai")}  # --review -> (package, extra)


def _backend(choice: str | None, model: str | None, effort: str):
    if choice == "sdk":
        return AnthropicBackend(model=model or DEFAULT_MODEL, effort=effort)
    if choice == "claude-code":
        return ClaudeCodeBackend(model=model or DEFAULT_MODEL, effort=effort)
    if choice == "openai":
        if not model:
            raise ValueError("--review openai needs --model: name an OpenAI model your key can use (no default)")
        return OpenAIBackend(model=model, effort=effort)
    if choice == "codex":
        if not model:
            raise ValueError("--review codex needs --model: name a model your codex sign-in can use (no default)")
        return CodexBackend(model=model, effort=effort)
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="toolsurface", description="Audit the tool surface of an AI agent.")
    commands = parser.add_subparsers(dest="command", required=True)

    def review_options(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--review", choices=["sdk", "claude-code", "openai", "codex"],
                         help="add a model's review (off by default): Claude through the API (sdk) or through "
                              "Claude Code, or an OpenAI model through the API (openai) or through the "
                              "Codex command (codex)")  # fmt: skip
        sub.add_argument("--model",
                         help=f"default {DEFAULT_MODEL} for the Claude reviews; required with openai and codex")
        sub.add_argument("--effort", default="medium", choices=["low", "medium", "high", "xhigh", "max"])

    scan_cmd = commands.add_parser("scan", help="audit a manifest, a Python file or a folder of them")
    scan_cmd.add_argument("path")
    scan_cmd.add_argument("--format", choices=["md", "json"], default="md")
    scan_cmd.add_argument("--out", help="write the report here instead of printing it")
    scan_cmd.add_argument("--fail-on", choices=SEVERITIES[:3], help="exit 1 if anything at this severity or above")
    review_options(scan_cmd)

    eval_cmd = commands.add_parser("eval", help="score the scanner against a surface with known faults")
    eval_cmd.add_argument("surface")
    eval_cmd.add_argument("truth")
    eval_cmd.add_argument("--details", action="store_true", help="list every miss and false alarm")
    review_options(eval_cmd)

    args = parser.parse_args(argv)
    try:
        return _run(args, _backend(args.review, args.model, args.effort))
    except ImportError:
        package, extra = _PACKAGES.get(args.review, _PACKAGES["sdk"])
        print(f"toolsurface: --review {args.review} needs the {package} package: pip install 'toolsurface[{extra}]'",
              file=sys.stderr)  # fmt: skip
    except (RecursionError, MemoryError):
        print("toolsurface: the input is nested too deeply to read", file=sys.stderr)
    except (OSError, ValueError) as error:  # a missing path, a manifest that is not one, mismatched truth
        print(f"toolsurface: {error}", file=sys.stderr)
    return 2


def _run(args, backend) -> int:
    if args.command == "eval":
        truth = json.loads(Path(args.truth).read_text(encoding="utf-8-sig"))
        rows = evaluate(load(args.surface), truth, backend)
        print(table(rows))
        if "_reviewed" in rows:
            print(f"\nReviewed: {rows['_reviewed']} tools.")
        if rows.get("_unreviewed"):
            print(f"NOT VALID AS A SCORE: {len(rows['_unreviewed'])} tools were not reviewed. Their faults count "
                  "as misses, but their false alarms cannot be counted, so precision is overstated.")
        if rows.get("_cost_usd"):
            print(f"\nReview cost reported by the claude command: ${rows['_cost_usd']:.2f}")
        if any(rows.get("_tokens", ())):
            print("Review used {} input and {} output tokens".format(*rows["_tokens"]), file=sys.stderr)
        if args.details:
            for name, row in rows.items():
                if not name.startswith("_"):
                    print(f"\n{name}\n  missed: {row['misses']}\n  false alarms: {row['extras']}")
        return 0

    notes: list[str] = []
    tools = load(args.path, notes)
    for note in notes:
        print(note, file=sys.stderr)
    if not tools:
        print(f"No tools found in {args.path}.", file=sys.stderr)
        return 2
    result = scan(tools, backend, notes=notes)
    if getattr(backend, "cost_usd", 0):
        print(f"Review cost reported by the claude command: ${backend.cost_usd:.2f}", file=sys.stderr)
    if getattr(backend, "input_tokens", 0):
        print(f"Review used {backend.input_tokens} input and {backend.output_tokens} output tokens", file=sys.stderr)
    text = to_json(result) if args.format == "json" else to_markdown(result, f"Tool surface audit: {args.path}")
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        unread = len(result.review.unreviewed) if result.review else 0
        print(f"{len(tools)} tools, {len(result.findings)} findings, {len(result.risks)} surface risks"
              + (f", {unread} NOT REVIEWED" if unread else "") + f" -> {args.out}")
    else:
        print(text)
    if args.fail_on:
        if result.review and result.review.unreviewed:  # an unread tool is not a passing one
            print(f"{len(result.review.unreviewed)} tools were not reviewed: failing.", file=sys.stderr)
            return 1
        limit = SEVERITIES.index(args.fail_on)
        if any(result.count(severity) for severity in SEVERITIES[: limit + 1]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
