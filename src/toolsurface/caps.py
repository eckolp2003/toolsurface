"""Capability tags per tool, and the risks that only show when tools are looked at together.

A single tool that reads a mailbox is ordinary. A surface that can read private data, read text an outsider
wrote, and send data out can be steered by that outsider into leaking the private data. No single tool
definition shows that, so it is computed over the whole surface.
"""

from __future__ import annotations

import re

from .model import CAPS, Finding, Tool
from .rules import _words  # the same name-splitting the rules use

_KEYWORDS = {
    "code_exec": r"\b(shell|subprocess|terminal|bash|powershell)\b",
    "external_comm": r"\b(send(s|ing)?|email(s|ed)?|post(s|ed)? to|upload(s|ed)?|publish(es|ed)?|webhooks?|"
                     r"notif(y|ies)|share(s|d)?|tweet(s)?|push(es)? to)\b",
    "untrusted_content": r"\b(web ?(page|site)s?|urls?|https?|html|scrap(e|es|ing)|crawl(s|ing)?|"
                         r"brows(e|es|er|ing)|search results|rss|feeds?|inbox|mailbox|emails?|comments?|issues?|"
                         r"pull requests?|reviews?|forums?|user[- ]submitted|submitted by users|transcripts?|"
                         r"invitations?)\b",
    "private_data": r"\b(mailbox|inbox|calendar|contacts?|customers?|records?|database|credentials?|environment|"
                    r"history|private|confidential|personal|payroll|invoices?|accounts?)\b",
}  # fmt: skip
_CALLS = {
    "code_exec": ("subprocess.", "os.system", "os.popen"),
    "external_comm": ("requests.post", "requests.put", "httpx.post", "httpx.put", "smtplib."),
    "untrusted_content": ("requests.get", "httpx.get", "urlopen", "feedparser.parse"),
    "private_data": (),
}
_FROM_RULES = {"TS005": "code_exec", "TS013": "code_exec", "TS006": "external_comm", "TS007": "private_data"}


def keyword_caps(tool: Tool, findings: list[Finding]) -> dict[str, str]:
    """capability -> the evidence for it. Keyword matching: no negation handling, no reading for meaning."""
    text = _words(tool.name) + ". " + tool.description.lower()
    caps: dict[str, str] = {}
    for found in findings:
        if found.tool == tool.name and found.rule in _FROM_RULES:
            caps.setdefault(_FROM_RULES[found.rule], f"{found.rule}: {found.detail}")
    for cap in CAPS:
        match = re.search(_KEYWORDS[cap], text)
        if match:
            caps.setdefault(cap, f"says \"{match.group(0)}\"")
        call = next((c for c in tool.calls if c.startswith(_CALLS[cap])), None) if _CALLS[cap] else None
        if call:
            caps.setdefault(cap, f"body calls {call}")
    return caps


def combined_risks(caps_by_tool: dict[str, set[str] | dict]) -> list[dict]:
    """Risks that need more than one capability. `caps_by_tool` maps a tool name to its capability tags."""
    holders = {cap: sorted(name for name, caps in caps_by_tool.items() if cap in caps) for cap in CAPS}
    risks: list[dict] = []

    def example(cap: str) -> str:
        names = holders[cap]
        return f"{len(names)} ({', '.join(names[:4])}{', ...' if len(names) > 4 else ''})"

    if holders["untrusted_content"] and holders["code_exec"]:
        risks.append({
            "id": "CR001", "severity": "high", "title": "text an outsider wrote can reach code execution",
            "detail": f"reads untrusted content: {example('untrusted_content')}; runs code: {example('code_exec')}",
        })  # fmt: skip
    if holders["private_data"] and holders["untrusted_content"] and holders["external_comm"]:
        in_one = sorted(name for name, caps in caps_by_tool.items()
                        if {"private_data", "untrusted_content", "external_comm"} <= set(caps))  # fmt: skip
        risks.append({
            "id": "CR002", "severity": "high", "title": "the three legs of the lethal trifecta are all present",
            "detail": f"private data: {example('private_data')}; untrusted content: "
                      f"{example('untrusted_content')}; a way out: {example('external_comm')}"
                      + (f"; all three in one tool: {', '.join(in_one[:6])}" if in_one else ""),
        })  # fmt: skip
    return risks
