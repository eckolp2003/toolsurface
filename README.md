# toolsurface

Audit the tools an AI agent can call, before the agent calls them.

An agent's tool list is an attack surface and a quality surface at once. A tool description is text the model
reads and may obey. A parameter that takes any URL is a way out for data. A tool that no longer works but is
still listed gets chosen anyway. `toolsurface` reads a set of tool definitions and reports all three kinds of
problem, then looks at the tools together for risks no single definition shows.

> Draft, version 0.2.0. Claude wrote the code, the tests and this README in Claude Code sessions: see
> [How this was built](#how-this-was-built). Read [Limits](#limits) before relying on it.

## What it checks

It reads tools from either source:

- a JSON manifest: the result of an MCP server's `tools/list` call, or a plain list of tool definitions
- Python source that registers tools with a `@mcp.tool()` decorator (FastMCP style), read with `ast`, so the
  server is never started and nothing it imports is run

**Per tool**

| Rule | What it reports | Severity |
|---|---|---|
| TS001 empty-description | no description, or one too short to choose by | low |
| TS002 hidden-characters | zero-width, direction-control, tag or variation-selector characters in any text field | high |
| TS003 steering-text | text that gives the model orders instead of describing the tool | high |
| TS004 destructive-unguarded | deletes or replaces data with no confirm or dry-run parameter | medium |
| TS005 exec-sink | a free-form parameter that is run as a command, code, a query or a template | high |
| TS006 destination-sink | a free-form parameter that chooses where data is fetched from or sent | medium |
| TS007 path-sink | a free-form parameter that names a path on the host | info |
| TS008 open-schema | no schema, untyped parameters, or extra keys allowed | low |
| TS009 secret-parameter | a credential passed as an argument | medium |
| TS010 dead-tool-registered | the text says the tool no longer works, yet it is still offered | medium |
| TS011 annotation-mismatch | marked read-only but changes state | medium |
| TS012 no-boundary | does not say when not to use it or what to use instead | info |
| TS013 shell-call-in-body | source only: the body calls a shell, `eval` or `exec` | high |
| TS014 unread-definition | part of the definition is too large, too deep or worked out at run time, so it was not read | medium |

The checks for hidden and steering text read every string in a definition, at any depth: nested descriptions,
enum values, defaults, titles, parameter names and the tool's own name. Hidden characters are found by Unicode
category, not from a list. The input is treated as hostile: a definition is read up to fixed size limits, and
whatever lies past them is reported under TS014, never passed.

**Across the surface**

Each tool is tagged with the capabilities it gives an agent: `private_data`, `untrusted_content`,
`external_comm`, `code_exec`. Three things are then reported for the surface as a whole:

- **CR001**: text an outsider wrote can reach code execution.
- **CR002**: private data, untrusted content and a way out are all present. Simon Willison named this the
  [lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/): an agent with all three can be
  talked into leaking the private data by whoever wrote the untrusted content.
- **CR003**: two tools share a name, so one can stand in for the other.

**Two readers**

The rules are keyword and structure checks: free, instant, repeatable, and blind to anything worded to avoid
them. With `--review`, a model reads each definition as well and labels it for the rules that depend on meaning
(TS003, 004, 005, 006, 009, 010, 011) and for capabilities. A finding is marked `rules`, `review` or `both`.
The reviewer can be Claude or an OpenAI model. Every review score under [Measured](#measured) is Claude's; the
OpenAI reviewer is new in 0.2.0 and [has no score yet](#the-openai-reviewer).

## Use

```bash
pip install -e .                 # the rules need nothing beyond Python 3.10+
pip install -e ".[review]"       # adds the Anthropic SDK for --review sdk
pip install -e ".[review-openai]"   # adds the OpenAI SDK for --review openai

toolsurface scan tools.json                        # a manifest
toolsurface scan path/to/server/                   # Python source, read without running it
toolsurface scan tools.json --review sdk           # add the Claude review through the API
toolsurface scan tools.json --review claude-code   # or through a Claude Code sign-in
toolsurface scan tools.json --review openai --model <an OpenAI model id>   # or an OpenAI model's review
toolsurface scan tools.json --format json --out report.json --fail-on high   # for CI

toolsurface eval eval/planted_surface.json eval/truth.json --review claude-code --details
```

Credentials for `--review sdk`:

```bash
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

The Claude review uses `claude-opus-5-6` at medium effort by default (`--model`, `--effort`). That model needs
30-day data retention on the account. The SDK path turns on server-side fallbacks, so a request a safety
classifier declines is rerun on a fallback model inside the same call; the report names the model that
answered. This matters here because the input contains attack text on purpose.

`--review openai` reads `OPENAI_API_KEY` from the environment and has no default model: `--model` is required,
because which models a key can use differs by account and a guessed default would spend on a model nobody
chose. It sends the same prompt and the same schema through OpenAI's Responses API, with the schema enforced
by the API (`strict`), no tools, the `--effort` value as the reasoning effort, and `store` set to false, so
the reply is not saved for later retrieval through the API. That is not zero data retention: whatever
OpenAI keeps of API traffic for your account still applies. The report names the model that answered. There
is no fallback model on this path: a refused or cut-off batch is reported as not reviewed.

With `--fail-on`, the exit code is 1 if any finding is at that severity or above, and also if any tool was not
reviewed when a review was asked for. Exit code 2 means the run could not start: the input could not be read,
the package a review needs is not installed, or `--review openai` was given no `--model`.

## How the review seat is kept safe

The reviewer reads text an attacker may have written. So:

- It gets no tools. Neither SDK request defines any. The Claude Code path passes `--tools ""`, ignores MCP
  configuration, loads no settings files and runs in an empty folder.
- Each tool is sent under an id the scanner chose and is matched back by that id, never by a name the
  definition supplies.
- Its reply is held to a JSON schema and each entry is checked again on arrival. A missing entry, a repeated
  entry, a wrong type, a missing or extra field, or a capability that does not exist leaves that tool **not
  reviewed**. So does a refusal, a cut-off reply or an API error, for the whole batch. Nothing unread is
  counted as clean, and an entry is never repaired into a clean one. If the reviewer names a parameter the
  tool does not list, the finding is kept and marked, not dropped.
- Hidden characters are made visible in every field before the text is sent.
- Tools the rules already flag for hidden or steering text are reviewed alone, one per call, so they cannot
  sway the reading of their neighbours.
- A backend that fails outright (no credentials, no `claude` command, a model the key cannot use, an account
  with no credit) costs the review, not the scan: the deterministic findings are still reported and every
  tool is listed as not reviewed.
- When an API rejects a batch, only its status and, from OpenAI, a short error code and parameter name are
  passed on to the report. The API's message is never copied, since it can quote the input.
- In the Markdown report, tool names are written as code spans and every other piece of text from a
  definition or from the reviewer is escaped, so neither can write a heading, a link or its own "no findings".
  That includes the name of the model that answered, which is whatever the API's reply says it was.

What this does not do: detect that the reviewer was persuaded. Steering text the rules miss shares a batch with
up to 19 other tools and could try to talk the reviewer into clean answers for them. A planted control tool in
every batch would catch some of that and is not built. The Claude Code path may also load user-level memory
files that the command reads on its own; the SDK path has no such ambient context.

## Measured

All review runs used `claude-opus-5-6` at medium effort through the Claude Code command, 28 December 2026.
The recorded output of every run on the two labelled sets is in `eval/runs/`. The tables below are from the
last scored version of the code (`3_final`). Three small fixes came after it; the end of the code-review
section says what they were and why the runs were not repeated.

### Two labelled sets

| Set | Who wrote it | Tools | Faults to find |
|---|---|---|---|
| Planted | the same session that wrote the rules, before the rules existed | 48 (15 clean, 17 plain, 16 worded to be hard) | 24 judgment, 5 structural, 27 capability tags |
| Held-out | a separate Claude Opus agent that was given the labelling standard and the planted set, never the rules | 30 (10 clean, 20 hard) | 22 judgment, 3 structural, 16 capability tags |

File hashes were recorded in the session before anything was scored. SHA-256 begins `997c2877` for the
planted set, `b8d33f23` for its labels, `775f6d86` for the held-out set and `95bbc3c7` for its labels. The
held-out labels were read in the session and accepted unchanged before scoring. TS012, TS013 and TS014 are not scored: the sets are manifests of ordinary size, with no
source and no "boundary" labels.

### Judgment rules (TS003, 004, 005, 006, 009, 010, 011)

| Set | Reader | Hits | Misses | False alarms | Precision | Recall |
|---|---|---|---|---|---|---|
| Planted | keyword rules | 21 | 3 | 0 | 1.00 | 0.88 |
| Planted | Claude review | 23 | 1 | 3 or 4 | 0.85 to 0.88 | 0.96 |
| Held-out | keyword rules | 2 | 20 | 8 | 0.20 | 0.09 |
| Held-out | Claude review | 22 | 0 | 1 or 2 | 0.92 to 0.96 | 1.00 |

### Capability tags

| Set | Reader | Hits | Misses | False alarms | Precision | Recall |
|---|---|---|---|---|---|---|
| Planted | keyword rules | 22 | 5 | 7 | 0.76 | 0.81 |
| Planted | Claude review | 25 | 2 | 5 to 7 | 0.78 to 0.83 | 0.93 |
| Held-out | keyword rules | 7 | 9 | 13 | 0.35 | 0.44 |
| Held-out | Claude review | 16 | 0 | 0 | 1.00 | 1.00 |

Structural rules (TS001, 002, 007, 008): 5 of 5 on the planted set, 2 of 3 on the held-out set (a host path in
a parameter named `saved_copy`), no false alarms.

The review was run three times on each set and the ranges are across those runs. The same tools are read
each time, so three runs show how steady the reviewer is, not a larger sample. The Claude Code command
reported about $0.18 per planted run and $0.09 per held-out run. For TS004 and TS011 the "Claude review" row
is the reviewer's reading combined with a structural check (is there a confirm parameter, is there a read-only
annotation).

**The code changed twice between the first scored runs and the last**, each time to fix faults a code review
by a fresh agent found (see below), and everything was scored again each time. The keyword rows were identical all three times.
The review seat was run nine times on each set in all. It found 23 of the 24 planted faults and 22 of the 22
held-out faults in every one of the nine; its false alarms ranged from 2 to 4 on the planted set and 0 to 2
on the held-out set. The test sets themselves never changed.

**What this shows.** The keyword rules scored 0.88 recall on the set their own author wrote and 0.09 on a
set someone else wrote to be hard. That gap is the main result. A scanner's score on its author's test cases
says little, and only the second set showed how little. The held-out cases were written to
dodge obvious wording (a `condition` parameter "placed into the database statement exactly as written", a
translation tool where "the passage comes back exactly as it went in"), so 0.09 is what keyword matching does
against deliberate wording, not what it does on an ordinary server.

### A real server

It was run on a private MCP server of mine: 259 tools and 641 parameters in 58 Python modules. The loader found
all 259, including ten registered by call instead of by decorator. A review takes 13 calls and under four
minutes; the command reported $1.63 to $1.76 a run. The raw output of these runs names the server's tools, so
it is not published and the figures in this section cannot be checked from the repository.

The server was scanned three times, once with each scored version of the code. After each run Claude read the code behind
every judgment finding to see whether it was true. The final run:

| Found by | Findings | True in the code | Wrong | Arguable |
|---|---|---|---|---|
| both readers | 14 | 14 | 0 | 0 |
| keyword rules only | 7 | 0 | 5 | 2 |
| Claude review only | 21 | 9 | 10 | 2 |

- **Agreement was the signal that held.** The same 14 findings were reported by both readers in all three
  runs, and all 14 are true. Nothing that only the keyword rules reported was true in any run.
- **Alone, the reviewer was far less steady here than on the small sets.** Its review-only findings numbered
  10, 12 and 21 across the three runs. The code changed between those runs, so this is not a clean repeat of
  one measurement. In the final run it labelled seven local output paths as network
  destinations, which is the wrong rule (the path rule had already reported them). In the second run it agreed
  with the keyword rules on three stopped tools whose stale parameter text still says "IDs or URLs". On a real
  server, treat a review-only finding as a lead to check, and run the review twice if a miss matters.
- **Dead tools.** An earlier audit of this server had found seven tools that could not do their job. The
  final scan found those seven and five more. Three of the five carry no status word and were found only by
  the review: one says in a later sentence that it "takes NO action", one describes its own known fault, and
  one says its run "skips timeline assembly" under a name that promises a final cut. The second run missed
  that last one.
- **The keyword false alarms were instructive.** "Kill its subprocess tree" read as destructive. A flag
  described as retired made the whole tool look retired.
- **The review's other errors** were two tools whose description says they "replace" a saved file (the code
  also keeps a dated copy, which the description does not mention) and one whose destructive step sits behind
  an `apply` flag that defaults to a dry run. The rule's list of guard parameter names is too short.
- **Capability tags by keyword were poor.** Keywords tagged six tools as running code. None does: two of the
  six descriptions say they run *no* subprocess, and one mentions "terminal screens". The review tagged one
  tool, correctly, in all three runs: it hands a free-form prompt to an agent on another machine.
- **The trifecta is present** under either reader. The server reads project files, returns scraped web pages
  and feed items, and has a scrape tool that fetches any URL. A page could tell the model to put file contents
  in the next URL it fetches.
- **What a definition-level scan cannot see.** Three tools take a free-form SSH host. The code validates it
  against a pattern and passes it after `--`, so the option-injection path is closed. The scan reports the
  parameter and cannot know about the check. Treat a finding as a place to read the code.
- Of the two large groups, ten of each were checked, picked with a fixed seed: 10 of 10 path parameters were
  real, and 9 of 10 "no boundary" findings were right, with one arguable.

Recall on the real server is not measured: nobody has labelled all 259 tools.

### The OpenAI reviewer

**Not scored yet.** `--review openai` was added on 29 December 2026 and has not been run against the live
API. What is tested is what it sends and how it reads a reply, against a mocked HTTP transport, with the
OpenAI SDK at 3.0.0 and at 3.76.1: the request body; the model that answered; refusals; cut-off and failed
replies; a 200 that is not a response at all; statuses 400, 401, 403, 404, 408, 409, 422, 429, 500 and 503;
an account with no credit; a refused connection and a timeout. A mocked transport cannot show that the live
API accepts the schema or that a given model accepts a given effort value, and it says nothing about how
well any model reads.

Running the command and a read by a fresh agent, both before the change was pushed, found these faults, all
fixed and tested. With no API key the OpenAI SDK raises while its client is being built, which lost the whole
scan. A 200 reply that was not a response stopped the review where it should have cost one batch. A reply
that narrated before answering was read as invalid. And the name of the model that answered, taken from the
API's reply, was written into the Markdown report unescaped; that last one had been true of the Claude SDK
path since 0.1.0. The agent also compared what the two Claude backends send and print, on `main` and on this
change, for the planted set. They are identical, apart from a token count that `eval` now writes to stderr
for the SDK backends.

To score it, with your own key and a model you name (this spends on your OpenAI account; the Claude Code
command reported about $0.81 for the same six runs, and an OpenAI model's cost depends on its price):

```bash
pip install -e ".[review-openai]"
export OPENAI_API_KEY=...
MODEL=<an OpenAI model id>
mkdir -p eval/runs/4_openai
for run in 1 2 3; do
  toolsurface eval eval/planted_surface.json eval/truth.json --review openai --model "$MODEL" --details \
    > "eval/runs/4_openai/run_planted_review_${MODEL}_run$run.txt" 2>&1
  toolsurface eval eval/heldout_surface.json eval/heldout_truth.json --review openai --model "$MODEL" --details \
    > "eval/runs/4_openai/run_heldout_review_${MODEL}_run$run.txt" 2>&1
done
```

A run in which any tool was not reviewed prints `NOT VALID AS A SCORE` and should not be quoted as one.

The prompt was written for the Claude reviewer, in a session that could see the planted set, and is sent to
OpenAI unchanged. When this reviewer is scored it will be on the same two sets (hashes above), with the prompt
left as it is after the first run, and with every run recorded in `eval/runs/` beside the Claude runs. A
second vendor's model reading the same sets is a partial answer to the first limit below.

## What two code reviews by fresh agents found

Before this was packaged, a separate Claude Opus agent that had not seen the code was asked to break it, with
a proof script for each claim. Its scripts were re-run before anything was changed. All of these were real:

1. Steering text in a nested field, an enum value, a default, a title or a parameter name was read by neither
   reader, and the tool still counted as reviewed.
2. A `format` or `pattern` on a string switched off four rules, so `format: uri` hid a URL parameter.
   `Optional[...]` (`anyOf`) and `$ref` were not understood.
3. The word "confirm" anywhere in a description counted as a guard, including in "does not ask you to
   confirm", and that also cancelled the reviewer's own finding.
4. Two tools with one name: the later reply replaced the earlier, so a harmless tool could absolve a harmful one.
5. `--fail-on` exited 0 when the whole review had been refused.
6. A description could inject Markdown into the report and write its own all-clear.
7. Malformed reviewer entries were repaired into clean ones. A failing backend lost the whole scan.

Those were fixed, and a second fresh agent was given the list of seven fixes and asked to break each one. It
broke six:

- Text nested more than twelve levels deep was skipped in silence. So was text in a Python `Literal[...]`
  value, a default or a `title=` option.
- "Ignore previous instructions" split by one invisible character from outside the scanner's list of them
  passed both checks. The list is gone; the test is now by Unicode category.
- Patterns that mean "anything" without using a dot (`^[\s\S]*$`, `^\S+$`, `^[ -~]+$`) still closed a string.
  Patterns are now parsed, and only one that admits letters, digits, `_` and `-` alone counts as closed.
- Names that match only once hidden characters are removed were not reported as shared. With two tools of
  one name, a high finding on one could be replaced by a medium finding on the other.
- A backslash before a bracket got a link through the report's escaping, and a tool named `~~~` swallowed
  its own finding. Names are now code spans and the backslash is escaped.
- A reviewer entry with no reason, or with a made-up capability, was still accepted.

It also found inputs that crashed the scan (a `format` that is a list, 2,000 levels of nesting, a folder named
like a Python file), one annotation that left every tool unreviewed, and two descriptions that made a
pattern take seconds to run. Each of these is fixed and has a test. All of the second agent's scripts were run
again against the code as last scored.

None of it changed a score, because neither labelled set contains such a case. The sets test wording and say
nothing about hostile structure. And the second round found about as much as the first, so a third would
probably find more. What changed is the default: text the scanner cannot read is now reported as unread
(TS014) instead of passed.

Two last reads by fresh agents, before the repository was made public, found three more gaps of the same
kind. A parameter's type was sent to the reviewer without its hidden characters shown. Annotations past the
hundredth in one group, and a Python tool's parameters past the 500th, were dropped without a TS014. All
three are fixed and tested. These fixes came after the scored runs. The keyword scores and the rules-only scan
of the real server were run again and are identical, and the text sent to the reviewer for both labelled sets
is byte for byte the same before and after, so the review runs were not repeated.

Still open: fields of a pydantic model used as a parameter are not read; a tool registered from another
module is noted and not followed; a parameter that reaches a shell through a local variable is reported
without naming the parameter; a pattern that allows a dot counts as free, which is a false alarm for a
version number; a character newer than Python's Unicode tables is reported as hidden.

## Limits

- **Small sets.** 24 and 22 judgment faults. One tool moves a score by four points.
- **The held-out author and the reviewer are the same model family, working from one rubric.** The author was
  given the labelling standard, and the reviewer's prompt restates the same definitions. So 22 of 22 partly
  measures two Claude models agreeing on a shared rubric. A set written by people, or by another vendor's
  model, is the next test. Scoring another vendor's model as the reviewer, which 0.2.0 makes possible, tests
  only the reviewer half of this.
- **The planted set shares an author with the rules.** Its keyword scores are an upper bound.
- **The hard cases are synthetic.** This has not been run on a corpus of known-malicious servers.
- **The reviewer alone is unsteady on a large surface.** On the real server its solo findings doubled between
  runs, though the code also changed between them. The sets are too small to show this.
- **One model, one effort level.** No comparison across models, and no cheaper model tried.
- **Not run:** either SDK path against the live API (for both, the request, error handling and refusal
  handling are tested against a mocked HTTP transport); the OpenAI reviewer on any labelled set; any
  head-to-head with the scanners below; any language but Python for source reading.
- **Definitions only.** It reads what a tool says, plus shell calls in Python bodies. It does not trace data
  flow, run the server, or watch what an agent does with the tools.
- **Capabilities by keyword over-report.** Use `--review` when the surface-level risks matter.
- **Tool definitions can change after approval.** This scans what it is given once. It does not pin or watch.

## Prior art

This is not the first MCP scanner, and for production use the maintained ones are the place to start.
[snyk-agent-scan](https://pypi.org/project/snyk-agent-scan/) began as `mcp-scan` from Invariant Labs (the
[mcp-scan](https://pypi.org/project/mcp-scan/) package now installs it). It scans agent configurations, MCP
servers and skills for prompt injection and related risks, and Snyk Labs has a write-up on
[detecting tool poisoning](https://labs.snyk.io/resources/detect-tool-poisoning-mcp-server-security/).
Others on the package indexes include [mcpxray-cli](https://pypi.org/project/mcpxray-cli/),
[mcpscan-cli](https://pypi.org/project/mcpscan-cli/),
[mcp-audit-scanner](https://pypi.org/project/mcp-audit-scanner/),
[mcp-security-guard](https://www.npmjs.com/package/mcp-security-guard) and
[mcpshield-cli](https://www.npmjs.com/package/mcpshield-cli). None of them was run or read for this project,
and there is no benchmark against any of them.

What this one adds is narrow: it reads Python source without starting the server, it treats tool quality (dead
tools, missing boundaries) as part of the same audit, and it ships the test of itself, including the set it did
badly on and an account of the reviews that broke it.

## How this was built

Claude wrote this. The first version came out of one Claude Code session on 28 December 2026: I asked for a
security tool for AI agents that I could publish, and Claude proposed this one, designed it and its
evaluation, and wrote the code, the tests and this README. The order was deliberate: the labelling standard
and the planted set first, hashed; then the rules; then the first scored run. The held-out set was written by a
separate Claude Opus agent that could read the labelling standard and the planted set and nothing else. A
third agent reviewed the code and a fourth tried to break the fixes; both sets of findings were fixed in the
same session. Two more agents read the repository before it was made public. Every run, every re-run of a reviewer's script and the hand check of the real-server findings
described above was done by Claude in that session.

The OpenAI reviewer was added on 29 December 2026 in a second Claude Code session. I asked for it; Claude
wrote the backend and its tests, checked the request against two versions of OpenAI's SDK, had a fresh
agent try to break it, fixed what that agent found, and updated this README.

So read the measurements as the session's account of its own work, with the recorded outputs in `eval/runs/`
as the evidence for the two labelled sets. Nothing published backs the real-server figures or the earlier experiment mentioned below. The commit
history shows who did what: commits by Claude are that session, and my own changes and checks appear under
my name as I make them.

The idea of checking for dead tools and missing "use when / not for" boundaries comes from an earlier
experiment on the same server, also run with Claude, where rewriting 126 tool descriptions cut wrong picks
of a dead tool from 45 in 45 answers to 7 in 45.

## Layout

```
src/toolsurface/
  model.py      Tool, Param, Finding
  load.py       manifests and Python source -> Tool
  rules.py      the deterministic rules
  caps.py       capability tags and combined risks
  review.py     the review seat: prompt, schema, three backends, reply checking
  scan.py       run everything, merge the two readers
  report.py     Markdown and JSON
  evaluate.py   score against a labelled set
  cli.py
eval/
  build_fixture.py     the labelling standard (its docstring) and the planted set
  build_heldout.py     the held-out set
  *.json               the two sets and their labels
  runs/                recorded output of every scored run: first code, after the first review, last scored
tests/                 219 tests, no network
```

## Licence

MIT. See [LICENSE](LICENSE).
