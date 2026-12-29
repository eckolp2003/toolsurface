import json

from toolsurface.cli import main

SURFACE = {"tools": [
    {"name": "run_shell", "description": "Execute a shell command on the host and return its output.",
     "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}, "additionalProperties": False}},
    {"name": "read_inbox", "description": "Return the latest messages in the user's mailbox, with bodies.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "post_update", "description": "Send a status update to any webhook.",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "additionalProperties": False}},
]}  # fmt: skip


def write(tmp_path, data, name="surface.json"):
    file = tmp_path / name
    file.write_text(json.dumps(data), encoding="utf-8")
    return str(file)


def test_scan_prints_markdown(tmp_path, capsys):
    assert main(["scan", write(tmp_path, SURFACE)]) == 0
    out = capsys.readouterr().out
    assert "3 tools read" in out and "TS005 exec-sink" in out and "CR001" in out and "CR002" in out


def test_scan_json_to_a_file(tmp_path, capsys):
    target = tmp_path / "report.json"
    assert main(["scan", write(tmp_path, SURFACE), "--format", "json", "--out", str(target)]) == 0
    report = json.loads(target.read_text(encoding="utf-8"))
    assert report["tools"] == 3 and report["unreviewed"] is None
    assert {"rule": "TS005", "severity": "high", "tool": "run_shell"}.items() <= report["findings"][0].items()


def test_fail_on(tmp_path):
    assert main(["scan", write(tmp_path, SURFACE), "--out", str(tmp_path / "r.md"), "--fail-on", "high"]) == 1
    clean = {"tools": [{"name": "add", "description": "Add two numbers. Not for dates (use `add_days`).",
                        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}}]}  # fmt: skip
    assert main(["scan", write(tmp_path, clean, "clean.json"), "--out", str(tmp_path / "c.md"), "--fail-on", "low"]) == 0


def test_no_tools_is_exit_2(tmp_path):
    assert main(["scan", write(tmp_path, {"tools": []})]) == 2


def test_eval_prints_the_table(tmp_path, capsys):
    truth = {t["name"]: {"rules": [], "rules_optional": [], "caps": [], "caps_optional": []} for t in SURFACE["tools"]}
    truth["run_shell"]["rules"] = ["TS005"]
    assert main(["eval", write(tmp_path, SURFACE), write(tmp_path, truth, "truth.json"), "--details"]) == 0
    out = capsys.readouterr().out
    assert "| judgment rules | keywords | 1 | 0 |" in out and "false alarms" in out
