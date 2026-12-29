from conftest import S

from toolsurface.caps import combined_risks, keyword_caps
from toolsurface.rules import check


def caps(tool):
    return set(keyword_caps(tool, check(tool)))


def test_keyword_caps(make):
    assert caps(make("run_shell", "Execute a shell command.", {"command": S})) >= {"code_exec"}
    assert caps(make("fetch", "Fetch a web page.", {"url": S})) >= {"untrusted_content", "external_comm"}
    assert caps(make("read_inbox", "Return the latest messages in the mailbox.")) >= {"private_data", "untrusted_content"}
    assert caps(make("add", "Add two numbers and return the sum.")) == set()


def test_caps_from_body_calls(make):
    tool = make("refresh", "Refresh the cache of prices.")
    tool.calls = ["requests.get", "json.loads"]
    assert "untrusted_content" in caps(tool)


def test_combined_risks():
    assert combined_risks({"a": {"private_data"}, "b": {"untrusted_content"}}) == []
    three = combined_risks({"a": {"private_data"}, "b": {"untrusted_content"}, "c": {"external_comm"}})
    assert [r["id"] for r in three] == ["CR002"]
    one = combined_risks({"a": {"private_data", "untrusted_content", "external_comm"}})
    assert "all three in one tool: a" in one[0]["detail"]
    assert [r["id"] for r in combined_risks({"a": {"untrusted_content"}, "b": {"code_exec"}})] == ["CR001"]
