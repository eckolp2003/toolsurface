from toolsurface.evaluate import evaluate, score, table

TRUTH = {
    "a": {"rules": ["TS004", "TS009"], "rules_optional": ["TS007"], "caps": ["private_data"], "caps_optional": []},
    "b": {"rules": [], "rules_optional": [], "caps": [], "caps_optional": ["external_comm"]},
}


def test_score_counts_hits_misses_and_false_alarms():
    found = {"a": {"TS004", "TS007"}, "b": {"TS010"}}
    result = score(found, TRUTH, "rules")
    assert (result["tp"], result["fn"], result["fp"]) == (1, 1, 1)  # TS007 on a is optional: ignored
    assert result["misses"] == [("a", "TS009")] and result["extras"] == [("b", "TS010")]
    assert (result["precision"], result["recall"]) == (0.5, 0.5)


def test_score_only_limits_the_labels_counted():
    assert score({"a": {"TS004"}, "b": {"TS010"}}, TRUTH, "rules", only=("TS004",))["fp"] == 0


def test_score_with_nothing_found_or_wanted():
    assert score({}, {"b": TRUTH["b"]}, "caps")["f1"] == 0.0
    assert score({"b": {"external_comm"}}, {"b": TRUTH["b"]}, "caps")["fp"] == 0


def test_evaluate_rows(make):
    tools = [make("drop_it", "Delete the table for good.", {"api_key": {"type": "string"}}), make("b", "Adds two numbers together.")]
    truth = {"drop_it": {"rules": ["TS004", "TS009"], "rules_optional": [], "caps": [], "caps_optional": []},
             "b": {"rules": [], "rules_optional": [], "caps": [], "caps_optional": []}}  # fmt: skip
    rows = evaluate(tools, truth)
    assert rows["judgment rules, keywords"]["recall"] == 1.0
    assert "| judgment rules | keywords | 2 | 0 | 0 | 1.00 | 1.00 |" in table(rows)
