import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
import rules

NUMS = [7, 12, 4, 9, 16, 15]

def test_brief_example():
    r = {"filter": "x % 3 == 0", "map": "x", "agg": "sum"}
    assert rules.apply_rule(r, NUMS) == (36, [12, 9, 15])

def test_max_minus_min():
    r = {"filter": "x > 0", "map": "x", "agg": "max_minus_min"}
    assert rules.apply_rule(r, NUMS)[0] == 12

def test_positions_and_digsum():
    r = {"filter": "i % 2 == 0", "map": "digsum(x)", "agg": "sum"}   # 12,9,15 -> 3+9+6
    assert rules.apply_rule(r, NUMS)[0] == 18

def test_reverse_sequence():
    r = {"filter": "x % 3 == 0", "map": "x", "agg": "reverse_concat"}
    assert rules.apply_rule(r, NUMS)[0] == 15912

@pytest.mark.parametrize("bad", ["__import__('os')", "x ** 99999", "open('f')", "x.real",
                                 "[1,2]", "lambda: 1", "y > 1", "x" * 100, ""])
def test_unsafe_rejected(bad):
    with pytest.raises(rules.RuleError):
        rules.compile_expr(bad)

def test_constant_rule_rejected():
    with pytest.raises(rules.RuleError):
        rules.validate_rule({"filter": "x > 0", "map": "5", "agg": "max"})

def test_verify():
    r = {"filter": "x % 3 == 0", "map": "x", "agg": "sum"}
    assert rules.verify(r, NUMS, "36") and not rules.verify(r, NUMS, "35")
