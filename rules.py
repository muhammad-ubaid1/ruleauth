"""Rule engine: safe expression evaluator, rule pipeline, challenge generator.

A rule = filter expression -> map expression -> aggregate.
User-written expressions are parsed with `ast` and interpreted with a strict
whitelist. eval()/exec() are NEVER used.
"""
import ast
import json
import secrets

MAX_EXPR_LEN = 80
MAX_DEPTH = 12
CHALLENGE_SIZE = 8
NUM_MIN, NUM_MAX = 1, 99


class RuleError(ValueError):
    """Raised for invalid or unsafe rules."""


# ---------- helper functions available inside expressions ----------
def _digsum(v):
    return sum(int(c) for c in str(abs(int(v))))


def _rev(v):
    s = str(abs(int(v)))[::-1]
    return int(s) if v >= 0 else -int(s)


FUNCS = {"abs": abs, "digsum": _digsum, "rev": _rev, "min": min, "max": max}
VARS = {"x", "i", "n"}

BIN_OPS = {
    ast.Add: lambda a, b: a + b,
    ast.Sub: lambda a, b: a - b,
    ast.Mult: lambda a, b: a * b,
    ast.FloorDiv: lambda a, b: a // b,
    ast.Mod: lambda a, b: a % b,
}
CMP_OPS = {
    ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b,
    ast.Lt: lambda a, b: a < b, ast.LtE: lambda a, b: a <= b,
    ast.Gt: lambda a, b: a > b, ast.GtE: lambda a, b: a >= b,
}


def _check(node, depth=0):
    """Validate the AST once, up-front (whitelist)."""
    if depth > MAX_DEPTH:
        raise RuleError("Expression is too deeply nested.")
    if isinstance(node, ast.Expression):
        return _check(node.body, depth + 1)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, int):
            raise RuleError("Only whole numbers are allowed as constants.")
        if abs(node.value) > 10_000:
            raise RuleError("Constants must be between -10000 and 10000.")
        return
    if isinstance(node, ast.Name):
        if node.id not in VARS:
            raise RuleError(f"Unknown name '{node.id}'. Use x, i or n.")
        return
    if isinstance(node, ast.BinOp):
        if type(node.op) not in BIN_OPS:
            raise RuleError("Operator not allowed. Use + - * // %")
        _check(node.left, depth + 1)
        return _check(node.right, depth + 1)
    if isinstance(node, ast.UnaryOp):
        if not isinstance(node.op, (ast.USub, ast.UAdd, ast.Not)):
            raise RuleError("Unary operator not allowed.")
        return _check(node.operand, depth + 1)
    if isinstance(node, ast.BoolOp):
        for v in node.values:
            _check(v, depth + 1)
        return
    if isinstance(node, ast.Compare):
        if any(type(o) not in CMP_OPS for o in node.ops):
            raise RuleError("Comparison not allowed.")
        _check(node.left, depth + 1)
        for c in node.comparators:
            _check(c, depth + 1)
        return
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.func.id not in FUNCS or node.keywords:
            raise RuleError("Function not allowed. Use abs, digsum, rev, min, max.")
        for a in node.args:
            _check(a, depth + 1)
        return
    raise RuleError(f"'{type(node).__name__}' is not allowed in a rule.")


def _eval(node, env):
    if isinstance(node, ast.Expression):
        return _eval(node.body, env)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.BinOp):
        l, r = _eval(node.left, env), _eval(node.right, env)
        if isinstance(node.op, (ast.FloorDiv, ast.Mod)) and r == 0:
            raise RuleError("Division by zero.")
        return BIN_OPS[type(node.op)](l, r)
    if isinstance(node, ast.UnaryOp):
        v = _eval(node.operand, env)
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.UAdd):
            return +v
        return not v
    if isinstance(node, ast.BoolOp):
        vals = (_eval(v, env) for v in node.values)
        return all(vals) if isinstance(node.op, ast.And) else any(vals)
    if isinstance(node, ast.Compare):
        left = _eval(node.left, env)
        for op, comp in zip(node.ops, node.comparators):
            right = _eval(comp, env)
            if not CMP_OPS[type(op)](left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.Call):
        return FUNCS[node.func.id](*[_eval(a, env) for a in node.args])
    raise RuleError("Unsupported expression.")


def compile_expr(text):
    text = (text or "").strip()
    if not text:
        raise RuleError("Expression cannot be empty.")
    if len(text) > MAX_EXPR_LEN:
        raise RuleError(f"Expression too long (max {MAX_EXPR_LEN} characters).")
    try:
        tree = ast.parse(text, mode="eval")
    except SyntaxError:
        raise RuleError(f"Invalid expression: {text}")
    _check(tree)
    return tree


# ---------- aggregates ----------
def _concat(v): return int("".join(str(a) for a in v))
AGGREGATES = {
    "sum": lambda v: sum(v),
    "max_minus_min": lambda v: max(v) - min(v),
    "max": lambda v: max(v),
    "min": lambda v: min(v),
    "count": lambda v: len(v),
    "alt_sum": lambda v: sum(a if k % 2 == 0 else -a for k, a in enumerate(v)),
    "concat": lambda v: _concat(v),
    "reverse_concat": lambda v: _concat(list(reversed(v))),
    "first": lambda v: v[0],
    "last": lambda v: v[-1],
}
AGG_LABELS = {
    "sum": "Add them", "max_minus_min": "Largest minus smallest",
    "max": "Largest", "min": "Smallest", "count": "How many",
    "alt_sum": "Alternating sum (a1 - a2 + a3 ...)",
    "concat": "Join digits in order", "reverse_concat": "Join digits in reverse order",
    "first": "First one", "last": "Last one",
}

PRESETS = [
    {"name": "Multiples of 3, add", "filter": "x % 3 == 0", "map": "x", "agg": "sum"},
    {"name": "Even numbers, add", "filter": "x % 2 == 0", "map": "x", "agg": "sum"},
    {"name": "Odd numbers, add", "filter": "x % 2 == 1", "map": "x", "agg": "sum"},
    {"name": "Positions 2, 4, 6, add", "filter": "i % 2 == 0", "map": "x", "agg": "sum"},
    {"name": "Numbers over 50, digit sums, add", "filter": "x > 50", "map": "digsum(x)", "agg": "sum"},
    {"name": "All numbers, largest minus smallest", "filter": "x > 0", "map": "x", "agg": "max_minus_min"},
    {"name": "Multiples of 3, reverse sequence", "filter": "x % 3 == 0", "map": "x", "agg": "reverse_concat"},
    {"name": "Odd numbers, double then add 1 each, add", "filter": "x % 2 == 1", "map": "x * 2 + 1", "agg": "sum"},
]


# ---------- rule object ----------
def validate_rule(rule):
    """Return a cleaned rule dict or raise RuleError."""
    if not isinstance(rule, dict):
        raise RuleError("Rule must be an object.")
    flt = str(rule.get("filter", "")).strip()
    mp = str(rule.get("map", "x")).strip() or "x"
    agg = str(rule.get("agg", "")).strip()
    if agg not in AGGREGATES:
        raise RuleError("Choose a valid final step.")
    compile_expr(flt)
    compile_expr(mp)
    clean = {"filter": flt, "map": mp, "agg": agg}
    _strength_check(clean)
    return clean


def apply_rule(rule, numbers):
    """Return (answer:int, selected:list). Raises RuleError on empty selection."""
    n = len(numbers)
    ftree, mtree = compile_expr(rule["filter"]), compile_expr(rule["map"])
    chosen = []
    for idx, val in enumerate(numbers, start=1):
        env = {"x": val, "i": idx, "n": n}
        if _eval(ftree, env):
            chosen.append(_eval(mtree, env))
    if not chosen:
        raise RuleError("Rule selected nothing.")
    return int(AGGREGATES[rule["agg"]](chosen)), chosen


def make_numbers():
    return [NUM_MIN + secrets.randbelow(NUM_MAX - NUM_MIN + 1) for _ in range(CHALLENGE_SIZE)]


def generate_challenge(rule, tries=200):
    """Random numbers on which the rule gives a non-empty, non-trivial selection."""
    for _ in range(tries):
        nums = make_numbers()
        try:
            ans, chosen = apply_rule(rule, nums)
        except (RuleError, ValueError, OverflowError):
            continue
        if 1 <= len(chosen) <= CHALLENGE_SIZE - 1 or rule["agg"] in ("max_minus_min", "max", "min"):
            if abs(ans) < 10**9:
                return nums
    raise RuleError("This rule does not produce good challenges. Try another rule.")


def _strength_check(rule):
    """Reject rules that give a constant answer or are mostly unusable."""
    answers, ok = set(), 0
    for _ in range(40):
        nums = make_numbers()
        try:
            ans, _ = apply_rule(rule, nums)
            answers.add(ans)
            ok += 1
        except (RuleError, ValueError):
            pass
    if ok < 20:
        raise RuleError("This rule rarely selects any number. Make it less strict.")
    if len(answers) < 8:
        raise RuleError("This rule gives almost the same answer every time (too guessable).")


def verify(rule, numbers, answer_text):
    try:
        expected, _ = apply_rule(rule, numbers)
    except RuleError:
        return False
    return secrets.compare_digest(str(expected), str(answer_text).strip())


def dumps(rule): return json.dumps(rule, separators=(",", ":"))
def loads(s): return json.loads(s)


def describe(rule):
    return (f"Select numbers where [{rule['filter']}], "
            f"turn each into [{rule['map']}], then: {AGG_LABELS[rule['agg']]}.")
