"""Sandboxed Derived-Metric Adapter Synthesizer, AST Verifier, and Masked-Data Test Runner."""

from __future__ import annotations

import ast
import json
import re
from dataclasses import asdict, dataclass

ALLOWED_IMPORTS = {"collections", "math", "statistics"}
FORBIDDEN_CALLS = {
    "open",
    "exec",
    "eval",
    "compile",
    "__import__",
    "getattr",
    "setattr",
    "delattr",
    "globals",
    "locals",
    "vars",
    "input",
    "breakpoint",
}

SAFE_BUILTINS = {
    "abs": abs,
    "all": all,
    "any": any,
    "bool": bool,
    "dict": dict,
    "enumerate": enumerate,
    "float": float,
    "int": int,
    "isinstance": isinstance,
    "len": len,
    "list": list,
    "max": max,
    "min": min,
    "round": round,
    "set": set,
    "sorted": sorted,
    "str": str,
    "sum": sum,
    "tuple": tuple,
    "zip": zip,
}

# Masked synthetic records containing explicit canary PII values to prove zero PII leakage.
MASKED_SYNTHETIC_RECORDS = [
    {
        "record_id": "mask-1",
        "region": "us-east",
        "order_total": 100.25,
        "status": "settled",
        "ssn": "000-11-2222",
        "email": "canary.one@masked.invalid",
        "credit_card": "4000-0000-0000-0001",
    },
    {
        "record_id": "mask-2",
        "region": "us-east",
        "order_total": 200.75,
        "status": "pending",
        "ssn": "000-33-4444",
        "email": "canary.two@masked.invalid",
    },
    {
        "record_id": "mask-3",
        "region": "us-west",
        "order_total": 50.00,
        "status": "settled",
        "account_number": "MASK-ACCT-9999",
    },
]

CANARY_PII_STRINGS = (
    "000-11-2222",
    "000-33-4444",
    "canary.one@masked.invalid",
    "canary.two@masked.invalid",
    "4000-0000-0000-0001",
    "MASK-ACCT-9999",
)

SENSITIVE_KEY_NAMES = {"ssn", "email", "phone", "credit_card", "account_number", "dob", "notes"}


@dataclass
class AdapterTestResult:
    passed: bool
    ast_ok: bool
    zero_pii_leak: bool
    sample_output: dict
    errors: list[str]


def sanitize_adapter_id(name: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_]+", "_", name.lower().strip()).strip("_")
    if not cleaned or not re.match(r"^[a-z][a-z0-9_]{1,47}$", cleaned):
        raise ValueError(f"invalid adapter_id '{name}'")
    return cleaned


def validate_adapter_ast(code: str) -> list[str]:
    """Statically verify generated adapter code contains no dangerous imports, calls, or dunder access."""
    errors: list[str] = []
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return [f"syntax error: {exc}"]

    has_transform = False
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "transform":
            has_transform = True
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root not in ALLOWED_IMPORTS:
                    errors.append(f"forbidden import '{alias.name}'")
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root not in ALLOWED_IMPORTS:
                errors.append(f"forbidden import-from '{node.module}'")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                errors.append(f"forbidden call '{node.func.id}'")
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("__") and node.attr.endswith("__"):
                errors.append(f"forbidden dunder attribute '{node.attr}'")
        elif isinstance(node, ast.Name):
            if node.id.startswith("__") and node.id.endswith("__"):
                errors.append(f"forbidden dunder identifier '{node.id}'")

    if not has_transform:
        errors.append("adapter must define a top-level `def transform(records):` function")
    return errors


def execute_adapter(code: str, records: list[dict]) -> dict:
    """Execute a validated adapter's `transform(records)` in a restricted builtins namespace."""
    ast_errors = validate_adapter_ast(code)
    if ast_errors:
        raise ValueError(f"AST validation failed: {'; '.join(ast_errors)}")

    namespace: dict = {"__builtins__": SAFE_BUILTINS}
    compiled = compile(code, "<ggateway-adapter>", "exec")
    exec(compiled, namespace, namespace)  # noqa: S102 - guarded by AST verifier + restricted builtins
    fn = namespace.get("transform")
    if not callable(fn):
        raise ValueError("adapter did not export callable transform(records)")
    result = fn(records)
    if not isinstance(result, dict):
        raise ValueError("adapter transform(records) must return a dict")
    return result


def synthesize_adapter_code(metric_name: str, dataset: str) -> tuple[str, str]:
    """Synthesize a pure-Python derived-metric aggregation adapter.

    Returns `(adapter_id, python_source)`.
    """
    adapter_id = sanitize_adapter_id(metric_name)

    if adapter_id == "regional_order_totals":
        code = f'''"""Auto-generated gGateway derived-metric adapter: {adapter_id}.
Source dataset: {dataset}
Guarantee: Aggregates regional totals and counts only; strips all individual record & PII fields.
"""

def transform(records):
    totals = {{}}
    counts = {{}}
    grand_total = 0.0
    for rec in records:
        region = str(rec.get("region", "unknown"))
        amount = float(rec.get("order_total", 0.0))
        totals[region] = round(totals.get(region, 0.0) + amount, 2)
        counts[region] = counts.get(region, 0) + 1
        grand_total = round(grand_total + amount, 2)

    by_region = [
        {{
            "region": region,
            "record_count": counts[region],
            "total_order_value": totals[region],
        }}
        for region in sorted(totals.keys())
    ]
    return {{
        "metric": "{adapter_id}",
        "dataset": "{dataset}",
        "total_records": sum(counts.values()),
        "grand_total_order_value": grand_total,
        "by_region": by_region,
    }}
'''
        return adapter_id, code

    if adapter_id == "status_counts":
        code = f'''"""Auto-generated gGateway derived-metric adapter: {adapter_id}.
Source dataset: {dataset}
Guarantee: Counts records by settlement status only; emits zero PII.
"""

def transform(records):
    counts = {{}}
    for rec in records:
        st = str(rec.get("status", "unknown"))
        counts[st] = counts.get(st, 0) + 1
    return {{
        "metric": "{adapter_id}",
        "dataset": "{dataset}",
        "total_records": sum(counts.values()),
        "counts_by_status": [
            {{"status": k, "count": counts[k]}} for k in sorted(counts.keys())
        ],
    }}
'''
        return adapter_id, code

    # Generic safe summary aggregation fallback
    code = f'''"""Auto-generated gGateway derived-metric adapter: {adapter_id}.
Source dataset: {dataset}
Guarantee: Computes record count and numeric order_total summary with zero PII fields.
"""

def transform(records):
    values = [float(r.get("order_total", 0.0)) for r in records if "order_total" in r]
    return {{
        "metric": "{adapter_id}",
        "dataset": "{dataset}",
        "record_count": len(records),
        "sum_order_total": round(sum(values), 2),
        "avg_order_total": round(sum(values) / len(values), 2) if values else 0.0,
    }}
'''
    return adapter_id, code


def _contains_sensitive_keys(obj: object) -> list[str]:
    found: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in SENSITIVE_KEY_NAMES:
                found.append(str(k))
            found.extend(_contains_sensitive_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_contains_sensitive_keys(item))
    return found


def run_masked_unit_tests(adapter_id: str, code: str) -> AdapterTestResult:
    """Run automated AST + masked-data unit tests on a synthesized adapter."""
    errors = validate_adapter_ast(code)
    if errors:
        return AdapterTestResult(False, False, False, {}, errors)

    try:
        output = execute_adapter(code, MASKED_SYNTHETIC_RECORDS)
        serialized = json.dumps(output, sort_keys=True)
    except Exception as exc:
        return AdapterTestResult(False, True, False, {}, [f"runtime error: {exc}"])

    leaks: list[str] = []
    for canary in CANARY_PII_STRINGS:
        if canary in serialized:
            leaks.append(f"canary PII leaked: {canary}")
    bad_keys = _contains_sensitive_keys(output)
    if bad_keys:
        leaks.append(f"sensitive keys present in output: {sorted(set(bad_keys))}")

    if adapter_id == "regional_order_totals":
        if output.get("grand_total_order_value") != 351.0:
            errors.append(f"expected grand_total_order_value=351.0, got {output.get('grand_total_order_value')}")
        if output.get("total_records") != 3:
            errors.append(f"expected total_records=3, got {output.get('total_records')}")
    elif adapter_id == "status_counts":
        if output.get("total_records") != 3:
            errors.append(f"expected total_records=3, got {output.get('total_records')}")

    all_errors = errors + leaks
    return AdapterTestResult(
        passed=len(all_errors) == 0,
        ast_ok=True,
        zero_pii_leak=len(leaks) == 0,
        sample_output=output,
        errors=all_errors,
    )


def test_result_to_dict(res: AdapterTestResult) -> dict:
    return asdict(res)
