"""Regression tests for scope-aware taint flow across function calls."""

import pytest

from security_py.core.taint_visitor import TaintVisitor
from security_py.types.violations import ScanContext, Severity


@pytest.mark.parametrize(
    "secret_call",
    ["emit_secret(api_key)", "emit_secret(api_key=api_key)"],
)
def test_tainted_argument_reaching_sink_is_reported_without_flagging_other_scope(
    secret_call: str,
) -> None:
    source = f"""\
def emit_secret(api_key):
    print(api_key)

def emit_public(api_key):
    print(api_key)

api_key = "SyntheticSecretForScope123"
{secret_call}
emit_public("ordinary message")
"""
    context = ScanContext(
        project_path=".",
        phase="TEST",
        developer_id="pytest",
    )

    findings = TaintVisitor().analyze(source, context, "function_scope.py")

    assert len(findings) == 1
    assert findings[0].line == 2
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].taint_flow is not None
    assert findings[0].taint_flow[0].variable == "api_key"


def test_tainted_value_returned_from_function_reaches_module_sink() -> None:
    source = """\
def get_api_key():
    return api_key

api_key = "SyntheticSecretForReturn123"
result = get_api_key()
print(result)
"""
    context = ScanContext(project_path=".", phase="TEST", developer_id="pytest")

    findings = TaintVisitor().analyze(source, context, "function_return.py")

    assert len(findings) == 1
    assert findings[0].line == 6
    assert findings[0].severity is Severity.CRITICAL


def test_nested_function_sink_captures_tainted_enclosing_argument() -> None:
    source = """\
def process_key(api_key):
    def emit():
        print(api_key)
    emit()

secret_value = "SyntheticSecretForNested123"
process_key(secret_value)
"""
    context = ScanContext(project_path=".", phase="TEST", developer_id="pytest")

    findings = TaintVisitor().analyze(source, context, "nested_function.py")

    assert len(findings) == 1
    assert findings[0].line == 3
    assert findings[0].severity is Severity.CRITICAL


def test_aliased_function_call_preserves_argument_taint() -> None:
    source = """\
def emit_value(value):
    print(value)

emit_alias = emit_value
api_key = "SyntheticSecretForAlias123"
emit_alias(api_key)
"""
    context = ScanContext(project_path=".", phase="TEST", developer_id="pytest")

    findings = TaintVisitor().analyze(source, context, "aliased_function.py")

    assert len(findings) == 1
    assert findings[0].line == 2
    assert findings[0].severity is Severity.CRITICAL


def test_reassigned_function_alias_uses_its_current_target() -> None:
    source = """\
def emit_value(value):
    print(value)

def ignore_value(value):
    pass

dispatch = emit_value
dispatch = ignore_value
api_key = "SyntheticSecretAfterAliasChange123"
dispatch(api_key)
"""
    context = ScanContext(project_path=".", phase="TEST", developer_id="pytest")

    findings = TaintVisitor().analyze(source, context, "reassigned_alias.py")

    assert findings == []


@pytest.mark.xfail(
    reason=(
        "Static alias resolution follows the last textual assignment across "
        "branches rather than control-flow-sensitive paths."
    ),
    strict=True,
)
def test_branched_alias_reassignment_measures_static_last_assignment_limitation() -> None:
    source = """\
def emit_value(value):
    print(value)

def ignore_value(value):
    pass

if flag:
    dispatch = emit_value
else:
    dispatch = ignore_value
api_key = "SyntheticSecretBranchAlias123"
dispatch(api_key)
"""
    context = ScanContext(project_path=".", phase="TEST", developer_id="pytest")

    findings = TaintVisitor().analyze(source, context, "branched_alias_limitation.py")

    assert len(findings) == 1
    assert findings[0].line == 2
    assert findings[0].severity is Severity.CRITICAL


def test_branched_alias_reassignment_detects_sink_when_assigned_last() -> None:
    source = """\
def emit_value(value):
    print(value)

def ignore_value(value):
    pass

dispatch = ignore_value
if flag:
    dispatch = emit_value
api_key = "SyntheticSecretBranchAliasLast123"
dispatch(api_key)
"""
    context = ScanContext(project_path=".", phase="TEST", developer_id="pytest")

    findings = TaintVisitor().analyze(source, context, "branched_alias_last.py")

    assert len(findings) == 1
    assert findings[0].line == 2
    assert findings[0].severity is Severity.CRITICAL


def test_branched_alias_reassignment_across_safe_handlers_is_not_flagged() -> None:
    source = """\
def ignore_first(value):
    pass

def ignore_second(value):
    pass

if flag:
    dispatch = ignore_first
else:
    dispatch = ignore_second
api_key = "SyntheticSecretBranchAliasSafe123"
dispatch(api_key)
"""
    context = ScanContext(project_path=".", phase="TEST", developer_id="pytest")

    findings = TaintVisitor().analyze(source, context, "branched_alias_safe.py")

    assert findings == []


def test_assignment_to_local_name_shadows_module_taint_within_function() -> None:
    source = """\
api_key = "SyntheticSecretShadowing123"

def emit_value():
    print(api_key)
    api_key = "ordinary value"

emit_value()
"""
    context = ScanContext(project_path=".", phase="TEST", developer_id="pytest")

    findings = TaintVisitor().analyze(source, context, "local_shadowing.py")

    assert findings == []


def test_tainted_return_from_one_branch_reaches_caller_sink() -> None:
    source = """\
def select_value(use_secret):
    if use_secret:
        return api_key
    return "ordinary message"

api_key = "SyntheticSecretBranchReturn123"
result = select_value(flag)
print(result)
"""
    context = ScanContext(project_path=".", phase="TEST", developer_id="pytest")

    findings = TaintVisitor().analyze(source, context, "branch_return.py")

    assert len(findings) == 1
    assert findings[0].line == 8
    assert findings[0].severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "source",
    [
        """\
def get_message():
    return "ordinary message"

result = get_message()
print(result)
""",
        """\
def process_value(value):
    def emit():
        print(value)
    emit()

process_value("ordinary message")
""",
        """\
def emit_value(api_key):
    print(api_key)

emit_alias = emit_value
api_key = "SyntheticSecretForScope123"
emit_alias("ordinary message")
""",
    ],
)
def test_safe_returns_nested_sinks_and_aliased_calls_are_not_flagged(source: str) -> None:
    context = ScanContext(project_path=".", phase="TEST", developer_id="pytest")

    findings = TaintVisitor().analyze(source, context, "safe_function_scope.py")

    assert findings == []
