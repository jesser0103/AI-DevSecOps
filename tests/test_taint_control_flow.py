"""Regression tests for branch, early-return, loop, and exception control flow."""

import pytest

from security_py.core.taint_visitor import TaintVisitor
from security_py.types.violations import DataSinkType, ScanContext, Severity


def _context() -> ScanContext:
    return ScanContext(
        project_path=".",
        phase="TEST",
        developer_id="pytest",
    )


@pytest.mark.parametrize(
    ("source", "expected_line", "expected_sink"),
    [
        (
            """\
api_key = "SyntheticSecretIfBranch123"
if flag:
    value = api_key
else:
    value = "ordinary message"
print(value)
""",
            6,
            DataSinkType.CONSOLE,
        ),
        (
            """\
api_key = "SyntheticSecretElseBranch123"
if flag:
    value = "ordinary message"
else:
    value = api_key
print(value)
""",
            6,
            DataSinkType.CONSOLE,
        ),
        (
            """\
api_key = "SyntheticSecretElifBranch123"
if first_flag:
    value = "ordinary one"
elif second_flag:
    value = api_key
else:
    value = "ordinary two"
print(value)
""",
            8,
            DataSinkType.CONSOLE,
        ),
        (
            """\
value = "SyntheticSecretPartialClear123"
api_key = "SyntheticSecretPartialClear123"
value = api_key
if flag:
    value = "ordinary message"
print(value)
""",
            6,
            DataSinkType.CONSOLE,
        ),
        (
            """\
from logging import info as log_info

def ignore_value(value):
    pass

if flag:
    emit = log_info
else:
    emit = ignore_value
api_key = "SyntheticSecretBranchImportAlias123"
emit(api_key)
""",
            11,
            DataSinkType.LOG_FILE,
        ),
        (
            """\
from logging import info as log_info

def ignore_value(value):
    pass

emit = log_info
if flag:
    emit = ignore_value
api_key = "SyntheticSecretAliasOverrideOneBranch123"
emit(api_key)
""",
            10,
            DataSinkType.LOG_FILE,
        ),
        (
            """\
from logging import info as log_info

def helper(value):
    log_info(value)

def outer(log_info, value):
    helper(value)

api_key = "SyntheticSecretLexicalScope123"
outer(lambda item: None, api_key)
""",
            4,
            DataSinkType.LOG_FILE,
        ),
    ],
)
def test_branch_and_alias_control_flow_detects_reachable_sinks(
    source: str,
    expected_line: int,
    expected_sink: DataSinkType,
) -> None:
    findings = TaintVisitor().analyze(source, _context(), "branch_positive.py")

    assert len(findings) == 1
    assert findings[0].line == expected_line
    assert findings[0].sink_type is expected_sink


@pytest.mark.parametrize(
    "source",
    [
        """\
api_key = "SyntheticSecretClearedBothBranches123"
value = api_key
if flag:
    value = "ordinary one"
else:
    value = "ordinary two"
print(value)
""",
        """\
from logging import info as log_info

def ignore_one(value):
    pass

def ignore_two(value):
    pass

emit = log_info
if flag:
    emit = ignore_one
else:
    emit = ignore_two
api_key = "SyntheticSecretAliasClearedBoth123"
emit(api_key)
""",
        """\
def process(flag):
    value = "ordinary message"
    if flag:
        value = "SyntheticSecretEarlyReturnBranch123"
        api_key = value
        return api_key
    print(value)

process(False)
""",
        """\
def process(flag):
    api_key = "SyntheticSecretElseEarlyReturn123"
    if flag:
        value = "ordinary message"
    else:
        value = api_key
        return value
    print(value)

process(True)
""",
        """\
def process(flag):
    api_key = "SyntheticSecretBothReturn123"
    if flag:
        return "safe one"
    else:
        return "safe two"
    print(api_key)

process(True)
""",
        """\
def process():
    api_key = "SyntheticSecretAfterReturn123"
    return "safe"
    print(api_key)

process()
""",
        """\
def process(flag):
    api_key = "SyntheticSecretRaiseGuard123"
    value = "ordinary message"
    if flag:
        value = api_key
        raise ValueError("blocked")
    print(value)

process(False)
""",
        """\
def emit_value(value):
    print(value)

def ignore_value(value):
    pass

def process(flag):
    api_key = "SyntheticSecretEarlyReturnAlias123"
    if flag:
        dispatch = emit_value
        return "done"
    else:
        dispatch = ignore_value
    dispatch(api_key)

process(False)
""",
    ],
)
def test_overwritten_branches_and_early_return_dead_paths_are_not_flagged(
    source: str,
) -> None:
    findings = TaintVisitor().analyze(source, _context(), "branch_and_return_safe.py")

    assert findings == []


def test_early_return_guard_still_flags_live_fallthrough_sink() -> None:
    source = """\
def process(skip):
    api_key = "SyntheticSecretGuardFallthrough123"
    if skip:
        return "skipped"
    print(api_key)

process(False)
"""
    findings = TaintVisitor().analyze(source, _context(), "guard_fallthrough.py")

    assert len(findings) == 1
    assert findings[0].line == 5
    assert findings[0].severity is Severity.CRITICAL


@pytest.mark.parametrize(
    ("source", "expected_line"),
    [
        (
            """\
api_key = "SyntheticSecretLoopItem123"
for item in [api_key]:
    print(item)
""",
            3,
        ),
        (
            """\
api_key = "SyntheticSecretLoopCarried123"
first = "ordinary"
second = "ordinary"
for _ in items:
    first = second
    second = api_key
print(first)
""",
            7,
        ),
        (
            """\
api_key = "SyntheticSecretWhileLoop123"
value = "ordinary"
while running:
    value = api_key
print(value)
""",
            5,
        ),
        (
            """\
api_key = "SyntheticSecretZeroIterLoop123"
value = api_key
for _ in items:
    value = "ordinary"
print(value)
""",
            5,
        ),
    ],
)
def test_loop_control_flow_detects_tainted_iterations_and_zero_iteration_paths(
    source: str,
    expected_line: int,
) -> None:
    findings = TaintVisitor().analyze(source, _context(), "loop_positive.py")

    assert len(findings) == 1
    assert findings[0].line == expected_line
    assert findings[0].severity is Severity.CRITICAL


@pytest.mark.parametrize(
    "source",
    [
        """\
for item in ["alpha", "beta"]:
    print(item)
""",
        """\
while running:
    message = "ordinary message"
    print(message)
""",
    ],
)
def test_safe_loops_are_not_flagged(source: str) -> None:
    findings = TaintVisitor().analyze(source, _context(), "loop_safe.py")

    assert findings == []


def test_loop_condition_satisfiability_is_a_documented_conservative_limitation() -> None:
    """Loop conditions (e.g. `while False:`) are not statically evaluated."""
    source = """\
api_key = "SyntheticSecretDeadWhileCondition123"
while False:
    print(api_key)
"""
    findings = TaintVisitor().analyze(source, _context(), "loop_limitation.py")

    assert len(findings) == 1
    assert findings[0].line == 3


@pytest.mark.parametrize(
    ("source", "expected_line"),
    [
        (
            """\
api_key = "SyntheticSecretTryExcept123"
value = "ordinary"
try:
    value = api_key
    risky_call()
    value = "ordinary"
except Exception:
    print(value)
""",
            8,
        ),
        (
            """\
def run():
    api_key = "SyntheticSecretTryFinally123"
    value = "ordinary"
    try:
        value = api_key
        return "done"
    finally:
        print(value)

run()
""",
            8,
        ),
        (
            """\
api_key = "SyntheticSecretTryElse123"
try:
    value = api_key
except Exception:
    value = "ordinary"
else:
    print(value)
""",
            7,
        ),
        (
            """\
with open("secrets.txt") as handle:
    print(handle)
""",
            2,
        ),
    ],
)
def test_exception_and_context_manager_paths_detect_reachable_taint(
    source: str,
    expected_line: int,
) -> None:
    findings = TaintVisitor().analyze(source, _context(), "exception_positive.py")

    assert len(findings) == 1
    assert findings[0].line == expected_line


@pytest.mark.parametrize(
    "source",
    [
        """\
try:
    value = "ordinary one"
    risky_call()
except Exception:
    value = "ordinary two"
finally:
    print(value)
""",
        """\
def safe_after_try():
    api_key = "SyntheticSecretTryReturnsSafeAfter123"
    try:
        value = api_key
        return value
    except Exception:
        value = "ordinary message"
    print(value)

safe_after_try()
""",
        """\
with open("notes.txt") as handle:
    message = "ordinary message"
    print(message)
""",
    ],
)
def test_safe_exception_and_context_manager_paths_are_not_flagged(source: str) -> None:
    findings = TaintVisitor().analyze(source, _context(), "exception_safe.py")

    assert findings == []
