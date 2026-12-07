"""Property-based resilience tests for security parsing and reporting."""

import json
import shlex
import string

from hypothesis import given, settings
from hypothesis import strategies as st

from security_py.core.security_validator import EnhancedValidationResult, LayerBreakdown
from security_py.core.shell_guard import ShellGuard
from security_py.core.soc_ledger import SOCLedger
from security_py.core.taint_visitor import TaintVisitor
from security_py.reporters.sarif import to_sarif
from security_py.types.violations import (
    ScanContext,
    SecurityViolation,
    SemanticViolation,
    Severity,
)


@settings(max_examples=100, deadline=None)
@given(command_string=st.text(max_size=256))
def test_shell_parser_handles_arbitrary_command_strings(command_string: str) -> None:
    """Malformed and unusual command strings are parsed without executing them."""
    command, args = ShellGuard().parse_command(command_string)

    assert isinstance(command, str)
    assert isinstance(args, list)
    assert all(isinstance(argument, str) for argument in args)


@settings(max_examples=100, deadline=None)
@given(
    tokens=st.lists(
        st.text(
            alphabet=string.ascii_letters + string.digits + " -_./;|'\"\\",
            min_size=1,
            max_size=32,
        ),
        min_size=1,
        max_size=8,
    )
)
def test_shell_parser_round_trips_quoted_arguments(tokens: list[str]) -> None:
    """Commands encoded with shlex.join retain token boundaries after parsing."""
    command, args = ShellGuard().parse_command(shlex.join(tokens))

    assert [command, *args] == tokens


@settings(max_examples=100, deadline=None)
@given(source=st.text(max_size=512))
def test_taint_parser_returns_findings_for_arbitrary_source(source: str) -> None:
    """Arbitrary source, including malformed Python, returns structured findings."""
    context = ScanContext(
        project_path=".",
        phase="FUZZ",
        developer_id="hypothesis",
    )

    findings = TaintVisitor().analyze(source, context, "generated.py")

    assert isinstance(findings, list)
    assert all(isinstance(finding, SemanticViolation) for finding in findings)
    assert all(finding.line >= 0 for finding in findings)


@settings(max_examples=75, deadline=None)
@given(
    line=st.integers(min_value=1, max_value=100_000),
    path_segments=st.lists(
        st.text(
            alphabet=string.ascii_letters + string.digits + "_.-",
            min_size=1,
            max_size=16,
        ),
        min_size=1,
        max_size=5,
    ),
    severity=st.sampled_from(list(Severity)),
)
def test_sarif_serialization_preserves_generated_finding(
    line: int,
    path_segments: list[str],
    severity: Severity,
) -> None:
    """Generated findings remain JSON serializable with their location intact."""
    file_path = "/".join(path_segments) + ".py"
    violation = SecurityViolation(
        severity=severity,
        category="COMMAND_INJECTION",
        title="COMMAND_INJECTION: CMD-001",
        description="Generated property-test finding.",
        file=file_path,
        line=line,
        code_snippet="subprocess.run(command, shell=True)",
        recommendation="Use an argument list.",
        cwe_reference="CWE-78",
    )
    result = to_sarif(
        EnhancedValidationResult(
            passed=False,
            violations=[violation],
            scan_duration_ms=0,
            can_proceed=False,
            requires_override=True,
            layer_breakdown=LayerBreakdown(deterministic=1),
        )
    )

    serialized = json.loads(json.dumps(result))
    finding = serialized["runs"][0]["results"][0]

    assert serialized["version"] == "2.1.0"
    assert finding["ruleId"] == "AIDSO-CMD-001"
    assert finding["properties"]["severity"] == severity.value
    assert finding["locations"][0]["physicalLocation"]["region"]["startLine"] == line


@settings(max_examples=50, deadline=None)
@given(content=st.text(max_size=512), mutation=st.text(min_size=1, max_size=64))
def test_ledger_verification_accepts_approved_content_and_rejects_tampering(
    content: str,
    mutation: str,
) -> None:
    """Provenance and generated proof verification reject altered data."""
    with SOCLedger(":memory:") as ledger:
        ledger.approve_file("generated.py", content, approved_by="hypothesis")

        assert ledger.verify_provenance("generated.py", content)[0]
        assert not ledger.verify_provenance("generated.py", content + mutation)[0]

        proof = ledger.generate_cryptographic_proof(
            "generated.py",
            content,
            scan_id=1,
            agent_id="hypothesis",
        )
        assert ledger.validate_cryptographic_proof(proof, content)[0]
        tampered_proof = {**proof, "agent_id": "modified"}
        assert not ledger.validate_cryptographic_proof(tampered_proof, content)[0]
