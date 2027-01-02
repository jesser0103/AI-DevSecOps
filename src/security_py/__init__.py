"""
Security Standards Validator - Python 3.12+ Native Implementation

A 5-layer security mesh for SentinelChain:
- Layer 1: Deterministic Pattern Matching (OWASP LLM patterns)
- Layer 2: Semantic AST Analysis (Taint tracking)
- Layer 3: Operational Guardrails (Shell command protection)
- Layer 4: AI Auditor (LLM reasoning with Pydantic guardrails)
- Layer 5: Persistence (SOC Ledger with cryptographic provenance)

Returns sys.exit(1) on any CRITICAL violation.
"""

from .core.policy_engine import Policy, PolicyEngine, PolicyType
from .core.scan_engine import OWASP_LLM_PATTERNS, ScanEngine
from .core.security_validator import SecurityValidator
from .core.shell_guard import ShellGuard
from .core.suppressions import (
    SuppressedFinding,
    Suppression,
    SuppressionValidationError,
    apply_suppressions,
    deduplicate_violations,
    load_suppressions_from_file,
)
from .core.taint_visitor import TaintedData, TaintVisitor
from .types.violations import (
    OperationalViolation,
    PolicyViolation,
    SecurityViolation,
    SemanticViolation,
    Severity,
    ViolationStatus,
)

__version__ = "3.0.0"
__all__ = [
    "OWASP_LLM_PATTERNS",
    "OperationalViolation",
    "Policy",
    "PolicyEngine",
    "PolicyType",
    "PolicyViolation",
    "ScanEngine",
    "SecurityValidator",
    "SecurityViolation",
    "SemanticViolation",
    "Severity",
    "ShellGuard",
    "SuppressedFinding",
    "Suppression",
    "SuppressionValidationError",
    "TaintVisitor",
    "TaintedData",
    "ViolationStatus",
    "apply_suppressions",
    "deduplicate_violations",
    "load_suppressions_from_file",
]
