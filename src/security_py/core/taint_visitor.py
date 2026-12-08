"""
Semantic Layer - AST-Based Taint Analysis

Uses Python's ast module to track data flow from Sources (input(), os.environ)
to Sinks (print(), subprocess.run(), api responses) for detecting sensitive
data exposure that evades pattern matching.
"""

import ast
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from typing import ClassVar

from ..types.violations import (
    DataSinkType,
    DataSourceType,
    ScanContext,
    SemanticType,
    SemanticViolation,
    Severity,
    TaintedData,
)

__all__ = [
    "DataSink",
    "DataSource",
    "SanitizerRule",
    "TaintRecord",
    "TaintVisitor",
    "TaintedData",
]


@dataclass(frozen=True)
class SanitizerRule:
    """Explicit sanitizer specification and valid source/sink contexts."""

    valid_sinks: frozenset[DataSinkType]
    valid_sources: frozenset[DataSourceType]


@dataclass
class DataSource:
    """Represents a source of potentially sensitive data."""

    source_type: DataSourceType
    name: str
    line: int
    col: int
    sensitivity: Severity


@dataclass
class DataSink:
    """Represents a destination where data flows."""

    sink_type: DataSinkType
    line: int
    col: int
    context: str
    args: tuple[str, ...] = field(default_factory=tuple)


@dataclass
class TaintRecord:
    """Internal record for tracking tainted variables."""

    variable: str
    source: DataSource
    taint_path: list[str] = field(default_factory=list)
    sanitized_for: frozenset[DataSinkType] = field(default_factory=frozenset)


@dataclass(frozen=True)
class _ExternalSymbol:
    """Qualified path of an external module or imported callable."""

    parts: tuple[str, ...]


@dataclass(frozen=True)
class _UserFunctionSymbol:
    """Lexically qualified name of a user-defined function."""

    qualified_name: str


@dataclass(frozen=True)
class _UserClassSymbol:
    """Lexically qualified name of a user-defined class."""

    qualified_name: str


_CallableSymbol = _ExternalSymbol | _UserFunctionSymbol | _UserClassSymbol


@dataclass(frozen=True)
class _AnalysisContext:
    """Static module-wide definition tables and live lexical enclosing states."""

    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]
    classes: dict[str, ast.ClassDef]
    local_names: dict[str, set[str]]
    rebound_names: dict[str, set[str]]
    enclosing_states: dict[str, "_ScopeState"]


@dataclass
class _ExprValue:
    """Direct, attribute-level, and instance-class results of an expression."""

    direct: list[TaintRecord] = field(default_factory=list)
    attrs: dict[str, list[TaintRecord]] = field(default_factory=dict)
    class_name: str | None = None
    attr_classes: dict[str, str] = field(default_factory=dict)


@dataclass
class _ScopeState:
    """Mutable taint, class-instance, and callable-alias state within a scope."""

    taints: dict[str, list[TaintRecord]] = field(default_factory=dict)
    classes: dict[str, str] = field(default_factory=dict)
    aliases: dict[str, frozenset[_CallableSymbol]] = field(default_factory=dict)

    def copy(self) -> "_ScopeState":
        return _ScopeState(
            taints={key: list(records) for key, records in self.taints.items()},
            classes=dict(self.classes),
            aliases=dict(self.aliases),
        )

    def replace_with(self, other: "_ScopeState") -> None:
        self.taints = {key: list(records) for key, records in other.taints.items()}
        self.classes = dict(other.classes)
        self.aliases = dict(other.aliases)

    def clear_path(self, path: str) -> None:
        prefix = f"{path}."
        for key in [k for k in self.taints if k == path or k.startswith(prefix)]:
            del self.taints[key]
        for key in [k for k in self.classes if k == path or k.startswith(prefix)]:
            del self.classes[key]
        if "." not in path:
            self.aliases.pop(path, None)

    def read_path(self, path: str) -> _ExprValue:
        prefix = f"{path}."
        attrs = {
            key[len(prefix) :]: list(records)
            for key, records in self.taints.items()
            if key.startswith(prefix) and records
        }
        attr_classes = {
            key[len(prefix) :]: cls_name
            for key, cls_name in self.classes.items()
            if key.startswith(prefix)
        }
        return _ExprValue(
            direct=list(self.taints.get(path, [])),
            attrs=attrs,
            class_name=self.classes.get(path),
            attr_classes=attr_classes,
        )

    def assign_path(
        self,
        path: str,
        value: _ExprValue,
        source_override: TaintRecord | None = None,
    ) -> None:
        self.clear_path(path)
        if source_override is not None:
            self.taints[path] = [source_override]
        elif value.direct:
            self.taints[path] = TaintVisitor._propagate_taints(value.direct, path)
        for sub_attr, sub_taints in value.attrs.items():
            if not sub_taints:
                continue
            full_attr = f"{path}.{sub_attr}"
            self.taints[full_attr] = TaintVisitor._propagate_taints(sub_taints, full_attr)
        if value.class_name is not None:
            self.classes[path] = value.class_name
        for sub_attr, sub_cls in value.attr_classes.items():
            self.classes[f"{path}.{sub_attr}"] = sub_cls

    def write_back_attributes(self, path: str, updated: _ExprValue) -> None:
        prefix = f"{path}."
        for key in [k for k in self.taints if k.startswith(prefix)]:
            del self.taints[key]
        for key in [k for k in self.classes if k.startswith(prefix)]:
            del self.classes[key]
        for sub_attr, sub_taints in updated.attrs.items():
            if not sub_taints:
                continue
            full_attr = f"{path}.{sub_attr}"
            self.taints[full_attr] = [
                TaintRecord(
                    variable=full_attr,
                    source=record.source,
                    taint_path=(
                        record.taint_path
                        if record.taint_path and record.taint_path[-1] == full_attr
                        else [*record.taint_path, f"→ {full_attr}"]
                    ),
                    sanitized_for=record.sanitized_for,
                )
                for record in sub_taints
            ]
        for sub_attr, sub_cls in updated.attr_classes.items():
            self.classes[f"{path}.{sub_attr}"] = sub_cls

    @staticmethod
    def merge_all(states: Sequence["_ScopeState"]) -> "_ScopeState":
        if not states:
            return _ScopeState()
        if len(states) == 1:
            return states[0].copy()

        merged_taints: dict[str, list[TaintRecord]] = {}
        for key in {k for state in states for k in state.taints}:
            records = TaintVisitor._unique_taints(
                [record for state in states for record in state.taints.get(key, [])]
            )
            if records:
                merged_taints[key] = records

        merged_classes: dict[str, str] = {}
        for key in {k for state in states for k in state.classes}:
            candidates = {state.classes[key] for state in states if key in state.classes}
            if len(candidates) == 1:
                merged_classes[key] = next(iter(candidates))

        merged_aliases: dict[str, frozenset[_CallableSymbol]] = {}
        for key in {k for state in states for k in state.aliases}:
            combined: set[_CallableSymbol] = set()
            for state in states:
                combined.update(state.aliases.get(key, frozenset()))
            merged_aliases[key] = frozenset(combined)

        return _ScopeState(
            taints=merged_taints,
            classes=merged_classes,
            aliases=merged_aliases,
        )


class TaintVisitor(ast.NodeVisitor):
    """
    AST visitor that performs static taint analysis on Python source code.

    Tracks data flow from sensitive sources (input, os.environ, hardcoded secrets)
    to dangerous sinks (print, subprocess, external APIs), with lexical scope isolation,
    single-file import and callable alias resolution, object-attribute tracking,
    context-checked sanitizers, and conservative branch/early-return/loop/exception
    control flow.

    Known static limitations:
    - Loop condition satisfiability (`while False:`) and `break`/`continue` exits are
      not pruned; loops are modeled conservatively as zero-or-more iterations.
    - Exception handlers treat every statement inside `try` as potentially raising to
      any `except` clause without filtering by exception type.
    - Cross-file user-defined modules, dynamic dispatch, and arbitrary decorators are
      not modeled.

    Example usage:
        visitor = TaintVisitor()
        violations = visitor.analyze(source_code, context)
    """

    # Known sensitive sources
    SOURCE_FUNCTIONS: ClassVar[dict[str, DataSourceType]] = {
        "input": DataSourceType.USER_INPUT,
        "raw_input": DataSourceType.USER_INPUT,
        "open": DataSourceType.FILE,
    }

    SOURCE_ATTRIBUTES: ClassVar[dict[tuple[str, str], DataSourceType]] = {
        ("os", "environ"): DataSourceType.ENVIRONMENT,
        ("os", "getenv"): DataSourceType.ENVIRONMENT,
    }

    # Known sinks where sensitive data should not flow
    SINK_FUNCTIONS: ClassVar[dict[str, DataSinkType]] = {
        "print": DataSinkType.CONSOLE,
        "logging.info": DataSinkType.LOG_FILE,
        "logging.debug": DataSinkType.LOG_FILE,
        "logging.warning": DataSinkType.LOG_FILE,
        "logging.error": DataSinkType.LOG_FILE,
    }

    SINK_ATTRIBUTES: ClassVar[dict[tuple[str, str], DataSinkType]] = {
        ("subprocess", "run"): DataSinkType.SUBPROCESS,
        ("subprocess", "call"): DataSinkType.SUBPROCESS,
        ("subprocess", "Popen"): DataSinkType.SUBPROCESS,
        ("os", "system"): DataSinkType.SUBPROCESS,
        ("requests", "get"): DataSinkType.EXTERNAL_API,
        ("requests", "post"): DataSinkType.EXTERNAL_API,
        ("httpx", "get"): DataSinkType.EXTERNAL_API,
        ("httpx", "post"): DataSinkType.EXTERNAL_API,
    }

    _NON_SECRET_SOURCES: ClassVar[frozenset[DataSourceType]] = frozenset(
        {
            DataSourceType.USER_INPUT,
            DataSourceType.FILE,
        }
    )

    _ALL_TAINT_SOURCES: ClassVar[frozenset[DataSourceType]] = frozenset(DataSourceType)

    _HASH_SAFE_SINKS: ClassVar[frozenset[DataSinkType]] = frozenset(
        {
            DataSinkType.CONSOLE,
            DataSinkType.LOG_FILE,
            DataSinkType.EXTERNAL_API,
            DataSinkType.SUBPROCESS,
            DataSinkType.API_RESPONSE,
        }
    )

    STRONG_HASH_ALGORITHMS: ClassVar[frozenset[str]] = frozenset(
        {
            "sha256",
            "sha384",
            "sha512",
            "blake2b",
            "blake2s",
        }
    )

    _STRONG_HASH_RULE: ClassVar[SanitizerRule] = SanitizerRule(
        valid_sinks=_HASH_SAFE_SINKS,
        valid_sources=_ALL_TAINT_SOURCES,
    )

    # Explicit list of recognized sanitizers and the contexts where each is valid
    SANITIZER_RULES: ClassVar[dict[tuple[str, ...], SanitizerRule]] = {
        ("shlex", "quote"): SanitizerRule(
            valid_sinks=frozenset({DataSinkType.SUBPROCESS}),
            valid_sources=_NON_SECRET_SOURCES,
        ),
        ("urllib", "parse", "quote"): SanitizerRule(
            valid_sinks=frozenset({DataSinkType.EXTERNAL_API}),
            valid_sources=_NON_SECRET_SOURCES,
        ),
        ("urllib", "parse", "quote_plus"): SanitizerRule(
            valid_sinks=frozenset({DataSinkType.EXTERNAL_API}),
            valid_sources=_NON_SECRET_SOURCES,
        ),
        ("html", "escape"): SanitizerRule(
            valid_sinks=frozenset({DataSinkType.API_RESPONSE}),
            valid_sources=_NON_SECRET_SOURCES,
        ),
        ("hashlib", "sha256"): _STRONG_HASH_RULE,
        ("hashlib", "sha384"): _STRONG_HASH_RULE,
        ("hashlib", "sha512"): _STRONG_HASH_RULE,
        ("hashlib", "blake2b"): _STRONG_HASH_RULE,
        ("hashlib", "blake2s"): _STRONG_HASH_RULE,
        ("hashlib", "scrypt"): _STRONG_HASH_RULE,
    }

    # Patterns that suggest hardcoded secrets
    SECRET_PATTERNS: tuple[str, ...] = (
        "api_key",
        "apikey",
        "api-key",
        "secret",
        "password",
        "pwd",
        "passwd",
        "token",
        "auth_token",
        "access_token",
        "private_key",
        "credential",
        "credentials",
    )

    def __init__(self) -> None:
        self._sources: dict[str, DataSource] = {}
        self._sinks: list[DataSink] = []
        self._tainted: dict[str, TaintRecord] = {}
        self._taint_sources_by_assignment: dict[tuple[int, str], TaintRecord] = {}
        self._current_file: str = ""
        self._context: ScanContext | None = None

    def analyze(
        self,
        source_code: str,
        context: ScanContext,
        file_path: str = "<string>",
    ) -> list[SemanticViolation]:
        """
        Analyze Python source code for tainted data flows.

        Args:
            source_code: Python source code to analyze
            context: Scan context with metadata
            file_path: Path to the source file

        Returns:
            List of SemanticViolation objects for detected issues
        """
        # Reset state
        self._sources.clear()
        self._sinks.clear()
        self._tainted.clear()
        self._taint_sources_by_assignment.clear()
        self._current_file = file_path
        self._context = context

        try:
            tree = ast.parse(source_code, filename=file_path)
        except SyntaxError as e:
            return [
                SemanticViolation(
                    severity=Severity.LOW,
                    category="PARSE_ERROR",
                    title="Python syntax error",
                    description=f"Could not parse file: {e.msg}",
                    file=file_path,
                    line=e.lineno or 0,
                    code_snippet=str(e.text or "")[:80],
                    recommendation="Fix syntax errors before security analysis",
                    semantic_type=SemanticType.BUSINESS_LOGIC_RISK,
                )
            ]

        # Phase 1: Identify sources
        self.visit(tree)

        # Phase 2: Track assignments and data flow
        self._track_assignments(tree)

        # Phase 3: Find tainted flows to sinks
        return self._find_tainted_flows(tree)

    def visit_Call(self, node: ast.Call) -> None:
        """Visit function calls to identify sources and sinks."""
        func_name = self._get_call_name(node)

        # Check for source functions
        if func_name in self.SOURCE_FUNCTIONS:
            source = DataSource(
                source_type=self.SOURCE_FUNCTIONS[func_name],
                name=func_name,
                line=node.lineno,
                col=node.col_offset,
                sensitivity=Severity.HIGH if func_name == "input" else Severity.MEDIUM,
            )
            self._sources[f"call_{node.lineno}_{node.col_offset}"] = source

        # Check for source attributes (os.environ, os.getenv)
        if isinstance(node.func, ast.Attribute):
            attr_key = self._get_attribute_key(node.func)
            if attr_key in self.SOURCE_ATTRIBUTES:
                source = DataSource(
                    source_type=self.SOURCE_ATTRIBUTES[attr_key],
                    name=f"{attr_key[0]}.{attr_key[1]}",
                    line=node.lineno,
                    col=node.col_offset,
                    sensitivity=Severity.HIGH,
                )
                self._sources[f"attr_{node.lineno}_{node.col_offset}"] = source

        # Check for sink functions
        if func_name in self.SINK_FUNCTIONS:
            args = tuple(ast.unparse(arg) for arg in node.args)
            sink = DataSink(
                sink_type=self.SINK_FUNCTIONS[func_name],
                line=node.lineno,
                col=node.col_offset,
                context=ast.unparse(node)[:100],
                args=args,
            )
            self._sinks.append(sink)

        # Check for sink attributes
        if isinstance(node.func, ast.Attribute):
            attr_key = self._get_attribute_key(node.func)
            if attr_key in self.SINK_ATTRIBUTES:
                args = tuple(ast.unparse(arg) for arg in node.args)
                sink = DataSink(
                    sink_type=self.SINK_ATTRIBUTES[attr_key],
                    line=node.lineno,
                    col=node.col_offset,
                    context=ast.unparse(node)[:100],
                    args=args,
                )
                self._sinks.append(sink)

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        """Visit assignments to detect hardcoded secrets and track taint."""
        for target in node.targets:
            self._record_hardcoded_secret(node.lineno, node.col_offset, target, node.value)

        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        """Visit annotated assignments to detect hardcoded secrets."""
        if node.value is not None:
            self._record_hardcoded_secret(node.lineno, node.col_offset, node.target, node.value)

        self.generic_visit(node)

    def _record_hardcoded_secret(
        self,
        line: int,
        col: int,
        target: ast.AST,
        value_node: ast.AST,
    ) -> None:
        """Record a hardcoded secret source when assigned to a sensitive name or attribute."""
        if not (isinstance(value_node, ast.Constant) and isinstance(value_node.value, str)):
            return

        if isinstance(target, ast.Name):
            target_path = target.id
            leaf_name = target.id.lower()
        elif isinstance(target, ast.Attribute) and (parts := self._dotted_name_parts(target)):
            target_path = ".".join(parts)
            leaf_name = target.attr.lower()
        else:
            return

        value = value_node.value
        if (
            any(pattern in leaf_name for pattern in self.SECRET_PATTERNS)
            and len(value) >= 10
            and value.isalnum()
        ):
            source = DataSource(
                source_type=DataSourceType.HARDCODED,
                name=target_path,
                line=line,
                col=col,
                sensitivity=Severity.CRITICAL,
            )
            self._sources[target_path] = source
            taint = TaintRecord(
                variable=target_path,
                source=source,
                taint_path=[target_path],
            )
            self._tainted[target_path] = taint
            self._taint_sources_by_assignment[(line, target_path)] = taint

    def visit_Subscript(self, node: ast.Subscript) -> None:
        """Visit subscript access (e.g., os.environ['KEY'])."""
        if isinstance(node.value, ast.Attribute):
            attr_key = self._get_attribute_key(node.value)
            if attr_key == ("os", "environ"):
                key_name = ""
                if isinstance(node.slice, ast.Constant):
                    key_name = str(node.slice.value)
                source = DataSource(
                    source_type=DataSourceType.ENVIRONMENT,
                    name=f"os.environ[{key_name}]",
                    line=node.lineno,
                    col=node.col_offset,
                    sensitivity=self._determine_sensitivity(key_name),
                )
                self._sources[f"env_{node.lineno}_{key_name}"] = source

        self.generic_visit(node)

    def _track_assignments(self, tree: ast.AST) -> None:
        """Track variable assignments to propagate taint."""
        self._tainted.clear()
        if not isinstance(tree, ast.Module):
            return

        assignments = [
            node for node in self._iter_scope_nodes(tree.body) if isinstance(node, ast.Assign)
        ]
        changed = True
        while changed:
            changed = False
            for node in assignments:
                for target in node.targets:
                    if not isinstance(target, ast.Name):
                        continue
                    source = self._taint_sources_by_assignment.get((node.lineno, target.id))
                    if source is not None:
                        if self._tainted.get(target.id) is not source:
                            self._tainted[target.id] = source
                            changed = True
                        continue

                    for name in self._extract_names(node.value):
                        original = self._tainted.get(name)
                        if original is None:
                            continue
                        current = self._tainted.get(target.id)
                        if current is None:
                            self._tainted[target.id] = TaintRecord(
                                variable=target.id,
                                source=original.source,
                                taint_path=[*original.taint_path, f"→ {target.id}"],
                            )
                            changed = True
                        break

    def _find_tainted_flows(self, tree: ast.AST) -> list[SemanticViolation]:
        """Find tainted data flows from sources to sinks across scopes."""
        if not isinstance(tree, ast.Module):
            return []

        functions, classes = self._collect_definitions(tree)
        local_names = self._scope_local_names(functions)
        rebound_names = self._scope_rebound_names(functions)
        module_state = _ScopeState()
        analysis = _AnalysisContext(
            functions=functions,
            classes=classes,
            local_names=local_names,
            rebound_names=rebound_names,
            enclosing_states={"": module_state},
        )
        reported_flows: set[tuple[int, int, int, str, DataSinkType]] = set()
        _, violations, _ = self._analyze_statements(
            tree.body,
            module_state,
            "",
            analysis,
            (),
            reported_flows,
        )
        return violations

    def _collect_definitions(
        self,
        tree: ast.Module,
    ) -> tuple[
        dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        dict[str, ast.ClassDef],
    ]:
        """Collect function and class definitions using their lexical names."""
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        classes: dict[str, ast.ClassDef] = {}

        def collect(scope: str, statements: Sequence[ast.stmt]) -> None:
            for statement in statements:
                if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    qualified_name = f"{scope}.{statement.name}" if scope else statement.name
                    functions[qualified_name] = statement
                    collect(qualified_name, statement.body)
                elif isinstance(statement, ast.ClassDef):
                    qualified_name = f"{scope}.{statement.name}" if scope else statement.name
                    classes[qualified_name] = statement
                    collect(qualified_name, statement.body)

        collect("", tree.body)
        return functions, classes

    def _scope_local_names(
        self,
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    ) -> dict[str, set[str]]:
        """Return locally bound names per lexical scope."""
        local_names: dict[str, set[str]] = {"": set()}
        for name, function in functions.items():
            local_names[name] = self._function_local_names(function)
        return local_names

    def _scope_rebound_names(
        self,
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    ) -> dict[str, set[str]]:
        """Return variable names directly reassigned within each function body."""
        rebound: dict[str, set[str]] = {}
        for name, function in functions.items():
            names: set[str] = set()
            for node in self._iter_scope_nodes(function.body):
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            names.add(target.id)
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    names.add(node.target.id)
            rebound[name] = names
        return rebound

    @staticmethod
    def _enclosing_scope(scope: str, classes: dict[str, ast.ClassDef]) -> str | None:
        """Return the enclosing lexical scope, skipping class bodies per Python scoping."""
        if not scope:
            return None
        parts = scope.split(".")
        parts.pop()
        while parts and ".".join(parts) in classes:
            parts.pop()
        return ".".join(parts)

    def _resolve_symbol_in_state(
        self,
        parts: tuple[str, ...],
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
    ) -> frozenset[_CallableSymbol]:
        """Resolve a symbol or dotted module attribute flow-sensitively across lexical scopes."""
        base_name = parts[0]
        current_scope: str | None = scope
        while current_scope is not None:
            cur_state = (
                state if current_scope == scope else analysis.enclosing_states.get(current_scope)
            )
            if cur_state is not None and base_name in cur_state.aliases:
                return self._apply_member_parts(cur_state.aliases[base_name], parts[1:])
            candidate = f"{current_scope}.{base_name}" if current_scope else base_name
            if len(parts) == 1:
                if candidate in analysis.functions:
                    return frozenset({_UserFunctionSymbol(candidate)})
                if candidate in analysis.classes:
                    return frozenset({_UserClassSymbol(candidate)})
            if base_name in analysis.local_names.get(current_scope, set()):
                return frozenset()
            current_scope = self._enclosing_scope(current_scope, analysis.classes)

        return self._fallback_external_symbols(parts)

    @staticmethod
    def _apply_member_parts(
        bases: frozenset[_CallableSymbol],
        member_parts: tuple[str, ...],
    ) -> frozenset[_CallableSymbol]:
        if not bases:
            return frozenset()
        if not member_parts:
            return bases
        return frozenset(
            _ExternalSymbol((*base.parts, *member_parts))
            for base in bases
            if isinstance(base, _ExternalSymbol)
        )

    def _fallback_external_symbols(self, parts: tuple[str, ...]) -> frozenset[_CallableSymbol]:
        """Resolve unshadowed builtins and dotted external references."""
        if len(parts) == 1 and parts[0] in (
            self.SOURCE_FUNCTIONS.keys() | self.SINK_FUNCTIONS.keys()
        ):
            return frozenset({_ExternalSymbol(("builtins", parts[0]))})
        if len(parts) >= 2:
            return frozenset({_ExternalSymbol(parts)})
        return frozenset()

    @staticmethod
    def _dotted_name_parts(node: ast.AST) -> tuple[str, ...] | None:
        """Extract a dotted identifier chain from Name/Attribute nodes."""
        parts: list[str] = []
        current: ast.AST = node
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if not isinstance(current, ast.Name):
            return None
        parts.append(current.id)
        parts.reverse()
        return tuple(parts)

    def _evaluate_expression(
        self,
        expression: ast.AST,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:
        if isinstance(expression, ast.Name):
            return state.read_path(expression.id), []

        if isinstance(expression, ast.Attribute):
            base_value, base_findings = self._evaluate_expression(
                expression.value,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            direct = self._unique_taints(
                [
                    *base_value.direct,
                    *base_value.attrs.get(expression.attr, []),
                ]
            )
            sub_prefix = f"{expression.attr}."
            sub_attrs = {
                key[len(sub_prefix) :]: records
                for key, records in base_value.attrs.items()
                if key.startswith(sub_prefix) and records
            }
            sub_attr_classes = {
                key[len(sub_prefix) :]: cls_name
                for key, cls_name in base_value.attr_classes.items()
                if key.startswith(sub_prefix)
            }
            return (
                _ExprValue(
                    direct=direct,
                    attrs=sub_attrs,
                    class_name=base_value.attr_classes.get(expression.attr),
                    attr_classes=sub_attr_classes,
                ),
                base_findings,
            )

        if isinstance(expression, ast.Lambda):
            return _ExprValue(), []

        if isinstance(expression, ast.Subscript):
            env_source = self._source_from_subscript(expression, state, scope, analysis)
            if env_source is not None:
                return (
                    _ExprValue(
                        direct=[
                            TaintRecord(
                                variable=env_source.name,
                                source=env_source,
                                taint_path=[env_source.name],
                            )
                        ]
                    ),
                    [],
                )

        if isinstance(expression, ast.Call):
            return self._evaluate_call(
                expression,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )

        if isinstance(expression, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return self._evaluate_comprehension(
                expression,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )

        records: list[TaintRecord] = []
        findings: list[SemanticViolation] = []
        for child in ast.iter_child_nodes(expression):
            child_value, child_findings = self._evaluate_expression(
                child,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            records.extend(child_value.direct)
            findings.extend(child_findings)
        return _ExprValue(direct=self._unique_taints(records)), findings

    def _evaluate_call(
        self,
        expression: ast.Call,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:
        targets = self._resolve_call_symbols(expression.func, state, scope, analysis)
        if len(targets) == 1:
            return self._evaluate_call_target(
                next(iter(targets)),
                expression,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )

        if len(targets) > 1:
            values: list[_ExprValue] = []
            findings: list[SemanticViolation] = []
            branch_states: list[_ScopeState] = []
            for target in sorted(targets, key=repr):
                branch_state = state.copy()
                value, target_findings = self._evaluate_call_target(
                    target,
                    expression,
                    branch_state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                values.append(value)
                findings.extend(target_findings)
                branch_states.append(branch_state)
            state.replace_with(_ScopeState.merge_all(branch_states))
            return self._merge_expr_values(values), findings

        return self._evaluate_fallback_call(
            expression,
            state,
            scope,
            analysis,
            call_stack,
            reported_flows,
        )

    def _evaluate_call_target(
        self,
        target: _CallableSymbol,
        expression: ast.Call,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:
        if isinstance(target, _ExternalSymbol):
            sink = self._sink_from_symbol(target, expression)
            if sink is not None:
                records: list[TaintRecord] = []
                findings: list[SemanticViolation] = []
                for argument in (*expression.args, *(kw.value for kw in expression.keywords)):
                    argument_value, argument_findings = self._evaluate_expression(
                        argument,
                        state,
                        scope,
                        analysis,
                        call_stack,
                        reported_flows,
                    )
                    records.extend(argument_value.direct)
                    findings.extend(argument_findings)
                findings.extend(self._violations_for_sink(sink, records, reported_flows))
                return _ExprValue(), findings

            source = self._source_from_call_symbol(target, expression)
            if source is not None:
                findings = []
                for argument in (*expression.args, *(kw.value for kw in expression.keywords)):
                    _, argument_findings = self._evaluate_expression(
                        argument,
                        state,
                        scope,
                        analysis,
                        call_stack,
                        reported_flows,
                    )
                    findings.extend(argument_findings)
                return (
                    _ExprValue(
                        direct=[
                            TaintRecord(
                                variable=source.name,
                                source=source,
                                taint_path=[source.name],
                            )
                        ]
                    ),
                    findings,
                )

            if target.parts == ("types", "SimpleNamespace"):
                return self._evaluate_simple_namespace_call(
                    expression,
                    state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )

            sanitizer_rule = self._sanitizer_rule_for_call(
                target,
                expression,
                state,
                scope,
                analysis,
            )
            if sanitizer_rule is not None:
                return self._evaluate_sanitizer_call(
                    target,
                    sanitizer_rule,
                    expression,
                    state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )

        if isinstance(target, _UserFunctionSymbol):
            return self._invoke_user_function(
                target.qualified_name,
                expression,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )

        if isinstance(target, _UserClassSymbol):
            return self._instantiate_user_class(
                target.qualified_name,
                expression,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )

        return self._evaluate_fallback_call(
            expression,
            state,
            scope,
            analysis,
            call_stack,
            reported_flows,
        )

    def _evaluate_fallback_call(
        self,
        expression: ast.Call,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:

        if isinstance(expression.func, ast.Attribute):
            receiver_value, receiver_findings = self._evaluate_expression(
                expression.func.value,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            if receiver_value.class_name is not None:
                method_name = f"{receiver_value.class_name}.{expression.func.attr}"
                if method_name in analysis.functions:
                    return self._invoke_user_method(
                        method_name,
                        expression,
                        receiver_value,
                        receiver_findings,
                        state,
                        scope,
                        analysis,
                        call_stack,
                        reported_flows,
                    )
            records = list(receiver_value.direct)
            findings = list(receiver_findings)
        else:
            records = []
            findings = []
            if not isinstance(expression.func, ast.Name):
                func_value, func_findings = self._evaluate_expression(
                    expression.func,
                    state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                records.extend(func_value.direct)
                findings.extend(func_findings)

        for argument in (*expression.args, *(kw.value for kw in expression.keywords)):
            argument_value, argument_findings = self._evaluate_expression(
                argument,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            records.extend(argument_value.direct)
            findings.extend(argument_findings)
        return _ExprValue(direct=self._unique_taints(records)), findings

    def _evaluate_simple_namespace_call(
        self,
        expression: ast.Call,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:
        findings: list[SemanticViolation] = []
        attrs: dict[str, list[TaintRecord]] = {}
        attr_classes: dict[str, str] = {}

        for argument in expression.args:
            _, argument_findings = self._evaluate_expression(
                argument,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            findings.extend(argument_findings)

        for keyword in expression.keywords:
            kw_value, kw_findings = self._evaluate_expression(
                keyword.value,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            findings.extend(kw_findings)
            if keyword.arg is None:
                continue
            if kw_value.direct:
                attrs[keyword.arg] = list(kw_value.direct)
            for sub_attr, sub_taints in kw_value.attrs.items():
                attrs[f"{keyword.arg}.{sub_attr}"] = list(sub_taints)
            if kw_value.class_name is not None:
                attr_classes[keyword.arg] = kw_value.class_name
            for sub_attr, sub_cls in kw_value.attr_classes.items():
                attr_classes[f"{keyword.arg}.{sub_attr}"] = sub_cls

        return _ExprValue(attrs=attrs, attr_classes=attr_classes), findings

    def _sanitizer_rule_for_call(
        self,
        target: _ExternalSymbol,
        expression: ast.Call,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
    ) -> SanitizerRule | None:
        """Return the valid sanitizer rule for a recognized sanitizer call, if applicable."""
        if target.parts in self.SANITIZER_RULES:
            return self.SANITIZER_RULES[target.parts]

        if target.parts == ("hashlib", "pbkdf2_hmac"):
            alg_node = self._call_argument(expression, position=0, keyword_name="hash_name")
            if self._is_strong_hash_algorithm(
                alg_node,
                state,
                scope,
                analysis,
                allow_callable=False,
            ):
                return self._STRONG_HASH_RULE
            return None

        if target.parts in {("hmac", "new"), ("hmac", "HMAC"), ("hmac", "digest")}:
            keyword_name = "digest" if target.parts == ("hmac", "digest") else "digestmod"
            alg_node = self._call_argument(expression, position=2, keyword_name=keyword_name)
            if self._is_strong_hash_algorithm(
                alg_node,
                state,
                scope,
                analysis,
                allow_callable=True,
            ):
                return self._STRONG_HASH_RULE
            return None

        return None

    @staticmethod
    def _call_argument(
        expression: ast.Call,
        *,
        position: int,
        keyword_name: str,
    ) -> ast.AST | None:
        if len(expression.args) > position and not any(
            isinstance(arg, ast.Starred) for arg in expression.args[: position + 1]
        ):
            return expression.args[position]
        for keyword in expression.keywords:
            if keyword.arg == keyword_name:
                return keyword.value
        return None

    def _is_strong_hash_algorithm(
        self,
        node: ast.AST | None,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        *,
        allow_callable: bool,
    ) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value.lower() in self.STRONG_HASH_ALGORITHMS
        if allow_callable:
            symbols = self._resolve_call_symbols(node, state, scope, analysis)
            return bool(symbols) and all(
                isinstance(symbol, _ExternalSymbol)
                and len(symbol.parts) == 2
                and symbol.parts[0] == "hashlib"
                and symbol.parts[1] in self.STRONG_HASH_ALGORITHMS
                for symbol in symbols
            )
        return False

    def _evaluate_sanitizer_call(
        self,
        target: _ExternalSymbol,
        rule: SanitizerRule,
        expression: ast.Call,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:
        records: list[TaintRecord] = []
        findings: list[SemanticViolation] = []
        for argument in (*expression.args, *(kw.value for kw in expression.keywords)):
            argument_value, argument_findings = self._evaluate_expression(
                argument,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            records.extend(argument_value.direct)
            findings.extend(argument_findings)

        sanitizer_label = f"✓ sanitized:{'.'.join(target.parts)}"
        transformed = [
            TaintRecord(
                variable=record.variable,
                source=record.source,
                taint_path=[*record.taint_path, sanitizer_label],
                sanitized_for=record.sanitized_for | rule.valid_sinks,
            )
            if record.source.source_type in rule.valid_sources
            else record
            for record in records
        ]
        return _ExprValue(direct=self._unique_taints(transformed)), findings

    def _evaluate_comprehension(
        self,
        expression: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:
        comp_state = state.copy()
        findings: list[SemanticViolation] = []
        records: list[TaintRecord] = []
        for generator in expression.generators:
            iter_value, iter_findings = self._evaluate_expression(
                generator.iter,
                comp_state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            findings.extend(iter_findings)
            for target_name in self._extract_names(generator.target):
                comp_state.assign_path(target_name, iter_value)
            for if_expr in generator.ifs:
                _, if_findings = self._evaluate_expression(
                    if_expr,
                    comp_state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                findings.extend(if_findings)
        value_nodes = (
            [expression.key, expression.value]
            if isinstance(expression, ast.DictComp)
            else [expression.elt]
        )
        for node in value_nodes:
            elt_value, elt_findings = self._evaluate_expression(
                node,
                comp_state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            records.extend(elt_value.direct)
            findings.extend(elt_findings)
        return _ExprValue(direct=self._unique_taints(records)), findings

    def _bind_call_arguments(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        expression: ast.Call,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
        *,
        skip_first_parameter: bool = False,
    ) -> tuple[dict[str, _ExprValue], list[tuple[str, str]], list[SemanticViolation]]:
        positional_parameters = (*function.args.posonlyargs, *function.args.args)
        if skip_first_parameter and positional_parameters:
            positional_parameters = positional_parameters[1:]

        parameter_values: dict[str, _ExprValue] = {}
        write_back_targets: list[tuple[str, str]] = []
        findings: list[SemanticViolation] = []

        for index, argument in enumerate(expression.args):
            if index >= len(positional_parameters) or isinstance(argument, ast.Starred):
                continue
            param_name = positional_parameters[index].arg
            value, argument_findings = self._evaluate_expression(
                argument,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            parameter_values[param_name] = value
            findings.extend(argument_findings)
            if arg_parts := self._dotted_name_parts(argument):
                write_back_targets.append((param_name, ".".join(arg_parts)))

        for keyword in expression.keywords:
            if keyword.arg is None:
                continue
            value, argument_findings = self._evaluate_expression(
                keyword.value,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            parameter_values[keyword.arg] = value
            findings.extend(argument_findings)
            if arg_parts := self._dotted_name_parts(keyword.value):
                write_back_targets.append((keyword.arg, ".".join(arg_parts)))

        return parameter_values, write_back_targets, findings

    def _invoke_user_function(
        self,
        function_name: str,
        expression: ast.Call,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:
        function = analysis.functions[function_name]
        parameter_values, write_back_targets, findings = self._bind_call_arguments(
            function,
            expression,
            state,
            scope,
            analysis,
            call_stack,
            reported_flows,
        )
        returned, call_findings, final_state = self._analyze_function_call(
            function_name,
            parameter_values,
            state,
            analysis,
            (*call_stack, function_name),
            reported_flows,
        )
        self._apply_write_backs(function_name, write_back_targets, state, final_state, analysis)
        return returned, [*findings, *call_findings]

    def _instantiate_user_class(
        self,
        class_name: str,
        expression: ast.Call,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:
        init_name = f"{class_name}.__init__"
        if init_name not in analysis.functions:
            findings: list[SemanticViolation] = []
            for argument in (*expression.args, *(kw.value for kw in expression.keywords)):
                _, arg_findings = self._evaluate_expression(
                    argument,
                    state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                findings.extend(arg_findings)
            return _ExprValue(class_name=class_name), findings

        init_fn = analysis.functions[init_name]
        positional = (*init_fn.args.posonlyargs, *init_fn.args.args)
        self_param = positional[0].arg if positional else None
        parameter_values, write_back_targets, findings = self._bind_call_arguments(
            init_fn,
            expression,
            state,
            scope,
            analysis,
            call_stack,
            reported_flows,
            skip_first_parameter=self_param is not None,
        )
        if self_param is not None:
            parameter_values[self_param] = _ExprValue(class_name=class_name)

        _, call_findings, final_state = self._analyze_function_call(
            init_name,
            parameter_values,
            state,
            analysis,
            (*call_stack, init_name),
            reported_flows,
        )
        self._apply_write_backs(init_name, write_back_targets, state, final_state, analysis)
        instance_value = (
            final_state.read_path(self_param) if self_param is not None else _ExprValue()
        )
        instance_value.class_name = class_name
        return instance_value, [*findings, *call_findings]

    def _invoke_user_method(
        self,
        method_name: str,
        expression: ast.Call,
        receiver_value: _ExprValue,
        receiver_findings: list[SemanticViolation],
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:
        method = analysis.functions[method_name]
        decorators = {d.id for d in method.decorator_list if isinstance(d, ast.Name)}
        is_staticmethod = "staticmethod" in decorators
        positional = (*method.args.posonlyargs, *method.args.args)
        self_param = positional[0].arg if (positional and not is_staticmethod) else None

        parameter_values, write_back_targets, arg_findings = self._bind_call_arguments(
            method,
            expression,
            state,
            scope,
            analysis,
            call_stack,
            reported_flows,
            skip_first_parameter=self_param is not None,
        )
        if self_param is not None:
            parameter_values[self_param] = receiver_value
            if isinstance(expression.func, ast.Attribute) and (
                receiver_parts := self._dotted_name_parts(expression.func.value)
            ):
                write_back_targets.append((self_param, ".".join(receiver_parts)))

        returned, call_findings, final_state = self._analyze_function_call(
            method_name,
            parameter_values,
            state,
            analysis,
            (*call_stack, method_name),
            reported_flows,
        )
        self._apply_write_backs(method_name, write_back_targets, state, final_state, analysis)
        return returned, [*receiver_findings, *arg_findings, *call_findings]

    @staticmethod
    def _apply_write_backs(
        function_name: str,
        write_back_targets: list[tuple[str, str]],
        caller_state: _ScopeState,
        final_callee_state: _ScopeState,
        analysis: _AnalysisContext,
    ) -> None:
        rebound = analysis.rebound_names.get(function_name, set())
        for param_name, caller_path in write_back_targets:
            if param_name in rebound:
                continue
            caller_state.write_back_attributes(
                caller_path,
                final_callee_state.read_path(param_name),
            )

    def _resolve_call_symbols(
        self,
        func_node: ast.AST,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
    ) -> frozenset[_CallableSymbol]:
        parts = self._dotted_name_parts(func_node)
        if parts is None:
            return frozenset()
        return self._resolve_symbol_in_state(parts, state, scope, analysis)

    def _sink_from_symbol(self, symbol: _ExternalSymbol, node: ast.Call) -> DataSink | None:
        """Build a sink record when an external symbol resolves to a recognized sink."""
        parts = symbol.parts
        sink_type: DataSinkType | None = None
        if len(parts) == 2 and parts[0] == "builtins":
            sink_type = self.SINK_FUNCTIONS.get(parts[1])
        elif len(parts) == 2:
            dotted = f"{parts[0]}.{parts[1]}"
            sink_type = self.SINK_FUNCTIONS.get(dotted) or self.SINK_ATTRIBUTES.get(
                (parts[0], parts[1])
            )

        if sink_type is None:
            return None

        all_args = (*node.args, *(kw.value for kw in node.keywords))
        return DataSink(
            sink_type=sink_type,
            line=node.lineno,
            col=node.col_offset,
            context=ast.unparse(node)[:100],
            args=tuple(ast.unparse(argument) for argument in all_args),
        )

    def _source_from_call_symbol(
        self,
        symbol: _ExternalSymbol,
        node: ast.Call,
    ) -> DataSource | None:
        """Build a source record when an external symbol resolves to a recognized source call."""
        parts = symbol.parts
        if len(parts) == 2 and parts[0] == "builtins" and parts[1] in self.SOURCE_FUNCTIONS:
            func_name = parts[1]
            return DataSource(
                source_type=self.SOURCE_FUNCTIONS[func_name],
                name=func_name,
                line=node.lineno,
                col=node.col_offset,
                sensitivity=Severity.HIGH
                if func_name in ("input", "raw_input")
                else Severity.MEDIUM,
            )

        if len(parts) == 2 and (parts[0], parts[1]) in self.SOURCE_ATTRIBUTES:
            attr_key = (parts[0], parts[1])
            return DataSource(
                source_type=self.SOURCE_ATTRIBUTES[attr_key],
                name=f"{attr_key[0]}.{attr_key[1]}",
                line=node.lineno,
                col=node.col_offset,
                sensitivity=Severity.HIGH,
            )

        if parts == ("os", "environ", "get") and ("os", "environ") in self.SOURCE_ATTRIBUTES:
            return DataSource(
                source_type=self.SOURCE_ATTRIBUTES[("os", "environ")],
                name="os.environ.get",
                line=node.lineno,
                col=node.col_offset,
                sensitivity=Severity.HIGH,
            )

        return None

    def _source_from_subscript(
        self,
        node: ast.Subscript,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
    ) -> DataSource | None:
        """Build a source record for os.environ[...] or an alias of os.environ."""
        parts = self._dotted_name_parts(node.value)
        if parts is None:
            return None
        symbols = self._resolve_symbol_in_state(parts, state, scope, analysis)
        if any(isinstance(s, _ExternalSymbol) and s.parts == ("os", "environ") for s in symbols):
            key_name = str(node.slice.value) if isinstance(node.slice, ast.Constant) else ""
            return DataSource(
                source_type=DataSourceType.ENVIRONMENT,
                name=f"os.environ[{key_name}]",
                line=node.lineno,
                col=node.col_offset,
                sensitivity=self._determine_sensitivity(key_name),
            )
        return None

    def _analyze_function_call(
        self,
        function_name: str,
        parameter_values: dict[str, _ExprValue],
        caller_state: _ScopeState,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation], _ScopeState]:
        if function_name in call_stack[:-1]:
            return _ExprValue(), [], caller_state.copy()

        function = analysis.functions[function_name]
        parent_scope = self._enclosing_scope(function_name, analysis.classes) or ""
        parent_state = analysis.enclosing_states.get(parent_scope, caller_state)
        state = parent_state.copy()
        for name in analysis.local_names.get(function_name, set()):
            state.clear_path(name)
        parameters = (
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        )
        for parameter in parameters:
            state.assign_path(
                parameter.arg,
                parameter_values.get(parameter.arg, _ExprValue()),
            )

        returned, violations, _ = self._analyze_statements(
            function.body,
            state,
            function_name,
            analysis,
            call_stack,
            reported_flows,
        )
        return self._merge_expr_values(returned), violations, state

    def _function_local_names(
        self,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> set[str]:
        """Find names bound in a function without entering nested scopes."""
        local_names = {
            argument.arg
            for argument in (
                *function.args.posonlyargs,
                *function.args.args,
                *function.args.kwonlyargs,
            )
        }
        if function.args.vararg is not None:
            local_names.add(function.args.vararg.arg)
        if function.args.kwarg is not None:
            local_names.add(function.args.kwarg.arg)

        global_names: set[str] = set()
        nonlocal_names: set[str] = set()
        pending: list[ast.AST] = list(reversed(function.body))
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                local_names.add(node.name)
                continue
            if isinstance(node, ast.Lambda):
                continue
            if isinstance(node, ast.Global):
                global_names.update(node.names)
                continue
            if isinstance(node, ast.Nonlocal):
                nonlocal_names.update(node.names)
                continue
            if isinstance(node, ast.Import):
                local_names.update(alias.asname or alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                local_names.update(
                    alias.asname or alias.name for alias in node.names if alias.name != "*"
                )
            elif isinstance(node, ast.ExceptHandler) and node.name is not None:
                local_names.add(node.name)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                local_names.add(node.id)
            pending.extend(reversed(list(ast.iter_child_nodes(node))))

        return local_names - global_names - nonlocal_names

    def _analyze_statements(
        self,
        statements: Sequence[ast.stmt],
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[list[_ExprValue], list[SemanticViolation], bool]:
        """Analyze statements sequentially, returning return values, findings, and termination."""
        returned_values: list[_ExprValue] = []
        violations: list[SemanticViolation] = []
        previous_scope_state = analysis.enclosing_states.get(scope)
        analysis.enclosing_states[scope] = state
        try:
            for statement in statements:
                step_returns, step_findings, terminated = self._analyze_statement(
                    statement,
                    state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                returned_values.extend(step_returns)
                violations.extend(step_findings)
                if terminated:
                    return returned_values, violations, True
        finally:
            if previous_scope_state is None:
                analysis.enclosing_states.pop(scope, None)
            else:
                analysis.enclosing_states[scope] = previous_scope_state

        return returned_values, violations, False

    def _analyze_statement(
        self,
        statement: ast.stmt,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[list[_ExprValue], list[SemanticViolation], bool]:
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                if alias.asname:
                    local_name = alias.asname
                    parts = tuple(alias.name.split("."))
                else:
                    local_name = alias.name.split(".")[0]
                    parts = (local_name,)
                state.aliases[local_name] = frozenset({_ExternalSymbol(parts)})
            return [], [], False

        if isinstance(statement, ast.ImportFrom):
            if statement.level == 0 and statement.module is not None:
                module_parts = tuple(statement.module.split("."))
                for alias in statement.names:
                    if alias.name == "*":
                        continue
                    local_name = alias.asname or alias.name
                    state.aliases[local_name] = frozenset(
                        {_ExternalSymbol((*module_parts, alias.name))}
                    )
            return [], [], False

        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qualified = f"{scope}.{statement.name}" if scope else statement.name
            state.aliases[statement.name] = frozenset({_UserFunctionSymbol(qualified)})
            return [], [], False

        if isinstance(statement, ast.ClassDef):
            qualified = f"{scope}.{statement.name}" if scope else statement.name
            state.aliases[statement.name] = frozenset({_UserClassSymbol(qualified)})
            return [], [], False

        if isinstance(statement, ast.Assign):
            value, findings = self._evaluate_expression(
                statement.value,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            rhs_symbols = self._resolve_call_symbols(statement.value, state, scope, analysis)
            for target in statement.targets:
                self._assign_ast_target(
                    state,
                    target,
                    value,
                    statement.lineno,
                    rhs_symbols=rhs_symbols,
                )
            return [], findings, False

        if isinstance(statement, ast.AnnAssign) and statement.value is not None:
            value, findings = self._evaluate_expression(
                statement.value,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            rhs_symbols = self._resolve_call_symbols(statement.value, state, scope, analysis)
            self._assign_ast_target(
                state,
                statement.target,
                value,
                statement.lineno,
                rhs_symbols=rhs_symbols,
            )
            return [], findings, False

        if isinstance(statement, ast.Expr):
            _, findings = self._evaluate_expression(
                statement.value,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            return [], findings, False

        if isinstance(statement, ast.Return):
            if statement.value is None:
                return [], [], True
            returned, findings = self._evaluate_expression(
                statement.value,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            return [returned], findings, True

        if isinstance(statement, ast.Raise):
            raise_findings: list[SemanticViolation] = []
            for expr in (statement.exc, statement.cause):
                if expr is not None:
                    _, expr_findings = self._evaluate_expression(
                        expr,
                        state,
                        scope,
                        analysis,
                        call_stack,
                        reported_flows,
                    )
                    raise_findings.extend(expr_findings)
            return [], raise_findings, True

        if isinstance(statement, ast.If):
            return self._analyze_if_statement(
                statement,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )

        if isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
            return self._analyze_loop_statement(
                statement,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )

        if isinstance(statement, (ast.With, ast.AsyncWith)):
            return self._analyze_with_statement(
                statement,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )

        if isinstance(statement, (ast.Try, ast.TryStar)):
            return self._analyze_try_statement(
                statement,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )

        return [], [], False

    def _assign_ast_target(
        self,
        state: _ScopeState,
        target: ast.AST,
        value: _ExprValue,
        lineno: int,
        *,
        rhs_symbols: frozenset[_CallableSymbol] = frozenset(),
    ) -> None:
        target_parts = self._dotted_name_parts(target)
        if target_parts is not None:
            target_path = ".".join(target_parts)
            source = self._taint_sources_by_assignment.get((lineno, target_path))
            state.assign_path(target_path, value, source_override=source)
            if isinstance(target, ast.Name):
                state.aliases[target.id] = rhs_symbols
            return

        if isinstance(target, (ast.Tuple, ast.List)):
            for target_name in self._extract_names(target):
                state.assign_path(target_name, _ExprValue(direct=value.direct))
                state.aliases[target_name] = frozenset()

    def _analyze_if_statement(
        self,
        statement: ast.If,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[list[_ExprValue], list[SemanticViolation], bool]:
        _, test_findings = self._evaluate_expression(
            statement.test,
            state,
            scope,
            analysis,
            call_stack,
            reported_flows,
        )
        body_state = state.copy()
        body_returns, body_findings, body_terminated = self._analyze_statements(
            statement.body,
            body_state,
            scope,
            analysis,
            call_stack,
            reported_flows,
        )
        else_state = state.copy()
        else_returns, else_findings, else_terminated = self._analyze_statements(
            statement.orelse,
            else_state,
            scope,
            analysis,
            call_stack,
            reported_flows,
        )
        returns = [*body_returns, *else_returns]
        violations = [*test_findings, *body_findings, *else_findings]

        if body_terminated and else_terminated:
            return returns, violations, True
        if body_terminated:
            state.replace_with(else_state)
        elif else_terminated:
            state.replace_with(body_state)
        else:
            state.replace_with(_ScopeState.merge_all([body_state, else_state]))
        return returns, violations, False

    def _analyze_loop_statement(
        self,
        statement: ast.For | ast.AsyncFor | ast.While,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[list[_ExprValue], list[SemanticViolation], bool]:
        """Conservatively analyze a for/while loop over zero or up to three bounded passes."""
        violations: list[SemanticViolation] = []
        iter_value = _ExprValue()
        if isinstance(statement, (ast.For, ast.AsyncFor)):
            iter_value, iter_findings = self._evaluate_expression(
                statement.iter,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            violations.extend(iter_findings)

        pre_loop = state.copy()
        loop_state = state.copy()
        returns: list[_ExprValue] = []
        exit_states: list[_ScopeState] = [pre_loop]

        for _ in range(3):
            iteration_state = loop_state.copy()
            if isinstance(statement, (ast.For, ast.AsyncFor)):
                self._assign_ast_target(
                    iteration_state,
                    statement.target,
                    iter_value,
                    statement.lineno,
                )
            else:
                _, test_findings = self._evaluate_expression(
                    statement.test,
                    iteration_state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                violations.extend(test_findings)

            body_returns, body_findings, body_terminated = self._analyze_statements(
                statement.body,
                iteration_state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            returns.extend(body_returns)
            violations.extend(body_findings)
            if not body_terminated:
                exit_states.append(iteration_state)
            merged_loop = _ScopeState.merge_all([pre_loop, *exit_states])
            if merged_loop == loop_state:
                break
            loop_state = merged_loop

        if statement.orelse:
            else_state = loop_state.copy()
            else_returns, else_findings, else_terminated = self._analyze_statements(
                statement.orelse,
                else_state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            returns.extend(else_returns)
            violations.extend(else_findings)
            if not else_terminated:
                loop_state = _ScopeState.merge_all([loop_state, else_state])

        state.replace_with(loop_state)
        return returns, violations, False

    def _analyze_with_statement(
        self,
        statement: ast.With | ast.AsyncWith,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[list[_ExprValue], list[SemanticViolation], bool]:
        violations: list[SemanticViolation] = []
        for item in statement.items:
            ctx_value, ctx_findings = self._evaluate_expression(
                item.context_expr,
                state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            violations.extend(ctx_findings)
            if item.optional_vars is not None:
                self._assign_ast_target(state, item.optional_vars, ctx_value, statement.lineno)

        body_returns, body_findings, body_terminated = self._analyze_statements(
            statement.body,
            state,
            scope,
            analysis,
            call_stack,
            reported_flows,
        )
        violations.extend(body_findings)
        return body_returns, violations, body_terminated

    def _analyze_try_statement(
        self,
        statement: ast.Try | ast.TryStar,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> tuple[list[_ExprValue], list[SemanticViolation], bool]:
        try_state = state.copy()
        except_snapshots: list[_ScopeState] = [state.copy()]
        returns: list[_ExprValue] = []
        violations: list[SemanticViolation] = []
        try_terminated = False

        for body_stmt in statement.body:
            step_returns, step_findings, step_terminated = self._analyze_statements(
                [body_stmt],
                try_state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            returns.extend(step_returns)
            violations.extend(step_findings)
            except_snapshots.append(try_state.copy())
            if step_terminated:
                try_terminated = True
                break

        except_entry_state = _ScopeState.merge_all(except_snapshots)
        surviving_states: list[_ScopeState] = []
        terminated_states: list[_ScopeState] = [try_state]

        if not try_terminated:
            if statement.orelse:
                else_returns, else_findings, else_terminated = self._analyze_statements(
                    statement.orelse,
                    try_state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                returns.extend(else_returns)
                violations.extend(else_findings)
                if not else_terminated:
                    surviving_states.append(try_state)
                else:
                    terminated_states.append(try_state)
            else:
                surviving_states.append(try_state)

        for handler in statement.handlers:
            handler_state = except_entry_state.copy()
            if handler.name is not None:
                handler_state.clear_path(handler.name)
            h_returns, h_findings, h_terminated = self._analyze_statements(
                handler.body,
                handler_state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            returns.extend(h_returns)
            violations.extend(h_findings)
            if not h_terminated:
                surviving_states.append(handler_state)
            else:
                terminated_states.append(handler_state)

        all_terminated = not surviving_states
        if statement.finalbody:
            finally_state = _ScopeState.merge_all(
                surviving_states if surviving_states else terminated_states
            )
            f_returns, f_findings, f_terminated = self._analyze_statements(
                statement.finalbody,
                finally_state,
                scope,
                analysis,
                call_stack,
                reported_flows,
            )
            returns.extend(f_returns)
            violations.extend(f_findings)
            if not all_terminated and not f_terminated:
                state.replace_with(finally_state)
            return returns, violations, all_terminated or f_terminated

        if not all_terminated:
            state.replace_with(_ScopeState.merge_all(surviving_states))
        return returns, violations, all_terminated

    @classmethod
    def _merge_expr_values(cls, values: Sequence[_ExprValue]) -> _ExprValue:
        if not values:
            return _ExprValue()
        direct = cls._unique_taints([record for value in values for record in value.direct])
        attr_keys = {key for value in values for key in value.attrs}
        attrs: dict[str, list[TaintRecord]] = {}
        for key in attr_keys:
            merged = cls._unique_taints(
                [record for value in values for record in value.attrs.get(key, [])]
            )
            if merged:
                attrs[key] = merged
        class_names = {value.class_name for value in values if value.class_name is not None}
        class_name = next(iter(class_names)) if len(class_names) == 1 else None
        attr_class_keys = {key for value in values for key in value.attr_classes}
        attr_classes: dict[str, str] = {}
        for key in attr_class_keys:
            candidates = {value.attr_classes[key] for value in values if key in value.attr_classes}
            if len(candidates) == 1:
                attr_classes[key] = next(iter(candidates))
        return _ExprValue(
            direct=direct,
            attrs=attrs,
            class_name=class_name,
            attr_classes=attr_classes,
        )

    @staticmethod
    def _unique_taints(taints: list[TaintRecord]) -> list[TaintRecord]:
        unique: dict[
            tuple[int, str, str, frozenset[DataSinkType]],
            TaintRecord,
        ] = {}
        for taint in taints:
            unique.setdefault(
                (
                    taint.source.line,
                    taint.source.name,
                    taint.variable,
                    taint.sanitized_for,
                ),
                taint,
            )
        return list(unique.values())

    @staticmethod
    def _propagate_taints(
        taints: list[TaintRecord],
        target: str,
    ) -> list[TaintRecord]:
        return [
            TaintRecord(
                variable=target,
                source=taint.source,
                taint_path=[*taint.taint_path, f"→ {target}"],
                sanitized_for=taint.sanitized_for,
            )
            for taint in taints
        ]

    def _violations_for_sink(
        self,
        sink: DataSink,
        taints: list[TaintRecord],
        reported_flows: set[tuple[int, int, int, str, DataSinkType]],
    ) -> list[SemanticViolation]:
        violations: list[SemanticViolation] = []
        for taint in taints:
            if sink.sink_type in taint.sanitized_for:
                continue
            flow_key = (
                sink.line,
                sink.col,
                taint.source.line,
                taint.source.name,
                sink.sink_type,
            )
            if flow_key in reported_flows:
                continue
            reported_flows.add(flow_key)
            tainted_data = TaintedData(
                source_type=taint.source.source_type,
                source_name=taint.source.name,
                source_line=taint.source.line,
                variable=taint.variable,
                taint_path=tuple(taint.taint_path),
                severity=self._calculate_severity(taint.source, sink),
                data_type=self._determine_data_type(taint.source),
            )
            violations.append(
                SemanticViolation(
                    severity=tainted_data.severity,
                    category="SEMANTIC_TAINT",
                    title="Tainted Data Flow Detected",
                    description=(
                        f"Sensitive data from {taint.source.source_type.value.lower()} "
                        f"flows to {sink.sink_type.value.lower()} sink"
                    ),
                    file=self._current_file,
                    line=sink.line,
                    code_snippet=sink.context[:80],
                    recommendation=self._get_recommendation(taint.source, sink),
                    cwe_reference="CWE-200",
                    agent_source=self._context.agent_source if self._context else None,
                    taint_flow=(tainted_data,),
                    sink_type=sink.sink_type,
                    sink_line=sink.line,
                    semantic_type=SemanticType.TAINTED_DATA_FLOW,
                )
            )
        return violations

    @staticmethod
    def _iter_scope_nodes(nodes: Sequence[ast.AST]) -> Iterator[ast.AST]:
        """Walk nodes without entering nested function, class, or lambda scopes."""
        pending = list(reversed(nodes))
        while pending:
            node = pending.pop()
            yield node
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            pending.extend(reversed(list(ast.iter_child_nodes(node))))

    def _get_call_name(self, node: ast.Call) -> str:
        """Get the name of a function being called."""
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                return f"{node.func.value.id}.{node.func.attr}"
            return node.func.attr
        return ""

    def _get_attribute_key(self, node: ast.Attribute) -> tuple[str, str]:
        """Get (module, attr) tuple for an attribute access."""
        if isinstance(node.value, ast.Name):
            return (node.value.id, node.attr)
        return ("", node.attr)

    def _extract_names(self, node: ast.AST) -> list[str]:
        """Extract all Name identifiers from an AST node."""
        names = []
        for child in ast.walk(node):
            if isinstance(child, ast.Name):
                names.append(child.id)
        return names

    def _determine_sensitivity(self, var_name: str) -> Severity:
        """Determine sensitivity level based on variable name."""
        var_lower = var_name.lower()
        high_sensitivity = ("password", "secret", "key", "token", "api", "credential")
        medium_sensitivity = ("config", "database", "db", "host", "user")

        if any(pattern in var_lower for pattern in high_sensitivity):
            return Severity.HIGH
        if any(pattern in var_lower for pattern in medium_sensitivity):
            return Severity.MEDIUM
        return Severity.LOW

    def _calculate_severity(self, source: DataSource, sink: DataSink) -> Severity:
        """Calculate severity based on source sensitivity and sink type."""
        if source.sensitivity == Severity.CRITICAL:
            return Severity.CRITICAL
        if source.sensitivity == Severity.HIGH:
            if sink.sink_type in (DataSinkType.CONSOLE, DataSinkType.EXTERNAL_API):
                return Severity.CRITICAL
            return Severity.HIGH
        if source.sensitivity == Severity.MEDIUM:
            return Severity.MEDIUM
        return Severity.LOW

    def _determine_data_type(self, source: DataSource) -> str:
        """Determine data type from source."""
        if source.source_type in (DataSourceType.ENVIRONMENT, DataSourceType.HARDCODED):
            return "SECRET"
        if source.source_type == DataSourceType.DATABASE:
            return "PERSONAL_DATA"
        if source.source_type == DataSourceType.USER_INPUT:
            return "USER_INPUT"
        return "CONFIG"

    def _get_recommendation(self, source: DataSource, sink: DataSink) -> str:
        """Get a recommendation for fixing the tainted flow."""
        if sink.sink_type == DataSinkType.CONSOLE:
            return "Remove sensitive data from print() statements or mask the value"
        if sink.sink_type == DataSinkType.SUBPROCESS:
            return "Validate and sanitize data before passing to subprocess"
        if sink.sink_type == DataSinkType.EXTERNAL_API:
            return "Use secure headers/auth instead of embedding secrets in requests"
        if sink.sink_type == DataSinkType.LOG_FILE:
            return "Mask or redact sensitive data in log messages"
        return "Sanitize or remove sensitive data from this flow"
