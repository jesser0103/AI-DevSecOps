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
    "TaintRecord",
    "TaintVisitor",
    "TaintedData",
]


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
_ScopeEvent = tuple[str, str, _CallableSymbol] | tuple[str, str, tuple[str, ...] | None]


@dataclass(frozen=True)
class _AnalysisContext:
    """Static module-wide symbol, definition, and scope tables."""

    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]
    classes: dict[str, ast.ClassDef]
    bindings: dict[str, dict[str, _CallableSymbol | None]]
    local_names: dict[str, set[str]]
    rebound_names: dict[str, set[str]]


@dataclass
class _ExprValue:
    """Direct, attribute-level, and instance-class results of an expression."""

    direct: list[TaintRecord] = field(default_factory=list)
    attrs: dict[str, list[TaintRecord]] = field(default_factory=dict)
    class_name: str | None = None
    attr_classes: dict[str, str] = field(default_factory=dict)


@dataclass
class _ScopeState:
    """Mutable taint and class-instance state within an execution scope."""

    taints: dict[str, list[TaintRecord]] = field(default_factory=dict)
    classes: dict[str, str] = field(default_factory=dict)

    def copy(self) -> "_ScopeState":
        return _ScopeState(
            taints={key: list(records) for key, records in self.taints.items()},
            classes=dict(self.classes),
        )

    def clear_path(self, path: str) -> None:
        prefix = f"{path}."
        for key in [k for k in self.taints if k == path or k.startswith(prefix)]:
            del self.taints[key]
        for key in [k for k in self.classes if k == path or k.startswith(prefix)]:
            del self.classes[key]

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
                )
                for record in sub_taints
            ]
        for sub_attr, sub_cls in updated.attr_classes.items():
            self.classes[f"{path}.{sub_attr}"] = sub_cls

    def merge_branches(self, body_state: "_ScopeState", else_state: "_ScopeState") -> None:
        for key in self.taints.keys() | body_state.taints.keys() | else_state.taints.keys():
            merged = TaintVisitor._unique_taints(
                [
                    *body_state.taints.get(key, []),
                    *else_state.taints.get(key, []),
                ]
            )
            if merged:
                self.taints[key] = merged
            else:
                self.taints.pop(key, None)

        merged_classes: dict[str, str] = {}
        for key in body_state.classes.keys() | else_state.classes.keys():
            body_cls = body_state.classes.get(key)
            else_cls = else_state.classes.get(key)
            if body_cls is not None and else_cls in (None, body_cls):
                merged_classes[key] = body_cls
            elif else_cls is not None and body_cls is None:
                merged_classes[key] = else_cls
        self.classes = merged_classes


class TaintVisitor(ast.NodeVisitor):
    """
    AST visitor that performs taint analysis on Python source code.

    Tracks data flow from sensitive sources (input, os.environ, hardcoded secrets)
    to dangerous sinks (print, subprocess, external APIs).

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
        bindings = self._symbol_bindings(tree, functions, classes, local_names)
        analysis = _AnalysisContext(
            functions=functions,
            classes=classes,
            bindings=bindings,
            local_names=local_names,
            rebound_names=rebound_names,
        )
        reported_flows: set[tuple[int, int, str, DataSinkType]] = set()
        _, violations = self._analyze_statements(
            tree.body,
            _ScopeState(),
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

    def _symbol_bindings(
        self,
        tree: ast.Module,
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        classes: dict[str, ast.ClassDef],
        local_names: dict[str, set[str]],
    ) -> dict[str, dict[str, _CallableSymbol | None]]:
        """Resolve imported modules, callables, functions, classes, and aliases per scope."""
        scopes: dict[str, Sequence[ast.stmt]] = {"": tree.body}
        scopes.update({name: function.body for name, function in functions.items()})
        events_by_scope = {
            scope: self._collect_scope_events(scope, statements)
            for scope, statements in scopes.items()
        }

        bindings: dict[str, dict[str, _CallableSymbol | None]] = {scope: {} for scope in scopes}
        for _ in range(len(scopes) + 2):
            changed = False
            for scope, events in events_by_scope.items():
                current: dict[str, _CallableSymbol | None] = {}
                for kind, name, payload in events:
                    if kind == "symbol":
                        assert isinstance(
                            payload,
                            (_ExternalSymbol, _UserFunctionSymbol, _UserClassSymbol),
                        )
                        current[name] = payload
                    else:
                        assert payload is None or isinstance(payload, tuple)
                        if payload is None:
                            current[name] = None
                        else:
                            current[name] = self._resolve_assignment_rhs(
                                payload,
                                scope,
                                current,
                                bindings,
                                functions,
                                classes,
                                local_names,
                            )
                if bindings[scope] != current:
                    bindings[scope] = current
                    changed = True
            if not changed:
                break

        return bindings

    def _collect_scope_events(
        self,
        scope: str,
        statements: Sequence[ast.stmt],
    ) -> list[_ScopeEvent]:
        """Collect ordered import, definition, and alias assignment events in a scope."""
        events: list[_ScopeEvent] = []
        for node in self._iter_scope_nodes(statements):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        local_name = alias.asname
                        parts = tuple(alias.name.split("."))
                    else:
                        local_name = alias.name.split(".")[0]
                        parts = (local_name,)
                    events.append(("symbol", local_name, _ExternalSymbol(parts)))
            elif isinstance(node, ast.ImportFrom):
                if node.level != 0 or node.module is None:
                    continue
                module_parts = tuple(node.module.split("."))
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local_name = alias.asname or alias.name
                    events.append(
                        ("symbol", local_name, _ExternalSymbol((*module_parts, alias.name)))
                    )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qualified = f"{scope}.{node.name}" if scope else node.name
                events.append(("symbol", node.name, _UserFunctionSymbol(qualified)))
            elif isinstance(node, ast.ClassDef):
                qualified = f"{scope}.{node.name}" if scope else node.name
                events.append(("symbol", node.name, _UserClassSymbol(qualified)))
            elif isinstance(node, ast.Assign):
                rhs_parts = self._dotted_name_parts(node.value)
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        events.append(("assign", target.id, rhs_parts))
            elif (
                isinstance(node, ast.AnnAssign)
                and node.value is not None
                and isinstance(node.target, ast.Name)
            ):
                rhs_parts = self._dotted_name_parts(node.value)
                events.append(("assign", node.target.id, rhs_parts))
        return events

    def _resolve_assignment_rhs(
        self,
        parts: tuple[str, ...],
        scope: str,
        current_scope_bindings: dict[str, _CallableSymbol | None],
        all_bindings: dict[str, dict[str, _CallableSymbol | None]],
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        classes: dict[str, ast.ClassDef],
        local_names: dict[str, set[str]],
    ) -> _CallableSymbol | None:
        """Resolve an alias RHS expression during scope binding computation."""
        base_name = parts[0]
        if base_name in current_scope_bindings:
            base = current_scope_bindings[base_name]
            return self._apply_member_parts(base, parts[1:])

        candidate = f"{scope}.{base_name}" if scope else base_name
        if len(parts) == 1:
            if candidate in functions:
                return _UserFunctionSymbol(candidate)
            if candidate in classes:
                return _UserClassSymbol(candidate)

        if base_name in local_names.get(scope, set()):
            return None

        parent_scope = self._enclosing_scope(scope, classes)
        if parent_scope is None:
            return self._fallback_external_symbol(parts)

        return self._resolve_symbol_in_scope(
            parts,
            parent_scope,
            all_bindings,
            functions,
            classes,
            local_names,
        )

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

    def _resolve_symbol_in_scope(
        self,
        parts: tuple[str, ...],
        scope: str,
        bindings: dict[str, dict[str, _CallableSymbol | None]],
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        classes: dict[str, ast.ClassDef],
        local_names: dict[str, set[str]],
    ) -> _CallableSymbol | None:
        """Resolve a symbol or dotted module attribute within its lexical scope."""
        base_name = parts[0]
        current_scope: str | None = scope
        while current_scope is not None:
            scope_map = bindings.get(current_scope, {})
            if base_name in scope_map:
                return self._apply_member_parts(scope_map[base_name], parts[1:])
            candidate = f"{current_scope}.{base_name}" if current_scope else base_name
            if len(parts) == 1:
                if candidate in functions:
                    return _UserFunctionSymbol(candidate)
                if candidate in classes:
                    return _UserClassSymbol(candidate)
            if base_name in local_names.get(current_scope, set()):
                return None
            current_scope = self._enclosing_scope(current_scope, classes)

        return self._fallback_external_symbol(parts)

    @staticmethod
    def _apply_member_parts(
        base: _CallableSymbol | None,
        member_parts: tuple[str, ...],
    ) -> _CallableSymbol | None:
        if base is None:
            return None
        if not member_parts:
            return base
        if isinstance(base, _ExternalSymbol):
            return _ExternalSymbol((*base.parts, *member_parts))
        return None

    def _fallback_external_symbol(self, parts: tuple[str, ...]) -> _ExternalSymbol | None:
        """Resolve unshadowed builtins and dotted external references."""
        if len(parts) == 1 and parts[0] in (
            self.SOURCE_FUNCTIONS.keys() | self.SINK_FUNCTIONS.keys()
        ):
            return _ExternalSymbol(("builtins", parts[0]))
        if len(parts) >= 2:
            return _ExternalSymbol(parts)
        return None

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
        reported_flows: set[tuple[int, int, str, DataSinkType]],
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
            env_source = self._source_from_subscript(expression, scope, analysis)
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
        reported_flows: set[tuple[int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:
        target = self._resolve_call_symbol(expression.func, scope, analysis)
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
        reported_flows: set[tuple[int, int, str, DataSinkType]],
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

    def _evaluate_comprehension(
        self,
        expression: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp,
        state: _ScopeState,
        scope: str,
        analysis: _AnalysisContext,
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, str, DataSinkType]],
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
        reported_flows: set[tuple[int, int, str, DataSinkType]],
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
        reported_flows: set[tuple[int, int, str, DataSinkType]],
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
        reported_flows: set[tuple[int, int, str, DataSinkType]],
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
        reported_flows: set[tuple[int, int, str, DataSinkType]],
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

    def _resolve_call_symbol(
        self,
        func_node: ast.AST,
        scope: str,
        analysis: _AnalysisContext,
    ) -> _CallableSymbol | None:
        parts = self._dotted_name_parts(func_node)
        if parts is None:
            return None
        return self._resolve_symbol_in_scope(
            parts,
            scope,
            analysis.bindings,
            analysis.functions,
            analysis.classes,
            analysis.local_names,
        )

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
        scope: str,
        analysis: _AnalysisContext,
    ) -> DataSource | None:
        """Build a source record for os.environ[...] or an alias of os.environ."""
        parts = self._dotted_name_parts(node.value)
        if parts is None:
            return None
        symbol = self._resolve_symbol_in_scope(
            parts,
            scope,
            analysis.bindings,
            analysis.functions,
            analysis.classes,
            analysis.local_names,
        )
        if isinstance(symbol, _ExternalSymbol) and symbol.parts == ("os", "environ"):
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
        reported_flows: set[tuple[int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation], _ScopeState]:
        if function_name in call_stack[:-1]:
            return _ExprValue(), [], caller_state.copy()

        function = analysis.functions[function_name]
        state = caller_state.copy()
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

        returned, violations = self._analyze_statements(
            function.body,
            state,
            function_name,
            analysis,
            call_stack,
            reported_flows,
        )
        return returned, violations, state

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
        reported_flows: set[tuple[int, int, str, DataSinkType]],
    ) -> tuple[_ExprValue, list[SemanticViolation]]:
        returned_values: list[_ExprValue] = []
        violations: list[SemanticViolation] = []

        for statement in statements:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(statement, ast.Assign):
                value, findings = self._evaluate_expression(
                    statement.value,
                    state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                violations.extend(findings)
                for target in statement.targets:
                    target_parts = self._dotted_name_parts(target)
                    if target_parts is None:
                        continue
                    target_path = ".".join(target_parts)
                    source = self._taint_sources_by_assignment.get((statement.lineno, target_path))
                    state.assign_path(target_path, value, source_override=source)
            elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
                value, findings = self._evaluate_expression(
                    statement.value,
                    state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                violations.extend(findings)
                target_parts = self._dotted_name_parts(statement.target)
                if target_parts is not None:
                    target_path = ".".join(target_parts)
                    source = self._taint_sources_by_assignment.get((statement.lineno, target_path))
                    state.assign_path(target_path, value, source_override=source)
            elif isinstance(statement, ast.Expr):
                _, findings = self._evaluate_expression(
                    statement.value,
                    state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                violations.extend(findings)
            elif isinstance(statement, ast.Return):
                if statement.value is not None:
                    returned, findings = self._evaluate_expression(
                        statement.value,
                        state,
                        scope,
                        analysis,
                        call_stack,
                        reported_flows,
                    )
                    returned_values.append(returned)
                    violations.extend(findings)
                return self._merge_expr_values(returned_values), violations
            elif isinstance(statement, ast.If):
                _, test_findings = self._evaluate_expression(
                    statement.test,
                    state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                violations.extend(test_findings)
                body_state = state.copy()
                body_returns, body_findings = self._analyze_statements(
                    statement.body,
                    body_state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                else_state = state.copy()
                else_returns, else_findings = self._analyze_statements(
                    statement.orelse,
                    else_state,
                    scope,
                    analysis,
                    call_stack,
                    reported_flows,
                )
                returned_values.extend([body_returns, else_returns])
                violations.extend(body_findings)
                violations.extend(else_findings)
                state.merge_branches(body_state, else_state)

        return self._merge_expr_values(returned_values), violations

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
        unique: dict[tuple[int, str, str], TaintRecord] = {}
        for taint in taints:
            unique.setdefault(
                (taint.source.line, taint.source.name, taint.variable),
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
            )
            for taint in taints
        ]

    def _violations_for_sink(
        self,
        sink: DataSink,
        taints: list[TaintRecord],
        reported_flows: set[tuple[int, int, str, DataSinkType]],
    ) -> list[SemanticViolation]:
        violations: list[SemanticViolation] = []
        for taint in taints:
            flow_key = (sink.line, taint.source.line, taint.variable, sink.sink_type)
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
