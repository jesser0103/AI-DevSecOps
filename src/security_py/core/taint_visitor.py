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
        # Check for hardcoded secrets
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            value = node.value.value
            for target in node.targets:
                if isinstance(target, ast.Name):
                    var_name = target.id.lower()
                    # Check if variable name suggests a secret and value looks like a secret
                    if (
                        any(pattern in var_name for pattern in self.SECRET_PATTERNS)
                        and len(value) >= 10
                        and value.isalnum()
                    ):
                        source = DataSource(
                            source_type=DataSourceType.HARDCODED,
                            name=target.id,
                            line=node.lineno,
                            col=node.col_offset,
                            sensitivity=Severity.CRITICAL,
                        )
                        self._sources[target.id] = source
                        taint = TaintRecord(
                            variable=target.id,
                            source=source,
                            taint_path=[target.id],
                        )
                        self._tainted[target.id] = taint
                        self._taint_sources_by_assignment[(node.lineno, target.id)] = taint

        self.generic_visit(node)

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
        """Find tainted data flows from sources to sinks."""
        violations: list[SemanticViolation] = []
        function_violations = self._find_function_argument_flows(tree)
        function_sink_lines = self._function_sink_lines(tree)
        module_lines = (
            {
                line
                for node in self._iter_scope_nodes(tree.body)
                if isinstance((line := getattr(node, "lineno", None)), int)
            }
            if isinstance(tree, ast.Module)
            else set()
        )

        for sink in self._sinks:
            if sink.line in function_sink_lines:
                continue
            for arg in sink.args:
                # Check if any tainted variable appears in the sink argument
                for var_name, taint in self._tainted.items():
                    if var_name in arg:
                        tainted_data = TaintedData(
                            source_type=taint.source.source_type,
                            source_name=taint.source.name,
                            source_line=taint.source.line,
                            variable=var_name,
                            taint_path=tuple(taint.taint_path),
                            severity=self._calculate_severity(taint.source, sink),
                            data_type=self._determine_data_type(taint.source),
                        )

                        violation = SemanticViolation(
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
                        violations.append(violation)

        # Also check for direct source usage in sinks
        for sink in self._sinks:
            if sink.line in function_sink_lines:
                continue
            for source in self._sources.values():
                if source.line in module_lines and source.name in sink.context:
                    tainted_data = TaintedData(
                        source_type=source.source_type,
                        source_name=source.name,
                        source_line=source.line,
                        variable=source.name,
                        taint_path=(source.name, "→ direct_sink"),
                        severity=self._calculate_severity(source, sink),
                        data_type=self._determine_data_type(source),
                    )

                    violation = SemanticViolation(
                        severity=tainted_data.severity,
                        category="SEMANTIC_TAINT",
                        title="Direct Sensitive Data Exposure",
                        description=(
                            f"Sensitive data from {source.source_type.value.lower()} "
                            f"directly flows to {sink.sink_type.value.lower()}"
                        ),
                        file=self._current_file,
                        line=sink.line,
                        code_snippet=sink.context[:80],
                        recommendation=self._get_recommendation(source, sink),
                        cwe_reference="CWE-200",
                        agent_source=self._context.agent_source if self._context else None,
                        taint_flow=(tainted_data,),
                        sink_type=sink.sink_type,
                        sink_line=sink.line,
                        semantic_type=SemanticType.DATA_EXPOSURE,
                    )
                    violations.append(violation)

        violations.extend(function_violations)
        return violations

    def _function_sink_lines(self, tree: ast.AST) -> set[int]:
        """Find sink call lines inside function bodies."""
        if not isinstance(tree, ast.Module):
            return set()

        function_bodies = self._function_bodies(tree)
        sink_lines: set[int] = set()
        for body in function_bodies.values():
            for node in self._iter_scope_nodes(body):
                if isinstance(node, ast.Call) and self._sink_from_call(node):
                    sink_lines.add(node.lineno)
        return sink_lines

    def _find_function_argument_flows(self, tree: ast.AST) -> list[SemanticViolation]:
        """Track taint through function arguments, returns, nested calls, and aliases."""
        if not isinstance(tree, ast.Module):
            return []

        functions = self._function_definitions(tree)
        if not functions:
            return []
        aliases = self._function_aliases(tree, functions)
        module_taint: dict[str, list[TaintRecord]] = {}
        return_derived_names: set[str] = set()
        violations: list[SemanticViolation] = []
        reported_flows: set[tuple[int, int, str, DataSinkType]] = set()

        for statement in tree.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if isinstance(statement, ast.Assign):
                taints, findings = self._evaluate_expression(
                    statement.value,
                    module_taint,
                    "",
                    functions,
                    aliases,
                    (),
                    reported_flows,
                )
                violations.extend(findings)
                is_function_call = self._resolves_to_function(
                    statement.value, "", functions, aliases
                )
                references_returned_value = bool(
                    set(self._extract_names(statement.value)) & return_derived_names
                )
                for target in statement.targets:
                    if not isinstance(target, ast.Name):
                        continue
                    source = self._taint_sources_by_assignment.get((statement.lineno, target.id))
                    assigned_taints = [source] if source is not None else taints
                    module_taint[target.id] = self._propagate_taints(
                        assigned_taints,
                        target.id,
                    )
                    if assigned_taints and (is_function_call or references_returned_value):
                        return_derived_names.add(target.id)
                    else:
                        return_derived_names.discard(target.id)
                continue

            if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
                call = statement.value
                sink = self._sink_from_call(call)
                if sink is not None:
                    sink_names = {
                        name
                        for argument in (*call.args, *(kw.value for kw in call.keywords))
                        for name in self._extract_names(argument)
                    }
                    if sink_names & return_derived_names:
                        _, findings = self._evaluate_expression(
                            call,
                            module_taint,
                            "",
                            functions,
                            aliases,
                            (),
                            reported_flows,
                        )
                        violations.extend(findings)
                else:
                    _, findings = self._evaluate_expression(
                        call,
                        module_taint,
                        "",
                        functions,
                        aliases,
                        (),
                        reported_flows,
                    )
                    violations.extend(findings)

        return violations

    def _function_definitions(
        self,
        tree: ast.Module,
    ) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
        """Collect function definitions using their lexical names."""
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}

        def collect(scope: str, statements: Sequence[ast.stmt]) -> None:
            for statement in statements:
                if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                qualified_name = f"{scope}.{statement.name}" if scope else statement.name
                functions[qualified_name] = statement
                collect(qualified_name, statement.body)

        collect("", tree.body)
        return functions

    def _function_bodies(self, tree: ast.Module) -> dict[str, Sequence[ast.stmt]]:
        """Return each function body keyed by its lexical name."""
        functions = self._function_definitions(tree)
        return {name: function.body for name, function in functions.items()}

    def _function_aliases(
        self,
        tree: ast.Module,
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    ) -> dict[str, dict[str, str]]:
        """Resolve local assignments that alias known function definitions."""
        scopes: dict[str, Sequence[ast.stmt]] = {"": tree.body}
        scopes.update(self._function_bodies(tree))
        aliases: dict[str, dict[str, str]] = {scope: {} for scope in scopes}
        pending: dict[str, list[tuple[str, str | None]]] = {}

        for scope, statements in scopes.items():
            latest_assignments: dict[str, str | None] = {}
            for node in self._iter_scope_nodes(statements):
                if not isinstance(node, ast.Assign):
                    continue
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        latest_assignments[target.id] = (
                            node.value.id if isinstance(node.value, ast.Name) else None
                        )
            pending[scope] = list(latest_assignments.items())

        for _ in range(len(pending) + 1):
            changed = False
            for scope, pending_assignments in pending.items():
                for alias, original_name in pending_assignments:
                    if original_name is None:
                        if alias in aliases[scope]:
                            del aliases[scope][alias]
                            changed = True
                        continue
                    resolved = self._resolve_function_name(
                        original_name,
                        scope,
                        functions,
                        aliases,
                    )
                    if resolved is not None and aliases[scope].get(alias) != resolved:
                        aliases[scope][alias] = resolved
                        changed = True
                    elif resolved is None and alias in aliases[scope]:
                        del aliases[scope][alias]
                        changed = True
            if not changed:
                break

        return aliases

    @staticmethod
    def _resolve_function_name(
        name: str,
        scope: str,
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        aliases: dict[str, dict[str, str]],
    ) -> str | None:
        """Resolve a direct or aliased function name in its lexical scope."""
        parts = scope.split(".") if scope else []
        while True:
            current_scope = ".".join(parts)
            scoped_alias = aliases.get(current_scope, {}).get(name)
            if scoped_alias is not None:
                return scoped_alias
            candidate = f"{current_scope}.{name}" if current_scope else name
            if candidate in functions:
                return candidate
            if not parts:
                return None
            parts.pop()

    def _resolves_to_function(
        self,
        expression: ast.AST,
        scope: str,
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        aliases: dict[str, dict[str, str]],
    ) -> bool:
        return (
            isinstance(expression, ast.Call)
            and isinstance(expression.func, ast.Name)
            and self._resolve_function_name(
                expression.func.id,
                scope,
                functions,
                aliases,
            )
            is not None
        )

    def _evaluate_expression(
        self,
        expression: ast.AST,
        environment: dict[str, list[TaintRecord]],
        scope: str,
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        aliases: dict[str, dict[str, str]],
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, str, DataSinkType]],
    ) -> tuple[list[TaintRecord], list[SemanticViolation]]:
        if isinstance(expression, ast.Call):
            sink = self._sink_from_call(expression)
            if sink is not None:
                records: list[TaintRecord] = []
                findings: list[SemanticViolation] = []
                for argument in (*expression.args, *(kw.value for kw in expression.keywords)):
                    argument_taints, argument_findings = self._evaluate_expression(
                        argument,
                        environment,
                        scope,
                        functions,
                        aliases,
                        call_stack,
                        reported_flows,
                    )
                    records.extend(argument_taints)
                    findings.extend(argument_findings)
                findings.extend(self._violations_for_sink(sink, records, reported_flows))
                return [], findings

            if isinstance(expression.func, ast.Name):
                function_name = self._resolve_function_name(
                    expression.func.id,
                    scope,
                    functions,
                    aliases,
                )
                if function_name is not None:
                    function = functions[function_name]
                    positional_parameters = (*function.args.posonlyargs, *function.args.args)
                    parameter_taints: dict[str, list[TaintRecord]] = {}
                    findings = []
                    for index, argument in enumerate(expression.args):
                        if index >= len(positional_parameters) or isinstance(argument, ast.Starred):
                            continue
                        taints, argument_findings = self._evaluate_expression(
                            argument,
                            environment,
                            scope,
                            functions,
                            aliases,
                            call_stack,
                            reported_flows,
                        )
                        parameter_taints[positional_parameters[index].arg] = taints
                        findings.extend(argument_findings)
                    for keyword in expression.keywords:
                        if keyword.arg is None:
                            continue
                        taints, argument_findings = self._evaluate_expression(
                            keyword.value,
                            environment,
                            scope,
                            functions,
                            aliases,
                            call_stack,
                            reported_flows,
                        )
                        parameter_taints[keyword.arg] = taints
                        findings.extend(argument_findings)
                    returned, call_findings = self._analyze_function_call(
                        function_name,
                        parameter_taints,
                        environment,
                        functions,
                        aliases,
                        (*call_stack, function_name),
                        reported_flows,
                    )
                    return returned, [*findings, *call_findings]

        records = self._taints_for_expression(expression, environment)
        findings = []
        for node in ast.walk(expression):
            if node is expression or not isinstance(node, ast.Call):
                continue
            nested_taints, nested_findings = self._evaluate_expression(
                node,
                environment,
                scope,
                functions,
                aliases,
                call_stack,
                reported_flows,
            )
            records.extend(nested_taints)
            findings.extend(nested_findings)
        return self._unique_taints(records), findings

    def _analyze_function_call(
        self,
        function_name: str,
        parameter_taints: dict[str, list[TaintRecord]],
        caller_environment: dict[str, list[TaintRecord]],
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        aliases: dict[str, dict[str, str]],
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, str, DataSinkType]],
    ) -> tuple[list[TaintRecord], list[SemanticViolation]]:
        if function_name in call_stack[:-1]:
            return [], []

        function = functions[function_name]
        environment = dict(caller_environment)
        for name in self._function_local_names(function):
            environment[name] = []
        parameters = (
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        )
        for parameter in parameters:
            environment.pop(parameter.arg, None)
            taints = parameter_taints.get(parameter.arg, [])
            if taints:
                environment[parameter.arg] = self._propagate_taints(taints, parameter.arg)
            else:
                environment[parameter.arg] = []

        return self._analyze_statements(
            function.body,
            environment,
            function_name,
            functions,
            aliases,
            call_stack,
            reported_flows,
        )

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
                local_names.update(alias.asname or alias.name for alias in node.names)
            elif isinstance(node, ast.ExceptHandler) and node.name is not None:
                local_names.add(node.name)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                local_names.add(node.id)
            pending.extend(reversed(list(ast.iter_child_nodes(node))))

        return local_names - global_names - nonlocal_names

    def _analyze_statements(
        self,
        statements: Sequence[ast.stmt],
        environment: dict[str, list[TaintRecord]],
        scope: str,
        functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
        aliases: dict[str, dict[str, str]],
        call_stack: tuple[str, ...],
        reported_flows: set[tuple[int, int, str, DataSinkType]],
    ) -> tuple[list[TaintRecord], list[SemanticViolation]]:
        returns: list[TaintRecord] = []
        violations: list[SemanticViolation] = []

        for statement in statements:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if isinstance(statement, ast.Assign):
                taints, findings = self._evaluate_expression(
                    statement.value,
                    environment,
                    scope,
                    functions,
                    aliases,
                    call_stack,
                    reported_flows,
                )
                violations.extend(findings)
                for target in statement.targets:
                    if not isinstance(target, ast.Name):
                        continue
                    source = self._taint_sources_by_assignment.get((statement.lineno, target.id))
                    assigned = [source] if source is not None else taints
                    environment[target.id] = self._propagate_taints(assigned, target.id)
            elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
                taints, findings = self._evaluate_expression(
                    statement.value,
                    environment,
                    scope,
                    functions,
                    aliases,
                    call_stack,
                    reported_flows,
                )
                violations.extend(findings)
                if isinstance(statement.target, ast.Name):
                    source = self._taint_sources_by_assignment.get(
                        (statement.lineno, statement.target.id)
                    )
                    assigned = [source] if source is not None else taints
                    environment[statement.target.id] = self._propagate_taints(
                        assigned,
                        statement.target.id,
                    )
            elif isinstance(statement, ast.Expr):
                _, findings = self._evaluate_expression(
                    statement.value,
                    environment,
                    scope,
                    functions,
                    aliases,
                    call_stack,
                    reported_flows,
                )
                violations.extend(findings)
            elif isinstance(statement, ast.Return):
                if statement.value is not None:
                    returned, findings = self._evaluate_expression(
                        statement.value,
                        environment,
                        scope,
                        functions,
                        aliases,
                        call_stack,
                        reported_flows,
                    )
                    returns.extend(returned)
                    violations.extend(findings)
                return self._unique_taints(returns), violations
            elif isinstance(statement, ast.If):
                _, test_findings = self._evaluate_expression(
                    statement.test,
                    environment,
                    scope,
                    functions,
                    aliases,
                    call_stack,
                    reported_flows,
                )
                violations.extend(test_findings)
                body_environment = dict(environment)
                body_returns, body_findings = self._analyze_statements(
                    statement.body,
                    body_environment,
                    scope,
                    functions,
                    aliases,
                    call_stack,
                    reported_flows,
                )
                else_environment = dict(environment)
                else_returns, else_findings = self._analyze_statements(
                    statement.orelse,
                    else_environment,
                    scope,
                    functions,
                    aliases,
                    call_stack,
                    reported_flows,
                )
                returns.extend(body_returns)
                returns.extend(else_returns)
                violations.extend(body_findings)
                violations.extend(else_findings)
                for name in body_environment.keys() | else_environment.keys():
                    environment[name] = self._unique_taints(
                        [
                            *body_environment.get(name, []),
                            *else_environment.get(name, []),
                        ]
                    )

        return self._unique_taints(returns), violations

    def _taints_for_expression(
        self,
        expression: ast.AST,
        environment: dict[str, list[TaintRecord]],
    ) -> list[TaintRecord]:
        return self._unique_taints(
            [
                taint
                for name in self._extract_names(expression)
                for taint in environment.get(name, [])
            ]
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

    def _sink_from_call(self, node: ast.Call) -> DataSink | None:
        """Build a sink record for a recognized call within a function scope."""
        sink_type: DataSinkType | None = None
        function_name = self._get_call_name(node)
        if function_name in self.SINK_FUNCTIONS:
            sink_type = self.SINK_FUNCTIONS[function_name]
        elif isinstance(node.func, ast.Attribute):
            sink_type = self.SINK_ATTRIBUTES.get(self._get_attribute_key(node.func))

        if sink_type is None:
            return None

        return DataSink(
            sink_type=sink_type,
            line=node.lineno,
            col=node.col_offset,
            context=ast.unparse(node)[:100],
            args=tuple(ast.unparse(argument) for argument in node.args),
        )

    @staticmethod
    def _iter_scope_nodes(nodes: Sequence[ast.AST]) -> Iterator[ast.AST]:
        """Walk nodes without entering nested function or lambda scopes."""
        pending = list(reversed(nodes))
        while pending:
            node = pending.pop()
            yield node
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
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
