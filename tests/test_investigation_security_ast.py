"""
Security AST & Query Registry Verification Suite (`ADR-001`, `R-01`, `R-06`, `N-06`, `C-03`).

Enforces:
1. Positive import allowlist on EVERY non-adapter module in `src/investigation/`, on
   `src/investigation/neo4j_adapter.py` itself, AND on `scripts/run_deterministic_dossier.py`,
   resolving `from X import Y` as BOTH `X` and `X.Y` (`C-03`).
2. Bans `importlib`, `sys`, `builtins`, `__import__`, `eval`, `exec`, `globals`, `vars`,
   `__builtins__`, `getattr` (all calls banned in production code), and `sys.modules`.
3. Bans `model_construct`, `model_copy`, `execute_write`, `begin_transaction`, `execute_query`,
   `write_transaction`, and all write repository/method names across ALL files.
4. Restricts `.run` attribute access strictly to `_run_registered_query` in `neo4j_adapter.py`.
5. Negative regression tests verifying ALL 9 deliberate bypass payloads from `C-03` are caught!
6. Static `APPROVED_QUERY_REGISTRY` audit & runtime `UNREGISTERED_QUERY` fail-closed test.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
from typing import Dict, List, Set, Tuple

import pytest

from src.investigation.errors import InvestigationErrorCode, InvestigationIntegrityError
from src.investigation.neo4j_adapter import (
    APPROVED_QUERY_REGISTRY,
    CYPHER_CHECK_ROUTING_DOMAIN_EXISTS,
    NAMED_APPROVED_QUERIES,
    _run_registered_query,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
INVESTIGATION_DIR = REPO_ROOT / "src" / "investigation"
ADAPTER_FILE = INVESTIGATION_DIR / "neo4j_adapter.py"
CLI_FILE = REPO_ROOT / "scripts" / "run_deterministic_dossier.py"
MCP_SERVER_FILE = INVESTIGATION_DIR / "mcp_server.py"

ALLOWED_NON_ADAPTER_TOP_LEVEL: Set[str] = {
    "__future__",
    "collections",
    "copy",
    "dataclasses",
    "datetime",
    "decimal",
    "enum",
    "hashlib",
    "ipaddress",
    "json",
    "math",
    "pathlib",
    "re",
    "time",
    "types",
    "typing",
    "uuid",
    "pydantic",
}

ALLOWED_CLI_EXTRA_TOP_LEVEL: Set[str] = {"argparse"}

ALLOWED_ADAPTER_TOP_LEVEL: Set[str] = {
    "__future__",
    "contextlib",
    "typing",
    "neo4j",
}

ALLOWED_ADAPTER_SRC_MODULES: Set[str] = {
    "src.config",
    "src.correlation",
    "src.graph.correlation_repository",
    "src.investigation.errors",
    "src.investigation.models",
    "src.investigation.session",
}

ALLOWED_ADAPTER_SRC_GRAPH_SYMBOLS: Set[str] = {
    "compute_correlation_evidence_digest",
    "merge_and_classify_candidates",
    "resolve_allowed_zeek_sensors",
}

FORBIDDEN_IMPORTED_SUBMODULES: Set[str] = {
    "sys",
    "importlib",
    "builtins",
    "os",
    "subprocess",
    "neo4j_adapter",
    "graph",
    "api",
    "anomaly",
    "services",
    "fastapi",
    "mcp",
}

FORBIDDEN_WRITE_IDENTIFIERS: Set[str] = {
    "Neo4jRepository",
    "Neo4jCorrelationRepository",
    "Neo4jReadRepository",
    "ensure_schema",
    "correlate_alert_batch",
    "reconcile_alert_in_tx",
    "get_write_repository",
    "Neo4jFlowObservationReader",
}

FORBIDDEN_DYNAMIC_NAMES: Set[str] = {
    "__import__",
    "eval",
    "exec",
    "getattr",
    "globals",
    "vars",
    "__builtins__",
    "importlib",
    "builtins",
}

FORBIDDEN_ATTR_NAMES: Set[str] = {
    "execute_write",
    "begin_transaction",
    "execute_query",
    "write_transaction",
    "model_construct",
    "model_copy",
    "modules",
    "neo4j_adapter",
    "os",
    "sys",
    "__getattribute__",
}

FORBIDDEN_CYPHER_PATTERN = re.compile(
    r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|FOREACH)\b"
    r"|LOAD\s+CSV"
    r"|CALL\s+(dbms|apoc|db\.create|db\.drop)\b",
    re.IGNORECASE,
)


# Phase 7B: `mcp_server.py` is audited by SYMBOL allowlist, not by package allowlist.
MCP_TRANSPORT_IMPORTS: Dict[str, Set[str]] = {
    "__future__": {"annotations"},
    "argparse": {"ArgumentParser"},
    "json": {"dumps"},
    "logging": {"CRITICAL", "NullHandler", "getLogger"},
    "sys": {"stderr", "stdin"},
    "time": {"monotonic"},
    "typing": {"Any", "List", "Optional"},
    "warnings": {"simplefilter"},
    "anyio": {"CapacityLimiter", "run", "wrap_file"},
    "anyio.to_thread": {"run_sync"},
    "mcp.server.lowlevel": {"Server"},
    "mcp.server.stdio": {"stdio_server"},
    "mcp.shared.exceptions": {"MCPError"},
    "mcp_types": {"INVALID_PARAMS", "CallToolResult", "ListToolsResult", "TextContent", "Tool"},
    "src.investigation.errors": {"InvestigationError"},
    "src.investigation.mcp_contracts": {"SERVER_INSTRUCTIONS", "TOOL_NAMES", "tool_definitions"},
    "src.investigation.mcp_disclosure": {
        "CLASSIFICATIONS",
        "PROFILES",
        "DisclosureGateError",
        "DisclosureGateway",
        "check_startup_gate",
    },
    "src.investigation.neo4j_adapter": {"open_investigation_read_port"},
    "src.investigation.session": {"create_validated_session"},
}

MCP_SERVER_ATTRIBUTES: Set[str] = {"run", "middleware", "create_initialization_options"}

MCP_BANNED_NAMES: Set[str] = FORBIDDEN_DYNAMIC_NAMES | FORBIDDEN_WRITE_IDENTIFIERS | {
    "open",
    "print",
    "input",
    "compile",
    "breakpoint",
    "setattr",
    "delattr",
    "locals",
    "type",
}

MCP_BANNED_ATTRIBUTES: Set[str] = (
    FORBIDDEN_ATTR_NAMES
    | FORBIDDEN_WRITE_IDENTIFIERS
    | {"execute_read", "session", "open", "GraphDatabase", "ledger"}
)


# The only values `mcp_server.py` may write to stderr. None carries caller or telemetry content.
MCP_LOGGABLE_EXPRESSIONS: Set[str] = {
    "line",
    "name",
    "result['status']",
    "'-' if error is None else error['code']",
    "int((monotonic() - started) * 1000)",
    "len(text.encode('utf-8'))",
    "gateway.profile",
    "gateway.handles.nonce",
    "options.disclosure_profile",
    "options.dataset_classification",
    "exc.code.value",
}


# D-01: an approved name is not enough. The shipped `_log` calls and every binding of a
# name they read are pinned exactly; a new or changed log line must be added here on review.
MCP_LOG_CALLS: List[Tuple[str, str]] = [
    ('call_tool', '_log(f"call tool={name} status={result[\'status\']} code={(\'-\' if error is None else error[\'code\'])} ms={int((monotonic() - started) * 1000)} bytes={len(text.encode(\'utf-8\'))} profile={gateway.profile}")'),
    ('main', "_log('startup failed: invalid arguments')"),
    ('main', "_log('startup failed: only datasets declared SYNTHETIC may be served')"),
    ('main', "_log('terminated by an internal error')"),
    ('main', "_log(f'ready profile={options.disclosure_profile} classification={options.dataset_classification} nonce={gateway.handles.nonce}')"),
    ('main', "_log(f'startup failed: {exc.code.value}')"),
    ('readline', "_log('inbound frame exceeds limit; closing')"),
]
MCP_LOG_BINDINGS: List[Tuple[str, str, str]] = [
    ('<module>', '_log', "def: 'Write one fixed-format diagnostic line. Never receives arguments or telemetry.'; stderr.write(f'eggia-mcp: {line}\\n'); stderr.flush()"),
    ('_QuietParser', 'error', 'def: raise _StartupRefused()'),
    ('_parse_command_line', 'options', 'options = parser.parse_args(argv)'),
    ('_silence_libraries', 'name', "for in ('mcp', 'neo4j')"),
    ('call_tool', 'error', "error = result['error']"),
    ('call_tool', 'name', 'name = params.name'),
    ('call_tool', 'result', 'result = await run_sync(gateway.execute, name, params.arguments, limiter=limiter)'),
    ('call_tool', 'result', "result = gateway.refusal(name, 'INTEGRITY_ERROR')"),
    ('call_tool', 'result', 'result = gateway.refusal(name, code)'),
    ('call_tool', 'started', 'started = monotonic()'),
    ('call_tool', 'text', "text = dumps(result, sort_keys=True, separators=(',', ':'), ensure_ascii=False)"),
    ('main', 'exc', 'except'),
    ('main', 'gateway', 'gateway = DisclosureGateway(port, session, profile=options.disclosure_profile, max_calls=options.max_calls)'),
    ('main', 'options', 'options = _parse_command_line(argv)'),
    ('serve', 'gateway', 'parameter'),
]

# Values also reach a log line through guards, aliases, mutating methods and upstream
# variables, so the two functions that log call data are pinned whole.
MCP_PINNED_FUNCTIONS: Dict[str, str] = {
    'call_tool': """\
async def call_tool(context: Any, params: Any) -> CallToolResult:
    name = params.name
    if name not in TOOL_NAMES:
        raise MCPError(code=INVALID_PARAMS, message='Unknown tool')
    started = monotonic()
    try:
        code = gateway.admit()
        if code is None and len(pending) >= MAX_PENDING_CALLS:
            code = 'BUSY'
        if code is not None:
            result = gateway.refusal(name, code)
        else:
            pending.append(None)
            try:
                result = await run_sync(gateway.execute, name, params.arguments, limiter=limiter)
            finally:
                pending.pop()
    except Exception:
        result = gateway.refusal(name, 'INTEGRITY_ERROR')
    text = dumps(result, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    error = result['error']
    _log(f"call tool={name} status={result['status']} code={('-' if error is None else error['code'])} ms={int((monotonic() - started) * 1000)} bytes={len(text.encode('utf-8'))} profile={gateway.profile}")
    return CallToolResult(content=[TextContent(type='text', text=text)], structured_content=result, is_error=result['status'] == 'ERROR')""",
    'main': """\
def main(argv: Optional[List[str]]=None) -> int:
    try:
        _silence_libraries()
        options = _parse_command_line(argv)
        check_startup_gate(options.dataset_classification, options.disclosure_profile)
        with open_investigation_read_port(max_wall_clock_sec=options.max_wall_clock_sec) as port:
            session = create_validated_session(port, options.routing_domain_id, max_wall_clock_sec=options.max_wall_clock_sec, read_query_timeout_sec=QUERY_TIMEOUT_SEC, max_persisted_edges=SERVER_PERSISTED_EDGES)
            gateway = DisclosureGateway(port, session, profile=options.disclosure_profile, max_calls=options.max_calls)
            reader = BoundedStdin(stdin.buffer)
            _log(f'ready profile={options.disclosure_profile} classification={options.dataset_classification} nonce={gateway.handles.nonce}')
            run(serve, gateway, reader)
        return 1 if reader.oversize else 0
    except _StartupRefused:
        _log('startup failed: invalid arguments')
        return 2
    except DisclosureGateError:
        _log('startup failed: only datasets declared SYNTHETIC may be served')
        return 2
    except InvestigationError as exc:
        _log(f'startup failed: {exc.code.value}')
        return 1
    except KeyboardInterrupt:
        return 130
    except BaseException:
        _log('terminated by an internal error')
        return 1""",
}

MCP_LOG_ROOTS: Set[str] = {
    "TOOL_NAMES", "_log", "error", "exc", "gateway", "int", "len", "monotonic", "name", "options",
    "result", "started", "stderr", "text",
}


def _log_snapshot(tree: ast.AST) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str, str]]]:
    """Every `_log` call, and every binding or mutation of a name a log line reads."""
    calls: List[Tuple[str, str]] = []
    bindings: List[Tuple[str, str, str]] = []

    def visit(node: ast.AST, parent: ast.AST, scope: str) -> None:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_log":
            calls.append((scope, ast.unparse(node)))
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load) and node.id in MCP_LOG_ROOTS:
            if isinstance(parent, ast.For):
                source = f"for in {ast.unparse(parent.iter)}"
            else:
                source = ast.unparse(parent)
            bindings.append((scope, node.id, source))
        elif isinstance(node, ast.arg) and node.arg in MCP_LOG_ROOTS:
            bindings.append((scope, node.arg, "parameter"))
        elif isinstance(node, ast.ExceptHandler) and node.name in MCP_LOG_ROOTS:
            bindings.append((scope, node.name, "except"))
        elif isinstance(node, (ast.Attribute, ast.Subscript)) and not isinstance(node.ctx, ast.Load):
            root: ast.AST = node
            while isinstance(root, (ast.Attribute, ast.Subscript, ast.Call)):
                root = root.func if isinstance(root, ast.Call) else root.value
            if isinstance(root, ast.Name) and root.id in MCP_LOG_ROOTS:
                bindings.append((scope, root.id, f"mutates {ast.unparse(node)}"))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in MCP_LOG_ROOTS:
                body = "; ".join(ast.unparse(item) for item in node.body)
                bindings.append((scope, node.name, f"def: {body}"))
            scope = node.name
        for child in ast.iter_child_nodes(node):
            visit(child, node, scope)

    visit(tree, tree, "<module>")
    return sorted(calls), sorted(bindings)


def _audit_mcp_transport(tree: ast.AST, label: str) -> List[str]:
    violations: List[str] = []

    def bad(message: str) -> None:
        violations.append(f"{label}: {message}")

    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}

    for name, expected in MCP_PINNED_FUNCTIONS.items():
        found = [
            ast.unparse(node)
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name
        ]
        if found != [expected]:
            bad(f"{name} differs from the reviewed source")

    log_calls, log_bindings = _log_snapshot(tree)
    if log_calls != MCP_LOG_CALLS:
        bad("the set of _log calls differs from the reviewed set")
    if log_bindings != MCP_LOG_BINDINGS:
        bad("a name read by a log line is bound differently from the reviewed set")

    port_names: Set[str] = set()
    server_assignments: List[ast.Name] = []
    server_constructors: List[ast.Name] = []
    port_factory_uses: List[ast.Name] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.withitem):
            call = node.context_expr
            if (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id == "open_investigation_read_port"
                and isinstance(node.optional_vars, ast.Name)
            ):
                port_names.add(node.optional_vars.id)
                port_factory_uses.append(call.func)
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "server"
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Name)
            and node.value.func.id == "Server"
        ):
            server_assignments.append(node.targets[0])
            server_constructors.append(node.value.func)

    log_function_nodes: Set[ast.AST] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_log":
            log_function_nodes.update(ast.walk(node))
    log_call_names: Set[ast.AST] = set()
    name_bindings: List[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_log":
            log_call_names.add(node.func)
            if len(node.args) != 1 or node.keywords:
                bad("_log takes exactly one positional argument")
                continue
            line = node.args[0]
            parts = line.values if isinstance(line, ast.JoinedStr) else [line]
            for part in parts:
                if isinstance(part, ast.Constant):
                    continue
                if (
                    not isinstance(part, ast.FormattedValue)
                    or part.format_spec is not None
                    or ast.unparse(part.value) not in MCP_LOGGABLE_EXPRESSIONS
                ):
                    bad(f"_log may not include {ast.unparse(part)!r}")
        if isinstance(node, ast.Name) and node.id == "name" and isinstance(node.ctx, ast.Store):
            # `name` is logged: only the tool name, or a loop over literal logger names.
            source = parents.get(node)
            if isinstance(source, ast.Assign):
                name_bindings.append(ast.unparse(source.value))
            elif not (
                isinstance(source, ast.For)
                and isinstance(source.iter, ast.Tuple)
                and all(isinstance(item, ast.Constant) for item in source.iter.elts)
            ):
                bad("'name' may not be bound this way")
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "_log" and node not in log_call_names:
            bad("_log may only be called")
    if name_bindings != ["params.name"]:
        bad("'name' may only be bound to params.name")
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "stderr" and node not in log_function_nodes:
            bad("stderr may only be written by _log")

    server_run_count = 0
    run_call_count = 0
    for node in ast.walk(tree):
        parent = parents.get(node)
        if isinstance(node, ast.Import):
            bad("plain `import X` is forbidden")
        elif isinstance(node, ast.ImportFrom):
            allowed = MCP_TRANSPORT_IMPORTS.get(node.module or "", set())
            for alias in node.names:
                if node.level != 0 or alias.asname is not None or alias.name not in allowed:
                    bad(f"import of {alias.name!r} from {node.module!r} is not on the symbol allowlist")
        elif type(node).__name__ == "Match":
            bad("match statements are forbidden")
        elif isinstance(node, ast.keyword):
            if node.arg is None or node.arg == "fromfile_prefix_chars":
                bad(f"forbidden call keyword {node.arg!r}")
        elif isinstance(node, ast.arg):
            if node.arg in {"server"} | port_names:
                bad(f"rebinding of {node.arg!r} as a parameter")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in {"server", "run", "Server"}:
                bad(f"rebinding of {node.name!r} by definition")
        elif isinstance(node, ast.ExceptHandler):
            if node.name == "server":
                bad("rebinding of 'server' by except handler")
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            bad("global and nonlocal are forbidden")
        elif isinstance(node, ast.Name):
            if node.id in MCP_BANNED_NAMES:
                bad(f"forbidden name {node.id!r}")
            if isinstance(node.ctx, ast.Store):
                if node.id == "server" and node not in server_assignments:
                    bad("'server' may only be bound once, from Server(...)")
                if node.id in {"run", "Server", "open_investigation_read_port"}:
                    bad(f"rebinding of {node.id!r}")
            elif isinstance(node.ctx, ast.Load):
                if node.id == "server" and not isinstance(parent, ast.Attribute):
                    bad("'server' may only be used through its attributes")
                if node.id == "Server" and node not in server_constructors:
                    bad("'Server' may only construct the one server")
                if node.id == "run":
                    if isinstance(parent, ast.Call) and parent.func is node:
                        run_call_count += 1
                    else:
                        bad("'run' may only be called")
                if node.id == "open_investigation_read_port" and node not in port_factory_uses:
                    bad("the port factory may only open a `with` block")
                if node.id in port_names:
                    passed = (isinstance(parent, ast.Call) and node in parent.args) or isinstance(
                        parent, ast.keyword
                    )
                    if not passed:
                        bad(f"port {node.id!r} may only be passed as an argument")
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("_") or node.attr in MCP_BANNED_ATTRIBUTES:
                bad(f"forbidden attribute .{node.attr}")
            on_server = isinstance(node.value, ast.Name) and node.value.id == "server"
            if on_server and node.attr not in MCP_SERVER_ATTRIBUTES:
                bad(f"attribute .{node.attr} is not allowed on the server")
            if node.attr == "run":
                if on_server:
                    server_run_count += 1
                else:
                    bad(".run is only allowed on the server")

    if len(server_assignments) != 1:
        bad("exactly one `server = Server(...)` is required")
    if server_run_count != 1:
        bad("exactly one server.run is required")
    if run_call_count != 1:
        bad("exactly one call of anyio.run is required")
    return violations


def _audit_single_file(source: str, *, role: str, label: str) -> List[str]:
    """Audit one Python source string under role in
    {'non_adapter', 'adapter', 'cli', 'mcp_transport'}.

    Returns a list of violation descriptions (empty == compliant).
    """
    violations: List[str] = []
    tree = ast.parse(source, filename=label)
    if role == "mcp_transport":
        return _audit_mcp_transport(tree, label)

    def _check_non_adapter_target(full_name: str) -> None:
        if full_name == "src.investigation.neo4j_adapter" or full_name.startswith(
            "src.investigation.neo4j_adapter."
        ):
            violations.append(f"{label}: non-adapter import of neo4j_adapter ({full_name})")
            return
        if full_name == "src.investigation.mcp_server" or full_name.startswith(
            "src.investigation.mcp_server."
        ):
            violations.append(f"{label}: import of the MCP server module ({full_name})")
            return
        if full_name == "src.investigation" or full_name.startswith("src.investigation."):
            return
        if full_name == "src.correlation" or full_name.startswith("src.correlation."):
            return
        if full_name == "src.ingestion.v2_models":
            return
        top = full_name.split(".")[0]
        allowed = set(ALLOWED_NON_ADAPTER_TOP_LEVEL)
        if role == "cli":
            allowed |= ALLOWED_CLI_EXTRA_TOP_LEVEL
        if top not in allowed:
            violations.append(f"{label}: import {full_name!r} violates positive allowlist")

    def _check_adapter_target(full_name: str) -> None:
        if full_name.startswith("src."):
            if full_name in ALLOWED_ADAPTER_SRC_MODULES:
                return
            # Allow `from src.graph.correlation_repository import <helper>` checked below
            if any(full_name.startswith(m + ".") for m in ALLOWED_ADAPTER_SRC_MODULES):
                return
            violations.append(f"{label}: adapter import {full_name!r} violates adapter allowlist")
            return
        top = full_name.split(".")[0]
        if top not in ALLOWED_ADAPTER_TOP_LEVEL:
            violations.append(f"{label}: adapter import {full_name!r} violates adapter allowlist")

    adapter_graph_symbols: Set[str] = set()
    run_attr_lines: List[int] = []
    allowed_func_range: Dict[str, tuple[int, int]] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_run_registered_query":
            if node.end_lineno is not None:
                allowed_func_range[node.name] = (node.lineno, node.end_lineno)

        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                # R2-03: All `src.*` imports must use explicit `from ... import ...` form.
                if name == "src" or name.startswith("src."):
                    violations.append(
                        f"{label}: direct `import {name}` forbidden; use explicit `from ... import ...`"
                    )
                elif role == "adapter":
                    _check_adapter_target(name)
                else:
                    _check_non_adapter_target(name)

        elif isinstance(node, ast.ImportFrom):
            if node.level != 0 or node.module is None:
                violations.append(f"{label}: relative import forbidden")
                continue
            mod = node.module
            for alias in node.names:
                if alias.name == "*":
                    violations.append(f"{label}: wildcard import forbidden ({mod})")
                    continue
                resolved = f"{mod}.{alias.name}"
                # Block re-exporting forbidden modules from stdlib or packages (e.g. `from dataclasses import sys`, `from src import graph`)
                if alias.name in FORBIDDEN_IMPORTED_SUBMODULES:
                    if not (role == "cli" and mod == "src.investigation.neo4j_adapter"):
                        violations.append(
                            f"{label}: forbidden imported name {alias.name!r} from {mod!r}"
                        )
                        continue
                if role == "cli" and mod == "src.investigation.neo4j_adapter":
                    if alias.name != "open_investigation_read_port":
                        violations.append(
                            f"{label}: CLI may import only open_investigation_read_port, got {alias.name!r}"
                        )
                elif role == "adapter":
                    if mod == "src.graph.correlation_repository":
                        adapter_graph_symbols.add(alias.name)
                    elif mod.startswith("src.graph") or resolved.startswith("src.graph"):
                        violations.append(f"{label}: forbidden src.graph import {resolved!r}")
                    else:
                        _check_adapter_target(mod)
                        _check_adapter_target(resolved)
                else:
                    _check_non_adapter_target(mod)
                    _check_non_adapter_target(resolved)

        elif isinstance(node, ast.Name):
            if node.id in FORBIDDEN_WRITE_IDENTIFIERS:
                violations.append(f"{label}: forbidden write identifier {node.id!r}")
            if node.id in FORBIDDEN_DYNAMIC_NAMES:
                violations.append(f"{label}: forbidden dynamic name {node.id!r}")

        elif isinstance(node, ast.Attribute):
            if node.attr in FORBIDDEN_WRITE_IDENTIFIERS:
                violations.append(f"{label}: forbidden write attribute .{node.attr}")
            if node.attr in FORBIDDEN_ATTR_NAMES:
                violations.append(f"{label}: forbidden attribute .{node.attr}")
            if node.attr == "GraphDatabase" and role != "adapter":
                violations.append(f"{label}: GraphDatabase attribute forbidden outside adapter")
            if node.attr == "run":
                run_attr_lines.append(node.lineno)

        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value in {"__import__", "execute_write", "begin_transaction"}:
                violations.append(f"{label}: forbidden dynamic string literal {node.value!r}")

    if role == "adapter":
        if adapter_graph_symbols != ALLOWED_ADAPTER_SRC_GRAPH_SYMBOLS:
            violations.append(
                f"{label}: adapter src.graph symbols {adapter_graph_symbols} != {ALLOWED_ADAPTER_SRC_GRAPH_SYMBOLS}"
            )
        if "_run_registered_query" not in allowed_func_range:
            violations.append(f"{label}: missing _run_registered_query")
        else:
            start_ln, end_ln = allowed_func_range["_run_registered_query"]
            if len(run_attr_lines) != 1 or not (start_ln <= run_attr_lines[0] <= end_ln):
                violations.append(
                    f"{label}: '.run' accesses {run_attr_lines} must appear exactly once inside _run_registered_query"
                )
    else:
        if run_attr_lines:
            violations.append(f"{label}: '.run' access forbidden outside adapter ({run_attr_lines})")

    return violations


def _all_target_files() -> List[Path]:
    files = sorted(INVESTIGATION_DIR.glob("*.py"))
    assert files, "src/investigation/*.py must exist"
    assert CLI_FILE.exists(), "scripts/run_deterministic_dossier.py must exist"
    return files + [CLI_FILE]


def test_all_production_modules_and_cli_pass_strict_ast_audit() -> None:
    for path in _all_target_files():
        if path == ADAPTER_FILE:
            role = "adapter"
        elif path == CLI_FILE:
            role = "cli"
        elif path == MCP_SERVER_FILE:
            role = "mcp_transport"
        else:
            role = "non_adapter"
        violations = _audit_single_file(
            path.read_text(encoding="utf-8"),
            role=role,
            label=str(path.relative_to(REPO_ROOT)),
        )
        assert violations == [], f"AST violations in {path.name}: {violations}"


@pytest.mark.parametrize(
    ("role", "base_file", "injected_line"),
    [
        # All 9 deliberate bypass payloads from Opus C-03 + control `r = tx.run`:
        ("non_adapter", INVESTIGATION_DIR / "tools.py", "from src.investigation import neo4j_adapter as na\n"),
        ("cli", CLI_FILE, "import src.investigation.neo4j_adapter as na\n"),
        ("non_adapter", INVESTIGATION_DIR / "tools.py", "from dataclasses import sys as s\n_ = s.modules\n"),
        ("non_adapter", INVESTIGATION_DIR / "tools.py", "getattr(object(), 'execute_write')\n"),
        ("non_adapter", INVESTIGATION_DIR / "tools.py", "getattr(object(), 'run')\n"),
        ("non_adapter", INVESTIGATION_DIR / "tools.py", "r = object().run\n"),
        ("adapter", ADAPTER_FILE, "import importlib as il\n"),
        ("adapter", ADAPTER_FILE, "import fastapi\n"),
        ("adapter", ADAPTER_FILE, "import src.anomaly\n"),
        ("adapter", ADAPTER_FILE, "import src.api\n"),
        ("adapter", ADAPTER_FILE, "from src import graph as g\n"),
        ("adapter", ADAPTER_FILE, "import sys as s\n_ = s.modules\n"),
        # R2-03 package-attribute and __getattribute__ bypass payloads:
        ("non_adapter", INVESTIGATION_DIR / "tools.py", "import src.investigation as inv\n_ = inv.neo4j_adapter.GraphDatabase\n"),
        ("cli", CLI_FILE, "import src.investigation as inv\n_ = inv.neo4j_adapter.GraphDatabase\n"),
        ("non_adapter", INVESTIGATION_DIR / "tools.py", "import pathlib\n_ = pathlib.os\n"),
        ("non_adapter", INVESTIGATION_DIR / "tools.py", "import dataclasses\n_ = dataclasses.sys\n"),
        ("adapter", ADAPTER_FILE, "_ = object().__getattribute__('run')\n"),
    ],
)
def test_negative_ast_bypass_payloads_are_all_caught(
    role: str, base_file: Path, injected_line: str
) -> None:
    """C-03: Every deliberate bypass payload must fail the AST audit."""
    mutated_src = base_file.read_text(encoding="utf-8") + "\n" + injected_line
    violations = _audit_single_file(mutated_src, role=role, label=f"mutated:{base_file.name}")
    assert len(violations) > 0, f"Bypass payload slipped past AST audit: {injected_line!r}"


_IN_SERVE = "    server.middleware.clear()\n"
_IN_MAIN = "            run(serve, gateway, reader)\n"


@pytest.mark.parametrize(
    ("anchor", "injected"),
    [
        (_IN_MAIN, "            port._driver.session()\n            server.run('MATCH (n) DETACH DELETE n')\n"),
        (_IN_MAIN, "            port._driver.session().execute_read(serve)\n"),
        (_IN_MAIN, "            port.domain_exists('x', session)\n"),
        (_IN_MAIN, "            alias = port\n"),
        (None, "from anyio import run_process\n"),
        (None, "from anyio import open_process\n"),
        (None, "from anyio import Path\n"),
        (None, "from anyio import connect_tcp\n"),
        (None, "import anyio\n_ = anyio.run_process\n"),
        (None, "_ = open('.env')\n"),
        (None, "from mcp.server.streamable_http import StreamableHTTPServerTransport\n"),
        (None, "from mcp.client.stdio import stdio_client\n"),
        (None, "from src.investigation.models import json\n_ = json.codecs.open\n"),
        (None, "from src.investigation.neo4j_adapter import Neo4jInvestigationReadAdapter\n"),
        (None, "from sys import modules\n"),
        (None, "from json import dumps as print_\n"),
        (_IN_SERVE, "    server = gateway\n    server.run(list_tools)\n"),
        (_IN_SERVE, "    for server in [gateway]:\n        pass\n"),
        (_IN_SERVE, "    other = server\n"),
        (_IN_SERVE, "    _ = server.streamable_http_app()\n"),
        (_IN_SERVE, "    _ = gateway.run\n"),
        (_IN_SERVE, "    match gateway:\n        case object(profile=p):\n            pass\n"),
        (_IN_SERVE, "    _ = type(stdin.buffer.raw)('.env')\n"),
        (_IN_SERVE, "    _ = stdin.buffer.raw.__class__\n"),
        (_IN_SERVE, "    _ = ArgumentParser(fromfile_prefix_chars='@')\n"),
        (_IN_SERVE, "    _ = ArgumentParser(**{'fromfile_prefix_chars': '@'})\n"),
        (_IN_SERVE, "    _ = reader.raw.open\n"),
        (_IN_SERVE, "    getattr(gateway, 'x')\n"),
        (_IN_SERVE, "    run(serve, gateway, reader)\n"),
        (_IN_SERVE, "    _log(gateway.ledger.entries())\n"),
        (_IN_SERVE, "    _log(list_tools)\n"),
        (_IN_SERVE, "    _log(f'{params.arguments}')\n"),
        (_IN_SERVE, "    _log(dumps(gateway))\n"),
        (_IN_SERVE, "    stderr.write('x')\n"),
        (_IN_MAIN, "            _log(options.routing_domain_id)\n"),
        (_IN_MAIN, "            _log(f'{options.routing_domain_id}')\n"),
        (_IN_MAIN, "            _log(f'{session}')\n"),
        (_IN_MAIN, "            _log(line=options.routing_domain_id)\n"),
        (_IN_MAIN, "            emit = _log\n"),
        (_IN_SERVE, "    _log(f\"{result['data']}\")\n"),
        (_IN_SERVE, "    _log(f\"{text.encode('utf-8')}\")\n"),
        (_IN_SERVE, "    name = gateway\n    _log(f'{name}')\n"),
        (_IN_SERVE, "    for name in [gateway]:\n        _log(f'{name}')\n"),
        # D-01: approved names in places where they do not hold a safe value.
        ("        line = self.raw.readline(MAX_FRAME_BYTES + 1)\n", "        _log(f'{line}')\n"),
        ("        name = params.name\n", "        _log(f'{name}')\n"),
        (_IN_SERVE, "    def leak(name):\n        _log(f'{name}')\n"),
        (_IN_SERVE, "    try:\n        pass\n    except Exception as name:\n        _log(f'{name}')\n"),
        ("        name = params.name\n", "        result = params.arguments\n"),
        (_IN_SERVE, "    len = dumps\n"),
        (_IN_SERVE, "    def _log(line):\n        stderr.write(line)\n"),
        ("        error = result[\"error\"]\n", "        result['status'] = params.arguments\n"),
        ("        error = result[\"error\"]\n", "        result.update(status=params.arguments)\n"),
        ("        error = result[\"error\"]\n", "        alias = result\n        alias['status'] = params.arguments\n"),
        ("        error = result[\"error\"]\n", "        error.update(code=params.arguments)\n"),
        ("            code = gateway.admit()\n", "            code = str(params.arguments)\n"),
        (_IN_SERVE, "    TOOL_NAMES = gateway\n"),
    ],
)
def test_mcp_transport_role_catches_bypass_payloads(anchor, injected: str) -> None:
    source = MCP_SERVER_FILE.read_text(encoding="utf-8")
    if anchor is None:
        mutated = source + "\n" + injected
    else:
        assert source.count(anchor) == 1, "mutation anchor moved; update the test"
        mutated = source.replace(anchor, anchor + injected)
    assert _audit_single_file(mutated, role="mcp_transport", label="mutated:mcp_server.py")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('            raise MCPError(code=INVALID_PARAMS, message="Unknown tool")\n', "            pass\n"),
        ("        name = params.name\n", "        params.name = params.arguments\n        name = params.name\n"),
    ],
    ids=["allowlist-guard-removed", "params-rewritten"],
)
def test_mcp_transport_role_catches_replaced_lines(old: str, new: str) -> None:
    source = MCP_SERVER_FILE.read_text(encoding="utf-8")
    assert source.count(old) == 1, "mutation anchor moved; update the test"
    assert _audit_single_file(source.replace(old, new), role="mcp_transport", label="mutated:mcp_server.py")


def test_non_adapter_modules_may_not_import_the_mcp_server() -> None:
    mutated = (INVESTIGATION_DIR / "tools.py").read_text(encoding="utf-8")
    mutated += "\nfrom src.investigation.mcp_server import main\n"
    assert _audit_single_file(mutated, role="non_adapter", label="mutated:tools.py")


def test_static_approved_query_registry_integrity_and_domain_predicates() -> None:
    # Phase 7B adds no query.
    assert len(APPROVED_QUERY_REGISTRY) == 21
    assert len(APPROVED_QUERY_REGISTRY) == len(NAMED_APPROVED_QUERIES)
    assert set(NAMED_APPROVED_QUERIES.values()) == set(APPROVED_QUERY_REGISTRY)

    for name, query in NAMED_APPROVED_QUERIES.items():
        assert isinstance(query, str) and query.strip(), f"Empty query {name}"
        assert FORBIDDEN_CYPHER_PATTERN.search(query) is None, (
            f"Query {name} contains forbidden write/procedure clause"
        )
        if query == CYPHER_CHECK_ROUTING_DOMAIN_EXISTS:
            assert "{domain_id: $routing_domain_id}" in query
        else:
            assert "$routing_domain_id" in query, (
                f"Query {name} is missing mandatory $routing_domain_id predicate"
            )
            assert "routing_domain_id" in query


def test_runtime_unregistered_query_fails_closed() -> None:
    class _StubTx:
        def __init__(self) -> None:
            self.executed = False

        def run(self, query: str, **params):  # pragma: no cover - must never be called
            self.executed = True
            return []

    tx = _StubTx()
    with pytest.raises(InvestigationIntegrityError) as exc_info:
        _run_registered_query(tx, "MATCH (n) RETURN count(n)")
    assert exc_info.value.code == InvestigationErrorCode.UNREGISTERED_QUERY
    assert tx.executed is False
