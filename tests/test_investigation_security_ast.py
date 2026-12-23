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
from typing import Dict, List, Set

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


def _audit_single_file(source: str, *, role: str, label: str) -> List[str]:
    """Audit one Python source string under role in {'non_adapter', 'adapter', 'cli'}.

    Returns a list of violation descriptions (empty == compliant).
    """
    violations: List[str] = []
    tree = ast.parse(source, filename=label)

    def _check_non_adapter_target(full_name: str) -> None:
        if full_name == "src.investigation.neo4j_adapter" or full_name.startswith(
            "src.investigation.neo4j_adapter."
        ):
            violations.append(f"{label}: non-adapter import of neo4j_adapter ({full_name})")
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


def test_static_approved_query_registry_integrity_and_domain_predicates() -> None:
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
