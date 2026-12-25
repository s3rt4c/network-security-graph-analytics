"""
AST audit of `src/agent/` (`A-01`, threats T-07..T-09).

The runtime gets no network, subprocess, file, environment, database driver, Cypher or
write capability. It reaches telemetry only through the `DisclosureGateway`. Imports are
allowed symbol by symbol, so a module cannot be reached through another module's names.
This guards trusted code against accidents. It is not a sandbox.
"""

from __future__ import annotations

import ast
import re
from typing import Dict, List, Set

import pytest

from tests.test_investigation_security_ast import (
    FORBIDDEN_ATTR_NAMES,
    FORBIDDEN_DYNAMIC_NAMES,
    FORBIDDEN_WRITE_IDENTIFIERS,
    REPO_ROOT,
)

AGENT_DIR = REPO_ROOT / "src" / "agent"

# `import X`, with the only attributes of X that may be used.
ALLOWED_MODULES: Dict[str, Set[str]] = {
    "copy": {"deepcopy"},
    "hashlib": {"sha256"},
    "json": {"dumps", "loads"},
    "re": {"compile"},
    "time": {"monotonic"},
}
ALLOWED_IMPORTS: Dict[str, Set[str]] = {
    "__future__": {"annotations"},
    "dataclasses": {"asdict", "dataclass", "field"},
    "enum": {"Enum"},
    "typing": {
        "Annotated", "Any", "Callable", "Dict", "Iterable", "Iterator", "List", "Literal",
        "Mapping", "Optional", "Protocol", "Sequence", "Set", "Tuple", "Union",
    },
    "pydantic": {"BaseModel", "ConfigDict", "Field", "ValidationError"},
    "src.investigation.ledger": {"InvestigationLedger"},
    "src.investigation.mcp_contracts": {
        "ADVISORY", "DEFAULT_ALERT_LINKS", "DEFAULT_HOST_FLOWS", "ERROR_MESSAGES",
        "TOOL_ALERT_GRAPH", "TOOL_DIAGNOSE", "TOOL_FLOW_DETAIL", "TOOL_HOST_WINDOW",
        "TOOL_NAMES", "ArgumentError", "parse_arguments", "tool_definitions",
    },
    "src.investigation.mcp_disclosure": {"DisclosureGateway", "check_startup_gate"},
    "src.investigation.models": {"ToolEnvelope", "canonical_json_bytes", "canonical_sha256"},
    "src.investigation.ports": {"InvestigationReadPort"},
    "src.investigation.session": {"create_validated_session"},
}
# File-scoped ImportFrom allowlist: only `src/agent/loopback.py` may import HTTPConnection/HTTPException.
FILE_SCOPED_IMPORTS: Dict[str, Dict[str, Set[str]]] = {
    "src/agent/loopback.py": {
        "http.client": {"HTTPConnection", "HTTPException"},
    },
}
BANNED_NAMES = FORBIDDEN_DYNAMIC_NAMES | FORBIDDEN_WRITE_IDENTIFIERS | {
    "open", "print", "input", "compile", "breakpoint", "setattr", "delattr", "locals",
}
BANNED_ATTRIBUTES = FORBIDDEN_ATTR_NAMES | FORBIDDEN_WRITE_IDENTIFIERS | {
    "execute_read", "environ", "getenv", "system", "popen", "open", "run", "GraphDatabase",
    "read_text", "write_text", "read_bytes", "write_bytes",
    # Handle reversal, format-string attribute access and the database port's own reads.
    "resolve", "format", "format_map", "domain_exists", "get_alert_centered_graph",
    "diagnose_alert_correlation", "get_flow_observation_detail", "list_host_flows_window",
}
# The only modules that may reach the gateway's handle map and ledger.
GATEWAY_STATE = {"handles", "ledger"}
GATEWAY_STATE_MODULES = ("runtime.py", "policies.py")
# Pydantic options that read another object's attributes by name.
BANNED_KEYWORDS = {"from_attributes", "alias", "validation_alias", "serialization_alias"}
CYPHER = re.compile(
    r"\b(MATCH|MERGE|CREATE|DETACH)\b[\s\w=]*\(|\bSHOW\s+(DATABASES|USERS|SETTINGS)\b"
    r"|\bCALL\s+[a-z]+\.[a-z]",
    re.IGNORECASE,
)


def _definitions(module: str) -> Set[str]:
    """Names a `src.agent` module defines itself; what it imports is not re-exported."""
    path = AGENT_DIR / (module.split(".")[-1] + ".py")
    if not path.exists():
        return set()
    found: Set[str] = set()
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            found.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            found.update(t.id for t in targets if isinstance(t, ast.Name))
    return found


def _is_dunder(name: str) -> bool:
    return name.startswith("__") and name.endswith("__")


def _own_private(tree: ast.AST) -> Set[ast.Attribute]:
    """`self._x` inside a method of a class that itself defines `_x`."""
    allowed: Set[ast.Attribute] = set()
    for owner in (n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)):
        attributes = [
            n
            for method in owner.body
            if isinstance(method, ast.FunctionDef)
            for n in ast.walk(method)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self"
        ]
        defined = {n.name for n in owner.body if isinstance(n, ast.FunctionDef)}
        defined |= {n.attr for n in attributes if isinstance(n.ctx, ast.Store)}
        allowed.update(n for n in attributes if n.attr in defined)
    return allowed


def audit(source: str, label: str) -> List[str]:
    violations: List[str] = []

    def bad(message: str) -> None:
        violations.append(f"{label}: {message}")

    tree = ast.parse(source)
    normalized_label = label.replace("\\", "/")
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    own_private = _own_private(tree)
    methods = {
        owner.name: {n.name for n in owner.body if isinstance(n, ast.FunctionDef)}
        for owner in ast.walk(tree)
        if isinstance(owner, ast.ClassDef)
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg in BANNED_KEYWORDS:
            bad(f"keyword {node.arg}")
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.attr in methods.get(node.value.id, ())
        ):
            bad(f"method {node.value.id}.{node.attr} called through its class")
        if type(node).__name__ == "Match":
            bad("match statement")  # class patterns read attributes by name
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in ALLOWED_MODULES or alias.asname:
                    bad(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module.startswith("src.agent."):
                allowed = _definitions(module)
            else:
                allowed = ALLOWED_IMPORTS.get(module, set()) | FILE_SCOPED_IMPORTS.get(
                    normalized_label, {}
                ).get(module, set())
            for alias in node.names:
                if node.level != 0 or alias.asname or alias.name not in allowed:
                    bad(f"import of {alias.name} from {module}")
        elif isinstance(node, ast.Name):
            call = parents.get(node)
            # `type(x)` reads a class; the three-argument form builds one.
            if node.id == "type" and isinstance(node.ctx, ast.Load) and not (isinstance(call, ast.Call) and call.func is node and len(call.args) == 1):
                bad("use of type")
            if node.id in BANNED_NAMES or (_is_dunder(node.id) and node.id != "__name__"):
                bad(f"name {node.id}")
            if node.id in ALLOWED_MODULES:
                parent = parents.get(node)
                if not (isinstance(parent, ast.Attribute) and parent.attr in ALLOWED_MODULES[node.id]):
                    bad(f"use of module {node.id}")
        elif isinstance(node, ast.Attribute):
            parent_init = node.attr == "__init__" and ast.unparse(node.value) == "super()"
            if node.attr in BANNED_ATTRIBUTES:
                bad(f"attribute .{node.attr}")
            elif node.attr in GATEWAY_STATE and not label.endswith(GATEWAY_STATE_MODULES):
                bad(f"gateway state .{node.attr}")
            elif _is_dunder(node.attr) and not parent_init:
                bad(f"dunder attribute .{node.attr}")
            elif node.attr.startswith("_") and not (node in own_private or parent_init):
                bad(f"private attribute .{node.attr}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and CYPHER.search(node.value):
            bad("Cypher text")
    return violations


def test_every_agent_module_passes() -> None:
    files = sorted(AGENT_DIR.rglob("*.py"))
    assert files
    for path in files:
        assert audit(path.read_text(encoding="utf-8"), str(path.relative_to(REPO_ROOT))) == []


@pytest.mark.parametrize(
    "injected",
    [
        "import os",
        "import socket",
        "import subprocess",
        "import urllib.request",
        "import uuid\nuuid.getnode()",
        "import http.client",
        "from http import client",
        "from http.client import HTTPConnection",
        "from http.client import HTTPSConnection",
        "from pathlib import Path",
        "from dataclasses import sys",
        "from dataclasses import inspect",
        "import neo4j",
        "from src.investigation.neo4j_adapter import open_investigation_read_port",
        "from src.investigation import neo4j_adapter",
        "from src.investigation.tools import InvestigationToolset",
        "from src.investigation.mcp_disclosure import InvestigationToolset",
        "from src.investigation.mcp_server import main",
        "from src.graph.repository import Neo4jRepository",
        "from src.config import get_settings",
        "from src.agent.claims import re",
        "open('.env')",
        "print(1)",
        "eval('1')",
        "getattr(object(), 'x')",
        "type('T', (), {})",
        "object().run('x')",
        "object().execute_write(1)",
        "object().environ",
        "gateway._port.domain_exists('a', None)",
        "gateway._toolset()",
        "gateway.handles._by_handle",
        "__loader__.get_data('.env')",
        "import json\njson.__dict__['codecs']",
        "import json\njson.codecs",
        "import re\nalias = re",
        "Path('x').read_text()",
        "QUERY = 'MATCH (n) DETACH DELETE n'",
        "QUERY = 'MATCH p=(n) RETURN p'",
        "QUERY = 'match (n) return n'",
        "QUERY = 'SHOW DATABASES'",
        "QUERY = 'CALL dbms.listConfig()'",
        "gateway.handles.resolve('flow-1', ('flow',))",
        "gateway.handles",
        "port.diagnose_alert_correlation('a', None)",
        "'{0._port}'.format(gateway)",
        "text.format_map(gateway)",
        "def peek(self):\n    return self._port",
        "class Peek:\n    def peek(self):\n        return self._port",
        "match g:\n    case object(_port=p):\n        pass",
        "class Peek:\n    def __init__(self):\n        self._port = 1\n    def peek(self):\n        return self._port\nPeek.peek(gateway)",
        "ConfigDict(from_attributes=True)",
        "Field(validation_alias='_port')",
    ],
)
def test_negative_payloads_are_caught(injected: str) -> None:
    source = (AGENT_DIR / "claims.py").read_text(encoding="utf-8") + "\n" + injected + "\n"
    baseline = audit((AGENT_DIR / "claims.py").read_text(encoding="utf-8"), "base")
    assert baseline == [] and audit(source, "mutated"), injected


@pytest.mark.parametrize(
    "injected",
    [
        "import http.client",
        "from http import client",
        "from http.client import HTTPSConnection",
        "import socket",
        "import urllib.request",
        "import os",
        "import math",
        "import subprocess",
    ],
)
def test_loopback_negative_payloads_are_caught(injected: str) -> None:
    path = AGENT_DIR / "loopback.py"
    label = "src/agent/loopback.py"
    baseline_src = path.read_text(encoding="utf-8")
    assert audit(baseline_src, label) == []
    assert audit(baseline_src + "\n" + injected + "\n", label), injected
