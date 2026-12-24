"""
AST audit of `src/agent/` (`A-01`, threats T-07..T-09).

The runtime gets no network, subprocess, file, environment, database driver, Cypher or
write capability. It reaches telemetry only through the `DisclosureGateway`.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
from typing import List

import pytest

from tests.test_investigation_security_ast import (
    FORBIDDEN_ATTR_NAMES,
    FORBIDDEN_DYNAMIC_NAMES,
    FORBIDDEN_WRITE_IDENTIFIERS,
    REPO_ROOT,
)

AGENT_DIR = REPO_ROOT / "src" / "agent"

ALLOWED_TOP_LEVEL = {
    "__future__", "collections", "copy", "dataclasses", "decimal", "enum", "hashlib",
    "ipaddress", "json", "math", "re", "time", "types", "typing", "uuid", "pydantic",
}
# No adapter, server, driver-facing port factory or direct toolset.
ALLOWED_PROJECT_MODULES = {
    "src.investigation.errors",
    "src.investigation.ledger",
    "src.investigation.mcp_contracts",
    "src.investigation.mcp_disclosure",
    "src.investigation.models",
    "src.investigation.ports",
    "src.investigation.session",
}
BANNED_NAMES = FORBIDDEN_DYNAMIC_NAMES | FORBIDDEN_WRITE_IDENTIFIERS | {
    "open", "print", "input", "compile", "breakpoint", "setattr", "delattr", "locals",
}
BANNED_ATTRIBUTES = FORBIDDEN_ATTR_NAMES | FORBIDDEN_WRITE_IDENTIFIERS | {
    "execute_read", "environ", "getenv", "system", "popen", "open", "run", "GraphDatabase",
    "read_text", "write_text", "read_bytes", "write_bytes", "codecs",
}
CYPHER = re.compile(r"\b(MATCH|MERGE|CREATE|DETACH)\s*\(|\bCALL\s+(db|dbms|apoc)\.")


def audit(source: str, label: str) -> List[str]:
    violations: List[str] = []

    def bad(message: str) -> None:
        violations.append(f"{label}: {message}")

    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in ALLOWED_TOP_LEVEL:
                    bad(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level != 0:
                bad("relative import")
            elif module == "src" or module.startswith("src."):
                if not (module.startswith("src.agent.") or module in ALLOWED_PROJECT_MODULES):
                    bad(f"import from {module}")
            elif module.split(".")[0] not in ALLOWED_TOP_LEVEL:
                bad(f"import from {module}")
            for alias in node.names:
                if alias.name in {"*", "os", "sys", "subprocess", "socket", "importlib", "builtins"}:
                    bad(f"imported name {alias.name}")
        elif isinstance(node, ast.Name) and node.id in BANNED_NAMES:
            bad(f"name {node.id}")
        elif isinstance(node, ast.Attribute) and node.attr in BANNED_ATTRIBUTES:
            bad(f"attribute .{node.attr}")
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
        "from http import client",
        "from pathlib import Path",
        "from dataclasses import sys",
        "import neo4j",
        "from src.investigation.neo4j_adapter import open_investigation_read_port",
        "from src.investigation import neo4j_adapter",
        "from src.investigation.tools import InvestigationToolset",
        "from src.investigation.mcp_server import main",
        "from src.graph.repository import Neo4jRepository",
        "from src.config import get_settings",
        "open('.env')",
        "print(1)",
        "eval('1')",
        "getattr(object(), 'x')",
        "object().run('x')",
        "object().execute_write(1)",
        "object().environ",
        "Path('x').read_text()",
        "QUERY = 'MATCH (n) DETACH DELETE n'",
        "QUERY = 'CALL dbms.listConfig()'",
    ],
)
def test_negative_payloads_are_caught(injected: str) -> None:
    source = (AGENT_DIR / "claims.py").read_text(encoding="utf-8") + "\n" + injected + "\n"
    assert audit(source, "mutated"), injected
