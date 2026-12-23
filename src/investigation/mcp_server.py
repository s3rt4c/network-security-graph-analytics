"""
Local stdio MCP server over the four read-only Phase 7A tools (Phase 7B).

This is the only module that imports the MCP SDK (optional dependency, Python 3.11+,
see `requirements-agent.txt`). It adds no query and no correlation logic.

Run:
    python -m src.investigation.mcp_server --routing-domain-id <domain> \
        --dataset-classification SYNTHETIC

Everything that decides what a client may see is fixed by the operator on the command
line. No tool argument can change it.

Imports are restricted by symbol allowlist (`tests/test_investigation_security_ast.py`).
"""

from __future__ import annotations

from argparse import ArgumentParser
from json import dumps
from logging import CRITICAL, NullHandler, getLogger
from sys import stderr, stdin
from time import monotonic
from typing import Any, List, Optional
from warnings import simplefilter

from anyio import CapacityLimiter, run, wrap_file
from anyio.to_thread import run_sync
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.shared.exceptions import MCPError
from mcp_types import INVALID_PARAMS, CallToolResult, ListToolsResult, TextContent, Tool

from src.investigation.errors import InvestigationError
from src.investigation.mcp_contracts import (
    SERVER_INSTRUCTIONS,
    TOOL_NAMES,
    tool_definitions,
)
from src.investigation.mcp_disclosure import (
    CLASSIFICATIONS,
    PROFILES,
    DisclosureGateError,
    DisclosureGateway,
    check_startup_gate,
)
from src.investigation.neo4j_adapter import open_investigation_read_port
from src.investigation.session import create_validated_session

SERVER_NAME = "eggia-investigation"
SERVER_VERSION = "1.0.0"
MAX_FRAME_BYTES = 65_536
MAX_PENDING_CALLS = 5  # one executing and four queued
DEFAULT_WALL_CLOCK_SEC = 15.0
QUERY_TIMEOUT_SEC = 10.0
SERVER_PERSISTED_EDGES = 10
DEFAULT_MAX_CALLS = 100


def _log(line: str) -> None:
    """Write one fixed-format diagnostic line. Never receives arguments or telemetry."""
    stderr.write(f"eggia-mcp: {line}\n")
    stderr.flush()


class _StartupRefused(Exception):
    pass


class _QuietParser(ArgumentParser):
    """Argument parser that never echoes what the operator typed."""

    def error(self, message: str) -> None:
        raise _StartupRefused()

    def exit(self, status: int = 0, message: Optional[str] = None) -> None:
        raise _StartupRefused()


def _parse_command_line(argv: Optional[List[str]]) -> Any:
    parser = _QuietParser(prog="eggia-mcp", add_help=False, allow_abbrev=False)
    parser.add_argument("--routing-domain-id", required=True)
    parser.add_argument("--dataset-classification", choices=CLASSIFICATIONS, default="RESTRICTED")
    parser.add_argument("--disclosure-profile", choices=PROFILES, default="metadata")
    parser.add_argument("--max-wall-clock-sec", type=float, default=DEFAULT_WALL_CLOCK_SEC)
    parser.add_argument("--max-calls", type=int, default=DEFAULT_MAX_CALLS)
    options = parser.parse_args(argv)
    if not (1.0 <= options.max_wall_clock_sec <= 60.0 and 1 <= options.max_calls <= 1000):
        raise _StartupRefused()
    return options


class BoundedStdin:
    """Line reader that ends the stream on an oversize frame instead of buffering it."""

    def __init__(self, raw: Any) -> None:
        self.raw = raw
        self.oversize = False

    def readline(self) -> str:
        if self.oversize:
            return ""
        line = self.raw.readline(MAX_FRAME_BYTES + 1)
        if len(line) > MAX_FRAME_BYTES:
            self.oversize = True
            _log("inbound frame exceeds limit; closing")
            return ""
        return line.decode("utf-8", "replace")


async def serve(gateway: DisclosureGateway, reader: BoundedStdin) -> None:
    """Serve one stdio connection until the client closes stdin."""
    limiter = CapacityLimiter(1)
    pending: List[None] = []

    async def list_tools(context: Any, params: Any) -> ListToolsResult:
        return ListToolsResult(tools=[Tool.model_validate(item) for item in tool_definitions()])

    async def call_tool(context: Any, params: Any) -> CallToolResult:
        name = params.name
        if name not in TOOL_NAMES:
            raise MCPError(code=INVALID_PARAMS, message="Unknown tool")
        started = monotonic()
        try:
            code = gateway.admit()
            if code is None and len(pending) >= MAX_PENDING_CALLS:
                code = "BUSY"
            if code is not None:
                result = gateway.refusal(name, code)
            else:
                pending.append(None)
                try:
                    # The thread is never abandoned: a cancelled call keeps the gate until
                    # its bounded read finishes, so the toolset is never used concurrently.
                    result = await run_sync(gateway.execute, name, params.arguments, limiter=limiter)
                finally:
                    pending.pop()
        except Exception:
            result = gateway.refusal(name, "INTEGRITY_ERROR")

        text = dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        error = result["error"]
        _log(
            f"call tool={name} status={result['status']} "
            f"code={'-' if error is None else error['code']} "
            f"ms={int((monotonic() - started) * 1000)} bytes={len(text.encode('utf-8'))} "
            f"profile={gateway.profile}"
        )
        return CallToolResult(
            content=[TextContent(type="text", text=text)],
            structured_content=result,
            is_error=result["status"] == "ERROR",
        )

    server = Server(
        SERVER_NAME,
        version=SERVER_VERSION,
        instructions=SERVER_INSTRUCTIONS,
        on_list_tools=list_tools,
        on_call_tool=call_tool,
    )
    # The default middleware records exception text into OpenTelemetry spans.
    server.middleware.clear()

    async with stdio_server(stdin=wrap_file(reader)) as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def _silence_libraries() -> None:
    """No library log or warning may reach stderr: they can carry arguments or telemetry."""
    simplefilter("ignore")
    root = getLogger()
    root.addHandler(NullHandler())
    root.setLevel(CRITICAL + 1)
    for name in ("mcp", "neo4j"):
        logger = getLogger(name)
        logger.addHandler(NullHandler())
        logger.setLevel(CRITICAL + 1)
        logger.propagate = False


def main(argv: Optional[List[str]] = None) -> int:
    try:
        _silence_libraries()
        options = _parse_command_line(argv)
        # The gate runs before any database connection.
        check_startup_gate(options.dataset_classification, options.disclosure_profile)
        with open_investigation_read_port(max_wall_clock_sec=options.max_wall_clock_sec) as port:
            session = create_validated_session(
                port,
                options.routing_domain_id,
                max_wall_clock_sec=options.max_wall_clock_sec,
                read_query_timeout_sec=QUERY_TIMEOUT_SEC,
                max_persisted_edges=SERVER_PERSISTED_EDGES,
            )
            gateway = DisclosureGateway(
                port,
                session,
                profile=options.disclosure_profile,
                max_calls=options.max_calls,
            )
            reader = BoundedStdin(stdin.buffer)
            _log(
                f"ready profile={options.disclosure_profile} "
                f"classification={options.dataset_classification} nonce={gateway.handles.nonce}"
            )
            run(serve, gateway, reader)
        return 1 if reader.oversize else 0
    except _StartupRefused:
        _log("startup failed: invalid arguments")
        return 2
    except DisclosureGateError:
        _log("startup failed: only datasets declared SYNTHETIC may be served")
        return 2
    except InvestigationError as exc:
        _log(f"startup failed: {exc.code.value}")
        return 1
    except KeyboardInterrupt:
        return 130
    except BaseException:
        _log("terminated by an internal error")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
