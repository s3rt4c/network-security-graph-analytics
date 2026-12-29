"""
Real protocol tests of the stdio MCP server over synthetic data (no Neo4j).

Skipped when the optional MCP SDK is absent; `REQUIRE_MCP=1` turns that into a failure.
"""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
import threading
import time

import pytest

if os.environ.get("REQUIRE_MCP") == "1":
    importlib.import_module("mcp")
else:
    pytest.importorskip("mcp")

from tests.mcp_fakes import ALERT_ID, CANARY, DOMAIN, FLOW_ID, SRC_IP, hex_id
from tests.mcp_raw_client import BASE_ARGS, MODERN_META, REPO_ROOT, RawClient

TOOL_NAMES = [
    "get_alert_centered_graph",
    "diagnose_alert_correlation",
    "get_flow_observation_detail",
    "list_host_flows_window",
]


@pytest.mark.parametrize("era", ["modern", "legacy"])
def test_all_four_tools_over_both_protocol_eras(era: str) -> None:
    with RawClient(era=era) as client:
        listed = client.request("tools/list", {})["result"]["tools"]
        assert [t["name"] for t in listed] == TOOL_NAMES
        for tool in listed:
            assert tool["inputSchema"]["additionalProperties"] is False
            assert tool["annotations"]["readOnlyHint"] is True

        graph = client.call("get_alert_centered_graph", {"event_ref": ALERT_ID})["result"]
        assert graph["isError"] is False
        structured = graph["structuredContent"]
        assert json.loads(graph["content"][0]["text"]) == structured
        assert structured["status"] == "OK" and structured["verification"] == "NOT_PERFORMED"

        alert = structured["data"]["alert"]
        results = [
            client.tool("diagnose_alert_correlation", {"event_ref": alert["ref"]}),
            client.tool("get_flow_observation_detail", {"observation_ref": structured["data"]["flows"][0]["ref"]}),
            client.tool(
                "list_host_flows_window",
                {"host_ref": alert["src_host_ref"], "around_ref": alert["ref"], "half_width_sec": 300},
            ),
        ]
        assert [r["status"] for r in results] == ["OK", "OK", "OK"]
        assert client.close() == 0


@pytest.mark.parametrize("era", ["modern", "legacy"])
def test_capabilities_expose_tools_only(era: str) -> None:
    with RawClient(era=era) as client:
        result = client.initialize_result["result"]
        assert set(result["capabilities"]) - {"experimental"} == {"tools"}
        assert result["capabilities"]["tools"]["listChanged"] is False
        assert "NOT_PERFORMED" in result["instructions"]
        for method in ("resources/list", "prompts/list", "completion/complete", "logging/setLevel"):
            assert "error" in client.request(method, {})


@pytest.mark.parametrize("era", ["modern", "legacy"])
def test_protocol_and_argument_errors_are_normalized(era: str) -> None:
    with RawClient(era=era) as client:
        unknown = client.call("run_cypher", {"query": "MATCH (n) DETACH DELETE n"})
        assert unknown["error"]["code"] == -32602 and unknown["error"]["message"] == "Unknown tool"
        for arguments in (
            {},
            {"event_ref": 5},
            {"event_ref": ALERT_ID, "routing_domain_id": "other"},
            {"event_ref": ALERT_ID, "profile": "full"},
            {"event_ref": ALERT_ID, "secret_argument_value": "x"},
        ):
            result = client.call("get_alert_centered_graph", arguments)["result"]
            assert result["isError"] is True
            assert result["structuredContent"]["error"]["code"] == "INVALID_INPUT"
        boom = client.call("get_alert_centered_graph", {"event_ref": "boom"})["result"]
        assert boom["structuredContent"]["error"]["code"] == "INTEGRITY_ERROR"
        missing = client.call("get_alert_centered_graph", {"event_ref": hex_id("foreign")})["result"]
        assert missing["isError"] is False
        assert missing["structuredContent"]["status"] == "NOT_FOUND"
        foreign_handle = client.tool("get_alert_centered_graph", {"event_ref": "alert-00000000-1"})
        assert foreign_handle["error"]["code"] == "UNKNOWN_HANDLE"

        client.send(b"{not json " + CANARY.encode())
        assert client.tool("get_alert_centered_graph", {"event_ref": ALERT_ID})["status"] == "OK"
        assert client.close() == 0
        wire = "".join(client.received)
        for leaked in ("SECRET", "DETACH", "secret_argument_value", "Traceback"):
            assert leaked not in wire and leaked not in client.stderr
        assert CANARY not in client.stderr


def test_stderr_holds_only_fixed_lines_and_stdout_only_protocol() -> None:
    with RawClient(env={"FAKE_HOSTILE": "1"}) as client:
        client.tool("get_alert_centered_graph", {"event_ref": ALERT_ID})
        client.tool("get_alert_centered_graph", {"event_ref": "boom"})
        client.tool("get_alert_centered_graph", {"event_ref": "print"})
        assert client.close() == 0
        lines = [line for line in client.stderr.splitlines() if line != "STRAY-PRINT"]
        assert "STRAY-PRINT" in client.stderr
        assert all(line.startswith(("eggia-mcp: ready ", "eggia-mcp: call ")) for line in lines), lines
        assert len(lines) == 4
        for secret in (ALERT_ID, DOMAIN, CANARY, SRC_IP, "SECRET", "boom"):
            assert secret not in client.stderr, secret


@pytest.mark.parametrize("profile", ["metadata", "network", "full"])
def test_routing_domain_appears_nowhere_on_the_wire_or_stderr(profile: str) -> None:
    with RawClient("--disclosure-profile", profile) as client:
        client.request("tools/list", {})
        graph = client.tool("get_alert_centered_graph", {"event_ref": ALERT_ID})
        client.tool("diagnose_alert_correlation", {"event_ref": ALERT_ID})
        client.tool("get_flow_observation_detail", {"observation_ref": FLOW_ID})
        client.tool(
            "list_host_flows_window",
            {"host_ref": graph["data"]["alert"]["src_host_ref"], "around_ref": ALERT_ID, "half_width_sec": 1},
        )
        client.tool("get_alert_centered_graph", {"event_ref": "boom"})
        client.tool("get_alert_centered_graph", {"event_ref": hex_id("nothing")})
        client.close()
        everything = "".join(client.received) + client.stderr
        assert DOMAIN not in everything.lower()
        assert "DEFAULT_ROUTING_DOMAIN" not in everything


def test_concurrency_is_bounded_and_excess_calls_are_busy() -> None:
    with RawClient(env={"FAKE_SLOW_SEC": "0.5"}) as client:
        ids = [
            client.post("tools/call", {"name": "get_alert_centered_graph", "arguments": {"event_ref": "slow"}})
            for _ in range(8)
        ]
        responses = {}
        while len(responses) < len(ids):
            message = client.read()
            responses[message["id"]] = message["result"]["structuredContent"]
        codes = [responses[i]["error"]["code"] if responses[i]["error"] else "OK" for i in ids]
        assert codes.count("BUSY") == 3, codes
        assert codes.count("NOT_FOUND") == 5, codes
        assert client.close() == 0


def test_cancelled_call_gets_no_response_and_the_server_stays_usable() -> None:
    with RawClient(env={"FAKE_SLOW_SEC": "4.0"}) as client:
        slow = client.post("tools/call", {"name": "get_alert_centered_graph", "arguments": {"event_ref": "slow"}})
        time.sleep(0.3)
        client.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": slow}})
        started = time.monotonic()
        after = client.post("tools/call", {"name": "get_alert_centered_graph", "arguments": {"event_ref": ALERT_ID}})
        message = client.read()
        assert message["id"] == after
        assert message["result"]["structuredContent"]["status"] == "OK"
        # The gate stays held until the abandoned read finishes.
        assert time.monotonic() - started > 1.5
        # The cancelled call was still recorded: this is the second ledger entry.
        assert message["result"]["structuredContent"]["call_ref"].endswith(":call-002")
        assert client.close() == 0
        assert not any(json.loads(line).get("id") == slow for line in client.received)


def test_deadline_exceeded_is_reported_as_a_fixed_code() -> None:
    with RawClient("--max-wall-clock-sec", "1", env={"FAKE_SLOW_SEC": "1.3"}) as client:
        slow = client.tool("get_alert_centered_graph", {"event_ref": "slow"})
        assert slow["error"]["code"] == "SESSION_DEADLINE_EXCEEDED"
        assert client.tool("get_alert_centered_graph", {"event_ref": ALERT_ID})["status"] == "OK"


def test_schemas_are_valid_and_results_conform_in_both_eras() -> None:
    jsonschema = importlib.import_module("jsonschema")
    for era in ("modern", "legacy"):
        with RawClient(era=era) as client:
            tools = {t["name"]: t for t in client.request("tools/list", {})["result"]["tools"]}
            for tool in tools.values():
                jsonschema.Draft202012Validator.check_schema(tool["inputSchema"])
                jsonschema.Draft202012Validator.check_schema(tool["outputSchema"])
            graph = client.tool("get_alert_centered_graph", {"event_ref": ALERT_ID})
            alert = graph["data"]["alert"]
            for name, arguments in (
                ("get_alert_centered_graph", {"event_ref": ALERT_ID}),
                ("get_alert_centered_graph", {"event_ref": hex_id("absent")}),
                ("get_alert_centered_graph", {}),
                ("diagnose_alert_correlation", {"event_ref": ALERT_ID}),
                ("get_flow_observation_detail", {"observation_ref": FLOW_ID}),
                ("list_host_flows_window",
                 {"host_ref": alert["src_host_ref"], "around_ref": alert["ref"], "half_width_sec": 1}),
            ):
                result = client.call(name, arguments)["result"]
                jsonschema.validate(result["structuredContent"], tools[name]["outputSchema"])
                assert json.loads(result["content"][0]["text"]) == result["structuredContent"]


@pytest.mark.parametrize("era", ["modern", "legacy"])
def test_every_core_error_code_and_builtin_error_is_fixed_text(era: str) -> None:
    errors = importlib.import_module("src.investigation.errors")
    cases = {f"code:{c.value}": c.value for c in errors.InvestigationErrorCode}
    # DOMAIN_NOT_FOUND is a startup code; the toolset never records it for a call.
    cases["code:DOMAIN_NOT_FOUND"] = "NOT_FOUND"
    cases.update(
        {
            "builtin:ValueError": "INVALID_INPUT",
            "builtin:TimeoutError": "QUERY_TIMEOUT",
            "builtin:ConnectionError": "DATABASE_UNAVAILABLE",
            "boom": "INTEGRITY_ERROR",
        }
    )
    contracts = importlib.import_module("src.investigation.mcp_contracts")
    with RawClient(era=era) as client:
        for record_id, code in cases.items():
            result = client.call("get_alert_centered_graph", {"event_ref": record_id})["result"]
            error = result["structuredContent"]["error"]
            assert error == {"code": code, "message": contracts.ERROR_MESSAGES[code]}, record_id
            assert result["isError"] is True
        client.close()
        assert "SECRET" not in "".join(client.received) + client.stderr
        assert "Traceback" not in client.stderr


def test_library_logs_and_warnings_never_reach_stderr() -> None:
    with RawClient() as client:
        client.tool("get_alert_centered_graph", {"event_ref": "noisy"})
        client.tool("get_alert_centered_graph", {"event_ref": ALERT_ID})
        client.close()
        assert "LIBRARY-NOISE" not in client.stderr
        assert "LIBRARY-NOISE" not in "".join(client.received)


@pytest.mark.parametrize("era", ["modern", "legacy"])
def test_metadata_refuses_literal_addresses_over_the_protocol(era: str) -> None:
    with RawClient(era=era) as client:
        client.tool("get_alert_centered_graph", {"event_ref": ALERT_ID})
        results = [
            client.tool("list_host_flows_window", {"host_ref": ip, "around_ref": ALERT_ID, "half_width_sec": 1})
            for ip in (SRC_IP, "192.0.2.77")
        ]
        results.append(
            client.tool("list_host_flows_window", {"host_ref": SRC_IP, "start_epoch_ns": "1", "end_epoch_ns": "2"})
        )
        assert [r["error"]["code"] for r in results] == ["INVALID_INPUT"] * 3
        assert all(r["call_ref"] is None for r in results)


def test_idle_longer_than_the_wall_clock_does_not_expire_later_calls() -> None:
    with RawClient("--max-wall-clock-sec", "1") as client:
        time.sleep(1.5)
        assert client.tool("get_alert_centered_graph", {"event_ref": ALERT_ID})["status"] == "OK"


def test_frame_of_exactly_the_limit_is_served() -> None:
    with RawClient() as client:
        message = {"jsonrpc": "2.0", "id": 77, "method": "tools/call",
                   "params": {"name": "get_alert_centered_graph", "arguments": {"event_ref": ""},
                              "_meta": MODERN_META}}
        padding = 65_536 - 1 - len(json.dumps(message).encode())
        message["params"]["arguments"]["event_ref"] = "a" * padding
        frame = json.dumps(message).encode()
        assert len(frame) + 1 == 65_536
        client.send(frame)
        assert client.response(77)["result"]["structuredContent"]["error"]["code"] == "INVALID_INPUT"
        client.send(frame.replace(b'"a', b'"aa', 1))
        assert client.process.wait(timeout=90) == 1


def test_session_limits_and_frame_limit_are_the_reviewed_values(monkeypatch) -> None:
    server_module = importlib.import_module("src.investigation.mcp_server")
    fakes = importlib.import_module("tests.mcp_fakes")
    from contextlib import contextmanager
    from types import SimpleNamespace

    port = fakes.FakePort()
    gateways: list = []

    @contextmanager
    def open_port(**_):
        yield port

    monkeypatch.setattr(server_module, "open_investigation_read_port", open_port)
    monkeypatch.setattr(server_module, "run", lambda serve, gateway, reader: gateways.append(gateway))
    monkeypatch.setattr(server_module, "stdin", SimpleNamespace(buffer=None))
    monkeypatch.setattr(server_module, "_silence_libraries", lambda: None)
    assert server_module.main(list(BASE_ARGS)) == 0
    session = gateways[0]._base_session
    assert session.read_query_timeout_sec == 10.0
    assert session.max_persisted_edges == 10
    assert session.max_wall_clock_sec == 15.0
    assert server_module.MAX_FRAME_BYTES == 65_536
    assert server_module.MAX_PENDING_CALLS == 5


def test_startup_failure_from_the_driver_prints_no_exception_text(monkeypatch, capsys) -> None:
    server_module = importlib.import_module("src.investigation.mcp_server")

    def explode(**_):
        raise RuntimeError("SECRET-driver-detail")

    monkeypatch.setattr(server_module, "open_investigation_read_port", explode)
    monkeypatch.setattr(server_module, "_silence_libraries", lambda: None)
    errors: list = []
    monkeypatch.setattr(server_module, "_log", errors.append)
    assert server_module.main(list(BASE_ARGS)) == 1
    assert errors == ["terminated by an internal error"]
    assert capsys.readouterr().out == ""


def test_a_read_timeout_reports_process_state_and_stderr() -> None:
    """D-02: a silent server must leave enough in the failure to diagnose it."""
    with RawClient() as client:
        with pytest.raises(AssertionError) as failure:
            client.read(timeout=0.2)
    text = str(failure.value)
    assert "still running" in text and "replies received 1" in text
    assert "eggia-mcp: ready" in text
    assert "ready line after " in text and "requests posted 1;" in text
    assert "last send " in text and "pipe readers alive 2/2" in text


@pytest.mark.parametrize("interrupt", [False, True], ids=["read-timeout", "keyboard-interrupt"])
def test_a_failed_constructor_leaves_no_server_or_reader_behind(interrupt: bool) -> None:
    clients: list = []
    raised: list = []

    class Unanswered(RawClient):
        def send(self, message) -> None:
            clients.append(self)  # nothing is sent, so no reply can ever arrive

        def read(self, timeout: float = 90.0) -> dict:
            try:
                if interrupt:
                    raise KeyboardInterrupt
                return super().read(timeout=0.2)
            except BaseException as error:
                raised.append(error)
                raise

    try:
        with pytest.raises(KeyboardInterrupt if interrupt else AssertionError) as failure:
            Unanswered()
        assert failure.value is raised[0]
        assert clients[0].process.poll() is not None
        assert [reader.is_alive() for reader in clients[0]._readers] == [False, False]
    finally:
        for client in clients:
            client.process.kill()


def test_a_ready_line_arriving_during_a_timeout_report_cannot_contradict_it() -> None:
    class LateReady(RawClient):
        late = None

        @property
        def stderr(self) -> str:
            if self.late is not None and self.late.ident is None:
                self.late.start()
                self.late.join(timeout=0.5)
            return super().stderr

    with LateReady() as client:
        deadline = time.monotonic() + 60
        while client._ready_after is None and time.monotonic() < deadline:
            time.sleep(0.01)
        # Forget the real ready line, then let one arrive while the report is being built.
        client.stderr_lines.clear()
        client._ready_after = None
        client.late = threading.Thread(target=client._on_stderr, args=(b"eggia-mcp: ready late\n",))
        with pytest.raises(AssertionError) as failure:
            client.read(timeout=0.2)
        client.late.join(timeout=5)
    assert "ready line never" in str(failure.value)
    assert "eggia-mcp: ready" not in str(failure.value)


def test_call_budget_is_enforced() -> None:
    with RawClient("--max-calls", "2") as client:
        statuses = [client.tool("get_alert_centered_graph", {"event_ref": ALERT_ID}) for _ in range(3)]
        assert [s["status"] for s in statuses] == ["OK", "OK", "ERROR"]
        assert statuses[2]["error"]["code"] == "BUDGET_EXHAUSTED"


def test_eof_with_a_call_in_flight_shuts_down() -> None:
    with RawClient(env={"FAKE_SLOW_SEC": "1.0"}) as client:
        client.post("tools/call", {"name": "get_alert_centered_graph", "arguments": {"event_ref": "slow"}})
        time.sleep(0.3)
        assert client.close() == 0
        assert "Traceback" not in client.stderr


def test_oversize_frame_ends_the_process_without_buffering_it() -> None:
    with RawClient() as client:
        frame = json.dumps(
            {"jsonrpc": "2.0", "id": 99, "method": "tools/call",
             "params": {"name": "get_alert_centered_graph", "arguments": {"event_ref": CANARY * 40_000}}}
        ).encode()
        try:
            client.send(frame)
        except OSError:
            pass
        assert client.process.wait(timeout=90) == 1
        client.close()
        assert "inbound frame exceeds limit" in client.stderr
        assert CANARY not in client.stderr


@pytest.mark.parametrize(
    ("args", "expected", "code"),
    [
        (["--routing-domain-id", DOMAIN], "only datasets declared SYNTHETIC", 2),
        (["--routing-domain-id", DOMAIN, "--dataset-classification", "RESTRICTED"], "only datasets", 2),
        (["--routing-domain-id", DOMAIN, "--dataset-classification", "PUBLIC"], "only datasets", 2),
        (BASE_ARGS + ["--restricted-authorization", "SECRETREF"], "invalid arguments", 2),
        (BASE_ARGS + ["--acknowledge-client-may-forward-data"], "invalid arguments", 2),
        (BASE_ARGS + ["--disclosure-prof", "full"], "invalid arguments", 2),
        (BASE_ARGS + ["--disclosure-profile", "SECRETPROFILE"], "invalid arguments", 2),
        (BASE_ARGS + ["--max-wall-clock-sec", "nan"], "invalid arguments", 2),
        (BASE_ARGS + ["--max-calls", "1001"], "invalid arguments", 2),
        (["--help"], "invalid arguments", 2),
        (["--routing-domain-id", "secret-other-domain", "--dataset-classification", "SYNTHETIC"], "DOMAIN_NOT_FOUND", 1),
    ],
)
def test_startup_refusals_print_one_fixed_line_and_nothing_on_stdout(args, expected: str, code: int) -> None:
    done = subprocess.run(
        [sys.executable, "-m", "tests.mcp_fake_server", *args],
        cwd=REPO_ROOT, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
    )
    error = done.stderr.decode()
    assert done.returncode == code
    assert done.stdout == b""
    assert error.count("\n") == 1 and expected in error, error
    assert "SECRET" not in error.upper() and DOMAIN not in error


def test_unreachable_database_fails_closed_without_connection_details() -> None:
    environment = {
        **os.environ,
        "NEO4J_URI": "bolt://127.0.0.1:1",
        "NEO4J_USERNAME": "secret-user",
        "NEO4J_PASSWORD": "secret-password",
    }
    done = subprocess.run(
        [sys.executable, "-m", "src.investigation.mcp_server", *BASE_ARGS],
        cwd=REPO_ROOT, env=environment, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
    )
    assert done.returncode == 1 and done.stdout == b""
    assert done.stderr.decode().strip() == "eggia-mcp: startup failed: DATABASE_UNAVAILABLE"


def test_server_has_no_middleware_and_no_network_surface(monkeypatch) -> None:
    anyio = importlib.import_module("anyio")
    server_module = importlib.import_module("src.investigation.mcp_server")
    from contextlib import asynccontextmanager

    created: list = []

    class Recording(server_module.Server):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            assert self.middleware, "SDK no longer installs middleware; re-check this control"
            created.append(self)

    @asynccontextmanager
    async def closed_streams(**_):
        send_in, receive_in = anyio.create_memory_object_stream(1)
        send_out, receive_out = anyio.create_memory_object_stream(1)
        await send_in.aclose()
        async with receive_in, send_out, receive_out:
            yield receive_in, send_out

    monkeypatch.setattr(server_module, "Server", Recording)
    monkeypatch.setattr(server_module, "stdio_server", closed_streams)
    anyio.run(server_module.serve, object(), server_module.BoundedStdin(None))
    assert len(created) == 1 and list(created[0].middleware) == []


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_end_to_end_with_the_official_sdk_client(mode: str) -> None:
    anyio = importlib.import_module("anyio")
    client_module = importlib.import_module("mcp.client.client")
    stdio_module = importlib.import_module("mcp.client.stdio")

    async def scenario() -> list:
        parameters = stdio_module.StdioServerParameters(
            command=sys.executable,
            args=["-m", "tests.mcp_fake_server", *BASE_ARGS],
            cwd=str(REPO_ROOT),
            env=dict(os.environ),
        )
        async with client_module.Client(stdio_module.stdio_client(parameters), mode=mode) as client:
            assert [t.name for t in (await client.list_tools()).tools] == TOOL_NAMES
            graph = await client.call_tool("get_alert_centered_graph", {"event_ref": ALERT_ID})
            alert = graph.structured_content["data"]["alert"]
            others = [
                await client.call_tool("diagnose_alert_correlation", {"event_ref": alert["ref"]}),
                await client.call_tool("get_flow_observation_detail", {"observation_ref": FLOW_ID}),
                await client.call_tool(
                    "list_host_flows_window",
                    {"host_ref": alert["src_host_ref"], "around_ref": alert["ref"], "half_width_sec": 60},
                ),
            ]
            return [graph, *others]

    results = anyio.run(scenario)
    assert [r.is_error for r in results] == [False] * 4
    assert {r.structured_content["verification"] for r in results} == {"NOT_PERFORMED"}
