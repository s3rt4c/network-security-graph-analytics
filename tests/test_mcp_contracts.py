"""T-SCHEMA and T-ARGS: constant tool definitions and strict argument validation."""

from __future__ import annotations

import pytest

from src.investigation import mcp_contracts as c
from src.investigation.errors import InvestigationErrorCode

_REF = "a" * 64


def test_exactly_four_read_only_tools_with_closed_schemas() -> None:
    tools = c.tool_definitions()
    assert [t["name"] for t in tools] == [
        "get_alert_centered_graph",
        "diagnose_alert_correlation",
        "get_flow_observation_detail",
        "list_host_flows_window",
    ]
    for tool in tools:
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False
        assert "$ref" not in str(schema) and "null" not in str(schema)
        assert tool["annotations"] == {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        }
        assert "not a verified investigation" in tool["description"]
    assert "verification is NOT_PERFORMED" in c.SERVER_INSTRUCTIONS


def test_no_tool_argument_can_select_trust_settings() -> None:
    forbidden = ("domain", "profile", "classification", "query", "cypher", "uri", "password", "timeout")
    for tool in c.tool_definitions():
        for name in tool["inputSchema"]["properties"]:
            assert not any(word in name for word in forbidden), name


def test_tool_definitions_are_constant_copies() -> None:
    first = c.tool_definitions()
    first[0]["inputSchema"]["properties"].clear()
    first[0]["annotations"]["readOnlyHint"] = False
    second = c.tool_definitions()
    assert "event_ref" in second[0]["inputSchema"]["properties"]
    assert second[0]["annotations"]["readOnlyHint"] is True


def test_every_core_error_code_has_a_fixed_message() -> None:
    for code in InvestigationErrorCode:
        assert c.ERROR_MESSAGES[code.value]
    for code in ("UNKNOWN_HANDLE", "BUSY", "BUDGET_EXHAUSTED", "RESULT_TOO_LARGE"):
        assert c.ERROR_MESSAGES[code]


def test_defaults_are_applied() -> None:
    assert c.parse_arguments(c.TOOL_ALERT_GRAPH, {"event_ref": _REF}) == {
        "event_ref": _REF,
        "max_correlations": 10,
    }
    assert c.parse_arguments(c.TOOL_FLOW_DETAIL, {"observation_ref": _REF})["max_alert_links"] == 10
    window = c.parse_arguments(
        c.TOOL_HOST_WINDOW, {"host_ref": "h", "around_ref": _REF, "half_width_sec": 60}
    )
    assert window["limit"] == 20 and window["direction"] == "BOTH"


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        (c.TOOL_ALERT_GRAPH, None),
        (c.TOOL_ALERT_GRAPH, []),
        (c.TOOL_ALERT_GRAPH, {}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": ""}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": "a" * 513}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": "a\n"}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": "a\x00b"}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": "a\ud800"}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": None}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": 5}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": _REF, "max_correlations": "5"}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": _REF, "max_correlations": 5.0}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": _REF, "max_correlations": True}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": _REF, "max_correlations": 0}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": _REF, "max_correlations": 26}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": _REF, "routing_domain_id": "other"}),
        (c.TOOL_ALERT_GRAPH, {"event_ref": _REF, "profile": "full"}),
        (c.TOOL_DIAGNOSE, {"event_ref": _REF, "cypher": "MATCH (n) DETACH DELETE n"}),
        (c.TOOL_HOST_WINDOW, {"host_ref": "h"}),
        (c.TOOL_HOST_WINDOW, {"host_ref": "h", "start_epoch_ns": "1"}),
        (c.TOOL_HOST_WINDOW, {"host_ref": "h", "start_epoch_ns": "1", "end_epoch_ns": 2}),
        (c.TOOL_HOST_WINDOW, {"host_ref": "h", "start_epoch_ns": "1\n", "end_epoch_ns": "2"}),
        (c.TOOL_HOST_WINDOW, {"host_ref": "h", "start_epoch_ns": "-1", "end_epoch_ns": "2"}),
        (c.TOOL_HOST_WINDOW, {"host_ref": "h", "start_epoch_ns": "1" * 20, "end_epoch_ns": "2"}),
        (
            c.TOOL_HOST_WINDOW,
            {"host_ref": "h", "start_epoch_ns": "1", "end_epoch_ns": "2", "around_ref": _REF, "half_width_sec": 1},
        ),
        (c.TOOL_HOST_WINDOW, {"host_ref": "h", "around_ref": _REF, "half_width_sec": 43201}),
        (c.TOOL_HOST_WINDOW, {"host_ref": "h", "around_ref": _REF, "half_width_sec": 1, "direction": "both"}),
        (c.TOOL_HOST_WINDOW, {"host_ref": "h", "around_ref": _REF, "half_width_sec": 1, "limit": 51}),
    ],
)
def test_invalid_arguments_are_rejected_without_coercion(tool: str, arguments) -> None:
    with pytest.raises(c.ArgumentError) as info:
        c.parse_arguments(tool, arguments)
    assert str(info.value) == ""
