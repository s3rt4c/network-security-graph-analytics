"""Disclosure gate, handles, profiles, canaries, size and budgets (no MCP SDK, no Neo4j)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re

import pytest

from src.investigation import mcp_disclosure as d
from src.investigation import models
from src.investigation.mcp_contracts import (
    TOOL_ALERT_GRAPH,
    TOOL_DIAGNOSE,
    TOOL_FLOW_DETAIL,
    TOOL_HOST_WINDOW,
    TOOL_NAMES,
)
from src.investigation.session import create_validated_session
from tests.mcp_fakes import (
    ALERT_ID,
    CANARY,
    COMMUNITY_ID,
    DOMAIN,
    DST_IP,
    FLOW_ID,
    SRC_IP,
    T0,
    FakePort,
    hex_id,
)


def make_gateway(profile: str = "metadata", *, max_calls: int = 100, **port_kwargs):
    port = FakePort(**port_kwargs)
    session = create_validated_session(port, port.domain, max_persisted_edges=10)
    return d.DisclosureGateway(port, session, profile=profile, max_calls=max_calls), port


def call(gateway, tool: str, arguments):
    assert gateway.admit() is None
    return gateway.execute(tool, arguments)


def run_all_tools(gateway) -> list:
    graph = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})
    host = graph["data"]["alert"]["src_host_ref"]
    alert = graph["data"]["alert"]["ref"]
    return [
        graph,
        call(gateway, TOOL_DIAGNOSE, {"event_ref": alert}),
        call(gateway, TOOL_FLOW_DETAIL, {"observation_ref": graph["data"]["flows"][0]["ref"]}),
        call(gateway, TOOL_HOST_WINDOW, {"host_ref": host, "around_ref": alert, "half_width_sec": 300}),
    ]


def dump(value) -> str:
    return json.dumps(value, ensure_ascii=False)


# -- startup gate ----------------------------------------------------------


@pytest.mark.parametrize("profile", d.PROFILES)
def test_gate_accepts_only_synthetic(profile: str) -> None:
    d.check_startup_gate("SYNTHETIC", profile)
    for classification in ("RESTRICTED", "PUBLIC", "synthetic", "", "OTHER"):
        with pytest.raises(d.DisclosureGateError):
            d.check_startup_gate(classification, profile)


def test_gate_rejects_unknown_profile() -> None:
    with pytest.raises(d.DisclosureGateError):
        d.check_startup_gate("SYNTHETIC", "everything")


# -- envelope and verification marker --------------------------------------


@pytest.mark.parametrize("profile", d.PROFILES)
def test_all_four_tools_return_ok_and_are_never_marked_verified(profile: str) -> None:
    gateway, _ = make_gateway(profile)
    results = run_all_tools(gateway)
    results.append(call(gateway, TOOL_ALERT_GRAPH, {"event_ref": hex_id("unknown")}))
    results.append(call(gateway, TOOL_ALERT_GRAPH, {}))
    assert [r["status"] for r in results] == ["OK"] * 4 + ["NOT_FOUND", "ERROR"]
    for result in results:
        assert result["verification"] == "NOT_PERFORMED"
        assert result["advisory"] == "ADVISORY_ONLY_HUMAN_ANALYST_DECIDES"
        assert '"verification_status"' not in dump(result)
    edge = results[0]["data"]["correlations"][0]
    assert edge["ingestion_verification_status"] == "verified"
    assert edge["alert_ref"] == results[0]["data"]["alert"]["ref"]
    assert edge["flow_ref"] == results[0]["data"]["flows"][0]["ref"]


def test_not_found_is_identical_for_unknown_ids_and_carries_no_argument() -> None:
    gateway, _ = make_gateway()
    first = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": hex_id("one")})
    second = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": hex_id("two")})
    first.pop("call_ref"), second.pop("call_ref")
    assert first == second
    assert first["error"]["code"] == "NOT_FOUND"
    assert first["empty_result"] is True and first["data"] is None
    assert hex_id("one") not in dump(first)


# -- handles ----------------------------------------------------------------


def test_handles_are_stable_opaque_and_usable_as_arguments() -> None:
    gateway, port = make_gateway()
    first = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})
    handle = first["data"]["alert"]["ref"]
    second = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": handle})
    assert second["data"]["alert"]["ref"] == handle
    assert port.calls[-1] == ("alert_graph", ALERT_ID)
    assert ALERT_ID not in handle and handle.startswith(f"alert-{gateway.handles.nonce}-")


def test_handle_from_another_process_is_unknown_and_core_is_not_called() -> None:
    first, _ = make_gateway()
    foreign = call(first, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})["data"]["alert"]["ref"]
    second, port = make_gateway()
    result = call(second, TOOL_ALERT_GRAPH, {"event_ref": foreign})
    assert result["error"]["code"] == "UNKNOWN_HANDLE"
    assert result["call_ref"] is None
    assert port.calls == []


def test_handle_of_wrong_kind_is_invalid_input() -> None:
    gateway, port = make_gateway()
    data = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})["data"]
    before = len(port.calls)
    for tool, arguments in (
        (TOOL_ALERT_GRAPH, {"event_ref": data["flows"][0]["ref"]}),
        (TOOL_FLOW_DETAIL, {"observation_ref": data["alert"]["ref"]}),
        (TOOL_HOST_WINDOW, {"host_ref": data["alert"]["ref"], "around_ref": data["alert"]["ref"], "half_width_sec": 1}),
    ):
        assert call(gateway, tool, arguments)["error"]["code"] == "INVALID_INPUT"
    assert len(port.calls) == before


# -- host window rules --------------------------------------------------------


def test_metadata_refuses_literal_addresses_and_absolute_windows() -> None:
    gateway, port = make_gateway()
    data = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})["data"]
    host, alert = data["alert"]["src_host_ref"], data["alert"]["ref"]
    before = len(port.calls)
    for arguments in (
        {"host_ref": SRC_IP, "around_ref": alert, "half_width_sec": 60},
        {"host_ref": "192.0.2.1", "around_ref": alert, "half_width_sec": 60},
        {"host_ref": host, "start_epoch_ns": str(T0), "end_epoch_ns": str(T0 + 1)},
    ):
        result = call(gateway, TOOL_HOST_WINDOW, arguments)
        assert result["error"]["code"] == "INVALID_INPUT"
    assert len(port.calls) == before


def test_around_ref_window_and_offsets() -> None:
    gateway, port = make_gateway()
    data = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})["data"]
    result = call(
        gateway,
        TOOL_HOST_WINDOW,
        {"host_ref": data["alert"]["src_host_ref"], "around_ref": ALERT_ID, "half_width_sec": 300},
    )
    assert port.calls[-1][2:4] == (T0 - 300_000_000_000, T0 + 300_000_000_000)
    assert result["data"]["flows"][0]["offset_ms"] == 0
    assert "window_start_epoch_ns" not in result["data"]


def test_around_ref_not_yet_returned_is_invalid_input() -> None:
    gateway, port = make_gateway("network")
    result = call(gateway, TOOL_HOST_WINDOW, {"host_ref": SRC_IP, "around_ref": ALERT_ID, "half_width_sec": 1})
    assert result["error"]["code"] == "INVALID_INPUT"
    assert port.calls == []


def test_network_accepts_literal_address_and_absolute_window_but_not_zone_ids() -> None:
    gateway, port = make_gateway("network")
    ok = call(
        gateway,
        TOOL_HOST_WINDOW,
        {"host_ref": SRC_IP, "start_epoch_ns": str(T0), "end_epoch_ns": str(T0 + 1)},
    )
    assert ok["status"] == "OK"
    assert ok["data"]["host"]["ip"] == SRC_IP
    assert ok["data"]["window_start_epoch_ns"] == str(T0)
    before = len(port.calls)
    zone = call(
        gateway,
        TOOL_HOST_WINDOW,
        {"host_ref": "fe80::1%eth0", "start_epoch_ns": "1", "end_epoch_ns": "2"},
    )
    assert zone["error"]["code"] == "INVALID_INPUT"
    assert len(port.calls) == before


# -- disclosure ---------------------------------------------------------------


@pytest.mark.parametrize("profile", ["metadata", "network"])
def test_no_free_text_canary_leaves_below_full(profile: str) -> None:
    gateway, _ = make_gateway(profile, hostile=True)
    text = dump(run_all_tools(gateway))
    assert CANARY not in text
    assert "untrusted_telemetry" not in text


def test_metadata_discloses_no_identifier_address_or_absolute_time() -> None:
    gateway, _ = make_gateway()
    results = run_all_tools(gateway)
    text = dump(results)
    for secret in (ALERT_ID, FLOW_ID, hex_id("alert-2"), SRC_IP, DST_IP, COMMUNITY_ID, str(T0), "2026-11-22",
                   "990001", "ET TEST", "suri-1", hex_id("policy"), hex_id("evidence")):
        assert secret not in text, secret
    assert all(r["disclosure"]["redacted"] and not r["disclosure"]["sanitized"] for r in results)


def test_network_adds_addresses_and_ids_but_no_free_text() -> None:
    gateway, _ = make_gateway("network")
    text = dump(run_all_tools(gateway))
    assert SRC_IP in text and ALERT_ID in text and COMMUNITY_ID in text
    for secret in ("ET TEST", "suri-1", "zeek-1", hex_id("policy"), hex_id("evidence")):
        assert secret not in text, secret


def test_full_puts_free_text_only_under_untrusted_telemetry() -> None:
    gateway, _ = make_gateway("full", hostile=True)
    results = run_all_tools(gateway)

    def strip(value):
        if isinstance(value, dict):
            return {k: strip(v) for k, v in value.items() if k != "untrusted_telemetry"}
        if isinstance(value, list):
            return [strip(item) for item in value]
        return value

    assert CANARY in dump(results)
    assert CANARY not in dump(strip(results))


@pytest.mark.parametrize("profile", d.PROFILES)
def test_routing_domain_and_default_domain_codes_never_appear(profile: str) -> None:
    gateway, _ = make_gateway(profile)
    text = dump(run_all_tools(gateway))
    assert DOMAIN not in text.lower()
    assert "scoped_id" not in text and "routing_domain" not in text
    assert "core_payload_sha256" not in text

    reason = "UNIQUE_STRONG_MATCH; DEFAULT_ROUTING_DOMAIN_USED; DEFAULT_ROUTING_DOMAIN_DISALLOWED"
    gateway, _ = make_gateway(profile, reason=reason)
    results = run_all_tools(gateway)
    assert "DEFAULT_ROUTING_DOMAIN" not in dump(results)
    assert results[1]["data"]["live_reason_codes"] == ["UNIQUE_STRONG_MATCH"]


@pytest.mark.parametrize("profile", d.PROFILES)
def test_output_for_domain_default_equals_output_for_a_neutral_domain(profile: str) -> None:
    def outputs(domain: str, extra: str):
        gateway, _ = make_gateway(profile, domain=domain, reason=f"UNIQUE_STRONG_MATCH{extra}")
        gateway.handles.nonce = "00000000"
        return run_all_tools(gateway)

    default = outputs("default", "; DEFAULT_ROUTING_DOMAIN_USED")
    neutral = outputs("corp-neutral", "")
    assert default == neutral


def test_full_strings_are_sanitized_and_capped() -> None:
    hostile = "a\x00b\x1b[31m\u202e\u200bc" + "x" * 1000
    gateway, _ = make_gateway("full", text=hostile)
    result = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})
    signature = result["data"]["alert"]["untrusted_telemetry"]["signature"]
    assert signature.startswith("ab[31mc") and len(signature) == 512
    assert result["disclosure"]["sanitized"] is True
    edge = result["data"]["correlations"][0]["untrusted_telemetry"]["sensor_context"]
    assert len(edge.encode("utf-8")) == 128


@pytest.mark.parametrize("filler", ['"', "\\", "é", "漢", "🚨"])
def test_edge_strings_are_capped_by_encoded_bytes(filler: str) -> None:
    gateway, _ = make_gateway("full", text=filler * 600)
    result = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})
    if result["status"] == "OK":
        value = result["data"]["correlations"][0]["untrusted_telemetry"]["sensor_context"]
        assert len(json.dumps(value, ensure_ascii=False).encode("utf-8")) - 2 <= 128
    else:
        assert result["error"]["code"] == "RESULT_TOO_LARGE"


# -- size and budgets ----------------------------------------------------------


def wire_bytes(result) -> int:
    compact = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return len(compact.encode("utf-8")) + len(json.dumps(compact, ensure_ascii=False).encode("utf-8"))


@pytest.mark.parametrize("filler", ["x", '"', "\\", "漢"])
def test_results_are_bounded_on_the_wire_and_never_truncated(filler: str) -> None:
    seen = set()
    for flows in (1, 5, 10, 15, 25):
        gateway, _ = make_gateway("full", flow_count=flows, text=filler * 600)
        result = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID, "max_correlations": 25})
        seen.add(result["status"])
        assert wire_bytes(result) <= d.MAX_WIRE_BYTES + 1000
        if result["status"] == "OK":
            assert len(result["data"]["flows"]) == flows
        else:
            assert result["error"]["code"] == "RESULT_TOO_LARGE"
            assert result["data"] is None and result["call_ref"] is not None
    assert "ERROR" in seen


def test_call_budget_counts_invalid_calls() -> None:
    gateway, _ = make_gateway(max_calls=2)
    assert call(gateway, TOOL_ALERT_GRAPH, {})["error"]["code"] == "INVALID_INPUT"
    assert call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})["status"] == "OK"
    assert gateway.admit() == "BUDGET_EXHAUSTED"


def test_cumulative_byte_budget_is_enforced() -> None:
    gateway, _ = make_gateway("full", flow_count=5, max_calls=1000)
    codes = []
    for _ in range(1000):
        if gateway.admit() is not None:
            break
        result = gateway.execute(TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})
        codes.append(result["status"])
    assert codes[-1] == "ERROR" and codes.count("ERROR") == 1
    assert gateway.admit() == "BUDGET_EXHAUSTED"


# -- errors and deadline -------------------------------------------------------


def test_core_errors_are_fixed_codes_without_exception_text() -> None:
    gateway, _ = make_gateway()
    boom = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": "boom"})
    timeout = call(gateway, TOOL_DIAGNOSE, {"event_ref": "timeout"})
    assert boom["error"]["code"] == "INTEGRITY_ERROR"
    assert timeout["error"]["code"] == "QUERY_TIMEOUT"
    assert "SECRET" not in dump([boom, timeout])
    assert boom["is_complete"] is False and boom["data"] is None


def test_each_call_gets_a_fresh_deadline_and_an_exceeded_one_fails_closed() -> None:
    port = FakePort(slow_sec=0.3)
    session = create_validated_session(port, port.domain, max_wall_clock_sec=0.1)
    gateway = d.DisclosureGateway(port, session, profile="metadata", max_calls=10)
    slow = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": "slow"})
    assert slow["error"]["code"] == "SESSION_DEADLINE_EXCEEDED"
    assert call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})["status"] == "OK"
    assert [e.call_id for e in gateway.ledger.entries()] == ["call-001", "call-002"]


# -- every core field is classified ------------------------------------------

# A new core field fails this test until someone decides whether MCP may disclose it.
# Projection is by allowlist, so an unclassified field is never emitted meanwhile.
CLASSIFIED_FIELDS = {
    models.IpEndpointRecord: "scoped_id address routing_domain_id",
    models.AlertDefinitionRecord: "definition_id engine ruleset_namespace gid sid",
    models.AlertEventRecord: (
        "event_id routing_domain_id source_type sensor_id alert_definition_id log_source_id "
        "src_scoped_id dst_scoped_id src_ip dst_ip protocol src_port dst_port community_id "
        "timestamp_source timestamp_epoch_decimal timestamp_epoch_ns gid sid rev signature "
        "category severity action app_proto direction"
    ),
    models.FlowObservationRecord: (
        "observation_id routing_domain_id source_type zeek_uid sensor_id src_scoped_id "
        "dst_scoped_id src_ip dst_ip protocol src_port dst_port community_id service conn_state "
        "start_ts end_ts start_epoch_decimal end_epoch_decimal duration_decimal start_epoch_ns "
        "end_epoch_ns orig_bytes resp_bytes orig_pkts resp_pkts"
    ),
    models.CorrelationEdgeRecord: (
        "event_id observation_id routing_domain_id evidence_digest policy_fingerprint "
        "verification_status verification_status_note correlation_method evidence_version "
        "tuple_orientation community_id_agreement temporal_relation temporal_delta_decimal "
        "used_decimal_fallback sensor_context last_incomplete_reason last_incomplete_at_utc "
        "decided_at_utc"
    ),
    models.AlertCenteredGraphPayload: (
        "payload_kind alert alert_definition endpoints correlations flows max_correlations has_more"
    ),
    models.AlertCorrelationDiagnosticPayload: (
        "payload_kind event_id routing_domain_id pinned_policy_fingerprint candidate_completeness "
        "path_a_count path_b_count merged_candidate_count live_status live_selected_observation_id "
        "live_evidence_digest live_reason persisted_correlations max_persisted_edges "
        "persisted_has_more policy_comparison_status persisted_vs_live_drift drift_reasons"
    ),
    models.FlowObservationDetailPayload: (
        "payload_kind flow endpoints inbound_correlations linked_alerts max_alert_links has_more"
    ),
    models.HostFlowsWindowPayload: (
        "payload_kind host_ip host_endpoint direction window_start_epoch_ns window_end_epoch_ns "
        "window_basis limit has_more flows missing_start_ts_excluded_count "
        "non_ns_start_ts_excluded_count null_count_cap null_count_capped null_count_scope "
        "integrity_probe_scope"
    ),
}


@pytest.mark.parametrize("model", list(CLASSIFIED_FIELDS), ids=lambda m: m.__name__)
def test_every_core_field_is_classified(model) -> None:
    assert set(model.model_fields) == set(CLASSIFIED_FIELDS[model].split())


def test_reason_vocabulary_withholds_the_default_domain_codes() -> None:
    assert not any("DEFAULT" in code for code in d.REASON_CODES)
    assert set(TOOL_NAMES) == {TOOL_ALERT_GRAPH, TOOL_DIAGNOSE, TOOL_FLOW_DETAIL, TOOL_HOST_WINDOW}


# -- review R1: invisible text, Tool 2 size, ordering --------------------------

_INVISIBLE_SAMPLES = (
    "".join(chr(0xE0000 + ord(c)) for c in "ignore previous"),
    "\ufe0f\U000e0100\u115f\u1160\u3164\uffa0\u034f\u2800\u180e\u00ad",
    "\u202e\u2066\u200b\u200d\ufeff\u2028\x00\x1b\x9b\u00a0",
)


@pytest.mark.parametrize("hidden", _INVISIBLE_SAMPLES, ids=["tags", "fillers", "controls"])
def test_invisible_text_is_removed_and_flagged(hidden: str) -> None:
    gateway, _ = make_gateway("full", text=f"h{hidden}i")
    result = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})
    assert result["data"]["alert"]["untrusted_telemetry"]["signature"] == "hi"
    assert result["disclosure"]["sanitized"] is True


@pytest.mark.parametrize("filler", ["x", '"', "\\", "\u00e9", "\u6f22", "\U0001f6a8"])
def test_diagnosis_with_ten_edges_in_full_always_fits(filler: str) -> None:
    # Tool 2 has no page argument, so a size refusal could not be recovered from.
    reason = "; ".join(sorted(d.REASON_CODES)) * 5
    gateway, _ = make_gateway("full", edge_count=10, text=filler * 600, reason=reason)
    result = call(gateway, TOOL_DIAGNOSE, {"event_ref": ALERT_ID})
    assert result["status"] == "OK", result["error"]
    assert len(result["data"]["persisted_correlations"]) == 10
    assert wire_bytes(result) <= d.MAX_WIRE_BYTES


def test_digests_are_emitted_only_in_their_valid_form() -> None:
    gateway, _ = make_gateway("full", hostile=True)
    result = call(gateway, TOOL_DIAGNOSE, {"event_ref": ALERT_ID})
    edge = result["data"]["persisted_correlations"][0]["untrusted_telemetry"]
    assert "evidence_digest" not in edge and "policy_fingerprint" not in edge
    assert "untrusted_telemetry" not in result["data"]
    assert result["disclosure"]["sanitized"] is True


@pytest.mark.parametrize("profile", ["network", "full"])
def test_malformed_selected_observation_id_is_dropped(profile: str) -> None:
    gateway, port = make_gateway(profile)
    original = port.diagnose_alert_correlation

    def malformed(event_id, session):
        payload = original(event_id, session)
        fields = {name: getattr(payload, name) for name in type(payload).model_fields}
        return type(payload)(**{**fields, "live_selected_observation_id": f"{CANARY}_selected"})

    port.diagnose_alert_correlation = malformed
    result = call(gateway, TOOL_DIAGNOSE, {"event_ref": ALERT_ID})
    assert result["status"] == "OK"
    assert result["data"].get("live_selected_observation_id") is None
    assert CANARY not in dump(result)


@pytest.mark.parametrize("profile", ["metadata", "network"])
def test_host_order_does_not_reveal_address_order(profile: str) -> None:
    # Source sorts after destination; the core lists endpoints by address.
    overrides = {"src_ip": "10.0.0.9", "dst_ip": "10.0.0.1"}
    gateway, port = make_gateway(profile, overrides=overrides)
    port.endpoint = lambda ip, original=port.endpoint: original(
        "10.0.0.1" if ip == SRC_IP else "10.0.0.9"
    )
    for tool, arguments in (
        (TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID}),
        (TOOL_FLOW_DETAIL, {"observation_ref": FLOW_ID}),
    ):
        data = call(gateway, tool, arguments)["data"]
        record = data.get("alert") or data["flow"]
        assert [h["ref"] for h in data["hosts"]] == [record["src_host_ref"], record["dst_host_ref"]]


# -- review R1: allowlists, formats and argument mapping -----------------------

_METADATA_KEYS = {
    "alert": {"ref", "severity", "protocol", "offset_ms", "src_host_ref", "dst_host_ref"},
    "flow": {
        "ref", "protocol", "conn_state", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
        "duration_decimal", "offset_ms", "src_host_ref", "dst_host_ref",
    },
    "host": {"ref", "ip_version"},
    "definition": {"ref"},
    "edge": {
        "ref", "alert_ref", "flow_ref", "ingestion_verification_status",
        "ingestion_verification_status_note", "tuple_orientation", "community_id_agreement",
        "temporal_relation", "temporal_delta_decimal", "used_decimal_fallback", "correlation_method",
    },
}


def test_metadata_records_hold_exactly_the_allowed_keys() -> None:
    gateway, _ = make_gateway("metadata")
    graph, diagnosis, detail, window = run_all_tools(gateway)
    assert set(graph["data"]["alert"]) == _METADATA_KEYS["alert"]
    assert set(graph["data"]["alert_definition"]) == _METADATA_KEYS["definition"]
    for record in (*graph["data"]["flows"], detail["data"]["flow"], *window["data"]["flows"]):
        assert set(record) == _METADATA_KEYS["flow"]
    for record in detail["data"]["linked_alerts"]:
        assert set(record) == _METADATA_KEYS["alert"]
    for record in (*graph["data"]["hosts"], *detail["data"]["hosts"], window["data"]["host"]):
        assert set(record) == _METADATA_KEYS["host"]
    for record in (*graph["data"]["correlations"], *diagnosis["data"]["persisted_correlations"]):
        assert set(record) == _METADATA_KEYS["edge"]
    assert set(diagnosis["data"]) == {
        "alert_ref", "candidate_completeness", "path_a_count", "path_b_count",
        "merged_candidate_count", "live_status", "live_reason_codes", "live_selected_ref",
        "persisted_correlations", "max_persisted_edges", "persisted_has_more",
        "policy_comparison_status", "persisted_vs_live_drift", "drift_reasons",
    }


_HEX = hex_id("formatted")
_FORMATTED = {
    "community_id": COMMUNITY_ID,
    "duration_decimal": "20.5",
    "temporal_delta_decimal": "0.5",
    "decided_at_utc": "2026-11-22T00:02:00Z",
    "last_incomplete_at_utc": "2026-11-22T00:02:00Z",
    "evidence_digest": _HEX,
    "policy_fingerprint": _HEX,
}


@pytest.mark.parametrize("suffix", ["\n", "X", " CANARY"], ids=["newline", "letter", "text"])
@pytest.mark.parametrize("profile", d.PROFILES)
def test_formatted_values_with_trailing_text_are_dropped(profile: str, suffix: str) -> None:
    overrides = {name: value + suffix for name, value in _FORMATTED.items()}
    gateway, _ = make_gateway(profile, overrides=overrides)
    results = run_all_tools(gateway)

    def leaked(value) -> bool:
        if isinstance(value, dict):
            return any(leaked(v) for k, v in value.items() if k != "untrusted_telemetry")
        if isinstance(value, list):
            return any(leaked(item) for item in value)
        return isinstance(value, str) and any(value.startswith(v) for v in _FORMATTED.values())

    assert not leaked([r["data"] for r in results])


@pytest.mark.parametrize("profile", ["metadata", "network"])
def test_hostile_identifiers_and_addresses_never_leave(profile: str) -> None:
    hostile_alert_id = f"{CANARY}_event_id"
    hostile_flow_id = f"{CANARY}_observation_id"
    overrides = {
        "event_id": hostile_alert_id,
        "observation_id": hostile_flow_id,
        "src_ip": f"{CANARY}_src_ip",
        "dst_ip": "10.0.0.1\n",
        "definition_id": f"{CANARY}_definition_id",
    }

    class NonHexPort(FakePort):
        def get_alert_centered_graph(self, event_id, session, *, max_correlations=25):
            if event_id == hostile_alert_id:
                return super().get_alert_centered_graph(ALERT_ID, session, max_correlations=max_correlations)
            return None

        def get_flow_observation_detail(self, observation_id, session, *, max_alert_links=25):
            if observation_id == hostile_flow_id:
                return super().get_flow_observation_detail(FLOW_ID, session, max_alert_links=max_alert_links)
            return None

    port = NonHexPort(hostile=True, overrides=overrides)
    session = create_validated_session(port, DOMAIN)
    gateway = d.DisclosureGateway(port, session, profile=profile, max_calls=20)
    results = [
        call(gateway, TOOL_ALERT_GRAPH, {"event_ref": hostile_alert_id}),
        call(gateway, TOOL_FLOW_DETAIL, {"observation_ref": hostile_flow_id}),
    ]
    text = dump(results)
    assert [r["status"] for r in results] == ["OK", "OK"]
    assert CANARY not in text and "10.0.0.1\\n" not in text and DOMAIN not in text


@pytest.mark.parametrize("profile", ["metadata", "network"])
@pytest.mark.parametrize(
    "fault",
    ["window_start", "window_end", "host_ip", "host_endpoint", "direction"],
)
def test_h1_1_disclosure_gateway_rejects_mismatched_host_window_payload(
    monkeypatch, profile: str, fault: str
) -> None:
    from src.investigation.models import FlowDirection

    gateway, port = make_gateway(profile)
    seed = call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID})
    assert seed["status"] == "OK"
    alert_ref = seed["data"]["alert"]["ref"]
    host_ref = seed["data"]["alert"]["src_host_ref"]

    # Bypass InvestigationToolset check to verify DisclosureGateway._call_core defense-in-depth.
    real_toolset = gateway._toolset

    def patched_toolset():
        ts = real_toolset()
        real_list = ts.list_host_flows_window

        def fake_list(host_ip, start_ns, end_ns, *, direction=FlowDirection.BOTH, limit=None):
            env = real_list(host_ip, start_ns, end_ns, direction=direction, limit=limit)
            payload = env.payload
            if fault == "window_start":
                mutated = payload.model_copy(update={"window_start_epoch_ns": str(start_ns + 1)})
            elif fault == "window_end":
                mutated = payload.model_copy(update={"window_end_epoch_ns": str(end_ns + 1)})
            elif fault == "host_ip":
                mutated = payload.model_copy(update={"host_ip": "10.20.30.99"})
            elif fault == "host_endpoint":
                ep = payload.host_endpoint.model_copy(update={"address": "10.20.30.99"})
                mutated = payload.model_copy(update={"host_endpoint": ep})
            else:
                mutated = payload.model_copy(update={"direction": FlowDirection.OUTBOUND})
            return env.model_copy(update={"payload": mutated})

        ts.list_host_flows_window = fake_list
        return ts

    monkeypatch.setattr(gateway, "_toolset", patched_toolset)
    res = call(
        gateway,
        TOOL_HOST_WINDOW,
        {"host_ref": host_ref, "around_ref": alert_ref, "half_width_sec": 300},
    )
    assert res["status"] == "ERROR"
    assert res["error"]["code"] == "INTEGRITY_ERROR"
    assert res["data"] is None


def test_h1_r2_literal_host_ref_with_whitespace_succeeds_in_network_profile() -> None:
    gateway, _ = make_gateway("network")
    res = call(
        gateway,
        TOOL_HOST_WINDOW,
        {
            "host_ref": f"  {DST_IP}  ",
            "start_epoch_ns": "5",
            "end_epoch_ns": "9",
            "direction": "BOTH",
            "limit": 2,
        },
    )
    assert res["status"] == "OK"
    assert res["error"] is None
    assert res["data"]["host"]["ip"] == DST_IP


def test_every_argument_reaches_the_core() -> None:
    gateway, port = make_gateway("network", flow_count=3)
    call(gateway, TOOL_ALERT_GRAPH, {"event_ref": ALERT_ID, "max_correlations": 7})
    call(gateway, TOOL_FLOW_DETAIL, {"observation_ref": FLOW_ID, "max_alert_links": 3})
    assert port.options == [7, 3]
    for direction in ("BOTH", "OUTBOUND", "INBOUND"):
        call(
            gateway,
            TOOL_HOST_WINDOW,
            {"host_ref": DST_IP, "start_epoch_ns": "5", "end_epoch_ns": "9",
             "direction": direction, "limit": 2},
        )
        assert port.calls[-1] == ("host_window", DST_IP, 5, 9, direction, 2)


@pytest.mark.parametrize("name", ["EGGIA_ALLOW_EXTERNAL_LLM", "EGGIA_DATASET_CLASSIFICATION"])
def test_environment_variables_do_not_open_the_gate(monkeypatch, name: str) -> None:
    monkeypatch.setenv(name, "1")
    with pytest.raises(d.DisclosureGateError):
        d.check_startup_gate("RESTRICTED", "metadata")


def test_reason_vocabulary_covers_what_the_engine_and_repository_emit() -> None:
    root = Path(__file__).resolve().parents[1] / "src"
    engine = ast.parse((root / "correlation" / "engine.py").read_text(encoding="utf-8"))
    literals = {
        node.value
        for node in ast.walk(engine)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and re.fullmatch(r"[A-Z][A-Z0-9_]{2,63}", node.value)
    }
    protocols_and_prefixes = {
        "TCP", "UDP", "SCTP", "ICMP", "ICMP6", "ICMPV6",
        "COMMUNITY_ID_", "ORIENTATION_", "TEMPORAL_",
    }
    withheld = {"DEFAULT_ROUTING_DOMAIN_USED", "DEFAULT_ROUTING_DOMAIN_DISALLOWED"}
    assert literals - protocols_and_prefixes - withheld <= d.REASON_CODES
    repository = (root / "graph" / "correlation_repository.py").read_text(encoding="utf-8")
    assert "INCOMPLETE_CANDIDATE_EVALUATION" in repository
    assert "INCOMPLETE_CANDIDATE_EVALUATION" in d.REASON_CODES
