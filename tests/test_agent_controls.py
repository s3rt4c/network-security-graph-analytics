"""
One test per control that an M1 review could remove without any test failing, plus the
review's other findings.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json

import pytest

from src.agent.claims import CONFIRMED, UNRESOLVED, check_claims
from src.agent.contracts import Disposition, InvalidOutput, parse_action
from src.agent.gates import Coverage, GateInput, apply_gates, coverage_of
from src.agent.observations import ObservationStore
from src.investigation.models import canonical_json_bytes, canonical_sha256
from tests.agent_helpers import DIAGNOSE, GRAPH, WINDOW, Harness, fake_result
from tests.mcp_fakes import ALERT_ID, FakePort

LOW = Disposition.LOW_PRIORITY_REVIEW


@pytest.fixture(scope="module")
def run():
    harness = Harness(profile="network")
    results = harness.full_run(ALERT_ID)
    return harness, results


def field(result, record, path, value) -> dict:
    return {"type": "field_value", "call_ref": result["call_ref"], "record": record, "path": path, "value": value}


@pytest.mark.parametrize("path", ["severity[٣]", "ref[٣]", "src_host_ref[٣]", "severity\n", "a..b"])
def test_a_path_outside_the_ascii_grammar_is_unresolved(run, path) -> None:
    harness, results = run
    alert = results[0]["data"]["alert"]
    value = alert.get(path.split("[")[0].strip(), 1)
    checked = check_claims([field(results[0], alert["ref"], path, value)], harness.store)
    assert [c.verdict for c in checked] == [UNRESOLVED]


@pytest.mark.parametrize("path", ["event_id", "community_id", "src_host_ref", "ref"])
def test_identifying_fields_are_confirmed_but_are_not_evidence(run, path) -> None:
    harness, results = run
    alert = results[0]["data"]["alert"]
    checked = check_claims([field(results[0], alert["ref"], path, alert[path])], harness.store)
    assert checked[0].verdict == CONFIRMED and not checked[0].is_evidence


def test_a_uid_is_an_identity_and_not_evidence() -> None:
    store = ObservationStore()
    result = fake_result({"flow": {"ref": "flow-0000000a-1", "zeek_uid": "C1"}})
    store.add(GRAPH, {}, result)
    checked = check_claims([field(result, "flow-0000000a-1", "zeek_uid", "C1")], store)
    assert checked[0].verdict == CONFIRMED and not checked[0].is_evidence


def test_absence_over_a_truncated_empty_list_is_unresolved() -> None:
    store = ObservationStore()
    result = fake_result({"correlations": [], "has_more": True})
    store.add(GRAPH, {}, result)
    claim = {"type": "no_record_observed", "call_ref": result["call_ref"], "collection": "correlations"}
    assert check_claims([claim], store)[0].verdict == UNRESOLVED


def test_telemetry_text_is_never_searched_for_records_or_handles() -> None:
    planted = "flow-0000000a-7"
    store = ObservationStore()
    data = {"alert": {"ref": "alert-0000000a-1", "untrusted_telemetry": {"ref": planted, "x_ref": planted, "n": 1}}}
    result = fake_result(data)
    store.add(GRAPH, {}, result)
    assert store.known_handles() == {"alert-0000000a-1"}
    assert check_claims([field(result, planted, "n", 1)], store)[0].verdict == UNRESOLVED


@pytest.mark.parametrize(
    "claim_of",
    [
        lambda g: {"type": "link", "call_ref": g["call_ref"], "edge": g["data"]["correlations"][0]["ref"]},
        lambda g: field(g, None, "max_correlations", 10),
        lambda g: {"type": "returned_count", "call_ref": g["call_ref"], "collection": "flows", "value": 1},
    ],
    ids=["link", "top-level", "collection"],
)
def test_each_claim_kind_is_flagged_when_it_was_not_shown(run, claim_of) -> None:
    harness, results = run
    graph = results[0]
    claim = claim_of(graph)
    hidden = check_claims([claim], harness.store, {graph["call_ref"]: {"alert": graph["data"]["alert"]}})
    assert hidden[0].verdict == CONFIRMED and hidden[0].not_shown
    visible = check_claims([claim], harness.store, {graph["call_ref"]: graph["data"]})
    assert not visible[0].not_shown


def test_a_not_found_is_shown_only_if_its_call_was_listed() -> None:
    harness = Harness()
    missing = harness.call(GRAPH, event_ref="no-such-alert")
    claim = {"type": "no_record_observed", "call_ref": missing["call_ref"], "collection": "record"}
    assert check_claims([claim], harness.store, {})[0].not_shown
    assert not check_claims([claim], harness.store, {missing["call_ref"]: None})[0].not_shown


# -- coverage ------------------------------------------------------------------


def observed(tool, data, arguments=None, **overrides) -> ObservationStore:
    store = ObservationStore()
    store.add(tool, arguments or {}, fake_result(data, tool=tool, **overrides))
    return store


def window(host="host-a-1", direction="BOTH") -> dict:
    return {"direction": direction, "host": {"ref": host}}


def seed_and_windows(endpoints: dict, windows: list) -> Coverage:
    store = observed(GRAPH, {"alert": {"ref": "alert-s", **endpoints}})
    for data, arguments in windows:
        store.add(WINDOW, arguments, fake_result(data, tool=WINDOW))
    return coverage_of(store.entries(), "alert-s")


CENTRED = {"around_ref": "alert-s", "half_width_sec": 300}
BOTH_ENDS = {"src_host_ref": "host-a-1", "dst_host_ref": "host-b-2"}


def test_coverage_reads_direction_and_host_from_the_returned_data() -> None:
    good = [(window("host-a-1"), CENTRED), (window("host-b-2"), CENTRED)]
    assert seed_and_windows(BOTH_ENDS, good).host_windows_completed
    lying = {**CENTRED, "direction": "BOTH", "host_ref": "host-b-2"}
    for second in (window("host-b-2", "OUTBOUND"), window("host-a-1")):
        assert not seed_and_windows(BOTH_ENDS, [good[0], (second, lying)]).host_windows_completed


def test_a_missing_endpoint_is_never_covered() -> None:
    one = [(window("host-a-1"), CENTRED)]
    assert not seed_and_windows({"src_host_ref": "host-a-1"}, one).host_windows_completed
    assert not seed_and_windows({}, []).host_windows_completed


def test_only_the_seed_alert_graph_and_diagnosis_count() -> None:
    other = observed(GRAPH, {"alert": {"ref": "alert-o", **BOTH_ENDS}})
    for data in (window("host-a-1"), window("host-b-2")):
        other.add(WINDOW, CENTRED, fake_result(data, tool=WINDOW))
    other.add(DIAGNOSE, {}, fake_result({"alert_ref": "alert-o"}, tool=DIAGNOSE))
    assert coverage_of(other.entries(), "alert-s") == Coverage(False, False, True)


def test_an_incomplete_result_is_not_complete_coverage() -> None:
    store = observed(DIAGNOSE, {"alert_ref": "alert-s"}, is_complete=False)
    assert coverage_of(store.entries(), "alert-s") == Coverage(True, False, False)


# -- integrity -----------------------------------------------------------------


def resealed(harness, change) -> tuple:
    """Alter a stored result and recompute its digest, as a faulty runtime might."""
    original = harness.store.entries()[0]
    result = original.result
    change(result)
    content = canonical_json_bytes(result)
    harness.store._entries[0] = dataclasses.replace(
        original, content=content, sha256=hashlib.sha256(content).hexdigest()
    )
    return harness.issues()


def one_call(**port) -> Harness:
    harness = Harness(FakePort(**port))
    harness.call(GRAPH, event_ref=ALERT_ID)
    return harness


@pytest.mark.parametrize(
    ("change", "issue"),
    [
        (lambda r: r["data"]["alert"].update(severity=3), "VIEW_DIGEST_MISMATCH"),
        (lambda r: r.update(tool=DIAGNOSE), "TOOL_MISMATCH"),
        (lambda r: r.update(call_ref="ffffffff:call-001"), "UNKNOWN_CALL"),
        (lambda r: r.update(caveats=[]), "ENVELOPE_MISMATCH"),
        (lambda r: r.update(empty_result=True), "ENVELOPE_MISMATCH"),
        (lambda r: r.update(error={"code": "QUERY_TIMEOUT"}), "ENVELOPE_MISMATCH"),
        (lambda r: r.update(status="ERROR", error={"code": "RESULT_TOO_LARGE"}), "WITHHELD_WITH_DATA"),
        (lambda r: r.update(call_ref=None), "RESULT_WITHOUT_CALL"),
    ],
    ids=["view", "tool", "nonce", "caveats", "empty", "code", "withheld-with-data", "no-call"],
)
def test_each_integrity_comparison_stands_on_its_own(change, issue) -> None:
    harness = one_call(edge_count=1)
    assert harness.issues() == ()
    if issue == "ENVELOPE_MISMATCH" and harness.store.entries()[0].result["caveats"] == []:
        harness = one_call(flow_count=30)
    assert issue in resealed(harness, change)


# -- low priority end to end over the gates ------------------------------------


def test_an_identity_claim_alone_never_reaches_low_priority(run) -> None:
    harness, results = run
    alert = results[0]["data"]["alert"]
    facts = GateInput(
        seed_available=True,
        aborted=False,
        proposed=LOW,
        claims=check_claims([field(results[0], alert["ref"], "event_id", alert["event_id"])], harness.store),
        coverage=Coverage(True, True, True),
        caveats=(),
        low_priority_permitted=True,
    )
    assert apply_gates(facts).final == Disposition.INSUFFICIENT_EVIDENCE


# -- parser limits -------------------------------------------------------------


@pytest.mark.parametrize(
    "arguments",
    ["[" * 30 + "]" * 30, '{"a":' * 1500 + "1" + "}" * 1500],
    ids=["nested", "very-nested"],
)
def test_deeply_nested_output_is_rejected(arguments) -> None:
    text = '{"action":"call_tool","tool":"t","arguments":{"a":' + arguments + "}}"
    with pytest.raises(InvalidOutput):
        parse_action(text)


@pytest.mark.parametrize(
    "item",
    [{"missing_evidence": ["x" * 121]}, {"supporting": ["x" * 81]}, {"contradicting": [""]}],
)
def test_hypothesis_item_lengths_are_limited(item) -> None:
    body = {
        "action": "submit",
        "proposed_disposition": "INVESTIGATE_FURTHER",
        "confidence": 1,
        "hypotheses": [{"id": "h", "statement": "s", "status": "OPEN", **item}],
    }
    with pytest.raises(InvalidOutput):
        parse_action(json.dumps(body))


def test_the_view_digest_check_uses_the_gateway_digest() -> None:
    harness = one_call()
    result = harness.store.entries()[0].result
    assert result["disclosure"]["view_sha256"] == canonical_sha256(result["data"])


def test_a_failed_call_cannot_support_any_claim() -> None:
    store = observed(GRAPH, None, status="ERROR", error={"code": "QUERY_TIMEOUT"})
    call_ref = store.entries()[0].call_ref
    claim = {"type": "returned_count", "call_ref": call_ref, "collection": "no_such_list", "value": 0}
    assert check_claims([claim], store)[0].verdict == UNRESOLVED


def test_an_incomplete_host_window_does_not_cover_its_host() -> None:
    store = observed(GRAPH, {"alert": {"ref": "alert-s", **BOTH_ENDS}})
    store.add(WINDOW, CENTRED, fake_result(window("host-a-1"), tool=WINDOW))
    store.add(WINDOW, CENTRED, fake_result(window("host-b-2"), tool=WINDOW, is_complete=False))
    assert not coverage_of(store.entries(), "alert-s").host_windows_completed


def test_the_tool_of_a_result_without_a_call_is_still_checked() -> None:
    harness = Harness()
    harness.call(GRAPH, event_ref="alert-ffffffff-9")
    assert harness.store.entries()[0].result["call_ref"] is None
    assert "TOOL_MISMATCH" in resealed(harness, lambda r: r.update(tool=DIAGNOSE))
