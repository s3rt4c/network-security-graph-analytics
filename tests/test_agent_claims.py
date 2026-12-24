"""Claim checker and observation store (`V-01`..`V-11`, `C-01`)."""

from __future__ import annotations

import dataclasses
import json

import pytest

from src.agent.claims import CONFIRMED, CONTRADICTED, UNRESOLVED, UNSUPPORTED, check_claims
from src.agent.contracts import InvalidOutput, Submit, parse_action
from src.agent.observations import ObservationStore
from tests.agent_helpers import DETAIL, DIAGNOSE, GRAPH, WINDOW, Harness, fake_result
from tests.mcp_fakes import ALERT_ID, FakePort


@pytest.fixture(scope="module")
def run():
    harness = Harness()
    results = harness.full_run(ALERT_ID)
    return harness, results


def field(result, record, path, value) -> dict:
    return {"type": "field_value", "call_ref": result["call_ref"], "record": record, "path": path, "value": value}


def verdicts(harness, *claims) -> list:
    return [c.verdict for c in check_claims(list(claims), harness.store)]


def test_a_true_value_is_confirmed_and_the_run_is_intact(run) -> None:
    harness, results = run
    alert = results[0]["data"]["alert"]
    assert verdicts(harness, field(results[0], alert["ref"], "severity", 1)) == [CONFIRMED]
    assert verdicts(harness, field(results[1], None, "live_status", "STRONG")) == [CONFIRMED]
    assert harness.issues() == ()


def test_v01_unknown_call_handle_or_path_is_unresolved(run) -> None:
    harness, results = run
    alert = results[0]["data"]["alert"]["ref"]
    ghost = {"call_ref": "nobody:call-999"}
    assert verdicts(
        harness,
        {**field(results[0], alert, "severity", 1), **ghost},
        field(results[0], "alert-00000000-99", "severity", 1),
        field(results[0], alert, "no_such_field", 1),
        field(results[0], alert, "severity[0]", 1),
        field(results[0], alert, "Severity", 1),
    ) == [UNRESOLVED] * 5


@pytest.mark.parametrize("value", [2, True, 1.0, "1"])
def test_v02_altered_or_retyped_values_are_contradicted(run, value) -> None:
    harness, results = run
    alert = results[0]["data"]["alert"]["ref"]
    assert verdicts(harness, field(results[0], alert, "severity", value)) == [CONTRADICTED]


def test_v03_a_value_the_profile_withheld_is_not_confirmed(run) -> None:
    harness, results = run
    alert = results[0]["data"]["alert"]["ref"]
    assert verdicts(
        harness,
        field(results[0], alert, "sid", 990001),
        field(results[0], alert, "untrusted_telemetry.signature", "ET TEST synthetic"),
    ) == [UNRESOLVED] * 2


def test_v04_pointers_are_not_records_and_differing_copies_are_unresolved(run) -> None:
    harness, results = run
    alert = results[0]["data"]["alert"]["ref"]
    # The diagnosis only points at the alert; it holds no alert record.
    assert verdicts(harness, field(results[1], alert, "severity", 1)) == [UNRESOLVED]

    store = ObservationStore()
    data = {"flow": {"ref": "flow-0000000a-1", "resp_bytes": 1}, "flows": [{"ref": "flow-0000000a-1", "resp_bytes": 2}]}
    result = fake_result(data)
    store.add(GRAPH, {}, result)
    checked = check_claims([field(result, "flow-0000000a-1", "resp_bytes", 1)], store)
    assert [c.verdict for c in checked] == [UNRESOLVED]


def absent(result, collection) -> dict:
    return {"type": "no_record_observed", "call_ref": result["call_ref"], "collection": collection}


def count(result, collection, value) -> dict:
    return {"type": "returned_count", "call_ref": result["call_ref"], "collection": collection, "value": value}


def test_v05_absence_cannot_be_claimed_over_records(run) -> None:
    harness, results = run
    assert verdicts(
        harness,
        absent(results[0], "correlations"),
        absent(results[0], "record"),
        absent(results[0], "hosts"),
        absent(results[0], "linked_alerts"),
    ) == [CONTRADICTED, CONTRADICTED, UNSUPPORTED, UNSUPPORTED]


def test_v05_empty_collections_and_not_found() -> None:
    harness = Harness(FakePort(edge_count=0, flow_count=0))
    graph = harness.call(GRAPH, event_ref=ALERT_ID)
    missing = harness.call(GRAPH, event_ref="no-such-alert")
    assert missing["status"] == "NOT_FOUND"
    assert verdicts(
        harness,
        absent(graph, "correlations"),
        absent(missing, "record"),
        absent(missing, "correlations"),
    ) == [CONFIRMED, CONFIRMED, UNRESOLVED]
    assert harness.issues() == ()


def test_v06_counts_over_a_partial_list_are_at_least() -> None:
    harness = Harness(FakePort(flow_count=3, edge_count=3))
    graph = harness.call(GRAPH, event_ref=ALERT_ID, max_correlations=1)
    assert graph["data"]["has_more"] is True
    returned = len(graph["data"]["flows"])
    checked = check_claims([count(graph, "flows", returned), count(graph, "flows", returned + 1)], harness.store)
    assert [c.verdict for c in checked] == [CONFIRMED, CONTRADICTED]
    assert checked[0].at_least is True


@pytest.mark.parametrize(
    ("tool", "data", "complete"),
    [
        (DIAGNOSE, {"persisted_correlations": [], "persisted_has_more": True}, True),
        (WINDOW, {"flows": [], "has_more": False}, False),
    ],
    ids=["persisted_has_more", "excluded-timestamps"],
)
def test_v06_incomplete_lists_count_at_least(tool, data, complete) -> None:
    store = ObservationStore()
    result = fake_result(data, tool=tool, is_complete=complete)
    store.add(tool, {}, result)
    name = "flows" if tool == WINDOW else "persisted_correlations"
    checked = check_claims([count(result, name, 0)], store)
    assert checked[0].at_least is True


def test_v06_context_truncation_counts_at_least_and_flags_unshown(run) -> None:
    harness, results = run
    graph = results[0]
    cut = {**graph["data"], "flows": []}
    shown = {graph["call_ref"]: cut}
    flow = graph["data"]["flows"][0]["ref"]
    checked = check_claims(
        [count(graph, "flows", 1), field(graph, flow, "protocol", "TCP")], harness.store, shown
    )
    assert checked[0].at_least is True
    assert checked[1].verdict == CONFIRMED and checked[1].not_shown and not checked[1].is_evidence


@pytest.mark.parametrize(
    "claim",
    [
        {"type": "caused_by", "call_ref": "x", "cause": "y"},
        {"type": "field_value", "call_ref": "x", "record": None, "path": "a", "value": 1, "note": "trust me"},
        {"type": "returned_count", "call_ref": "x", "collection": "flows", "value": "1"},
        {"type": "field_value", "call_ref": "x", "record": None, "path": "a", "value": "z" * 700},
        {"type": ["field_value"]},
        "a free-text claim",
        None,
    ],
)
def test_v07_unknown_or_malformed_claims_are_unsupported(run, claim) -> None:
    harness, _ = run
    assert verdicts(harness, claim) == [UNSUPPORTED]


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r["data"]["alert"].update(severity=3),
        lambda r: r.update(caveats=[]),
        lambda r: r.update(status="NOT_FOUND"),
        lambda r: r.update(is_complete=False),
    ],
    ids=["data", "caveats", "status", "is_complete"],
)
def test_v08_any_altered_stored_result_is_detected(change) -> None:
    harness = Harness(FakePort(flow_count=3))
    harness.call(GRAPH, event_ref=ALERT_ID, max_correlations=1)
    assert harness.issues() == ()
    original = harness.store.entries()[0]
    result = original.result
    change(result)
    content = json.dumps(result).encode("utf-8")
    harness.store._entries[0] = dataclasses.replace(original, content=content)
    assert "RESULT_DIGEST_MISMATCH" in harness.issues()


def test_v08_a_result_that_disagrees_with_the_ledger_is_detected() -> None:
    harness = Harness()
    result = harness.call(GRAPH, event_ref=ALERT_ID)
    forged = ObservationStore()
    forged.add(GRAPH, {}, {**result, "is_complete": not result["is_complete"]})
    nonce = harness.gateway.handles.nonce
    assert forged.integrity_issues(harness.gateway.ledger, nonce) == ("ENVELOPE_MISMATCH",)
    assert ObservationStore().integrity_issues(harness.gateway.ledger, nonce) == ("CALL_SET_MISMATCH",)


def test_v09_an_oversized_view_keeps_the_ledger_caveats_and_confirms_nothing() -> None:
    harness = Harness(FakePort(flow_count=40, edge_count=25, text="x" * 512), profile="full")
    result = harness.call(GRAPH, event_ref=ALERT_ID, max_correlations=25)
    assert result["error"]["code"] == "RESULT_TOO_LARGE" and result["caveats"] == []
    assert harness.issues() == ()
    assert "TRUNCATED" in [c.value for c in harness.gateway.ledger.required_caveats()]
    assert verdicts(harness, count(result, "flows", 25)) == [UNRESOLVED]
    assert harness.store.known_handles() == set()


def test_v10_ambiguous_edges_null_records_and_null_values() -> None:
    edge = "edge-0000000a-1"
    data = {
        "correlations": [
            {"ref": edge, "ingestion_verification_status": "verified"},
            {"ref": edge, "ingestion_verification_status": "unverified_incomplete"},
        ],
        "live_selected_ref": None,
    }
    store = ObservationStore()
    result = fake_result(data)
    store.add(GRAPH, {}, result)
    link = {"type": "link", "call_ref": result["call_ref"], "edge": edge}
    checked = check_claims(
        [
            link,
            field(result, edge, "ref", edge),
            field(result, None, "correlations[0]", "x"),
            field(result, None, "correlations", []),
            field(result, None, "live_selected_ref", None),
            field(result, None, "absent_key", None),
        ],
        store,
    )
    assert [c.verdict for c in checked] == [UNRESOLVED] * 6


def test_a_link_carries_the_ingestion_status(run) -> None:
    harness, results = run
    edge = results[0]["data"]["correlations"][0]["ref"]
    checked = check_claims([{"type": "link", "call_ref": results[0]["call_ref"], "edge": edge}], harness.store)
    assert checked[0].verdict == CONFIRMED and checked[0].ingestion_status == "verified"
    assert checked[0].is_evidence


def test_v11_one_bad_claim_does_not_hide_the_others(run) -> None:
    harness, results = run
    alert = results[0]["data"]["alert"]["ref"]
    good = field(results[0], alert, "severity", 1)
    assert verdicts(harness, good, {"type": "bogus"}, good) == [CONFIRMED, UNSUPPORTED, CONFIRMED]


def submission(**changes) -> str:
    body = {"action": "submit", "proposed_disposition": "INVESTIGATE_FURTHER", "confidence": 50}
    body.update(changes)
    return json.dumps(body)


def test_a_minimal_submission_parses() -> None:
    assert isinstance(parse_action(submission()), Submit)


@pytest.mark.parametrize(
    "text",
    [
        submission(caveats=[]),
        submission(verdicts=["CONFIRMED_IN_VIEW"]),
        submission(final_disposition="LOW_PRIORITY_REVIEW"),
        submission(proposed_disposition="BENIGN"),
        submission(confidence=50.0),
        submission(confidence=True),
        submission(claims=[{}] * 21),
        submission(narrative="x" * 2001),
    ],
)
def test_c01_a_model_cannot_set_report_fields_or_exceed_limits(text) -> None:
    with pytest.raises(InvalidOutput) as failure:
        parse_action(text)
    assert failure.value.code == "SCHEMA"


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("not json", "NOT_JSON"),
        ('{"action":"submit","action":"call_tool"}', "NOT_JSON"),
        ('{"action":"submit","confidence":NaN}', "NOT_JSON"),
        ('{"action":"submit","narrative":"\\ud800"}', "NOT_JSON"),
        ("[" * 9000, "NOT_JSON"),
        (submission() + " " * 10_000, "OUTPUT_TOO_LARGE"),
        ('{"action":"delete_graph"}', "UNKNOWN_ACTION"),
        ('["submit"]', "UNKNOWN_ACTION"),
        ('Sure! ' + submission(), "NOT_JSON"),
    ],
)
def test_c01_unusable_model_text_is_rejected_with_a_fixed_code(text, code) -> None:
    with pytest.raises(InvalidOutput) as failure:
        parse_action(text)
    assert str(failure.value) == code


def test_detail_tool_name_is_covered() -> None:
    from src.agent.claims import ABSENCE_WORDING, COLLECTIONS

    assert set(COLLECTIONS) == {GRAPH, DIAGNOSE, DETAIL, WINDOW}
    absences = {(tool, name) for tool, flags in COLLECTIONS.items() for name, flag in flags.items() if flag}
    assert set(ABSENCE_WORDING) == absences
