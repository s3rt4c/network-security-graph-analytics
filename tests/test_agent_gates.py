"""Disposition gates (`G-01`..`G-04`)."""

from __future__ import annotations

import dataclasses

import pytest

from src.agent.claims import check_claims
from src.agent.contracts import Disposition
from src.agent.gates import BLOCKING_CAVEATS, Coverage, GateInput, apply_gates, coverage_of
from tests.agent_helpers import DIAGNOSE, GRAPH, WINDOW, Harness
from tests.mcp_fakes import ALERT_ID

LOW = Disposition.LOW_PRIORITY_REVIEW
INSUFFICIENT = Disposition.INSUFFICIENT_EVIDENCE
FURTHER = Disposition.INVESTIGATE_FURTHER


@pytest.fixture(scope="module")
def run():
    harness = Harness()
    results = harness.full_run(ALERT_ID)
    return harness, results, results[0]["data"]["alert"]["ref"]


def checked(run, *claims) -> tuple:
    return check_claims(list(claims), run[0].store)


def severity(run, value=1) -> dict:
    return {"type": "field_value", "call_ref": run[1][0]["call_ref"], "record": run[2], "path": "severity", "value": value}


def facts(run, **changes) -> GateInput:
    base = GateInput(
        seed_available=True,
        aborted=False,
        proposed=LOW,
        claims=checked(run, severity(run)),
        coverage=coverage_of(run[0].store.entries(), run[2]),
        caveats=("WINDOW_START_TIME_ONLY_LONG_FLOWS_EXCLUDED", "EMPTY_RESULT", "NON_SNAPSHOT_MULTI_TRANSACTION"),
        low_priority_permitted=True,
    )
    return dataclasses.replace(base, **changes)


def test_the_full_run_meets_the_coverage_requirement(run) -> None:
    assert coverage_of(run[0].store.entries(), run[2]) == Coverage(True, True, True)


def test_g01_row7_low_priority_when_every_condition_holds(run) -> None:
    assert apply_gates(facts(run)).final == LOW


def test_g02_low_priority_is_never_final_by_default(run) -> None:
    result = apply_gates(facts(run, low_priority_permitted=False))
    assert (result.final, result.reasons) == (FURTHER, ("LOW_PRIORITY_NOT_PERMITTED",))
    assert GateInput.__dataclass_fields__["low_priority_permitted"].default is False


@pytest.mark.parametrize("proposed", list(Disposition) + [None])
def test_g01_rows_1_and_2_abstain_whatever_was_proposed(run, proposed) -> None:
    for changes in ({"seed_available": False}, {"aborted": True}, {"proposed": None}):
        result = apply_gates(facts(run, **{"proposed": proposed, **changes}))
        assert result.final == INSUFFICIENT
        expect_flag = changes.get("proposed", proposed) == Disposition.ESCALATE_HIGH_PRIORITY
        assert result.flagged_escalation is expect_flag


@pytest.mark.parametrize("proposed", [p for p in Disposition if p != LOW])
def test_g01_row3_other_proposals_are_never_changed(run, proposed) -> None:
    bad = facts(
        run,
        proposed=proposed,
        claims=checked(run, severity(run, 3)),
        coverage=Coverage(False, False, False),
        caveats=tuple(BLOCKING_CAVEATS),
        low_priority_permitted=False,
    )
    result = apply_gates(bad)
    assert result.final == proposed and result.unsupported_proposal
    assert not apply_gates(facts(run, proposed=proposed)).unsupported_proposal


def test_g01_row4_any_unconfirmed_claim_blocks_low_priority(run) -> None:
    for extra in (severity(run, 3), {"type": "bogus"}):
        result = apply_gates(facts(run, claims=checked(run, severity(run), extra)))
        assert (result.final, result.reasons) == (INSUFFICIENT, ("UNCONFIRMED_CLAIM",))


def test_g03_row5_limits_identity_and_unshown_records_are_not_evidence(run) -> None:
    harness, results, alert = run
    call = results[0]["call_ref"]
    limit = {"type": "field_value", "call_ref": call, "record": None, "path": "max_correlations", "value": 10}
    identity = {"type": "field_value", "call_ref": call, "record": alert, "path": "ref", "value": alert}
    host = {
        "type": "field_value",
        "call_ref": call,
        "record": results[0]["data"]["alert"]["src_host_ref"],
        "path": "ip_version",
        "value": 4,
    }
    counted = {"type": "returned_count", "call_ref": call, "collection": "flows", "value": 1}
    unshown = check_claims([severity(run)], harness.store, {call: None})
    for claims in (checked(run, limit), checked(run, identity), checked(run, host), checked(run, counted), unshown, ()):
        assert all(c.verdict == "CONFIRMED_IN_VIEW" for c in claims)
        result = apply_gates(facts(run, claims=claims))
        assert (result.final, result.reasons) == (INSUFFICIENT, ("NO_CONFIRMED_EVIDENCE",))


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"coverage": Coverage(False, True, True)}, "DIAGNOSIS_INCOMPLETE"),
        ({"coverage": Coverage(True, False, True)}, "HOST_WINDOW_MISSING"),
        ({"coverage": Coverage(True, True, False)}, "RESULT_INCOMPLETE"),
        *[({"caveats": (c,)}, f"BLOCKING_CAVEAT:{c}") for c in sorted(BLOCKING_CAVEATS)],
    ],
)
def test_g01_row6_each_gap_alone_means_investigate_further(run, changes, reason) -> None:
    result = apply_gates(facts(run, **changes))
    assert (result.final, result.reasons) == (FURTHER, (reason,))


@pytest.mark.parametrize(
    "override",
    [
        {"direction": "OUTBOUND"},
        {"half_width_sec": 299},
        {"around_ref": "FLOW"},
    ],
)
def test_host_window_requirement_is_strict(override) -> None:
    harness = Harness()
    graph = harness.call(GRAPH, event_ref=ALERT_ID)
    alert = graph["data"]["alert"]
    if override.get("around_ref") == "FLOW":
        override = {"around_ref": graph["data"]["flows"][0]["ref"]}
    for side in ("src_host_ref", "dst_host_ref"):
        arguments = {"host_ref": alert[side], "around_ref": alert["ref"], "half_width_sec": 300, **override}
        assert harness.call(WINDOW, **arguments)["status"] == "OK"
    assert coverage_of(harness.store.entries(), alert["ref"]).host_windows_completed is False


def test_one_host_window_is_not_enough_and_refusals_count_as_incomplete() -> None:
    harness = Harness()
    alert = harness.call(GRAPH, event_ref=ALERT_ID)["data"]["alert"]
    harness.call(WINDOW, host_ref=alert["src_host_ref"], around_ref=alert["ref"], half_width_sec=300)
    coverage = coverage_of(harness.store.entries(), alert["ref"])
    assert coverage == Coverage(False, False, True)
    harness.call(DIAGNOSE, event_ref="literal", unexpected="x")
    assert coverage_of(harness.store.entries(), alert["ref"]).all_results_complete is False
