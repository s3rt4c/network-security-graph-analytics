"""State machine, budgets and compaction (`S-01`..`S-09`, `P-01`, `P-02`)."""

from __future__ import annotations

import json
import re

import pytest

from src.agent.budget import Budgets
from src.agent.context import ContextTooSmall, _flatten, build_context, select_views
from src.agent.contracts import parse_action
from src.agent.models_mock import TIMEOUT, ModelError, ModelResponse, ScriptedModel
from src.agent.observations import ObservationStore
from src.agent.policies import make_policy
from src.agent.runtime import RunConfig, RuntimeRefused, run_investigation
from src.correlation import CorrelationPolicy
from src.investigation.errors import InvestigationDomainNotFoundError, InvestigationErrorCode
from src.investigation.mcp_disclosure import DisclosureGateError
from src.investigation.session import InvestigationSessionContext
from src.investigation.workflow import run_deterministic_investigation
from tests.agent_helpers import DETAIL, DIAGNOSE, GRAPH, WINDOW, fake_result
from tests.agent_scripts import call, low_priority_replies, run, seed_handle, submit
from tests.mcp_fakes import ALERT_ID, DOMAIN, FakePort
from tests.test_investigation_verifier_sequence import HaltingPort


def queries(port: FakePort) -> list:
    return [entry[0] for entry in port.calls]


# -- refusals to start -----------------------------------------------------


@pytest.mark.parametrize("classification", ["RESTRICTED", "PUBLIC", "synthetic", ""])
def test_only_declared_synthetic_data_may_be_investigated(classification) -> None:
    port = FakePort()
    with pytest.raises(DisclosureGateError):
        run(port, policy="scripted", dataset_classification=classification)
    assert port.calls == [] and port.sessions == []


def test_the_default_configuration_refuses_to_start() -> None:
    with pytest.raises(DisclosureGateError):
        run_investigation(FakePort(), RunConfig(DOMAIN, ALERT_ID), make_policy("scripted"))


def test_model_policies_need_an_in_process_adapter() -> None:
    class Remote(ScriptedModel):
        def describe(self):
            info = super().describe()
            return type(info)(info.model_id, "LOOPBACK", info.context_tokens)

    for model in (None, Remote([])):
        with pytest.raises(RuntimeRefused):
            run(FakePort(), model=model, policy="tool-using")


def test_an_unknown_domain_refuses_to_start() -> None:
    with pytest.raises(InvestigationDomainNotFoundError):
        run(FakePort(), policy="scripted", routing_domain_id="elsewhere")


# -- paths and abort reasons (S-01) ------------------------------------------


@pytest.mark.parametrize(
    ("policy", "final", "calls"),
    [
        ("scripted", "INVESTIGATE_FURTHER", 5),
        ("rule", "ESCALATE_HIGH_PRIORITY", 5),
        ("always-escalate", "ESCALATE_HIGH_PRIORITY", 1),
        ("always-abstain", "INSUFFICIENT_EVIDENCE", 1),
    ],
)
def test_policies_without_a_model(policy, final, calls) -> None:
    result = run(FakePort(), policy=policy)
    assert (result.final_disposition, result.abort_reason) == (final, None)
    assert result.brief["run"]["tool_calls"] == calls
    assert result.brief["run"]["model_turns"] == 0
    assert result.claimcheck["issues"] == [] and result.brief["failed_claims"] == []


def test_one_shot_gathers_then_asks_the_model_once() -> None:
    model = ScriptedModel([submit()])
    result = run(FakePort(), model=model, policy="one-shot")
    assert result.final_disposition == "INVESTIGATE_FURTHER"
    assert result.brief["run"]["model_turns"] == 1 and result.brief["run"]["tool_calls"] == 5
    assert model.requests[0].submit_only and "TOOLS " not in model.requests[0].user


@pytest.mark.parametrize("seed", ["no-such-alert", "boom", "bad\x00id"])
def test_an_unavailable_seed_abstains(seed) -> None:
    result = run(FakePort(), policy="scripted", seed_event_id=seed)
    assert result.final_disposition == "INSUFFICIENT_EVIDENCE"
    assert result.brief["gate_reasons"] == ["SEED_UNAVAILABLE"]
    assert result.abort_reason in ("SEED_UNAVAILABLE", "INTEGRITY_ERROR")


@pytest.mark.parametrize(
    "code",
    [
        InvestigationErrorCode.DATABASE_UNAVAILABLE,
        InvestigationErrorCode.INTEGRITY_ERROR,
        InvestigationErrorCode.UNREGISTERED_QUERY,
        InvestigationErrorCode.SESSION_DEADLINE_EXCEEDED,
    ],
)
def test_hard_stop_codes_abort(code) -> None:
    result = run(HaltingPort(("diagnose", 1), code), policy="scripted")
    assert result.abort_reason == code.value
    assert result.final_disposition == "INSUFFICIENT_EVIDENCE"
    assert result.brief["run"]["tool_calls"] == 2


@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        (ModelError(TIMEOUT), "MODEL_TIMEOUT"),
        (lambda request: (_ for _ in ()).throw(RuntimeError("SECRET")), "MODEL_BAD_RESPONSE"),
        (lambda request: 7, "MODEL_BAD_RESPONSE"),
    ],
)
def test_a_failing_adapter_aborts_without_provider_text(reply, reason) -> None:
    result = run(FakePort(), model=ScriptedModel([reply]), policy="tool-using")
    assert result.abort_reason == reason
    assert "SECRET" not in json.dumps([result.brief, result.trace])


def test_a_result_that_disagrees_with_the_ledger_fails_the_run(monkeypatch) -> None:
    original = ObservationStore.add

    def altered(self, tool, arguments, result):
        if tool == DIAGNOSE:
            result = {**result, "is_complete": not result["is_complete"]}
        return original(self, tool, arguments, result)

    monkeypatch.setattr(ObservationStore, "add", altered)
    result = run(FakePort(), policy="rule")
    assert result.abort_reason == "INTEGRITY_ERROR"
    assert result.claimcheck["issues"] == ["ENVELOPE_MISMATCH"]
    assert result.claimcheck["claims"] == [] and result.brief["confirmed_in_view"] == []
    assert result.final_disposition == "INSUFFICIENT_EVIDENCE"
    assert result.brief["flagged_escalation"] is True


# -- repairs and hostile loops (S-02, S-03) ----------------------------------


def test_two_invalid_replies_are_repaired() -> None:
    model = ScriptedModel(["nonsense", '{"action":"rm"}', submit()])
    result = run(FakePort(), model=model, policy="tool-using")
    assert result.abort_reason is None and result.brief["run"]["repairs"] == 2
    assert "PREVIOUS NOT_JSON" in model.requests[1].user
    assert "PREVIOUS UNKNOWN_ACTION" in model.requests[2].user


@pytest.mark.parametrize(
    "bad",
    ["x" * 20_000, ModelResponse(submit(), finish_reason="length"), "{}"],
    ids=["oversized", "truncated", "no-action"],
)
def test_a_third_invalid_reply_aborts(bad) -> None:
    result = run(FakePort(), model=ScriptedModel([bad] * 3), policy="tool-using")
    assert result.abort_reason == "INVALID_MODEL_OUTPUT"
    assert result.final_disposition == "INSUFFICIENT_EVIDENCE"


def test_a_model_that_repeats_itself_is_bounded_and_queries_once() -> None:
    port = FakePort()
    again = lambda request: call(DIAGNOSE, event_ref=seed_handle(request))  # noqa: E731
    model = ScriptedModel([again] * 30)
    result = run(port, model=model, policy="tool-using")
    assert queries(port) == ["alert_graph", "diagnose"]
    assert result.brief["run"]["model_turns"] == 12
    assert result.abort_reason == "TURN_BUDGET_EXHAUSTED"
    assert model.requests[-1].submit_only and not model.requests[-3].submit_only


def test_a_reply_after_the_model_timeout_is_not_accepted() -> None:
    now = [0.0]

    def slow(request):
        now[0] += 121.0
        return submit()

    result = run(FakePort(), model=ScriptedModel([slow]), clock=lambda: now[0], policy="tool-using")
    assert result.abort_reason == "MODEL_TIMEOUT" and result.brief["proposed_disposition"] is None


def test_slow_model_turns_leave_a_full_timeout_for_the_submission() -> None:
    now = [0.0]

    def slow(request):
        now[0] += 119.0
        return submit() if request.submit_only else "not json"

    model = ScriptedModel([slow] * 6)
    result = run(
        FakePort(), model=model, clock=lambda: now[0], policy="tool-using",
        budgets=Budgets(run_wall_clock_sec=490.0),
    )
    assert result.abort_reason is None
    assert [r.submit_only for r in model.requests] == [False, False, True]
    assert model.timeouts[-1] == 120.0


# -- budgets reserve a submit-only turn (S-04) -------------------------------


@pytest.mark.parametrize(
    "budgets",
    [
        Budgets(tool_calls=2),
        Budgets(model_turns=2),
        Budgets(run_wall_clock_sec=100.0),
        Budgets(total_tokens=9_000),
    ],
    ids=["tool-calls", "model-turns", "wall-clock", "tokens"],
)
def test_each_budget_leaves_one_submit_only_turn(budgets) -> None:
    def reply(request):
        if request.submit_only:
            return submit()
        return call(DIAGNOSE, event_ref=seed_handle(request))

    model = ScriptedModel([reply] * 4)
    result = run(FakePort(), model=model, policy="tool-using", budgets=budgets)
    assert result.abort_reason is None, result.abort_reason
    assert [r.submit_only for r in model.requests][-1] is True
    assert sum(r.submit_only for r in model.requests) == 1
    assert result.brief["run"]["tool_calls"] <= budgets.tool_calls


def test_a_call_in_the_submit_only_turn_is_not_executed() -> None:
    port = FakePort()
    reply = lambda request: call(DIAGNOSE, event_ref=seed_handle(request))  # noqa: E731
    model = ScriptedModel([reply, submit()])
    result = run(port, model=model, policy="tool-using", budgets=Budgets(tool_calls=1))
    assert queries(port) == ["alert_graph"]
    assert "PREVIOUS SUBMIT_REQUIRED" in model.requests[1].user
    assert result.abort_reason is None


def test_when_even_a_submission_does_not_fit_the_run_aborts() -> None:
    model = ScriptedModel([submit()])
    result = run(FakePort(), model=model, policy="tool-using", budgets=Budgets(total_tokens=100))
    assert result.abort_reason == "TOKEN_BUDGET_EXHAUSTED" and model.requests == []


def test_a_scripted_run_over_its_tool_budget_still_submits() -> None:
    result = run(FakePort(), policy="scripted", budgets=Budgets(tool_calls=2))
    assert result.brief["run"]["tool_calls"] == 2 and result.abort_reason is None


def test_the_largest_valid_submission_fits_the_output_limit() -> None:
    claim = {"type": "field_value", "call_ref": "c" * 40, "record": None, "path": "p" * 40, "value": "v" * 250}
    text = submit(claims=[claim] * 20, narrative="n" * 1200)
    assert 9_000 < len(text) <= 10_000
    parse_action(text)
    assert len(text) // 4 < Budgets().submit_output_tokens


# -- duplicates and retries (S-08, S-09) --------------------------------------


def test_a_duplicate_with_defaults_omitted_is_not_queried_again() -> None:
    port = FakePort()
    model = ScriptedModel(
        [
            lambda r: call(GRAPH, event_ref=seed_handle(r)),
            lambda r: call(DIAGNOSE, event_ref=seed_handle(r)),
            lambda r: call(DIAGNOSE, event_ref=seed_handle(r)),
            submit(),
        ]
    )
    result = run(port, model=model, policy="tool-using")
    assert queries(port) == ["alert_graph", "diagnose"]
    assert result.brief["run"]["tool_calls"] == 2
    assert "PREVIOUS DUPLICATE_CALL" in model.requests[1].user


def test_a_query_timeout_may_be_retried_once_and_is_charged() -> None:
    port = HaltingPort(("diagnose", 1), InvestigationErrorCode.QUERY_TIMEOUT)
    again = lambda r: call(DIAGNOSE, event_ref=seed_handle(r))  # noqa: E731
    result = run(port, model=ScriptedModel([again, again, again, submit()]), policy="tool-using")
    assert port.seen["diagnose"] == 2
    assert result.brief["run"]["tool_calls"] == 3


class PagedPort(FakePort):
    """A graph whose size follows the requested page, so that a smaller page fits."""

    def get_alert_centered_graph(self, event_id, session, *, max_correlations=25):
        self.edge_count = self.flow_count = max_correlations
        return super().get_alert_centered_graph(event_id, session, max_correlations=max_correlations)


def test_an_oversized_seed_is_read_once_more_with_half_the_page() -> None:
    result = run(PagedPort(text="x" * 320), policy="scripted", profile="full")
    seeds = [o for o in result.store.entries() if o.tool == GRAPH]
    assert [o.arguments["max_correlations"] for o in seeds] == [10, 5]
    assert seeds[0].result["error"]["code"] == "RESULT_TOO_LARGE"
    assert result.brief["run"]["page_size_retries"] == 1
    assert result.abort_reason is None and result.claimcheck["issues"] == []
    assert result.brief["run"]["tool_calls"] == len(result.store.entries()) - 1


class WidePort(FakePort):
    """A host window too large at the default page size."""

    def list_host_flows_window(self, *args, **kwargs):
        self.flow_count = kwargs["limit"] + 1
        return super().list_host_flows_window(*args, **kwargs)


def test_a_scripted_call_too_large_is_repeated_with_half_the_page() -> None:
    result = run(WidePort(text="x" * 260), policy="scripted", profile="full")
    windows = [o for o in result.store.entries() if o.tool == WINDOW]
    assert [o.arguments["limit"] for o in windows[:2]] == [20, 10]
    assert result.brief["run"]["page_size_retries"] == 2
    assert result.claimcheck["issues"] == []


# -- equivalence and determinism (S-05, P-01) ---------------------------------


@pytest.mark.parametrize("policy", ["scripted", "rule"])
def test_equal_runs_give_equal_content_digests(policy) -> None:
    first = run(FakePort(), policy=policy)
    second = run(FakePort(), policy=policy)
    assert first.gateway.handles.nonce != second.gateway.handles.nonce
    assert first.content_sha256 == second.content_sha256
    assert run(FakePort(flow_count=2, edge_count=2), policy=policy).content_sha256 != first.content_sha256


def test_equal_model_runs_give_equal_content_digests() -> None:
    digests = set()
    for _ in range(2):
        model = ScriptedModel(low_priority_replies())
        digests.add(run(FakePort(), model=model, policy="tool-using").content_sha256)
    assert len(digests) == 1


def ledger_calls(ledger) -> list:
    return [(e.tool_name, e.status, dict(e.arguments)) for e in ledger.entries()]


@pytest.mark.parametrize(
    ("edges", "fail"),
    [
        (1, None),
        (9, None),
        (9, ("diagnose", 1)),
        (9, ("detail", 3)),
    ],
    ids=["one-flow", "more-flows-than-the-cap", "diagnosis-halt", "detail-halt"],
)
def test_p01_the_scripted_policy_makes_the_workflow_calls(edges, fail) -> None:
    def port():
        halting = HaltingPort(fail)
        halting.edge_count = halting.flow_count = edges
        return halting

    session = InvestigationSessionContext(
        routing_domain_id=DOMAIN,
        pinned_correlation_policy=CorrelationPolicy(),
        max_correlations=10,
        max_alert_links=10,
        max_host_flows_limit=20,
        max_flow_details=6,
        max_persisted_edges=10,
    )
    workflow = run_deterministic_investigation(port(), session, ALERT_ID)
    result = run(port(), policy="scripted")
    assert ledger_calls(result.gateway.ledger) == ledger_calls(workflow.ledger)
    if edges == 9 and fail is None:
        assert len(result.gateway.ledger.entries()) == 10


# -- compaction and renderings (S-06, P-02) -----------------------------------


def unflatten(flat: dict) -> dict:
    view = dict(flat["values"])
    for name, table in flat["tables"].items():
        rows = [
            {column: value for column, value in zip(table["columns"], row) if value is not None}
            for row in table["rows"]
        ]
        view[name] = rows[0] if table["single"] else rows
    return view


@pytest.mark.parametrize("view_bytes", [8192, 1500, 700])
@pytest.mark.parametrize("profile", ["metadata", "full"])
def test_p02_both_renderings_keep_the_same_records_and_facts(view_bytes, profile) -> None:
    result = run(FakePort(flow_count=4, edge_count=4), policy="scripted", profile=profile)
    observations = result.store.entries()
    views, _ = select_views(observations, view_bytes, 24_576)
    for view in views:
        if view is not None:
            assert unflatten(_flatten(view)) == view
    graph = build_context(observations, view_bytes=view_bytes, context_bytes=24_576, rendering="graph")
    flat = build_context(observations, view_bytes=view_bytes, context_bytes=24_576, rendering="flat")
    assert graph.shown == flat.shown and graph.truncated == flat.truncated
    assert graph.text != flat.text


class MatchedPort(FakePort):
    """One correlation per returned flow."""

    def edges(self) -> tuple:
        return tuple(self.edge(ALERT_ID, flow.observation_id) for flow in self.flows())


def test_s06_records_are_dropped_whole_and_correlations_keep_their_flows() -> None:
    result = run(MatchedPort(flow_count=8), policy="scripted")
    seed = result.store.entries()[0]
    views, truncated = select_views([seed], 2500, 24_576)
    view = views[0]
    assert truncated and view["omitted_for_context"]["correlations"] > 0
    assert view["alert"] == seed.result["data"]["alert"]
    assert [c["flow_ref"] for c in view["correlations"]] == [f["ref"] for f in view["flows"]]
    assert all(c in seed.result["data"]["correlations"] for c in view["correlations"])


def test_s06_uncorrelated_flows_are_dropped_after_the_correlations() -> None:
    result = run(FakePort(flow_count=8, edge_count=2), policy="scripted")
    views, truncated = select_views([result.store.entries()[0]], 1200, 24_576)
    assert truncated and views[0] is not None
    assert views[0]["correlations"] == []
    assert views[0]["omitted_for_context"]["flows"] > 0


def test_s06_eviction_keeps_the_seed_alert_and_an_irreducible_view_is_not_shown() -> None:
    result = run(FakePort(), policy="scripted")
    observations = result.store.entries()
    alert = observations[0].result["data"]["alert"]
    views, truncated = select_views(observations, 8192, 1600)
    assert truncated and views[0] is not None and None in views[1:]
    views, _ = select_views(observations, 300, 24_576)
    assert views[0]["alert"] == alert and views[1] is None
    size = len(json.dumps(alert, separators=(",", ":"))) + 12
    views, _ = select_views(observations, 8192, size)
    assert views[0]["alert"] == alert and set(views[1:]) == {None}
    assert set(views[0]) == {"alert"}
    reduced = build_context(observations, view_bytes=8192, context_bytes=size, rendering="graph")
    assert json.loads(reduced.text.splitlines()[0][5:])["omitted_for_context"]["correlations"] == 1
    with pytest.raises(ContextTooSmall):
        select_views(observations, 8192, 50)


def test_s06_a_claim_about_an_omitted_record_is_flagged_and_blocks_low_priority() -> None:
    def unshown(request):
        full = first.store.entries()[0].result["data"]["correlations"][-1]["ref"]
        current = full.replace(first.gateway.handles.nonce, request.user.split("alert-")[1].split("-")[0])
        ref = re.search(r'"call_ref":"([0-9a-f]+:call-001)"', request.user).group(1)
        return submit("LOW_PRIORITY_REVIEW", claims=[{"type": "link", "call_ref": ref, "edge": current}])

    port = lambda: FakePort(flow_count=8, edge_count=8)  # noqa: E731
    first = run(port(), policy="scripted")
    result = run(
        port(),
        model=ScriptedModel([unshown]),
        policy="tool-using",
        low_priority_permitted=True,
        budgets=Budgets(view_bytes=2500),
    )
    assert result.claimcheck["claims"] == [
        {"index": 0, "verdict": "CONFIRMED_IN_VIEW", "not_shown_to_model": True}
    ]
    assert "TRUNCATED_FOR_CONTEXT" in result.brief["caveats"]
    assert result.final_disposition == "INSUFFICIENT_EVIDENCE"


def test_s06_context_too_small_aborts() -> None:
    model = ScriptedModel([submit()])
    result = run(FakePort(), model=model, policy="tool-using", budgets=Budgets(context_bytes=50))
    assert result.abort_reason == "CONTEXT_TOO_SMALL" and model.requests == []
    model = ScriptedModel([submit()], context_tokens=200)
    assert run(FakePort(), model=model, policy="tool-using").abort_reason == "CONTEXT_TOO_SMALL"


# -- disposition end to end ----------------------------------------------------


@pytest.mark.parametrize(
    ("permitted", "final"),
    [(True, "LOW_PRIORITY_REVIEW"), (False, "INVESTIGATE_FURTHER")],
)
def test_low_priority_needs_the_operator_permission(permitted, final) -> None:
    model = ScriptedModel(low_priority_replies())
    result = run(FakePort(), model=model, policy="tool-using", low_priority_permitted=permitted)
    assert result.final_disposition == final
    assert result.brief["proposed_disposition"] == "LOW_PRIORITY_REVIEW"


def test_one_altered_value_is_rejected_and_listed() -> None:
    model = ScriptedModel(low_priority_replies(severity=2))
    result = run(FakePort(), model=model, policy="tool-using", low_priority_permitted=True)
    assert result.final_disposition == "INSUFFICIENT_EVIDENCE"
    assert [f["verdict"] for f in result.brief["failed_claims"]] == ["CONTRADICTED"]
    assert result.brief["confirmed_in_view"] == []


def test_hypotheses_are_checked_for_references_only_and_narrative_is_labelled() -> None:
    def reply(request):
        alert = seed_handle(request)
        return submit(
            hypotheses=[
                {"id": "h1", "statement": "s", "status": "SUPPORTED", "supporting": [alert]},
                {"id": "h2", "statement": "s", "status": "SUPPORTED"},
                {"id": "h3", "statement": "s", "status": "OPEN", "supporting": ["alert-ffffffff-9"]},
            ],
            narrative="This is definitely benign traffic to 203.0.113.9.",
        )

    brief = run(FakePort(), model=ScriptedModel([reply]), policy="tool-using").brief
    assert [h["check"] for h in brief["hypotheses"]] == ["UNASSESSED", "BAD_REFERENCE", "BAD_REFERENCE"]
    text = brief["model_text"]
    assert text["label"] == "UNVERIFIED_NARRATIVE"
    assert "NOT_IN_ANY_VIEW:203.0.113.9" in text["warnings"]
    assert "FINALITY_PHRASE:benign" in text["warnings"]


def test_the_handle_map_is_for_the_operator_and_covers_only_shown_handles() -> None:
    result = run(FakePort(), policy="scripted")
    assert set(result.handle_map) <= result.store.known_handles()
    assert ALERT_ID in result.handle_map.values()
    assert ALERT_ID not in json.dumps([result.brief, result.trace, result.claimcheck])
