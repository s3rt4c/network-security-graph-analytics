"""R3-01 and R3-02: the verifier requires the ledger to be the fixed workflow's call sequence."""

from __future__ import annotations

import pytest

from src.correlation import CorrelationPolicy
from src.investigation.errors import InvestigationError, InvestigationErrorCode
from src.investigation.ledger import InvestigationLedger
from src.investigation.models import FlowDirection, VerificationIssueCode
from src.investigation.session import InvestigationSessionContext
from src.investigation.tools import InvestigationToolset
from src.investigation.verifier import DeterministicEvidenceVerifier, _expected_tool_calls_from_ledger
from src.investigation.workflow import run_deterministic_investigation
from tests.mcp_fakes import ALERT_ID, DOMAIN, FLOW_ID, FakePort, hex_id

SEQUENCE_DETAIL = "Ledger tool calls do not follow the fixed workflow sequence."
FLOWS = tuple(sorted([FLOW_ID, hex_id("edge-flow-1"), hex_id("edge-flow-2")]))


class HaltingPort(FakePort):
    """FakePort that raises a chosen core error on the n-th call of one tool."""

    def __init__(self, fail=None, code=InvestigationErrorCode.DATABASE_UNAVAILABLE, **kwargs) -> None:
        super().__init__(edge_count=3, **kwargs)
        self.fail = fail
        self.code = code
        self.seen: dict = {}

    def _maybe(self, tool: str) -> None:
        self.seen[tool] = self.seen.get(tool, 0) + 1
        if self.fail == (tool, self.seen[tool]):
            raise InvestigationError(self.code)

    def get_alert_centered_graph(self, *args, **kwargs):
        self._maybe("graph")
        return super().get_alert_centered_graph(*args, **kwargs)

    def diagnose_alert_correlation(self, *args, **kwargs):
        self._maybe("diagnose")
        return super().diagnose_alert_correlation(*args, **kwargs)

    def get_flow_observation_detail(self, *args, **kwargs):
        self._maybe("detail")
        return super().get_flow_observation_detail(*args, **kwargs)


def _session(**kwargs) -> InvestigationSessionContext:
    return InvestigationSessionContext(
        routing_domain_id=DOMAIN, pinned_correlation_policy=CorrelationPolicy(), **kwargs
    )


def _sequence_issues(report) -> list:
    return [i for i in report.issues if i.detail == SEQUENCE_DETAIL]


@pytest.mark.parametrize(
    ("fail", "code", "cap", "expected_calls"),
    [
        (None, InvestigationErrorCode.DATABASE_UNAVAILABLE, 10, 7),
        (None, InvestigationErrorCode.DATABASE_UNAVAILABLE, 2, 6),
        (("graph", 1), InvestigationErrorCode.QUERY_TIMEOUT, 10, 1),
        (("diagnose", 1), InvestigationErrorCode.DATABASE_UNAVAILABLE, 10, 2),
        (("diagnose", 1), InvestigationErrorCode.QUERY_TIMEOUT, 10, 7),
        (("detail", 1), InvestigationErrorCode.INTEGRITY_ERROR, 10, 3),
        (("detail", 2), InvestigationErrorCode.DATABASE_UNAVAILABLE, 10, 4),
        (("detail", 2), InvestigationErrorCode.QUERY_TIMEOUT, 10, 7),
    ],
)
def test_r3c_fixed_workflow_runs_still_verify(fail, code, cap, expected_calls) -> None:
    bundle = run_deterministic_investigation(HaltingPort(fail, code), _session(max_flow_details=cap), ALERT_ID)
    assert len(bundle.ledger.entries()) == expected_calls
    assert bundle.verification_report.issues == ()


class OddIdPort(FakePort):
    """Correlated observation IDs that the toolset rewrites or rejects when it records them."""

    def __init__(self, ids) -> None:
        super().__init__()
        self.ids = ids

    def edges(self) -> tuple:
        return tuple(self.edge(ALERT_ID, observation_id) for observation_id in self.ids)


@pytest.mark.parametrize(
    "ids",
    [["a", " a"], ["a", " b"], ["x\x01", "y\x02"], ["x\x01", "a"], ["z" * 600, "a"]],
    ids=["same-after-strip", "order-changes", "two-invalid", "invalid-and-valid", "too-long"],
)
def test_r3c_runs_over_irregular_observation_ids_still_verify(ids) -> None:
    bundle = run_deterministic_investigation(OddIdPort(ids), _session(), ALERT_ID)
    assert _sequence_issues(bundle.verification_report) == []
    assert bundle.verification_report.passed


def test_r3c_seed_not_found_still_verifies() -> None:
    bundle = run_deterministic_investigation(HaltingPort(), _session(), "no-such-alert")
    assert len(bundle.ledger.entries()) == 1
    assert bundle.verification_report.issues == ()


def _call(tools: InvestigationToolset, step: str) -> None:
    kind, _, arg = step.partition(":")
    if kind == "t1":
        tools.get_alert_centered_graph(arg or ALERT_ID)
    elif kind == "t2":
        tools.diagnose_alert_correlation(ALERT_ID)
    elif kind == "t3":
        tools.get_flow_observation_detail(FLOWS[int(arg)] if arg.isdigit() else arg)
    else:
        tools.list_host_flows_window(
            "10.20.30.40" if arg == "0" else "10.20.30.50",
            1_795_399_800_000_000_000,
            1_795_400_400_000_000_000,
            direction=FlowDirection.BOTH,
        )


def _verify_forged(steps: list, *, fail=None, cap: int = 10, expected_cap=None):
    """Run `steps` through the real toolset and author a dossier that matches that ledger."""
    baseline = run_deterministic_investigation(HaltingPort(), _session(), ALERT_ID)
    ledger = InvestigationLedger(DOMAIN)
    tools = InvestigationToolset(HaltingPort(fail), _session(), ledger)
    for step in steps:
        _call(tools, step)
    dossier = baseline.dossier.model_copy(
        update={
            "tool_calls": _expected_tool_calls_from_ledger(ledger.entries()),
            "claims": (),
            "max_flow_details": cap,
        }
    )
    return DeterministicEvidenceVerifier().verify(dossier, ledger, expected_max_flow_details=expected_cap)


FULL = ["t1", "t2", "t3:0", "t3:1", "t3:2", "t4:0", "t4:1"]


def test_forged_dossier_helper_accepts_the_real_sequence() -> None:
    assert _sequence_issues(_verify_forged(FULL)) == []


@pytest.mark.parametrize(
    "steps",
    [
        pytest.param([], id="empty-ledger"),
        pytest.param(["t2", "t1", "t3:0", "t3:1", "t3:2", "t4:0", "t4:1"], id="seed-not-first"),
        pytest.param(["t1"] + FULL, id="seed-repeated"),
        pytest.param(["t1", "t2", "t3:0", "t3:1", f"t3:{FLOW_ID[::-1]}", "t4:0"], id="wrong-observation"),
        pytest.param(["t1", "t2", "t3:0", "t3:0", "t3:2", "t4:0"], id="repeated-observation"),
        pytest.param(["t1", "t2", "t3:1", "t3:0", "t3:2", "t4:0"], id="reordered"),
        pytest.param(["t1", "t2", "t3:0", "t3:1", "t3:2", "t3:2", "t4:0"], id="extra"),
        pytest.param(["t1", "t2", "t3:0", "t3:1", "t4:0"], id="shortfall"),
        pytest.param(["t1", "t3:0", "t2", "t3:1", "t3:2", "t4:0"], id="detail-before-diagnosis"),
        pytest.param(["t1", "t2", "t2", "t3:0", "t3:1", "t3:2", "t4:0"], id="diagnosis-repeated"),
        pytest.param(["t1", "t2", "t4:0", "t3:0", "t3:1", "t3:2"], id="window-before-detail"),
        pytest.param(["t1:no-such-alert", "t2"], id="call-after-failed-seed"),
    ],
)
def test_r3a_r3b_r3d_forged_sequences_fail(steps) -> None:
    report = _verify_forged(steps)
    assert report.passed is False
    assert [i.code for i in _sequence_issues(report)] == [VerificationIssueCode.TOOL_CALLS_MISMATCH]


@pytest.mark.parametrize(
    ("steps", "fail"),
    [
        pytest.param(["t1", "t2", "t3:0"], ("diagnose", 1), id="detail-after-diagnosis-halt"),
        pytest.param(["t1", "t2", "t4:0"], ("diagnose", 1), id="window-after-diagnosis-halt"),
        pytest.param(["t1", "t2", "t3:0", "t3:1"], ("detail", 1), id="detail-after-detail-halt"),
        pytest.param(["t1", "t2", "t3:0", "t4:0"], ("detail", 1), id="window-after-detail-halt"),
        pytest.param(["t1", "t2", "t3:1"], ("detail", 1), id="substitution-at-halt"),
        pytest.param(["t1", "t2", "t3:1", "t3:0"], ("detail", 2), id="substitution-before-halt"),
    ],
)
def test_r3d_calls_after_a_halt_and_substitution_fail(steps, fail) -> None:
    report = _verify_forged(steps, fail=fail)
    assert [i.code for i in _sequence_issues(report)] == [VerificationIssueCode.TOOL_CALLS_MISMATCH]


def test_r3_trusted_cap_takes_precedence_over_the_dossier_cap() -> None:
    steps = ["t1", "t2", "t3:0", "t3:1", "t4:0", "t4:1"]
    assert _sequence_issues(_verify_forged(steps, cap=2)) == []
    assert _sequence_issues(_verify_forged(steps, cap=2, expected_cap=10))


# -- H1-3: Tool 2 alert, Tool 4 host/window/direction/halt, and payload identity --


class Tool4HaltingPort(HaltingPort):
    def list_host_flows_window(self, *args, **kwargs):
        self._maybe("window")
        return super().list_host_flows_window(*args, **kwargs)


def test_h1_3_valid_tool4_halt_on_host_1_verifies_incomplete() -> None:
    port = Tool4HaltingPort(("window", 1), InvestigationErrorCode.DATABASE_UNAVAILABLE)
    bundle = run_deterministic_investigation(port, _session(), ALERT_ID)
    assert len(bundle.ledger.entries()) == 6
    assert bundle.dossier.is_complete is False
    assert bundle.verification_report.passed is True
    assert bundle.verification_report.issues == ()


def _verify_custom_ledger(ledger: InvestigationLedger, baseline_dossier) -> object:
    dossier = baseline_dossier.model_copy(
        update={
            "tool_calls": _expected_tool_calls_from_ledger(ledger.entries()),
            "claims": (),
        }
    )
    return DeterministicEvidenceVerifier().verify(dossier, ledger)


def test_h1_3_tool2_wrong_alert_argument_and_wrong_payload_event_id_fail() -> None:
    baseline = run_deterministic_investigation(HaltingPort(), _session(), ALERT_ID)

    # 1. Tool 2 called with a different alert event_id argument
    ledger_arg = InvestigationLedger(DOMAIN)
    tools = InvestigationToolset(HaltingPort(), _session(), ledger_arg)
    tools.get_alert_centered_graph(ALERT_ID)
    tools.diagnose_alert_correlation(hex_id("other-alert"))
    for flow_id in FLOWS:
        tools.get_flow_observation_detail(flow_id)
    for host in ("10.20.30.40", "10.20.30.50"):
        tools.list_host_flows_window(host, 1_795_399_800_000_000_000, 1_795_400_400_000_000_000)
    rep_arg = _verify_custom_ledger(ledger_arg, baseline.dossier)
    assert rep_arg.passed is False
    assert [i.code for i in _sequence_issues(rep_arg)] == [VerificationIssueCode.TOOL_CALLS_MISMATCH]

    # 2. Forged ledger where Tool 2 OK payload has wrong event_id (with recomputed digest)
    entries = list(baseline.ledger.entries())
    t2 = entries[1]
    bad_t2_payload = t2.payload.model_copy(update={"event_id": hex_id("other-alert")})
    bad_t2 = t2.model_copy(update={"payload": bad_t2_payload})
    bad_t2 = bad_t2.model_copy(update={"canonical_payload_sha256": bad_t2.recompute_payload_sha256()})
    entries[1] = bad_t2
    ledger_payload = InvestigationLedger(DOMAIN)
    for e in entries:
        ledger_payload.append(e)
    rep_payload = _verify_custom_ledger(ledger_payload, baseline.dossier)
    assert rep_payload.passed is False
    assert [i.code for i in _sequence_issues(rep_payload)] == [VerificationIssueCode.TOOL_CALLS_MISMATCH]


@pytest.mark.parametrize(
    "mutation",
    [
        "window_start",
        "window_end",
        "host_ip",
        "host_endpoint_address",
        "direction",
    ],
)
def test_h1_3_tool4_forged_payload_mismatch_fails(mutation: str) -> None:
    baseline = run_deterministic_investigation(HaltingPort(), _session(), ALERT_ID)
    entries = list(baseline.ledger.entries())
    t4 = entries[-1]
    if mutation == "window_start":
        bad_payload = t4.payload.model_copy(update={"window_start_epoch_ns": "1795399800000000001"})
    elif mutation == "window_end":
        bad_payload = t4.payload.model_copy(update={"window_end_epoch_ns": "1795400400000000001"})
    elif mutation == "host_ip":
        bad_payload = t4.payload.model_copy(update={"host_ip": "10.20.30.99"})
    elif mutation == "host_endpoint_address":
        bad_ep = t4.payload.host_endpoint.model_copy(update={"address": "10.20.30.99"})
        bad_payload = t4.payload.model_copy(update={"host_endpoint": bad_ep})
    else:
        bad_payload = t4.payload.model_copy(update={"direction": FlowDirection.INBOUND})
    bad_t4 = t4.model_copy(update={"payload": bad_payload})
    bad_t4 = bad_t4.model_copy(update={"canonical_payload_sha256": bad_t4.recompute_payload_sha256()})
    entries[-1] = bad_t4

    ledger = InvestigationLedger(DOMAIN)
    for e in entries:
        ledger.append(e)
    report = _verify_custom_ledger(ledger, baseline.dossier)
    assert report.passed is False
    assert [i.code for i in _sequence_issues(report)] == [VerificationIssueCode.TOOL_CALLS_MISMATCH]


@pytest.mark.parametrize(
    "t4_plan",
    [
        pytest.param([("10.20.30.40", FlowDirection.OUTBOUND), ("10.20.30.50", FlowDirection.BOTH)], id="wrong-direction"),
        pytest.param([("10.20.30.40", FlowDirection.BOTH), ("10.20.30.50", FlowDirection.BOTH), ("10.20.30.99", FlowDirection.BOTH)], id="extra-host"),
        pytest.param([("10.20.30.40", FlowDirection.BOTH), ("10.20.30.40", FlowDirection.BOTH), ("10.20.30.50", FlowDirection.BOTH)], id="duplicate-host"),
        pytest.param([("10.20.30.40", FlowDirection.BOTH), ("10.20.30.99", FlowDirection.BOTH)], id="wrong-host"),
        pytest.param([("10.20.30.50", FlowDirection.BOTH), ("10.20.30.40", FlowDirection.BOTH)], id="reordered-hosts"),
    ],
)
def test_h1_3_tool4_argument_anomalies_fail(t4_plan) -> None:
    baseline = run_deterministic_investigation(HaltingPort(), _session(), ALERT_ID)
    ledger = InvestigationLedger(DOMAIN)
    tools = InvestigationToolset(HaltingPort(), _session(), ledger)
    tools.get_alert_centered_graph(ALERT_ID)
    tools.diagnose_alert_correlation(ALERT_ID)
    for flow_id in FLOWS:
        tools.get_flow_observation_detail(flow_id)
    for host, direction in t4_plan:
        tools.list_host_flows_window(
            host,
            1_795_399_800_000_000_000,
            1_795_400_400_000_000_000,
            direction=direction,
        )
    report = _verify_custom_ledger(ledger, baseline.dossier)
    assert report.passed is False
    assert [i.code for i in _sequence_issues(report)] == [VerificationIssueCode.TOOL_CALLS_MISMATCH]


def test_h1_3_tool4_call_after_tool4_halt_fails() -> None:
    baseline = run_deterministic_investigation(HaltingPort(), _session(), ALERT_ID)
    ledger = InvestigationLedger(DOMAIN)
    port = Tool4HaltingPort(("window", 1), InvestigationErrorCode.DATABASE_UNAVAILABLE)
    tools = InvestigationToolset(port, _session(), ledger)
    tools.get_alert_centered_graph(ALERT_ID)
    tools.diagnose_alert_correlation(ALERT_ID)
    for flow_id in FLOWS:
        tools.get_flow_observation_detail(flow_id)
    # Host 1 halts; calling host 2 afterwards must fail verification.
    tools.list_host_flows_window("10.20.30.40", 1_795_399_800_000_000_000, 1_795_400_400_000_000_000)
    tools.list_host_flows_window("10.20.30.50", 1_795_399_800_000_000_000, 1_795_400_400_000_000_000)
    report = _verify_custom_ledger(ledger, baseline.dossier)
    assert report.passed is False
    assert [i.code for i in _sequence_issues(report)] == [VerificationIssueCode.TOOL_CALLS_MISMATCH]


def test_h1_3_tool4_call_when_seed_timestamp_is_none_fails() -> None:
    overrides = {"timestamp_epoch_ns": None, "timestamp_source": None, "timestamp_epoch_decimal": None}
    baseline = run_deterministic_investigation(HaltingPort(overrides=overrides), _session(), ALERT_ID)
    assert baseline.verification_report.passed is True

    ledger = InvestigationLedger(DOMAIN)
    tools = InvestigationToolset(HaltingPort(overrides=overrides), _session(), ledger)
    tools.get_alert_centered_graph(ALERT_ID)
    tools.diagnose_alert_correlation(ALERT_ID)
    for flow_id in FLOWS:
        tools.get_flow_observation_detail(flow_id)
    tools.list_host_flows_window("10.20.30.40", 1_795_399_800_000_000_000, 1_795_400_400_000_000_000)
    report = _verify_custom_ledger(ledger, baseline.dossier)
    assert report.passed is False
    assert [i.code for i in _sequence_issues(report)] == [VerificationIssueCode.TOOL_CALLS_MISMATCH]


def test_h1_r3_malformed_seed_ip_records_invalid_args_and_verifies() -> None:
    port = HaltingPort(overrides={"src_ip": "not-an-ip", "dst_ip": "10.20.30.50"})
    bundle = run_deterministic_investigation(port, _session(), ALERT_ID)
    assert _sequence_issues(bundle.verification_report) == []
    assert bundle.verification_report.passed is True
    assert bundle.dossier.is_complete is False


def test_h1_f03_single_entry_ok_seed_with_wrong_payload_type_fails() -> None:
    baseline = run_deterministic_investigation(HaltingPort(), _session(), ALERT_ID)
    t1 = baseline.ledger.entries()[0]
    t2_payload = baseline.ledger.entries()[1].payload
    bad_t1 = t1.model_copy(update={"payload": t2_payload})
    bad_t1 = bad_t1.model_copy(update={"canonical_payload_sha256": bad_t1.recompute_payload_sha256()})
    ledger = InvestigationLedger(DOMAIN)
    ledger.append(bad_t1)
    report = _verify_custom_ledger(ledger, baseline.dossier)
    assert report.passed is False
    assert [i.code for i in _sequence_issues(report)] == [VerificationIssueCode.TOOL_CALLS_MISMATCH]


@pytest.mark.parametrize("forged_kind", ["wrong_error_code", "valid_window_args"])
def test_h1_f05_forged_invalid_host_entry_fails(forged_kind: str) -> None:
    port = HaltingPort(overrides={"src_ip": "not-an-ip", "dst_ip": "10.20.30.50"})
    baseline = run_deterministic_investigation(port, _session(), ALERT_ID)
    entries = list(baseline.ledger.entries())
    invalid_idx = next(
        i for i, e in enumerate(entries)
        if e.tool_name == "list_host_flows_window" and e.arguments.get("host_ip") == "<invalid>"
    )
    target = entries[invalid_idx]
    if forged_kind == "wrong_error_code":
        forged = target.model_copy(update={"error_code": InvestigationErrorCode.DATABASE_UNAVAILABLE})
    else:
        forged_args = {
            **target.arguments,
            "direction": FlowDirection.BOTH.value,
            "start_epoch_ns": "1795399800000000000",
            "end_epoch_ns": "1795400400000000000",
        }
        forged = target.model_copy(update={"arguments": forged_args})
    forged = forged.model_copy(update={"canonical_payload_sha256": forged.recompute_payload_sha256()})
    entries[invalid_idx] = forged
    ledger = InvestigationLedger(DOMAIN)
    for e in entries:
        ledger.append(e)
    report = _verify_custom_ledger(ledger, baseline.dossier)
    assert report.passed is False
    assert [i.code for i in _sequence_issues(report)] == [VerificationIssueCode.TOOL_CALLS_MISMATCH]


@pytest.mark.parametrize(
    ("raw_src_ip", "canon_src_ip"),
    [
        pytest.param(" 10.20.30.40 ", "10.20.30.40", id="whitespace-ipv4"),
        pytest.param("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1", id="expanded-ipv6"),
    ],
)
def test_h1_f06_noncanonical_seed_ips_verify_complete(raw_src_ip: str, canon_src_ip: str) -> None:
    from src.investigation.models import HostFlowsWindowPayload

    class CanonicalIpPort(HaltingPort):
        def list_host_flows_window(self, host_ip, start_epoch_ns, end_epoch_ns, session, *, direction, limit=50):
            if host_ip == canon_src_ip:
                return HostFlowsWindowPayload(
                    host_ip=host_ip,
                    host_endpoint=self.endpoint(host_ip),
                    direction=direction,
                    window_start_epoch_ns=str(start_epoch_ns),
                    window_end_epoch_ns=str(end_epoch_ns),
                    limit=limit,
                    has_more=False,
                    flows=(),
                    missing_start_ts_excluded_count=0,
                    non_ns_start_ts_excluded_count=0,
                    null_count_cap=session.null_count_cap,
                )
            return super().list_host_flows_window(
                host_ip, start_epoch_ns, end_epoch_ns, session, direction=direction, limit=limit
            )

    port = CanonicalIpPort(overrides={"src_ip": raw_src_ip})
    bundle = run_deterministic_investigation(port, _session(), ALERT_ID)
    assert bundle.verification_report.passed is True
    assert bundle.dossier.is_complete is True
    assert _sequence_issues(bundle.verification_report) == []
    assert not any(
        i.code == VerificationIssueCode.COMPLETENESS_MISMATCH for i in bundle.verification_report.issues
    )
