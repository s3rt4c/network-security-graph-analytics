"""
Fake-port unit tests for all 4 Phase 7A tools, error normalization, NOT_FOUND equivalence,
deadline enforcement, pinned correlation policy & drift, and deterministic Arm 1 workflow.
"""

from __future__ import annotations

import inspect
import time
from typing import Dict, List, Optional, Tuple

import pytest

from src.correlation import CandidateCompleteness, CorrelationPolicy, CorrelationStatus
from src.investigation.errors import (
    SAFE_ERROR_MESSAGES,
    InvestigationDatabaseUnavailableError,
    InvestigationDeadlineExceededError,
    InvestigationDomainNotFoundError,
    InvestigationErrorCode,
    InvestigationInputError,
    InvestigationIntegrityError,
    InvestigationQueryTimeoutError,
)
from src.investigation.ledger import InvestigationLedger
from src.investigation.models import (
    EMPTY_RESULT_STATEMENT,
    AlertCenteredGraphPayload,
    AlertCorrelationDiagnosticPayload,
    AlertDefinitionRecord,
    AlertEventRecord,
    CorrelationEdgeRecord,
    DriftReasonCode,
    FlowDirection,
    FlowObservationDetailPayload,
    FlowObservationRecord,
    HostFlowsWindowPayload,
    InvestigationCaveat,
    IpEndpointRecord,
    PolicyComparisonStatus,
    VerificationStatusLabel,
)
from src.investigation.neo4j_adapter import (
    _evaluate_policy_comparison_and_drift,
    _row_to_edge_record,
)
from src.investigation.session import InvestigationSessionContext, create_validated_session
from src.investigation.tools import InvestigationToolset
from src.investigation.workflow import run_deterministic_investigation


class _FakeInvestigationPort:
    """In-memory deterministic fake implementing InvestigationReadPort."""

    def __init__(self) -> None:
        self.domains = {"corp", "branch"}
        self.alerts: Dict[Tuple[str, str], AlertCenteredGraphPayload] = {}
        self.diagnostics: Dict[Tuple[str, str], AlertCorrelationDiagnosticPayload] = {}
        self.flows: Dict[Tuple[str, str], FlowObservationDetailPayload] = {}
        self.host_windows: Dict[Tuple[str, str], HostFlowsWindowPayload] = {}
        self.raise_on_tool: Dict[str, Exception] = {}

    def domain_exists(self, routing_domain_id: str, session: InvestigationSessionContext) -> bool:
        session.require_remaining_deadline_sec()
        return routing_domain_id in self.domains

    def get_alert_centered_graph(
        self,
        event_id: str,
        session: InvestigationSessionContext,
        *,
        max_correlations: int = 25,
    ) -> Optional[AlertCenteredGraphPayload]:
        session.require_remaining_deadline_sec()
        if "tool1" in self.raise_on_tool:
            raise self.raise_on_tool["tool1"]
        return self.alerts.get((session.routing_domain_id, event_id))

    def diagnose_alert_correlation(
        self,
        event_id: str,
        session: InvestigationSessionContext,
    ) -> Optional[AlertCorrelationDiagnosticPayload]:
        session.require_remaining_deadline_sec()
        if "tool2" in self.raise_on_tool:
            raise self.raise_on_tool["tool2"]
        return self.diagnostics.get((session.routing_domain_id, event_id))

    def get_flow_observation_detail(
        self,
        observation_id: str,
        session: InvestigationSessionContext,
        *,
        max_alert_links: int = 25,
    ) -> Optional[FlowObservationDetailPayload]:
        session.require_remaining_deadline_sec()
        if "tool3" in self.raise_on_tool:
            raise self.raise_on_tool["tool3"]
        return self.flows.get((session.routing_domain_id, observation_id))

    def list_host_flows_window(
        self,
        host_ip: str,
        start_epoch_ns: int,
        end_epoch_ns: int,
        session: InvestigationSessionContext,
        *,
        direction: FlowDirection = FlowDirection.BOTH,
        limit: int = 50,
    ) -> Optional[HostFlowsWindowPayload]:
        session.require_remaining_deadline_sec()
        if "tool4" in self.raise_on_tool:
            raise self.raise_on_tool["tool4"]
        return self.host_windows.get((session.routing_domain_id, host_ip))


def _seed_standard_fixture(port: _FakeInvestigationPort, session: InvestigationSessionContext) -> None:
    alert = AlertEventRecord(
        event_id="evt-corp-1",
        routing_domain_id="corp",
        source_type="suricata",
        sensor_id="suri-corp",
        alert_definition_id="suricata:default:1:2001",
        src_scoped_id="corp#10.0.0.5",
        dst_scoped_id="corp#10.0.0.20",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.20",
        protocol="TCP",
        src_port=50000,
        dst_port=443,
        community_id="1:abc",
        timestamp_epoch_ns="1795300110000000000",
        sid=2001,
        signature="ET TEST ALERT obs-laundered-999",
        severity=1,
    )
    flow = FlowObservationRecord(
        observation_id="obs-corp-1",
        routing_domain_id="corp",
        source_type="zeek",
        zeek_uid="CuidCorp1",
        sensor_id="zeek-corp",
        src_scoped_id="corp#10.0.0.5",
        dst_scoped_id="corp#10.0.0.20",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.20",
        protocol="TCP",
        src_port=50000,
        dst_port=443,
        start_epoch_ns="1795300100000000000",
        end_epoch_ns="1795300120000000000",
        conn_state="SF",
    )
    edge = CorrelationEdgeRecord(
        event_id="evt-corp-1",
        observation_id="obs-corp-1",
        routing_domain_id="corp",
        evidence_digest="e" * 64,
        policy_fingerprint=session.pinned_policy_fingerprint,
        verification_status=VerificationStatusLabel.UNKNOWN_LEGACY,
        verification_status_note="Stored verification_status was NULL (legacy edge); never promoted to verified.",
    )
    ep_src = IpEndpointRecord(scoped_id="corp#10.0.0.5", address="10.0.0.5", routing_domain_id="corp")
    ep_dst = IpEndpointRecord(scoped_id="corp#10.0.0.20", address="10.0.0.20", routing_domain_id="corp")

    port.alerts[("corp", "evt-corp-1")] = AlertCenteredGraphPayload(
        alert=alert,
        alert_definition=AlertDefinitionRecord(definition_id="suricata:default:1:2001", sid=2001),
        endpoints=(ep_src, ep_dst),
        correlations=(edge,),
        flows=(flow,),
        max_correlations=25,
        has_more=False,
    )
    port.diagnostics[("corp", "evt-corp-1")] = AlertCorrelationDiagnosticPayload(
        event_id="evt-corp-1",
        routing_domain_id="corp",
        pinned_policy_fingerprint=session.pinned_policy_fingerprint,
        candidate_completeness="COMPLETE",
        path_a_count=1,
        path_b_count=1,
        merged_candidate_count=1,
        live_status="STRONG",
        live_selected_observation_id="obs-corp-1",
        live_evidence_digest="e" * 64,
        persisted_correlations=(edge,),
        max_persisted_edges=25,
        persisted_has_more=False,
        policy_comparison_status=PolicyComparisonStatus.COMPARABLE_NO_DRIFT,
        persisted_vs_live_drift=False,
        drift_reasons=(),
    )
    port.flows[("corp", "obs-corp-1")] = FlowObservationDetailPayload(
        flow=flow,
        endpoints=(ep_src, ep_dst),
        inbound_correlations=(edge,),
        linked_alerts=(alert,),
        max_alert_links=25,
        has_more=False,
    )
    port.host_windows[("corp", "10.0.0.5")] = HostFlowsWindowPayload(
        host_ip="10.0.0.5",
        host_endpoint=ep_src,
        direction=FlowDirection.BOTH,
        window_start_epoch_ns="1795299810000000000",
        window_end_epoch_ns="1795300410000000000",
        limit=50,
        has_more=False,
        flows=(flow,),
        missing_start_ts_excluded_count=0,
        non_ns_start_ts_excluded_count=0,
        null_count_cap=1000,
        null_count_capped=False,
    )
    port.host_windows[("corp", "10.0.0.20")] = HostFlowsWindowPayload(
        host_ip="10.0.0.20",
        host_endpoint=ep_dst,
        direction=FlowDirection.BOTH,
        window_start_epoch_ns="1795299810000000000",
        window_end_epoch_ns="1795300410000000000",
        limit=50,
        has_more=False,
        flows=(flow,),
        missing_start_ts_excluded_count=1,
        non_ns_start_ts_excluded_count=2,
        null_count_cap=1000,
        null_count_capped=False,
    )
    # Seed foreign domain data (branch) to test NOT_FOUND equivalence
    port.alerts[("branch", "evt-branch-only")] = port.alerts[("corp", "evt-corp-1")]
    port.flows[("branch", "obs-branch-only")] = port.flows[("corp", "obs-corp-1")]
    port.host_windows[("branch", "10.99.99.99")] = port.host_windows[("corp", "10.0.0.5")]


def test_session_creation_validates_domain_existence() -> None:
    port = _FakeInvestigationPort()
    session = create_validated_session(port, "CORP")
    assert session.routing_domain_id == "corp"

    with pytest.raises(InvestigationDomainNotFoundError) as exc_info:
        create_validated_session(port, "nonexistent")
    assert exc_info.value.code == InvestigationErrorCode.DOMAIN_NOT_FOUND


def test_tool2_has_no_candidate_cap_argument() -> None:
    sig = inspect.signature(InvestigationToolset.diagnose_alert_correlation)
    assert "candidate_cap" not in sig.parameters
    assert list(sig.parameters.keys()) == ["self", "event_id"]


def test_not_found_equivalence_across_all_four_tools_for_unknown_vs_foreign_ids_and_ips() -> None:
    port = _FakeInvestigationPort()
    session = create_validated_session(port, "corp")
    _seed_standard_fixture(port, session)
    ledger = InvestigationLedger("corp")
    tools = InvestigationToolset(port, session, ledger)

    # Tool 1: unknown vs foreign event_id
    e_unknown = tools.get_alert_centered_graph("evt-does-not-exist")
    e_foreign = tools.get_alert_centered_graph("evt-branch-only")
    assert e_unknown.status == e_foreign.status == "NOT_FOUND"
    assert e_unknown.error_code == e_foreign.error_code == InvestigationErrorCode.NOT_FOUND
    assert e_unknown.error_message == e_foreign.error_message == SAFE_ERROR_MESSAGES[InvestigationErrorCode.NOT_FOUND]
    assert e_unknown.caveats == e_foreign.caveats == (InvestigationCaveat.EMPTY_RESULT,)
    assert e_unknown.empty_result_statement == EMPTY_RESULT_STATEMENT

    # Tool 2: unknown vs foreign event_id
    d_unknown = tools.diagnose_alert_correlation("evt-does-not-exist")
    d_foreign = tools.diagnose_alert_correlation("evt-branch-only")
    assert d_unknown.status == d_foreign.status == "NOT_FOUND"
    assert d_unknown.error_code == d_foreign.error_code == InvestigationErrorCode.NOT_FOUND

    # Tool 3: unknown vs foreign observation_id
    f_unknown = tools.get_flow_observation_detail("obs-does-not-exist")
    f_foreign = tools.get_flow_observation_detail("obs-branch-only")
    assert f_unknown.status == f_foreign.status == "NOT_FOUND"
    assert f_unknown.error_code == f_foreign.error_code == InvestigationErrorCode.NOT_FOUND

    # Tool 4: unknown IP vs foreign-domain-only IP
    h_unknown = tools.list_host_flows_window("10.88.88.88", 100, 200)
    h_foreign = tools.list_host_flows_window("10.99.99.99", 100, 200)
    assert h_unknown.status == h_foreign.status == "NOT_FOUND"
    assert h_unknown.error_code == h_foreign.error_code == InvestigationErrorCode.NOT_FOUND
    assert h_unknown.error_message == h_foreign.error_message


def test_core_error_normalization_never_leaks_raw_exception_text() -> None:
    port = _FakeInvestigationPort()
    session = create_validated_session(port, "corp")
    port.raise_on_tool["tool1"] = RuntimeError("AmbiguousEndpointError: foreign domain branch#10.0.0.5")
    port.raise_on_tool["tool2"] = InvestigationQueryTimeoutError()
    ledger = InvestigationLedger("corp")
    tools = InvestigationToolset(port, session, ledger)

    e1 = tools.get_alert_centered_graph("evt-1")
    assert e1.status == "ERROR"
    assert e1.error_code == InvestigationErrorCode.INTEGRITY_ERROR
    assert e1.error_message == SAFE_ERROR_MESSAGES[InvestigationErrorCode.INTEGRITY_ERROR]
    assert "branch" not in (e1.error_message or "")
    assert "10.0.0.5" not in (e1.error_message or "")

    e2 = tools.diagnose_alert_correlation("evt-1")
    assert e2.status == "ERROR"
    assert e2.error_code == InvestigationErrorCode.QUERY_TIMEOUT


def test_tool4_window_caveat_null_counts_and_invalid_bounds() -> None:
    port = _FakeInvestigationPort()
    session = create_validated_session(port, "corp")
    _seed_standard_fixture(port, session)
    ledger = InvestigationLedger("corp")
    tools = InvestigationToolset(port, session, ledger)

    # Host with zero excluded timestamps still ALWAYS emits WINDOW_START_TIME_ONLY_LONG_FLOWS_EXCLUDED (R-04).
    env_clean = tools.list_host_flows_window("10.0.0.5", 1795299810000000000, 1795300410000000000)
    assert env_clean.status == "OK"
    assert env_clean.is_complete is True
    assert InvestigationCaveat.WINDOW_START_TIME_ONLY_LONG_FLOWS_EXCLUDED in env_clean.caveats
    assert InvestigationCaveat.NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED not in env_clean.caveats

    # Host with missing/non-ns excluded timestamps sets is_complete=False + NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED.
    env_excl = tools.list_host_flows_window("10.0.0.20", 1795299810000000000, 1795300410000000000)
    assert env_excl.status == "OK"
    assert env_excl.is_complete is False
    assert InvestigationCaveat.WINDOW_START_TIME_ONLY_LONG_FLOWS_EXCLUDED in env_excl.caveats
    assert InvestigationCaveat.NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED in env_excl.caveats

    # Window exceeding max_window_sec fails with INVALID_INPUT.
    env_bad_win = tools.list_host_flows_window("10.0.0.5", 0, 90000 * 1_000_000_000)
    assert env_bad_win.status == "ERROR"
    assert env_bad_win.error_code == InvestigationErrorCode.INVALID_INPUT

    # H1-1: Faulty port returning a different window fails closed with INTEGRITY_ERROR.
    env_wrong_win = tools.list_host_flows_window("10.0.0.5", 100, 200)
    assert env_wrong_win.status == "ERROR"
    assert env_wrong_win.error_code == InvestigationErrorCode.INTEGRITY_ERROR
    assert env_wrong_win.is_complete is False
    assert env_wrong_win.payload is None


def test_h1_1_toolset_payload_identity_and_domain_mismatch_fail_closed() -> None:
    port = _FakeInvestigationPort()
    session = create_validated_session(port, "corp")
    _seed_standard_fixture(port, session)
    ledger = InvestigationLedger("corp")
    tools = InvestigationToolset(port, session, ledger)

    # Tool 1: wrong event_id and wrong routing_domain_id
    base_alert_payload = port.alerts[("corp", "evt-corp-1")]
    port.alerts[("corp", "evt-wrong-id")] = base_alert_payload
    e1_id = tools.get_alert_centered_graph("evt-wrong-id")
    assert e1_id.status == "ERROR" and e1_id.error_code == InvestigationErrorCode.INTEGRITY_ERROR
    assert e1_id.payload is None and e1_id.is_complete is False

    wrong_domain_alert = base_alert_payload.alert.model_copy(update={"routing_domain_id": "branch"})
    port.alerts[("corp", "evt-corp-1")] = base_alert_payload.model_copy(update={"alert": wrong_domain_alert})
    e1_dom = tools.get_alert_centered_graph("evt-corp-1")
    assert e1_dom.status == "ERROR" and e1_dom.error_code == InvestigationErrorCode.INTEGRITY_ERROR

    # Tool 2: wrong event_id and wrong routing_domain_id
    base_diag = port.diagnostics[("corp", "evt-corp-1")]
    port.diagnostics[("corp", "evt-wrong-id")] = base_diag
    e2_id = tools.diagnose_alert_correlation("evt-wrong-id")
    assert e2_id.status == "ERROR" and e2_id.error_code == InvestigationErrorCode.INTEGRITY_ERROR

    port.diagnostics[("corp", "evt-corp-1")] = base_diag.model_copy(update={"routing_domain_id": "branch"})
    e2_dom = tools.diagnose_alert_correlation("evt-corp-1")
    assert e2_dom.status == "ERROR" and e2_dom.error_code == InvestigationErrorCode.INTEGRITY_ERROR

    # Tool 3: wrong observation_id and wrong routing_domain_id
    base_flow_payload = port.flows[("corp", "obs-corp-1")]
    port.flows[("corp", "obs-wrong-id")] = base_flow_payload
    e3_id = tools.get_flow_observation_detail("obs-wrong-id")
    assert e3_id.status == "ERROR" and e3_id.error_code == InvestigationErrorCode.INTEGRITY_ERROR

    wrong_domain_flow = base_flow_payload.flow.model_copy(update={"routing_domain_id": "branch"})
    port.flows[("corp", "obs-corp-1")] = base_flow_payload.model_copy(update={"flow": wrong_domain_flow})
    e3_dom = tools.get_flow_observation_detail("obs-corp-1")
    assert e3_dom.status == "ERROR" and e3_dom.error_code == InvestigationErrorCode.INTEGRITY_ERROR

    # Tool 4: wrong host_ip, wrong host_endpoint.address, wrong domain, wrong direction, wrong bounds
    base_win = port.host_windows[("corp", "10.0.0.5")]
    start_ns, end_ns = 1795299810000000000, 1795300410000000000
    for mutated in (
        base_win.model_copy(update={"host_ip": "10.0.0.99"}),
        base_win.model_copy(
            update={"host_endpoint": base_win.host_endpoint.model_copy(update={"address": "10.0.0.99"})}
        ),
        base_win.model_copy(
            update={"host_endpoint": base_win.host_endpoint.model_copy(update={"routing_domain_id": "branch"})}
        ),
        base_win.model_copy(update={"direction": FlowDirection.OUTBOUND}),
        base_win.model_copy(update={"window_start_epoch_ns": str(start_ns + 1)}),
        base_win.model_copy(update={"window_end_epoch_ns": str(end_ns - 1)}),
    ):
        port.host_windows[("corp", "10.0.0.5")] = mutated
        env = tools.list_host_flows_window("10.0.0.5", start_ns, end_ns, direction=FlowDirection.BOTH)
        assert env.status == "ERROR"
        assert env.error_code == InvestigationErrorCode.INTEGRITY_ERROR
        assert env.is_complete is False
        assert env.payload is None


def test_deadline_expiry_propagates_deadline_exceeded_caveat() -> None:
    port = _FakeInvestigationPort()
    # Inject already-expired monotonic deadline
    session = InvestigationSessionContext(
        routing_domain_id="corp",
        pinned_correlation_policy=CorrelationPolicy(),
        deadline_monotonic=time.monotonic() - 1.0,
    )
    bundle = run_deterministic_investigation(port, session, "evt-corp-1")
    assert bundle.dossier.is_complete is False
    assert InvestigationCaveat.DEADLINE_EXCEEDED in bundle.dossier.caveats
    assert bundle.dossier.tool_calls[0].error_code == InvestigationErrorCode.SESSION_DEADLINE_EXCEEDED
    assert bundle.verification_report.passed is True


def test_policy_comparison_and_drift_matrix_and_duplicate_edge_fail_closed() -> None:
    pinned_fp = CorrelationPolicy().policy_fingerprint
    other_fp = CorrelationPolicy(candidate_cap=50).policy_fingerprint

    def _edge(obs: str, fp: Optional[str], digest: Optional[str]) -> CorrelationEdgeRecord:
        return CorrelationEdgeRecord(
            event_id="evt-1",
            observation_id=obs,
            routing_domain_id="corp",
            evidence_digest=digest,
            policy_fingerprint=fp,
            verification_status=VerificationStatusLabel.VERIFIED,
            verification_status_note="note",
        )

    # 1. Mismatched fingerprint -> POLICY_MISMATCH_NOT_COMPARABLE
    st, drift, reasons = _evaluate_policy_comparison_and_drift(
        pinned_policy_fingerprint=pinned_fp,
        candidate_completeness=CandidateCompleteness.COMPLETE,
        live_status=CorrelationStatus.STRONG,
        live_selected_observation_id="obs-1",
        live_evidence_digest="d1",
        persisted_edges=(_edge("obs-1", other_fp, "d1"),),
        persisted_has_more=False,
    )
    assert st == PolicyComparisonStatus.POLICY_MISMATCH_NOT_COMPARABLE
    assert drift is None and reasons == ()

    # 2. NULL stored fingerprint -> POLICY_MISMATCH_NOT_COMPARABLE (R-08)
    st, drift, _ = _evaluate_policy_comparison_and_drift(
        pinned_policy_fingerprint=pinned_fp,
        candidate_completeness=CandidateCompleteness.COMPLETE,
        live_status=CorrelationStatus.STRONG,
        live_selected_observation_id="obs-1",
        live_evidence_digest="d1",
        persisted_edges=(_edge("obs-1", None, "d1"),),
        persisted_has_more=False,
    )
    assert st == PolicyComparisonStatus.POLICY_MISMATCH_NOT_COMPARABLE
    assert drift is None

    # 3. Matching policy + target mismatch -> TARGET_OBSERVATION_MISMATCH
    st, drift, reasons = _evaluate_policy_comparison_and_drift(
        pinned_policy_fingerprint=pinned_fp,
        candidate_completeness=CandidateCompleteness.COMPLETE,
        live_status=CorrelationStatus.STRONG,
        live_selected_observation_id="obs-2",
        live_evidence_digest="d2",
        persisted_edges=(_edge("obs-1", pinned_fp, "d1"),),
        persisted_has_more=False,
    )
    assert st == PolicyComparisonStatus.COMPARABLE_DRIFT_DETECTED
    assert drift is True
    assert DriftReasonCode.TARGET_OBSERVATION_MISMATCH in reasons

    # 4. Matching policy + digest mismatch -> EVIDENCE_DIGEST_MISMATCH
    st, drift, reasons = _evaluate_policy_comparison_and_drift(
        pinned_policy_fingerprint=pinned_fp,
        candidate_completeness=CandidateCompleteness.COMPLETE,
        live_status=CorrelationStatus.STRONG,
        live_selected_observation_id="obs-1",
        live_evidence_digest="d2",
        persisted_edges=(_edge("obs-1", pinned_fp, "d1"),),
        persisted_has_more=False,
    )
    assert st == PolicyComparisonStatus.COMPARABLE_DRIFT_DETECTED
    assert drift is True
    assert reasons == (DriftReasonCode.EVIDENCE_DIGEST_MISMATCH,)

    # 5. Persisted without live STRONG -> PERSISTED_WITHOUT_LIVE_STRONG
    st, drift, reasons = _evaluate_policy_comparison_and_drift(
        pinned_policy_fingerprint=pinned_fp,
        candidate_completeness=CandidateCompleteness.COMPLETE,
        live_status=CorrelationStatus.AMBIGUOUS,
        live_selected_observation_id=None,
        live_evidence_digest=None,
        persisted_edges=(_edge("obs-1", pinned_fp, "d1"),),
        persisted_has_more=False,
    )
    assert st == PolicyComparisonStatus.COMPARABLE_DRIFT_DETECTED
    assert drift is True
    assert reasons == (DriftReasonCode.PERSISTED_WITHOUT_LIVE_STRONG,)

    # 6. Live STRONG without persisted -> LIVE_STRONG_WITHOUT_PERSISTED
    st, drift, reasons = _evaluate_policy_comparison_and_drift(
        pinned_policy_fingerprint=pinned_fp,
        candidate_completeness=CandidateCompleteness.COMPLETE,
        live_status=CorrelationStatus.STRONG,
        live_selected_observation_id="obs-1",
        live_evidence_digest="d1",
        persisted_edges=(),
        persisted_has_more=False,
    )
    assert st == PolicyComparisonStatus.COMPARABLE_DRIFT_DETECTED
    assert drift is True
    assert reasons == (DriftReasonCode.LIVE_STRONG_WITHOUT_PERSISTED,)

    # 7. Duplicate edge identity (including two legacy NULL digests) fails closed (R-03).
    seen = set()
    row = {"edge_routing_domain_id": "corp", "evidence_digest": None, "verification_status": None}
    _row_to_edge_record("evt-1", "obs-1", row, "corp", seen)
    with pytest.raises(InvestigationIntegrityError):
        _row_to_edge_record("evt-1", "obs-1", row, "corp", seen)


def test_deterministic_workflow_reproducibility_detail_cap_and_missing_ts_skip() -> None:
    port = _FakeInvestigationPort()
    session = create_validated_session(port, "corp", max_flow_details=1)
    _seed_standard_fixture(port, session)

    # Two independent runs must produce bit-identical stable_content_sha256, claims, caveats, ledger_sha256 (N-03).
    run1 = run_deterministic_investigation(port, session, "evt-corp-1")
    run2 = run_deterministic_investigation(port, session, "evt-corp-1")
    assert run1.verification_report.passed is True
    assert run2.verification_report.passed is True
    assert run1.stable_content_sha256 == run2.stable_content_sha256
    assert run1.dossier.claims == run2.dossier.claims
    assert run1.dossier.caveats == run2.dossier.caveats
    assert run1.ledger.canonical_digest_sha256() == run2.ledger.canonical_digest_sha256()
    assert InvestigationCaveat.UNKNOWN_LEGACY in run1.dossier.caveats
    assert InvestigationCaveat.NON_SNAPSHOT_MULTI_TRANSACTION in run1.dossier.caveats

    # Flow detail cap reached (> max_flow_details=1) must emit TRUNCATED and is_complete=False (N-03).
    t1 = port.alerts[("corp", "evt-corp-1")]
    edge2 = CorrelationEdgeRecord(
        event_id="evt-corp-1",
        observation_id="obs-corp-2",
        routing_domain_id="corp",
        evidence_digest="f" * 64,
        policy_fingerprint=session.pinned_policy_fingerprint,
        verification_status=VerificationStatusLabel.VERIFIED,
        verification_status_note="note",
    )
    port.alerts[("corp", "evt-corp-1")] = AlertCenteredGraphPayload(
        alert=t1.alert,
        alert_definition=t1.alert_definition,
        endpoints=t1.endpoints,
        correlations=(t1.correlations[0], edge2),
        flows=t1.flows,
        max_correlations=25,
        has_more=False,
    )
    run_capped = run_deterministic_investigation(port, session, "evt-corp-1")
    assert run_capped.dossier.flow_details_truncated is True
    assert run_capped.dossier.is_complete is False
    assert InvestigationCaveat.TRUNCATED in run_capped.dossier.caveats
    assert run_capped.verification_report.passed is True

    # Missing seed alert timestamp_epoch_ns deterministically skips Tool 4 with caveat.
    alert_no_ts = AlertEventRecord(
        event_id="evt-no-ts",
        routing_domain_id="corp",
        source_type="suricata",
        sensor_id="suri-corp",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.20",
        timestamp_epoch_ns=None,
    )
    port.alerts[("corp", "evt-no-ts")] = AlertCenteredGraphPayload(
        alert=alert_no_ts,
        endpoints=t1.endpoints,
        correlations=(),
        flows=(),
        max_correlations=25,
        has_more=False,
    )
    run_no_ts = run_deterministic_investigation(port, session, "evt-no-ts")
    assert run_no_ts.dossier.tool_4_skipped_reason == "SEED_ALERT_TIMESTAMP_UNAVAILABLE"
    assert run_no_ts.dossier.is_complete is False
    assert InvestigationCaveat.NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED in run_no_ts.dossier.caveats
    assert all(c.tool_name != "list_host_flows_window" for c in run_no_ts.dossier.tool_calls)
    assert run_no_ts.verification_report.passed is True

    # Hard error on Tool 1 (DATABASE_UNAVAILABLE) produces incomplete valid dossier.
    port.raise_on_tool["tool1"] = InvestigationDatabaseUnavailableError()
    run_err = run_deterministic_investigation(port, session, "evt-corp-1")
    assert run_err.dossier.is_complete is False
    assert len(run_err.dossier.tool_calls) == 1
    assert run_err.dossier.tool_calls[0].error_code == InvestigationErrorCode.DATABASE_UNAVAILABLE
    assert run_err.verification_report.passed is True


def test_cli_run_deterministic_dossier_ok_output_and_domain_not_found(monkeypatch, tmp_path, capsys) -> None:
    from contextlib import contextmanager
    import json
    import scripts.run_deterministic_dossier as cli

    port = _FakeInvestigationPort()
    session = create_validated_session(port, "corp")
    _seed_standard_fixture(port, session)

    @contextmanager
    def _fake_open_port(**kwargs):
        yield port

    monkeypatch.setattr(cli, "open_investigation_read_port", _fake_open_port)

    out_file = tmp_path / "dossier_out.json"
    rc = cli.main(
        [
            "--routing-domain-id",
            "corp",
            "--event-id",
            "evt-corp-1",
            "--output",
            str(out_file),
        ]
    )
    assert rc == 0
    written = json.loads(out_file.read_text(encoding="utf-8"))
    assert written["dossier"]["schema_version"] == "eggia.dossier.v1"
    assert written["verification_report"]["schema_version"] == "eggia.verification.v1"
    assert written["verification_report"]["passed"] is True
    assert len(written["stable_content_sha256"]) == 64

    # Non-existent domain fails closed at session creation with DOMAIN_NOT_FOUND and exit code 2.
    rc_bad = cli.main(["--routing-domain-id", "unknown-dom", "--event-id", "evt-corp-1"])
    assert rc_bad == 2
    err_json = json.loads(capsys.readouterr().out)
    assert err_json["status"] == "ERROR"
    assert err_json["error_code"] == "DOMAIN_NOT_FOUND"

    # C-04: Blank --event-id returns INVALID_INPUT (not DATABASE_UNAVAILABLE).
    rc_blank = cli.main(["--routing-domain-id", "corp", "--event-id", "   "])
    assert rc_blank == 2
    err_blank = json.loads(capsys.readouterr().out)
    assert err_blank["error_code"] == "INVALID_INPUT"

    # C-11: --output refuses overwrite without --overwrite, and --include-ledger embeds ledger.
    rc_no_overwrite = cli.main(
        ["--routing-domain-id", "corp", "--event-id", "evt-corp-1", "--output", str(out_file)]
    )
    assert rc_no_overwrite == 2
    _ = capsys.readouterr()

    rc_ledger = cli.main(
        [
            "--routing-domain-id",
            "corp",
            "--event-id",
            "evt-corp-1",
            "--include-ledger",
            "--output",
            str(out_file),
            "--overwrite",
        ]
    )
    assert rc_ledger == 0
    with_ledger = json.loads(out_file.read_text(encoding="utf-8"))
    assert "ledger" in with_ledger
    assert with_ledger["ledger"]["ledger_sha256"] == with_ledger["verification_report"]["ledger_sha256"]


def test_c09_input_validation_surrogates_length_int64_and_sanitized_args() -> None:
    """C-09: Surrogates, >512-char IDs, int64 overflow, and control chars rejected without storing raw text."""
    port = _FakeInvestigationPort()
    session = create_validated_session(port, "corp")
    ledger = InvestigationLedger("corp")
    tools = InvestigationToolset(port, session, ledger)

    # Lone surrogate does not crash digest encoding; records INVALID_INPUT + '<invalid>'
    e_surr = tools.get_alert_centered_graph("evt-\ud800-bad")
    assert e_surr.status == "ERROR"
    assert e_surr.error_code == InvestigationErrorCode.INVALID_INPUT
    assert e_surr.arguments["event_id"] == "<invalid>"

    # Control chars not copied into ledger
    e_ctrl = tools.get_alert_centered_graph("evt-\x1b[31mred")
    assert e_ctrl.error_code == InvestigationErrorCode.INVALID_INPUT
    assert e_ctrl.arguments["event_id"] == "<invalid>"

    # Over-long ID (>512) rejected
    e_long = tools.get_flow_observation_detail("x" * 513)
    assert e_long.error_code == InvestigationErrorCode.INVALID_INPUT
    assert e_long.arguments["observation_id"] == "<invalid>"

    # Epoch > INT64_MAX rejected as INVALID_INPUT (not OverflowError / DATABASE_UNAVAILABLE)
    e_overflow = tools.list_host_flows_window("10.0.0.5", 2**63, 2**63 + 10)
    assert e_overflow.error_code == InvestigationErrorCode.INVALID_INPUT


def test_neo4j_adapter_unit_probes_timeout_mapping_retries_truncation_and_c04() -> None:
    """Covers C-04 (malformed stored data -> INTEGRITY_ERROR), C-06 (limit+1 & retry deadline), C-07."""
    from neo4j.exceptions import ClientError, ServiceUnavailable, TransientError
    from src.investigation.neo4j_adapter import (
        CYPHER_CHECK_ROUTING_DOMAIN_EXISTS,
        CYPHER_TOOL1_ANCHOR_ALERT,
        CYPHER_TOOL1_CORRELATIONS,
        CYPHER_TOOL1_INTEGRITY_PROBE,
        CYPHER_TOOL3_ANCHOR_FLOW,
        CYPHER_TOOL3_INBOUND_ALERTS,
        CYPHER_TOOL3_INTEGRITY_PROBE,
        CYPHER_TOOL4_ANCHOR_HOST,
        CYPHER_TOOL4_INTEGRITY_PROBE_BOTH,
        Neo4jInvestigationReadAdapter,
        _classify_neo4j_error,
        _validate_candidate_endpoints,
    )

    # Error classification covers QUERY_TIMEOUT (N-04) & DATABASE_UNAVAILABLE (C-07)
    t_err = ClientError.hydrate(
        code="Neo.ClientError.Transaction.TransactionTimedOut",
        message="raw secret domain branch#10.0.0.5 timed out",
    )
    classified_timeout = _classify_neo4j_error(t_err)
    assert classified_timeout.code == InvestigationErrorCode.QUERY_TIMEOUT
    assert "branch" not in classified_timeout.safe_message
    assert _classify_neo4j_error(ServiceUnavailable("down")).code == InvestigationErrorCode.DATABASE_UNAVAILABLE
    # Non-timeout TransientError (e.g. deadlock/memory) maps to DATABASE_UNAVAILABLE (C-07)
    assert _classify_neo4j_error(TransientError("deadlock")).code == InvestigationErrorCode.DATABASE_UNAVAILABLE

    # Tool 2 candidate endpoint validation catches foreign/NULL endpoint on same-domain flow
    _validate_candidate_endpoints(
        [
            {
                "routing_domain_id": "corp",
                "has_orig_node": True,
                "orig_routing_domain_id": "corp",
                "has_resp_node": True,
                "resp_routing_domain_id": "corp",
            }
        ],
        "corp",
    )
    with pytest.raises(InvestigationIntegrityError):
        _validate_candidate_endpoints(
            [
                {
                    "routing_domain_id": "corp",
                    "has_orig_node": True,
                    "orig_routing_domain_id": "branch",
                    "has_resp_node": False,
                    "resp_routing_domain_id": None,
                }
            ],
            "corp",
        )

    # Fake driver helper
    def _make_driver(resp_map, *, fail_on_attempt=None):
        class _FakeTx:
            def run(self, query, **params):
                return resp_map[query]

        class _FakeSession:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def execute_read(self, fn):
                if fail_on_attempt is not None:
                    return fail_on_attempt(fn, _FakeTx())
                return fn(_FakeTx())

        class _FakeDriver:
            def session(self):
                return _FakeSession()

        return _FakeDriver()

    # 1. Integrity probe > 0 raises INTEGRITY_ERROR on Tool 1 and Tool 4
    probe_responses = {
        CYPHER_CHECK_ROUTING_DOMAIN_EXISTS: [{"domain_count": 1}],
        CYPHER_TOOL1_ANCHOR_ALERT: [{"event_id": "evt-1", "routing_domain_id": "corp", "source_type": "suricata", "sensor_id": "suri-1"}],
        CYPHER_TOOL1_INTEGRITY_PROBE: [{"corrupted_neighbor_count": 1}],
        CYPHER_TOOL4_ANCHOR_HOST: [{"scoped_id": "corp#10.0.0.5", "address": "10.0.0.5", "routing_domain_id": "corp"}],
        CYPHER_TOOL4_INTEGRITY_PROBE_BOTH: [{"corrupted_neighbor_count": 2}],
    }
    adapter = Neo4jInvestigationReadAdapter(_make_driver(probe_responses))
    session = create_validated_session(adapter, "corp")
    with pytest.raises(InvestigationIntegrityError):
        adapter.get_alert_centered_graph("evt-1", session)
    with pytest.raises(InvestigationIntegrityError):
        adapter.list_host_flows_window("10.0.0.5", 0, 1000, session)

    # 2. C-04: Malformed stored values (string timestamp_epoch_ns or string severity) -> INTEGRITY_ERROR (not DATABASE_UNAVAILABLE)
    malformed_responses = {
        CYPHER_CHECK_ROUTING_DOMAIN_EXISTS: [{"domain_count": 1}],
        CYPHER_TOOL1_ANCHOR_ALERT: [
            {
                "event_id": "evt-bad",
                "routing_domain_id": "corp",
                "source_type": "suricata",
                "sensor_id": "suri-1",
                "severity": "high",  # Malformed stored type!
                "timestamp_epoch_ns": "not-an-int",
            }
        ],
        CYPHER_TOOL1_INTEGRITY_PROBE: [{"corrupted_neighbor_count": 0}],
    }
    malformed_adapter = Neo4jInvestigationReadAdapter(_make_driver(malformed_responses))
    with pytest.raises(InvestigationIntegrityError) as exc_mal:
        malformed_adapter.get_alert_centered_graph("evt-bad", session)
    assert exc_mal.value.code == InvestigationErrorCode.INTEGRITY_ERROR

    # 3. C-06: limit + 1 truncation tested for BOTH Tool 1 and Tool 3
    trunc_responses = {
        CYPHER_CHECK_ROUTING_DOMAIN_EXISTS: [{"domain_count": 1}],
        CYPHER_TOOL1_ANCHOR_ALERT: [{"event_id": "evt-t", "routing_domain_id": "corp", "source_type": "suricata", "sensor_id": "suri-1"}],
        CYPHER_TOOL1_INTEGRITY_PROBE: [{"corrupted_neighbor_count": 0}],
        CYPHER_TOOL1_CORRELATIONS: [
            {"observation_id": f"obs-{i}", "routing_domain_id": "corp", "source_type": "zeek", "edge_routing_domain_id": "corp", "evidence_digest": f"d{i}", "verification_status": "verified"}
            for i in range(3)
        ],
        CYPHER_TOOL3_ANCHOR_FLOW: [{"observation_id": "obs-0", "routing_domain_id": "corp", "source_type": "zeek"}],
        CYPHER_TOOL3_INTEGRITY_PROBE: [{"corrupted_neighbor_count": 0}],
        CYPHER_TOOL3_INBOUND_ALERTS: [
            {"event_id": f"evt-{i}", "routing_domain_id": "corp", "source_type": "suricata", "sensor_id": "suri-1", "edge_routing_domain_id": "corp", "evidence_digest": f"e{i}", "verification_status": "verified"}
            for i in range(3)
        ],
    }
    trunc_adapter = Neo4jInvestigationReadAdapter(_make_driver(trunc_responses))
    p1 = trunc_adapter.get_alert_centered_graph("evt-t", session, max_correlations=2)
    assert p1 is not None and p1.has_more is True and len(p1.correlations) == 2
    p3 = trunc_adapter.get_flow_observation_detail("obs-0", session, max_alert_links=2)
    assert p3 is not None and p3.has_more is True and len(p3.inbound_correlations) == 2

    # 4. C-06 & C-07: Deadline expiry inside a retry attempt + Neo4jError past deadline -> SESSION_DEADLINE_EXCEEDED
    short_session = InvestigationSessionContext(
        routing_domain_id="corp",
        pinned_correlation_policy=CorrelationPolicy(),
        deadline_monotonic=time.monotonic() + 0.05,
    )

    def _retry_past_deadline(fn, tx):
        time.sleep(0.08)
        return fn(tx)

    retry_adapter = Neo4jInvestigationReadAdapter(
        _make_driver(trunc_responses, fail_on_attempt=_retry_past_deadline)
    )
    with pytest.raises(InvestigationDeadlineExceededError):
        retry_adapter.get_alert_centered_graph("evt-t", short_session)

    # Neo4j timeout error arriving after deadline elapsed -> SESSION_DEADLINE_EXCEEDED (not QUERY_TIMEOUT)
    def _timeout_past_deadline(fn, tx):
        time.sleep(0.08)
        raise t_err

    short_session2 = InvestigationSessionContext(
        routing_domain_id="corp",
        pinned_correlation_policy=CorrelationPolicy(),
        deadline_monotonic=time.monotonic() + 0.05,
    )
    timeout_adapter = Neo4jInvestigationReadAdapter(
        _make_driver(trunc_responses, fail_on_attempt=_timeout_past_deadline)
    )
    with pytest.raises(InvestigationDeadlineExceededError):
        timeout_adapter.get_alert_centered_graph("evt-t", short_session2)

    # 5. R2-04: End-to-end Tool 2 diagnose_alert_correlation rejects corrupt Path B endpoint row
    from src.investigation.neo4j_adapter import (
        CYPHER_TOOL2_LOAD_ALERT,
        CYPHER_TOOL2_PATH_B_CANDIDATES,
    )

    path_b_corrupt_responses = {
        CYPHER_CHECK_ROUTING_DOMAIN_EXISTS: [{"domain_count": 1}],
        CYPHER_TOOL2_LOAD_ALERT: [
            {
                "event_id": "evt-pb",
                "routing_domain_id": "corp",
                "source_type": "suricata",
                "sensor_id": "suri-1",
                "src_ip": "10.0.0.5",
                "dst_ip": "10.0.0.20",
                "src_scoped_id": "corp#10.0.0.5",
                "dst_scoped_id": "corp#10.0.0.20",
                "protocol": "TCP",
                "src_port": 50000,
                "dst_port": 443,
                "community_id": None,
                "timestamp_source": "2026-11-22T00:01:50Z",
                "timestamp_epoch_decimal": "1795400110.0",
                "timestamp_epoch_ns": 1795400110000000000,
            }
        ],
        CYPHER_TOOL1_INTEGRITY_PROBE: [{"corrupted_neighbor_count": 0}],
        CYPHER_TOOL2_PATH_B_CANDIDATES: [
            {
                "observation_id": "obs-pb-bad",
                "zeek_uid": "Cpb",
                "routing_domain_id": "corp",
                "src_scoped_id": "corp#10.0.0.5",
                "dst_scoped_id": "corp#10.0.0.20",
                "src_ip": "10.0.0.5",
                "dst_ip": "10.0.0.20",
                "has_orig_node": True,
                "orig_routing_domain_id": "branch",  # Corrupted foreign endpoint on Path B row!
                "has_resp_node": True,
                "resp_routing_domain_id": "corp",
            }
        ],
    }
    pb_adapter = Neo4jInvestigationReadAdapter(_make_driver(path_b_corrupt_responses))
    with pytest.raises(InvestigationIntegrityError) as exc_pb:
        pb_adapter.diagnose_alert_correlation("evt-pb", session)
    assert exc_pb.value.code == InvestigationErrorCode.INTEGRITY_ERROR
