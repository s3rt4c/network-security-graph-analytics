"""
Deterministic Arm 1 dossier workflow (`workflow.py`) for Phase 7A (`PLAN §2`, `N-03`, `C-03`, `C-04`).

Given a validated `InvestigationSessionContext` and a single seed Suricata `event_id`,
validates `seed_event_id` upfront (`INVALID_INPUT` on blank/malformed IDs per `C-04`),
executes the pinned four-tool read-only sequence, renders typed `FieldClaim`s using direct
model JSON dumps (zero `getattr` calls per `C-03`), builds an immutable `DeterministicDossier`,
and verifies it via `DeterministicEvidenceVerifier`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Set

from src.investigation.errors import InvestigationErrorCode
from src.investigation.ledger import InvestigationLedger
from src.investigation.models import (
    AdvisoryBoundary,
    AlertCenteredGraphPayload,
    AlertCorrelationDiagnosticPayload,
    AlertRecordRef,
    CorrelationEdgeRef,
    DeterministicDossier,
    DossierToolCallSummary,
    FieldClaim,
    FlowDirection,
    FlowObservationDetailPayload,
    FlowRecordRef,
    HostFlowsWindowPayload,
    InvestigationCaveat,
    IpRecordRef,
    ToolEnvelope,
    VerificationReport,
)
from src.investigation.ports import InvestigationReadPort
from src.investigation.session import InvestigationSessionContext
from src.investigation.tools import InvestigationToolset, validate_non_empty_id
from src.investigation.verifier import DeterministicEvidenceVerifier


@dataclass(frozen=True)
class InvestigationRunBundle:
    """Output bundle pairing the authored dossier, separate verification report, and ledger."""

    dossier: DeterministicDossier
    verification_report: VerificationReport
    ledger: InvestigationLedger
    stable_content_sha256: str


def _render_claims_from_envelope(envelope: ToolEnvelope) -> List[FieldClaim]:
    """Deterministically render typed FieldClaims from one OK ToolEnvelope (zero getattr)."""
    if envelope.status != "OK" or envelope.payload is None:
        return []

    claims: List[FieldClaim] = []
    payload = envelope.payload
    call_id = envelope.call_id

    if isinstance(payload, AlertCenteredGraphPayload):
        alert = payload.alert
        alert_dict = alert.model_dump(mode="json")
        alert_ref = AlertRecordRef(event_id=alert.event_id)
        for field_name in (
            "routing_domain_id",
            "source_type",
            "sensor_id",
            "src_ip",
            "dst_ip",
            "protocol",
            "src_port",
            "dst_port",
            "community_id",
            "timestamp_epoch_ns",
            "sid",
            "signature",
            "severity",
        ):
            claims.append(
                FieldClaim(
                    source_call_id=call_id,
                    record_ref=alert_ref,
                    field_path=field_name,
                    canonical_value=alert_dict[field_name],
                )
            )
        for edge in payload.correlations:
            edge_ref = CorrelationEdgeRef(
                event_id=edge.event_id,
                observation_id=edge.observation_id,
                evidence_digest=edge.evidence_digest,
            )
            claims.append(
                FieldClaim(
                    source_call_id=call_id,
                    record_ref=edge_ref,
                    field_path="verification_status",
                    canonical_value=edge.verification_status.value,
                )
            )
            claims.append(
                FieldClaim(
                    source_call_id=call_id,
                    record_ref=edge_ref,
                    field_path="policy_fingerprint",
                    canonical_value=edge.policy_fingerprint,
                )
            )
    elif isinstance(payload, AlertCorrelationDiagnosticPayload):
        diag_ref = AlertRecordRef(event_id=payload.event_id)
        for field_name, val in (
            ("pinned_policy_fingerprint", payload.pinned_policy_fingerprint),
            ("candidate_completeness", payload.candidate_completeness),
            ("live_status", payload.live_status),
            ("live_selected_observation_id", payload.live_selected_observation_id),
            ("live_evidence_digest", payload.live_evidence_digest),
            ("policy_comparison_status", payload.policy_comparison_status.value),
            ("persisted_vs_live_drift", payload.persisted_vs_live_drift),
        ):
            claims.append(
                FieldClaim(
                    source_call_id=call_id,
                    record_ref=diag_ref,
                    field_path=field_name,
                    canonical_value=val,
                )
            )
    elif isinstance(payload, FlowObservationDetailPayload):
        flow = payload.flow
        flow_dict = flow.model_dump(mode="json")
        flow_ref = FlowRecordRef(observation_id=flow.observation_id)
        for field_name in (
            "routing_domain_id",
            "zeek_uid",
            "src_ip",
            "dst_ip",
            "protocol",
            "src_port",
            "dst_port",
            "start_epoch_ns",
            "end_epoch_ns",
            "conn_state",
        ):
            claims.append(
                FieldClaim(
                    source_call_id=call_id,
                    record_ref=flow_ref,
                    field_path=field_name,
                    canonical_value=flow_dict[field_name],
                )
            )
    elif isinstance(payload, HostFlowsWindowPayload):
        host_ref = IpRecordRef(scoped_id=payload.host_endpoint.scoped_id)
        claims.append(
            FieldClaim(
                source_call_id=call_id,
                record_ref=host_ref,
                field_path="address",
                canonical_value=payload.host_endpoint.address,
            )
        )
        for flow in payload.flows:
            flow_ref = FlowRecordRef(observation_id=flow.observation_id)
            claims.append(
                FieldClaim(
                    source_call_id=call_id,
                    record_ref=flow_ref,
                    field_path="start_epoch_ns",
                    canonical_value=flow.start_epoch_ns,
                )
            )
            claims.append(
                FieldClaim(
                    source_call_id=call_id,
                    record_ref=flow_ref,
                    field_path="protocol",
                    canonical_value=flow.protocol,
                )
            )

    return claims


def _should_halt_workflow_on_error(envelope: ToolEnvelope) -> bool:
    """Return True if an error envelope indicates a hard stop (deadline, unavailable, integrity)."""
    if envelope.status != "ERROR":
        return False
    return envelope.error_code in {
        InvestigationErrorCode.SESSION_DEADLINE_EXCEEDED,
        InvestigationErrorCode.DATABASE_UNAVAILABLE,
        InvestigationErrorCode.UNREGISTERED_QUERY,
        InvestigationErrorCode.INTEGRITY_ERROR,
    }


def run_deterministic_investigation(
    port: InvestigationReadPort,
    session: InvestigationSessionContext,
    seed_event_id: str,
) -> InvestigationRunBundle:
    """Execute the deterministic 4-tool Phase 7A workflow and verify its output dossier."""
    # C-04: Validate seed_event_id upfront so blank/malformed IDs raise INVALID_INPUT cleanly.
    cleaned_seed_id = validate_non_empty_id(seed_event_id)

    ledger = InvestigationLedger(session.routing_domain_id)
    toolset = InvestigationToolset(port=port, session=session, ledger=ledger)

    flow_details_truncated = False
    tool_4_skipped_reason: Optional[str] = None
    workflow_caveats: Set[InvestigationCaveat] = {
        InvestigationCaveat.NON_SNAPSHOT_MULTI_TRANSACTION
    }
    workflow_complete = True

    # Step 1: Tool 1 (get_alert_centered_graph)
    env_t1 = toolset.get_alert_centered_graph(
        cleaned_seed_id, max_correlations=session.max_correlations
    )

    if env_t1.status == "NOT_FOUND":
        workflow_complete = True
    elif env_t1.status == "ERROR":
        workflow_complete = False
    else:
        assert isinstance(env_t1.payload, AlertCenteredGraphPayload)
        t1_payload = env_t1.payload

        # Step 2: Tool 2 (diagnose_alert_correlation)
        env_t2 = toolset.diagnose_alert_correlation(cleaned_seed_id)
        if not env_t2.is_complete or env_t2.status == "ERROR":
            workflow_complete = False

        if not _should_halt_workflow_on_error(env_t2):
            # Step 3: Tool 3 (get_flow_observation_detail) over distinct correlated flow IDs
            distinct_flow_ids = sorted(
                {edge.observation_id for edge in t1_payload.correlations}
            )
            if len(distinct_flow_ids) > session.max_flow_details:
                flow_details_truncated = True
                workflow_complete = False
                workflow_caveats.add(InvestigationCaveat.TRUNCATED)
            selected_flow_ids = distinct_flow_ids[: session.max_flow_details]

            halted = False
            for obs_id in selected_flow_ids:
                env_t3 = toolset.get_flow_observation_detail(
                    obs_id, max_alert_links=session.max_alert_links
                )
                if not env_t3.is_complete or env_t3.status == "ERROR":
                    workflow_complete = False
                if _should_halt_workflow_on_error(env_t3):
                    halted = True
                    break

            # Step 4: Tool 4 (list_host_flows_window) for sorted distinct {src_ip, dst_ip}
            if not halted:
                ts_ns_str = t1_payload.alert.timestamp_epoch_ns
                if ts_ns_str is None:
                    tool_4_skipped_reason = "SEED_ALERT_TIMESTAMP_UNAVAILABLE"
                    workflow_complete = False
                    workflow_caveats.add(InvestigationCaveat.NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED)
                else:
                    alert_ts_ns = int(ts_ns_str)
                    half_width_ns = session.default_window_half_width_sec * 1_000_000_000
                    win_start_ns = max(0, alert_ts_ns - half_width_ns)
                    win_end_ns = alert_ts_ns + half_width_ns
                    candidate_hosts = sorted(
                        {
                            ip
                            for ip in (t1_payload.alert.src_ip, t1_payload.alert.dst_ip)
                            if isinstance(ip, str) and ip.strip()
                        }
                    )
                    for host_ip in candidate_hosts:
                        env_t4 = toolset.list_host_flows_window(
                            host_ip,
                            win_start_ns,
                            win_end_ns,
                            direction=FlowDirection.BOTH,
                            limit=session.max_host_flows_limit,
                        )
                        if not env_t4.is_complete or env_t4.status == "ERROR":
                            workflow_complete = False
                        if _should_halt_workflow_on_error(env_t4):
                            break

    entries = ledger.entries()
    for entry in entries:
        workflow_caveats.update(entry.caveats)
        if not entry.is_complete or entry.status == "ERROR":
            workflow_complete = False

    claims: List[FieldClaim] = []
    call_summaries: List[DossierToolCallSummary] = []
    for entry in entries:
        claims.extend(_render_claims_from_envelope(entry))
        call_summaries.append(
            DossierToolCallSummary(
                call_id=entry.call_id,
                tool_name=entry.tool_name,
                status=entry.status,
                error_code=entry.error_code,
                is_complete=entry.is_complete,
                empty_result=entry.empty_result,
                canonical_payload_sha256=entry.canonical_payload_sha256,
                caveats=entry.caveats,
                observed_at_utc=entry.observed_at_utc,
            )
        )

    dossier = DeterministicDossier(
        advisory_boundary=AdvisoryBoundary.ADVISORY_ONLY_HUMAN_ANALYST_DECIDES,
        routing_domain_id=session.routing_domain_id,
        seed_event_id=cleaned_seed_id,
        pinned_policy_fingerprint=session.pinned_policy_fingerprint,
        window_half_width_sec=session.default_window_half_width_sec,
        max_flow_details=session.max_flow_details,
        flow_details_truncated=flow_details_truncated,
        tool_4_skipped_reason=tool_4_skipped_reason,
        is_complete=workflow_complete,
        caveats=tuple(sorted(workflow_caveats, key=lambda c: c.value)),
        tool_calls=tuple(call_summaries),
        claims=tuple(claims),
    )

    verifier = DeterministicEvidenceVerifier()
    report = verifier.verify(
        dossier,
        ledger,
        expected_routing_domain_id=session.routing_domain_id,
        expected_policy_fingerprint=session.pinned_policy_fingerprint,
        expected_max_flow_details=session.max_flow_details,
        expected_window_half_width_sec=session.default_window_half_width_sec,
    )

    return InvestigationRunBundle(
        dossier=dossier,
        verification_report=report,
        ledger=ledger,
        stable_content_sha256=dossier.stable_content_sha256(),
    )
