"""
Synthetic in-memory `InvestigationReadPort` for MCP adapter tests (no Neo4j, no MCP SDK).

With `hostile=True` every free-text core field carries a canary string, including
fields that should hold enum values or formatted identifiers.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any, Optional

from src.investigation.errors import (
    InvestigationError,
    InvestigationErrorCode,
    InvestigationQueryTimeoutError,
)
from src.investigation.models import (
    AlertCenteredGraphPayload,
    AlertCorrelationDiagnosticPayload,
    AlertDefinitionRecord,
    AlertEventRecord,
    CorrelationEdgeRecord,
    DriftReasonCode,
    FlowObservationDetailPayload,
    FlowObservationRecord,
    HostFlowsWindowPayload,
    IpEndpointRecord,
    PolicyComparisonStatus,
    VerificationStatusLabel,
)

DOMAIN = "zzdomaincanary"
T0 = 1_795_400_100_000_000_000
CANARY = "CANARY"
COMMUNITY_ID = "1:" + "A" * 27 + "="
SRC_IP = "10.20.30.40"
DST_IP = "10.20.30.50"


def hex_id(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


ALERT_ID = hex_id("alert-1")
FLOW_ID = hex_id("flow-1")
LINKED_ALERT_ID = hex_id("alert-2")

_SECRET = "SECRET-internal-detail"


class FakePort:
    def __init__(
        self,
        *,
        hostile: bool = False,
        domain: str = DOMAIN,
        flow_count: int = 1,
        text: Optional[str] = None,
        reason: Optional[str] = None,
        slow_sec: float = 2.0,
        edge_count: int = 1,
        overrides: Optional[dict] = None,
    ) -> None:
        self.hostile = hostile
        self.domain = domain
        self.flow_count = flow_count
        self.text_override = text
        self.reason = reason
        self.slow_sec = slow_sec
        self.edge_count = edge_count
        self.overrides = overrides or {}
        self.calls: list = []
        self.options: list = []
        self.sessions: list = []

    # -- record builders -------------------------------------------------

    def s(self, field: str, clean: str) -> str:
        if self.text_override is not None:
            return self.text_override
        return f"{CANARY}_{field}" if self.hostile else clean

    def _with_overrides(self, record: Any) -> Any:
        """Rebuild a record with `overrides` applied to every field of a matching name."""
        values = {k: v for k, v in self.overrides.items() if k in type(record).model_fields}
        if not values:
            return record
        fields = {name: getattr(record, name) for name in type(record).model_fields}
        return type(record)(**{**fields, **values})

    def alert(self, event_id: str = ALERT_ID) -> AlertEventRecord:
        return self._with_overrides(self._alert(event_id))

    def flow(self, observation_id: str = FLOW_ID, offset_ns: int = 0) -> FlowObservationRecord:
        return self._with_overrides(self._flow(observation_id, offset_ns))

    def edge(self, event_id: str = ALERT_ID, observation_id: str = FLOW_ID) -> CorrelationEdgeRecord:
        return self._with_overrides(self._edge(event_id, observation_id))

    def edges(self) -> tuple:
        return tuple(
            self.edge(ALERT_ID, FLOW_ID if i == 0 else hex_id(f"edge-flow-{i}"))
            for i in range(self.edge_count)
        )

    def _alert(self, event_id: str) -> AlertEventRecord:
        return AlertEventRecord(
            event_id=event_id,
            routing_domain_id=self.domain,
            source_type=self.s("source_type", "suricata"),
            sensor_id=self.s("sensor_id", "suri-1"),
            alert_definition_id=self.s("alert_definition_id", "def-1"),
            log_source_id=self.s("log_source_id", "eve-1"),
            src_scoped_id=f"{self.domain}#{SRC_IP}",
            dst_scoped_id=f"{self.domain}#{DST_IP}",
            src_ip=SRC_IP,
            dst_ip=DST_IP,
            protocol=self.s("protocol", "tcp"),
            src_port=52000,
            dst_port=443,
            community_id=self.s("community_id", COMMUNITY_ID),
            timestamp_source=self.s("timestamp_source", "2026-11-22T00:01:40.000000+0000"),
            timestamp_epoch_decimal=self.s("timestamp_epoch_decimal", "1795400100"),
            timestamp_epoch_ns=str(T0),
            gid=1,
            sid=990001,
            rev=1,
            signature=self.s("signature", "ET TEST synthetic"),
            category=self.s("category", "Test"),
            severity=1,
            action=self.s("action", "allowed"),
            app_proto=self.s("app_proto", "tls"),
            direction=self.s("direction", "to_server"),
        )

    def _flow(self, observation_id: str, offset_ns: int) -> FlowObservationRecord:
        dst = DST_IP
        return FlowObservationRecord(
            observation_id=observation_id,
            routing_domain_id=self.domain,
            source_type=self.s("source_type", "zeek"),
            zeek_uid=self.s("zeek_uid", "Cabc123"),
            sensor_id=self.s("sensor_id", "zeek-1"),
            src_scoped_id=f"{self.domain}#{SRC_IP}",
            dst_scoped_id=f"{self.domain}#{dst}",
            src_ip=SRC_IP,
            dst_ip="fe80::1%CANARY_zone" if self.hostile else dst,
            protocol=self.s("protocol", "tcp"),
            src_port=52000,
            dst_port=443,
            community_id=self.s("community_id", COMMUNITY_ID),
            service=self.s("service", "ssl"),
            conn_state=self.s("conn_state", "SF"),
            start_ts=self.s("start_ts", "1795400100.000000"),
            end_ts=self.s("end_ts", "1795400120.000000"),
            start_epoch_decimal=self.s("start_epoch_decimal", "1795400100"),
            end_epoch_decimal=self.s("end_epoch_decimal", "1795400120"),
            duration_decimal=self.s("duration_decimal", "20.000000"),
            start_epoch_ns=str(T0 + offset_ns),
            end_epoch_ns=str(T0 + offset_ns + 20_000_000_000),
            orig_bytes=100,
            resp_bytes=200,
            orig_pkts=3,
            resp_pkts=4,
        )

    def _edge(self, event_id: str, observation_id: str) -> CorrelationEdgeRecord:
        return CorrelationEdgeRecord(
            event_id=event_id,
            observation_id=observation_id,
            routing_domain_id=self.domain,
            evidence_digest=self.s("evidence_digest", hex_id("evidence")),
            policy_fingerprint=self.s("policy_fingerprint", hex_id("policy")),
            verification_status=VerificationStatusLabel.VERIFIED,
            verification_status_note="Last stored Phase 4B evaluation state; not live re-verification.",
            correlation_method=self.s("correlation_method", "cid_verified_5tuple_temporal"),
            evidence_version=self.s("evidence_version", "v1"),
            tuple_orientation=self.s("tuple_orientation", "FORWARD"),
            community_id_agreement=self.s("community_id_agreement", "MATCH"),
            temporal_relation=self.s("temporal_relation", "WITHIN_INTERVAL"),
            temporal_delta_decimal=self.s("temporal_delta_decimal", "0.5"),
            used_decimal_fallback=False,
            sensor_context=self.s("sensor_context", "ALLOWED_ANY_IN_DOMAIN:suri-1->zeek-1"),
            last_incomplete_reason=self.reason or self.s("last_incomplete_reason", "CANDIDATE_SET_TRUNCATED"),
            last_incomplete_at_utc=self.s("last_incomplete_at_utc", "2026-11-22T00:02:00Z"),
            decided_at_utc=self.s("decided_at_utc", "2026-11-22T00:02:00Z"),
        )

    def endpoint(self, ip: str) -> IpEndpointRecord:
        return IpEndpointRecord(scoped_id=f"{self.domain}#{ip}", address=ip, routing_domain_id=self.domain)

    def flows(self) -> tuple:
        return tuple(
            self.flow(FLOW_ID if i == 0 else hex_id(f"flow-extra-{i}"), offset_ns=i * 1_000_000)
            for i in range(self.flow_count)
        )

    # -- port ------------------------------------------------------------

    def _special(self, record_id: str) -> None:
        if record_id == "slow":
            time.sleep(self.slow_sec)
        if record_id == "boom":
            raise RuntimeError(_SECRET)
        if record_id == "timeout":
            raise InvestigationQueryTimeoutError()
        if record_id.startswith("code:"):
            raise InvestigationError(InvestigationErrorCode[record_id[5:]])
        if record_id.startswith("builtin:"):
            kinds = {"ValueError": ValueError, "TimeoutError": TimeoutError, "ConnectionError": ConnectionError}
            raise kinds[record_id[8:]](_SECRET)

    def domain_exists(self, routing_domain_id: str, session: Any) -> bool:
        self.sessions.append(session)
        return routing_domain_id == self.domain

    def get_alert_centered_graph(self, event_id: str, session: Any, *, max_correlations: int = 25):
        self.calls.append(("alert_graph", event_id))
        self.options.append(max_correlations)
        self._special(event_id)
        if event_id != ALERT_ID:
            return None
        return AlertCenteredGraphPayload(
            alert=self.alert(),
            alert_definition=AlertDefinitionRecord(
                definition_id=self.s("definition_id", "def-1"),
                engine=self.s("engine", "suricata"),
                ruleset_namespace=self.s("ruleset_namespace", "et-open"),
                gid=1,
                sid=990001,
            ),
            endpoints=(self.endpoint(SRC_IP), self.endpoint(DST_IP)),
            correlations=self.edges(),
            flows=self.flows()[:max_correlations],
            max_correlations=max_correlations,
            has_more=self.flow_count > max_correlations,
        )

    def diagnose_alert_correlation(self, event_id: str, session: Any):
        self.calls.append(("diagnose", event_id))
        self._special(event_id)
        if event_id != ALERT_ID:
            return None
        reason = self.reason or (
            f"UNIQUE_STRONG_MATCH; ALL_HARD_GATES_PASSED; DEFAULT_ROUTING_DOMAIN_USED; {CANARY}_REASON"
            if self.hostile
            else "UNIQUE_STRONG_MATCH; ALL_HARD_GATES_PASSED"
        )
        return AlertCorrelationDiagnosticPayload(
            event_id=event_id,
            routing_domain_id=self.domain,
            pinned_policy_fingerprint=self.s("pinned_policy_fingerprint", hex_id("policy")),
            candidate_completeness=self.s("candidate_completeness", "COMPLETE"),
            path_a_count=1,
            path_b_count=1,
            merged_candidate_count=1,
            live_status=self.s("live_status", "STRONG"),
            live_selected_observation_id=FLOW_ID,
            live_evidence_digest=self.s("live_evidence_digest", hex_id("evidence")),
            live_reason=reason,
            persisted_correlations=self.edges(),
            max_persisted_edges=session.max_persisted_edges,
            persisted_has_more=self.edge_count >= session.max_persisted_edges,
            policy_comparison_status=PolicyComparisonStatus.COMPARABLE_DRIFT_DETECTED,
            persisted_vs_live_drift=True,
            drift_reasons=(DriftReasonCode.EVIDENCE_DIGEST_MISMATCH,),
        )

    def get_flow_observation_detail(self, observation_id: str, session: Any, *, max_alert_links: int = 25):
        self.calls.append(("flow_detail", observation_id))
        self.options.append(max_alert_links)
        self._special(observation_id)
        if observation_id != FLOW_ID:
            return None
        return FlowObservationDetailPayload(
            flow=self.flow(),
            endpoints=(self.endpoint(SRC_IP), self.endpoint(DST_IP)),
            inbound_correlations=(self.edge(LINKED_ALERT_ID),),
            linked_alerts=(self.alert(LINKED_ALERT_ID),),
            max_alert_links=max_alert_links,
            has_more=False,
        )

    def list_host_flows_window(self, host_ip, start_epoch_ns, end_epoch_ns, session, *, direction, limit=50):
        self.calls.append(("host_window", host_ip, start_epoch_ns, end_epoch_ns, direction.value, limit))
        if host_ip not in (SRC_IP, DST_IP):
            return None
        return HostFlowsWindowPayload(
            host_ip=host_ip,
            host_endpoint=self.endpoint(host_ip),
            direction=direction,
            window_start_epoch_ns=str(start_epoch_ns),
            window_end_epoch_ns=str(end_epoch_ns),
            limit=limit,
            has_more=self.flow_count > limit,
            flows=self.flows()[:limit],
            missing_start_ts_excluded_count=0,
            non_ns_start_ts_excluded_count=0,
            null_count_cap=session.null_count_cap,
        )
