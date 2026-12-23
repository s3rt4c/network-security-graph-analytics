"""
In-memory append-only investigation ledger (`ADR-004`, `ADR-005A`, `C-05`).

Records every executed tool envelope, exposes deterministic content digests excluding
volatile timestamps/latencies, and resolves recursively frozen typed `RecordRef` lookups
strictly from structured returned records (never free-text scraping or echoed arguments).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Dict, List, Optional, Tuple

from src.investigation.errors import InvestigationIntegrityError
from src.investigation.models import (
    AlertCenteredGraphPayload,
    AlertCorrelationDiagnosticPayload,
    AlertRecordRef,
    CorrelationEdgeRef,
    FlowObservationDetailPayload,
    FlowRecordRef,
    HostFlowsWindowPayload,
    InvestigationCaveat,
    IpRecordRef,
    RecordRef,
    ToolEnvelope,
    canonical_sha256,
    deep_freeze_value,
    record_ref_key,
)


def extract_typed_records_from_envelope(
    envelope: ToolEnvelope,
) -> Dict[Tuple[Any, ...], Mapping[str, Any]]:
    """Build a strict typed RecordRef -> recursively frozen record index from payload ONLY (`C-05`)."""
    index: Dict[Tuple[Any, ...], Mapping[str, Any]] = {}
    if envelope.status != "OK" or envelope.payload is None:
        return index

    def _store(ref: RecordRef, model_dict: Dict[str, Any]) -> None:
        index[record_ref_key(ref)] = deep_freeze_value(model_dict)

    payload = envelope.payload
    if isinstance(payload, AlertCenteredGraphPayload):
        _store(AlertRecordRef(event_id=payload.alert.event_id), payload.alert.model_dump(mode="json"))
        for ep in payload.endpoints:
            _store(IpRecordRef(scoped_id=ep.scoped_id), ep.model_dump(mode="json"))
        for edge in payload.correlations:
            _store(
                CorrelationEdgeRef(
                    event_id=edge.event_id,
                    observation_id=edge.observation_id,
                    evidence_digest=edge.evidence_digest,
                ),
                edge.model_dump(mode="json"),
            )
        for flow in payload.flows:
            _store(FlowRecordRef(observation_id=flow.observation_id), flow.model_dump(mode="json"))
    elif isinstance(payload, AlertCorrelationDiagnosticPayload):
        _store(AlertRecordRef(event_id=payload.event_id), payload.model_dump(mode="json"))
        for edge in payload.persisted_correlations:
            _store(
                CorrelationEdgeRef(
                    event_id=edge.event_id,
                    observation_id=edge.observation_id,
                    evidence_digest=edge.evidence_digest,
                ),
                edge.model_dump(mode="json"),
            )
    elif isinstance(payload, FlowObservationDetailPayload):
        _store(FlowRecordRef(observation_id=payload.flow.observation_id), payload.flow.model_dump(mode="json"))
        for ep in payload.endpoints:
            _store(IpRecordRef(scoped_id=ep.scoped_id), ep.model_dump(mode="json"))
        for edge in payload.inbound_correlations:
            _store(
                CorrelationEdgeRef(
                    event_id=edge.event_id,
                    observation_id=edge.observation_id,
                    evidence_digest=edge.evidence_digest,
                ),
                edge.model_dump(mode="json"),
            )
        for alert in payload.linked_alerts:
            _store(AlertRecordRef(event_id=alert.event_id), alert.model_dump(mode="json"))
    elif isinstance(payload, HostFlowsWindowPayload):
        _store(
            IpRecordRef(scoped_id=payload.host_endpoint.scoped_id),
            payload.host_endpoint.model_dump(mode="json"),
        )
        for flow in payload.flows:
            _store(FlowRecordRef(observation_id=flow.observation_id), flow.model_dump(mode="json"))

    return index


class InvestigationLedger:
    """In-memory append-only ledger scoped to a single trusted routing_domain_id."""

    def __init__(self, routing_domain_id: str) -> None:
        if not isinstance(routing_domain_id, str) or not routing_domain_id.strip():
            raise InvestigationIntegrityError()
        self._routing_domain_id: str = routing_domain_id.strip().lower()
        self._entries: List[ToolEnvelope] = []
        self._entries_by_call_id: Dict[str, ToolEnvelope] = {}
        self._record_index_by_call_id: Dict[str, Dict[Tuple[Any, ...], Mapping[str, Any]]] = {}

    @property
    def routing_domain_id(self) -> str:
        return self._routing_domain_id

    def append(self, envelope: ToolEnvelope) -> None:
        """Append one validated ToolEnvelope; rejects duplicate call_id or foreign domain."""
        if not isinstance(envelope, ToolEnvelope):
            raise InvestigationIntegrityError()
        if envelope.routing_domain_id != self._routing_domain_id:
            raise InvestigationIntegrityError()
        if envelope.call_id in self._entries_by_call_id:
            raise InvestigationIntegrityError()
        self._entries.append(envelope)
        self._entries_by_call_id[envelope.call_id] = envelope
        self._record_index_by_call_id[envelope.call_id] = extract_typed_records_from_envelope(
            envelope
        )

    def entries(self) -> Tuple[ToolEnvelope, ...]:
        """Return immutable snapshot of all recorded tool envelopes in execution order."""
        return tuple(self._entries)

    def get_envelope(self, call_id: str) -> Optional[ToolEnvelope]:
        return self._entries_by_call_id.get(call_id)

    def resolve_record(
        self,
        source_call_id: str,
        record_ref: RecordRef,
    ) -> Optional[Mapping[str, Any]]:
        """Resolve a recursively frozen typed RecordRef strictly from `source_call_id` (`C-05`)."""
        call_index = self._record_index_by_call_id.get(source_call_id)
        if call_index is None:
            return None
        return call_index.get(record_ref_key(record_ref))

    def required_caveats(self) -> Tuple[InvestigationCaveat, ...]:
        """Return deterministically sorted union of all caveats recorded across all tool calls."""
        caveat_set = set()
        for entry in self._entries:
            caveat_set.update(entry.caveats)
        return tuple(sorted(caveat_set, key=lambda c: c.value))

    def canonical_digest_sha256(self) -> str:
        """Deterministic integrity digest of the ledger excluding volatile timestamps/latency."""
        payload = {
            "routing_domain_id": self._routing_domain_id,
            "entries": [entry.deterministic_digest_view() for entry in self._entries],
        }
        return canonical_sha256(payload)
