"""
Four curated Phase 7A read-only investigation tools wrapping `InvestigationReadPort`.

Tools:
1. `get_alert_centered_graph`
2. `diagnose_alert_correlation`
3. `get_flow_observation_detail`
4. `list_host_flows_window`

Hardened per `C-02` & `C-09`:
- Uses shared `compute_envelope_payload_sha256` from `models.py`.
- Rejects control chars, lone UTF-16 surrogates, over-long IDs (> 512 chars), and
  epoch-ns values outside signed 64-bit integer range `[0, 2**63 - 1]`.
- Records `"<invalid>"` for rejected arguments rather than storing raw invalid strings.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import time
from typing import Any, Dict, List, Literal, Optional, Set, Tuple

from src.investigation.errors import (
    SAFE_ERROR_MESSAGES,
    InvestigationDeadlineExceededError,
    InvestigationError,
    InvestigationErrorCode,
    InvestigationInputError,
    InvestigationIntegrityError,
    normalize_error_code,
)
from src.investigation.ledger import InvestigationLedger
from src.investigation.models import (
    EMPTY_RESULT_STATEMENT,
    AlertCenteredGraphPayload,
    AlertCorrelationDiagnosticPayload,
    AlertRecordRef,
    CorrelationEdgeRef,
    FlowDirection,
    FlowObservationDetailPayload,
    FlowRecordRef,
    HostFlowsWindowPayload,
    InvestigationCaveat,
    IpRecordRef,
    PolicyComparisonStatus,
    RecordRef,
    ToolEnvelope,
    ToolPayload,
    VerificationStatusLabel,
    compute_envelope_payload_sha256,
    record_ref_key,
)
from src.investigation.ports import InvestigationReadPort
from src.investigation.session import InvestigationSessionContext

MAX_ID_LENGTH = 512
INT64_MAX = (2**63) - 1


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _has_forbidden_chars(raw: str) -> bool:
    return any(
        ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or 0xD800 <= ord(ch) <= 0xDFFF
        for ch in raw
    )


def validate_non_empty_id(raw: Any) -> str:
    """Validate an alert/flow ID (`C-09`): non-empty, <= 512 chars, no control/surrogate chars."""
    if not isinstance(raw, str) or _has_forbidden_chars(raw):
        raise InvestigationInputError()
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > MAX_ID_LENGTH:
        raise InvestigationInputError()
    return cleaned


def _validate_canonical_ip(raw: Any) -> str:
    if not isinstance(raw, str) or _has_forbidden_chars(raw):
        raise InvestigationInputError()
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > MAX_ID_LENGTH:
        raise InvestigationInputError()
    try:
        return ipaddress.ip_address(cleaned).compressed
    except ValueError as exc:
        raise InvestigationInputError() from exc


def _validate_bounded_int(raw: Any, low: int, high: int) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise InvestigationInputError()
    if raw < low or raw > high:
        raise InvestigationInputError()
    return raw


def _validate_epoch_ns_bounds(
    start_epoch_ns: Any, end_epoch_ns: Any, max_window_sec: int
) -> Tuple[int, int]:
    if isinstance(start_epoch_ns, bool) or not isinstance(start_epoch_ns, int):
        raise InvestigationInputError()
    if isinstance(end_epoch_ns, bool) or not isinstance(end_epoch_ns, int):
        raise InvestigationInputError()
    if start_epoch_ns < 0 or end_epoch_ns < start_epoch_ns or end_epoch_ns > INT64_MAX:
        raise InvestigationInputError()
    max_window_ns = max_window_sec * 1_000_000_000
    if (end_epoch_ns - start_epoch_ns) > max_window_ns:
        raise InvestigationInputError()
    return start_epoch_ns, end_epoch_ns


def _collect_citable_refs(payload: ToolPayload) -> Tuple[RecordRef, ...]:
    """Extract citable RecordRefs strictly from typed primary ID fields of returned records."""
    refs: List[RecordRef] = []
    seen: Set[Tuple[Any, ...]] = set()

    def _add(ref: RecordRef) -> None:
        key = record_ref_key(ref)
        if key not in seen:
            seen.add(key)
            refs.append(ref)

    if isinstance(payload, AlertCenteredGraphPayload):
        _add(AlertRecordRef(event_id=payload.alert.event_id))
        for ep in payload.endpoints:
            _add(IpRecordRef(scoped_id=ep.scoped_id))
        for edge in payload.correlations:
            _add(
                CorrelationEdgeRef(
                    event_id=edge.event_id,
                    observation_id=edge.observation_id,
                    evidence_digest=edge.evidence_digest,
                )
            )
        for flow in payload.flows:
            _add(FlowRecordRef(observation_id=flow.observation_id))
    elif isinstance(payload, AlertCorrelationDiagnosticPayload):
        _add(AlertRecordRef(event_id=payload.event_id))
        for edge in payload.persisted_correlations:
            _add(
                CorrelationEdgeRef(
                    event_id=edge.event_id,
                    observation_id=edge.observation_id,
                    evidence_digest=edge.evidence_digest,
                )
            )
    elif isinstance(payload, FlowObservationDetailPayload):
        _add(FlowRecordRef(observation_id=payload.flow.observation_id))
        for ep in payload.endpoints:
            _add(IpRecordRef(scoped_id=ep.scoped_id))
        for edge in payload.inbound_correlations:
            _add(
                CorrelationEdgeRef(
                    event_id=edge.event_id,
                    observation_id=edge.observation_id,
                    evidence_digest=edge.evidence_digest,
                )
            )
        for alert in payload.linked_alerts:
            _add(AlertRecordRef(event_id=alert.event_id))
    elif isinstance(payload, HostFlowsWindowPayload):
        _add(IpRecordRef(scoped_id=payload.host_endpoint.scoped_id))
        for flow in payload.flows:
            _add(FlowRecordRef(observation_id=flow.observation_id))

    return tuple(refs)


def _derive_payload_metadata(
    payload: ToolPayload,
) -> Tuple[bool, bool, Tuple[InvestigationCaveat, ...]]:
    """Derive `(is_complete, empty_result, sorted_caveats)` deterministically from a payload."""
    caveats: Set[InvestigationCaveat] = set()
    is_complete = True
    empty_result = False

    if isinstance(payload, AlertCenteredGraphPayload):
        if payload.has_more:
            is_complete = False
            caveats.add(InvestigationCaveat.TRUNCATED)
        if len(payload.correlations) == 0:
            empty_result = True
            caveats.add(InvestigationCaveat.EMPTY_RESULT)
        for edge in payload.correlations:
            if edge.verification_status == VerificationStatusLabel.UNVERIFIED_INCOMPLETE:
                caveats.add(InvestigationCaveat.UNVERIFIED_INCOMPLETE)
            elif edge.verification_status == VerificationStatusLabel.UNKNOWN_LEGACY:
                caveats.add(InvestigationCaveat.UNKNOWN_LEGACY)
    elif isinstance(payload, AlertCorrelationDiagnosticPayload):
        if payload.persisted_has_more or payload.candidate_completeness == "TRUNCATED":
            is_complete = False
            caveats.add(InvestigationCaveat.TRUNCATED)
        if payload.candidate_completeness != "COMPLETE":
            is_complete = False
        if payload.policy_comparison_status == PolicyComparisonStatus.POLICY_MISMATCH_NOT_COMPARABLE:
            caveats.add(InvestigationCaveat.POLICY_MISMATCH_NOT_COMPARABLE)
        if len(payload.persisted_correlations) == 0 and payload.merged_candidate_count == 0:
            empty_result = True
            caveats.add(InvestigationCaveat.EMPTY_RESULT)
        for edge in payload.persisted_correlations:
            if edge.verification_status == VerificationStatusLabel.UNVERIFIED_INCOMPLETE:
                caveats.add(InvestigationCaveat.UNVERIFIED_INCOMPLETE)
            elif edge.verification_status == VerificationStatusLabel.UNKNOWN_LEGACY:
                caveats.add(InvestigationCaveat.UNKNOWN_LEGACY)
    elif isinstance(payload, FlowObservationDetailPayload):
        if payload.has_more:
            is_complete = False
            caveats.add(InvestigationCaveat.TRUNCATED)
        if len(payload.inbound_correlations) == 0:
            empty_result = True
            caveats.add(InvestigationCaveat.EMPTY_RESULT)
        for edge in payload.inbound_correlations:
            if edge.verification_status == VerificationStatusLabel.UNVERIFIED_INCOMPLETE:
                caveats.add(InvestigationCaveat.UNVERIFIED_INCOMPLETE)
            elif edge.verification_status == VerificationStatusLabel.UNKNOWN_LEGACY:
                caveats.add(InvestigationCaveat.UNKNOWN_LEGACY)
    elif isinstance(payload, HostFlowsWindowPayload):
        # R-04: Always disclose start-time-only window semantics.
        caveats.add(InvestigationCaveat.WINDOW_START_TIME_ONLY_LONG_FLOWS_EXCLUDED)
        if payload.has_more:
            is_complete = False
            caveats.add(InvestigationCaveat.TRUNCATED)
        if (
            payload.missing_start_ts_excluded_count > 0
            or payload.non_ns_start_ts_excluded_count > 0
        ):
            is_complete = False
            caveats.add(InvestigationCaveat.NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED)
        if len(payload.flows) == 0:
            empty_result = True
            caveats.add(InvestigationCaveat.EMPTY_RESULT)

    sorted_caveats = tuple(sorted(caveats, key=lambda c: c.value))
    return is_complete, empty_result, sorted_caveats


class InvestigationToolset:
    """Bounded, domain-scoped, read-only Phase 7A four-tool facade."""

    def __init__(
        self,
        port: InvestigationReadPort,
        session: InvestigationSessionContext,
        ledger: InvestigationLedger,
    ) -> None:
        if ledger.routing_domain_id != session.routing_domain_id:
            raise InvestigationInputError()
        self._port = port
        self._session = session
        self._ledger = ledger
        self._call_counter = len(ledger.entries())

    @property
    def session(self) -> InvestigationSessionContext:
        return self._session

    @property
    def ledger(self) -> InvestigationLedger:
        return self._ledger

    def _next_call_id(self) -> str:
        self._call_counter += 1
        return f"call-{self._call_counter:03d}"

    def _record_envelope(
        self,
        *,
        call_id: str,
        tool_name: Literal[
            "get_alert_centered_graph",
            "diagnose_alert_correlation",
            "get_flow_observation_detail",
            "list_host_flows_window",
        ],
        arguments: Dict[str, Any],
        status: Literal["OK", "NOT_FOUND", "ERROR"],
        error_code: Optional[InvestigationErrorCode],
        payload: Optional[ToolPayload],
        is_complete: bool,
        empty_result: bool,
        caveats: Tuple[InvestigationCaveat, ...],
        citable_refs: Tuple[RecordRef, ...],
        started_monotonic: float,
    ) -> ToolEnvelope:
        latency_ms = max(0.0, (time.monotonic() - started_monotonic) * 1000.0)
        error_message = SAFE_ERROR_MESSAGES[error_code] if error_code is not None else None
        empty_stmt = EMPTY_RESULT_STATEMENT if empty_result else None

        digest = compute_envelope_payload_sha256(
            tool_name=tool_name,
            routing_domain_id=self._session.routing_domain_id,
            arguments=arguments,
            status=status,
            error_code=error_code,
            payload=payload,
            is_complete=is_complete,
            empty_result=empty_result,
            caveats=caveats,
        )

        envelope = ToolEnvelope(
            call_id=call_id,
            tool_name=tool_name,
            routing_domain_id=self._session.routing_domain_id,
            arguments=arguments,
            status=status,
            error_code=error_code,
            error_message=error_message,
            payload=payload,
            is_complete=is_complete,
            empty_result=empty_result,
            empty_result_statement=empty_stmt,
            caveats=caveats,
            citable_refs=citable_refs,
            was_sanitized=False,
            canonical_payload_sha256=digest,
            raw_payload_sha256=digest,
            observed_at_utc=_utc_now_iso(),
            latency_ms=latency_ms,
        )
        self._ledger.append(envelope)
        return envelope

    def _record_error(
        self,
        *,
        call_id: str,
        tool_name: Literal[
            "get_alert_centered_graph",
            "diagnose_alert_correlation",
            "get_flow_observation_detail",
            "list_host_flows_window",
        ],
        arguments: Dict[str, Any],
        exc: BaseException,
        started_monotonic: float,
    ) -> ToolEnvelope:
        code = normalize_error_code(exc)
        if code == InvestigationErrorCode.DOMAIN_NOT_FOUND:
            code = InvestigationErrorCode.NOT_FOUND
        caveats: Tuple[InvestigationCaveat, ...] = ()
        if code == InvestigationErrorCode.SESSION_DEADLINE_EXCEEDED:
            caveats = (InvestigationCaveat.DEADLINE_EXCEEDED,)
        return self._record_envelope(
            call_id=call_id,
            tool_name=tool_name,
            arguments=arguments,
            status="ERROR",
            error_code=code,
            payload=None,
            is_complete=False,
            empty_result=False,
            caveats=caveats,
            citable_refs=(),
            started_monotonic=started_monotonic,
        )

    def _record_not_found(
        self,
        *,
        call_id: str,
        tool_name: Literal[
            "get_alert_centered_graph",
            "diagnose_alert_correlation",
            "get_flow_observation_detail",
            "list_host_flows_window",
        ],
        arguments: Dict[str, Any],
        started_monotonic: float,
    ) -> ToolEnvelope:
        return self._record_envelope(
            call_id=call_id,
            tool_name=tool_name,
            arguments=arguments,
            status="NOT_FOUND",
            error_code=InvestigationErrorCode.NOT_FOUND,
            payload=None,
            is_complete=True,
            empty_result=True,
            caveats=(InvestigationCaveat.EMPTY_RESULT,),
            citable_refs=(),
            started_monotonic=started_monotonic,
        )

    def get_alert_centered_graph(
        self,
        event_id: str,
        *,
        max_correlations: Optional[int] = None,
    ) -> ToolEnvelope:
        """Tool 1: Load same-domain Suricata alert, definition, endpoints, and bounded correlations."""
        call_id = self._next_call_id()
        started = time.monotonic()
        effective_max = (
            self._session.max_correlations if max_correlations is None else max_correlations
        )
        # C-09: Never record raw unvalidated input strings into ledger arguments.
        safe_args: Dict[str, Any] = {"event_id": "<invalid>", "max_correlations": -1}
        try:
            cleaned_id = validate_non_empty_id(event_id)
            bounded_max = _validate_bounded_int(effective_max, 1, self._session.max_correlations)
            safe_args = {"event_id": cleaned_id, "max_correlations": bounded_max}
            self._session.require_remaining_deadline_sec()
            payload = self._port.get_alert_centered_graph(
                cleaned_id,
                self._session,
                max_correlations=bounded_max,
            )
            self._session.require_remaining_deadline_sec()
            if payload is not None and (
                not isinstance(payload, AlertCenteredGraphPayload)
                or payload.alert.event_id != cleaned_id
                or payload.alert.routing_domain_id != self._session.routing_domain_id
            ):
                raise InvestigationIntegrityError()
        except (InvestigationDeadlineExceededError, InvestigationError, Exception) as exc:
            return self._record_error(
                call_id=call_id,
                tool_name="get_alert_centered_graph",
                arguments=safe_args,
                exc=exc,
                started_monotonic=started,
            )

        if payload is None:
            return self._record_not_found(
                call_id=call_id,
                tool_name="get_alert_centered_graph",
                arguments=safe_args,
                started_monotonic=started,
            )
        is_complete, empty_result, caveats = _derive_payload_metadata(payload)
        return self._record_envelope(
            call_id=call_id,
            tool_name="get_alert_centered_graph",
            arguments=safe_args,
            status="OK",
            error_code=None,
            payload=payload,
            is_complete=is_complete,
            empty_result=empty_result,
            caveats=caveats,
            citable_refs=_collect_citable_refs(payload),
            started_monotonic=started,
        )

    def diagnose_alert_correlation(self, event_id: str) -> ToolEnvelope:
        """Tool 2: Read-only Phase 4A correlation diagnostic under server-pinned policy."""
        call_id = self._next_call_id()
        started = time.monotonic()
        safe_args: Dict[str, Any] = {
            "event_id": "<invalid>",
            "pinned_policy_fingerprint": self._session.pinned_policy_fingerprint,
        }
        try:
            cleaned_id = validate_non_empty_id(event_id)
            safe_args = {
                "event_id": cleaned_id,
                "pinned_policy_fingerprint": self._session.pinned_policy_fingerprint,
            }
            self._session.require_remaining_deadline_sec()
            payload = self._port.diagnose_alert_correlation(cleaned_id, self._session)
            self._session.require_remaining_deadline_sec()
            if payload is not None and (
                not isinstance(payload, AlertCorrelationDiagnosticPayload)
                or payload.event_id != cleaned_id
                or payload.routing_domain_id != self._session.routing_domain_id
            ):
                raise InvestigationIntegrityError()
        except (InvestigationError, Exception) as exc:
            return self._record_error(
                call_id=call_id,
                tool_name="diagnose_alert_correlation",
                arguments=safe_args,
                exc=exc,
                started_monotonic=started,
            )

        if payload is None:
            return self._record_not_found(
                call_id=call_id,
                tool_name="diagnose_alert_correlation",
                arguments=safe_args,
                started_monotonic=started,
            )
        is_complete, empty_result, caveats = _derive_payload_metadata(payload)
        return self._record_envelope(
            call_id=call_id,
            tool_name="diagnose_alert_correlation",
            arguments=safe_args,
            status="OK",
            error_code=None,
            payload=payload,
            is_complete=is_complete,
            empty_result=empty_result,
            caveats=caveats,
            citable_refs=_collect_citable_refs(payload),
            started_monotonic=started,
        )

    def get_flow_observation_detail(
        self,
        observation_id: str,
        *,
        max_alert_links: Optional[int] = None,
    ) -> ToolEnvelope:
        """Tool 3: Fetch one Zeek FlowObservation and bounded inbound same-domain alert links."""
        call_id = self._next_call_id()
        started = time.monotonic()
        effective_max = (
            self._session.max_alert_links if max_alert_links is None else max_alert_links
        )
        safe_args: Dict[str, Any] = {"observation_id": "<invalid>", "max_alert_links": -1}
        try:
            cleaned_id = validate_non_empty_id(observation_id)
            bounded_max = _validate_bounded_int(effective_max, 1, self._session.max_alert_links)
            safe_args = {"observation_id": cleaned_id, "max_alert_links": bounded_max}
            self._session.require_remaining_deadline_sec()
            payload = self._port.get_flow_observation_detail(
                cleaned_id,
                self._session,
                max_alert_links=bounded_max,
            )
            self._session.require_remaining_deadline_sec()
            if payload is not None and (
                not isinstance(payload, FlowObservationDetailPayload)
                or payload.flow.observation_id != cleaned_id
                or payload.flow.routing_domain_id != self._session.routing_domain_id
            ):
                raise InvestigationIntegrityError()
        except (InvestigationError, Exception) as exc:
            return self._record_error(
                call_id=call_id,
                tool_name="get_flow_observation_detail",
                arguments=safe_args,
                exc=exc,
                started_monotonic=started,
            )

        if payload is None:
            return self._record_not_found(
                call_id=call_id,
                tool_name="get_flow_observation_detail",
                arguments=safe_args,
                started_monotonic=started,
            )
        is_complete, empty_result, caveats = _derive_payload_metadata(payload)
        return self._record_envelope(
            call_id=call_id,
            tool_name="get_flow_observation_detail",
            arguments=safe_args,
            status="OK",
            error_code=None,
            payload=payload,
            is_complete=is_complete,
            empty_result=empty_result,
            caveats=caveats,
            citable_refs=_collect_citable_refs(payload),
            started_monotonic=started,
        )

    def list_host_flows_window(
        self,
        host_ip: str,
        start_epoch_ns: int,
        end_epoch_ns: int,
        *,
        direction: FlowDirection = FlowDirection.BOTH,
        limit: Optional[int] = None,
    ) -> ToolEnvelope:
        """Tool 4: Bounded start-time window listing of distinct Zeek flows for one host IP."""
        call_id = self._next_call_id()
        started = time.monotonic()
        effective_limit = self._session.max_host_flows_limit if limit is None else limit
        safe_args: Dict[str, Any] = {
            "host_ip": "<invalid>",
            "start_epoch_ns": "<invalid>",
            "end_epoch_ns": "<invalid>",
            "direction": "<invalid>",
            "limit": -1,
        }
        try:
            canon_ip = _validate_canonical_ip(host_ip)
            start_ns, end_ns = _validate_epoch_ns_bounds(
                start_epoch_ns, end_epoch_ns, self._session.max_window_sec
            )
            if not isinstance(direction, FlowDirection):
                raise InvestigationInputError()
            bounded_limit = _validate_bounded_int(
                effective_limit, 1, self._session.max_host_flows_limit
            )
            safe_args = {
                "host_ip": canon_ip,
                "start_epoch_ns": str(start_ns),
                "end_epoch_ns": str(end_ns),
                "direction": direction.value,
                "limit": bounded_limit,
            }
            self._session.require_remaining_deadline_sec()
            payload = self._port.list_host_flows_window(
                canon_ip,
                start_ns,
                end_ns,
                self._session,
                direction=direction,
                limit=bounded_limit,
            )
            self._session.require_remaining_deadline_sec()
            if payload is not None and (
                not isinstance(payload, HostFlowsWindowPayload)
                or payload.host_ip != canon_ip
                or payload.host_endpoint.address != canon_ip
                or payload.host_endpoint.routing_domain_id != self._session.routing_domain_id
                or payload.direction != direction
                or payload.window_start_epoch_ns != str(start_ns)
                or payload.window_end_epoch_ns != str(end_ns)
            ):
                raise InvestigationIntegrityError()
        except (InvestigationError, Exception) as exc:
            return self._record_error(
                call_id=call_id,
                tool_name="list_host_flows_window",
                arguments=safe_args,
                exc=exc,
                started_monotonic=started,
            )

        if payload is None:
            return self._record_not_found(
                call_id=call_id,
                tool_name="list_host_flows_window",
                arguments=safe_args,
                started_monotonic=started,
            )
        is_complete, empty_result, caveats = _derive_payload_metadata(payload)
        return self._record_envelope(
            call_id=call_id,
            tool_name="list_host_flows_window",
            arguments=safe_args,
            status="OK",
            error_code=None,
            payload=payload,
            is_complete=is_complete,
            empty_result=empty_result,
            caveats=caveats,
            citable_refs=_collect_citable_refs(payload),
            started_monotonic=started,
        )
