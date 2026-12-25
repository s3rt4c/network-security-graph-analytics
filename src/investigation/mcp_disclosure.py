"""
Disclosure gate, handle map, projection and result budgets for the MCP adapter (Phase 7B).

Pure Python; never imports the MCP SDK. Results are built by allowlist: a core field
that is not named here is never emitted.

Rules that hold in every profile:
- The routing domain, `scoped_id` and the default-domain reason codes are never emitted.
- Values outside `untrusted_telemetry` are constrained to closed vocabularies or
  strict formats. Error messages and caveats come from fixed tables.
- Every result says `verification: NOT_PERFORMED`.
"""

from __future__ import annotations

from dataclasses import replace
import ipaddress
import json
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
import uuid

from src.correlation.models import (
    CandidateCompleteness,
    CommunityIdStatus,
    CorrelationStatus,
    TemporalRelation,
    TupleOrientation,
)
from src.investigation.ledger import InvestigationLedger
from src.investigation.mcp_contracts import (
    ADVISORY,
    ERROR_MESSAGES,
    RESULT_SCHEMA_VERSION,
    TOOL_ALERT_GRAPH,
    TOOL_DIAGNOSE,
    TOOL_FLOW_DETAIL,
    TOOL_HOST_WINDOW,
    VERIFICATION,
    ArgumentError,
    parse_arguments,
)
from src.investigation.models import (
    EMPTY_RESULT_STATEMENT,
    AlertCenteredGraphPayload,
    AlertCorrelationDiagnosticPayload,
    FlowDirection,
    FlowObservationDetailPayload,
    HostFlowsWindowPayload,
    ToolEnvelope,
    canonical_json_bytes,
    canonical_sha256,
)
from src.investigation.ports import InvestigationReadPort
from src.investigation.session import InvestigationSessionContext
from src.investigation.tools import InvestigationToolset

PROFILES: Tuple[str, ...] = ("metadata", "network", "full")
CLASSIFICATIONS: Tuple[str, ...] = ("PUBLIC", "SYNTHETIC", "RESTRICTED")

MAX_RESULT_BYTES = 24_000
# The wire carries a result twice: as structured content and as an escaped text block.
MAX_WIRE_BYTES = 49_000
MAX_CUMULATIVE_BYTES = 1_048_576
MAX_TEXT_CHARS = 512
MAX_EDGE_TEXT_BYTES = 128

_HANDLE_KINDS = ("alert", "flow", "host", "edge", "def")
_HANDLE_PATTERN = re.compile(r"(?:alert|flow|host|edge|def)-[0-9a-f]{8}-[0-9]+")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_COMMUNITY_ID = re.compile(r"1:[A-Za-z0-9+/]{27}=")
_NUMERIC = re.compile(r"-?[0-9]{1,30}(\.[0-9]{1,18})?")
_UTC = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:?[0-9]{2})"
)
# Printable characters that still render as nothing: joiners, fillers, blank braille,
# variation selectors and the tag block. Controls, format characters, separators other
# than the plain space, surrogates and unassigned code points are not printable.
_INVISIBLE = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f"
    "\uffa0\U000e0000-\U000e0fff]"
)

_PROTOCOLS = frozenset({"TCP", "UDP", "ICMP", "ICMP6", "SCTP"})
_CONN_STATES = frozenset(
    {"S0", "S1", "SF", "REJ", "S2", "S3", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"}
)
_TUPLE_ORIENTATIONS = frozenset(item.value for item in TupleOrientation)
_COMMUNITY_STATUSES = frozenset(item.value for item in CommunityIdStatus)
_TEMPORAL_RELATIONS = frozenset(item.value for item in TemporalRelation)
_COMPLETENESS = frozenset(item.value for item in CandidateCompleteness)
_LIVE_STATUSES = frozenset(item.value for item in CorrelationStatus)
_CORRELATION_METHODS = frozenset(
    {
        "cid_verified_5tuple_temporal",
        "cid_seed_verified_5tuple_temporal",
        "cid_verified_icmp_temporal",
        "cid_seed_verified_icmp_temporal",
        "tuple_temporal_no_cid",
    }
)

# The correlation engine's reason codes, without the two that reveal the default domain.
REASON_CODES = frozenset(
    {
        "ALL_CANDIDATES_REJECTED",
        "ALL_HARD_GATES_PASSED",
        "CANDIDATE_CAP_EXCEEDED",
        "CANDIDATE_COMPLETENESS_UNKNOWN",
        "CANDIDATE_RETRIEVAL_ERROR",
        "CANDIDATE_SET_TRUNCATED",
        "COMMUNITY_ID_CONFLICT",
        "COMMUNITY_ID_REQUIRED",
        "COMMUNITY_ID_SEED_UNVERIFIED",
        "COMMUNITY_ID_SEED_VERIFICATION_FAILED",
        "ICMP_REQUIRES_COMMUNITY_ID",
        "INCOMPLETE_CANDIDATE_EVALUATION",
        "INVALID_FLOW_INTERVAL",
        "IP_ENDPOINT_MISMATCH",
        "IP_VERSION_MISMATCH",
        "MISSING_ALERT_PROTOCOL",
        "MISSING_FLOW_PROTOCOL",
        "MISSING_SURICATA_TIMEZONE",
        "MISSING_ZEEK_END_REQUIRES_OPT_IN",
        "MISSING_ZEEK_START_EPOCH",
        "MULTIPLE_STRONG_CANDIDATES",
        "MULTIPLE_STRONG_CANDIDATES_MULTI_SENSOR",
        "NO_CANDIDATE_FLOWS",
        "NO_STRONG_CANDIDATE_INSUFFICIENT_EVIDENCE",
        "OUTSIDE_TEMPORAL_WINDOW",
        "PARTIAL_ALERT_PORTS",
        "PARTIAL_PORTS",
        "PORT_MISMATCH",
        "PROTOCOL_MISMATCH",
        "ROUTING_DOMAIN_MISMATCH",
        "SENSOR_PAIR_DISALLOWED",
        "STRONG_WITH_PLAUSIBLE_UNRESOLVED_RIVAL",
        "TOLERANCE_MATCH_REQUIRES_OPT_IN",
        "UNIQUE_STRONG_MATCH",
        "UNSUPPORTED_PROTOCOL",
    }
    | {f"COMMUNITY_ID_{item.value}" for item in CommunityIdStatus}
    | {f"ORIENTATION_{item.value}" for item in TupleOrientation}
    | {f"TEMPORAL_{item.value}" for item in TemporalRelation}
)


class DisclosureGateError(Exception):
    """Startup refused. The message is fixed and carries no configuration values."""


def check_startup_gate(dataset_classification: str, profile: str) -> None:
    """Allow only an explicit SYNTHETIC classification (Phase 7B authorizes nothing else)."""
    if profile not in PROFILES or dataset_classification != "SYNTHETIC":
        raise DisclosureGateError(
            "refusing to start: Phase 7B serves only datasets declared SYNTHETIC"
        )


class _Refused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class HandleMap:
    """Per-process opaque handles. Nothing is persisted."""

    def __init__(self) -> None:
        self.nonce = uuid.uuid4().hex[:8]
        self._count = 0
        self._by_key: Dict[Tuple[str, Any], str] = {}
        self._by_handle: Dict[str, Tuple[str, Any]] = {}
        self._epoch_ns: Dict[Tuple[str, str], int] = {}

    def issue(self, kind: str, real: Any) -> str:
        if kind not in _HANDLE_KINDS:
            raise ValueError("unknown handle kind")
        key = (kind, real)
        handle = self._by_key.get(key)
        if handle is None:
            self._count += 1
            handle = f"{kind}-{self.nonce}-{self._count}"
            self._by_key[key] = handle
            self._by_handle[handle] = key
        return handle

    def resolve(self, value: str, kinds: Tuple[str, ...]) -> Optional[Tuple[str, Any]]:
        """Return `(kind, real)` for an issued handle, or None for a literal value."""
        if _HANDLE_PATTERN.fullmatch(value) is None:
            return None
        key = self._by_handle.get(value)
        if key is None:
            raise _Refused("UNKNOWN_HANDLE")
        if key[0] not in kinds:
            raise _Refused("INVALID_INPUT")
        return key

    def remember_time(self, kind: str, real: str, epoch_ns: Optional[str]) -> None:
        if epoch_ns is not None:
            self._epoch_ns[(kind, real)] = int(epoch_ns)

    def time_of(self, ref: str) -> int:
        """Stored timestamp of an alert or flow already returned by this process."""
        key = self.resolve(ref, ("alert", "flow"))
        candidates = [key] if key is not None else [("alert", ref), ("flow", ref)]
        for candidate in candidates:
            if candidate in self._epoch_ns:
                return self._epoch_ns[candidate]
        raise _Refused("INVALID_INPUT")


def _cap_bytes(text: str, limit: int) -> str:
    while len(json.dumps(text, ensure_ascii=False).encode("utf-8")) - 2 > limit:
        excess = len(json.dumps(text, ensure_ascii=False).encode("utf-8")) - 2 - limit
        text = text[: -max(1, excess // 6)]
    return text


def _match(pattern: "re.Pattern[str]", value: Any) -> Optional[str]:
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def _member(value: Any, vocabulary: Iterable[str]) -> Optional[str]:
    if value is None:
        return None
    return value if value in vocabulary else "OTHER"


def _integer(value: Any) -> Optional[int]:
    return value if type(value) is int else None


def _protocol(value: Any) -> Optional[str]:
    if value is None:
        return None
    folded = value.upper()
    if folded == "ICMPV6":
        folded = "ICMP6"
    return folded if folded in _PROTOCOLS else "OTHER"


def _address(value: Any) -> Optional[str]:
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        return None


def reason_codes(value: Any) -> List[str]:
    """Keep only known codes; anything else is dropped without trace."""
    if not isinstance(value, str):
        return []
    known = (part.strip() for part in value.split(";"))
    return list(dict.fromkeys(code for code in known if code in REASON_CODES))


def _join_codes(codes: List[str], limit: int) -> Optional[str]:
    """Join whole codes only, within `limit` characters."""
    joined = ""
    for code in codes:
        candidate = f"{joined}; {code}" if joined else code
        if len(candidate) > limit:
            break
        joined = candidate
    return joined or None


def _strip_invisible(value: str) -> str:
    return _INVISIBLE.sub("", "".join(ch for ch in value if ch.isprintable()))


def _present(record: Dict[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in record.items() if value is not None}


class _Projector:
    """Build the disclosed view of one payload."""

    def __init__(self, profile: str, handles: HandleMap) -> None:
        self.level = PROFILES.index(profile)
        self.handles = handles
        self.sanitized = False

    @property
    def network(self) -> bool:
        return self.level >= 1

    @property
    def full(self) -> bool:
        return self.level >= 2

    def text(self, value: Any, *, edge: bool = False) -> Optional[str]:
        if not self.full or not isinstance(value, str):
            return None
        cleaned = _strip_invisible(value)[:MAX_TEXT_CHARS]
        if edge:
            cleaned = _cap_bytes(cleaned, MAX_EDGE_TEXT_BYTES)
        if cleaned != value:
            self.sanitized = True
        return cleaned

    def digest(self, value: Any) -> Optional[str]:
        """A stored digest in its only valid form; dropping a malformed one is flagged."""
        if not self.full or value is None:
            return None
        matched = _match(_HEX64, value)
        if matched is None:
            self.sanitized = True
        return matched

    def telemetry(self, record: Dict[str, Any], fields: Dict[str, Any]) -> Dict[str, Any]:
        if self.full:
            present = _present(fields)
            if present:
                record["untrusted_telemetry"] = present
        return record

    def host(self, address: Any) -> Optional[Dict[str, Any]]:
        canonical = _address(address)
        if canonical is None:
            return None
        record: Dict[str, Any] = {
            "ref": self.handles.issue("host", canonical),
            "ip_version": ipaddress.ip_address(canonical).version,
        }
        if self.network:
            record["ip"] = canonical
        return record

    def _endpoints(self, record: Dict[str, Any], source: Any) -> None:
        for side, address, port in (
            ("src", source.src_ip, source.src_port),
            ("dst", source.dst_ip, source.dst_port),
        ):
            host = self.host(address)
            if host is not None:
                record[f"{side}_host_ref"] = host["ref"]
                if self.network:
                    record[f"{side}_ip"] = host["ip"]
            if self.network:
                record[f"{side}_port"] = _integer(port)

    def _offset(self, epoch_ns: Optional[str], anchor_ns: Optional[int]) -> Optional[int]:
        if epoch_ns is None or anchor_ns is None:
            return None
        return (int(epoch_ns) - anchor_ns) // 1_000_000

    def alert(self, alert: Any, anchor_ns: Optional[int]) -> Dict[str, Any]:
        self.handles.remember_time("alert", alert.event_id, alert.timestamp_epoch_ns)
        record: Dict[str, Any] = {
            "ref": self.handles.issue("alert", alert.event_id),
            "severity": _integer(alert.severity),
            "protocol": _protocol(alert.protocol),
            "offset_ms": self._offset(alert.timestamp_epoch_ns, anchor_ns),
        }
        self._endpoints(record, alert)
        if self.network:
            record.update(
                event_id=_match(_HEX64, alert.event_id),
                community_id=_match(_COMMUNITY_ID, alert.community_id),
                gid=_integer(alert.gid),
                sid=_integer(alert.sid),
                rev=_integer(alert.rev),
                timestamp_epoch_ns=alert.timestamp_epoch_ns,
            )
        telemetry = {
            name: self.text(raw)
            for name, raw in (
                ("signature", alert.signature),
                ("category", alert.category),
                ("action", alert.action),
                ("app_proto", alert.app_proto),
                ("direction", alert.direction),
                ("sensor_id", alert.sensor_id),
                ("log_source_id", alert.log_source_id),
                ("timestamp_source", alert.timestamp_source),
                ("timestamp_epoch_decimal", alert.timestamp_epoch_decimal),
            )
        }
        return self.telemetry(_present(record), telemetry)

    def definition(self, definition: Any) -> Optional[Dict[str, Any]]:
        if definition is None:
            return None
        record: Dict[str, Any] = {"ref": self.handles.issue("def", definition.definition_id)}
        if self.network:
            record.update(gid=_integer(definition.gid), sid=_integer(definition.sid))
        return self.telemetry(
            _present(record),
            {
                "engine": self.text(definition.engine),
                "ruleset_namespace": self.text(definition.ruleset_namespace),
                "definition_id": self.text(definition.definition_id),
            },
        )

    def flow(self, flow: Any, anchor_ns: Optional[int]) -> Dict[str, Any]:
        self.handles.remember_time("flow", flow.observation_id, flow.start_epoch_ns)
        record: Dict[str, Any] = {
            "ref": self.handles.issue("flow", flow.observation_id),
            "protocol": _protocol(flow.protocol),
            "conn_state": _member(flow.conn_state, _CONN_STATES),
            "orig_bytes": _integer(flow.orig_bytes),
            "resp_bytes": _integer(flow.resp_bytes),
            "orig_pkts": _integer(flow.orig_pkts),
            "resp_pkts": _integer(flow.resp_pkts),
            "duration_decimal": _match(_NUMERIC, flow.duration_decimal),
            "offset_ms": self._offset(flow.start_epoch_ns, anchor_ns),
        }
        self._endpoints(record, flow)
        if self.network:
            record.update(
                observation_id=_match(_HEX64, flow.observation_id),
                community_id=_match(_COMMUNITY_ID, flow.community_id),
                start_epoch_ns=flow.start_epoch_ns,
                end_epoch_ns=flow.end_epoch_ns,
            )
        return self.telemetry(
            _present(record),
            {
                "service": self.text(flow.service),
                "sensor_id": self.text(flow.sensor_id),
                "zeek_uid": self.text(flow.zeek_uid),
                "start_ts": self.text(flow.start_ts),
                "end_ts": self.text(flow.end_ts),
                "start_epoch_decimal": self.text(flow.start_epoch_decimal),
                "end_epoch_decimal": self.text(flow.end_epoch_decimal),
            },
        )

    def edge(self, edge: Any) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "ref": self.handles.issue("edge", (edge.event_id, edge.observation_id)),
            "alert_ref": self.handles.issue("alert", edge.event_id),
            "flow_ref": self.handles.issue("flow", edge.observation_id),
            # Stored state from ingestion. Not a verification made through MCP.
            "ingestion_verification_status": edge.verification_status.value,
            "ingestion_verification_status_note": edge.verification_status_note,
            "tuple_orientation": _member(edge.tuple_orientation, _TUPLE_ORIENTATIONS),
            "community_id_agreement": _member(edge.community_id_agreement, _COMMUNITY_STATUSES),
            "temporal_relation": _member(edge.temporal_relation, _TEMPORAL_RELATIONS),
            "temporal_delta_decimal": _match(_NUMERIC, edge.temporal_delta_decimal),
            "used_decimal_fallback": edge.used_decimal_fallback,
            "correlation_method": _member(edge.correlation_method, _CORRELATION_METHODS),
        }
        if self.network:
            record.update(
                decided_at_utc=_match(_UTC, edge.decided_at_utc),
                last_incomplete_at_utc=_match(_UTC, edge.last_incomplete_at_utc),
            )
        codes = reason_codes(edge.last_incomplete_reason)
        # Digests are accepted only in their one valid form, which also bounds their size.
        return self.telemetry(
            _present(record),
            {
                "sensor_context": self.text(edge.sensor_context, edge=True),
                "last_incomplete_reason": _join_codes(codes, MAX_EDGE_TEXT_BYTES),
                "evidence_version": self.text(edge.evidence_version, edge=True),
                "policy_fingerprint": self.digest(edge.policy_fingerprint),
                "evidence_digest": self.digest(edge.evidence_digest),
            },
        )

    def hosts(self, endpoints: Any) -> List[Dict[str, Any]]:
        """List hosts in the order their handles were issued, not the core's address order.

        Call after the records that carry `src` and `dst` have been projected.
        """
        found = [host for host in (self.host(e.address) for e in endpoints) if host]
        return sorted(found, key=lambda host: int(host["ref"].rsplit("-", 1)[1]))

    def project(self, payload: Any, anchor_ns: Optional[int]) -> Dict[str, Any]:
        if isinstance(payload, AlertCenteredGraphPayload):
            anchor = payload.alert.timestamp_epoch_ns
            anchor_ns = int(anchor) if anchor is not None else None
            alert = self.alert(payload.alert, anchor_ns)
            flows = [self.flow(f, anchor_ns) for f in payload.flows]
            return {
                "alert": alert,
                "alert_definition": self.definition(payload.alert_definition),
                "hosts": self.hosts(payload.endpoints),
                "correlations": [self.edge(e) for e in payload.correlations],
                "flows": flows,
                "max_correlations": payload.max_correlations,
                "has_more": payload.has_more,
            }
        if isinstance(payload, AlertCorrelationDiagnosticPayload):
            selected = payload.live_selected_observation_id
            data: Dict[str, Any] = {
                "alert_ref": self.handles.issue("alert", payload.event_id),
                "candidate_completeness": _member(payload.candidate_completeness, _COMPLETENESS),
                "path_a_count": payload.path_a_count,
                "path_b_count": payload.path_b_count,
                "merged_candidate_count": payload.merged_candidate_count,
                "live_status": _member(payload.live_status, _LIVE_STATUSES),
                "live_reason_codes": reason_codes(payload.live_reason),
                "live_selected_ref": (
                    None if selected is None else self.handles.issue("flow", selected)
                ),
                "persisted_correlations": [self.edge(e) for e in payload.persisted_correlations],
                "max_persisted_edges": payload.max_persisted_edges,
                "persisted_has_more": payload.persisted_has_more,
                "policy_comparison_status": payload.policy_comparison_status.value,
                "persisted_vs_live_drift": payload.persisted_vs_live_drift,
                "drift_reasons": [reason.value for reason in payload.drift_reasons],
            }
            if self.network:
                data["live_selected_observation_id"] = _match(_HEX64, selected)
            return self.telemetry(
                data,
                {
                    "pinned_policy_fingerprint": self.digest(payload.pinned_policy_fingerprint),
                    "live_evidence_digest": self.digest(payload.live_evidence_digest),
                },
            )
        if isinstance(payload, FlowObservationDetailPayload):
            start = payload.flow.start_epoch_ns
            anchor_ns = int(start) if start is not None else None
            flow = self.flow(payload.flow, anchor_ns)
            return {
                "flow": flow,
                "hosts": self.hosts(payload.endpoints),
                "correlations": [self.edge(e) for e in payload.inbound_correlations],
                "linked_alerts": [self.alert(a, anchor_ns) for a in payload.linked_alerts],
                "max_alert_links": payload.max_alert_links,
                "has_more": payload.has_more,
            }
        if isinstance(payload, HostFlowsWindowPayload):
            if anchor_ns is None:
                anchor_ns = int(payload.window_start_epoch_ns)
            data = {
                "host": self.host(payload.host_ip),
                "direction": payload.direction.value,
                "window_basis": payload.window_basis,
                "flows": [self.flow(f, anchor_ns) for f in payload.flows],
                "limit": payload.limit,
                "has_more": payload.has_more,
                "missing_start_ts_excluded_count": payload.missing_start_ts_excluded_count,
                "non_ns_start_ts_excluded_count": payload.non_ns_start_ts_excluded_count,
                "null_count_cap": payload.null_count_cap,
                "null_count_capped": payload.null_count_capped,
                "null_count_scope": payload.null_count_scope,
                "integrity_probe_scope": payload.integrity_probe_scope,
            }
            if self.network:
                data["window_start_epoch_ns"] = payload.window_start_epoch_ns
                data["window_end_epoch_ns"] = payload.window_end_epoch_ns
            return data
        raise ValueError("unsupported payload type")


class DisclosureGateway:
    """Run one MCP tool call against the core and return the disclosed result.

    `admit` and `refusal` are cheap and may be called at any time. `execute` uses the core
    and must be called by one caller at a time: toolset and ledger are not thread-safe.
    """

    def __init__(
        self,
        port: InvestigationReadPort,
        base_session: InvestigationSessionContext,
        *,
        profile: str,
        max_calls: int,
    ) -> None:
        if profile not in PROFILES:
            raise ValueError("unknown profile")
        self._port = port
        self._base_session = base_session
        self._profile = profile
        self._calls_left = max_calls
        self._bytes_left = MAX_CUMULATIVE_BYTES
        self._ledger = InvestigationLedger(base_session.routing_domain_id)
        self.handles = HandleMap()

    @property
    def profile(self) -> str:
        return self._profile

    @property
    def ledger(self) -> InvestigationLedger:
        return self._ledger

    def admit(self) -> Optional[str]:
        """Charge one call. Return an error code if a budget is exhausted."""
        if self._calls_left <= 0 or self._bytes_left <= 0:
            return "BUDGET_EXHAUSTED"
        self._calls_left -= 1
        return None

    def refusal(self, tool_name: str, code: str, call_ref: Optional[str] = None) -> Dict[str, Any]:
        return self._result(
            tool_name,
            call_ref=call_ref,
            status="ERROR",
            code=code,
        )

    def _result(
        self,
        tool_name: str,
        *,
        call_ref: Optional[str],
        status: str,
        code: Optional[str] = None,
        envelope: Optional[ToolEnvelope] = None,
        data: Optional[Dict[str, Any]] = None,
        sanitized: bool = False,
    ) -> Dict[str, Any]:
        empty = bool(envelope is not None and envelope.empty_result)
        return {
            "schema": RESULT_SCHEMA_VERSION,
            "tool": tool_name,
            "call_ref": call_ref,
            "status": status,
            "error": None if code is None else {"code": code, "message": ERROR_MESSAGES[code]},
            "is_complete": bool(envelope is not None and envelope.is_complete),
            "empty_result": empty,
            "empty_result_statement": EMPTY_RESULT_STATEMENT if empty else None,
            "caveats": [] if envelope is None else [c.value for c in envelope.caveats],
            "advisory": ADVISORY,
            "verification": VERIFICATION,
            "disclosure": {
                "profile": self._profile,
                "redacted": self._profile != "full",
                "sanitized": sanitized,
                "view_sha256": None if data is None else canonical_sha256(data),
            },
            "data": data,
        }

    def execute(self, tool_name: str, arguments: Any) -> Dict[str, Any]:
        """Execute an admitted call. Never raises for caller or telemetry content."""
        call_ref: Optional[str] = None
        try:
            parsed = parse_arguments(tool_name, arguments)
            envelope, anchor_ns = self._call_core(tool_name, parsed)
            call_ref = f"{self.handles.nonce}:{envelope.call_id}"
            result = self._project(tool_name, call_ref, envelope, anchor_ns)
            return self._charge(tool_name, call_ref, result)
        except ArgumentError:
            return self.refusal(tool_name, "INVALID_INPUT")
        except _Refused as refused:
            return self.refusal(tool_name, refused.code)
        except Exception:
            return self.refusal(tool_name, "INTEGRITY_ERROR", call_ref)

    def _charge(self, tool_name: str, call_ref: str, result: Dict[str, Any]) -> Dict[str, Any]:
        compact = canonical_json_bytes(result)
        escaped = json.dumps(compact.decode("utf-8"), ensure_ascii=False).encode("utf-8")
        if len(compact) > MAX_RESULT_BYTES or len(compact) + len(escaped) > MAX_WIRE_BYTES:
            return self.refusal(tool_name, "RESULT_TOO_LARGE", call_ref)
        if len(compact) > self._bytes_left:
            self._bytes_left = 0
            return self.refusal(tool_name, "BUDGET_EXHAUSTED", call_ref)
        self._bytes_left -= len(compact)
        return result

    def _project(
        self,
        tool_name: str,
        call_ref: str,
        envelope: ToolEnvelope,
        anchor_ns: Optional[int],
    ) -> Dict[str, Any]:
        code = None if envelope.error_code is None else envelope.error_code.value
        data = None
        projector = _Projector(self._profile, self.handles)
        if envelope.payload is not None:
            data = projector.project(envelope.payload, anchor_ns)
        return self._result(
            tool_name,
            call_ref=call_ref,
            status=envelope.status,
            code=code,
            envelope=envelope,
            data=data,
            sanitized=projector.sanitized,
        )

    def _toolset(self) -> InvestigationToolset:
        session = replace(self._base_session, deadline_monotonic=0.0)
        return InvestigationToolset(self._port, session, self._ledger)

    def _literal_or_real(self, value: str, kind: str) -> str:
        key = self.handles.resolve(value, (kind,))
        return value if key is None else key[1]

    def _call_core(
        self, tool_name: str, args: Dict[str, Any]
    ) -> Tuple[ToolEnvelope, Optional[int]]:
        if tool_name == TOOL_ALERT_GRAPH:
            event_id = self._literal_or_real(args["event_ref"], "alert")
            return (
                self._toolset().get_alert_centered_graph(
                    event_id, max_correlations=args["max_correlations"]
                ),
                None,
            )
        if tool_name == TOOL_DIAGNOSE:
            event_id = self._literal_or_real(args["event_ref"], "alert")
            return self._toolset().diagnose_alert_correlation(event_id), None
        if tool_name == TOOL_FLOW_DETAIL:
            observation_id = self._literal_or_real(args["observation_ref"], "flow")
            return (
                self._toolset().get_flow_observation_detail(
                    observation_id, max_alert_links=args["max_alert_links"]
                ),
                None,
            )
        if tool_name != TOOL_HOST_WINDOW:
            raise ValueError("unknown tool")

        key = self.handles.resolve(args["host_ref"], ("host",))
        relative = "around_ref" in args
        # In `metadata`, literal addresses or absolute times would let a client map handles
        # back to addresses and recover absolute timestamps.
        if self._profile == "metadata" and (key is None or not relative):
            raise _Refused("INVALID_INPUT")
        if key is not None:
            host_ip = key[1]
        else:
            host_ip = args["host_ref"]
            if "%" in host_ip:
                raise _Refused("INVALID_INPUT")
        anchor_ns = None
        if relative:
            anchor_ns = self.handles.time_of(args["around_ref"])
            half = args["half_width_sec"] * 1_000_000_000
            start, end = max(0, anchor_ns - half), anchor_ns + half
        else:
            start, end = int(args["start_epoch_ns"]), int(args["end_epoch_ns"])
        requested_direction = FlowDirection[args["direction"]]
        envelope = self._toolset().list_host_flows_window(
            host_ip,
            start,
            end,
            direction=requested_direction,
            limit=args["limit"],
        )
        if envelope.status == "OK" and isinstance(envelope.payload, HostFlowsWindowPayload):
            canonical_host = _address(host_ip.strip())
            payload = envelope.payload
            if (
                canonical_host is None
                or payload.host_ip != canonical_host
                or payload.host_endpoint.address != canonical_host
                or payload.direction != requested_direction
                or payload.window_start_epoch_ns != str(start)
                or payload.window_end_epoch_ns != str(end)
            ):
                raise _Refused("INTEGRITY_ERROR")
        return envelope, anchor_ns
