"""
Strict Pydantic v2 data contracts, canonical JSON helpers, and immutable verification schemas
for Phase 7A deterministic investigation (`ADR-005A`, `ADR-008`).

Key guarantees:
- Strict author separation: `DeterministicDossier` (`eggia.dossier.v1`) contains zero
  self-reported verification fields; `VerificationReport` (`eggia.verification.v1`) is
  code-authored and bound via `dossier_sha256` and `ledger_sha256`.
- Discriminated `RecordRef` union and typed `FieldClaim` with `re.fullmatch` `field_path`.
- Type-strict canonical JSON encoding (`ensure_ascii=False`, UTF-8, `sort_keys=True`,
  `separators=(",", ":")`, `allow_nan=False`), preserving `bool` vs `int` vs `float`.
- Strict Pydantic validation (`strict=True` on scalars, rejecting `"443" -> 443`, `True -> 1`,
  and `"yes" -> True`, per `C-10`).
- All `*_epoch_ns` fields are serialized as exact base-10 integer strings (or `None`).
- Nested mappings/sequences are deep-copied and frozen in post-validators (`MappingProxyType` /
  `tuple`) with explicit serializers for `model_dump_json()` round-trips (`R-06`).
"""

from __future__ import annotations

from collections.abc import Mapping
import copy
from enum import Enum
import hashlib
import json
import math
import re
from types import MappingProxyType
from typing import Annotated, Any, Dict, Literal, Optional, Tuple, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    field_serializer,
    field_validator,
    model_validator,
)

from src.investigation.errors import InvestigationErrorCode

DOSSIER_SCHEMA_VERSION = "eggia.dossier.v1"
VERIFICATION_SCHEMA_VERSION = "eggia.verification.v1"
VERIFIER_VERSION = "1.0.0"

EMPTY_RESULT_STATEMENT = "No matching record observed within this bounded scope"
VERIFIED_STATUS_NOTE = "Last stored Phase 4B evaluation state; not live re-verification."
UNVERIFIED_STATUS_NOTE = "Last stored Phase 4B evaluation was incomplete."
UNKNOWN_LEGACY_STATUS_NOTE = "Stored verification_status was NULL (legacy edge); never promoted to verified."

FIELD_PATH_PATTERN = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*|\[\d+\])*$")
EPOCH_NS_STR_PATTERN = re.compile(r"^-?[0-9]+$")


class InvestigationCaveat(str, Enum):
    """Canonical data-quality and scope caveats shared across ADR-005A and Phase 7A."""

    TRUNCATED = "TRUNCATED"
    NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED = "NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED"
    WINDOW_START_TIME_ONLY_LONG_FLOWS_EXCLUDED = "WINDOW_START_TIME_ONLY_LONG_FLOWS_EXCLUDED"
    EMPTY_RESULT = "EMPTY_RESULT"
    UNVERIFIED_INCOMPLETE = "UNVERIFIED_INCOMPLETE"
    UNKNOWN_LEGACY = "UNKNOWN_LEGACY"
    POLICY_MISMATCH_NOT_COMPARABLE = "POLICY_MISMATCH_NOT_COMPARABLE"
    DEADLINE_EXCEEDED = "DEADLINE_EXCEEDED"
    NON_SNAPSHOT_MULTI_TRANSACTION = "NON_SNAPSHOT_MULTI_TRANSACTION"


class VerificationStatusLabel(str, Enum):
    """Honest representation of stored `:CORRELATED_WITH.verification_status`."""

    VERIFIED = "verified"
    UNVERIFIED_INCOMPLETE = "unverified_incomplete"
    UNKNOWN_LEGACY = "UNKNOWN_LEGACY"


class FlowDirection(str, Enum):
    """Direction filter for Tool 4 (`list_host_flows_window`)."""

    BOTH = "BOTH"
    OUTBOUND = "OUTBOUND"
    INBOUND = "INBOUND"


class PolicyComparisonStatus(str, Enum):
    """Comparison outcome between persisted correlation edges and pinned live policy."""

    COMPARABLE_NO_DRIFT = "COMPARABLE_NO_DRIFT"
    COMPARABLE_DRIFT_DETECTED = "COMPARABLE_DRIFT_DETECTED"
    POLICY_MISMATCH_NOT_COMPARABLE = "POLICY_MISMATCH_NOT_COMPARABLE"
    INCOMPLETE_CANDIDATES_NOT_COMPARABLE = "INCOMPLETE_CANDIDATES_NOT_COMPARABLE"
    NO_PERSISTED_NO_LIVE_STRONG = "NO_PERSISTED_NO_LIVE_STRONG"


class DriftReasonCode(str, Enum):
    """Explicit drift classes reported only under matching policy & COMPLETE candidates."""

    TARGET_OBSERVATION_MISMATCH = "TARGET_OBSERVATION_MISMATCH"
    EVIDENCE_DIGEST_MISMATCH = "EVIDENCE_DIGEST_MISMATCH"
    PERSISTED_WITHOUT_LIVE_STRONG = "PERSISTED_WITHOUT_LIVE_STRONG"
    LIVE_STRONG_WITHOUT_PERSISTED = "LIVE_STRONG_WITHOUT_PERSISTED"


class VerificationIssueCode(str, Enum):
    """Fixed issue codes emitted by `DeterministicEvidenceVerifier`."""

    DOSSIER_DIGEST_MISMATCH = "DOSSIER_DIGEST_MISMATCH"
    LEDGER_DIGEST_MISMATCH = "LEDGER_DIGEST_MISMATCH"
    ENVELOPE_DIGEST_MISMATCH = "ENVELOPE_DIGEST_MISMATCH"
    TOOL_CALLS_MISMATCH = "TOOL_CALLS_MISMATCH"
    COMPLETENESS_MISMATCH = "COMPLETENESS_MISMATCH"
    SEED_EVENT_MISMATCH = "SEED_EVENT_MISMATCH"
    POLICY_FINGERPRINT_MISMATCH = "POLICY_FINGERPRINT_MISMATCH"
    FLOW_DETAILS_TRUNCATION_MISMATCH = "FLOW_DETAILS_TRUNCATION_MISMATCH"
    MAX_FLOW_DETAILS_MISMATCH = "MAX_FLOW_DETAILS_MISMATCH"
    WINDOW_HALF_WIDTH_MISMATCH = "WINDOW_HALF_WIDTH_MISMATCH"
    TOOL4_SKIP_REASON_MISMATCH = "TOOL4_SKIP_REASON_MISMATCH"
    UNKNOWN_SOURCE_CALL = "UNKNOWN_SOURCE_CALL"
    UNCITABLE_RECORD_REF = "UNCITABLE_RECORD_REF"
    DOMAIN_MISMATCH = "DOMAIN_MISMATCH"
    INVALID_FIELD_PATH = "INVALID_FIELD_PATH"
    MISSING_FIELD_PATH = "MISSING_FIELD_PATH"
    VALUE_MISMATCH = "VALUE_MISMATCH"
    MISSING_REQUIRED_CAVEAT = "MISSING_REQUIRED_CAVEAT"
    SCHEMA_VALIDATION_ERROR = "SCHEMA_VALIDATION_ERROR"


class AdvisoryBoundary(str, Enum):
    """Strict epistemic boundary (`ADR-008`)."""

    ADVISORY_ONLY_HUMAN_ANALYST_DECIDES = "ADVISORY_ONLY_HUMAN_ANALYST_DECIDES"


def _has_surrogate(value: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)


def _validate_json_compatible(value: Any) -> Any:
    """Validate strict JSON compatibility while preserving bool vs int vs float types."""
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float values (NaN/Infinity) are not allowed")
        return value
    if isinstance(value, str):
        if _has_surrogate(value):
            raise ValueError("Lone UTF-16 surrogate characters are not allowed")
        return value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str) or _has_surrogate(k):
                raise ValueError("Mapping keys must be valid UTF-8 strings")
            out[k] = _validate_json_compatible(v)
        return out
    if isinstance(value, (list, tuple)):
        return [_validate_json_compatible(item) for item in value]
    if isinstance(value, BaseModel):
        return _validate_json_compatible(value.model_dump(mode="json"))
    raise ValueError(f"Unsupported canonical JSON value type: {type(value).__name__}")


def deep_freeze_value(value: Any) -> Any:
    """Deep-copy and recursively freeze mappings (`MappingProxyType`) and sequences (`tuple`)."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return value
    if isinstance(value, Mapping):
        copied = {str(k): deep_freeze_value(copy.deepcopy(v)) for k, v in value.items()}
        return MappingProxyType(copied)
    if isinstance(value, (list, tuple)):
        return tuple(deep_freeze_value(copy.deepcopy(item)) for item in value)
    return copy.deepcopy(value)


def unfreeze_to_plain_json(value: Any) -> Any:
    """Recursively convert frozen mappings, tuples, enums, and models to plain JSON structures."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, BaseModel):
        return unfreeze_to_plain_json(value.model_dump(mode="json"))
    if isinstance(value, Mapping):
        return {str(k): unfreeze_to_plain_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [unfreeze_to_plain_json(item) for item in value]
    raise TypeError(f"Cannot serialize value of type {type(value).__name__} to canonical JSON")


def canonical_json_bytes(value: Any) -> bytes:
    """Encode value as deterministic UTF-8 canonical JSON bytes (`ensure_ascii=False`)."""
    plain = _validate_json_compatible(unfreeze_to_plain_json(value))
    return json.dumps(
        plain,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_sha256(value: Any) -> str:
    """Compute SHA-256 hex digest over deterministic UTF-8 canonical JSON bytes."""
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def format_epoch_ns_str(value: Optional[int]) -> Optional[str]:
    """Convert an integer epoch-nanosecond value to exact base-10 string (or None)."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Epoch nanosecond value must be int or None, got {type(value).__name__}")
    return str(value)


def normalize_verification_status(raw_status: Optional[str]) -> Tuple[VerificationStatusLabel, str]:
    """Map stored `:CORRELATED_WITH.verification_status` honestly without coercing NULL."""
    if raw_status is None:
        return VerificationStatusLabel.UNKNOWN_LEGACY, UNKNOWN_LEGACY_STATUS_NOTE
    if raw_status == VerificationStatusLabel.VERIFIED.value:
        return VerificationStatusLabel.VERIFIED, VERIFIED_STATUS_NOTE
    if raw_status == VerificationStatusLabel.UNVERIFIED_INCOMPLETE.value:
        return VerificationStatusLabel.UNVERIFIED_INCOMPLETE, UNVERIFIED_STATUS_NOTE
    raise ValueError(f"Unexpected verification_status value: {raw_status!r}")


class _FrozenContractModel(BaseModel):
    """Base strict immutable Pydantic v2 contract."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        arbitrary_types_allowed=True,
    )


# ---------------------------------------------------------------------------
# Typed Record References & Field Claims (ADR-005A, R-03)
# ---------------------------------------------------------------------------


class AlertRecordRef(_FrozenContractModel):
    kind: Literal["alert"] = "alert"
    event_id: StrictStr = Field(min_length=1)


class FlowRecordRef(_FrozenContractModel):
    kind: Literal["flow"] = "flow"
    observation_id: StrictStr = Field(min_length=1)


class IpRecordRef(_FrozenContractModel):
    kind: Literal["ip"] = "ip"
    scoped_id: StrictStr = Field(min_length=1)


class CorrelationEdgeRef(_FrozenContractModel):
    kind: Literal["correlation_edge"] = "correlation_edge"
    event_id: StrictStr = Field(min_length=1)
    observation_id: StrictStr = Field(min_length=1)
    evidence_digest: Optional[StrictStr] = None


RecordRef = Annotated[
    Union[AlertRecordRef, FlowRecordRef, IpRecordRef, CorrelationEdgeRef],
    Field(discriminator="kind"),
]


def record_ref_key(ref: RecordRef) -> Tuple[Any, ...]:
    """Deterministic hashable key for a typed RecordRef."""
    if isinstance(ref, AlertRecordRef):
        return ("alert", ref.event_id)
    if isinstance(ref, FlowRecordRef):
        return ("flow", ref.observation_id)
    if isinstance(ref, IpRecordRef):
        return ("ip", ref.scoped_id)
    return ("correlation_edge", ref.event_id, ref.observation_id, ref.evidence_digest)


class FieldClaim(_FrozenContractModel):
    """Machine-checkable typed claim bound to a ledger call, record, field path, and value."""

    source_call_id: StrictStr = Field(min_length=1)
    record_ref: RecordRef
    field_path: StrictStr = Field(min_length=1)
    canonical_value: Any

    @field_validator("field_path")
    @classmethod
    def _validate_field_path(cls, value: str) -> str:
        if not isinstance(value, str) or FIELD_PATH_PATTERN.fullmatch(value) is None:
            raise ValueError("field_path does not match strict dotted identifier/index grammar")
        return value

    @field_validator("canonical_value")
    @classmethod
    def _validate_canonical_value(cls, value: Any) -> Any:
        return _validate_json_compatible(value)

    @model_validator(mode="after")
    def _freeze_nested_canonical_value(self) -> "FieldClaim":
        object.__setattr__(self, "canonical_value", deep_freeze_value(self.canonical_value))
        return self

    @field_serializer("canonical_value")
    def _serialize_canonical_value(self, value: Any) -> Any:
        return unfreeze_to_plain_json(value)


# ---------------------------------------------------------------------------
# Typed Telemetry & Graph Entity Records (Strict Scalars per C-10)
# ---------------------------------------------------------------------------


def _validate_optional_epoch_ns_str(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or EPOCH_NS_STR_PATTERN.fullmatch(value) is None:
        raise ValueError("Epoch nanosecond field must be a canonical base-10 integer string or None")
    return value


class IpEndpointRecord(_FrozenContractModel):
    scoped_id: StrictStr = Field(min_length=1)
    address: StrictStr = Field(min_length=1)
    routing_domain_id: StrictStr = Field(min_length=1)


class AlertDefinitionRecord(_FrozenContractModel):
    definition_id: StrictStr = Field(min_length=1)
    engine: Optional[StrictStr] = None
    ruleset_namespace: Optional[StrictStr] = None
    gid: Optional[StrictInt] = None
    sid: Optional[StrictInt] = None


class AlertEventRecord(_FrozenContractModel):
    event_id: StrictStr = Field(min_length=1)
    routing_domain_id: StrictStr = Field(min_length=1)
    source_type: StrictStr = Field(min_length=1)
    sensor_id: StrictStr = Field(min_length=1)
    alert_definition_id: Optional[StrictStr] = None
    log_source_id: Optional[StrictStr] = None
    src_scoped_id: Optional[StrictStr] = None
    dst_scoped_id: Optional[StrictStr] = None
    src_ip: Optional[StrictStr] = None
    dst_ip: Optional[StrictStr] = None
    protocol: Optional[StrictStr] = None
    src_port: Optional[StrictInt] = None
    dst_port: Optional[StrictInt] = None
    community_id: Optional[StrictStr] = None
    timestamp_source: Optional[StrictStr] = None
    timestamp_epoch_decimal: Optional[StrictStr] = None
    timestamp_epoch_ns: Optional[StrictStr] = None
    gid: Optional[StrictInt] = None
    sid: Optional[StrictInt] = None
    rev: Optional[StrictInt] = None
    signature: Optional[StrictStr] = None
    category: Optional[StrictStr] = None
    severity: Optional[StrictInt] = None
    action: Optional[StrictStr] = None
    app_proto: Optional[StrictStr] = None
    direction: Optional[StrictStr] = None

    @field_validator("timestamp_epoch_ns")
    @classmethod
    def _check_ts_ns(cls, v: Optional[str]) -> Optional[str]:
        return _validate_optional_epoch_ns_str(v)


class FlowObservationRecord(_FrozenContractModel):
    observation_id: StrictStr = Field(min_length=1)
    routing_domain_id: StrictStr = Field(min_length=1)
    source_type: StrictStr = Field(min_length=1)
    zeek_uid: Optional[StrictStr] = None
    sensor_id: Optional[StrictStr] = None
    src_scoped_id: Optional[StrictStr] = None
    dst_scoped_id: Optional[StrictStr] = None
    src_ip: Optional[StrictStr] = None
    dst_ip: Optional[StrictStr] = None
    protocol: Optional[StrictStr] = None
    src_port: Optional[StrictInt] = None
    dst_port: Optional[StrictInt] = None
    community_id: Optional[StrictStr] = None
    service: Optional[StrictStr] = None
    conn_state: Optional[StrictStr] = None
    start_ts: Optional[StrictStr] = None
    end_ts: Optional[StrictStr] = None
    start_epoch_decimal: Optional[StrictStr] = None
    end_epoch_decimal: Optional[StrictStr] = None
    duration_decimal: Optional[StrictStr] = None
    start_epoch_ns: Optional[StrictStr] = None
    end_epoch_ns: Optional[StrictStr] = None
    orig_bytes: Optional[StrictInt] = None
    resp_bytes: Optional[StrictInt] = None
    orig_pkts: Optional[StrictInt] = None
    resp_pkts: Optional[StrictInt] = None

    @field_validator("start_epoch_ns", "end_epoch_ns")
    @classmethod
    def _check_epoch_ns(cls, v: Optional[str]) -> Optional[str]:
        return _validate_optional_epoch_ns_str(v)


class CorrelationEdgeRecord(_FrozenContractModel):
    event_id: StrictStr = Field(min_length=1)
    observation_id: StrictStr = Field(min_length=1)
    routing_domain_id: StrictStr = Field(min_length=1)
    evidence_digest: Optional[StrictStr] = None
    policy_fingerprint: Optional[StrictStr] = None
    verification_status: VerificationStatusLabel
    verification_status_note: StrictStr = Field(min_length=1)
    correlation_method: Optional[StrictStr] = None
    evidence_version: Optional[StrictStr] = None
    tuple_orientation: Optional[StrictStr] = None
    community_id_agreement: Optional[StrictStr] = None
    temporal_relation: Optional[StrictStr] = None
    temporal_delta_decimal: Optional[StrictStr] = None
    used_decimal_fallback: Optional[StrictBool] = None
    sensor_context: Optional[StrictStr] = None
    last_incomplete_reason: Optional[StrictStr] = None
    last_incomplete_at_utc: Optional[StrictStr] = None
    decided_at_utc: Optional[StrictStr] = None


# ---------------------------------------------------------------------------
# Tool Payloads (4 Approved Phase 7A Tools)
# ---------------------------------------------------------------------------


class AlertCenteredGraphPayload(_FrozenContractModel):
    payload_kind: Literal["alert_centered_graph"] = "alert_centered_graph"
    alert: AlertEventRecord
    alert_definition: Optional[AlertDefinitionRecord] = None
    endpoints: Tuple[IpEndpointRecord, ...] = ()
    correlations: Tuple[CorrelationEdgeRecord, ...] = ()
    flows: Tuple[FlowObservationRecord, ...] = ()
    max_correlations: StrictInt = Field(ge=1, le=25)
    has_more: StrictBool = False


class AlertCorrelationDiagnosticPayload(_FrozenContractModel):
    payload_kind: Literal["alert_correlation_diagnostic"] = "alert_correlation_diagnostic"
    event_id: StrictStr = Field(min_length=1)
    routing_domain_id: StrictStr = Field(min_length=1)
    pinned_policy_fingerprint: StrictStr = Field(min_length=1)
    candidate_completeness: StrictStr = Field(min_length=1)
    path_a_count: StrictInt = Field(ge=0)
    path_b_count: StrictInt = Field(ge=0)
    merged_candidate_count: StrictInt = Field(ge=0)
    live_status: StrictStr = Field(min_length=1)
    live_selected_observation_id: Optional[StrictStr] = None
    live_evidence_digest: Optional[StrictStr] = None
    live_reason: Optional[StrictStr] = None
    persisted_correlations: Tuple[CorrelationEdgeRecord, ...] = ()
    max_persisted_edges: StrictInt = Field(ge=1, le=25)
    persisted_has_more: StrictBool = False
    policy_comparison_status: PolicyComparisonStatus
    persisted_vs_live_drift: Optional[StrictBool] = None
    drift_reasons: Tuple[DriftReasonCode, ...] = ()


class FlowObservationDetailPayload(_FrozenContractModel):
    payload_kind: Literal["flow_observation_detail"] = "flow_observation_detail"
    flow: FlowObservationRecord
    endpoints: Tuple[IpEndpointRecord, ...] = ()
    inbound_correlations: Tuple[CorrelationEdgeRecord, ...] = ()
    linked_alerts: Tuple[AlertEventRecord, ...] = ()
    max_alert_links: StrictInt = Field(ge=1, le=25)
    has_more: StrictBool = False


class HostFlowsWindowPayload(_FrozenContractModel):
    payload_kind: Literal["host_flows_window"] = "host_flows_window"
    host_ip: StrictStr = Field(min_length=1)
    host_endpoint: IpEndpointRecord
    direction: FlowDirection
    window_start_epoch_ns: StrictStr
    window_end_epoch_ns: StrictStr
    window_basis: Literal["FLOW_START_TIME"] = "FLOW_START_TIME"
    limit: StrictInt = Field(ge=1, le=50)
    has_more: StrictBool = False
    flows: Tuple[FlowObservationRecord, ...] = ()
    missing_start_ts_excluded_count: StrictInt = Field(ge=0)
    non_ns_start_ts_excluded_count: StrictInt = Field(ge=0)
    null_count_cap: StrictInt = Field(ge=1)
    null_count_capped: StrictBool = False
    null_count_scope: Literal["HOST_DIRECTION_ALL_TIME"] = "HOST_DIRECTION_ALL_TIME"
    integrity_probe_scope: Literal["HOST_WINDOW_SCOPED"] = "HOST_WINDOW_SCOPED"

    @field_validator("window_start_epoch_ns", "window_end_epoch_ns")
    @classmethod
    def _check_window_ns(cls, v: str) -> str:
        checked = _validate_optional_epoch_ns_str(v)
        assert checked is not None
        return checked


ToolPayload = Annotated[
    Union[
        AlertCenteredGraphPayload,
        AlertCorrelationDiagnosticPayload,
        FlowObservationDetailPayload,
        HostFlowsWindowPayload,
    ],
    Field(discriminator="payload_kind"),
]


# ---------------------------------------------------------------------------
# Tool Envelope (Ledger Entry) & Shared Envelope Digest Function (C-02)
# ---------------------------------------------------------------------------


def compute_envelope_payload_sha256(
    *,
    tool_name: str,
    routing_domain_id: str,
    arguments: Mapping[str, Any],
    status: str,
    error_code: Optional[InvestigationErrorCode],
    payload: Optional[ToolPayload],
    is_complete: bool,
    empty_result: bool,
    caveats: Tuple[InvestigationCaveat, ...],
) -> str:
    """Single shared digest function used by both `tools.py` and `verifier.py` (`C-02`)."""
    digest_basis = {
        "tool_name": tool_name,
        "routing_domain_id": routing_domain_id,
        "arguments": unfreeze_to_plain_json(arguments),
        "status": status,
        "error_code": error_code.value if error_code is not None else None,
        "payload": payload.model_dump(mode="json") if payload is not None else None,
        "is_complete": is_complete,
        "empty_result": empty_result,
        "caveats": [c.value for c in caveats],
    }
    return canonical_sha256(digest_basis)


class ToolEnvelope(_FrozenContractModel):
    """Immutable recorded execution of one curated read-only tool call."""

    call_id: StrictStr = Field(min_length=1)
    tool_name: Literal[
        "get_alert_centered_graph",
        "diagnose_alert_correlation",
        "get_flow_observation_detail",
        "list_host_flows_window",
    ]
    routing_domain_id: StrictStr = Field(min_length=1)
    arguments: Mapping[str, Any]
    status: Literal["OK", "NOT_FOUND", "ERROR"]
    error_code: Optional[InvestigationErrorCode] = None
    error_message: Optional[StrictStr] = None
    payload: Optional[ToolPayload] = None
    is_complete: StrictBool
    empty_result: StrictBool = False
    empty_result_statement: Optional[StrictStr] = None
    caveats: Tuple[InvestigationCaveat, ...] = ()
    citable_refs: Tuple[RecordRef, ...] = ()
    was_sanitized: Literal[False] = False
    canonical_payload_sha256: StrictStr = Field(min_length=64, max_length=64)
    raw_payload_sha256: StrictStr = Field(min_length=64, max_length=64)
    observed_at_utc: StrictStr = Field(min_length=1)
    latency_ms: Union[StrictFloat, StrictInt] = Field(ge=0.0)

    @field_validator("arguments")
    @classmethod
    def _validate_arguments(cls, value: Mapping[str, Any]) -> Dict[str, Any]:
        if not isinstance(value, Mapping):
            raise ValueError("arguments must be a mapping")
        return _validate_json_compatible(value)

    @model_validator(mode="after")
    def _freeze_and_check_invariants(self) -> "ToolEnvelope":
        if self.error_code == InvestigationErrorCode.DOMAIN_NOT_FOUND:
            raise ValueError("DOMAIN_NOT_FOUND is session-init only and never allowed in a ToolEnvelope")
        if self.status == "OK" and self.payload is None:
            raise ValueError("OK ToolEnvelope must include a payload")
        if self.status != "OK" and self.payload is not None:
            raise ValueError("Non-OK ToolEnvelope must not include a payload")
        if self.status == "NOT_FOUND" and self.error_code != InvestigationErrorCode.NOT_FOUND:
            raise ValueError("NOT_FOUND ToolEnvelope must set error_code=NOT_FOUND")
        if self.status == "ERROR" and self.error_code is None:
            raise ValueError("ERROR ToolEnvelope must set error_code")
        if self.was_sanitized is False and self.raw_payload_sha256 != self.canonical_payload_sha256:
            raise ValueError("In Phase 7A (was_sanitized=False), raw_payload_sha256 must equal canonical_payload_sha256")
        object.__setattr__(self, "arguments", deep_freeze_value(self.arguments))
        return self

    @field_serializer("arguments")
    def _serialize_arguments(self, value: Mapping[str, Any]) -> Dict[str, Any]:
        return unfreeze_to_plain_json(value)

    def deterministic_digest_view(self) -> Dict[str, Any]:
        """Return the deterministic content dict excluding volatile `observed_at_utc` and `latency_ms`."""
        data = self.model_dump(mode="json")
        data.pop("observed_at_utc", None)
        data.pop("latency_ms", None)
        return data

    def recompute_payload_sha256(self) -> str:
        """Recompute canonical_payload_sha256 using the shared digest function."""
        return compute_envelope_payload_sha256(
            tool_name=self.tool_name,
            routing_domain_id=self.routing_domain_id,
            arguments=self.arguments,
            status=self.status,
            error_code=self.error_code,
            payload=self.payload,
            is_complete=self.is_complete,
            empty_result=self.empty_result,
            caveats=self.caveats,
        )


# ---------------------------------------------------------------------------
# Separate Dossier (`eggia.dossier.v1`) & VerificationReport (`eggia.verification.v1`)
# ---------------------------------------------------------------------------


class DossierToolCallSummary(_FrozenContractModel):
    """Deterministic per-call summary recorded in the dossier (with volatile timestamp isolated)."""

    call_id: StrictStr = Field(min_length=1)
    tool_name: StrictStr = Field(min_length=1)
    status: Literal["OK", "NOT_FOUND", "ERROR"]
    error_code: Optional[InvestigationErrorCode] = None
    is_complete: StrictBool
    empty_result: StrictBool
    canonical_payload_sha256: StrictStr = Field(min_length=64, max_length=64)
    caveats: Tuple[InvestigationCaveat, ...] = ()
    observed_at_utc: StrictStr = Field(min_length=1)


class DeterministicDossier(_FrozenContractModel):
    """Authored deterministic dossier (`eggia.dossier.v1`).

    Intentionally contains ZERO self-reported verification fields (`verifier_passed`,
    `verification_issues`, or `ledger_digest_sha256`).
    """

    schema_version: Literal["eggia.dossier.v1"] = DOSSIER_SCHEMA_VERSION
    advisory_boundary: AdvisoryBoundary = AdvisoryBoundary.ADVISORY_ONLY_HUMAN_ANALYST_DECIDES
    routing_domain_id: StrictStr = Field(min_length=1)
    seed_event_id: StrictStr = Field(min_length=1)
    pinned_policy_fingerprint: StrictStr = Field(min_length=1)
    window_half_width_sec: StrictInt = Field(ge=1)
    max_flow_details: StrictInt = Field(ge=1)
    flow_details_truncated: StrictBool = False
    tool_4_skipped_reason: Optional[StrictStr] = None
    is_complete: StrictBool
    caveats: Tuple[InvestigationCaveat, ...] = ()
    tool_calls: Tuple[DossierToolCallSummary, ...] = ()
    claims: Tuple[FieldClaim, ...] = ()

    def stable_content_dict(self) -> Dict[str, Any]:
        """Deterministic content view excluding volatile `observed_at_utc` timestamps (`N-03`)."""
        data = self.model_dump(mode="json")
        for call in data.get("tool_calls", []):
            call.pop("observed_at_utc", None)
        return data

    def stable_content_sha256(self) -> str:
        """Reproducible SHA-256 digest across runs on an ingestion-quiet database (`N-03`)."""
        return canonical_sha256(self.stable_content_dict())

    def exact_dossier_sha256(self) -> str:
        """Exact SHA-256 over the full serialized dossier (used for VerificationReport binding)."""
        return canonical_sha256(self)


class VerificationIssue(_FrozenContractModel):
    """Single deterministic verification failure with fixed code and sanitized detail."""

    code: VerificationIssueCode
    claim_index: Optional[StrictInt] = Field(default=None, ge=0)
    detail: StrictStr = Field(min_length=1)


class VerificationReport(_FrozenContractModel):
    """Code-authored, immutable verification verdict (`eggia.verification.v1`) bound to one dossier."""

    schema_version: Literal["eggia.verification.v1"] = VERIFICATION_SCHEMA_VERSION
    verifier_version: StrictStr = VERIFIER_VERSION
    dossier_schema_version: StrictStr = DOSSIER_SCHEMA_VERSION
    dossier_sha256: StrictStr = Field(min_length=64, max_length=64)
    ledger_sha256: StrictStr = Field(min_length=64, max_length=64)
    routing_domain_id: StrictStr = Field(min_length=1)
    passed: StrictBool
    checked_claim_count: StrictInt = Field(ge=0)
    issues: Tuple[VerificationIssue, ...] = ()

    @model_validator(mode="after")
    def _validate_pass_consistency(self) -> "VerificationReport":
        if self.passed and len(self.issues) > 0:
            raise ValueError("VerificationReport cannot have passed=True with non-empty issues")
        if not self.passed and len(self.issues) == 0:
            raise ValueError("VerificationReport cannot have passed=False with zero issues")
        return self
