"""
Core data models, enums, and configuration contracts for Phase 6 anomaly analytics.

All types are Python 3.10+ compatible (using ``(str, Enum)`` instead of ``StrEnum``
and ``datetime.timezone.utc`` instead of ``datetime.UTC``) and rely strictly on the
Python standard library plus existing V2 identity primitives.

STRICT LABEL-FREE ANALYTICS BOUNDARY:
``TemporalFlowEvent`` intentionally omits ground-truth evaluation columns
(``label``, ``detailedlabel``) and ephemeral source ports so detectors operate
strictly on observable network telemetry.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum
import hashlib
import json
import math
import types
from typing import Any, Dict, Optional, Sequence, Set, Tuple

from src.ingestion.v2_models import format_canonical_decimal

ANOMALY_FINDING_SCHEMA_VERSION = "anomaly.finding.v1"
STREAMING_RUN_STATS_SCHEMA_VERSION = "anomaly.streaming_stats.v1"
_HEX_LOWER = frozenset("0123456789abcdef")


class TimestampAvailabilityPolicy(str, Enum):
    """Policy governing how replay availability time is derived from FlowObservations."""

    END_TIME_WITH_START_FALLBACK = "END_TIME_WITH_START_FALLBACK"
    END_TIME_REQUIRED = "END_TIME_REQUIRED"


class EdgeIdentityMode(str, Enum):
    """Directed edge identity granularity (ephemeral src_port is NEVER included)."""

    DIRECTED_IP_PAIR = "DIRECTED_IP_PAIR"
    DIRECTED_IP_PAIR_PROTO_DST_PORT = "DIRECTED_IP_PAIR_PROTO_DST_PORT"


class AddressScopePolicy(str, Enum):
    """Non-destructive address-scope suppression policy for D2 rare-connection scoring.

    Suppressed flows emit ``NON_UNICAST_SCOPE_SUPPRESSED`` with score ``0.0`` and are
    NEVER dropped from evaluation ground-truth denominators.
    """

    INCLUDE_ALL = "INCLUDE_ALL"
    SUPPRESS_LINK_LOCAL_MULTICAST = "SUPPRESS_LINK_LOCAL_MULTICAST"
    SUPPRESS_MULTICAST_AND_LINK_LOCAL = "SUPPRESS_MULTICAST_AND_LINK_LOCAL"


class D2ScoreMode(str, Enum):
    """Scoring formulation for D2 (``RareConnectionDetector``)."""

    RAW_SURPRISAL = "RAW_SURPRISAL"
    EXCESS_SURPRISAL = "EXCESS_SURPRISAL"


class DataQualityLimitation(str, Enum):
    """Explicit data-quality and statistical-fallback limitations attached to findings."""

    APPROXIMATE_AVAILABILITY_TIME_END_EPOCH = "APPROXIMATE_AVAILABILITY_TIME_END_EPOCH"
    MISSING_END_TIME_FALLBACK_START = "MISSING_END_TIME_FALLBACK_START"
    ZERO_MAD_MEAN_AD_FALLBACK = "ZERO_MAD_MEAN_AD_FALLBACK"
    ZERO_MAD_CONSTANT_HISTORY_FALLBACK = "ZERO_MAD_CONSTANT_HISTORY_FALLBACK"
    ZERO_MAD_SCALE_FLOOR_APPLIED = "ZERO_MAD_SCALE_FLOOR_APPLIED"
    EVIDENCE_TRUNCATED = "EVIDENCE_TRUNCATED"
    STREAM_TRUNCATED_MAX_EVENTS = "STREAM_TRUNCATED_MAX_EVENTS"


class AnomalyReasonCode(str, Enum):
    """Deterministic explanation codes for prequential detectors and static baselines."""

    # D1: New Connection Detector
    COLD_START_GLOBAL_HISTORY = "COLD_START_GLOBAL_HISTORY"
    COLD_START_SOURCE_HISTORY = "COLD_START_SOURCE_HISTORY"
    SEEN_DIRECTED_EDGE = "SEEN_DIRECTED_EDGE"
    UNSEEN_DIRECTED_EDGE = "UNSEEN_DIRECTED_EDGE"

    # D2: Rare Connection Detector
    UNSEEN_EDGE_DEFERRED_TO_D1 = "UNSEEN_EDGE_DEFERRED_TO_D1"
    NON_UNICAST_SCOPE_SUPPRESSED = "NON_UNICAST_SCOPE_SUPPRESSED"
    INSUFFICIENT_SOURCE_SUPPORT = "INSUFFICIENT_SOURCE_SUPPORT"
    INSUFFICIENT_DISTINCT_DESTINATIONS = "INSUFFICIENT_DISTINCT_DESTINATIONS"
    RARE_DIRECTED_EDGE = "RARE_DIRECTED_EDGE"
    COMMON_DIRECTED_EDGE = "COMMON_DIRECTED_EDGE"

    # D3: Node Degree Anomaly Detector
    COLD_START_NODE_WINDOW_HISTORY = "COLD_START_NODE_WINDOW_HISTORY"
    DEGREE_WITHIN_BASELINE = "DEGREE_WITHIN_BASELINE"
    DEGREE_BELOW_MIN_DELTA_FLOOR = "DEGREE_BELOW_MIN_DELTA_FLOOR"
    DEGREE_ROBUST_ZSCORE_EXCEEDED = "DEGREE_ROBUST_ZSCORE_EXCEEDED"
    DEGREE_CONSTANT_HISTORY_DELTA_EXCEEDED = "DEGREE_CONSTANT_HISTORY_DELTA_EXCEEDED"

    # B0: Static Baselines
    STATIC_FLOW_RATE_EXCEEDED = "STATIC_FLOW_RATE_EXCEEDED"
    STATIC_FLOW_RATE_WITHIN_THRESHOLD = "STATIC_FLOW_RATE_WITHIN_THRESHOLD"
    STATIC_NODE_DEGREE_EXCEEDED = "STATIC_NODE_DEGREE_EXCEEDED"
    STATIC_NODE_DEGREE_WITHIN_THRESHOLD = "STATIC_NODE_DEGREE_WITHIN_THRESHOLD"


class Direction(str, Enum):
    """Graph traversal direction for node-degree analytics."""

    INBOUND = "INBOUND"
    OUTBOUND = "OUTBOUND"


class EvidenceCountSemantics(str, Enum):
    """Machine-readable contract describing ``total_supporting_observations`` exactness.

    - ``EXACT_UNIQUE``: exact count of distinct ``observation_id``s (always holds for
      single-observation findings and non-overflowed ``<= max_evidence_ids`` windows).
    - ``UPPER_BOUND_TRUNCATED``: emitted when the O(K) bounded window accumulator overflows
      (``EVIDENCE_TRUNCATED``); exact when input ``observation_id``s are unique per the V2
      uniqueness contract, and an upper bound on distinct count (bounded above by total
      arrivals) if duplicate ``observation_id``s occur outside the retained top-K set.
    """

    EXACT_UNIQUE = "EXACT_UNIQUE"
    UPPER_BOUND_TRUNCATED = "UPPER_BOUND_TRUNCATED"


def _validate_positive_int(value: Any, name: str, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {value!r}")
    return value


def _validate_non_negative_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer, got {value!r}")
    return value


def _validate_finite_float(
    value: Any,
    name: str,
    *,
    min_value: Optional[float] = None,
    max_value: Optional[float] = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number, got {value!r}")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite, got {value!r}")
    if strictly_positive and fval <= 0.0:
        raise ValueError(f"{name} must be strictly positive, got {value!r}")
    if min_value is not None and fval < min_value:
        raise ValueError(f"{name} must be >= {min_value}, got {value!r}")
    if max_value is not None and fval > max_value:
        raise ValueError(f"{name} must be <= {max_value}, got {value!r}")
    return fval


@dataclass(frozen=True)
class TemporalFlowEvent:
    """Strict label-free analytics event derived from a V2 FlowObservation.

    Distinguishes:
    - ``event_time``: flow start epoch (``start_epoch``)
    - ``availability_time``: deterministic replay availability epoch
      (``end_epoch`` approximation, or ``start_epoch`` fallback when allowed)

    Never stores ground-truth ``label``/``detailedlabel`` or ephemeral ``src_port``.
    """

    observation_id: str
    flow_key: str
    routing_domain_id: str
    sensor_id: str
    src_scoped_id: str
    dst_scoped_id: str
    src_ip: str
    dst_ip: str
    protocol: str
    dst_port: Optional[int]
    event_time: Decimal
    availability_time: Decimal
    availability_time_source: str
    end_epoch: Optional[Decimal] = None
    duration: Optional[Decimal] = None
    source_provenance: Optional[str] = None
    limitations: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for field_name in (
            "observation_id",
            "flow_key",
            "routing_domain_id",
            "sensor_id",
            "src_scoped_id",
            "dst_scoped_id",
            "src_ip",
            "dst_ip",
            "protocol",
            "availability_time_source",
        ):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"TemporalFlowEvent.{field_name} must be a non-empty string")

        if self.dst_port is not None:
            if isinstance(self.dst_port, bool) or not isinstance(self.dst_port, int) or not (0 <= self.dst_port <= 65535):
                raise ValueError(f"TemporalFlowEvent.dst_port must be 0..65535 or None, got {self.dst_port!r}")

        for ts_name in ("event_time", "availability_time"):
            ts_val = getattr(self, ts_name)
            if isinstance(ts_val, bool) or not isinstance(ts_val, Decimal):
                raise ValueError(f"TemporalFlowEvent.{ts_name} must be a Decimal, got {type(ts_val).__name__}")
            if not ts_val.is_finite() or ts_val < 0:
                raise ValueError(f"TemporalFlowEvent.{ts_name} must be a finite non-negative Decimal")

        if self.availability_time < self.event_time:
            raise ValueError(
                "TemporalFlowEvent.availability_time cannot precede event_time"
            )

        if self.end_epoch is not None:
            if isinstance(self.end_epoch, bool) or not isinstance(self.end_epoch, Decimal):
                raise ValueError("TemporalFlowEvent.end_epoch must be a Decimal or None")
            if not self.end_epoch.is_finite() or self.end_epoch < self.event_time:
                raise ValueError("TemporalFlowEvent.end_epoch must be finite and >= event_time")

        if self.duration is not None:
            if isinstance(self.duration, bool) or not isinstance(self.duration, Decimal):
                raise ValueError("TemporalFlowEvent.duration must be a Decimal or None")
            if not self.duration.is_finite() or self.duration < 0:
                raise ValueError("TemporalFlowEvent.duration must be a finite non-negative Decimal")

        if not isinstance(self.limitations, tuple) or any(not isinstance(item, str) for item in self.limitations):
            raise ValueError("TemporalFlowEvent.limitations must be a tuple of strings")


@dataclass(frozen=True)
class AnalyticsConfig:
    """Validated, fingerprintable configuration for Phase 6 anomaly detectors and baselines."""

    window_seconds: int = 300
    timestamp_policy: TimestampAvailabilityPolicy = (
        TimestampAvailabilityPolicy.END_TIME_WITH_START_FALLBACK
    )
    edge_identity_mode: EdgeIdentityMode = EdgeIdentityMode.DIRECTED_IP_PAIR
    per_sensor_isolation: bool = True

    # D1: New Connection Detector
    d1_min_global_history: int = 20
    d1_min_source_history: int = 5
    d1_score_threshold: float = 0.5

    # D2: Rare Connection Detector
    d2_min_global_history: int = 20
    d2_min_source_support: int = 20
    d2_min_distinct_destinations: int = 2
    d2_laplace_alpha: float = 0.5
    d2_surprisal_threshold: float = 3.0
    d2_score_mode: D2ScoreMode = D2ScoreMode.RAW_SURPRISAL
    d2_address_scope_policy: AddressScopePolicy = AddressScopePolicy.INCLUDE_ALL

    # D3: Node Degree Anomaly Detector
    d3_min_history_windows: int = 6
    d3_robust_z_threshold: float = 3.5
    d3_zero_mad_min_delta: int = 3
    d3_zero_mad_scale_floor: Optional[float] = None

    # B0: Universal Static Baselines
    b0_flow_rate_threshold: int = 50
    b0_node_degree_threshold: int = 10

    # Memory and evidence bounds
    max_history_windows: int = 288
    max_evidence_ids: int = 50

    def __post_init__(self) -> None:
        _validate_positive_int(self.window_seconds, "window_seconds", minimum=1)

        if not isinstance(self.timestamp_policy, TimestampAvailabilityPolicy):
            raise ValueError(
                f"timestamp_policy must be TimestampAvailabilityPolicy, got {self.timestamp_policy!r}"
            )
        if not isinstance(self.edge_identity_mode, EdgeIdentityMode):
            raise ValueError(
                f"edge_identity_mode must be EdgeIdentityMode, got {self.edge_identity_mode!r}"
            )
        if not isinstance(self.per_sensor_isolation, bool):
            raise ValueError(
                f"per_sensor_isolation must be a bool, got {self.per_sensor_isolation!r}"
            )

        _validate_non_negative_int(self.d1_min_global_history, "d1_min_global_history")
        _validate_non_negative_int(self.d1_min_source_history, "d1_min_source_history")
        _validate_finite_float(self.d1_score_threshold, "d1_score_threshold", min_value=0.0, max_value=1.0)

        _validate_non_negative_int(self.d2_min_global_history, "d2_min_global_history")
        _validate_positive_int(self.d2_min_source_support, "d2_min_source_support", minimum=1)
        _validate_positive_int(self.d2_min_distinct_destinations, "d2_min_distinct_destinations", minimum=1)
        _validate_finite_float(self.d2_laplace_alpha, "d2_laplace_alpha", strictly_positive=True)
        _validate_finite_float(self.d2_surprisal_threshold, "d2_surprisal_threshold", strictly_positive=True)
        if not isinstance(self.d2_score_mode, D2ScoreMode):
            raise ValueError(
                f"d2_score_mode must be D2ScoreMode, got {self.d2_score_mode!r}"
            )
        if not isinstance(self.d2_address_scope_policy, AddressScopePolicy):
            raise ValueError(
                f"d2_address_scope_policy must be AddressScopePolicy, got {self.d2_address_scope_policy!r}"
            )

        _validate_positive_int(self.d3_min_history_windows, "d3_min_history_windows", minimum=1)
        _validate_finite_float(self.d3_robust_z_threshold, "d3_robust_z_threshold", strictly_positive=True)
        _validate_positive_int(self.d3_zero_mad_min_delta, "d3_zero_mad_min_delta", minimum=1)
        if self.d3_zero_mad_scale_floor is not None:
            _validate_finite_float(
                self.d3_zero_mad_scale_floor,
                "d3_zero_mad_scale_floor",
                strictly_positive=True,
            )

        _validate_positive_int(self.b0_flow_rate_threshold, "b0_flow_rate_threshold", minimum=1)
        _validate_positive_int(self.b0_node_degree_threshold, "b0_node_degree_threshold", minimum=1)

        _validate_positive_int(self.max_history_windows, "max_history_windows", minimum=1)
        _validate_positive_int(self.max_evidence_ids, "max_evidence_ids", minimum=1)

        if self.max_history_windows < self.d3_min_history_windows:
            raise ValueError(
                f"max_history_windows ({self.max_history_windows}) must be >= "
                f"d3_min_history_windows ({self.d3_min_history_windows})"
            )

    def to_canonical_dict(self) -> Dict[str, Any]:
        """Return a canonical JSON-serializable dictionary of all configuration parameters."""
        return {
            "window_seconds": self.window_seconds,
            "timestamp_policy": self.timestamp_policy.value,
            "edge_identity_mode": self.edge_identity_mode.value,
            "per_sensor_isolation": self.per_sensor_isolation,
            "d1_min_global_history": self.d1_min_global_history,
            "d1_min_source_history": self.d1_min_source_history,
            "d1_score_threshold": float(self.d1_score_threshold),
            "d2_min_global_history": self.d2_min_global_history,
            "d2_min_source_support": self.d2_min_source_support,
            "d2_min_distinct_destinations": self.d2_min_distinct_destinations,
            "d2_laplace_alpha": float(self.d2_laplace_alpha),
            "d2_surprisal_threshold": float(self.d2_surprisal_threshold),
            "d2_score_mode": self.d2_score_mode.value,
            "d2_address_scope_policy": self.d2_address_scope_policy.value,
            "d3_min_history_windows": self.d3_min_history_windows,
            "d3_robust_z_threshold": float(self.d3_robust_z_threshold),
            "d3_zero_mad_min_delta": self.d3_zero_mad_min_delta,
            "d3_zero_mad_scale_floor": (
                float(self.d3_zero_mad_scale_floor)
                if self.d3_zero_mad_scale_floor is not None
                else None
            ),
            "b0_flow_rate_threshold": self.b0_flow_rate_threshold,
            "b0_node_degree_threshold": self.b0_node_degree_threshold,
            "max_history_windows": self.max_history_windows,
            "max_evidence_ids": self.max_evidence_ids,
        }

    def effective_d3_zero_mad_scale_floor(self) -> float:
        """Return the active scale floor shared by both zero-MAD D3 fallback branches.

        Always enforces the continuity lower bound ``implied_floor = d3_zero_mad_min_delta /
        d3_robust_z_threshold`` so neither zero-MAD branch can suffer small-scale score
        explosion even if a smaller custom floor is supplied. When ``d3_zero_mad_scale_floor``
        is explicitly configured, returns ``max(d3_zero_mad_scale_floor, implied_floor)``
        uniformly across both zero-MAD branches so operators can make zero-MAD scoring
        stricter without ever weakening the continuity floor.
        """
        implied_floor = float(self.d3_zero_mad_min_delta) / float(self.d3_robust_z_threshold)
        if self.d3_zero_mad_scale_floor is not None:
            return max(float(self.d3_zero_mad_scale_floor), implied_floor)
        return implied_floor

    def config_fingerprint(self) -> str:
        """Compute a deterministic SHA-256 hex digest over canonical sorted JSON of all parameters."""
        serialized = json.dumps(
            self.to_canonical_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _normalize_canonical_float(value: Any, name: str) -> float:
    fval = _validate_finite_float(value, name)
    return 0.0 if fval == 0.0 else fval


def _canonicalize_json_value(value: Any, path: str) -> Any:
    """Recursively validate and deep-copy into strictly JSON-serializable finite values."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{path} cannot contain non-finite float {value!r}")
        return 0.0 if value == 0.0 else value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"{path} cannot contain non-finite Decimal {value!r}")
        return format_canonical_decimal(value)
    if isinstance(value, Enum):
        return _canonicalize_json_value(value.value, path)
    if isinstance(value, Mapping):
        result: Dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError(f"{path} keys must be strings, got {type(k).__name__}")
            result[k] = _canonicalize_json_value(v, f"{path}.{k}")
        return result
    if isinstance(value, (list, tuple)):
        return [_canonicalize_json_value(item, f"{path}[{idx}]") for idx, item in enumerate(value)]
    raise ValueError(f"{path} contains non-JSON-serializable type {type(value).__name__}")


def _freeze_json_value(value: Any) -> Any:
    """Recursively freeze canonical JSON values (MappingProxyType + tuple) against in-place mutation."""
    if isinstance(value, Mapping):
        return types.MappingProxyType({k: _freeze_json_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json_value(item) for item in value)
    return value


def _thaw_json_value(value: Any) -> Any:
    """Recursively convert frozen canonical JSON values back into plain mutable dict/list copies."""
    if isinstance(value, Mapping):
        return {k: _thaw_json_value(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json_value(item) for item in value]
    return value


def _validate_sha256_hex(value: Any, name: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(ch not in _HEX_LOWER for ch in value):
        raise ValueError(f"{name} must be a 64-character lowercase hex SHA-256 string, got {value!r}")
    return value


def _validate_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _validate_non_empty_str_sequence(value: Any, name: str) -> Tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (tuple, list)):
        raise ValueError(f"{name} must be a tuple or list of non-empty strings, got {type(value).__name__}")
    items = tuple(value)
    if any(not isinstance(item, str) or not item.strip() for item in items):
        raise ValueError(f"{name} must contain only non-empty strings")
    return items


def _validate_window_bounds(window_start: Any, window_end: Any, prefix: str) -> Tuple[Decimal, Decimal]:
    for ts_name, ts_val in (("window_start", window_start), ("window_end", window_end)):
        if isinstance(ts_val, bool) or not isinstance(ts_val, Decimal):
            raise ValueError(f"{prefix}.{ts_name} must be a Decimal, got {type(ts_val).__name__}")
        if not ts_val.is_finite() or ts_val < 0:
            raise ValueError(f"{prefix}.{ts_name} must be a finite non-negative Decimal")
    if window_end < window_start:
        raise ValueError(f"{prefix}.window_end cannot precede window_start")
    return window_start, window_end


def compute_finding_id(
    *,
    schema_version: str = ANOMALY_FINDING_SCHEMA_VERSION,
    detector_id: str,
    subject_type: str,
    subject_id: str,
    routing_domain_id: str,
    sensor_id: str,
    window_start: Decimal,
    window_end: Decimal,
    observed_value: float,
    anomaly_score: float,
    is_anomalous: bool,
    reason_code: Any,
    supporting_observation_ids: Sequence[str],
    total_supporting_observations: int,
    data_quality_limitations: Sequence[str],
    config_fingerprint: str,
    finding_classification: str = "INVESTIGATIVE_FINDING",
    historical_reference: Optional[Mapping[str, Any]] = None,
    evidence_count_semantics: EvidenceCountSemantics = EvidenceCountSemantics.EXACT_UNIQUE,
) -> str:
    """Compute a deterministic, collision-resistant 64-char SHA-256 finding identifier.

    Binds every canonical contract field — including explanatory ``historical_reference``
    evidence and ``evidence_count_semantics`` — into one canonical JSON payload so identical
    findings always produce the same ID and any contract or evidence mutation produces a
    distinct ID.
    """
    _validate_non_empty_str(schema_version, "schema_version")
    _validate_non_empty_str(detector_id, "detector_id")
    _validate_non_empty_str(subject_type, "subject_type")
    _validate_non_empty_str(subject_id, "subject_id")
    _validate_non_empty_str(routing_domain_id, "routing_domain_id")
    _validate_non_empty_str(sensor_id, "sensor_id")
    _validate_non_empty_str(finding_classification, "finding_classification")
    _validate_sha256_hex(config_fingerprint, "config_fingerprint")
    w_start, w_end = _validate_window_bounds(window_start, window_end, "compute_finding_id")
    obs_val = _normalize_canonical_float(observed_value, "observed_value")
    score_val = _normalize_canonical_float(anomaly_score, "anomaly_score")
    if not isinstance(is_anomalous, bool):
        raise ValueError(f"is_anomalous must be a bool, got {is_anomalous!r}")
    reason_str = reason_code.value if isinstance(reason_code, Enum) else reason_code
    _validate_non_empty_str(reason_str, "reason_code")
    ev_ids = _validate_non_empty_str_sequence(supporting_observation_ids, "supporting_observation_ids")
    total_obs = _validate_non_negative_int(total_supporting_observations, "total_supporting_observations")
    if total_obs < len(ev_ids):
        raise ValueError(
            f"total_supporting_observations ({total_obs}) cannot be less than "
            f"len(supporting_observation_ids) ({len(ev_ids)})"
        )
    lims = _validate_non_empty_str_sequence(data_quality_limitations, "data_quality_limitations")
    if not isinstance(evidence_count_semantics, EvidenceCountSemantics):
        raise ValueError(
            f"evidence_count_semantics must be EvidenceCountSemantics, got {evidence_count_semantics!r}"
        )
    if historical_reference is None:
        canonical_hr: Dict[str, Any] = {}
    elif isinstance(historical_reference, Mapping):
        canonical_hr = _canonicalize_json_value(historical_reference, "historical_reference")
    else:
        raise ValueError(f"historical_reference must be a mapping or None, got {type(historical_reference).__name__}")

    payload = {
        "schema_version": schema_version,
        "detector_id": detector_id,
        "subject_type": subject_type,
        "subject_id": subject_id,
        "routing_domain_id": routing_domain_id,
        "sensor_id": sensor_id,
        "window_start": format_canonical_decimal(w_start),
        "window_end": format_canonical_decimal(w_end),
        "observed_value": obs_val,
        "historical_reference": canonical_hr,
        "anomaly_score": score_val,
        "is_anomalous": is_anomalous,
        "reason_code": reason_str,
        "supporting_observation_ids": list(ev_ids),
        "total_supporting_observations": total_obs,
        "evidence_count_semantics": evidence_count_semantics.value,
        "data_quality_limitations": list(lims),
        "config_fingerprint": config_fingerprint,
        "finding_classification": finding_classification,
    }
    serialized = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AnomalyFinding:
    """Immutable, explainable investigative finding produced by a detector or baseline."""

    detector_id: str
    subject_type: str
    subject_id: str
    routing_domain_id: str
    sensor_id: str
    window_start: Decimal
    window_end: Decimal
    observed_value: float
    historical_reference: Mapping[str, Any]
    anomaly_score: float
    is_anomalous: bool
    reason_code: Any
    supporting_observation_ids: Tuple[str, ...]
    total_supporting_observations: int
    data_quality_limitations: Tuple[str, ...]
    config_fingerprint: str
    finding_classification: str = "INVESTIGATIVE_FINDING"
    schema_version: str = ANOMALY_FINDING_SCHEMA_VERSION
    evidence_count_semantics: EvidenceCountSemantics = EvidenceCountSemantics.EXACT_UNIQUE
    finding_id: str = field(init=False)

    def __post_init__(self) -> None:
        if self.schema_version != ANOMALY_FINDING_SCHEMA_VERSION:
            raise ValueError(
                f"AnomalyFinding.schema_version must be {ANOMALY_FINDING_SCHEMA_VERSION!r}, "
                f"got {self.schema_version!r}"
            )
        for field_name in (
            "detector_id",
            "subject_type",
            "subject_id",
            "routing_domain_id",
            "sensor_id",
            "finding_classification",
        ):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"AnomalyFinding.{field_name} must be a non-empty string")

        _validate_sha256_hex(self.config_fingerprint, "AnomalyFinding.config_fingerprint")
        _validate_window_bounds(self.window_start, self.window_end, "AnomalyFinding")

        obs_val = _normalize_canonical_float(self.observed_value, "AnomalyFinding.observed_value")
        score_val = _normalize_canonical_float(self.anomaly_score, "AnomalyFinding.anomaly_score")
        object.__setattr__(self, "observed_value", obs_val)
        object.__setattr__(self, "anomaly_score", score_val)

        if not isinstance(self.is_anomalous, bool):
            raise ValueError(f"AnomalyFinding.is_anomalous must be a bool, got {self.is_anomalous!r}")

        reason_val = self.reason_code.value if isinstance(self.reason_code, Enum) else self.reason_code
        if not isinstance(reason_val, str) or not reason_val.strip():
            raise ValueError(f"AnomalyFinding.reason_code must be a non-empty string or Enum, got {self.reason_code!r}")

        if not isinstance(self.historical_reference, Mapping):
            raise ValueError("AnomalyFinding.historical_reference must be a mapping")
        canonical_hr = _canonicalize_json_value(self.historical_reference, "AnomalyFinding.historical_reference")
        object.__setattr__(self, "historical_reference", _freeze_json_value(canonical_hr))

        if (
            not isinstance(self.supporting_observation_ids, tuple)
            or any(not isinstance(item, str) or not item.strip() for item in self.supporting_observation_ids)
        ):
            raise ValueError("AnomalyFinding.supporting_observation_ids must be a tuple of non-empty strings")

        _validate_non_negative_int(
            self.total_supporting_observations,
            "AnomalyFinding.total_supporting_observations",
        )
        if self.total_supporting_observations < len(self.supporting_observation_ids):
            raise ValueError(
                f"AnomalyFinding.total_supporting_observations ({self.total_supporting_observations}) "
                f"cannot be less than len(supporting_observation_ids) ({len(self.supporting_observation_ids)})"
            )

        if not isinstance(self.evidence_count_semantics, EvidenceCountSemantics):
            raise ValueError(
                "AnomalyFinding.evidence_count_semantics must be EvidenceCountSemantics, "
                f"got {self.evidence_count_semantics!r}"
            )

        if (
            not isinstance(self.data_quality_limitations, tuple)
            or any(not isinstance(item, str) or not item.strip() for item in self.data_quality_limitations)
        ):
            raise ValueError("AnomalyFinding.data_quality_limitations must be a tuple of non-empty strings")

        computed_id = compute_finding_id(
            schema_version=self.schema_version,
            detector_id=self.detector_id,
            subject_type=self.subject_type,
            subject_id=self.subject_id,
            routing_domain_id=self.routing_domain_id,
            sensor_id=self.sensor_id,
            window_start=self.window_start,
            window_end=self.window_end,
            observed_value=obs_val,
            historical_reference=canonical_hr,
            anomaly_score=score_val,
            is_anomalous=self.is_anomalous,
            reason_code=self.reason_code,
            supporting_observation_ids=self.supporting_observation_ids,
            total_supporting_observations=self.total_supporting_observations,
            evidence_count_semantics=self.evidence_count_semantics,
            data_quality_limitations=self.data_quality_limitations,
            config_fingerprint=self.config_fingerprint,
            finding_classification=self.finding_classification,
        )
        object.__setattr__(self, "finding_id", computed_id)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the finding to a deterministic JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "finding_id": self.finding_id,
            "detector_id": self.detector_id,
            "subject_type": self.subject_type,
            "subject_id": self.subject_id,
            "routing_domain_id": self.routing_domain_id,
            "sensor_id": self.sensor_id,
            "window_start": format_canonical_decimal(self.window_start),
            "window_end": format_canonical_decimal(self.window_end),
            "observed_value": self.observed_value,
            "historical_reference": _thaw_json_value(self.historical_reference),
            "anomaly_score": self.anomaly_score,
            "is_anomalous": self.is_anomalous,
            "reason_code": self.reason_code.value if isinstance(self.reason_code, Enum) else str(self.reason_code),
            "supporting_observation_ids": list(self.supporting_observation_ids),
            "total_supporting_observations": self.total_supporting_observations,
            "evidence_count_semantics": self.evidence_count_semantics.value,
            "data_quality_limitations": list(self.data_quality_limitations),
            "config_fingerprint": self.config_fingerprint,
            "finding_classification": self.finding_classification,
        }


@dataclass(frozen=True)
class IngestionQualityReport:
    """Audit summary of observation filtering, fallbacks, and domain/sensor coverage."""

    total_input: int
    accepted: int
    excluded_missing_start_ts: int
    excluded_missing_end_ts: int
    excluded_invalid_timestamp: int
    fallback_to_start_ts_count: int
    routing_domains: Tuple[str, ...]
    sensor_ids: Tuple[str, ...]
    truncated_by_max_events: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Serialize ingestion quality metrics to a deterministic JSON-compatible dict."""
        return {
            "total_input": self.total_input,
            "accepted": self.accepted,
            "excluded_missing_start_ts": self.excluded_missing_start_ts,
            "excluded_missing_end_ts": self.excluded_missing_end_ts,
            "excluded_invalid_timestamp": self.excluded_invalid_timestamp,
            "fallback_to_start_ts_count": self.fallback_to_start_ts_count,
            "routing_domains": list(self.routing_domains),
            "sensor_ids": list(self.sensor_ids),
            "truncated_by_max_events": self.truncated_by_max_events,
        }


@dataclass
class StreamingRunStats:
    """Mutable audit summary updated incrementally during ``AnomalyDetectionPipeline.stream``.

    Tracks run completion, early generator closure (``CLOSED_EARLY``), exceptions (``ERROR``),
    and ``max_events`` truncation (``TRUNCATED_MAX_EVENTS``) accurately so downstream consumers
    (including future Phase 7 read-only tools) never mistake an incomplete stream for a full run.

    Note: under ``anomalous_only=True``, ``data_quality_limitations`` captures all input event
    limitations, ``STREAM_TRUNCATED_MAX_EVENTS`` (if truncated), and limitations attached to
    yielded anomalous findings; limitations on skipped non-anomalous findings are not materialized.
    """

    schema_version: str = STREAMING_RUN_STATS_SCHEMA_VERSION
    config_fingerprint: str = ""
    d2_score_mode: str = D2ScoreMode.RAW_SURPRISAL.value
    d2_address_scope_policy: str = AddressScopePolicy.INCLUDE_ALL.value
    anomalous_only: bool = True
    include_baselines: bool = False
    events_processed: int = 0
    findings_evaluated: int = 0
    findings_emitted: int = 0
    evaluated_by_detector: Dict[str, int] = field(default_factory=dict)
    anomalies_by_detector: Dict[str, int] = field(default_factory=dict)
    cold_start_by_detector: Dict[str, int] = field(default_factory=dict)
    suppressed_by_detector: Dict[str, int] = field(default_factory=dict)
    routing_domains: Set[str] = field(default_factory=set)
    sensor_ids: Set[str] = field(default_factory=set)
    data_quality_limitations: Set[str] = field(default_factory=set)
    completed: bool = False
    terminated_early: bool = False
    truncated_by_max_events: bool = False
    upstream_truncated: bool = False
    is_complete_coverage: bool = False
    termination_reason: str = "NOT_STARTED"
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    ingestion_quality: Optional[IngestionQualityReport] = None

    def __post_init__(self) -> None:
        if self.ingestion_quality is not None:
            self.attach_ingestion_quality(self.ingestion_quality)

    def attach_ingestion_quality(self, report: IngestionQualityReport) -> None:
        """Attach an upstream ``IngestionQualityReport`` and reconcile coverage completeness.

        Separates pipeline execution completion (``completed``) from input-dataset coverage
        completeness (``is_complete_coverage``) so upstream ``max_events`` truncation from
        ``Neo4jFlowObservationReader`` or ``OfflineReplayAdapter`` is never mistaken for
        full-coverage analysis.
        """
        if not isinstance(report, IngestionQualityReport):
            raise ValueError(f"report must be IngestionQualityReport, got {type(report).__name__}")
        self.ingestion_quality = report
        if report.truncated_by_max_events:
            self.upstream_truncated = True
            self.data_quality_limitations.add(DataQualityLimitation.STREAM_TRUNCATED_MAX_EVENTS.value)
        self.refresh_coverage_flags()

    def refresh_coverage_flags(self) -> None:
        """Recompute ``upstream_truncated`` and ``is_complete_coverage`` from current state."""
        if self.ingestion_quality is not None and self.ingestion_quality.truncated_by_max_events:
            self.upstream_truncated = True
            self.data_quality_limitations.add(DataQualityLimitation.STREAM_TRUNCATED_MAX_EVENTS.value)
        self.is_complete_coverage = bool(
            self.completed
            and not self.terminated_early
            and not self.truncated_by_max_events
            and not self.upstream_truncated
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serialize streaming run statistics to a deterministic JSON-compatible dict."""
        self.refresh_coverage_flags()
        return {
            "schema_version": self.schema_version,
            "config_fingerprint": self.config_fingerprint,
            "d2_score_mode": self.d2_score_mode,
            "d2_address_scope_policy": self.d2_address_scope_policy,
            "anomalous_only": self.anomalous_only,
            "include_baselines": self.include_baselines,
            "events_processed": self.events_processed,
            "findings_evaluated": self.findings_evaluated,
            "findings_emitted": self.findings_emitted,
            "evaluated_by_detector": dict(sorted(self.evaluated_by_detector.items())),
            "anomalies_by_detector": dict(sorted(self.anomalies_by_detector.items())),
            "cold_start_by_detector": dict(sorted(self.cold_start_by_detector.items())),
            "suppressed_by_detector": dict(sorted(self.suppressed_by_detector.items())),
            "routing_domains": sorted(self.routing_domains),
            "sensor_ids": sorted(self.sensor_ids),
            "data_quality_limitations": sorted(self.data_quality_limitations),
            "completed": self.completed,
            "terminated_early": self.terminated_early,
            "truncated_by_max_events": self.truncated_by_max_events,
            "upstream_truncated": self.upstream_truncated,
            "is_complete_coverage": self.is_complete_coverage,
            "termination_reason": self.termination_reason,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "ingestion_quality": (
                self.ingestion_quality.to_dict() if self.ingestion_quality is not None else None
            ),
        }
