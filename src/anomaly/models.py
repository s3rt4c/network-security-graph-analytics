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

from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
import hashlib
import json
import math
from typing import Any, Dict, Optional, Tuple

from src.ingestion.v2_models import format_canonical_decimal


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
    historical_reference: Dict[str, Any]
    anomaly_score: float
    is_anomalous: bool
    reason_code: str
    supporting_observation_ids: Tuple[str, ...]
    total_supporting_observations: int
    data_quality_limitations: Tuple[str, ...]
    config_fingerprint: str
    finding_classification: str = "INVESTIGATIVE_FINDING"

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the finding to a deterministic JSON-compatible dictionary."""
        return {
            "detector_id": self.detector_id,
            "subject_type": self.subject_type,
            "subject_id": self.subject_id,
            "routing_domain_id": self.routing_domain_id,
            "sensor_id": self.sensor_id,
            "window_start": format_canonical_decimal(self.window_start),
            "window_end": format_canonical_decimal(self.window_end),
            "observed_value": self.observed_value,
            "historical_reference": dict(self.historical_reference),
            "anomaly_score": self.anomaly_score,
            "is_anomalous": self.is_anomalous,
            "reason_code": self.reason_code.value if isinstance(self.reason_code, Enum) else str(self.reason_code),
            "supporting_observation_ids": list(self.supporting_observation_ids),
            "total_supporting_observations": self.total_supporting_observations,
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
