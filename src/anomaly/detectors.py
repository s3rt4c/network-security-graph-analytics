"""
Strictly prequential (score-then-update) graph anomaly detectors and universal baselines.

Implements:
- ``NewConnectionDetector`` (``D1_NEW_CONNECTION``)
- ``RareConnectionDetector`` (``D2_RARE_CONNECTION``)
- ``NodeDegreeAnomalyDetector`` (``D3_NODE_DEGREE``)
- ``StaticFlowRateBaseline`` (``B0_STATIC_FLOW_RATE``)
- ``StaticNodeDegreeBaseline`` (``B0_STATIC_NODE_DEGREE``)
- ``AnomalyDetectionPipeline``

STRICT TEMPORAL & ISOLATION GUARANTEES:
- Every detector scores strictly against history observed BEFORE the current event/window
  and mutates state strictly AFTER scoring.
- State is strictly isolated per ``(routing_domain_id, sensor_id)`` partition (or
  ``(routing_domain_id, "*")`` when ``per_sensor_isolation=False``).
- Events must arrive in non-decreasing ``availability_time`` order per partition; out-of-order
  events raise ``ValueError`` rather than risking silent lookahead leakage.
- Ephemeral source ports are never used in directed edge identity.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from decimal import Decimal
import heapq
import math
from typing import Any, Deque, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from src.anomaly.models import (
    AnalyticsConfig,
    AnomalyFinding,
    AnomalyReasonCode,
    D2ScoreMode,
    DataQualityLimitation,
    Direction,
    EvidenceCountSemantics,
    StreamingRunStats,
    TemporalFlowEvent,
)
from src.anomaly.temporal import (
    build_edge_subject_id,
    compute_window_bounds,
    is_event_suppressed_by_scope_policy,
    partition_key,
)


def _median(values: List[float]) -> float:
    """Compute exact arithmetic median of a non-empty list of numbers."""
    ordered = sorted(values)
    n = len(ordered)
    mid = n // 2
    if n % 2 == 1:
        return float(ordered[mid])
    return (float(ordered[mid - 1]) + float(ordered[mid])) / 2.0


_COLD_START_REASON_CODES = frozenset(
    {
        AnomalyReasonCode.COLD_START_GLOBAL_HISTORY,
        AnomalyReasonCode.COLD_START_SOURCE_HISTORY,
        AnomalyReasonCode.INSUFFICIENT_SOURCE_SUPPORT,
        AnomalyReasonCode.INSUFFICIENT_DISTINCT_DESTINATIONS,
        AnomalyReasonCode.COLD_START_NODE_WINDOW_HISTORY,
    }
)
_SUPPRESSED_REASON_CODES = frozenset({AnomalyReasonCode.NON_UNICAST_SCOPE_SUPPRESSED})


class _ReverseStr:
    """Wrapper reversing string ordering so ``heapq`` maintains a max-heap of smallest K strings."""

    __slots__ = ("value",)

    def __init__(self, value: str) -> None:
        self.value = value

    def __lt__(self, other: "_ReverseStr") -> bool:
        return self.value > other.value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _ReverseStr):
            return NotImplemented
        return self.value == other.value


class _BoundedEvidenceAccumulator:
    """Strict O(K) memory accumulator retaining the lexicographically smallest K distinct IDs.

    Mathematical honesty on distinct-element counting under O(K) space:
    - ``supporting_observation_ids`` is ALWAYS exact: identical to
      ``tuple(sorted(set(stream))[:K])`` even in the presence of arbitrary duplicate IDs.
    - ``total_supporting_observations`` is an exact unique count whenever either:
      (a) no overflow occurred (``distinct_count <= K``, where ``_top_set`` deduplicates
          every ID exactly), OR
      (b) input ``observation_id``s are unique per V2 ingestion / Neo4j uniqueness contract.
    - When overflow occurs (``> K`` distinct IDs), exact deduplication of arbitrary repeated
      IDs outside the retained top-K set is information-theoretically impossible in O(K) space
      (requires Omega(N) bits in general). In that overflowed case, duplicates inside the kept
      top-K set are still ignored while non-kept arrivals increment ``_overflow_count``, so
      ``total_supporting_observations`` is an upper bound on unique IDs (bounded above by total
      arrivals) with ``EVIDENCE_TRUNCATED`` explicitly set.
    """

    __slots__ = (
        "max_evidence_ids",
        "_top_set",
        "_max_heap",
        "_max_kept",
        "_overflow_count",
        "_overflowed",
    )

    def __init__(self, max_evidence_ids: int) -> None:
        self.max_evidence_ids = max_evidence_ids
        self._top_set: Set[str] = set()
        self._max_heap: List[_ReverseStr] = []
        self._max_kept: Optional[str] = None
        self._overflow_count: int = 0
        self._overflowed: bool = False

    def add(self, obs_id: str) -> None:
        if obs_id in self._top_set:
            return
        if len(self._top_set) < self.max_evidence_ids:
            self._top_set.add(obs_id)
            heapq.heappush(self._max_heap, _ReverseStr(obs_id))
            self._max_kept = self._max_heap[0].value
            return
        self._overflowed = True
        self._overflow_count += 1
        if self._max_kept is not None and obs_id < self._max_kept:
            evicted = heapq.heapreplace(self._max_heap, _ReverseStr(obs_id)).value
            self._top_set.remove(evicted)
            self._top_set.add(obs_id)
            self._max_kept = self._max_heap[0].value

    def finalize(
        self, limitations: Set[str]
    ) -> Tuple[Tuple[str, ...], int, Tuple[str, ...], EvidenceCountSemantics]:
        bounded = tuple(sorted(self._top_set))
        total = len(self._top_set) + self._overflow_count
        lim_set = set(limitations)
        if self._overflowed:
            lim_set.add(DataQualityLimitation.EVIDENCE_TRUNCATED.value)
            count_semantics = EvidenceCountSemantics.UPPER_BOUND_TRUNCATED
        else:
            count_semantics = EvidenceCountSemantics.EXACT_UNIQUE
        return bounded, total, tuple(sorted(lim_set)), count_semantics


def _record_stats(
    stats: Optional[StreamingRunStats],
    det_id: str,
    reason_code: AnomalyReasonCode,
    is_anomalous: bool,
) -> None:
    """Record per-detector evaluation/cold-start/suppression/anomaly counts.

    ``findings_emitted`` and emitted-finding ``data_quality_limitations`` are recorded
    exclusively at ``yield`` time inside ``AnomalyDetectionPipeline.stream`` so early
    generator closure never over-counts unyielded findings from a flushed window batch.
    """
    if stats is None:
        return
    stats.findings_evaluated += 1
    stats.evaluated_by_detector[det_id] = stats.evaluated_by_detector.get(det_id, 0) + 1
    if reason_code in _COLD_START_REASON_CODES:
        stats.cold_start_by_detector[det_id] = stats.cold_start_by_detector.get(det_id, 0) + 1
    if reason_code in _SUPPRESSED_REASON_CODES:
        stats.suppressed_by_detector[det_id] = stats.suppressed_by_detector.get(det_id, 0) + 1
    if is_anomalous:
        stats.anomalies_by_detector[det_id] = stats.anomalies_by_detector.get(det_id, 0) + 1


# ---------------------------------------------------------------------------
# D1: New Connection Detector
# ---------------------------------------------------------------------------

@dataclass
class _D1PartitionState:
    global_event_count: int = 0
    src_event_counts: Dict[str, int] = field(default_factory=dict)
    seen_edges: Dict[str, int] = field(default_factory=dict)
    last_availability_time: Optional[Decimal] = None


class NewConnectionDetector:
    """Prequential detector flagging genuinely unseen directed edges after warm-up."""

    DETECTOR_ID = "D1_NEW_CONNECTION"

    def __init__(self, config: Optional[AnalyticsConfig] = None) -> None:
        self.config = config if config is not None else AnalyticsConfig()
        self._config_fingerprint = self.config.config_fingerprint()
        self._partitions: Dict[Tuple[str, str], _D1PartitionState] = {}

    def score_and_update_optional(
        self,
        event: TemporalFlowEvent,
        *,
        anomalous_only: bool = False,
    ) -> Tuple[Optional[AnomalyFinding], AnomalyReasonCode, bool]:
        """Score ``event`` strictly against prior partition history, then update state.

        When ``anomalous_only=True`` and the event is non-anomalous, skips ``AnomalyFinding``
        and ``historical_reference`` allocation while executing the exact same state update.
        """
        part = partition_key(event, per_sensor=self.config.per_sensor_isolation)
        state = self._partitions.get(part)
        if state is None:
            state = _D1PartitionState()
            self._partitions[part] = state

        if state.last_availability_time is not None and event.availability_time < state.last_availability_time:
            raise ValueError(
                f"{self.DETECTOR_ID} received out-of-order availability_time "
                f"{event.availability_time} < {state.last_availability_time} in partition {part}"
            )

        edge_id = build_edge_subject_id(event, mode=self.config.edge_identity_mode)

        # 1. Read STRICTLY PRIOR state
        global_prior = state.global_event_count
        src_prior = state.src_event_counts.get(event.src_scoped_id, 0)
        edge_prior = state.seen_edges.get(edge_id, 0)

        # 2. Score strictly before state mutation
        if global_prior < self.config.d1_min_global_history:
            reason_code = AnomalyReasonCode.COLD_START_GLOBAL_HISTORY
            anomaly_score = 0.0
            is_anomalous = False
        elif edge_prior > 0:
            reason_code = AnomalyReasonCode.SEEN_DIRECTED_EDGE
            anomaly_score = 0.0
            is_anomalous = False
        elif src_prior < self.config.d1_min_source_history:
            reason_code = AnomalyReasonCode.COLD_START_SOURCE_HISTORY
            anomaly_score = 0.0
            is_anomalous = False
        else:
            reason_code = AnomalyReasonCode.UNSEEN_DIRECTED_EDGE
            anomaly_score = 1.0 - (1.0 / (1.0 + math.log1p(src_prior)))
            is_anomalous = anomaly_score >= self.config.d1_score_threshold

        finding: Optional[AnomalyFinding] = None
        if not anomalous_only or is_anomalous:
            window_start, window_end = compute_window_bounds(
                event.availability_time, self.config.window_seconds
            )
            finding = AnomalyFinding(
                detector_id=self.DETECTOR_ID,
                subject_type="DIRECTED_EDGE",
                subject_id=edge_id,
                routing_domain_id=event.routing_domain_id,
                sensor_id=event.sensor_id,
                window_start=window_start,
                window_end=window_end,
                observed_value=1.0 if edge_prior == 0 else 0.0,
                historical_reference={
                    "global_prior_events": global_prior,
                    "src_prior_events": src_prior,
                    "edge_prior_count": edge_prior,
                    "min_global_history": self.config.d1_min_global_history,
                    "min_source_history": self.config.d1_min_source_history,
                    "score_threshold": self.config.d1_score_threshold,
                },
                anomaly_score=anomaly_score,
                is_anomalous=is_anomalous,
                reason_code=reason_code,
                supporting_observation_ids=(event.observation_id,),
                total_supporting_observations=1,
                data_quality_limitations=tuple(sorted(set(event.limitations))),
                config_fingerprint=self._config_fingerprint,
            )

        # 3. Update state STRICTLY AFTER scoring
        state.global_event_count = global_prior + 1
        state.src_event_counts[event.src_scoped_id] = src_prior + 1
        state.seen_edges[edge_id] = edge_prior + 1
        state.last_availability_time = event.availability_time

        return finding, reason_code, is_anomalous

    def score_and_update(self, event: TemporalFlowEvent) -> AnomalyFinding:
        """Score ``event`` strictly against prior partition history, then update state."""
        finding, _, _ = self.score_and_update_optional(event, anomalous_only=False)
        assert finding is not None
        return finding


# ---------------------------------------------------------------------------
# D2: Rare Connection Detector
# ---------------------------------------------------------------------------

@dataclass
class _D2PartitionState:
    global_event_count: int = 0
    src_event_counts: Dict[str, int] = field(default_factory=dict)
    src_edge_counts: Dict[str, Dict[str, int]] = field(default_factory=dict)
    last_availability_time: Optional[Decimal] = None


class RareConnectionDetector:
    """Prequential smoothed-surprisal detector for previously seen but rare directed edges.

    Unseen edges (``edge_prior_count == 0``) are ALWAYS explicitly deferred to D1
    (``UNSEEN_EDGE_DEFERRED_TO_D1``, ``anomaly_score=0.0``, ``is_anomalous=False``).
    """

    DETECTOR_ID = "D2_RARE_CONNECTION"

    def __init__(self, config: Optional[AnalyticsConfig] = None) -> None:
        self.config = config if config is not None else AnalyticsConfig()
        self._config_fingerprint = self.config.config_fingerprint()
        self._partitions: Dict[Tuple[str, str], _D2PartitionState] = {}

    def score_and_update_optional(
        self,
        event: TemporalFlowEvent,
        *,
        anomalous_only: bool = False,
    ) -> Tuple[Optional[AnomalyFinding], AnomalyReasonCode, bool]:
        """Score ``event`` strictly against prior partition history, then update state.

        When ``anomalous_only=True`` and the event is non-anomalous, skips ``AnomalyFinding``
        and ``historical_reference`` allocation while executing the exact same state update.
        """
        part = partition_key(event, per_sensor=self.config.per_sensor_isolation)
        state = self._partitions.get(part)
        if state is None:
            state = _D2PartitionState()
            self._partitions[part] = state

        if state.last_availability_time is not None and event.availability_time < state.last_availability_time:
            raise ValueError(
                f"{self.DETECTOR_ID} received out-of-order availability_time "
                f"{event.availability_time} < {state.last_availability_time} in partition {part}"
            )

        edge_id = build_edge_subject_id(event, mode=self.config.edge_identity_mode)

        # 1. Read STRICTLY PRIOR state
        global_prior = state.global_event_count
        src_prior = state.src_event_counts.get(event.src_scoped_id, 0)
        src_edges = state.src_edge_counts.get(event.src_scoped_id)
        edge_prior = src_edges.get(edge_id, 0) if src_edges is not None else 0
        distinct_dst_count = len(src_edges) if src_edges is not None else 0

        scope_suppressed, src_scope, dst_scope = is_event_suppressed_by_scope_policy(
            event, self.config.d2_address_scope_policy
        )

        # 2. Score strictly before state mutation
        p_hat: Optional[float] = None
        raw_surprisal: Optional[float] = None
        excess_surprisal: Optional[float] = None
        if scope_suppressed:
            reason_code = AnomalyReasonCode.NON_UNICAST_SCOPE_SUPPRESSED
            anomaly_score = 0.0
            is_anomalous = False
        elif edge_prior == 0:
            reason_code = AnomalyReasonCode.UNSEEN_EDGE_DEFERRED_TO_D1
            anomaly_score = 0.0
            is_anomalous = False
        elif global_prior < self.config.d2_min_global_history:
            reason_code = AnomalyReasonCode.COLD_START_GLOBAL_HISTORY
            anomaly_score = 0.0
            is_anomalous = False
        elif src_prior < self.config.d2_min_source_support:
            reason_code = AnomalyReasonCode.INSUFFICIENT_SOURCE_SUPPORT
            anomaly_score = 0.0
            is_anomalous = False
        elif distinct_dst_count < self.config.d2_min_distinct_destinations:
            reason_code = AnomalyReasonCode.INSUFFICIENT_DISTINCT_DESTINATIONS
            anomaly_score = 0.0
            is_anomalous = False
        else:
            alpha = self.config.d2_laplace_alpha
            p_hat = (edge_prior + alpha) / (src_prior + alpha * distinct_dst_count)
            raw_surprisal = 0.0 if p_hat >= 1.0 else -math.log2(p_hat)
            uniform_surprisal = math.log2(distinct_dst_count) if distinct_dst_count > 1 else 0.0
            # Exact integer check prevents ~2.22e-16 float rounding dust on uniform distributions:
            # (edge_prior + alpha) / (src_prior + alpha * K) >= 1 / K  <=>  edge_prior * K >= src_prior.
            excess_surprisal = (
                0.0
                if (edge_prior * distinct_dst_count >= src_prior)
                else max(0.0, raw_surprisal - uniform_surprisal)
            )
            if self.config.d2_score_mode == D2ScoreMode.EXCESS_SURPRISAL:
                anomaly_score = excess_surprisal
            else:
                anomaly_score = raw_surprisal
            is_anomalous = anomaly_score >= self.config.d2_surprisal_threshold
            reason_code = (
                AnomalyReasonCode.RARE_DIRECTED_EDGE
                if is_anomalous
                else AnomalyReasonCode.COMMON_DIRECTED_EDGE
            )

        finding: Optional[AnomalyFinding] = None
        if not anomalous_only or is_anomalous:
            window_start, window_end = compute_window_bounds(
                event.availability_time, self.config.window_seconds
            )
            finding = AnomalyFinding(
                detector_id=self.DETECTOR_ID,
                subject_type="DIRECTED_EDGE",
                subject_id=edge_id,
                routing_domain_id=event.routing_domain_id,
                sensor_id=event.sensor_id,
                window_start=window_start,
                window_end=window_end,
                observed_value=float(p_hat) if p_hat is not None else 0.0,
                historical_reference={
                    "global_prior_events": global_prior,
                    "src_prior_events": src_prior,
                    "edge_prior_count": edge_prior,
                    "distinct_dst_count": distinct_dst_count,
                    "laplace_alpha": self.config.d2_laplace_alpha,
                    "smoothed_probability": p_hat,
                    "raw_surprisal": raw_surprisal,
                    "excess_surprisal": excess_surprisal,
                    "score_mode": self.config.d2_score_mode.value,
                    "address_scope_policy": self.config.d2_address_scope_policy.value,
                    "scope_suppressed": scope_suppressed,
                    "src_address_scope": src_scope,
                    "dst_address_scope": dst_scope,
                    "min_global_history": self.config.d2_min_global_history,
                    "min_source_support": self.config.d2_min_source_support,
                    "min_distinct_destinations": self.config.d2_min_distinct_destinations,
                    "surprisal_threshold": self.config.d2_surprisal_threshold,
                },
                anomaly_score=anomaly_score,
                is_anomalous=is_anomalous,
                reason_code=reason_code,
                supporting_observation_ids=(event.observation_id,),
                total_supporting_observations=1,
                data_quality_limitations=tuple(sorted(set(event.limitations))),
                config_fingerprint=self._config_fingerprint,
            )

        # 3. Update state STRICTLY AFTER scoring (suppressed non-unicast chatter does not
        #    pollute unicast edge frequencies while monotonic availability_time is preserved)
        if not scope_suppressed:
            state.global_event_count = global_prior + 1
            state.src_event_counts[event.src_scoped_id] = src_prior + 1
            if src_edges is None:
                src_edges = {}
                state.src_edge_counts[event.src_scoped_id] = src_edges
            src_edges[edge_id] = edge_prior + 1
        state.last_availability_time = event.availability_time

        return finding, reason_code, is_anomalous

    def score_and_update(self, event: TemporalFlowEvent) -> AnomalyFinding:
        """Score ``event`` strictly against prior partition history, then update state."""
        finding, _, _ = self.score_and_update_optional(event, anomalous_only=False)
        assert finding is not None
        return finding


# ---------------------------------------------------------------------------
# D3: Node Degree Anomaly Detector
# ---------------------------------------------------------------------------

@dataclass
class _D3PartitionState:
    current_window_start: Optional[Decimal] = None
    current_window_end: Optional[Decimal] = None
    last_flushed_window_start: Optional[Decimal] = None
    last_availability_time: Optional[Decimal] = None
    # Active window accumulators keyed by (node_scoped_id, Direction)
    active_neighbors: Dict[Tuple[str, Direction], Set[str]] = field(default_factory=dict)
    active_obs_ids: Dict[Tuple[str, Direction], _BoundedEvidenceAccumulator] = field(default_factory=dict)
    active_limitations: Dict[Tuple[str, Direction], Set[str]] = field(default_factory=dict)
    # Bounded historical prior degrees per (node_scoped_id, Direction)
    history: Dict[Tuple[str, Direction], Deque[int]] = field(default_factory=dict)
    last_committed_window_start: Dict[Tuple[str, Direction], Decimal] = field(default_factory=dict)


class NodeDegreeAnomalyDetector:
    """Prequential tumbling-window detector for node inbound/outbound distinct-neighbor degree spikes.

    Key invariants:
    - Repeated observations of the same neighbor in one window do NOT inflate degree.
    - Completed windows are scored strictly against that node's prior window history
      (never current or future windows).
    - Inactive 0-degree windows between ``first_active_window`` and ``current_window`` are
      explicitly materialized into bounded ``deque(maxlen=max_history_windows)`` before scoring.
    - Explicit MAD -> mean_ad -> constant-history fallback ladder with explicit limitation flags.
    """

    DETECTOR_ID = "D3_NODE_DEGREE"

    def __init__(self, config: Optional[AnalyticsConfig] = None) -> None:
        self.config = config if config is not None else AnalyticsConfig()
        self._config_fingerprint = self.config.config_fingerprint()
        self._partitions: Dict[Tuple[str, str], _D3PartitionState] = {}

    def _flush_partition_window(
        self,
        part: Tuple[str, str],
        state: _D3PartitionState,
        *,
        anomalous_only: bool = False,
        stats: Optional[StreamingRunStats] = None,
    ) -> List[AnomalyFinding]:
        if state.current_window_start is None or state.current_window_end is None:
            return []

        w_start = state.current_window_start
        w_end = state.current_window_end
        domain_id, sensor_id = part
        ws = self.config.window_seconds

        findings: List[AnomalyFinding] = []
        to_commit: List[Tuple[Tuple[str, Direction], int]] = []

        # Deterministic ordering over all active (node, direction) pairs in this window
        sorted_keys = sorted(
            state.active_neighbors.keys(),
            key=lambda item: (item[1].value, item[0]),
        )

        for key in sorted_keys:
            node_scoped_id, direction = key
            observed_degree = len(state.active_neighbors[key])

            hist_deque = state.history.get(key)
            if hist_deque is None:
                hist_deque = deque(maxlen=self.config.max_history_windows)
                state.history[key] = hist_deque

            # Explicitly materialize 0-degree inactive windows between last_committed and w_start
            last_committed = state.last_committed_window_start.get(key)
            if last_committed is not None:
                gap_windows = (int(w_start) - int(last_committed)) // ws - 1
                if gap_windows > 0:
                    zeros_to_add = min(gap_windows, self.config.max_history_windows)
                    hist_deque.extend(0 for _ in range(zeros_to_add))

            prior_values = [float(v) for v in hist_deque]
            limitations = set(state.active_limitations.get(key, set()))
            hist_ref: Optional[Dict[str, Any]] = None

            if len(prior_values) < self.config.d3_min_history_windows:
                reason_code = AnomalyReasonCode.COLD_START_NODE_WINDOW_HISTORY
                anomaly_score = 0.0
                is_anomalous = False
                if not anomalous_only:
                    hist_ref = {
                        "direction": direction.value,
                        "history_window_count": len(prior_values),
                        "min_history_windows": self.config.d3_min_history_windows,
                        "median": _median(prior_values) if prior_values else None,
                        "mad": None,
                        "mean_ad": None,
                        "delta": None,
                        "raw_scale": None,
                        "effective_scale": None,
                        "scale": None,
                        "scale_floor": None,
                        "scale_method": "cold_start",
                        "below_min_delta_floor": False,
                        "unclamped_floored_z": None,
                        "robust_z_threshold": self.config.d3_robust_z_threshold,
                        "zero_mad_min_delta": self.config.d3_zero_mad_min_delta,
                    }
            else:
                med = _median(prior_values)
                delta = float(observed_degree) - med
                abs_devs = [abs(v - med) for v in prior_values]
                mad = _median(abs_devs)
                mean_ad = sum(abs_devs) / len(abs_devs)
                min_delta = float(self.config.d3_zero_mad_min_delta)
                z_thresh = float(self.config.d3_robust_z_threshold)

                if mad > 0.0:
                    raw_scale: float = 1.4826 * mad
                    effective_scale: float = raw_scale
                    scale_floor: Optional[float] = None
                    raw_z = delta / effective_scale
                    anomaly_score = max(0.0, raw_z)
                    is_anomalous = anomaly_score >= z_thresh
                    reason_code = (
                        AnomalyReasonCode.DEGREE_ROBUST_ZSCORE_EXCEEDED
                        if is_anomalous
                        else AnomalyReasonCode.DEGREE_WITHIN_BASELINE
                    )
                    scale_method = "mad"
                    below_min_delta_floor = False
                    unclamped_floored_z: Optional[float] = None
                else:
                    # Unified zero-MAD scoring across both mean_ad > 0 and constant-history
                    # (mean_ad == 0) branches so the mean_ad -> 0+ limit is strictly continuous.
                    implied_floor = min_delta / z_thresh
                    scale_floor = self.config.effective_d3_zero_mad_scale_floor()
                    if mean_ad > 0.0:
                        raw_scale = 1.2533 * mean_ad
                        scale_method = "mean_ad"
                        limitations.add(DataQualityLimitation.ZERO_MAD_MEAN_AD_FALLBACK.value)
                        exceeded_reason = AnomalyReasonCode.DEGREE_ROBUST_ZSCORE_EXCEEDED
                    else:
                        raw_scale = 0.0
                        scale_method = "constant_history_delta"
                        limitations.add(DataQualityLimitation.ZERO_MAD_CONSTANT_HISTORY_FALLBACK.value)
                        exceeded_reason = AnomalyReasonCode.DEGREE_CONSTANT_HISTORY_DELTA_EXCEEDED

                    floor_applied = raw_scale < scale_floor
                    if floor_applied:
                        effective_scale = scale_floor
                        limitations.add(DataQualityLimitation.ZERO_MAD_SCALE_FLOOR_APPLIED.value)
                    else:
                        effective_scale = raw_scale

                    # Exact closed form whenever effective_scale equals implied_floor (both
                    # default None and explicit d3_zero_mad_scale_floor == min_delta / z_thresh)
                    # avoids IEEE-754 boundary rounding (e.g., 9.0 / (9.0 / 3.5) < 3.5).
                    if delta <= 0.0:
                        unclamped_floored_z = 0.0
                    elif effective_scale == implied_floor:
                        unclamped_floored_z = (delta / min_delta) * z_thresh
                    else:
                        unclamped_floored_z = delta / effective_scale

                    below_min_delta_floor = 0.0 < delta < min_delta
                    if delta <= 0.0:
                        anomaly_score = 0.0
                        is_anomalous = False
                        reason_code = AnomalyReasonCode.DEGREE_WITHIN_BASELINE
                    elif below_min_delta_floor:
                        # Hard min-delta floor: zero score + explicit reason code prevents
                        # validation threshold sweeps or AP ranking from bypassing min_delta.
                        anomaly_score = 0.0
                        is_anomalous = False
                        reason_code = AnomalyReasonCode.DEGREE_BELOW_MIN_DELTA_FLOOR
                    else:
                        anomaly_score = max(0.0, unclamped_floored_z)
                        is_anomalous = anomaly_score >= z_thresh
                        reason_code = exceeded_reason if is_anomalous else AnomalyReasonCode.DEGREE_WITHIN_BASELINE

                if not anomalous_only or is_anomalous:
                    hist_ref = {
                        "direction": direction.value,
                        "history_window_count": len(prior_values),
                        "min_history_windows": self.config.d3_min_history_windows,
                        "median": med,
                        "mad": mad,
                        "mean_ad": mean_ad,
                        "delta": delta,
                        "raw_scale": raw_scale,
                        "effective_scale": effective_scale,
                        "scale": effective_scale,
                        "scale_floor": scale_floor,
                        "scale_method": scale_method,
                        "below_min_delta_floor": below_min_delta_floor,
                        "unclamped_floored_z": unclamped_floored_z,
                        "robust_z_threshold": z_thresh,
                        "zero_mad_min_delta": self.config.d3_zero_mad_min_delta,
                    }

            emitted_finding: Optional[AnomalyFinding] = None
            if not anomalous_only or is_anomalous:
                acc = state.active_obs_ids.get(key)
                if acc is not None:
                    evidence_ids, total_obs, final_limitations, count_semantics = acc.finalize(limitations)
                else:
                    evidence_ids, total_obs, final_limitations, count_semantics = (
                        (),
                        0,
                        tuple(sorted(limitations)),
                        EvidenceCountSemantics.EXACT_UNIQUE,
                    )

                emitted_finding = AnomalyFinding(
                    detector_id=self.DETECTOR_ID,
                    subject_type=f"NODE_{direction.value}_DEGREE",
                    subject_id=node_scoped_id,
                    routing_domain_id=domain_id,
                    sensor_id=sensor_id,
                    window_start=w_start,
                    window_end=w_end,
                    observed_value=float(observed_degree),
                    historical_reference=hist_ref if hist_ref is not None else {},
                    anomaly_score=anomaly_score,
                    is_anomalous=is_anomalous,
                    reason_code=reason_code,
                    supporting_observation_ids=evidence_ids,
                    total_supporting_observations=total_obs,
                    evidence_count_semantics=count_semantics,
                    data_quality_limitations=final_limitations,
                    config_fingerprint=self._config_fingerprint,
                )
                findings.append(emitted_finding)

            _record_stats(stats, self.DETECTOR_ID, reason_code, is_anomalous)
            to_commit.append((key, observed_degree))

        # Commit window degrees to history STRICTLY AFTER scoring every node in this window
        for key, observed_degree in to_commit:
            state.history[key].append(observed_degree)
            state.last_committed_window_start[key] = w_start

        # Clear active window accumulators and record flushed boundary
        state.active_neighbors.clear()
        state.active_obs_ids.clear()
        state.active_limitations.clear()
        state.last_flushed_window_start = w_start
        state.current_window_start = None
        state.current_window_end = None

        return findings

    def process_event(
        self,
        event: TemporalFlowEvent,
        *,
        anomalous_only: bool = False,
        _stats: Optional[StreamingRunStats] = None,
    ) -> List[AnomalyFinding]:
        """Ingest one event into the current tumbling window, flushing completed windows."""
        part = partition_key(event, per_sensor=self.config.per_sensor_isolation)
        state = self._partitions.get(part)
        if state is None:
            state = _D3PartitionState()
            self._partitions[part] = state

        if state.last_availability_time is not None and event.availability_time < state.last_availability_time:
            raise ValueError(
                f"{self.DETECTOR_ID} received out-of-order availability_time "
                f"{event.availability_time} < {state.last_availability_time} in partition {part}"
            )

        w_start, w_end = compute_window_bounds(event.availability_time, self.config.window_seconds)
        if state.last_flushed_window_start is not None and w_start <= state.last_flushed_window_start:
            raise ValueError(
                f"{self.DETECTOR_ID} cannot process event in already-flushed window "
                f"{w_start} <= {state.last_flushed_window_start} in partition {part}"
            )

        emitted: List[AnomalyFinding] = []

        if state.current_window_start is not None:
            if w_start < state.current_window_start:
                raise ValueError(
                    f"{self.DETECTOR_ID} received out-of-order window {w_start} < {state.current_window_start}"
                )
            if w_start > state.current_window_start:
                emitted = self._flush_partition_window(
                    part, state, anomalous_only=anomalous_only, stats=_stats
                )

        state.current_window_start = w_start
        state.current_window_end = w_end
        state.last_availability_time = event.availability_time

        max_ev = self.config.max_evidence_ids
        out_key = (event.src_scoped_id, Direction.OUTBOUND)
        state.active_neighbors.setdefault(out_key, set()).add(event.dst_scoped_id)
        out_acc = state.active_obs_ids.get(out_key)
        if out_acc is None:
            out_acc = _BoundedEvidenceAccumulator(max_ev)
            state.active_obs_ids[out_key] = out_acc
        out_acc.add(event.observation_id)
        state.active_limitations.setdefault(out_key, set()).update(event.limitations)

        in_key = (event.dst_scoped_id, Direction.INBOUND)
        state.active_neighbors.setdefault(in_key, set()).add(event.src_scoped_id)
        in_acc = state.active_obs_ids.get(in_key)
        if in_acc is None:
            in_acc = _BoundedEvidenceAccumulator(max_ev)
            state.active_obs_ids[in_key] = in_acc
        in_acc.add(event.observation_id)
        state.active_limitations.setdefault(in_key, set()).update(event.limitations)

        return emitted

    def finalize(
        self,
        *,
        anomalous_only: bool = False,
        _stats: Optional[StreamingRunStats] = None,
    ) -> List[AnomalyFinding]:
        """Flush and score all remaining open tumbling windows across all partitions."""
        emitted: List[AnomalyFinding] = []
        for part in sorted(self._partitions.keys()):
            emitted.extend(
                self._flush_partition_window(
                    part, self._partitions[part], anomalous_only=anomalous_only, stats=_stats
                )
            )
        return emitted

    flush = finalize


# ---------------------------------------------------------------------------
# B0: Universal Static Baselines
# ---------------------------------------------------------------------------

@dataclass
class _B0FlowRatePartitionState:
    current_window_start: Optional[Decimal] = None
    current_window_end: Optional[Decimal] = None
    last_flushed_window_start: Optional[Decimal] = None
    last_availability_time: Optional[Decimal] = None
    src_counts: Dict[str, int] = field(default_factory=dict)
    src_obs_ids: Dict[str, _BoundedEvidenceAccumulator] = field(default_factory=dict)
    src_limitations: Dict[str, Set[str]] = field(default_factory=dict)


class StaticFlowRateBaseline:
    """Universal static flow-rate baseline (``B0_STATIC_FLOW_RATE``) per source per window."""

    DETECTOR_ID = "B0_STATIC_FLOW_RATE"

    def __init__(self, config: Optional[AnalyticsConfig] = None) -> None:
        self.config = config if config is not None else AnalyticsConfig()
        self._config_fingerprint = self.config.config_fingerprint()
        self._partitions: Dict[Tuple[str, str], _B0FlowRatePartitionState] = {}

    def _flush_partition_window(
        self,
        part: Tuple[str, str],
        state: _B0FlowRatePartitionState,
        *,
        anomalous_only: bool = False,
        stats: Optional[StreamingRunStats] = None,
    ) -> List[AnomalyFinding]:
        if state.current_window_start is None or state.current_window_end is None:
            return []

        w_start = state.current_window_start
        w_end = state.current_window_end
        domain_id, sensor_id = part
        threshold = self.config.b0_flow_rate_threshold

        findings: List[AnomalyFinding] = []
        for src_scoped_id in sorted(state.src_counts.keys()):
            count = state.src_counts[src_scoped_id]
            is_anomalous = count >= threshold
            score = float(count) / float(threshold)
            reason_code = (
                AnomalyReasonCode.STATIC_FLOW_RATE_EXCEEDED
                if is_anomalous
                else AnomalyReasonCode.STATIC_FLOW_RATE_WITHIN_THRESHOLD
            )
            emitted_finding: Optional[AnomalyFinding] = None
            if not anomalous_only or is_anomalous:
                acc = state.src_obs_ids.get(src_scoped_id)
                lims = state.src_limitations.get(src_scoped_id, set())
                if acc is not None:
                    evidence_ids, total_obs, final_limitations, count_semantics = acc.finalize(lims)
                else:
                    evidence_ids, total_obs, final_limitations, count_semantics = (
                        (),
                        0,
                        tuple(sorted(lims)),
                        EvidenceCountSemantics.EXACT_UNIQUE,
                    )
                emitted_finding = AnomalyFinding(
                    detector_id=self.DETECTOR_ID,
                    subject_type="SOURCE_FLOW_RATE",
                    subject_id=src_scoped_id,
                    routing_domain_id=domain_id,
                    sensor_id=sensor_id,
                    window_start=w_start,
                    window_end=w_end,
                    observed_value=float(count),
                    historical_reference={
                        "static_threshold": threshold,
                        "window_seconds": self.config.window_seconds,
                    },
                    anomaly_score=score,
                    is_anomalous=is_anomalous,
                    reason_code=reason_code,
                    supporting_observation_ids=evidence_ids,
                    total_supporting_observations=total_obs,
                    evidence_count_semantics=count_semantics,
                    data_quality_limitations=final_limitations,
                    config_fingerprint=self._config_fingerprint,
                )
                findings.append(emitted_finding)
            _record_stats(stats, self.DETECTOR_ID, reason_code, is_anomalous)

        state.src_counts.clear()
        state.src_obs_ids.clear()
        state.src_limitations.clear()
        state.last_flushed_window_start = w_start
        state.current_window_start = None
        state.current_window_end = None
        return findings

    def process_event(
        self,
        event: TemporalFlowEvent,
        *,
        anomalous_only: bool = False,
        _stats: Optional[StreamingRunStats] = None,
    ) -> List[AnomalyFinding]:
        part = partition_key(event, per_sensor=self.config.per_sensor_isolation)
        state = self._partitions.get(part)
        if state is None:
            state = _B0FlowRatePartitionState()
            self._partitions[part] = state

        if state.last_availability_time is not None and event.availability_time < state.last_availability_time:
            raise ValueError(
                f"{self.DETECTOR_ID} received out-of-order availability_time "
                f"{event.availability_time} < {state.last_availability_time} in partition {part}"
            )

        w_start, w_end = compute_window_bounds(event.availability_time, self.config.window_seconds)
        if state.last_flushed_window_start is not None and w_start <= state.last_flushed_window_start:
            raise ValueError(
                f"{self.DETECTOR_ID} cannot process event in already-flushed window "
                f"{w_start} <= {state.last_flushed_window_start} in partition {part}"
            )

        emitted: List[AnomalyFinding] = []
        if state.current_window_start is not None and w_start > state.current_window_start:
            emitted = self._flush_partition_window(
                part, state, anomalous_only=anomalous_only, stats=_stats
            )

        state.current_window_start = w_start
        state.current_window_end = w_end
        state.last_availability_time = event.availability_time

        state.src_counts[event.src_scoped_id] = state.src_counts.get(event.src_scoped_id, 0) + 1
        acc = state.src_obs_ids.get(event.src_scoped_id)
        if acc is None:
            acc = _BoundedEvidenceAccumulator(self.config.max_evidence_ids)
            state.src_obs_ids[event.src_scoped_id] = acc
        acc.add(event.observation_id)
        state.src_limitations.setdefault(event.src_scoped_id, set()).update(event.limitations)
        return emitted

    def finalize(
        self,
        *,
        anomalous_only: bool = False,
        _stats: Optional[StreamingRunStats] = None,
    ) -> List[AnomalyFinding]:
        emitted: List[AnomalyFinding] = []
        for part in sorted(self._partitions.keys()):
            emitted.extend(
                self._flush_partition_window(
                    part, self._partitions[part], anomalous_only=anomalous_only, stats=_stats
                )
            )
        return emitted

    flush = finalize


@dataclass
class _B0NodeDegreePartitionState:
    current_window_start: Optional[Decimal] = None
    current_window_end: Optional[Decimal] = None
    last_flushed_window_start: Optional[Decimal] = None
    last_availability_time: Optional[Decimal] = None
    active_neighbors: Dict[Tuple[str, Direction], Set[str]] = field(default_factory=dict)
    active_obs_ids: Dict[Tuple[str, Direction], _BoundedEvidenceAccumulator] = field(default_factory=dict)
    active_limitations: Dict[Tuple[str, Direction], Set[str]] = field(default_factory=dict)


class StaticNodeDegreeBaseline:
    """Universal static node-degree baseline (``B0_STATIC_NODE_DEGREE``) per node per window."""

    DETECTOR_ID = "B0_STATIC_NODE_DEGREE"

    def __init__(self, config: Optional[AnalyticsConfig] = None) -> None:
        self.config = config if config is not None else AnalyticsConfig()
        self._config_fingerprint = self.config.config_fingerprint()
        self._partitions: Dict[Tuple[str, str], _B0NodeDegreePartitionState] = {}

    def _flush_partition_window(
        self,
        part: Tuple[str, str],
        state: _B0NodeDegreePartitionState,
        *,
        anomalous_only: bool = False,
        stats: Optional[StreamingRunStats] = None,
    ) -> List[AnomalyFinding]:
        if state.current_window_start is None or state.current_window_end is None:
            return []

        w_start = state.current_window_start
        w_end = state.current_window_end
        domain_id, sensor_id = part
        threshold = self.config.b0_node_degree_threshold

        findings: List[AnomalyFinding] = []
        sorted_keys = sorted(
            state.active_neighbors.keys(),
            key=lambda item: (item[1].value, item[0]),
        )
        for key in sorted_keys:
            node_scoped_id, direction = key
            degree = len(state.active_neighbors[key])
            is_anomalous = degree >= threshold
            score = float(degree) / float(threshold)
            reason_code = (
                AnomalyReasonCode.STATIC_NODE_DEGREE_EXCEEDED
                if is_anomalous
                else AnomalyReasonCode.STATIC_NODE_DEGREE_WITHIN_THRESHOLD
            )
            emitted_finding: Optional[AnomalyFinding] = None
            if not anomalous_only or is_anomalous:
                acc = state.active_obs_ids.get(key)
                lims = state.active_limitations.get(key, set())
                if acc is not None:
                    evidence_ids, total_obs, final_limitations, count_semantics = acc.finalize(lims)
                else:
                    evidence_ids, total_obs, final_limitations, count_semantics = (
                        (),
                        0,
                        tuple(sorted(lims)),
                        EvidenceCountSemantics.EXACT_UNIQUE,
                    )
                emitted_finding = AnomalyFinding(
                    detector_id=self.DETECTOR_ID,
                    subject_type=f"NODE_{direction.value}_DEGREE",
                    subject_id=node_scoped_id,
                    routing_domain_id=domain_id,
                    sensor_id=sensor_id,
                    window_start=w_start,
                    window_end=w_end,
                    observed_value=float(degree),
                    historical_reference={
                        "direction": direction.value,
                        "static_threshold": threshold,
                        "window_seconds": self.config.window_seconds,
                    },
                    anomaly_score=score,
                    is_anomalous=is_anomalous,
                    reason_code=reason_code,
                    supporting_observation_ids=evidence_ids,
                    total_supporting_observations=total_obs,
                    evidence_count_semantics=count_semantics,
                    data_quality_limitations=final_limitations,
                    config_fingerprint=self._config_fingerprint,
                )
                findings.append(emitted_finding)
            _record_stats(stats, self.DETECTOR_ID, reason_code, is_anomalous)

        state.active_neighbors.clear()
        state.active_obs_ids.clear()
        state.active_limitations.clear()
        state.last_flushed_window_start = w_start
        state.current_window_start = None
        state.current_window_end = None
        return findings

    def process_event(
        self,
        event: TemporalFlowEvent,
        *,
        anomalous_only: bool = False,
        _stats: Optional[StreamingRunStats] = None,
    ) -> List[AnomalyFinding]:
        part = partition_key(event, per_sensor=self.config.per_sensor_isolation)
        state = self._partitions.get(part)
        if state is None:
            state = _B0NodeDegreePartitionState()
            self._partitions[part] = state

        if state.last_availability_time is not None and event.availability_time < state.last_availability_time:
            raise ValueError(
                f"{self.DETECTOR_ID} received out-of-order availability_time "
                f"{event.availability_time} < {state.last_availability_time} in partition {part}"
            )

        w_start, w_end = compute_window_bounds(event.availability_time, self.config.window_seconds)
        if state.last_flushed_window_start is not None and w_start <= state.last_flushed_window_start:
            raise ValueError(
                f"{self.DETECTOR_ID} cannot process event in already-flushed window "
                f"{w_start} <= {state.last_flushed_window_start} in partition {part}"
            )

        emitted: List[AnomalyFinding] = []
        if state.current_window_start is not None and w_start > state.current_window_start:
            emitted = self._flush_partition_window(
                part, state, anomalous_only=anomalous_only, stats=_stats
            )

        state.current_window_start = w_start
        state.current_window_end = w_end
        state.last_availability_time = event.availability_time

        max_ev = self.config.max_evidence_ids
        out_key = (event.src_scoped_id, Direction.OUTBOUND)
        state.active_neighbors.setdefault(out_key, set()).add(event.dst_scoped_id)
        out_acc = state.active_obs_ids.get(out_key)
        if out_acc is None:
            out_acc = _BoundedEvidenceAccumulator(max_ev)
            state.active_obs_ids[out_key] = out_acc
        out_acc.add(event.observation_id)
        state.active_limitations.setdefault(out_key, set()).update(event.limitations)

        in_key = (event.dst_scoped_id, Direction.INBOUND)
        state.active_neighbors.setdefault(in_key, set()).add(event.src_scoped_id)
        in_acc = state.active_obs_ids.get(in_key)
        if in_acc is None:
            in_acc = _BoundedEvidenceAccumulator(max_ev)
            state.active_obs_ids[in_key] = in_acc
        in_acc.add(event.observation_id)
        state.active_limitations.setdefault(in_key, set()).update(event.limitations)
        return emitted

    def finalize(
        self,
        *,
        anomalous_only: bool = False,
        _stats: Optional[StreamingRunStats] = None,
    ) -> List[AnomalyFinding]:
        emitted: List[AnomalyFinding] = []
        for part in sorted(self._partitions.keys()):
            emitted.extend(
                self._flush_partition_window(
                    part, self._partitions[part], anomalous_only=anomalous_only, stats=_stats
                )
            )
        return emitted

    flush = finalize


# ---------------------------------------------------------------------------
# Deterministic Multi-Detector Orchestration Pipeline
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PipelineResult:
    """Deterministic output of one ``AnomalyDetectionPipeline.run`` execution."""

    findings: Tuple[AnomalyFinding, ...]
    findings_by_detector: Dict[str, Tuple[AnomalyFinding, ...]]
    events_processed: int
    config_fingerprint: str


class AnomalyDetectionPipeline:
    """Orchestrates D1, D2, D3 (and optional B0 baselines) in a single deterministic pass."""

    def __init__(
        self,
        config: Optional[AnalyticsConfig] = None,
        *,
        include_baselines: bool = False,
    ) -> None:
        self.config = config if config is not None else AnalyticsConfig()
        self.include_baselines = bool(include_baselines)
        self._config_fingerprint = self.config.config_fingerprint()

    def stream(
        self,
        events: Iterable[TemporalFlowEvent],
        *,
        anomalous_only: bool = True,
        max_events: Optional[int] = None,
        stats: Optional[StreamingRunStats] = None,
    ) -> Iterator[AnomalyFinding]:
        """Stream findings incrementally via a true Python generator without retaining outputs.

        Guarantees:
        - Every detector updates its prequential state identically regardless of ``anomalous_only``.
        - When ``anomalous_only=True`` (default), non-anomalous ``AnomalyFinding`` objects are
          never allocated and only anomalous findings are yielded.
        - Per-detector output sequence is bit-for-bit identical (including ``finding_id``) to
          ``run(events, anomalous_only=anomalous_only).findings_by_detector[det_id]``.
        - ``stats`` (when supplied) is updated incrementally and finalized accurately under
          normal completion (``COMPLETED``), ``max_events`` truncation (``TRUNCATED_MAX_EVENTS``),
          early generator closure (``CLOSED_EARLY``), and exceptions (``ERROR``).
        """
        if not isinstance(anomalous_only, bool):
            raise ValueError(f"anomalous_only must be a bool, got {anomalous_only!r}")
        if max_events is not None:
            if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events <= 0:
                raise ValueError(f"max_events must be a positive integer or None, got {max_events!r}")
        if stats is not None:
            if not isinstance(stats, StreamingRunStats):
                raise ValueError(f"stats must be StreamingRunStats or None, got {type(stats).__name__}")
            if stats.termination_reason != "NOT_STARTED":
                raise ValueError(
                    f"StreamingRunStats instance has already been used (termination_reason={stats.termination_reason!r}); "
                    "pass a fresh StreamingRunStats()"
                )
            # Claim stats eagerly so two unstarted stream() calls cannot share one StreamingRunStats
            stats.config_fingerprint = self._config_fingerprint
            stats.d2_score_mode = self.config.d2_score_mode.value
            stats.d2_address_scope_policy = self.config.d2_address_scope_policy.value
            stats.anomalous_only = anomalous_only
            stats.include_baselines = self.include_baselines
            stats.completed = False
            stats.terminated_early = False
            stats.truncated_by_max_events = False
            stats.termination_reason = "INITIALIZED"
            stats.error_type = None
            stats.error_message = None

        def _mark_emitted(finding: AnomalyFinding) -> AnomalyFinding:
            if stats is not None:
                stats.findings_emitted += 1
                stats.data_quality_limitations.update(finding.data_quality_limitations)
            return finding

        def _generator() -> Iterator[AnomalyFinding]:
            d1 = NewConnectionDetector(self.config)
            d2 = RareConnectionDetector(self.config)
            d3 = NodeDegreeAnomalyDetector(self.config)
            b0_flow: Optional[StaticFlowRateBaseline] = (
                StaticFlowRateBaseline(self.config) if self.include_baselines else None
            )
            b0_deg: Optional[StaticNodeDegreeBaseline] = (
                StaticNodeDegreeBaseline(self.config) if self.include_baselines else None
            )

            if stats is not None:
                stats.termination_reason = "IN_PROGRESS"

            events_processed = 0
            truncated_by_max_events = False
            finished_cleanly = False
            closed_early = False
            caught_error: Optional[BaseException] = None

            try:
                for event in events:
                    if max_events is not None and events_processed >= max_events:
                        truncated_by_max_events = True
                        break

                    events_processed += 1
                    if stats is not None:
                        stats.events_processed = events_processed
                        stats.routing_domains.add(event.routing_domain_id)
                        stats.sensor_ids.add(event.sensor_id)
                        stats.data_quality_limitations.update(event.limitations)

                    f_d1, r_d1, a_d1 = d1.score_and_update_optional(event, anomalous_only=anomalous_only)
                    _record_stats(stats, NewConnectionDetector.DETECTOR_ID, r_d1, a_d1)
                    if f_d1 is not None:
                        yield _mark_emitted(f_d1)

                    f_d2, r_d2, a_d2 = d2.score_and_update_optional(event, anomalous_only=anomalous_only)
                    _record_stats(stats, RareConnectionDetector.DETECTOR_ID, r_d2, a_d2)
                    if f_d2 is not None:
                        yield _mark_emitted(f_d2)

                    for f_d3 in d3.process_event(event, anomalous_only=anomalous_only, _stats=stats):
                        yield _mark_emitted(f_d3)

                    if b0_flow is not None:
                        for f_bf in b0_flow.process_event(event, anomalous_only=anomalous_only, _stats=stats):
                            yield _mark_emitted(f_bf)

                    if b0_deg is not None:
                        for f_bd in b0_deg.process_event(event, anomalous_only=anomalous_only, _stats=stats):
                            yield _mark_emitted(f_bd)

                for f_d3 in d3.finalize(anomalous_only=anomalous_only, _stats=stats):
                    yield _mark_emitted(f_d3)
                if b0_flow is not None:
                    for f_bf in b0_flow.finalize(anomalous_only=anomalous_only, _stats=stats):
                        yield _mark_emitted(f_bf)
                if b0_deg is not None:
                    for f_bd in b0_deg.finalize(anomalous_only=anomalous_only, _stats=stats):
                        yield _mark_emitted(f_bd)

                finished_cleanly = True
            except GeneratorExit:
                closed_early = True
                raise
            except BaseException as exc:
                caught_error = exc
                raise
            finally:
                try:
                    close_fn = getattr(events, "close", None)
                    if callable(close_fn):
                        close_fn()
                except BaseException as close_exc:
                    if caught_error is None:
                        caught_error = close_exc
                    raise
                finally:
                    if stats is not None:
                        if truncated_by_max_events:
                            stats.truncated_by_max_events = True
                            stats.data_quality_limitations.add(
                                DataQualityLimitation.STREAM_TRUNCATED_MAX_EVENTS.value
                            )
                        if caught_error is not None:
                            stats.completed = False
                            stats.terminated_early = True
                            stats.termination_reason = "ERROR"
                            stats.error_type = type(caught_error).__name__
                            stats.error_message = str(caught_error)
                        elif closed_early:
                            stats.completed = False
                            stats.terminated_early = True
                            stats.termination_reason = "CLOSED_EARLY"
                        elif truncated_by_max_events:
                            stats.completed = False
                            stats.terminated_early = True
                            stats.termination_reason = "TRUNCATED_MAX_EVENTS"
                        elif finished_cleanly:
                            stats.completed = True
                            stats.terminated_early = False
                            stats.termination_reason = "COMPLETED"
                        stats.refresh_coverage_flags()

        return _generator()

    def run(
        self,
        events: Iterable[TemporalFlowEvent],
        *,
        anomalous_only: bool = False,
    ) -> PipelineResult:
        """Execute all configured detectors over an ordered ``TemporalFlowEvent`` stream.

        Creates fresh detector state on each invocation so repeated runs over identical
        inputs are strictly idempotent and deterministic. Default ``anomalous_only=False``
        preserves full backward compatibility.
        """
        by_detector: Dict[str, List[AnomalyFinding]] = {
            NewConnectionDetector.DETECTOR_ID: [],
            RareConnectionDetector.DETECTOR_ID: [],
            NodeDegreeAnomalyDetector.DETECTOR_ID: [],
        }
        if self.include_baselines:
            by_detector[StaticFlowRateBaseline.DETECTOR_ID] = []
            by_detector[StaticNodeDegreeBaseline.DETECTOR_ID] = []

        run_stats = StreamingRunStats()
        for finding in self.stream(events, anomalous_only=anomalous_only, stats=run_stats):
            by_detector[finding.detector_id].append(finding)

        all_findings: List[AnomalyFinding] = []
        frozen_by_detector: Dict[str, Tuple[AnomalyFinding, ...]] = {}
        for det_id, det_findings in by_detector.items():
            frozen_tuple = tuple(det_findings)
            frozen_by_detector[det_id] = frozen_tuple
            all_findings.extend(frozen_tuple)

        return PipelineResult(
            findings=tuple(all_findings),
            findings_by_detector=frozen_by_detector,
            events_processed=run_stats.events_processed,
            config_fingerprint=self._config_fingerprint,
        )
