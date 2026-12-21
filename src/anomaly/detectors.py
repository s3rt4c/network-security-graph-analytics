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
import math
from typing import Deque, Dict, Iterable, List, Optional, Set, Tuple

from src.anomaly.models import (
    AnalyticsConfig,
    AnomalyFinding,
    AnomalyReasonCode,
    D2ScoreMode,
    DataQualityLimitation,
    Direction,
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


def _bound_evidence_ids(
    raw_obs_ids: Iterable[str],
    max_evidence_ids: int,
    limitations: Set[str],
) -> Tuple[Tuple[str, ...], int, Tuple[str, ...]]:
    unique_sorted = sorted(set(raw_obs_ids))
    total = len(unique_sorted)
    lim_set = set(limitations)
    if total > max_evidence_ids:
        bounded = tuple(unique_sorted[:max_evidence_ids])
        lim_set.add(DataQualityLimitation.EVIDENCE_TRUNCATED.value)
    else:
        bounded = tuple(unique_sorted)
    return bounded, total, tuple(sorted(lim_set))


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

    def score_and_update(self, event: TemporalFlowEvent) -> AnomalyFinding:
        """Score ``event`` strictly against prior partition history, then update state."""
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
        window_start, window_end = compute_window_bounds(
            event.availability_time, self.config.window_seconds
        )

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

    def score_and_update(self, event: TemporalFlowEvent) -> AnomalyFinding:
        """Score ``event`` strictly against prior partition history, then update state."""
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
        window_start, window_end = compute_window_bounds(
            event.availability_time, self.config.window_seconds
        )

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
    active_obs_ids: Dict[Tuple[str, Direction], List[str]] = field(default_factory=dict)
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

            if len(prior_values) < self.config.d3_min_history_windows:
                reason_code = AnomalyReasonCode.COLD_START_NODE_WINDOW_HISTORY
                anomaly_score = 0.0
                is_anomalous = False
                hist_ref: Dict[str, Any] = {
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

            evidence_ids, total_obs, final_limitations = _bound_evidence_ids(
                state.active_obs_ids.get(key, ()),
                self.config.max_evidence_ids,
                limitations,
            )

            findings.append(
                AnomalyFinding(
                    detector_id=self.DETECTOR_ID,
                    subject_type=f"NODE_{direction.value}_DEGREE",
                    subject_id=node_scoped_id,
                    routing_domain_id=domain_id,
                    sensor_id=sensor_id,
                    window_start=w_start,
                    window_end=w_end,
                    observed_value=float(observed_degree),
                    historical_reference=hist_ref,
                    anomaly_score=anomaly_score,
                    is_anomalous=is_anomalous,
                    reason_code=reason_code,
                    supporting_observation_ids=evidence_ids,
                    total_supporting_observations=total_obs,
                    data_quality_limitations=final_limitations,
                    config_fingerprint=self._config_fingerprint,
                )
            )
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

    def process_event(self, event: TemporalFlowEvent) -> List[AnomalyFinding]:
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
                emitted = self._flush_partition_window(part, state)

        state.current_window_start = w_start
        state.current_window_end = w_end
        state.last_availability_time = event.availability_time

        out_key = (event.src_scoped_id, Direction.OUTBOUND)
        state.active_neighbors.setdefault(out_key, set()).add(event.dst_scoped_id)
        state.active_obs_ids.setdefault(out_key, []).append(event.observation_id)
        state.active_limitations.setdefault(out_key, set()).update(event.limitations)

        in_key = (event.dst_scoped_id, Direction.INBOUND)
        state.active_neighbors.setdefault(in_key, set()).add(event.src_scoped_id)
        state.active_obs_ids.setdefault(in_key, []).append(event.observation_id)
        state.active_limitations.setdefault(in_key, set()).update(event.limitations)

        return emitted

    def finalize(self) -> List[AnomalyFinding]:
        """Flush and score all remaining open tumbling windows across all partitions."""
        emitted: List[AnomalyFinding] = []
        for part in sorted(self._partitions.keys()):
            emitted.extend(self._flush_partition_window(part, self._partitions[part]))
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
    src_obs_ids: Dict[str, List[str]] = field(default_factory=dict)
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
            evidence_ids, total_obs, final_limitations = _bound_evidence_ids(
                state.src_obs_ids.get(src_scoped_id, ()),
                self.config.max_evidence_ids,
                state.src_limitations.get(src_scoped_id, set()),
            )
            findings.append(
                AnomalyFinding(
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
                    data_quality_limitations=final_limitations,
                    config_fingerprint=self._config_fingerprint,
                )
            )

        state.src_counts.clear()
        state.src_obs_ids.clear()
        state.src_limitations.clear()
        state.last_flushed_window_start = w_start
        state.current_window_start = None
        state.current_window_end = None
        return findings

    def process_event(self, event: TemporalFlowEvent) -> List[AnomalyFinding]:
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
            emitted = self._flush_partition_window(part, state)

        state.current_window_start = w_start
        state.current_window_end = w_end
        state.last_availability_time = event.availability_time

        state.src_counts[event.src_scoped_id] = state.src_counts.get(event.src_scoped_id, 0) + 1
        state.src_obs_ids.setdefault(event.src_scoped_id, []).append(event.observation_id)
        state.src_limitations.setdefault(event.src_scoped_id, set()).update(event.limitations)
        return emitted

    def finalize(self) -> List[AnomalyFinding]:
        emitted: List[AnomalyFinding] = []
        for part in sorted(self._partitions.keys()):
            emitted.extend(self._flush_partition_window(part, self._partitions[part]))
        return emitted

    flush = finalize


@dataclass
class _B0NodeDegreePartitionState:
    current_window_start: Optional[Decimal] = None
    current_window_end: Optional[Decimal] = None
    last_flushed_window_start: Optional[Decimal] = None
    last_availability_time: Optional[Decimal] = None
    active_neighbors: Dict[Tuple[str, Direction], Set[str]] = field(default_factory=dict)
    active_obs_ids: Dict[Tuple[str, Direction], List[str]] = field(default_factory=dict)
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
            evidence_ids, total_obs, final_limitations = _bound_evidence_ids(
                state.active_obs_ids.get(key, ()),
                self.config.max_evidence_ids,
                state.active_limitations.get(key, set()),
            )
            findings.append(
                AnomalyFinding(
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
                    data_quality_limitations=final_limitations,
                    config_fingerprint=self._config_fingerprint,
                )
            )

        state.active_neighbors.clear()
        state.active_obs_ids.clear()
        state.active_limitations.clear()
        state.last_flushed_window_start = w_start
        state.current_window_start = None
        state.current_window_end = None
        return findings

    def process_event(self, event: TemporalFlowEvent) -> List[AnomalyFinding]:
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
            emitted = self._flush_partition_window(part, state)

        state.current_window_start = w_start
        state.current_window_end = w_end
        state.last_availability_time = event.availability_time

        out_key = (event.src_scoped_id, Direction.OUTBOUND)
        state.active_neighbors.setdefault(out_key, set()).add(event.dst_scoped_id)
        state.active_obs_ids.setdefault(out_key, []).append(event.observation_id)
        state.active_limitations.setdefault(out_key, set()).update(event.limitations)

        in_key = (event.dst_scoped_id, Direction.INBOUND)
        state.active_neighbors.setdefault(in_key, set()).add(event.src_scoped_id)
        state.active_obs_ids.setdefault(in_key, []).append(event.observation_id)
        state.active_limitations.setdefault(in_key, set()).update(event.limitations)
        return emitted

    def finalize(self) -> List[AnomalyFinding]:
        emitted: List[AnomalyFinding] = []
        for part in sorted(self._partitions.keys()):
            emitted.extend(self._flush_partition_window(part, self._partitions[part]))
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

    def run(self, events: Iterable[TemporalFlowEvent]) -> PipelineResult:
        """Execute all configured detectors over an ordered ``TemporalFlowEvent`` stream.

        Creates fresh detector state on each invocation so repeated runs over identical
        inputs are strictly idempotent and deterministic.
        """
        d1 = NewConnectionDetector(self.config)
        d2 = RareConnectionDetector(self.config)
        d3 = NodeDegreeAnomalyDetector(self.config)

        by_detector: Dict[str, List[AnomalyFinding]] = {
            NewConnectionDetector.DETECTOR_ID: [],
            RareConnectionDetector.DETECTOR_ID: [],
            NodeDegreeAnomalyDetector.DETECTOR_ID: [],
        }

        b0_flow: Optional[StaticFlowRateBaseline] = None
        b0_deg: Optional[StaticNodeDegreeBaseline] = None
        if self.include_baselines:
            b0_flow = StaticFlowRateBaseline(self.config)
            b0_deg = StaticNodeDegreeBaseline(self.config)
            by_detector[StaticFlowRateBaseline.DETECTOR_ID] = []
            by_detector[StaticNodeDegreeBaseline.DETECTOR_ID] = []

        events_processed = 0
        for event in events:
            events_processed += 1
            by_detector[NewConnectionDetector.DETECTOR_ID].append(d1.score_and_update(event))
            by_detector[RareConnectionDetector.DETECTOR_ID].append(d2.score_and_update(event))
            by_detector[NodeDegreeAnomalyDetector.DETECTOR_ID].extend(d3.process_event(event))
            if b0_flow is not None:
                by_detector[StaticFlowRateBaseline.DETECTOR_ID].extend(b0_flow.process_event(event))
            if b0_deg is not None:
                by_detector[StaticNodeDegreeBaseline.DETECTOR_ID].extend(b0_deg.process_event(event))

        by_detector[NodeDegreeAnomalyDetector.DETECTOR_ID].extend(d3.finalize())
        if b0_flow is not None:
            by_detector[StaticFlowRateBaseline.DETECTOR_ID].extend(b0_flow.finalize())
        if b0_deg is not None:
            by_detector[StaticNodeDegreeBaseline.DETECTOR_ID].extend(b0_deg.finalize())

        all_findings: List[AnomalyFinding] = []
        frozen_by_detector: Dict[str, Tuple[AnomalyFinding, ...]] = {}
        for det_id, det_findings in by_detector.items():
            frozen_tuple = tuple(det_findings)
            frozen_by_detector[det_id] = frozen_tuple
            all_findings.extend(frozen_tuple)

        return PipelineResult(
            findings=tuple(all_findings),
            findings_by_detector=frozen_by_detector,
            events_processed=events_processed,
            config_fingerprint=self._config_fingerprint,
        )
