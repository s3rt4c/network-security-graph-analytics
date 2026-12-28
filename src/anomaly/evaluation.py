"""
Stage 4 offline evaluation harness, causal per-flow static baseline, and synthetic fixtures.

Implements:
- ``CaptureEvalProtocol`` and ``EvaluationUnit`` enums (Python 3.10+ ``(str, Enum)``)
- ``StaticPerFlowBurstBaseline`` (``B0_STATIC_FLOW_BURST``): causal, zero-lookahead per-flow
  baseline sharing the exact ``FLOW_EDGE`` evaluation unit with D1 and D2
- ``plan_chronological_split``: window-boundary-aligned chronological splitting without
  cross-capture concatenation
- ``select_threshold_on_validation``: strict validation-only O(N log N) exact threshold sweep
  with zero access to test labels or test findings
- ``compute_average_precision``: exact tie-aware step-function Average Precision (pure Python)
- Post-hoc lossless node-window & source-window ground-truth aggregation from ALL events
  (never from truncated ``supporting_observation_ids[:max_evidence_ids]``)
- ``evaluate_capture``: full end-to-end single-capture evaluation measuring exact metrics,
  throughput (events/sec), and peak memory via ``tracemalloc``
- ``build_deterministic_pilot_fixtures``: deterministic baseline/validation/test synthetic suite
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum
import hashlib
import json
import math
import re
import struct
import time
import tracemalloc
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from src.anomaly.dataset import GroundTruthRecord
from src.anomaly.detectors import (
    NewConnectionDetector,
    NodeDegreeAnomalyDetector,
    RareConnectionDetector,
    StaticFlowRateBaseline,
    StaticNodeDegreeBaseline,
)
from src.anomaly.models import (
    AnalyticsConfig,
    AnomalyFinding,
    AnomalyReasonCode,
    Direction,
    IngestionQualityReport,
    TemporalFlowEvent,
    TimestampAvailabilityPolicy,
)
from src.anomaly.replay_adapter import OfflineReplayAdapter
from src.anomaly.temporal import (
    build_edge_subject_id,
    compute_window_bounds,
    partition_key,
)
from src.ingestion.v2_models import ZeekConnectionObservation, format_canonical_decimal
from src.ingestion.zeek_conn_parser import iter_zeek_conn_lines


class CaptureEvalProtocol(str, Enum):
    """Evaluation protocol matched to each capture's actual label & temporal structure."""

    CHRONOLOGICAL_SPLIT = "CHRONOLOGICAL_SPLIT"
    ACTIVE_PHASE_PLUS_BENIGN_TAIL = "ACTIVE_PHASE_PLUS_BENIGN_TAIL"
    BENIGN_ONLY_FPR = "BENIGN_ONLY_FPR"
    SINGLE_CLASS_STRESS_PROBE = "SINGLE_CLASS_STRESS_PROBE"


class EvaluationUnit(str, Enum):
    """Evaluation granularity — detectors are NEVER compared across mismatched units."""

    FLOW_EDGE = "FLOW_EDGE"
    NODE_WINDOW = "NODE_WINDOW"
    SOURCE_WINDOW = "SOURCE_WINDOW"


DETECTOR_EVALUATION_UNITS: Mapping[str, EvaluationUnit] = MappingProxyType(
    {
        NewConnectionDetector.DETECTOR_ID: EvaluationUnit.FLOW_EDGE,
        RareConnectionDetector.DETECTOR_ID: EvaluationUnit.FLOW_EDGE,
        "B0_STATIC_FLOW_BURST": EvaluationUnit.FLOW_EDGE,
        NodeDegreeAnomalyDetector.DETECTOR_ID: EvaluationUnit.NODE_WINDOW,
        StaticNodeDegreeBaseline.DETECTOR_ID: EvaluationUnit.NODE_WINDOW,
        StaticFlowRateBaseline.DETECTOR_ID: EvaluationUnit.SOURCE_WINDOW,
    }
)

_COLD_START_REASONS = frozenset(
    {
        AnomalyReasonCode.COLD_START_GLOBAL_HISTORY.value,
        AnomalyReasonCode.COLD_START_SOURCE_HISTORY.value,
        AnomalyReasonCode.COLD_START_NODE_WINDOW_HISTORY.value,
        AnomalyReasonCode.INSUFFICIENT_SOURCE_SUPPORT.value,
        AnomalyReasonCode.INSUFFICIENT_DISTINCT_DESTINATIONS.value,
    }
)


# ---------------------------------------------------------------------------
# Causal Per-Flow Static Burst Baseline (1:1 comparable FLOW_EDGE unit)
# ---------------------------------------------------------------------------

@dataclass
class _B0FlowBurstPartitionState:
    current_window_start: Optional[Decimal] = None
    last_availability_time: Optional[Decimal] = None
    src_counts: Dict[str, int] = field(default_factory=dict)


class StaticPerFlowBurstBaseline:
    """Causal, strictly zero-lookahead per-flow static threshold baseline (``B0_STATIC_FLOW_BURST``).

    Counts each source's flows in the current tumbling ``[w_start, w_end)`` window up to and
    including the current flow, normalized by ``config.b0_flow_rate_threshold``. Emits one
    ``AnomalyFinding`` per flow so it shares the exact ``FLOW_EDGE`` unit with D1 and D2.
    """

    DETECTOR_ID = "B0_STATIC_FLOW_BURST"

    def __init__(self, config: Optional[AnalyticsConfig] = None) -> None:
        self.config = config if config is not None else AnalyticsConfig()
        self._config_fingerprint = self.config.config_fingerprint()
        self._partitions: Dict[Tuple[str, str], _B0FlowBurstPartitionState] = {}

    def score_and_update(self, event: TemporalFlowEvent) -> AnomalyFinding:
        """Score ``event`` causally using only flows up to and including ``event`` in this window."""
        part = partition_key(event, per_sensor=self.config.per_sensor_isolation)
        state = self._partitions.get(part)
        if state is None:
            state = _B0FlowBurstPartitionState()
            self._partitions[part] = state

        if state.last_availability_time is not None and event.availability_time < state.last_availability_time:
            raise ValueError(
                f"{self.DETECTOR_ID} received out-of-order availability_time "
                f"{event.availability_time} < {state.last_availability_time} in partition {part}"
            )

        w_start, w_end = compute_window_bounds(event.availability_time, self.config.window_seconds)
        if state.current_window_start is not None:
            if w_start < state.current_window_start:
                raise ValueError(
                    f"{self.DETECTOR_ID} received out-of-order window {w_start} < {state.current_window_start}"
                )
            if w_start > state.current_window_start:
                state.src_counts.clear()

        state.current_window_start = w_start
        state.last_availability_time = event.availability_time

        count = state.src_counts.get(event.src_scoped_id, 0) + 1
        state.src_counts[event.src_scoped_id] = count

        threshold = self.config.b0_flow_rate_threshold
        anomaly_score = float(count) / float(threshold)
        is_anomalous = count >= threshold
        reason_code = (
            AnomalyReasonCode.STATIC_FLOW_RATE_EXCEEDED
            if is_anomalous
            else AnomalyReasonCode.STATIC_FLOW_RATE_WITHIN_THRESHOLD
        )
        edge_id = build_edge_subject_id(event, mode=self.config.edge_identity_mode)

        return AnomalyFinding(
            detector_id=self.DETECTOR_ID,
            subject_type="DIRECTED_EDGE",
            subject_id=edge_id,
            routing_domain_id=event.routing_domain_id,
            sensor_id=event.sensor_id,
            window_start=w_start,
            window_end=w_end,
            observed_value=float(count),
            historical_reference={
                "source_scoped_id": event.src_scoped_id,
                "causal_window_flow_count": count,
                "static_threshold": threshold,
                "window_seconds": self.config.window_seconds,
            },
            anomaly_score=anomaly_score,
            is_anomalous=is_anomalous,
            reason_code=reason_code,
            supporting_observation_ids=(event.observation_id,),
            total_supporting_observations=1,
            data_quality_limitations=tuple(sorted(set(event.limitations))),
            config_fingerprint=self._config_fingerprint,
        )


# ---------------------------------------------------------------------------
# Pure-Python Exact Metrics & Tie-Aware Average Precision
# ---------------------------------------------------------------------------

def compute_average_precision(
    scored_labels: Sequence[Tuple[float, bool]],
) -> Optional[float]:
    """Compute exact tie-aware step-function Average Precision (PR-AUC).

    Items sharing an identical score are aggregated into a single threshold step
    so tied scores never produce order-dependent optimistic inflation.

    Returns ``None`` when there are 0 positives or 0 negatives (single-class split).
    """
    if not scored_labels:
        return None
    total_pos = sum(1 for _, is_pos in scored_labels if is_pos)
    total_neg = len(scored_labels) - total_pos
    if total_pos == 0 or total_neg == 0:
        return None

    # Group by exact score descending
    grouped: Dict[float, List[int]] = {}
    for score, is_pos in scored_labels:
        bucket = grouped.get(score)
        if bucket is None:
            bucket = [0, 0]  # [tp_count, total_count]
            grouped[score] = bucket
        bucket[1] += 1
        if is_pos:
            bucket[0] += 1

    ap = 0.0
    cum_tp = 0
    cum_total = 0
    for score in sorted(grouped.keys(), reverse=True):
        tp_g, n_g = grouped[score]
        cum_tp += tp_g
        cum_total += n_g
        if tp_g > 0:
            precision_at_k = cum_tp / float(cum_total)
            recall_delta = tp_g / float(total_pos)
            ap += recall_delta * precision_at_k

    return ap


def _validate_finite_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite float, got {value!r}")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be a finite float, got {value!r}")
    return fval


def _positive_fallback_threshold(default_threshold: float) -> float:
    """Ensure fallback thresholds remain strictly positive so score==0.0 never triggers an alert storm."""
    return default_threshold if default_threshold > 0.0 else math.nextafter(0.0, math.inf)


def _validate_optional_fpr_budget(value: Optional[float], name: str) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite float in [0.0, 1.0] or None, got {value!r}")
    fval = float(value)
    if not math.isfinite(fval) or not (0.0 <= fval <= 1.0):
        raise ValueError(f"{name} must be a finite float in [0.0, 1.0] or None, got {value!r}")
    return fval


def _select_tie_safe_benign_quantile_threshold(
    neg_scores: Sequence[float],
    *,
    default_threshold: float,
    max_fpr: float,
) -> Tuple[float, int, float]:
    """Select the tightest strictly positive threshold satisfying ``fp / len(neg_scores) <= max_fpr``.

    Handles tied negative scores exactly by sweeping descending unique score groups:
    if including a tie group would violate ``max_fpr``, the threshold is placed strictly
    above that tie group (using ``math.nextafter(v, math.inf)`` when no higher valid
    group or ``default_threshold`` sits above it). Guarantees exact in-sample
    ``fp / total_neg <= max_fpr`` (never a test/production FPR guarantee).
    """
    def_t = _validate_finite_float(default_threshold, "default_threshold")
    validated_budget = _validate_optional_fpr_budget(max_fpr, "max_fpr")
    if validated_budget is None:
        raise ValueError("max_fpr must be a finite float in [0.0, 1.0], got None")

    total_neg = len(neg_scores)
    if total_neg == 0:
        sel = def_t if def_t > 0.0 else math.nextafter(0.0, math.inf)
        return sel, 0, 0.0

    neg_counts: Dict[float, int] = {}
    parsed_scores: List[float] = []
    for score in neg_scores:
        fscore = _validate_finite_float(score, "neg_scores element")
        parsed_scores.append(fscore)
        neg_counts[fscore] = neg_counts.get(fscore, 0) + 1

    sorted_neg = sorted(neg_counts.keys(), reverse=True)
    if sorted_neg[0] <= 0.0:
        sel = def_t if def_t > 0.0 else math.nextafter(0.0, math.inf)
        actual_fp = sum(1 for s in parsed_scores if s >= sel)
        return sel, actual_fp, actual_fp / float(total_neg)

    cum_fp = 0
    last_valid_thresh: Optional[float] = None
    violating_score: Optional[float] = None

    for score in sorted_neg:
        count_g = neg_counts[score]
        if score <= 0.0:
            violating_score = score
            break
        if (cum_fp + count_g) / float(total_neg) <= validated_budget:
            cum_fp += count_g
            last_valid_thresh = score
        else:
            violating_score = score
            break

    if last_valid_thresh is None:
        # Even the highest negative score tie group alone exceeds max_fpr -> must exceed sorted_neg[0]
        top_neg = sorted_neg[0]
        strict_above = math.nextafter(top_neg, math.inf)
        sel = def_t if def_t > top_neg else strict_above
        actual_fp = sum(1 for s in parsed_scores if s >= sel)
        return sel, actual_fp, actual_fp / float(total_neg)

    # Prefer default_threshold if it yields the exact same budget-safe FP count without crossing violating_score
    low_bound = violating_score if violating_score is not None else 0.0
    if low_bound < def_t <= last_valid_thresh:
        sel = def_t
    else:
        sel = last_valid_thresh
    actual_fp = sum(1 for s in parsed_scores if s >= sel)
    return sel, actual_fp, actual_fp / float(total_neg)


def select_threshold_on_validation(
    validation_items: Sequence[Tuple[float, bool]],
    *,
    default_threshold: float,
    max_validation_fpr: Optional[float] = 0.01,
) -> Tuple[float, str, Dict[str, Any]]:
    """Select an anomaly score threshold strictly on validation items (O(N log N) exact sweep).

    NEVER inspects test findings or test labels.
    When ``max_validation_fpr`` is provided (default ``0.01``), restricts candidate thresholds
    to those satisfying ``validation_fpr <= max_validation_fpr`` before maximizing validation F1
    with deterministic tie-breaking:
    higher F1 -> higher precision -> lower FPR -> closest to ``default_threshold`` -> higher threshold.

    NOTE: ``validation_fpr <= max_validation_fpr`` is an in-sample validation calibration constraint
    ONLY and is NEVER a guarantee of test or production FPR under distribution shift.

    Falls back to ``default_threshold`` when validation lacks both classes, or to a tie-safe
    benign quantile threshold (``FALLBACK_FPR_BUDGET_QUANTILE``) when no positive-TP candidate
    satisfies ``max_validation_fpr`` (or ``default_threshold`` itself violates ``max_validation_fpr``).
    """
    def_t = _validate_finite_float(default_threshold, "default_threshold")
    safe_def_t = _positive_fallback_threshold(def_t)
    budget = _validate_optional_fpr_budget(max_validation_fpr, "max_validation_fpr")
    parsed_items: List[Tuple[float, bool]] = [
        (_validate_finite_float(score, "validation score"), bool(is_pos))
        for score, is_pos in validation_items
    ]
    total_pos = sum(1 for _, is_pos in parsed_items if is_pos)
    total_neg = len(parsed_items) - total_pos

    if total_pos == 0 or total_neg == 0:
        return (
            safe_def_t,
            "FALLBACK_DEFAULT_SINGLE_OR_EMPTY_VALIDATION",
            {
                "validation_positives": total_pos,
                "validation_negatives": total_neg,
                "default_threshold": def_t,
                "selected_threshold": safe_def_t,
                "max_validation_fpr": budget,
                "fpr_budget_applied": budget is not None,
                "fpr_budget_satisfied": None,
                "validation_fpr_is_in_sample_only": True,
                "validation_f1": None,
                "validation_precision": None,
                "validation_recall": None,
                "validation_fpr": None,
            },
        )

    # Group by exact score descending
    grouped: Dict[float, List[int]] = {}
    for score, is_pos in parsed_items:
        bucket = grouped.get(score)
        if bucket is None:
            bucket = [0, 0]  # [tp_g, fp_g]
            grouped[score] = bucket
        if is_pos:
            bucket[0] += 1
        else:
            bucket[1] += 1

    sorted_scores = sorted(grouped.keys(), reverse=True)

    # Evaluate every strictly positive unique score threshold in one descending pass.
    # Zero/negative thresholds are excluded because score == 0.0 represents normal/cold-start
    # non-anomalous behavior and must never trigger an all-positive alert storm.
    candidates: List[Tuple[float, int, int]] = []
    cum_tp = 0
    cum_fp = 0
    for score in sorted_scores:
        tp_g, fp_g = grouped[score]
        cum_tp += tp_g
        cum_fp += fp_g
        if score > 0.0:
            candidates.append((score, cum_tp, cum_fp))

    # Also ensure default_threshold itself is evaluated explicitly when positive
    def_tp = sum(1 for s, p in parsed_items if p and s >= def_t)
    def_fp = sum(1 for s, p in parsed_items if (not p) and s >= def_t)
    if def_t > 0.0 and def_t not in grouped:
        candidates.append((def_t, def_tp, def_fp))

    best_key: Optional[Tuple[float, float, float, float, float]] = None
    best_tuple: Optional[Tuple[float, float, float, float, float, int]] = None

    for thresh, tp, fp in candidates:
        if tp == 0:
            continue
        fpr = fp / float(total_neg)
        if budget is not None and fpr > budget:
            continue
        prec = tp / float(tp + fp)
        rec = tp / float(total_pos)
        f1 = (2.0 * prec * rec) / (prec + rec)
        rank_key = (
            round(f1, 12),
            round(prec, 12),
            -round(fpr, 12),
            -round(abs(thresh - def_t), 12),
            thresh,
        )
        if best_key is None or rank_key > best_key:
            best_key = rank_key
            best_tuple = (thresh, f1, prec, rec, fpr, tp)

    if best_tuple is None:
        def_fpr = def_fp / float(total_neg)
        if budget is not None and (def_fpr > budget or def_t <= 0.0):
            neg_scores = [s for s, p in parsed_items if not p]
            q_thresh, q_fp, q_fpr = _select_tie_safe_benign_quantile_threshold(
                neg_scores,
                default_threshold=def_t,
                max_fpr=budget,
            )
            q_tp = sum(1 for s, p in parsed_items if p and s >= q_thresh)
            q_prec = (q_tp / float(q_tp + q_fp)) if (q_tp + q_fp) > 0 else 0.0
            q_rec = q_tp / float(total_pos)
            q_f1 = (2.0 * q_prec * q_rec / (q_prec + q_rec)) if (q_prec + q_rec) > 0.0 else 0.0
            return (
                float(q_thresh),
                "FALLBACK_FPR_BUDGET_QUANTILE",
                {
                    "validation_positives": total_pos,
                    "validation_negatives": total_neg,
                    "default_threshold": def_t,
                    "selected_threshold": float(q_thresh),
                    "max_validation_fpr": budget,
                    "fpr_budget_applied": True,
                    "fpr_budget_satisfied": q_fpr <= budget,
                    "validation_fpr_is_in_sample_only": True,
                    "validation_f1": q_f1,
                    "validation_precision": q_prec,
                    "validation_recall": q_rec,
                    "validation_fpr": q_fpr,
                },
            )
        safe_tp = sum(1 for s, p in parsed_items if p and s >= safe_def_t)
        safe_fp = sum(1 for s, p in parsed_items if (not p) and s >= safe_def_t)
        safe_fpr = safe_fp / float(total_neg)
        safe_prec = (safe_tp / float(safe_tp + safe_fp)) if (safe_tp + safe_fp) > 0 else 0.0
        safe_rec = safe_tp / float(total_pos)
        safe_f1 = (2.0 * safe_prec * safe_rec / (safe_prec + safe_rec)) if (safe_prec + safe_rec) > 0.0 else 0.0
        return (
            safe_def_t,
            "FALLBACK_DEFAULT_ZERO_TP_ON_VALIDATION",
            {
                "validation_positives": total_pos,
                "validation_negatives": total_neg,
                "default_threshold": def_t,
                "selected_threshold": safe_def_t,
                "max_validation_fpr": budget,
                "fpr_budget_applied": budget is not None,
                "fpr_budget_satisfied": (safe_fpr <= budget) if budget is not None else None,
                "validation_fpr_is_in_sample_only": True,
                "validation_f1": safe_f1,
                "validation_precision": safe_prec,
                "validation_recall": safe_rec,
                "validation_fpr": safe_fpr,
            },
        )

    sel_thresh, best_f1, best_prec, best_rec, best_fpr, _ = best_tuple
    return (
        float(sel_thresh),
        "SELECTED_ON_VALIDATION",
        {
            "validation_positives": total_pos,
            "validation_negatives": total_neg,
            "default_threshold": float(default_threshold),
            "selected_threshold": float(sel_thresh),
            "max_validation_fpr": budget,
            "fpr_budget_applied": budget is not None,
            "fpr_budget_satisfied": (best_fpr <= budget) if budget is not None else None,
            "validation_fpr_is_in_sample_only": True,
            "validation_f1": best_f1,
            "validation_precision": best_prec,
            "validation_recall": best_rec,
            "validation_fpr": best_fpr,
        },
    )


def select_threshold_on_benign_calibration(
    benign_scores: Sequence[float],
    *,
    default_threshold: float,
    max_calibration_fpr: float = 0.01,
    min_calibration_samples: int = 20,
) -> Tuple[float, str, Dict[str, Any]]:
    """Select a tie-safe threshold strictly from a chronological benign calibration split.

    NEVER inspects test findings. Enforces a minimum calibration sample size so tiny
    calibration slices fail safe to ``default_threshold`` instead of overfitting.
    ``calibration_fpr <= max_calibration_fpr`` is an in-sample calibration property only
    and does NOT guarantee test or production FPR.
    """
    def_t = _validate_finite_float(default_threshold, "default_threshold")
    safe_def_t = _positive_fallback_threshold(def_t)
    budget = _validate_optional_fpr_budget(max_calibration_fpr, "max_calibration_fpr")
    if budget is None:
        raise ValueError("max_calibration_fpr must be a finite float in [0.0, 1.0], got None")
    if isinstance(min_calibration_samples, bool) or not isinstance(min_calibration_samples, int) or min_calibration_samples < 1:
        raise ValueError(f"min_calibration_samples must be an int >= 1, got {min_calibration_samples!r}")

    parsed_scores = [_validate_finite_float(s, "benign_scores element") for s in benign_scores]
    n_samples = len(parsed_scores)
    if n_samples < min_calibration_samples:
        safe_fp = sum(1 for s in parsed_scores if s >= safe_def_t)
        safe_fpr = (safe_fp / float(n_samples)) if n_samples > 0 else None
        return (
            safe_def_t,
            "FALLBACK_DEFAULT_INSUFFICIENT_CALIBRATION_SAMPLES",
            {
                "calibration_samples": n_samples,
                "min_calibration_samples": min_calibration_samples,
                "default_threshold": def_t,
                "selected_threshold": safe_def_t,
                "max_calibration_fpr": budget,
                "fpr_budget_applied": True,
                "fpr_budget_satisfied": (safe_fpr <= budget) if safe_fpr is not None else None,
                "validation_fpr_is_in_sample_only": True,
                "calibration_fp": safe_fp,
                "calibration_fpr": safe_fpr,
            },
        )

    def_fp = sum(1 for s in parsed_scores if s >= def_t)
    def_fpr = def_fp / float(n_samples)
    # Without malicious calibration examples, NEVER lower the threshold below default_threshold:
    # if default_threshold already meets the calibration FPR budget, retain it verbatim.
    if def_t > 0.0 and def_fpr <= budget:
        return (
            def_t,
            "KEPT_DEFAULT_WITHIN_CALIBRATION_FPR_BUDGET",
            {
                "calibration_samples": n_samples,
                "min_calibration_samples": min_calibration_samples,
                "default_threshold": def_t,
                "selected_threshold": def_t,
                "max_calibration_fpr": budget,
                "fpr_budget_applied": True,
                "fpr_budget_satisfied": True,
                "validation_fpr_is_in_sample_only": True,
                "calibration_fp": def_fp,
                "calibration_fpr": def_fpr,
            },
        )

    sel_thresh, cal_fp, cal_fpr = _select_tie_safe_benign_quantile_threshold(
        parsed_scores,
        default_threshold=def_t,
        max_fpr=budget,
    )
    return (
        float(sel_thresh),
        "SELECTED_ON_BENIGN_CALIBRATION_QUANTILE",
        {
            "calibration_samples": n_samples,
            "min_calibration_samples": min_calibration_samples,
            "default_threshold": def_t,
            "selected_threshold": float(sel_thresh),
            "max_calibration_fpr": budget,
            "fpr_budget_applied": True,
            "fpr_budget_satisfied": cal_fpr <= budget,
            "validation_fpr_is_in_sample_only": True,
            "calibration_fp": cal_fp,
            "calibration_fpr": cal_fpr,
        },
    )


# ---------------------------------------------------------------------------
# Chronological Split Planning (Window-Boundary Aligned, Zero Leakage)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SplitPlan:
    """Window-aligned chronological split boundaries and class distribution audit."""

    capture_id: str
    protocol: CaptureEvalProtocol
    window_seconds: int
    first_window_start: Optional[Decimal]
    last_window_end: Optional[Decimal]
    val_start: Optional[Decimal]
    test_start: Optional[Decimal]
    tail_start: Optional[Decimal]
    split_event_counts: Dict[str, Dict[str, int]]
    limitations: Tuple[str, ...]

    def assign_event_split(self, event: TemporalFlowEvent) -> str:
        """Assign an event cleanly to ``baseline``, ``validation``, ``test``, or ``benign_tail``."""
        if self.protocol == CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE:
            return "test"
        ts = event.availability_time
        if self.tail_start is not None and ts >= self.tail_start:
            return "benign_tail"
        if self.test_start is not None and ts >= self.test_start:
            return "test"
        if self.val_start is not None and ts >= self.val_start:
            return "validation"
        return "baseline"

    def assign_window_split(self, window_start: Decimal, window_end: Decimal) -> str:
        """Assign a tumbling window ``[window_start, window_end)`` unambiguously to one split."""
        if self.protocol == CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE:
            return "test"
        if self.tail_start is not None and window_start >= self.tail_start:
            return "benign_tail"
        if self.test_start is not None and window_start >= self.test_start:
            return "test"
        if self.val_start is not None and window_start >= self.val_start:
            return "validation"
        return "baseline"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "capture_id": self.capture_id,
            "protocol": self.protocol.value,
            "window_seconds": self.window_seconds,
            "first_window_start": format_canonical_decimal(self.first_window_start) if self.first_window_start is not None else None,
            "last_window_end": format_canonical_decimal(self.last_window_end) if self.last_window_end is not None else None,
            "val_start": format_canonical_decimal(self.val_start) if self.val_start is not None else None,
            "test_start": format_canonical_decimal(self.test_start) if self.test_start is not None else None,
            "tail_start": format_canonical_decimal(self.tail_start) if self.tail_start is not None else None,
            "split_event_counts": self.split_event_counts,
            "limitations": list(self.limitations),
        }


def plan_chronological_split(
    events: Sequence[TemporalFlowEvent],
    ground_truth: Mapping[str, GroundTruthRecord],
    *,
    capture_id: str,
    protocol: CaptureEvalProtocol,
    window_seconds: int = 300,
    baseline_frac: float = 0.4,
    validation_frac: float = 0.2,
    active_end_epoch: Optional[Decimal] = None,
    benign_calibration_frac: float = 0.0,
) -> SplitPlan:
    """Plan window-aligned chronological split boundaries for one independent capture."""
    if not (0.0 < baseline_frac < 1.0):
        raise ValueError(f"baseline_frac must be in (0, 1), got {baseline_frac}")
    if not (0.0 <= validation_frac < 1.0) or (baseline_frac + validation_frac) >= 1.0:
        raise ValueError(
            f"baseline_frac ({baseline_frac}) + validation_frac ({validation_frac}) must be < 1.0"
        )
    if not (0.0 <= benign_calibration_frac < 1.0) or (baseline_frac + benign_calibration_frac) >= 1.0:
        raise ValueError(
            f"baseline_frac ({baseline_frac}) + benign_calibration_frac ({benign_calibration_frac}) must be < 1.0"
        )

    if not events:
        return SplitPlan(
            capture_id=capture_id,
            protocol=protocol,
            window_seconds=window_seconds,
            first_window_start=None,
            last_window_end=None,
            val_start=None,
            test_start=None,
            tail_start=None,
            split_event_counts={},
            limitations=("EMPTY_EVENT_STREAM",),
        )

    first_w_start, _ = compute_window_bounds(events[0].availability_time, window_seconds)
    _, last_w_end = compute_window_bounds(events[-1].availability_time, window_seconds)

    val_start: Optional[Decimal] = None
    test_start: Optional[Decimal] = None
    tail_start: Optional[Decimal] = None
    limitations: List[str] = []

    if protocol == CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE:
        test_start = first_w_start
        limitations.append("NO_BENIGN_CLASS_NO_SPLIT_POSSIBLE")
    elif protocol == CaptureEvalProtocol.BENIGN_ONLY_FPR:
        unique_ws = sorted({compute_window_bounds(e.availability_time, window_seconds)[0] for e in events})
        if benign_calibration_frac > 0.0 and len(unique_ws) >= 3:
            idx_cal = min(max(1, int(len(events) * baseline_frac)), len(events) - 1)
            idx_test = min(
                max(idx_cal + 1, int(len(events) * (baseline_frac + benign_calibration_frac))),
                len(events) - 1,
            )
            cand_cal, _ = compute_window_bounds(events[idx_cal].availability_time, window_seconds)
            cand_test, _ = compute_window_bounds(events[idx_test].availability_time, window_seconds)
            if cand_cal <= unique_ws[0]:
                cand_cal = unique_ws[1]
            if cand_test <= cand_cal:
                next_candidates = [w for w in unique_ws if w > cand_cal]
                if next_candidates:
                    cand_test = next_candidates[0]
                else:
                    # Skewed event distribution landed both cutoffs in the final window:
                    # keep strict window-boundary alignment (never split mid-window) and
                    # fall back cleanly to a 2-way split with an explicit limitation.
                    cand_cal = cand_test
                    limitations.append("EMPTY_BENIGN_CALIBRATION_SPLIT_FALLBACK_DEFAULT")
            val_start = cand_cal
            test_start = cand_test
        else:
            if benign_calibration_frac > 0.0:
                limitations.append("INSUFFICIENT_WINDOWS_FOR_BENIGN_CALIBRATION_SPLIT")
            idx_test = min(max(1, int(len(events) * baseline_frac)), len(events) - 1)
            cand_test, _ = compute_window_bounds(events[idx_test].availability_time, window_seconds)
            if cand_test <= unique_ws[0] and len(unique_ws) >= 2:
                cand_test = unique_ws[1]
            val_start = cand_test
            test_start = cand_test
        limitations.append("NO_MALICIOUS_CLASS")
    else:
        if protocol == CaptureEvalProtocol.ACTIVE_PHASE_PLUS_BENIGN_TAIL:
            if active_end_epoch is None:
                raise ValueError("active_end_epoch is required for ACTIVE_PHASE_PLUS_BENIGN_TAIL")
            a_start, a_end = compute_window_bounds(active_end_epoch, window_seconds)
            tail_start = a_start if active_end_epoch == a_start else a_end
            active_events = [e for e in events if e.availability_time < tail_start]
            limitations.append("ACTIVE_PHASE_BOUNDED_BEFORE_POST_ATTACK_BENIGN_TAIL")
        else:
            active_events = list(events)

        if active_events:
            unique_ws = sorted(
                {compute_window_bounds(e.availability_time, window_seconds)[0] for e in active_events}
            )
            idx_val = min(max(1, int(len(active_events) * baseline_frac)), len(active_events) - 1)
            idx_test = min(
                max(idx_val + 1, int(len(active_events) * (baseline_frac + validation_frac))),
                len(active_events) - 1,
            )
            cand_val, _ = compute_window_bounds(active_events[idx_val].availability_time, window_seconds)
            cand_test, _ = compute_window_bounds(active_events[idx_test].availability_time, window_seconds)

            if len(unique_ws) >= 3:
                if cand_val <= unique_ws[0]:
                    cand_val = unique_ws[1]
                if cand_test <= cand_val:
                    next_candidates = [w for w in unique_ws if w > cand_val]
                    if next_candidates:
                        cand_test = next_candidates[0]
            val_start = cand_val
            test_start = cand_test

    temp_plan = SplitPlan(
        capture_id=capture_id,
        protocol=protocol,
        window_seconds=window_seconds,
        first_window_start=first_w_start,
        last_window_end=last_w_end,
        val_start=val_start,
        test_start=test_start,
        tail_start=tail_start,
        split_event_counts={},
        limitations=(),
    )

    counts: Dict[str, Dict[str, int]] = {}
    for ev in events:
        sp = temp_plan.assign_event_split(ev)
        bucket = counts.setdefault(sp, {"BENIGN": 0, "MALICIOUS": 0, "UNKNOWN": 0, "total": 0})
        gt = ground_truth.get(ev.observation_id)
        lbl = gt.normalized_label if gt is not None else "UNKNOWN"
        bucket[lbl] = bucket.get(lbl, 0) + 1
        bucket["total"] += 1

    base_counts = counts.get("baseline", {})
    if base_counts.get("MALICIOUS", 0) > 0:
        limitations.append("BASELINE_CONTAMINATED_WITH_MALICIOUS")

    val_counts = counts.get("validation", {})
    if protocol in (CaptureEvalProtocol.CHRONOLOGICAL_SPLIT, CaptureEvalProtocol.ACTIVE_PHASE_PLUS_BENIGN_TAIL):
        if val_counts.get("BENIGN", 0) == 0 or val_counts.get("MALICIOUS", 0) == 0:
            limitations.append("VALIDATION_SINGLE_CLASS_FALLBACK_DEFAULT_THRESHOLD")
    elif (
        protocol == CaptureEvalProtocol.BENIGN_ONLY_FPR
        and benign_calibration_frac > 0.0
        and val_counts.get("BENIGN", 0) == 0
        and "INSUFFICIENT_WINDOWS_FOR_BENIGN_CALIBRATION_SPLIT" not in limitations
    ):
        limitations.append("EMPTY_BENIGN_CALIBRATION_SPLIT_FALLBACK_DEFAULT")

    test_counts = counts.get("test", {})
    test_labeled = test_counts.get("BENIGN", 0) + test_counts.get("MALICIOUS", 0)
    if test_labeled > 0 and test_counts.get("MALICIOUS", 0) > test_counts.get("BENIGN", 0) and test_counts.get("BENIGN", 0) > 0:
        limitations.append("SEVERE_CLASS_IMBALANCE_MALICIOUS_MAJORITY")

    return SplitPlan(
        capture_id=capture_id,
        protocol=protocol,
        window_seconds=window_seconds,
        first_window_start=first_w_start,
        last_window_end=last_w_end,
        val_start=val_start,
        test_start=test_start,
        tail_start=tail_start,
        split_event_counts=counts,
        limitations=tuple(sorted(set(limitations))),
    )


# ---------------------------------------------------------------------------
# Post-Hoc Lossless Window Ground-Truth Aggregation
# ---------------------------------------------------------------------------

def build_node_window_ground_truth(
    events: Sequence[TemporalFlowEvent],
    ground_truth: Mapping[str, GroundTruthRecord],
    *,
    window_seconds: int,
    per_sensor_isolation: bool,
) -> Dict[Tuple[Tuple[str, str], str, str, Decimal], Tuple[str, Dict[str, int], Optional[str]]]:
    """Build exact post-hoc node-window labels from ALL input events (never truncated evidence).

    Rule per ``(partition, node_scoped_id, direction_str, window_start)``:
    - ``>= 1 MALICIOUS`` flow -> ``MALICIOUS``
    - ``0 MALICIOUS`` and ``>= 1 BENIGN`` flow -> ``BENIGN``
    - Otherwise (all ``UNKNOWN``) -> ``UNKNOWN``
    """
    counts_map: Dict[Tuple[Tuple[str, str], str, str, Decimal], Counter] = {}
    detailed_map: Dict[Tuple[Tuple[str, str], str, str, Decimal], Counter] = {}

    for ev in events:
        part = partition_key(ev, per_sensor=per_sensor_isolation)
        w_start, _ = compute_window_bounds(ev.availability_time, window_seconds)
        gt = ground_truth.get(ev.observation_id)
        norm_lbl = gt.normalized_label if gt is not None else "UNKNOWN"
        det_lbl = gt.detailed_label if gt is not None else None

        for node_id, dir_val in (
            (ev.src_scoped_id, Direction.OUTBOUND.value),
            (ev.dst_scoped_id, Direction.INBOUND.value),
        ):
            key = (part, node_id, dir_val, w_start)
            c = counts_map.get(key)
            if c is None:
                c = Counter()
                counts_map[key] = c
            c[norm_lbl] += 1
            if det_lbl:
                dc = detailed_map.get(key)
                if dc is None:
                    dc = Counter()
                    detailed_map[key] = dc
                dc[det_lbl] += 1

    result: Dict[Tuple[Tuple[str, str], str, str, Decimal], Tuple[str, Dict[str, int], Optional[str]]] = {}
    for key, c in counts_map.items():
        if c.get("MALICIOUS", 0) >= 1:
            lbl = "MALICIOUS"
        elif c.get("BENIGN", 0) >= 1:
            lbl = "BENIGN"
        else:
            lbl = "UNKNOWN"
        top_det = None
        if key in detailed_map and detailed_map[key]:
            top_det = detailed_map[key].most_common(1)[0][0]
        result[key] = (
            lbl,
            {
                "BENIGN": c.get("BENIGN", 0),
                "MALICIOUS": c.get("MALICIOUS", 0),
                "UNKNOWN": c.get("UNKNOWN", 0),
            },
            top_det,
        )
    return result


def build_source_window_ground_truth(
    events: Sequence[TemporalFlowEvent],
    ground_truth: Mapping[str, GroundTruthRecord],
    *,
    window_seconds: int,
    per_sensor_isolation: bool,
) -> Dict[Tuple[Tuple[str, str], str, Decimal], Tuple[str, Dict[str, int], Optional[str]]]:
    """Build exact post-hoc source-window labels from ALL input events."""
    counts_map: Dict[Tuple[Tuple[str, str], str, Decimal], Counter] = {}
    detailed_map: Dict[Tuple[Tuple[str, str], str, Decimal], Counter] = {}

    for ev in events:
        part = partition_key(ev, per_sensor=per_sensor_isolation)
        w_start, _ = compute_window_bounds(ev.availability_time, window_seconds)
        gt = ground_truth.get(ev.observation_id)
        norm_lbl = gt.normalized_label if gt is not None else "UNKNOWN"
        det_lbl = gt.detailed_label if gt is not None else None

        key = (part, ev.src_scoped_id, w_start)
        c = counts_map.get(key)
        if c is None:
            c = Counter()
            counts_map[key] = c
        c[norm_lbl] += 1
        if det_lbl:
            dc = detailed_map.get(key)
            if dc is None:
                dc = Counter()
                detailed_map[key] = dc
            dc[det_lbl] += 1

    result: Dict[Tuple[Tuple[str, str], str, Decimal], Tuple[str, Dict[str, int], Optional[str]]] = {}
    for key, c in counts_map.items():
        if c.get("MALICIOUS", 0) >= 1:
            lbl = "MALICIOUS"
        elif c.get("BENIGN", 0) >= 1:
            lbl = "BENIGN"
        else:
            lbl = "UNKNOWN"
        top_det = None
        if key in detailed_map and detailed_map[key]:
            top_det = detailed_map[key].most_common(1)[0][0]
        result[key] = (
            lbl,
            {
                "BENIGN": c.get("BENIGN", 0),
                "MALICIOUS": c.get("MALICIOUS", 0),
                "UNKNOWN": c.get("UNKNOWN", 0),
            },
            top_det,
        )
    return result


# ---------------------------------------------------------------------------
# Evaluation Metrics & Capture Report Containers
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EvaluationMetrics:
    """Honest, auditable metrics for one detector on one evaluation split."""

    detector_id: str
    evaluation_unit: str
    split_name: str
    protocol: str
    threshold_used: float
    threshold_selection_status: str
    threshold_selection_detail: Dict[str, Any]
    tp: int
    fp: int
    tn: int
    fn: int
    precision: Optional[float]
    recall: Optional[float]
    f1: Optional[float]
    average_precision: Optional[float]
    fpr: Optional[float]
    false_findings_per_ip_day: Optional[float]
    distinct_subject_ips: int
    span_seconds: float
    ip_days: float
    class_balance: Dict[str, Any]
    excluded_counts: Dict[str, int]
    eligible_subset_metrics: Optional[Dict[str, Any]]
    top_false_positives: Tuple[Dict[str, Any], ...]
    sample_true_positives: Tuple[Dict[str, Any], ...]
    limitations: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detector_id": self.detector_id,
            "evaluation_unit": self.evaluation_unit,
            "split_name": self.split_name,
            "protocol": self.protocol,
            "threshold_used": self.threshold_used,
            "threshold_selection_status": self.threshold_selection_status,
            "threshold_selection_detail": dict(self.threshold_selection_detail),
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "average_precision": self.average_precision,
            "fpr": self.fpr,
            "false_findings_per_ip_day": self.false_findings_per_ip_day,
            "distinct_subject_ips": self.distinct_subject_ips,
            "span_seconds": self.span_seconds,
            "ip_days": self.ip_days,
            "class_balance": dict(self.class_balance),
            "excluded_counts": dict(self.excluded_counts),
            "eligible_subset_metrics": dict(self.eligible_subset_metrics) if self.eligible_subset_metrics is not None else None,
            "top_false_positives": list(self.top_false_positives),
            "sample_true_positives": list(self.sample_true_positives),
            "limitations": list(self.limitations),
        }


def _default_threshold_for_detector(detector_id: str, config: AnalyticsConfig) -> float:
    if detector_id == NewConnectionDetector.DETECTOR_ID:
        return float(config.d1_score_threshold)
    if detector_id == RareConnectionDetector.DETECTOR_ID:
        return float(config.d2_surprisal_threshold)
    if detector_id == NodeDegreeAnomalyDetector.DETECTOR_ID:
        return float(config.d3_robust_z_threshold)
    if detector_id in (
        StaticPerFlowBurstBaseline.DETECTOR_ID,
        StaticFlowRateBaseline.DETECTOR_ID,
        StaticNodeDegreeBaseline.DETECTOR_ID,
    ):
        return 1.0
    raise ValueError(f"Unknown detector_id: {detector_id}")


def _extract_subject_ip(finding: AnomalyFinding) -> str:
    if finding.subject_type == "DIRECTED_EDGE":
        return finding.subject_id.split("->", 1)[0]
    return finding.subject_id


def _is_finding_gated_non_anomalous(finding: AnomalyFinding) -> bool:
    """Return True when a finding is structurally non-anomalous regardless of score threshold."""
    reason = finding.reason_code.value if isinstance(finding.reason_code, Enum) else str(finding.reason_code)
    if reason in _COLD_START_REASONS:
        return True
    if reason in (
        AnomalyReasonCode.UNSEEN_EDGE_DEFERRED_TO_D1.value,
        AnomalyReasonCode.SEEN_DIRECTED_EDGE.value,
        AnomalyReasonCode.DEGREE_BELOW_MIN_DELTA_FLOOR.value,
        AnomalyReasonCode.NON_UNICAST_SCOPE_SUPPRESSED.value,
    ):
        return True
    if bool(finding.historical_reference.get("below_min_delta_floor", False)):
        return True
    if bool(finding.historical_reference.get("scope_suppressed", False)):
        return True
    return False


def _is_finding_predicted_anomalous(finding: AnomalyFinding, threshold: float) -> bool:
    if _is_finding_gated_non_anomalous(finding):
        return False
    return finding.anomaly_score >= threshold


def _score_finding_split(
    *,
    detector_id: str,
    evaluation_unit: EvaluationUnit,
    split_name: str,
    protocol: CaptureEvalProtocol,
    findings_with_labels: Sequence[Tuple[AnomalyFinding, str, Optional[str], Optional[str]]],
    threshold: float,
    threshold_selection_status: str,
    threshold_selection_detail: Dict[str, Any],
    missing_timestamp_or_end_count: int,
    max_examples: int = 5,
) -> EvaluationMetrics:
    """Compute honest EvaluationMetrics for one detector on one split."""
    tp = fp = tn = fn = 0
    unknown_count = 0
    cold_start_count = 0
    d2_unseen_deferred_count = 0
    scope_suppressed_count = 0
    scored_binary: List[Tuple[float, bool]] = []
    eligible_binary: List[Tuple[float, bool, bool]] = []  # (score, is_pos, pred)

    subject_ips: Set[str] = set()
    min_ts: Optional[Decimal] = None
    max_ts: Optional[Decimal] = None

    fp_candidates: List[Tuple[AnomalyFinding, Optional[str], Optional[str]]] = []
    tp_candidates: List[Tuple[AnomalyFinding, Optional[str], Optional[str]]] = []

    for finding, norm_lbl, raw_lbl, det_lbl in findings_with_labels:
        reason = finding.reason_code.value if isinstance(finding.reason_code, Enum) else str(finding.reason_code)
        is_cold = reason in _COLD_START_REASONS
        is_d2_deferred = reason == AnomalyReasonCode.UNSEEN_EDGE_DEFERRED_TO_D1.value
        is_scope_suppressed = (
            reason == AnomalyReasonCode.NON_UNICAST_SCOPE_SUPPRESSED.value
            or bool(finding.historical_reference.get("scope_suppressed", False))
        )
        if is_cold:
            cold_start_count += 1
        if is_d2_deferred:
            d2_unseen_deferred_count += 1
        if is_scope_suppressed:
            scope_suppressed_count += 1

        if norm_lbl == "UNKNOWN":
            unknown_count += 1
            continue

        subject_ips.add(_extract_subject_ip(finding))
        if min_ts is None or finding.window_start < min_ts:
            min_ts = finding.window_start
        if max_ts is None or finding.window_end > max_ts:
            max_ts = finding.window_end

        is_pos = norm_lbl == "MALICIOUS"
        pred = _is_finding_predicted_anomalous(finding, threshold)
        # Effective ranking score: suppressed/cold-start/deferred/min-delta-gated items have score 0.0
        eff_score = 0.0 if _is_finding_gated_non_anomalous(finding) else float(finding.anomaly_score)
        scored_binary.append((eff_score, is_pos))

        if not is_cold and not is_d2_deferred:
            eligible_binary.append((eff_score, is_pos, pred))

        if is_pos and pred:
            tp += 1
            tp_candidates.append((finding, raw_lbl, det_lbl))
        elif (not is_pos) and pred:
            fp += 1
            fp_candidates.append((finding, raw_lbl, det_lbl))
        elif is_pos and (not pred):
            fn += 1
        else:
            tn += 1

    total_pos = tp + fn
    total_neg = fp + tn
    total_labeled = total_pos + total_neg
    span_seconds = float(max_ts - min_ts) if (min_ts is not None and max_ts is not None) else 0.0
    distinct_ips = len(subject_ips)
    ip_days = distinct_ips * (span_seconds / 86400.0) if (distinct_ips > 0 and span_seconds > 0.0) else 0.0

    limitations: List[str] = []
    if protocol == CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE or (total_neg == 0 and total_pos > 0):
        limitations.append("NO_BENIGN_CLASS_NO_SPLIT_POSSIBLE")
        precision: Optional[float] = None
        recall: Optional[float] = (tp / float(total_pos)) if total_pos > 0 else None
        f1: Optional[float] = None
        ap: Optional[float] = None
        fpr: Optional[float] = None
        ff_per_ip_day: Optional[float] = None
    elif (
        protocol == CaptureEvalProtocol.BENIGN_ONLY_FPR
        or split_name == "benign_tail"
        or (total_pos == 0 and total_neg > 0)
    ):
        limitations.append("NO_MALICIOUS_CLASS")
        precision = None
        recall = None
        f1 = None
        ap = None
        fpr = (fp / float(total_neg)) if total_neg > 0 else None
        ff_per_ip_day = (fp / ip_days) if ip_days > 0.0 else None
    elif total_labeled == 0:
        limitations.append("NO_LABELED_UNITS_IN_SPLIT")
        precision = recall = f1 = ap = fpr = ff_per_ip_day = None
    else:
        precision = (tp / float(tp + fp)) if (tp + fp) > 0 else 0.0
        recall = tp / float(total_pos)
        f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0.0 else 0.0
        ap = compute_average_precision(scored_binary)
        fpr = fp / float(total_neg)
        ff_per_ip_day = (fp / ip_days) if ip_days > 0.0 else None

    # Diagnostic eligible-subset metrics (post-cold-start & post-D2-deferral)
    eligible_summary: Optional[Dict[str, Any]] = None
    if eligible_binary and (cold_start_count > 0 or d2_unseen_deferred_count > 0):
        e_tp = sum(1 for _, p, pr in eligible_binary if p and pr)
        e_fp = sum(1 for _, p, pr in eligible_binary if (not p) and pr)
        e_tn = sum(1 for _, p, pr in eligible_binary if (not p) and (not pr))
        e_fn = sum(1 for _, p, pr in eligible_binary if p and (not pr))
        e_pos = e_tp + e_fn
        e_neg = e_fp + e_tn
        e_prec = (e_tp / float(e_tp + e_fp)) if (e_pos > 0 and e_neg > 0 and (e_tp + e_fp) > 0) else (0.0 if (e_pos > 0 and e_neg > 0) else None)
        e_rec = (e_tp / float(e_pos)) if e_pos > 0 else None
        e_f1 = (
            (2.0 * e_prec * e_rec / (e_prec + e_rec))
            if (e_prec is not None and e_rec is not None and (e_prec + e_rec) > 0.0)
            else (0.0 if (e_prec is not None and e_rec is not None) else None)
        )
        e_ap = compute_average_precision([(s, p) for s, p, _ in eligible_binary]) if (e_pos > 0 and e_neg > 0) else None
        e_fpr = (e_fp / float(e_neg)) if e_neg > 0 else None
        eligible_summary = {
            "eligible_total": len(eligible_binary),
            "tp": e_tp,
            "fp": e_fp,
            "tn": e_tn,
            "fn": e_fn,
            "precision": e_prec,
            "recall": e_rec,
            "f1": e_f1,
            "average_precision": e_ap,
            "fpr": e_fpr,
        }

    # Top representative FP & TP examples (deterministic sort)
    fp_candidates.sort(
        key=lambda item: (-item[0].anomaly_score, item[0].subject_id, item[0].window_start, item[0].supporting_observation_ids[:1])
    )
    tp_candidates.sort(
        key=lambda item: (-item[0].anomaly_score, item[0].subject_id, item[0].window_start, item[0].supporting_observation_ids[:1])
    )

    top_fps = tuple(
        {
            "finding": f.to_dict(),
            "ground_truth_raw_label": raw_l,
            "ground_truth_detailed_label": det_l,
            "split_name": split_name,
        }
        for f, raw_l, det_l in fp_candidates[:max_examples]
    )
    sample_tps = tuple(
        {
            "finding": f.to_dict(),
            "ground_truth_raw_label": raw_l,
            "ground_truth_detailed_label": det_l,
            "split_name": split_name,
        }
        for f, raw_l, det_l in tp_candidates[:max_examples]
    )

    return EvaluationMetrics(
        detector_id=detector_id,
        evaluation_unit=evaluation_unit.value,
        split_name=split_name,
        protocol=protocol.value,
        threshold_used=float(threshold),
        threshold_selection_status=threshold_selection_status,
        threshold_selection_detail=threshold_selection_detail,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        average_precision=ap,
        fpr=fpr,
        false_findings_per_ip_day=ff_per_ip_day,
        distinct_subject_ips=distinct_ips,
        span_seconds=span_seconds,
        ip_days=ip_days,
        class_balance={
            "malicious": total_pos,
            "benign": total_neg,
            "unknown_background": unknown_count,
            "malicious_fraction_of_labeled": (total_pos / float(total_labeled)) if total_labeled > 0 else None,
        },
        excluded_counts={
            "unknown_background": unknown_count,
            "missing_timestamp_or_end": missing_timestamp_or_end_count,
            "cold_start": cold_start_count,
            "d2_unseen_deferred": d2_unseen_deferred_count,
            "scope_suppressed": scope_suppressed_count,
        },
        eligible_subset_metrics=eligible_summary,
        top_false_positives=top_fps,
        sample_true_positives=sample_tps,
        limitations=tuple(sorted(set(limitations))),
    )


@dataclass(frozen=True)
class CaptureEvaluationReport:
    """Complete auditable evaluation report for one independent capture."""

    capture_id: str
    protocol: str
    config_fingerprint: str
    config: Dict[str, Any]
    ingestion_quality: Dict[str, Any]
    split_plan: Dict[str, Any]
    metrics_by_detector: Dict[str, Dict[str, Any]]
    benign_tail_metrics_by_detector: Dict[str, Dict[str, Any]]
    throughput_events_per_sec: float
    elapsed_seconds: float
    peak_memory_bytes: int
    total_events_evaluated: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "capture_id": self.capture_id,
            "protocol": self.protocol,
            "config_fingerprint": self.config_fingerprint,
            "config": self.config,
            "ingestion_quality": self.ingestion_quality,
            "split_plan": self.split_plan,
            "metrics_by_detector": self.metrics_by_detector,
            "benign_tail_metrics_by_detector": self.benign_tail_metrics_by_detector,
            "throughput_events_per_sec": self.throughput_events_per_sec,
            "elapsed_seconds": self.elapsed_seconds,
            "peak_memory_bytes": self.peak_memory_bytes,
            "total_events_evaluated": self.total_events_evaluated,
        }


_CANONICAL_OBSERVATION_ID_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_MAX_DUPLICATE_OBSERVATION_ID_SAMPLE = 5
_MAX_DUPLICATE_ERROR_MESSAGE_CHARS = 560


def _fingerprint_redacted_value(value: Any) -> str:
    """Return a short fixed-length ASCII fingerprint containing none of ``value``'s text."""
    h = hashlib.sha256()
    if value is None:
        h.update(b"none:")
    elif isinstance(value, bool):
        h.update(b"bool:1" if value else b"bool:0")
    elif isinstance(value, int):
        h.update(b"int:")
        byte_len = max(1, (int.bit_length(value) + 8) // 8)
        h.update(int.to_bytes(value, byte_len, "big", signed=True))
    elif isinstance(value, float):
        h.update(b"float:")
        h.update(struct.pack("!d", value))
    elif isinstance(value, bytes):
        h.update(b"bytes:")
        h.update(bytes(value))
    elif isinstance(value, bytearray):
        h.update(b"bytearray:")
        h.update(bytes(value))
    elif isinstance(value, str):
        h.update(b"str:")
        h.update(str.__str__(value).encode("utf-8", errors="surrogatepass"))
    else:
        h.update(b"other:")
        h.update(type(value).__qualname__.encode("utf-8", errors="replace"))
        h.update(b":")
        try:
            serialized = json.dumps(value, sort_keys=True, ensure_ascii=True)
        except Exception:
            h.update(b"unserializable")
        else:
            h.update(serialized.encode("ascii"))
    return f"<redacted:{h.hexdigest()[:12]}>"


def _format_safe_observation_id(value: Any) -> str:
    """Format canonical 64-hex SHA-256 observation IDs verbatim; redact all other values."""
    if type(value) is str and _CANONICAL_OBSERVATION_ID_RE.fullmatch(value):
        return f"'{value}'"
    return _fingerprint_redacted_value(value)


def _validate_unique_observation_ids(
    observation_ids: Iterable[Any],
    *,
    scope: str,
    item_noun: str,
    max_sample: int = _MAX_DUPLICATE_OBSERVATION_ID_SAMPLE,
) -> None:
    """Fail closed when any ``observation_id`` repeats within a single offline capture.

    Raises ``ValueError`` with exact duplicate counts, a deterministic bounded sample
    (printing only canonical 64-character lowercase hex SHA-256 IDs and replacing all
    other values with fixed-length fingerprints), and a fixed maximum message length,
    without printing capture names, labels, or raw records.
    """
    seen_hashable: Set[Tuple[type, Any]] = set()
    seen_unhashable: List[Tuple[type, Any]] = []
    dup_hashable: Set[Tuple[type, Any]] = set()
    dup_unhashable: List[Tuple[type, Any]] = []
    duplicate_tokens: List[str] = []
    duplicate_occurrences = 0
    distinct_duplicates = 0

    for oid in observation_ids:
        key = (type(oid), oid)
        try:
            is_seen = key in seen_hashable
        except TypeError:
            is_seen = any(t is key[0] and v == key[1] for t, v in seen_unhashable)
            if is_seen:
                duplicate_occurrences += 1
                if not any(t is key[0] and v == key[1] for t, v in dup_unhashable):
                    dup_unhashable.append(key)
                    distinct_duplicates += 1
                    duplicate_tokens.append(_format_safe_observation_id(oid))
            else:
                seen_unhashable.append(key)
        else:
            if is_seen:
                duplicate_occurrences += 1
                if key not in dup_hashable:
                    dup_hashable.add(key)
                    distinct_duplicates += 1
                    duplicate_tokens.append(_format_safe_observation_id(oid))
            else:
                seen_hashable.add(key)

    if duplicate_occurrences > 0:
        effective_max_sample = (
            max(1, min(max_sample, _MAX_DUPLICATE_OBSERVATION_ID_SAMPLE))
            if isinstance(max_sample, int) and not isinstance(max_sample, bool)
            else _MAX_DUPLICATE_OBSERVATION_ID_SAMPLE
        )
        sample = sorted(duplicate_tokens)[:effective_max_sample]
        sample_items = ", ".join(sample)
        if distinct_duplicates > len(sample):
            sample_str = f"[{sample_items}, ... (+{distinct_duplicates - len(sample)} more)]"
        else:
            sample_str = f"[{sample_items}]"
        message = (
            f"Duplicate observation_id detected in {scope}: "
            f"{duplicate_occurrences} duplicate {item_noun}(s) across "
            f"{distinct_duplicates} unique observation_id(s) (sample: {sample_str})"
        )
        if len(message) > _MAX_DUPLICATE_ERROR_MESSAGE_CHARS:
            message = message[: _MAX_DUPLICATE_ERROR_MESSAGE_CHARS - 3] + "..."
        raise ValueError(message)


def evaluate_capture(
    observations: Iterable[ZeekConnectionObservation],
    ground_truth: Mapping[str, GroundTruthRecord],
    *,
    capture_id: str,
    protocol: CaptureEvalProtocol,
    config: Optional[AnalyticsConfig] = None,
    baseline_frac: float = 0.4,
    validation_frac: float = 0.2,
    active_end_epoch: Optional[Decimal] = None,
    max_events: Optional[int] = None,
    measure_memory: bool = True,
    max_validation_fpr: Optional[float] = 0.01,
    benign_calibration_frac: float = 0.0,
    min_benign_calibration_samples: int = 20,
) -> CaptureEvaluationReport:
    """Run strictly prequential detectors + causal baselines and evaluate one capture honestly.

    Guarantees:
    - Rejects duplicate accepted ``observation_id`` values before split planning, modelling,
      or scoring so neither ground-truth mappings nor split assignments are silently overwritten.
    - Detectors NEVER see ground-truth labels.
    - Thresholds are selected strictly on ``validation`` (bounded by ``max_validation_fpr``
      when set, default ``0.01``) and applied unchanged to ``test`` (and ``benign_tail`` if present).
    - Validation FPR budgets are in-sample calibration constraints only and do NOT guarantee
      test or production FPR.
    - Node-window & source-window labels are aggregated post-hoc from ALL input events.
    - Measures exact detector-pass throughput (events/sec) and peak memory via ``tracemalloc``.
    """
    cfg = config if config is not None else AnalyticsConfig()
    budget = _validate_optional_fpr_budget(max_validation_fpr, "max_validation_fpr")
    if protocol == CaptureEvalProtocol.BENIGN_ONLY_FPR and benign_calibration_frac > 0.0 and budget is None:
        raise ValueError(
            "max_validation_fpr must not be None when benign_calibration_frac > 0.0 under BENIGN_ONLY_FPR"
        )

    adapter = OfflineReplayAdapter(policy=cfg.timestamp_policy, max_events=max_events)
    events, quality = adapter.adapt(observations)
    _validate_unique_observation_ids(
        (ev.observation_id for ev in events),
        scope="accepted capture events",
        item_noun="event",
    )
    missing_ts_or_end = (
        quality.excluded_missing_start_ts
        + quality.excluded_missing_end_ts
        + quality.excluded_invalid_timestamp
    )

    split_plan = plan_chronological_split(
        events,
        ground_truth,
        capture_id=capture_id,
        protocol=protocol,
        window_seconds=cfg.window_seconds,
        baseline_frac=baseline_frac,
        validation_frac=validation_frac,
        active_end_epoch=active_end_epoch,
        benign_calibration_frac=benign_calibration_frac,
    )

    # Execute all detectors strictly label-free in one deterministic prequential pass
    d1 = NewConnectionDetector(cfg)
    d2 = RareConnectionDetector(cfg)
    d3 = NodeDegreeAnomalyDetector(cfg)
    b0_burst = StaticPerFlowBurstBaseline(cfg)
    b0_deg = StaticNodeDegreeBaseline(cfg)
    b0_rate = StaticFlowRateBaseline(cfg)

    raw_findings: Dict[str, List[AnomalyFinding]] = {
        NewConnectionDetector.DETECTOR_ID: [],
        RareConnectionDetector.DETECTOR_ID: [],
        StaticPerFlowBurstBaseline.DETECTOR_ID: [],
        NodeDegreeAnomalyDetector.DETECTOR_ID: [],
        StaticNodeDegreeBaseline.DETECTOR_ID: [],
        StaticFlowRateBaseline.DETECTOR_ID: [],
    }

    was_tracing = tracemalloc.is_tracing()
    if measure_memory and not was_tracing:
        tracemalloc.start()
    elif measure_memory and was_tracing:
        tracemalloc.reset_peak()

    t0 = time.perf_counter()
    for ev in events:
        raw_findings[NewConnectionDetector.DETECTOR_ID].append(d1.score_and_update(ev))
        raw_findings[RareConnectionDetector.DETECTOR_ID].append(d2.score_and_update(ev))
        raw_findings[StaticPerFlowBurstBaseline.DETECTOR_ID].append(b0_burst.score_and_update(ev))
        raw_findings[NodeDegreeAnomalyDetector.DETECTOR_ID].extend(d3.process_event(ev))
        raw_findings[StaticNodeDegreeBaseline.DETECTOR_ID].extend(b0_deg.process_event(ev))
        raw_findings[StaticFlowRateBaseline.DETECTOR_ID].extend(b0_rate.process_event(ev))

    raw_findings[NodeDegreeAnomalyDetector.DETECTOR_ID].extend(d3.finalize())
    raw_findings[StaticNodeDegreeBaseline.DETECTOR_ID].extend(b0_deg.finalize())
    raw_findings[StaticFlowRateBaseline.DETECTOR_ID].extend(b0_rate.finalize())
    elapsed = max(time.perf_counter() - t0, 1e-9)

    peak_mem = 0
    if measure_memory:
        _, peak_mem = tracemalloc.get_traced_memory()
        if not was_tracing:
            tracemalloc.stop()

    throughput = len(events) / elapsed if events else 0.0

    # Post-hoc lossless ground-truth maps (STRICTLY AFTER detectors finish)
    event_split_by_oid: Dict[str, str] = {
        ev.observation_id: split_plan.assign_event_split(ev) for ev in events
    }
    node_win_gt = build_node_window_ground_truth(
        events,
        ground_truth,
        window_seconds=cfg.window_seconds,
        per_sensor_isolation=cfg.per_sensor_isolation,
    )
    src_win_gt = build_source_window_ground_truth(
        events,
        ground_truth,
        window_seconds=cfg.window_seconds,
        per_sensor_isolation=cfg.per_sensor_isolation,
    )

    metrics_by_detector: Dict[str, Dict[str, Any]] = {}
    tail_metrics_by_detector: Dict[str, Dict[str, Any]] = {}

    for det_id, findings in raw_findings.items():
        unit = DETECTOR_EVALUATION_UNITS[det_id]
        val_scored: List[Tuple[float, bool]] = []
        test_labeled: List[Tuple[AnomalyFinding, str, Optional[str], Optional[str]]] = []
        tail_labeled: List[Tuple[AnomalyFinding, str, Optional[str], Optional[str]]] = []

        for f in findings:
            if unit == EvaluationUnit.FLOW_EDGE:
                oid = f.supporting_observation_ids[0]
                sp = event_split_by_oid[oid]
                gt = ground_truth.get(oid)
                norm_lbl = gt.normalized_label if gt is not None else "UNKNOWN"
                raw_lbl = gt.raw_label if gt is not None else None
                det_lbl = gt.detailed_label if gt is not None else None
            elif unit == EvaluationUnit.NODE_WINDOW:
                sp = split_plan.assign_window_split(f.window_start, f.window_end)
                dir_str = str(f.historical_reference.get("direction", "OUTBOUND"))
                part_sensor = f.sensor_id if cfg.per_sensor_isolation else "*"
                gt_entry = node_win_gt.get(((f.routing_domain_id, part_sensor), f.subject_id, dir_str, f.window_start))
                norm_lbl = gt_entry[0] if gt_entry is not None else "UNKNOWN"
                raw_lbl = norm_lbl
                det_lbl = gt_entry[2] if gt_entry is not None else None
            else:  # SOURCE_WINDOW
                sp = split_plan.assign_window_split(f.window_start, f.window_end)
                part_sensor = f.sensor_id if cfg.per_sensor_isolation else "*"
                gt_entry = src_win_gt.get(((f.routing_domain_id, part_sensor), f.subject_id, f.window_start))
                norm_lbl = gt_entry[0] if gt_entry is not None else "UNKNOWN"
                raw_lbl = norm_lbl
                det_lbl = gt_entry[2] if gt_entry is not None else None

            if sp == "validation":
                if norm_lbl != "UNKNOWN":
                    eff_score = 0.0 if _is_finding_gated_non_anomalous(f) else float(f.anomaly_score)
                    val_scored.append((eff_score, norm_lbl == "MALICIOUS"))
            elif sp == "test":
                test_labeled.append((f, norm_lbl, raw_lbl, det_lbl))
            elif sp == "benign_tail":
                tail_labeled.append((f, norm_lbl, raw_lbl, det_lbl))

        default_thresh = _default_threshold_for_detector(det_id, cfg)
        if protocol in (CaptureEvalProtocol.CHRONOLOGICAL_SPLIT, CaptureEvalProtocol.ACTIVE_PHASE_PLUS_BENIGN_TAIL):
            sel_thresh, sel_status, sel_detail = select_threshold_on_validation(
                val_scored,
                default_threshold=default_thresh,
                max_validation_fpr=budget,
            )
        elif protocol == CaptureEvalProtocol.BENIGN_ONLY_FPR and benign_calibration_frac > 0.0 and budget is not None:
            benign_cal_scores = [score for score, is_pos in val_scored if not is_pos]
            sel_thresh, sel_status, sel_detail = select_threshold_on_benign_calibration(
                benign_cal_scores,
                default_threshold=default_thresh,
                max_calibration_fpr=budget,
                min_calibration_samples=min_benign_calibration_samples,
            )
        else:
            sel_thresh = default_thresh
            sel_status = f"DEFAULT_THRESHOLD_FOR_{protocol.value}"
            sel_detail = {"default_threshold": default_thresh, "selected_threshold": default_thresh}

        test_metrics = _score_finding_split(
            detector_id=det_id,
            evaluation_unit=unit,
            split_name="test",
            protocol=protocol,
            findings_with_labels=test_labeled,
            threshold=sel_thresh,
            threshold_selection_status=sel_status,
            threshold_selection_detail=sel_detail,
            missing_timestamp_or_end_count=missing_ts_or_end,
        )
        metrics_by_detector[det_id] = test_metrics.to_dict()

        if protocol == CaptureEvalProtocol.ACTIVE_PHASE_PLUS_BENIGN_TAIL and tail_labeled:
            tail_metrics = _score_finding_split(
                detector_id=det_id,
                evaluation_unit=unit,
                split_name="benign_tail",
                protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
                findings_with_labels=tail_labeled,
                threshold=sel_thresh,
                threshold_selection_status=sel_status,
                threshold_selection_detail=sel_detail,
                missing_timestamp_or_end_count=0,
            )
            tail_metrics_by_detector[det_id] = tail_metrics.to_dict()

    quality_dict = {
        "total_input": quality.total_input,
        "accepted": quality.accepted,
        "excluded_missing_start_ts": quality.excluded_missing_start_ts,
        "excluded_missing_end_ts": quality.excluded_missing_end_ts,
        "excluded_invalid_timestamp": quality.excluded_invalid_timestamp,
        "fallback_to_start_ts_count": quality.fallback_to_start_ts_count,
        "routing_domains": list(quality.routing_domains),
        "sensor_ids": list(quality.sensor_ids),
        "truncated_by_max_events": quality.truncated_by_max_events,
    }

    return CaptureEvaluationReport(
        capture_id=capture_id,
        protocol=protocol.value,
        config_fingerprint=cfg.config_fingerprint(),
        config=cfg.to_canonical_dict(),
        ingestion_quality=quality_dict,
        split_plan=split_plan.to_dict(),
        metrics_by_detector=metrics_by_detector,
        benign_tail_metrics_by_detector=tail_metrics_by_detector,
        throughput_events_per_sec=round(throughput, 2),
        elapsed_seconds=round(elapsed, 6),
        peak_memory_bytes=int(peak_mem),
        total_events_evaluated=len(events),
    )


# ---------------------------------------------------------------------------
# Deterministic Synthetic Pilot Fixtures
# ---------------------------------------------------------------------------

def build_deterministic_pilot_fixtures(
    *,
    capture_id: str = "pilot-synthetic-1",
    routing_domain_id: str = "pilot-synthetic",
    sensor_id: str = "pilot-sensor-1",
    window_seconds: int = 300,
) -> Tuple[List[ZeekConnectionObservation], Dict[str, GroundTruthRecord]]:
    """Build deterministic baseline/validation/test synthetic fixtures for offline validation.

    Structure (15 tumbling 300s windows):
    - Windows 0..7 (Baseline): clean benign multi-host corporate traffic + 1 rare pre-existing
      edge (10.10.0.1 -> 10.10.9.10) + explicit ``Background``/``UNKNOWN`` rows.
    - Windows 8..10 (Validation): normal benign traffic + new malicious C2 connection (D1) +
      rare malicious callback to 10.10.9.10 (D2) + malicious horizontal fan-out scan (D1 & D3) +
      ``UNKNOWN`` rows.
    - Windows 11..14 (Test): normal benign traffic + benign drift (new legitimate software mirror
      creating a realistic D1 FP) + malicious new C2 (D1) + rare malicious callback (D2) +
      malicious horizontal fan-out scan to 15 targets (D1 & D3) + ``UNKNOWN`` rows.
    """
    records_spec: List[Tuple[Dict[str, Any], str, str, Optional[str]]] = []
    uid_counter = 0

    def _add(
        ts_sec: int,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        raw_label: str,
        norm_label: str,
        detailed: Optional[str] = None,
        proto: str = "tcp",
        duration: str = "0.5",
    ) -> None:
        nonlocal uid_counter
        uid_counter += 1
        records_spec.append(
            (
                {
                    "ts": f"{ts_sec}.100000",
                    "uid": f"CSyn{uid_counter:06d}",
                    "id.orig_h": src_ip,
                    "id.orig_p": 40000 + (uid_counter % 20000),
                    "id.resp_h": dst_ip,
                    "id.resp_p": dst_port,
                    "proto": proto,
                    "duration": duration,
                },
                raw_label,
                norm_label,
                detailed,
            )
        )

    base_epoch = 1725148800  # Exact multiple of 300
    workstations = ["10.10.0.1", "10.10.0.2", "10.10.0.3"]
    core_servers = [("10.10.1.10", 443), ("10.10.1.11", 53), ("10.10.1.12", 80)]

    # 15 windows: baseline (0..5), validation (6..8), test (9..14) under default 40%/20%/40% split
    for w in range(15):
        w_ts = base_epoch + w * window_seconds
        offset = 5
        # Regular benign baseline traffic every window (varying 2..3 distinct peers so MAD > 0)
        for ws_idx, ws_ip in enumerate(workstations):
            peers_this_win = core_servers if ((w + ws_idx) % 2 == 0) else core_servers[:2]
            for dst_ip, dst_port in peers_this_win:
                for _ in range(3):
                    _add(w_ts + offset, ws_ip, dst_ip, dst_port, "Benign", "BENIGN", "CorpNormal")
                    offset += 1
        # Explicit UNKNOWN / Background traffic every window (must be excluded from binary metrics)
        _add(w_ts + offset, "10.10.0.50", "224.0.0.252", 5355, "Background", "UNKNOWN", None, proto="udp")
        offset += 1

        # Window 0: seed a single prior sighting of 10.10.0.1 -> 10.10.9.10 so later callbacks are SEEN+RARE for D2
        if w == 0:
            _add(w_ts + offset, "10.10.0.1", "10.10.9.10", 8443, "Benign", "BENIGN", "InitialSeed")
            offset += 1

        # Validation phase (windows 6..8)
        if w == 7:
            # Malicious new C2 connection (D1)
            _add(w_ts + offset, "10.10.0.2", "198.51.100.200", 4444, "Malicious", "MALICIOUS", "C2_New")
            offset += 1
            # Malicious rare callback to previously-once-seen endpoint (D2)
            _add(w_ts + offset, "10.10.0.1", "10.10.9.10", 8443, "Malicious", "MALICIOUS", "RareCallback")
            offset += 1
            # Malicious horizontal fan-out scan by 10.10.0.3 (D1 + D3)
            for scan_i in range(1, 13):
                _add(w_ts + offset, "10.10.0.3", f"10.10.50.{scan_i}", 22, "Malicious", "MALICIOUS", "HorizontalScan")
                offset += 1

        # Test phase (windows 9..14)
        if w == 11:
            # Benign drift: workstation 10.10.0.2 reaches a brand-new legitimate update mirror (realistic D1 FP)
            _add(w_ts + offset, "10.10.0.2", "10.10.2.99", 443, "Benign", "BENIGN", "BenignNewMirrorDrift")
            offset += 1
            # Malicious new C2 connection (D1)
            _add(w_ts + offset, "10.10.0.1", "198.51.100.250", 9001, "Malicious", "MALICIOUS", "C2_New_Test")
            offset += 1
            # Malicious rare callback (D2)
            _add(w_ts + offset, "10.10.0.1", "10.10.9.10", 8443, "Malicious", "MALICIOUS", "RareCallback_Test")
            offset += 1

        if w == 13:
            # Malicious horizontal fan-out scan by 10.10.0.3 to 15 unseen hosts (D1 + D3)
            for scan_i in range(1, 16):
                _add(w_ts + offset, "10.10.0.3", f"10.10.60.{scan_i}", 445, "Malicious", "MALICIOUS", "HorizontalScan_Test")
                offset += 1

    jsonl_lines = [json.dumps(spec[0]) for spec in records_spec]
    observations = list(
        iter_zeek_conn_lines(
            jsonl_lines,
            sensor_id=sensor_id,
            routing_domain_id=routing_domain_id,
            source_provenance=f"synthetic:{capture_id}",
        )
    )
    assert len(observations) == len(records_spec)

    gt_manifest: Dict[str, GroundTruthRecord] = {}
    for line_no, (obs, (_, raw_lbl, norm_lbl, det_lbl)) in enumerate(zip(observations, records_spec), start=1):
        gt_manifest[obs.observation_id] = GroundTruthRecord(
            capture_id=capture_id,
            observation_id=obs.observation_id,
            raw_label=raw_lbl,
            normalized_label=norm_lbl,
            detailed_label=det_lbl,
            line_no=line_no,
        )

    return observations, gt_manifest
