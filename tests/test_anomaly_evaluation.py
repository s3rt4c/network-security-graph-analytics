"""
Stage 5 regression tests for Stage 4 evaluation methodology, exact pure-Python metrics,
validation-only threshold selection, lossless node-window labeling, single-class protocol
honesty, and deterministic synthetic pilot fixtures.
"""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
from enum import Enum
import json
import math
import re
import tracemalloc
from types import SimpleNamespace
from typing import Dict, List

import pytest

from src.anomaly.dataset import (
    GroundTruthRecord,
    iter_zeek_labeled_conn_lines,
    load_ground_truth_manifest,
    stream_zeek_labeled_conn_file,
    write_ground_truth_manifest,
)
from src.anomaly.detectors import (
    NewConnectionDetector,
    NodeDegreeAnomalyDetector,
    RareConnectionDetector,
    StaticFlowRateBaseline,
    StaticNodeDegreeBaseline,
)
from src.anomaly.evaluation import (
    CaptureEvalProtocol,
    EvaluationUnit,
    StaticPerFlowBurstBaseline,
    _is_finding_predicted_anomalous,
    _score_finding_split,
    build_deterministic_pilot_fixtures,
    build_node_window_ground_truth,
    compute_average_precision,
    evaluate_capture,
    plan_chronological_split,
    select_threshold_on_benign_calibration,
    select_threshold_on_validation,
)
from src.anomaly.models import (
    AddressScopePolicy,
    AnalyticsConfig,
    AnomalyFinding,
    AnomalyReasonCode,
    TimestampAvailabilityPolicy,
)
from src.anomaly.replay_adapter import OfflineReplayAdapter
from src.anomaly.temporal import extract_temporal_event
from src.ingestion.zeek_conn_parser import iter_zeek_conn_lines


# ---------------------------------------------------------------------------
# 1. Exact Tie-Aware Step-Function Average Precision
# ---------------------------------------------------------------------------

def test_compute_average_precision_exact_and_tie_aware():
    # Perfect ranking -> AP = 1.0
    assert compute_average_precision([(0.9, True), (0.8, True), (0.2, False), (0.1, False)]) == pytest.approx(1.0)

    # Known non-trivial ranking: (1.0, F), (0.5, T) -> step at 0.5 has cum_tp=1, cum_n=2 -> AP = 0.5
    assert compute_average_precision([(1.0, False), (0.5, True)]) == pytest.approx(0.5)

    # All tied scores: 1 positive, 9 negatives -> MUST equal 0.1 regardless of input order!
    tied_a = [(0.0, True)] + [(0.0, False)] * 9
    tied_b = [(0.0, False)] * 9 + [(0.0, True)]
    assert compute_average_precision(tied_a) == pytest.approx(0.1)
    assert compute_average_precision(tied_b) == pytest.approx(0.1)

    # Single-class inputs MUST return None (never 0.0 or NaN)
    assert compute_average_precision([(0.5, True), (0.9, True)]) is None
    assert compute_average_precision([(0.5, False), (0.1, False)]) is None
    assert compute_average_precision([]) is None


# ---------------------------------------------------------------------------
# 2. Validation-Only Threshold Selection & Zero Test Leakage
# ---------------------------------------------------------------------------

def test_select_threshold_on_validation_deterministic_and_fallbacks():
    val_items = [
        (0.95, True),
        (0.85, True),
        (0.70, False),
        (0.20, False),
        (0.10, False),
    ]
    thresh, status, detail = select_threshold_on_validation(val_items, default_threshold=0.5)
    assert status == "SELECTED_ON_VALIDATION"
    assert thresh == pytest.approx(0.85)
    assert detail["validation_f1"] == pytest.approx(1.0)
    assert detail["validation_precision"] == pytest.approx(1.0)
    assert detail["validation_recall"] == pytest.approx(1.0)

    # Single-class validation -> fallback to default threshold
    t_fb, s_fb, _ = select_threshold_on_validation([(0.8, False), (0.2, False)], default_threshold=0.5)
    assert t_fb == pytest.approx(0.5)
    assert s_fb == "FALLBACK_DEFAULT_SINGLE_OR_EMPTY_VALIDATION"

    # Many zero-score positives (e.g. cold-start) MUST NOT select degenerate threshold 0.0;
    # among equal-F1 positive thresholds (3.5 vs 4.2), tie-breaker picks closest to default (3.5).
    zero_heavy = [(4.2, True)] + [(0.0, True)] * 12 + [(0.0, False)] * 10
    t_pos, s_pos, _ = select_threshold_on_validation(zero_heavy, default_threshold=3.5)
    assert s_pos == "SELECTED_ON_VALIDATION"
    assert t_pos > 0.0
    assert t_pos == pytest.approx(3.5)


def test_mutating_test_labels_never_changes_selected_validation_threshold():
    """Gold-standard proof that threshold selection NEVER touches test labels."""
    observations, gt_orig = build_deterministic_pilot_fixtures()
    cfg = AnalyticsConfig()
    events, _ = OfflineReplayAdapter().adapt(observations)
    plan = plan_chronological_split(
        events,
        gt_orig,
        capture_id="pilot-synthetic-1",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        window_seconds=cfg.window_seconds,
    )

    # Flip EVERY test label in a modified copy of ground truth
    gt_flipped: Dict[str, GroundTruthRecord] = {}
    for ev in events:
        rec = gt_orig[ev.observation_id]
        if plan.assign_event_split(ev) == "test" and rec.normalized_label != "UNKNOWN":
            flipped_lbl = "BENIGN" if rec.normalized_label == "MALICIOUS" else "MALICIOUS"
            gt_flipped[ev.observation_id] = replace(rec, normalized_label=flipped_lbl)
        else:
            gt_flipped[ev.observation_id] = rec

    rep_orig = evaluate_capture(
        observations,
        gt_orig,
        capture_id="pilot-synthetic-1",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        config=cfg,
        measure_memory=False,
    )
    rep_flipped = evaluate_capture(
        observations,
        gt_flipped,
        capture_id="pilot-synthetic-1",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        config=cfg,
        measure_memory=False,
    )

    for det_id in rep_orig.metrics_by_detector:
        assert (
            rep_orig.metrics_by_detector[det_id]["threshold_used"]
            == rep_flipped.metrics_by_detector[det_id]["threshold_used"]
        )
        assert (
            rep_orig.metrics_by_detector[det_id]["threshold_selection_detail"]
            == rep_flipped.metrics_by_detector[det_id]["threshold_selection_detail"]
        )


# ---------------------------------------------------------------------------
# 3. Causal Per-Flow Burst Baseline (B0_STATIC_FLOW_BURST)
# ---------------------------------------------------------------------------

def test_static_per_flow_burst_baseline_is_strictly_causal_and_resets_per_window():
    cfg = AnalyticsConfig(window_seconds=60, b0_flow_rate_threshold=3)
    b0 = StaticPerFlowBurstBaseline(cfg)

    def _ev(uid: str, ts: str):
        line = json.dumps(
            {
                "ts": ts,
                "uid": uid,
                "id.orig_h": "10.0.0.1",
                "id.orig_p": 50000,
                "id.resp_h": "10.0.0.2",
                "id.resp_p": 443,
                "proto": "tcp",
                "duration": "0.1",
            }
        )
        obs = list(iter_zeek_conn_lines([line], sensor_id="s1", routing_domain_id="d1"))[0]
        ev, _ = extract_temporal_event(obs)
        assert ev is not None
        return ev

    # Window [0, 60): causal counts 1, 2, 3 (only 3rd hits threshold=3; 1st and 2nd do NOT see future 3rd!)
    f1 = b0.score_and_update(_ev("B1", "10"))
    f2 = b0.score_and_update(_ev("B2", "11"))
    f3 = b0.score_and_update(_ev("B3", "12"))
    assert (f1.observed_value, f1.is_anomalous) == (1.0, False)
    assert (f2.observed_value, f2.is_anomalous) == (2.0, False)
    assert (f3.observed_value, f3.is_anomalous, f3.anomaly_score) == (3.0, True, pytest.approx(1.0))

    # Next window [60, 120): resets count cleanly to 1
    f4 = b0.score_and_update(_ev("B4", "70"))
    assert (f4.observed_value, f4.is_anomalous) == (1.0, False)

    # Out-of-order timestamp fails closed
    with pytest.raises(ValueError, match="out-of-order"):
        b0.score_and_update(_ev("B5", "65"))


# ---------------------------------------------------------------------------
# 4. Lossless Node-Window Ground Truth (Exceeding max_evidence_ids!)
# ---------------------------------------------------------------------------

def test_node_window_ground_truth_aggregates_all_events_not_truncated_evidence():
    """Even if a window has > max_evidence_ids flows and malicious flow sorts past the cutoff,
    post-hoc node-window ground truth MUST still label that node-window MALICIOUS."""
    lines = []
    gt: Dict[str, GroundTruthRecord] = {}
    for i in range(10):
        lines.append(
            json.dumps(
                {
                    "ts": f"100.{i:06d}",
                    "uid": f"CTrunc{i:03d}",
                    "id.orig_h": "10.0.0.1",
                    "id.orig_p": 40000 + i,
                    "id.resp_h": f"10.0.1.{i + 1}",
                    "id.resp_p": 443,
                    "proto": "tcp",
                    "duration": "0.1",
                }
            )
        )
    obs = list(iter_zeek_conn_lines(lines, sensor_id="s1", routing_domain_id="d1"))
    # Sort observation_ids so we mark the LAST observation_id MALICIOUS (beyond max_evidence_ids=3!)
    sorted_oids = sorted(o.observation_id for o in obs)
    for idx, oid in enumerate(sorted_oids):
        is_last = idx == len(sorted_oids) - 1
        gt[oid] = GroundTruthRecord(
            capture_id="trunc-test",
            observation_id=oid,
            raw_label="Malicious" if is_last else "Benign",
            normalized_label="MALICIOUS" if is_last else "BENIGN",
            detailed_label="LateMalicious" if is_last else "Benign",
            line_no=idx + 1,
        )

    events, _ = OfflineReplayAdapter().adapt(obs)
    node_gt = build_node_window_ground_truth(
        events, gt, window_seconds=300, per_sensor_isolation=True
    )
    lbl, counts, _ = node_gt[(("d1", "s1"), "d1#10.0.0.1", "OUTBOUND", Decimal("0"))]
    assert lbl == "MALICIOUS"
    assert counts == {"BENIGN": 9, "MALICIOUS": 1, "UNKNOWN": 0}

    # Verify via full evaluate_capture with tiny max_evidence_ids=3
    cfg = AnalyticsConfig(window_seconds=300, max_evidence_ids=3, d3_min_history_windows=1)
    rep = evaluate_capture(
        obs,
        gt,
        capture_id="trunc-test",
        protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
        config=cfg,
        measure_memory=False,
    )
    d3_m = rep.metrics_by_detector[NodeDegreeAnomalyDetector.DETECTOR_ID]
    assert d3_m["evaluation_unit"] == EvaluationUnit.NODE_WINDOW.value
    # 10.0.0.1 OUTBOUND + the 1 destination INBOUND are MALICIOUS -> at least 2 malicious node-windows!
    assert d3_m["class_balance"]["malicious"] == 2


# ---------------------------------------------------------------------------
# 5. Deterministic Synthetic Fixtures, UNKNOWN Exclusion & Unit Separation
# ---------------------------------------------------------------------------

def test_deterministic_pilot_fixtures_end_to_end_and_unknown_exclusion():
    obs, gt = build_deterministic_pilot_fixtures()
    cfg = AnalyticsConfig(window_seconds=300)

    rep1 = evaluate_capture(
        obs,
        gt,
        capture_id="pilot-synthetic-1",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        config=cfg,
        measure_memory=True,
    )
    rep2 = evaluate_capture(
        list(reversed(obs)),
        gt,
        capture_id="pilot-synthetic-1",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        config=cfg,
        measure_memory=False,
    )

    # Exact metric determinism regardless of input ordering
    assert rep1.metrics_by_detector == rep2.metrics_by_detector
    assert rep1.split_plan == rep2.split_plan
    assert rep1.config_fingerprint == cfg.config_fingerprint()
    assert rep1.throughput_events_per_sec > 0.0
    assert rep1.peak_memory_bytes > 0

    # Baseline must be clean benign (0 malicious)
    assert rep1.split_plan["split_event_counts"]["baseline"]["MALICIOUS"] == 0
    assert rep1.split_plan["split_event_counts"]["validation"]["MALICIOUS"] > 0
    assert rep1.split_plan["split_event_counts"]["test"]["MALICIOUS"] > 0

    # Strict unit separation
    d1 = rep1.metrics_by_detector[NewConnectionDetector.DETECTOR_ID]
    d2 = rep1.metrics_by_detector[RareConnectionDetector.DETECTOR_ID]
    b0_burst = rep1.metrics_by_detector[StaticPerFlowBurstBaseline.DETECTOR_ID]
    d3 = rep1.metrics_by_detector[NodeDegreeAnomalyDetector.DETECTOR_ID]
    b0_deg = rep1.metrics_by_detector[StaticNodeDegreeBaseline.DETECTOR_ID]
    b0_rate = rep1.metrics_by_detector[StaticFlowRateBaseline.DETECTOR_ID]

    assert d1["evaluation_unit"] == d2["evaluation_unit"] == b0_burst["evaluation_unit"] == "FLOW_EDGE"
    assert d3["evaluation_unit"] == b0_deg["evaluation_unit"] == "NODE_WINDOW"
    assert b0_rate["evaluation_unit"] == "SOURCE_WINDOW"

    # UNKNOWN / Background flows explicitly excluded from binary counts
    assert d1["excluded_counts"]["unknown_background"] > 0
    assert d1["tp"] + d1["fp"] + d1["tn"] + d1["fn"] == (
        d1["class_balance"]["malicious"] + d1["class_balance"]["benign"]
    )

    # Verify D1 catches C2 + scan (high recall) AND captures the realistic benign mirror drift FP!
    assert d1["tp"] >= 16
    assert d1["fp"] == 1
    assert d1["top_false_positives"][0]["ground_truth_detailed_label"] == "BenignNewMirrorDrift"
    assert d1["average_precision"] is not None and d1["average_precision"] > 0.8

    # Verify D2 catches the rare malicious callback (TP >= 1) and tracks deferred unseen edges
    assert d2["tp"] >= 1
    assert d2["excluded_counts"]["d2_unseen_deferred"] >= 16

    # Verify D3 catches the horizontal fan-out scan spike with zero FP!
    assert d3["tp"] >= 1
    assert d3["fp"] == 0
    assert d3["false_findings_per_ip_day"] == 0.0


# ---------------------------------------------------------------------------
# 6. Single-Class Protocols Honesty (None for Undefined Metrics)
# ---------------------------------------------------------------------------

def test_single_class_protocols_return_none_for_undefined_metrics():
    # A. Benign-only capture -> BENIGN_ONLY_FPR
    benign_lines = [
        json.dumps(
            {
                "ts": str(1000 + i * 30),
                "uid": f"CBen{i:03d}",
                "id.orig_h": "10.0.0.1",
                "id.orig_p": 40000 + i,
                "id.resp_h": "10.0.0.2",
                "id.resp_p": 443,
                "proto": "tcp",
                "duration": "0.5",
            }
        )
        for i in range(20)
    ]
    ben_obs = list(iter_zeek_conn_lines(benign_lines, sensor_id="s1", routing_domain_id="ben"))
    ben_gt = {
        o.observation_id: GroundTruthRecord("ben", o.observation_id, "Benign", "BENIGN", None, idx)
        for idx, o in enumerate(ben_obs, 1)
    }
    rep_ben = evaluate_capture(
        ben_obs,
        ben_gt,
        capture_id="ben",
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        measure_memory=False,
    )
    d1_ben = rep_ben.metrics_by_detector[NewConnectionDetector.DETECTOR_ID]
    assert d1_ben["precision"] is None
    assert d1_ben["recall"] is None
    assert d1_ben["f1"] is None
    assert d1_ben["average_precision"] is None
    assert d1_ben["fpr"] is not None
    assert "NO_MALICIOUS_CLASS" in d1_ben["limitations"]

    # B. Malicious-only burst -> SINGLE_CLASS_STRESS_PROBE
    mal_gt = {
        o.observation_id: GroundTruthRecord("mal", o.observation_id, "Malicious", "MALICIOUS", "Scan", idx)
        for idx, o in enumerate(ben_obs, 1)
    }
    rep_mal = evaluate_capture(
        ben_obs,
        mal_gt,
        capture_id="mal",
        protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
        measure_memory=False,
    )
    d1_mal = rep_mal.metrics_by_detector[NewConnectionDetector.DETECTOR_ID]
    assert d1_mal["precision"] is None
    assert d1_mal["fpr"] is None
    assert d1_mal["false_findings_per_ip_day"] is None
    assert d1_mal["average_precision"] is None
    assert d1_mal["f1"] is None
    assert d1_mal["recall"] is not None
    assert "NO_BENIGN_CLASS_NO_SPLIT_POSSIBLE" in d1_mal["limitations"]


# ---------------------------------------------------------------------------
# 7. Phase 6B-1: D3 Min-Delta Floor Non-Bypass & AP Ranking Integrity
# ---------------------------------------------------------------------------

def test_d3_min_delta_guard_cannot_be_bypassed_by_validation_sweep_or_low_threshold():
    """Verify validation threshold sweeps and low alternative thresholds never bypass D3 min_delta."""
    # 1. Defense-in-depth unit check on _is_finding_predicted_anomalous even with tampered non-zero score
    gated_by_reason = AnomalyFinding(
        detector_id=NodeDegreeAnomalyDetector.DETECTOR_ID,
        subject_type="NODE_INBOUND_DEGREE",
        subject_id="dom#31.13.67.35",
        routing_domain_id="dom",
        sensor_id="s1",
        window_start=Decimal("81000"),
        window_end=Decimal("81300"),
        observed_value=1.0,
        historical_reference={"direction": "INBOUND", "below_min_delta_floor": False},
        anomaly_score=215.0,
        is_anomalous=False,
        reason_code=AnomalyReasonCode.DEGREE_BELOW_MIN_DELTA_FLOOR,
        supporting_observation_ids=("obs-1",),
        total_supporting_observations=1,
        data_quality_limitations=(),
        config_fingerprint="0" * 64,
    )
    assert _is_finding_predicted_anomalous(gated_by_reason, threshold=0.0001) is False

    gated_by_flag = replace(
        gated_by_reason,
        reason_code=AnomalyReasonCode.DEGREE_WITHIN_BASELINE,
        historical_reference={"direction": "INBOUND", "below_min_delta_floor": True},
    )
    assert _is_finding_predicted_anomalous(gated_by_flag, threshold=0.0001) is False

    # Defense-in-depth on _score_finding_split: tampered high score on gated benign finding
    # MUST be zeroed in eff_score so it cannot outrank a true positive in Average Precision.
    true_spike = replace(
        gated_by_reason,
        subject_id="dom#10.0.0.1",
        observed_value=10.0,
        historical_reference={"direction": "OUTBOUND", "below_min_delta_floor": False},
        anomaly_score=5.0,
        is_anomalous=True,
        reason_code=AnomalyReasonCode.DEGREE_ROBUST_ZSCORE_EXCEEDED,
    )
    tampered_metrics = _score_finding_split(
        detector_id=NodeDegreeAnomalyDetector.DETECTOR_ID,
        evaluation_unit=EvaluationUnit.NODE_WINDOW,
        split_name="test",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        findings_with_labels=[
            (gated_by_reason, "BENIGN", "Benign", None),
            (true_spike, "MALICIOUS", "Malicious", "Scan"),
        ],
        threshold=0.0001,
        threshold_selection_status="TEST_LOW_THRESHOLD",
        threshold_selection_detail={},
        missing_timestamp_or_end_count=0,
    )
    assert tampered_metrics.tp == 1
    assert tampered_metrics.fp == 0
    assert tampered_metrics.average_precision == pytest.approx(1.0)

    # 2. End-to-end capture with zero-streak benign delta=1, malicious delta=1, and real delta=5 scan
    lines: List[str] = []
    specs: List[tuple[str, str]] = []  # (raw_lbl, norm_lbl)
    uid = 0

    def _add(ts: int, src: str, dst: str, raw_lbl: str, norm_lbl: str) -> None:
        nonlocal uid
        uid += 1
        lines.append(
            json.dumps(
                {
                    "ts": f"{ts}.0",
                    "uid": f"CD3Guard{uid:05d}",
                    "id.orig_h": src,
                    "id.orig_p": 40000 + uid,
                    "id.resp_h": dst,
                    "id.resp_p": 443,
                    "proto": "tcp",
                    "duration": "0.1",
                }
            )
        )
        specs.append((raw_lbl, norm_lbl))

    # 15 windows of 60s: baseline(0..5), validation(6..8), test(9..14)
    # Seed quiet nodes in window 0 so they accumulate zero streaks before val/test
    _add(10, "10.0.0.10", "10.0.1.1", "Benign", "BENIGN")
    _add(11, "10.0.0.20", "10.0.2.1", "Benign", "BENIGN")
    # Background heartbeat every window so all 15 windows exist
    for w in range(15):
        _add(w * 60 + 5, "10.0.0.1", "10.0.0.2", "Benign", "BENIGN")
        _add(w * 60 + 6, "10.0.0.1", "10.0.0.3", "Benign", "BENIGN")

    # Validation (window 7): malicious zero-streak delta=1 on 10.0.0.20 + benign zero-streak delta=1 on 10.0.0.10
    # Plus a genuine delta=5 scan by 10.0.0.1
    _add(7 * 60 + 10, "10.0.0.10", "10.0.1.2", "Benign", "BENIGN")
    _add(7 * 60 + 11, "10.0.0.20", "10.0.2.2", "Malicious", "MALICIOUS")
    for k in range(5):
        _add(7 * 60 + 15 + k, "10.0.0.1", f"10.0.99.{k + 1}", "Malicious", "MALICIOUS")

    # Test (window 12): benign zero-streak delta=1 on 10.0.0.10 + genuine delta=6 scan by 10.0.0.1
    _add(12 * 60 + 10, "10.0.0.10", "10.0.1.3", "Benign", "BENIGN")
    for k in range(6):
        _add(12 * 60 + 15 + k, "10.0.0.1", f"10.0.88.{k + 1}", "Malicious", "MALICIOUS")

    obs = list(iter_zeek_conn_lines(lines, sensor_id="s1", routing_domain_id="d3-guard"))
    gt = {
        o.observation_id: GroundTruthRecord("d3-guard", o.observation_id, raw, norm, None, idx)
        for idx, (o, (raw, norm)) in enumerate(zip(obs, specs), start=1)
    }

    cfg = AnalyticsConfig(
        window_seconds=60,
        d3_min_history_windows=4,
        d3_robust_z_threshold=3.5,
        d3_zero_mad_min_delta=3,
    )
    rep = evaluate_capture(
        obs,
        gt,
        capture_id="d3-guard",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        config=cfg,
        measure_memory=False,
    )
    d3_m = rep.metrics_by_detector[NodeDegreeAnomalyDetector.DETECTOR_ID]
    # Zero-streak benign delta=1 in test MUST NOT trigger a false positive
    assert d3_m["fp"] == 0
    # Genuine delta=6 horizontal scan in test MUST be caught
    assert d3_m["tp"] >= 1
    # Eligible subset must NOT hide DEGREE_BELOW_MIN_DELTA_FLOOR as cold-start
    assert d3_m["eligible_subset_metrics"] is not None
    assert d3_m["eligible_subset_metrics"]["fp"] == 0
    assert d3_m["eligible_subset_metrics"]["tn"] >= 1
    # Genuine scan ranks strictly above all benign windows -> eligible AP == 1.0
    assert d3_m["eligible_subset_metrics"]["average_precision"] == pytest.approx(1.0)


# ---------------------------------------------------------------------------
# 8. Phase 6B-2: FPR-Budgeted Calibration, Quantile Fallback, Ties & Scope Integrity
# ---------------------------------------------------------------------------

def test_select_threshold_on_validation_fpr_budget_quantile_fallback_ties_and_small_sets():
    """Verify FPR-budgeted threshold selection handles malicious-majority collapse, quantile fallback,
    tied negative scores, small validation sets, and missing-class splits honestly."""
    # 1. Malicious-majority validation split: unconstrained F1 collapses to low threshold (51% FPR),
    #    whereas max_validation_fpr=0.01 rejects 2.0 and selects 8.0 with validation FPR <= 0.01.
    #    100 benign flows (49 at 1.0, 50 at 2.5, 1 at 7.0) + 200 malicious flows (150 at 2.0, 50 at 8.0)
    val_imbal = (
        [(1.0, False)] * 49
        + [(2.5, False)] * 50
        + [(7.0, False)]
        + [(2.0, True)] * 150
        + [(8.0, True)] * 50
    )
    t_uncon, s_uncon, d_uncon = select_threshold_on_validation(
        val_imbal, default_threshold=3.0, max_validation_fpr=None
    )
    assert s_uncon == "SELECTED_ON_VALIDATION"
    assert t_uncon == pytest.approx(2.0)  # Unconstrained maximizes F1 despite 51% FPR
    assert d_uncon["validation_fpr"] == pytest.approx(0.51)

    t_bud, s_bud, d_bud = select_threshold_on_validation(
        val_imbal, default_threshold=3.0, max_validation_fpr=0.01
    )
    assert s_bud == "SELECTED_ON_VALIDATION"
    assert t_bud == pytest.approx(8.0)
    assert d_bud["validation_fpr"] <= 0.01
    assert d_bud["fpr_budget_satisfied"] is True
    assert d_bud["validation_fpr_is_in_sample_only"] is True

    # 1b. Zero-TP within budget when default_threshold ALREADY meets budget -> MUST keep default_threshold
    #     instead of lowering below default_threshold for zero recall gain.
    val_zero_tp_default_safe = [(2.0, True)] * 5 + [(2.5, False)] * 50 + [(0.0, False)] * 50
    t_safe, s_safe, d_safe = select_threshold_on_validation(
        val_zero_tp_default_safe, default_threshold=3.0, max_validation_fpr=0.01
    )
    assert s_safe == "FALLBACK_DEFAULT_ZERO_TP_ON_VALIDATION"
    assert t_safe == pytest.approx(3.0)
    assert d_safe["validation_fpr"] == 0.0
    assert d_safe["fpr_budget_satisfied"] is True

    # 2. Quantile fallback when NO positive-TP candidate satisfies max_validation_fpr:
    #    All positives sit at 2.0 while 100 negatives sit at [0.0]*98 + [5.0, 5.0] (tied at 5.0!).
    #    With budget=0.01 (max 1 FP), threshold=5.0 would give 2/100=0.02 > 0.01 -> MUST step strictly above 5.0!
    val_tied_fallback = [(2.0, True)] * 5 + [(0.0, False)] * 98 + [(5.0, False)] * 2
    t_q, s_q, d_q = select_threshold_on_validation(
        val_tied_fallback, default_threshold=3.0, max_validation_fpr=0.01
    )
    assert s_q == "FALLBACK_FPR_BUDGET_QUANTILE"
    assert t_q > 5.0
    assert d_q["validation_fpr"] == 0.0
    assert d_q["fpr_budget_satisfied"] is True
    assert d_q["validation_fpr_is_in_sample_only"] is True

    # 3. Small validation set (5 negatives, 2 positives) with budget=0.01 -> allowed_fp = 0:
    #    All 5 negatives tied at 4.0, positives at 3.0 -> quantile fallback must exceed 4.0 (0 FP).
    val_small = [(3.0, True)] * 2 + [(4.0, False)] * 5
    t_sm, s_sm, d_sm = select_threshold_on_validation(
        val_small, default_threshold=3.0, max_validation_fpr=0.01
    )
    assert s_sm == "FALLBACK_FPR_BUDGET_QUANTILE"
    assert t_sm > 4.0
    assert d_sm["validation_fpr"] == 0.0

    # 4. No benign examples (total_neg == 0) -> safe fallback to default_threshold
    t_noben, s_noben, d_noben = select_threshold_on_validation(
        [(5.0, True), (6.0, True)], default_threshold=3.0, max_validation_fpr=0.01
    )
    assert s_noben == "FALLBACK_DEFAULT_SINGLE_OR_EMPTY_VALIDATION"
    assert t_noben == pytest.approx(3.0)
    assert d_noben["validation_fpr"] is None

    # 5. Invalid max_validation_fpr or non-finite scores/default_threshold fail closed
    for bad in (-0.01, 1.01, float("nan"), float("inf"), True):
        with pytest.raises(ValueError, match="max_validation_fpr"):
            select_threshold_on_validation(val_imbal, default_threshold=3.0, max_validation_fpr=bad)  # type: ignore[arg-type]
    for bad_score in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            select_threshold_on_validation([(bad_score, False), (1.0, True)], default_threshold=3.0, max_validation_fpr=0.01)
        with pytest.raises(ValueError):
            select_threshold_on_validation(val_imbal, default_threshold=bad_score, max_validation_fpr=0.01)

    # 6. Zero/negative default_threshold must NEVER leak through ANY fallback branch (positive threshold guarantee)
    val_all_zero = [(0.0, True)] * 5 + [(0.0, False)] * 95
    t_zero, s_zero, d_zero = select_threshold_on_validation(
        val_all_zero, default_threshold=0.0, max_validation_fpr=0.01
    )
    assert s_zero == "FALLBACK_FPR_BUDGET_QUANTILE"
    assert t_zero > 0.0
    assert d_zero["validation_fpr"] == 0.0
    assert d_zero["validation_recall"] == 0.0
    assert d_zero["fpr_budget_satisfied"] is True

    # Single-class, empty, and unconstrained zero-TP fallbacks with default_threshold <= 0.0
    for bad_def in (0.0, -2.5):
        for empty_or_single in ([], [(1.0, True)], [(1.0, False)]):
            t_sc, s_sc, d_sc = select_threshold_on_validation(
                empty_or_single, default_threshold=bad_def, max_validation_fpr=0.01
            )
            assert s_sc == "FALLBACK_DEFAULT_SINGLE_OR_EMPTY_VALIDATION"
            assert t_sc > 0.0
            assert d_sc["selected_threshold"] == t_sc
            assert d_sc["default_threshold"] == bad_def
        t_uncon_z, s_uncon_z, d_uncon_z = select_threshold_on_validation(
            val_all_zero, default_threshold=bad_def, max_validation_fpr=None
        )
        assert s_uncon_z == "FALLBACK_DEFAULT_ZERO_TP_ON_VALIDATION"
        assert t_uncon_z > 0.0
        assert d_uncon_z["validation_fpr"] == 0.0
        assert d_uncon_z["validation_recall"] == 0.0


def test_select_threshold_on_benign_calibration_ties_small_samples_and_zero_test_leakage():
    """Verify benign-only quantile calibration handles insufficient samples, ties, and zero test leakage."""
    # 1. Insufficient calibration samples -> fallback to default_threshold
    t_ins, s_ins, d_ins = select_threshold_on_benign_calibration(
        [1.0, 2.0, 9.0],
        default_threshold=3.0,
        max_calibration_fpr=0.01,
        min_calibration_samples=20,
    )
    assert s_ins == "FALLBACK_DEFAULT_INSUFFICIENT_CALIBRATION_SAMPLES"
    assert t_ins == pytest.approx(3.0)
    assert d_ins["calibration_samples"] == 3
    assert d_ins["validation_fpr_is_in_sample_only"] is True

    # 1b. Quiet benign calibration split where default_threshold ALREADY meets budget ->
    #     MUST retain default_threshold verbatim and NEVER lower below default_threshold.
    quiet_ben = [0.2] * 95 + [0.8] * 5
    t_quiet, s_quiet, d_quiet = select_threshold_on_benign_calibration(
        quiet_ben, default_threshold=3.5, max_calibration_fpr=0.01, min_calibration_samples=20
    )
    assert s_quiet == "KEPT_DEFAULT_WITHIN_CALIBRATION_FPR_BUDGET"
    assert t_quiet == pytest.approx(3.5)
    assert d_quiet["calibration_fpr"] == 0.0
    assert d_quiet["fpr_budget_satisfied"] is True

    # 2. Tied benign scores crossing budget boundary -> strictly respects in-sample calibration budget
    tied_ben = [0.0] * 98 + [6.5, 6.5]
    t_cal, s_cal, d_cal = select_threshold_on_benign_calibration(
        tied_ben, default_threshold=3.0, max_calibration_fpr=0.01, min_calibration_samples=20
    )
    assert s_cal == "SELECTED_ON_BENIGN_CALIBRATION_QUANTILE"
    assert t_cal > 6.5
    assert d_cal["calibration_fpr"] == 0.0
    assert d_cal["fpr_budget_satisfied"] is True

    # 2b. Invalid benign_calibration_frac, None budget, non-finite scores, and zero default_threshold fail safely
    with pytest.raises(ValueError, match="benign_calibration_frac"):
        plan_chronological_split(
            [],
            {},
            capture_id="bad-cal",
            protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
            baseline_frac=0.6,
            benign_calibration_frac=0.4,
        )
    with pytest.raises(ValueError, match="max_calibration_fpr"):
        select_threshold_on_benign_calibration([1.0] * 30, default_threshold=3.0, max_calibration_fpr=None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        select_threshold_on_benign_calibration([float("inf")] + [1.0] * 29, default_threshold=3.0, max_calibration_fpr=0.01)
    t_zcal, s_zcal, d_zcal = select_threshold_on_benign_calibration(
        [0.0] * 50, default_threshold=0.0, max_calibration_fpr=0.01, min_calibration_samples=20
    )
    assert s_zcal == "SELECTED_ON_BENIGN_CALIBRATION_QUANTILE"
    assert t_zcal > 0.0
    assert d_zcal["calibration_fp"] == 0
    assert d_zcal["calibration_fpr"] == 0.0

    # Empty / insufficient-sample benign calibration fallback with default_threshold <= 0.0 must stay > 0.0
    for bad_def in (0.0, -1.5):
        for small_scores in ([], [0.0, 0.0, 0.0]):
            t_ins_z, s_ins_z, d_ins_z = select_threshold_on_benign_calibration(
                small_scores, default_threshold=bad_def, max_calibration_fpr=0.01, min_calibration_samples=20
            )
            assert s_ins_z == "FALLBACK_DEFAULT_INSUFFICIENT_CALIBRATION_SAMPLES"
            assert t_ins_z > 0.0
            assert d_ins_z["selected_threshold"] == t_ins_z
            assert d_ins_z["calibration_fp"] == 0

    # 2c. 2-window BENIGN_ONLY_FPR with benign_calibration_frac > 0 degrades cleanly to 2-way split
    #     instead of starving baseline to 0 events
    two_win_lines = [
        json.dumps(
            {
                "ts": f"{(0 if i < 10 else 60) + (i % 10)}.0",
                "uid": f"TW{i:03d}",
                "id.orig_h": "10.0.0.1",
                "id.orig_p": 40000 + i,
                "id.resp_h": "10.0.1.1",
                "id.resp_p": 443,
                "proto": "tcp",
                "duration": "0.1",
            }
        )
        for i in range(20)
    ]
    tw_obs = list(iter_zeek_conn_lines(two_win_lines, sensor_id="s1", routing_domain_id="tw"))
    tw_gt = {
        o.observation_id: GroundTruthRecord("tw", o.observation_id, "Benign", "BENIGN", None, idx)
        for idx, o in enumerate(tw_obs, 1)
    }
    tw_events, _ = OfflineReplayAdapter().adapt(tw_obs)
    tw_plan = plan_chronological_split(
        tw_events,
        tw_gt,
        capture_id="tw",
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        window_seconds=60,
        baseline_frac=0.4,
        benign_calibration_frac=0.25,
    )
    assert "INSUFFICIENT_WINDOWS_FOR_BENIGN_CALIBRATION_SPLIT" in tw_plan.limitations
    assert tw_plan.split_event_counts["baseline"]["total"] == 10
    assert tw_plan.split_event_counts["test"]["total"] == 10

    # 2c-bis. >=3 unique windows with heavily skewed event counts (1 in W0, 1 in W1, 100 in W2):
    #         window-boundary alignment cannot split W2, so calibration slice is empty -> explicit limitation
    #         and safe fallback to default_threshold without breaking window alignment.
    skewed_lines = [
        json.dumps({"ts": "5.0", "uid": "SKW0", "id.orig_h": "10.0.0.1", "id.orig_p": 40000, "id.resp_h": "10.0.1.1", "id.resp_p": 443, "proto": "tcp", "duration": "0.1"}),
        json.dumps({"ts": "65.0", "uid": "SKW1", "id.orig_h": "10.0.0.1", "id.orig_p": 40001, "id.resp_h": "10.0.1.1", "id.resp_p": 443, "proto": "tcp", "duration": "0.1"}),
    ] + [
        json.dumps(
            {
                "ts": f"{120 + (i % 50)}.{(i // 50)}",
                "uid": f"SKW2_{i:03d}",
                "id.orig_h": "10.0.0.1",
                "id.orig_p": 41000 + i,
                "id.resp_h": "10.0.1.2",
                "id.resp_p": 443,
                "proto": "tcp",
                "duration": "0.1",
            }
        )
        for i in range(100)
    ]
    sk_obs = list(iter_zeek_conn_lines(skewed_lines, sensor_id="s1", routing_domain_id="skw"))
    sk_gt = {
        o.observation_id: GroundTruthRecord("skw", o.observation_id, "Benign", "BENIGN", None, idx)
        for idx, o in enumerate(sk_obs, 1)
    }
    sk_rep = evaluate_capture(
        sk_obs,
        sk_gt,
        capture_id="skw",
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        config=AnalyticsConfig(window_seconds=60),
        baseline_frac=0.4,
        benign_calibration_frac=0.25,
        min_benign_calibration_samples=10,
        max_validation_fpr=0.01,
        measure_memory=False,
    )
    assert "EMPTY_BENIGN_CALIBRATION_SPLIT_FALLBACK_DEFAULT" in sk_rep.split_plan["limitations"]
    assert sk_rep.split_plan["split_event_counts"]["baseline"]["total"] == 2
    assert sk_rep.split_plan["split_event_counts"].get("validation", {}).get("total", 0) == 0
    assert sk_rep.split_plan["split_event_counts"]["test"]["total"] == 100
    for det_id, det_m in sk_rep.metrics_by_detector.items():
        assert det_m["threshold_selection_status"] == "FALLBACK_DEFAULT_INSUFFICIENT_CALIBRATION_SAMPLES"
        assert det_m["threshold_used"] > 0.0

    # 2d. evaluate_capture fails closed if benign_calibration_frac > 0 with max_validation_fpr=None
    with pytest.raises(ValueError, match="max_validation_fpr"):
        evaluate_capture(
            tw_obs,
            tw_gt,
            capture_id="tw-bad",
            protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
            benign_calibration_frac=0.25,
            max_validation_fpr=None,
            measure_memory=False,
        )

    # 3. End-to-end 3-way chronological BENIGN_ONLY_FPR split (baseline/calibration/test) zero-leakage proof:
    #    Changing test-period traffic MUST NOT change the threshold selected on the calibration split!
    def _build_benign_stream(test_extra_dst: str):
        lines: List[str] = []
        uid = 0
        # 15 windows of 60s; 5 flows/window = 75 flows (baseline ~30, calibration ~15..20, test ~25)
        for w in range(15):
            for i in range(6):
                uid += 1
                dst = f"10.0.1.{(i % 3) + 1}"
                if w >= 10 and i == 5:
                    dst = test_extra_dst
                lines.append(
                    json.dumps(
                        {
                            "ts": f"{w * 60 + 5 + i}.0",
                            "uid": f"CB3W{uid:05d}",
                            "id.orig_h": "10.0.0.1",
                            "id.orig_p": 40000 + uid,
                            "id.resp_h": dst,
                            "id.resp_p": 443,
                            "proto": "tcp",
                            "duration": "0.1",
                        }
                    )
                )
        obs = list(iter_zeek_conn_lines(lines, sensor_id="s1", routing_domain_id="ben3w"))
        gt = {
            o.observation_id: GroundTruthRecord("ben3w", o.observation_id, "Benign", "BENIGN", None, idx)
            for idx, o in enumerate(obs, 1)
        }
        return obs, gt

    obs_a, gt_a = _build_benign_stream("10.0.1.2")
    obs_b, gt_b = _build_benign_stream("10.0.99.99")

    rep_a = evaluate_capture(
        obs_a,
        gt_a,
        capture_id="ben3w-a",
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        config=AnalyticsConfig(window_seconds=60, d2_min_global_history=5, d2_min_source_support=5),
        baseline_frac=0.4,
        benign_calibration_frac=0.25,
        min_benign_calibration_samples=10,
        max_validation_fpr=0.05,
        measure_memory=False,
    )
    rep_b = evaluate_capture(
        obs_b,
        gt_b,
        capture_id="ben3w-b",
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        config=AnalyticsConfig(window_seconds=60, d2_min_global_history=5, d2_min_source_support=5),
        baseline_frac=0.4,
        benign_calibration_frac=0.25,
        min_benign_calibration_samples=10,
        max_validation_fpr=0.05,
        measure_memory=False,
    )
    assert rep_a.split_plan["split_event_counts"]["validation"]["BENIGN"] >= 10
    assert rep_a.split_plan["split_event_counts"]["test"]["BENIGN"] >= 10
    for det_id in rep_a.metrics_by_detector:
        assert (
            rep_a.metrics_by_detector[det_id]["threshold_used"]
            == rep_b.metrics_by_detector[det_id]["threshold_used"]
        )


def test_d2_multicast_suppression_preserves_denominators_and_cannot_be_bypassed():
    """Suppressed multicast flows MUST remain in binary denominators (malicious -> FN) and resist low thresholds."""
    # 1. Defense-in-depth: tampered high score on NON_UNICAST_SCOPE_SUPPRESSED cannot bypass threshold sweep or AP
    suppressed_finding = AnomalyFinding(
        detector_id=RareConnectionDetector.DETECTOR_ID,
        subject_type="DIRECTED_EDGE",
        subject_id="dom#10.0.0.1->dom#224.0.0.252",
        routing_domain_id="dom",
        sensor_id="s1",
        window_start=Decimal("0"),
        window_end=Decimal("300"),
        observed_value=0.0,
        historical_reference={"scope_suppressed": True},
        anomaly_score=11.5,
        is_anomalous=False,
        reason_code=AnomalyReasonCode.NON_UNICAST_SCOPE_SUPPRESSED,
        supporting_observation_ids=("obs-mcast",),
        total_supporting_observations=1,
        data_quality_limitations=(),
        config_fingerprint="0" * 64,
    )
    assert _is_finding_predicted_anomalous(suppressed_finding, threshold=0.0001) is False
    true_rare = replace(
        suppressed_finding,
        subject_id="dom#10.0.0.1->dom#10.0.9.10",
        historical_reference={"scope_suppressed": False},
        anomaly_score=5.0,
        is_anomalous=True,
        reason_code=AnomalyReasonCode.RARE_DIRECTED_EDGE,
    )
    # Include a suppressed MALICIOUS multicast flow -> MUST count honestly as FN in denominator!
    m = _score_finding_split(
        detector_id=RareConnectionDetector.DETECTOR_ID,
        evaluation_unit=EvaluationUnit.FLOW_EDGE,
        split_name="test",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        findings_with_labels=[
            (suppressed_finding, "BENIGN", "Benign", "Multicast"),
            (suppressed_finding, "MALICIOUS", "Malicious", "MaliciousMulticast"),
            (true_rare, "MALICIOUS", "Malicious", "RareCallback"),
        ],
        threshold=0.0001,
        threshold_selection_status="TEST_LOW_THRESHOLD",
        threshold_selection_detail={},
        missing_timestamp_or_end_count=0,
    )
    assert m.tp == 1
    assert m.fn == 1  # Suppressed malicious multicast MUST count as FN, never dropped!
    assert m.fp == 0
    assert m.tn == 1  # Suppressed benign multicast stays in TN denominator!
    assert m.tp + m.fp + m.tn + m.fn == 3
    assert m.excluded_counts["scope_suppressed"] == 2
    assert m.recall == pytest.approx(0.5)

    # 2. End-to-end check: denominator count under SUPPRESS_LINK_LOCAL_MULTICAST == denominator under INCLUDE_ALL
    obs, gt = build_deterministic_pilot_fixtures()
    # Replace one test BENIGN flow's dst with 224.0.0.252 via fresh synthetic capture containing labeled multicast
    lines = []
    specs = []
    for i in range(40):
        is_mcast = i >= 35
        is_mal = i == 39
        lines.append(
            json.dumps(
                {
                    "ts": f"{1000 + i * 20}.0",
                    "uid": f"CMDenom{i:03d}",
                    "id.orig_h": "10.0.0.1",
                    "id.orig_p": 40000 + i,
                    "id.resp_h": "224.0.0.252" if is_mcast else f"10.0.1.{(i % 2) + 1}",
                    "id.resp_p": 5355 if is_mcast else 443,
                    "proto": "udp" if is_mcast else "tcp",
                    "duration": "0.1",
                }
            )
        )
        specs.append(("Malicious" if is_mal else "Benign", "MALICIOUS" if is_mal else "BENIGN"))
    m_obs = list(iter_zeek_conn_lines(lines, sensor_id="s1", routing_domain_id="md"))
    m_gt = {
        o.observation_id: GroundTruthRecord("md", o.observation_id, raw, norm, None, idx)
        for idx, (o, (raw, norm)) in enumerate(zip(m_obs, specs), 1)
    }
    r_inc = evaluate_capture(
        m_obs,
        m_gt,
        capture_id="md-inc",
        protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
        config=AnalyticsConfig(d2_address_scope_policy=AddressScopePolicy.INCLUDE_ALL),
        measure_memory=False,
    )
    r_sup = evaluate_capture(
        m_obs,
        m_gt,
        capture_id="md-sup",
        protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
        config=AnalyticsConfig(d2_address_scope_policy=AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST),
        measure_memory=False,
    )
    d2_inc = r_inc.metrics_by_detector[RareConnectionDetector.DETECTOR_ID]
    d2_sup = r_sup.metrics_by_detector[RareConnectionDetector.DETECTOR_ID]
    assert (d2_inc["tp"] + d2_inc["fp"] + d2_inc["tn"] + d2_inc["fn"]) == (
        d2_sup["tp"] + d2_sup["fp"] + d2_sup["tn"] + d2_sup["fn"]
    ) == 40
    assert d2_sup["excluded_counts"]["scope_suppressed"] == 5
    assert d2_sup["fn"] >= 1  # The malicious multicast flow is counted as FN, never excluded!


def test_pilot_cli_fixtures_and_streaming_benchmark_smoke(tmp_path):
    """Verify scripts/run_anomaly_pilot.py supports both --mode fixtures and --mode benchmark-streaming."""
    import scripts.run_anomaly_pilot as pilot_cli

    fx_out = tmp_path / "fixtures_report.json"
    rc_fx = pilot_cli.main(["--mode", "fixtures", "--output-json", str(fx_out)])
    assert rc_fx == 0
    fx_payload = json.loads(fx_out.read_text(encoding="utf-8"))
    assert "fixtures" in fx_payload
    assert "fixtures_legacy_unconstrained" in fx_payload
    assert fx_payload["fixtures"]["capture_id"] == "pilot-synthetic-1"

    bench_out = tmp_path / "bench_report.json"
    rc_b = pilot_cli.main(
        [
            "--mode",
            "benchmark-streaming",
            "--benchmark-source",
            "fixtures",
            "--output-json",
            str(bench_out),
        ]
    )
    assert rc_b == 0
    b_payload = json.loads(bench_out.read_text(encoding="utf-8"))
    workloads = b_payload["streaming_benchmark"]["workloads"]
    assert len(workloads) == 1
    w = workloads[0]
    assert w["workload_id"] == "pilot-synthetic-1"
    assert w["ingestion_and_ordering"]["accepted_events"] == 387
    po = w["pipeline_only"]
    assert po["output_equivalence_run_anom_vs_run_all"] is True
    assert po["output_equivalence_stream_vs_run_all"] is True
    assert po["stream_anomalous_only"]["completed"] is True
    assert po["stream_anomalous_only"]["peak_memory_bytes"] < po["run_all"]["peak_memory_bytes"]


# ---------------------------------------------------------------------------
# 10. F08 — Fail-Closed Duplicate observation_id Rejection in Offline Evaluation
# ---------------------------------------------------------------------------

def _make_labeled_jsonl_row(
    *,
    ts: str,
    uid: str,
    src_ip: str = "10.20.0.1",
    src_port: int = 41000,
    dst_ip: str = "10.20.1.1",
    dst_port: int = 443,
    proto: str = "tcp",
    duration: str | None = "0.5",
    label: str = "Benign",
    detailed_label: str | None = None,
) -> str:
    row: Dict[str, object] = {
        "ts": ts,
        "uid": uid,
        "id.orig_h": src_ip,
        "id.orig_p": src_port,
        "id.resp_h": dst_ip,
        "id.resp_p": dst_port,
        "proto": proto,
        "label": label,
    }
    if duration is not None:
        row["duration"] = duration
    if detailed_label is not None:
        row["detailedlabel"] = detailed_label
    return json.dumps(row)


def test_load_single_capture_rejects_identical_and_conflicting_duplicate_observation_ids(tmp_path):
    """F08: _load_single_capture rejects repeated observation_ids before building gt_map without leaking labels/raw data."""
    import scripts.run_anomaly_pilot as pilot_cli

    # 1. Identical duplicate records (same telemetry and identical label/detailed_label)
    identical_lines = [
        _make_labeled_jsonl_row(ts="1725148800.1", uid="CDupIdent01", label="Benign", detailed_label="SecretIdentDetail"),
        _make_labeled_jsonl_row(ts="1725148805.1", uid="CUnique01", label="Benign", detailed_label="OtherDetail"),
        _make_labeled_jsonl_row(ts="1725148800.1", uid="CDupIdent01", label="Benign", detailed_label="SecretIdentDetail"),
    ]
    ident_log = tmp_path / "dup_identical.conn-labeled.log"
    ident_log.write_text("\n".join(identical_lines) + "\n", encoding="utf-8")
    expected_oid = list(iter_zeek_labeled_conn_lines([identical_lines[0]], capture_id="cap-ident"))[0].observation_id

    with pytest.raises(ValueError) as exc_ident:
        pilot_cli._load_single_capture(ident_log, "cap-ident")
    msg_ident = str(exc_ident.value)
    assert "duplicate" in msg_ident.lower()
    assert "1 duplicate record(s)" in msg_ident
    assert "1 unique observation_id(s)" in msg_ident
    assert expected_oid in msg_ident
    for forbidden in ("Benign", "BENIGN", "SecretIdentDetail", "CDupIdent01", "10.20.0.1", "10.20.1.1"):
        assert forbidden not in msg_ident

    # 2. Conflicting label duplicate (Benign vs Malicious)
    conflicting_label_lines = [
        _make_labeled_jsonl_row(ts="1725148800.1", uid="CDupConflict01", label="Benign", detailed_label="CleanTag"),
        _make_labeled_jsonl_row(ts="1725148800.1", uid="CDupConflict01", label="Malicious", detailed_label="SecretAttackTag"),
    ]
    conflict_log = tmp_path / "dup_conflict.conn-labeled.log"
    conflict_log.write_text("\n".join(conflicting_label_lines) + "\n", encoding="utf-8")
    conflict_oid = list(iter_zeek_labeled_conn_lines([conflicting_label_lines[0]], capture_id="cap-conflict"))[0].observation_id

    with pytest.raises(ValueError) as exc_conflict:
        pilot_cli._load_single_capture(conflict_log, "cap-conflict")
    msg_conflict = str(exc_conflict.value)
    assert "1 duplicate record(s)" in msg_conflict
    assert "1 unique observation_id(s)" in msg_conflict
    assert conflict_oid in msg_conflict
    for forbidden in ("Benign", "Malicious", "BENIGN", "MALICIOUS", "CleanTag", "SecretAttackTag", "CDupConflict01", "10.20.0.1"):
        assert forbidden not in msg_conflict

    # 3. Conflicting detailed_label duplicate (same normalized label, different detailed_label)
    detail_lines = [
        _make_labeled_jsonl_row(ts="1725148810.1", uid="CDupDetail01", label="Malicious", detailed_label="DetailAlpha"),
        _make_labeled_jsonl_row(ts="1725148810.1", uid="CDupDetail01", label="Malicious", detailed_label="DetailBeta"),
    ]
    detail_log = tmp_path / "dup_detail.conn-labeled.log"
    detail_log.write_text("\n".join(detail_lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError) as exc_detail:
        pilot_cli._load_single_capture(detail_log, "cap-detail")
    msg_detail = str(exc_detail.value)
    assert "1 duplicate record(s)" in msg_detail
    assert "DetailAlpha" not in msg_detail
    assert "DetailBeta" not in msg_detail

    # 4. Same observation_id with different duration
    duration_lines = [
        _make_labeled_jsonl_row(ts="1725148820.0", uid="CDupDur01", duration="0.5", label="Benign"),
        _make_labeled_jsonl_row(ts="1725148820.0", uid="CDupDur01", duration="900.0", label="Malicious"),
    ]
    dur_log = tmp_path / "dup_duration.conn-labeled.log"
    dur_log.write_text("\n".join(duration_lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError) as exc_dur:
        pilot_cli._load_single_capture(dur_log, "cap-dur")
    msg_dur = str(exc_dur.value)
    assert "1 duplicate record(s)" in msg_dur
    assert "900.0" not in msg_dur
    assert "Malicious" not in msg_dur

    # 4b. Zeek ASCII TSV duplicate (CTU trailing space-delimited label columns)
    tsv_lines = [
        "#separator \\x09",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\ttunnel_parents   label   detailed-label",
        "1725148830.0\tCDupTsv01\t10.20.0.1\t41000\t10.20.1.1\t443\ttcp\t0.5\t(empty)   Benign   TsvClean",
        "1725148830.0\tCDupTsv01\t10.20.0.1\t41000\t10.20.1.1\t443\ttcp\t0.5\t(empty)   Malicious   TsvAttack",
    ]
    tsv_log = tmp_path / "dup_tsv.conn-labeled.log"
    tsv_log.write_text("\n".join(tsv_lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError) as exc_tsv:
        pilot_cli._load_single_capture(tsv_log, "cap-tsv")
    msg_tsv = str(exc_tsv.value)
    assert "1 duplicate record(s)" in msg_tsv
    assert "1 unique observation_id(s)" in msg_tsv
    for forbidden in ("Benign", "Malicious", "TsvClean", "TsvAttack", "CDupTsv01"):
        assert forbidden not in msg_tsv

    # 5. Many duplicates (> sample bound): exact counts + bounded deterministic sample of 5 IDs
    many_lines: List[str] = []
    expected_dup_oids: List[str] = []
    for i in range(8):
        base_row = _make_labeled_jsonl_row(
            ts=f"{1725148900 + i}.0",
            uid=f"CDupMany{i:02d}",
            src_port=42000 + i,
            label="Malicious" if i % 2 else "Benign",
            detailed_label=f"SecretManyDetail{i}",
        )
        oid = list(iter_zeek_labeled_conn_lines([base_row], capture_id="cap-many"))[0].observation_id
        expected_dup_oids.append(oid)
        # First 3 IDs appear 3 times (+2 duplicates each), next 5 IDs appear 2 times (+1 duplicate each)
        # Total duplicate occurrences = 3*2 + 5*1 = 11 across 8 unique observation_ids
        repeats = 3 if i < 3 else 2
        for _ in range(repeats):
            many_lines.append(base_row)
    many_lines.append(_make_labeled_jsonl_row(ts="1725149999.0", uid="CUniqueTail", label="Benign"))
    many_log = tmp_path / "dup_many.conn-labeled.log"
    many_log.write_text("\n".join(many_lines) + "\n", encoding="utf-8")

    with pytest.raises(ValueError) as exc_many:
        pilot_cli._load_single_capture(many_log, "cap-many")
    msg_many = str(exc_many.value)
    assert "11 duplicate record(s)" in msg_many
    assert "8 unique observation_id(s)" in msg_many
    assert "+3 more" in msg_many
    sorted_dup_oids = sorted(expected_dup_oids)
    for included_oid in sorted_dup_oids[:5]:
        assert included_oid in msg_many
    for omitted_oid in sorted_dup_oids[5:]:
        assert omitted_oid not in msg_many
    for forbidden in ("SecretManyDetail", "Benign", "Malicious", "CDupMany", "10.20.0.1"):
        assert forbidden not in msg_many


def test_evaluate_capture_rejects_duplicate_accepted_event_ids_before_modelling(monkeypatch):
    """F08: evaluate_capture rejects duplicate accepted event IDs (including cross-split duration pairs) before modelling/scoring."""
    import src.anomaly.evaluation as eval_mod

    # 1. Cross-split duplicate: same observation_id with different duration landing in baseline (W0) vs test (W2)
    base_ts = 1725148800  # multiple of 60
    raw_lines = [
        json.dumps({
            "ts": f"{base_ts + 5}.0",
            "uid": "CDupCrossSplit",
            "id.orig_h": "10.30.0.1",
            "id.orig_p": 45000,
            "id.resp_h": "10.30.1.1",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": "1.0",  # availability_time = base_ts + 6 -> window 0 (baseline)
        }),
        json.dumps({
            "ts": f"{base_ts + 65}.0",
            "uid": "CValFlow",
            "id.orig_h": "10.30.0.1",
            "id.orig_p": 45001,
            "id.resp_h": "10.30.1.2",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": "1.0",  # window 1 (validation)
        }),
        json.dumps({
            "ts": f"{base_ts + 5}.0",
            "uid": "CDupCrossSplit",
            "id.orig_h": "10.30.0.1",
            "id.orig_p": 45000,
            "id.resp_h": "10.30.1.1",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": "150.0",  # availability_time = base_ts + 155 -> window 2 (test)
        }),
        json.dumps({
            "ts": f"{base_ts + 130}.0",
            "uid": "CTestFlow",
            "id.orig_h": "10.30.0.1",
            "id.orig_p": 45002,
            "id.resp_h": "10.30.1.3",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": "1.0",  # window 2 (test)
        }),
    ]
    obs = list(iter_zeek_conn_lines(raw_lines, sensor_id="s1", routing_domain_id="dup-dom"))
    # Sanity check: the two duration variants truly share one observation_id across different windows
    assert obs[0].observation_id == obs[2].observation_id
    assert obs[0].end_epoch == Decimal(f"{base_ts + 6}.0")
    assert obs[2].end_epoch == Decimal(f"{base_ts + 155}.0")

    gt_map = {
        obs[0].observation_id: GroundTruthRecord("cap-split", obs[0].observation_id, "SecretRawLabel", "MALICIOUS", "SecretDetail", 1),
        obs[1].observation_id: GroundTruthRecord("cap-split", obs[1].observation_id, "Benign", "BENIGN", None, 2),
        obs[3].observation_id: GroundTruthRecord("cap-split", obs[3].observation_id, "Benign", "BENIGN", None, 4),
    }

    def _forbid_call(*args, **kwargs):
        raise AssertionError("Modelling or split planning must not execute when duplicate observation_ids are present")

    monkeypatch.setattr(eval_mod, "plan_chronological_split", _forbid_call)
    monkeypatch.setattr(eval_mod, "NewConnectionDetector", _forbid_call)
    monkeypatch.setattr(eval_mod, "RareConnectionDetector", _forbid_call)
    monkeypatch.setattr(eval_mod, "NodeDegreeAnomalyDetector", _forbid_call)

    was_tracing_before = tracemalloc.is_tracing()
    with pytest.raises(ValueError) as exc_split:
        evaluate_capture(
            obs,
            gt_map,
            capture_id="cap-split",
            protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
            config=AnalyticsConfig(window_seconds=60),
            measure_memory=True,
        )
    assert tracemalloc.is_tracing() == was_tracing_before
    msg_split = str(exc_split.value)
    assert "1 duplicate event(s)" in msg_split
    assert "1 unique observation_id(s)" in msg_split
    assert obs[0].observation_id in msg_split
    for forbidden in ("SecretRawLabel", "MALICIOUS", "SecretDetail", "CDupCrossSplit", "10.30.0.1", "150.0"):
        assert forbidden not in msg_split

    # 2. Identical duplicate observations passed directly to evaluate_capture
    ident_obs = [obs[1], obs[1], obs[3]]
    with pytest.raises(ValueError) as exc_ident:
        evaluate_capture(
            ident_obs,
            gt_map,
            capture_id="cap-direct-ident",
            protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
            config=AnalyticsConfig(window_seconds=60),
            measure_memory=False,
        )
    msg_ident = str(exc_ident.value)
    assert "1 duplicate event(s)" in msg_ident
    assert "1 unique observation_id(s)" in msg_ident
    assert obs[1].observation_id in msg_ident

    # 3. Many duplicated accepted events (> sample bound): exact counts + bounded sample of 5 IDs
    many_raw = [
        json.dumps({
            "ts": f"{base_ts + i * 10}.0",
            "uid": f"CDupEv{i:02d}",
            "id.orig_h": "10.30.0.1",
            "id.orig_p": 46000 + i,
            "id.resp_h": "10.30.1.9",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": "1.0",
        })
        for i in range(7)
    ]
    base_many_obs = list(iter_zeek_conn_lines(many_raw, sensor_id="s1", routing_domain_id="dup-dom"))
    # First 2 repeated 3x (+2 each), remaining 5 repeated 2x (+1 each) => 9 duplicate events across 7 unique IDs
    many_obs = []
    for idx, o in enumerate(base_many_obs):
        many_obs.extend([o] * (3 if idx < 2 else 2))
    many_gt = {
        o.observation_id: GroundTruthRecord("cap-many-ev", o.observation_id, "Benign", "BENIGN", "SecretEvDetail", idx)
        for idx, o in enumerate(base_many_obs, start=1)
    }
    with pytest.raises(ValueError) as exc_many:
        evaluate_capture(
            many_obs,
            many_gt,
            capture_id="cap-many-ev",
            protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
            config=AnalyticsConfig(window_seconds=60),
            measure_memory=False,
        )
    msg_many = str(exc_many.value)
    assert "9 duplicate event(s)" in msg_many
    assert "7 unique observation_id(s)" in msg_many
    assert "+2 more" in msg_many
    sorted_oids = sorted(o.observation_id for o in base_many_obs)
    for oid in sorted_oids[:5]:
        assert oid in msg_many
    for oid in sorted_oids[5:]:
        assert oid not in msg_many
    assert "SecretEvDetail" not in msg_many
    assert "CDupEv" not in msg_many


def test_evaluate_capture_checks_accepted_events_only_when_duplicate_excluded_by_timestamp_policy():
    """F08: when a duplicate observation is excluded by END_TIME_REQUIRED, unique accepted events still evaluate."""
    base_ts = 1725148800
    raw_lines = [
        json.dumps({
            "ts": f"{base_ts + 5}.0",
            "uid": "CExclDup",
            "id.orig_h": "10.31.0.1",
            "id.orig_p": 47000,
            "id.resp_h": "10.31.1.1",
            "id.resp_p": 443,
            "proto": "tcp",
            # Missing duration -> excluded under END_TIME_REQUIRED
        }),
        json.dumps({
            "ts": f"{base_ts + 5}.0",
            "uid": "CExclDup",
            "id.orig_h": "10.31.0.1",
            "id.orig_p": 47000,
            "id.resp_h": "10.31.1.1",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": "1.0",  # Accepted under END_TIME_REQUIRED
        }),
    ]
    obs = list(iter_zeek_conn_lines(raw_lines, sensor_id="s1", routing_domain_id="excl-dom"))
    assert obs[0].observation_id == obs[1].observation_id
    gt = {
        obs[1].observation_id: GroundTruthRecord("cap-excl", obs[1].observation_id, "Benign", "BENIGN", None, 2)
    }

    rep = evaluate_capture(
        obs,
        gt,
        capture_id="cap-excl",
        protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
        config=AnalyticsConfig(timestamp_policy=TimestampAvailabilityPolicy.END_TIME_REQUIRED),
        measure_memory=False,
    )
    assert rep.ingestion_quality["total_input"] == 2
    assert rep.ingestion_quality["accepted"] == 1
    assert rep.ingestion_quality["excluded_missing_end_ts"] == 1
    assert rep.total_events_evaluated == 1


def test_f08_preserves_multi_capture_report_variants_streaming_manifest_and_unique_fixture_results(tmp_path):
    """F08: separate captures, report variants, manifest check, streaming parser/adapter, and unique fixture results stay unchanged."""
    import scripts.run_anomaly_pilot as pilot_cli

    # 1. Same observation_id across separate captures and report variants keeps its current meaning
    base_ts = 1725148800
    rows = [
        _make_labeled_jsonl_row(ts=f"{base_ts + 10}.0", uid="CShared01", duration="1.0", label="Benign"),
        _make_labeled_jsonl_row(ts=f"{base_ts + 70}.0", uid="CShared02", duration="1.0", label="Benign"),
        _make_labeled_jsonl_row(ts=f"{base_ts + 130}.0", uid="CShared03", duration="1.0", label="Benign"),
    ]
    cap_a_log = tmp_path / "cap_a.conn-labeled.log"
    cap_b_log = tmp_path / "cap_b.conn-labeled.log"
    cap_a_log.write_text("\n".join(rows) + "\n", encoding="utf-8")
    cap_b_log.write_text("\n".join(rows) + "\n", encoding="utf-8")

    obs_a, gt_a, _ = pilot_cli._load_single_capture(cap_a_log, "cap-alpha")
    obs_b, gt_b, _ = pilot_cli._load_single_capture(cap_b_log, "cap-alpha")
    assert [o.observation_id for o in obs_a] == [o.observation_id for o in obs_b]

    # Separate evaluate_capture calls with identical IDs and report-variant capture_ids (mismatching gt.capture_id)
    rep_var_1 = evaluate_capture(
        obs_a,
        gt_a,
        capture_id="cap-alpha__2way",
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        config=AnalyticsConfig(window_seconds=60),
        measure_memory=False,
    )
    rep_var_2 = evaluate_capture(
        obs_a,
        gt_a,
        capture_id="cap-alpha__suppress_ll_mcast",
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        config=AnalyticsConfig(
            window_seconds=60,
            d2_address_scope_policy=AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST,
        ),
        measure_memory=False,
    )
    rep_separate = evaluate_capture(
        obs_b,
        gt_b,
        capture_id="cap-beta-separate",
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        config=AnalyticsConfig(window_seconds=60),
        measure_memory=False,
    )
    assert rep_var_1.total_events_evaluated == 3
    assert rep_var_2.total_events_evaluated == 3
    assert rep_separate.total_events_evaluated == 3

    # 2. load_ground_truth_manifest keeps existing semantics (identical duplicates accepted; conflicting rejected)
    rec1 = GroundTruthRecord("cap-m", "oid-1", "Benign", "BENIGN", "Det1", 1)
    rec1_same = GroundTruthRecord("cap-m", "oid-1", "Benign", "BENIGN", "Det1", 1)
    rec1_conflict = GroundTruthRecord("cap-m", "oid-1", "Malicious", "MALICIOUS", "Det2", 2)
    same_manifest = tmp_path / "same_dup_manifest.jsonl"
    write_ground_truth_manifest([rec1, rec1_same], same_manifest)
    loaded_same = load_ground_truth_manifest(same_manifest)
    assert loaded_same == {"oid-1": rec1}

    conflict_manifest = tmp_path / "conflict_dup_manifest.jsonl"
    write_ground_truth_manifest([rec1, rec1_conflict], conflict_manifest)
    with pytest.raises(ValueError, match="Conflicting duplicate observation_id 'oid-1'"):
        load_ground_truth_manifest(conflict_manifest)

    # 3. Streaming parser and OfflineReplayAdapter stay unchanged (no unbounded ID set / rejection)
    dup_log = tmp_path / "stream_dup.conn-labeled.log"
    dup_log.write_text("\n".join([rows[0], rows[0]]) + "\n", encoding="utf-8")
    streamed_gt: List[GroundTruthRecord] = []
    with stream_zeek_labeled_conn_file(dup_log, capture_id="cap-stream", ground_truth_sink=streamed_gt) as stream:
        streamed_obs = list(stream)
    assert len(streamed_obs) == 2
    assert len(streamed_gt) == 2
    assert streamed_obs[0].observation_id == streamed_obs[1].observation_id
    adapted_events, quality = OfflineReplayAdapter().adapt(streamed_obs)
    assert quality.accepted == 2
    assert len(adapted_events) == 2
    ordered_events = list(OfflineReplayAdapter().iter_ordered_events(streamed_obs))
    assert len(ordered_events) == 2

    # 4. Deterministic synthetic fixture results & report schema are unchanged (platform-independent assertions)
    expected_keys = [
        "capture_id",
        "protocol",
        "config_fingerprint",
        "config",
        "ingestion_quality",
        "split_plan",
        "metrics_by_detector",
        "benign_tail_metrics_by_detector",
        "throughput_events_per_sec",
        "elapsed_seconds",
        "peak_memory_bytes",
        "total_events_evaluated",
    ]
    expected_metric_keys = [
        "detector_id",
        "evaluation_unit",
        "split_name",
        "protocol",
        "threshold_used",
        "threshold_selection_status",
        "threshold_selection_detail",
        "tp",
        "fp",
        "tn",
        "fn",
        "precision",
        "recall",
        "f1",
        "average_precision",
        "fpr",
        "false_findings_per_ip_day",
        "distinct_subject_ips",
        "span_seconds",
        "ip_days",
        "class_balance",
        "excluded_counts",
        "eligible_subset_metrics",
        "top_false_positives",
        "sample_true_positives",
        "limitations",
    ]
    expected_ingestion_quality = {
        "total_input": 387,
        "accepted": 387,
        "excluded_missing_start_ts": 0,
        "excluded_missing_end_ts": 0,
        "excluded_invalid_timestamp": 0,
        "fallback_to_start_ts_count": 0,
        "routing_domains": ["pilot-synthetic"],
        "sensor_ids": ["pilot-sensor-1"],
        "truncated_by_max_events": False,
    }
    expected_split_plan = {
        "capture_id": "pilot-synthetic-1",
        "protocol": "CHRONOLOGICAL_SPLIT",
        "window_seconds": 300,
        "first_window_start": "1725148800",
        "last_window_end": "1725153300",
        "val_start": "1725150600",
        "test_start": "1725151500",
        "tail_start": None,
        "split_event_counts": {
            "baseline": {"BENIGN": 136, "MALICIOUS": 0, "UNKNOWN": 6, "total": 142},
            "validation": {"BENIGN": 69, "MALICIOUS": 14, "UNKNOWN": 3, "total": 86},
            "test": {"BENIGN": 136, "MALICIOUS": 17, "UNKNOWN": 6, "total": 159},
        },
        "limitations": [],
    }
    expected_tsd_keys = [
        "validation_positives",
        "validation_negatives",
        "default_threshold",
        "selected_threshold",
        "max_validation_fpr",
        "fpr_budget_applied",
        "fpr_budget_satisfied",
        "validation_fpr_is_in_sample_only",
        "validation_f1",
        "validation_precision",
        "validation_recall",
        "validation_fpr",
    ]
    expected_sample_item_keys = [
        "finding",
        "ground_truth_raw_label",
        "ground_truth_detailed_label",
        "split_name",
        "evaluation_prediction",
        "evaluation_threshold",
        "evaluation_outcome",
    ]
    canon_hex_re = re.compile(r"\A[0-9a-f]{64}\Z")
    fx_obs, fx_gt = build_deterministic_pilot_fixtures()
    fx_valid_oids = set(fx_gt.keys())
    fx_test_start = Decimal("1725151500")
    fx_w11_start = Decimal("1725148800") + 11 * 300
    fx_w13_start = Decimal("1725148800") + 13 * 300
    fx_d1_fp_oid = next(
        o.observation_id
        for o in fx_obs
        if fx_gt[o.observation_id].detailed_label == "BenignNewMirrorDrift"
    )
    fx_d2_tp_oid = next(
        o.observation_id
        for o in fx_obs
        if fx_gt[o.observation_id].detailed_label == "RareCallback_Test"
    )
    fx_w13_src3_oids = sorted(
        o.observation_id
        for o in fx_obs
        if o.src_ip == "10.10.0.3"
        and o.end_epoch is not None
        and fx_w13_start <= o.end_epoch < fx_w13_start + 300
    )
    fx_w11_src2_oids = sorted(
        o.observation_id
        for o in fx_obs
        if o.src_ip == "10.10.0.2"
        and o.end_epoch is not None
        and fx_w11_start <= o.end_epoch < fx_w11_start + 300
    )
    assert len(fx_w13_src3_oids) == 21
    assert len(fx_w11_src2_oids) == 10

    common_detector_expectations = {
        "D1_NEW_CONNECTION": {
            "evaluation_unit": "FLOW_EDGE",
            "tp": 16, "fp": 1, "tn": 135, "fn": 1,
            "distinct_subject_ips": 3,
            "excluded_counts": {"unknown_background": 6, "missing_timestamp_or_end": 0, "cold_start": 0, "d2_unseen_deferred": 0, "scope_suppressed": 0},
            "class_balance": {"malicious": 17, "benign": 136, "unknown_background": 6, "malicious_fraction_of_labeled": 17 / 153},
            "eligible_subset_metrics": None,
            "ip_days": 0.0625, "false_findings_per_ip_day": 16.0,
            "tsd": {
                "validation_positives": 14, "validation_negatives": 69,
                "default_threshold": 0.5, "selected_threshold": 0.5,
                "validation_f1": 26 / 27, "validation_precision": 1.0,
                "validation_recall": 13 / 14, "validation_fpr": 0.0,
            },
            "fp_subjects": ["pilot-synthetic#10.10.0.2->pilot-synthetic#10.10.2.99"],
            "fp_sup_counts": [1],
            "tp_subjects": [f"pilot-synthetic#10.10.0.3->pilot-synthetic#10.10.60.{i}" for i in (15, 14, 13, 12, 11)],
            "tp_sup_counts": [1, 1, 1, 1, 1],
            "threshold_used": 0.5, "precision": 16 / 17, "recall": 16 / 17,
            "f1": 16 / 17, "average_precision": 0.9477124183006537, "fpr": 1 / 136,
        },
        "D2_RARE_CONNECTION": {
            "evaluation_unit": "FLOW_EDGE",
            "tp": 1, "fp": 0, "tn": 136, "fn": 16,
            "distinct_subject_ips": 3,
            "excluded_counts": {"unknown_background": 6, "missing_timestamp_or_end": 0, "cold_start": 6, "d2_unseen_deferred": 17, "scope_suppressed": 0},
            "class_balance": {"malicious": 17, "benign": 136, "unknown_background": 6, "malicious_fraction_of_labeled": 17 / 153},
            "eligible_subset_metrics": {
                "eligible_total": 136, "tp": 1, "fp": 0, "tn": 135, "fn": 0,
                "precision": 1.0, "recall": 1.0, "f1": 1.0, "average_precision": 1.0, "fpr": 0.0,
            },
            "ip_days": 0.0625, "false_findings_per_ip_day": 0.0,
            "tsd": {
                "validation_positives": 14, "validation_negatives": 69,
                "default_threshold": 3.0, "selected_threshold": 3.0,
                "validation_f1": 2 / 15, "validation_precision": 1.0,
                "validation_recall": 1 / 14, "validation_fpr": 0.0,
            },
            "fp_subjects": [],
            "fp_sup_counts": [],
            "tp_subjects": ["pilot-synthetic#10.10.0.1->pilot-synthetic#10.10.9.10"],
            "tp_sup_counts": [1],
            "threshold_used": 3.0, "precision": 1.0, "recall": 1 / 17,
            "f1": 2 / 18, "average_precision": 0.1633986928104575, "fpr": 0.0,
        },
        "B0_STATIC_FLOW_BURST": {
            "evaluation_unit": "FLOW_EDGE",
            "tp": 12, "fp": 1, "tn": 135, "fn": 5,
            "distinct_subject_ips": 3,
            "excluded_counts": {"unknown_background": 6, "missing_timestamp_or_end": 0, "cold_start": 0, "d2_unseen_deferred": 0, "scope_suppressed": 0},
            "class_balance": {"malicious": 17, "benign": 136, "unknown_background": 6, "malicious_fraction_of_labeled": 17 / 153},
            "eligible_subset_metrics": None,
            "ip_days": 0.0625, "false_findings_per_ip_day": 16.0,
            "tsd": {
                "validation_positives": 14, "validation_negatives": 69,
                "default_threshold": 1.0, "selected_threshold": 0.2,
                "validation_f1": 20 / 24, "validation_precision": 1.0,
                "validation_recall": 10 / 14, "validation_fpr": 0.0,
            },
            "fp_subjects": ["pilot-synthetic#10.10.0.2->pilot-synthetic#10.10.2.99"],
            "fp_sup_counts": [1],
            "tp_subjects": [f"pilot-synthetic#10.10.0.3->pilot-synthetic#10.10.60.{i}" for i in (15, 14, 13, 12, 11)],
            "tp_sup_counts": [1, 1, 1, 1, 1],
            "threshold_used": 0.2, "precision": 12 / 13, "recall": 12 / 17,
            "f1": 0.8, "average_precision": 0.8309531065360763, "fpr": 1 / 136,
        },
        "D3_NODE_DEGREE": {
            "evaluation_unit": "NODE_WINDOW",
            "tp": 1, "fp": 0, "tn": 35, "fn": 18,
            "distinct_subject_ips": 24,
            "excluded_counts": {"unknown_background": 12, "missing_timestamp_or_end": 0, "cold_start": 17, "d2_unseen_deferred": 0, "scope_suppressed": 0},
            "class_balance": {"malicious": 19, "benign": 35, "unknown_background": 12, "malicious_fraction_of_labeled": 19 / 54},
            "eligible_subset_metrics": {
                "eligible_total": 37, "tp": 1, "fp": 0, "tn": 34, "fn": 2,
                "precision": 1.0, "recall": 1 / 3, "f1": 0.5, "average_precision": 0.38738738738738737, "fpr": 0.0,
            },
            "ip_days": 0.5, "false_findings_per_ip_day": 0.0,
            "tsd": {
                "validation_positives": 17, "validation_negatives": 15,
                "default_threshold": 3.5, "selected_threshold": 3.5,
                "validation_f1": 2 / 18, "validation_precision": 1.0,
                "validation_recall": 1 / 17, "validation_fpr": 0.0,
            },
            "fp_subjects": [],
            "fp_sup_counts": [],
            "tp_subjects": ["pilot-synthetic#10.10.0.3"],
            "tp_sup_counts": [21],
            "threshold_used": 3.5, "precision": 1.0, "recall": 1 / 19,
            "f1": 0.1, "average_precision": 0.38596491228070173, "fpr": 0.0,
        },
        "B0_STATIC_FLOW_RATE": {
            "evaluation_unit": "SOURCE_WINDOW",
            "tp": 1, "fp": 1, "tn": 15, "fn": 1,
            "distinct_subject_ips": 3,
            "excluded_counts": {"unknown_background": 6, "missing_timestamp_or_end": 0, "cold_start": 0, "d2_unseen_deferred": 0, "scope_suppressed": 0},
            "class_balance": {"malicious": 2, "benign": 16, "unknown_background": 6, "malicious_fraction_of_labeled": 2 / 18},
            "eligible_subset_metrics": None,
            "ip_days": 0.0625, "false_findings_per_ip_day": 16.0,
            "tsd": {
                "validation_positives": 3, "validation_negatives": 6,
                "default_threshold": 1.0, "selected_threshold": 0.2,
                "validation_f1": 0.8, "validation_precision": 1.0,
                "validation_recall": 2 / 3, "validation_fpr": 0.0,
            },
            "fp_subjects": ["pilot-synthetic#10.10.0.2"],
            "fp_sup_counts": [10],
            "tp_subjects": ["pilot-synthetic#10.10.0.3"],
            "tp_sup_counts": [21],
            "threshold_used": 0.2, "precision": 0.5, "recall": 0.5,
            "f1": 0.5, "average_precision": 0.5909090909090909, "fpr": 1 / 16,
        },
    }
    b0_deg_expectations_by_fpr = {
        0.01: {
            "evaluation_unit": "NODE_WINDOW",
            "tp": 2, "fp": 1, "tn": 34, "fn": 17,
            "distinct_subject_ips": 24,
            "excluded_counts": {"unknown_background": 12, "missing_timestamp_or_end": 0, "cold_start": 0, "d2_unseen_deferred": 0, "scope_suppressed": 0},
            "class_balance": {"malicious": 19, "benign": 35, "unknown_background": 12, "malicious_fraction_of_labeled": 19 / 54},
            "eligible_subset_metrics": None,
            "ip_days": 0.5, "false_findings_per_ip_day": 2.0,
            "tsd": {
                "validation_positives": 17, "validation_negatives": 15,
                "default_threshold": 1.0, "selected_threshold": 0.4,
                "validation_f1": 4 / 19, "validation_precision": 1.0,
                "validation_recall": 2 / 17, "validation_fpr": 0.0,
            },
            "fp_subjects": ["pilot-synthetic#10.10.0.2"],
            "fp_sup_counts": [10],
            "tp_subjects": ["pilot-synthetic#10.10.0.3", "pilot-synthetic#10.10.0.1"],
            "tp_sup_counts": [21, 8],
            "threshold_used": 0.4, "precision": 2 / 3, "recall": 2 / 19,
            "f1": 4 / 22, "average_precision": 0.40253411306042886, "fpr": 1 / 35,
        },
        None: {
            "evaluation_unit": "NODE_WINDOW",
            "tp": 19, "fp": 35, "tn": 0, "fn": 0,
            "distinct_subject_ips": 24,
            "excluded_counts": {"unknown_background": 12, "missing_timestamp_or_end": 0, "cold_start": 0, "d2_unseen_deferred": 0, "scope_suppressed": 0},
            "class_balance": {"malicious": 19, "benign": 35, "unknown_background": 12, "malicious_fraction_of_labeled": 19 / 54},
            "eligible_subset_metrics": None,
            "ip_days": 0.5, "false_findings_per_ip_day": 70.0,
            "tsd": {
                "validation_positives": 17, "validation_negatives": 15,
                "default_threshold": 1.0, "selected_threshold": 0.1,
                "validation_f1": 34 / 49, "validation_precision": 17 / 32,
                "validation_recall": 1.0, "validation_fpr": 1.0,
            },
            "fp_subjects": [
                "pilot-synthetic#10.10.0.2",
                "pilot-synthetic#10.10.0.1",
                "pilot-synthetic#10.10.0.1",
                "pilot-synthetic#10.10.0.1",
                "pilot-synthetic#10.10.0.2",
            ],
            "fp_sup_counts": [10, 9, 9, 9, 9],
            "tp_subjects": [
                "pilot-synthetic#10.10.0.3",
                "pilot-synthetic#10.10.0.1",
                "pilot-synthetic#10.10.60.1",
                "pilot-synthetic#10.10.60.10",
                "pilot-synthetic#10.10.60.11",
            ],
            "tp_sup_counts": [21, 8, 1, 1, 1],
            "threshold_used": 0.1, "precision": 19 / 54, "recall": 1.0,
            "f1": 38 / 73, "average_precision": 0.40253411306042886, "fpr": 1.0,
        },
    }

    for fpr_budget, b0_deg_exp in b0_deg_expectations_by_fpr.items():
        report_1 = pilot_cli.run_fixtures_evaluation(max_validation_fpr=fpr_budget)
        report_2 = pilot_cli.run_fixtures_evaluation(max_validation_fpr=fpr_budget)
        assert list(report_1.keys()) == expected_keys
        assert report_1["capture_id"] == "pilot-synthetic-1"
        assert report_1["protocol"] == "CHRONOLOGICAL_SPLIT"
        assert report_1["config_fingerprint"] == "e2031462aacda47dbfee20bc9cbbf6bbaeb991454844761c338695e1bf5e7386"
        assert report_1["ingestion_quality"] == expected_ingestion_quality
        assert report_1["split_plan"] == expected_split_plan
        assert report_1["benign_tail_metrics_by_detector"] == {}
        assert report_1["total_events_evaluated"] == 387

        expected_by_det = dict(common_detector_expectations)
        expected_by_det["B0_STATIC_NODE_DEGREE"] = b0_deg_exp
        assert set(report_1["metrics_by_detector"].keys()) == set(expected_by_det.keys())
        for det_id, exp in expected_by_det.items():
            m = report_1["metrics_by_detector"][det_id]
            assert list(m.keys()) == expected_metric_keys
            assert m["detector_id"] == det_id
            assert m["evaluation_unit"] == exp["evaluation_unit"]
            assert m["split_name"] == "test"
            assert m["protocol"] == "CHRONOLOGICAL_SPLIT"
            assert m["threshold_selection_status"] == "SELECTED_ON_VALIDATION"
            assert m["limitations"] == []
            for int_field in ("tp", "fp", "tn", "fn", "distinct_subject_ips"):
                assert m[int_field] == exp[int_field]
            assert m["excluded_counts"] == exp["excluded_counts"]
            assert m["span_seconds"] == pytest.approx(1800.0, rel=1e-12, abs=1e-12)
            assert m["ip_days"] == pytest.approx(exp["ip_days"], rel=1e-12, abs=1e-12)
            assert m["false_findings_per_ip_day"] == pytest.approx(exp["false_findings_per_ip_day"], rel=1e-12, abs=1e-12)
            for float_field in ("threshold_used", "precision", "recall", "f1", "average_precision", "fpr"):
                assert m[float_field] == pytest.approx(exp[float_field], rel=1e-12, abs=1e-12)

            # Verify threshold_selection_detail structure, exact integers/bools, and float tolerances
            tsd = m["threshold_selection_detail"]
            assert list(tsd.keys()) == expected_tsd_keys
            assert tsd["validation_positives"] == exp["tsd"]["validation_positives"]
            assert tsd["validation_negatives"] == exp["tsd"]["validation_negatives"]
            assert tsd["max_validation_fpr"] == fpr_budget
            assert tsd["fpr_budget_applied"] is (fpr_budget is not None)
            assert tsd["fpr_budget_satisfied"] is (True if fpr_budget is not None else None)
            assert tsd["validation_fpr_is_in_sample_only"] is True
            for tsd_float in ("default_threshold", "selected_threshold", "validation_f1", "validation_precision", "validation_recall", "validation_fpr"):
                assert tsd[tsd_float] == pytest.approx(exp["tsd"][tsd_float], rel=1e-12, abs=1e-12)

            # Verify class_balance and eligible_subset_metrics
            cb = m["class_balance"]
            assert set(cb.keys()) == {"malicious", "benign", "unknown_background", "malicious_fraction_of_labeled"}
            for cb_int in ("malicious", "benign", "unknown_background"):
                assert cb[cb_int] == exp["class_balance"][cb_int]
            assert cb["malicious_fraction_of_labeled"] == pytest.approx(
                exp["class_balance"]["malicious_fraction_of_labeled"], rel=1e-12, abs=1e-12
            )
            if exp["eligible_subset_metrics"] is None:
                assert m["eligible_subset_metrics"] is None
            else:
                esm = m["eligible_subset_metrics"]
                for esm_int in ("eligible_total", "tp", "fp", "tn", "fn"):
                    assert esm[esm_int] == exp["eligible_subset_metrics"][esm_int]
                for esm_float in ("precision", "recall", "f1", "average_precision", "fpr"):
                    assert esm[esm_float] == pytest.approx(exp["eligible_subset_metrics"][esm_float], rel=1e-12, abs=1e-12)

            # Verify sample findings & exact supporting_observation_ids integrity
            for bucket_name, expected_outcome, exp_subjects, exp_sup_counts in (
                ("top_false_positives", "FP", exp["fp_subjects"], exp["fp_sup_counts"]),
                ("sample_true_positives", "TP", exp["tp_subjects"], exp["tp_sup_counts"]),
            ):
                items = m[bucket_name]
                assert [item["finding"]["subject_id"] for item in items] == exp_subjects
                assert [item["finding"]["total_supporting_observations"] for item in items] == exp_sup_counts
                for item, expected_sup_n in zip(items, exp_sup_counts):
                    assert list(item.keys()) == expected_sample_item_keys
                    assert item["split_name"] == "test"
                    assert item["evaluation_prediction"] is True
                    assert item["evaluation_threshold"] == m["threshold_used"]
                    assert item["evaluation_outcome"] == expected_outcome
                    finding = item["finding"]
                    assert canon_hex_re.fullmatch(finding["finding_id"])
                    sup_ids = finding["supporting_observation_ids"]
                    assert len(sup_ids) == expected_sup_n
                    assert sup_ids == sorted(set(sup_ids))
                    assert all(canon_hex_re.fullmatch(oid) and oid in fx_valid_oids for oid in sup_ids)
                    assert Decimal(finding["window_start"]) >= fx_test_start

        # Exact supporting_observation_ids spot checks tied to fixture telemetry
        assert report_1["metrics_by_detector"]["D1_NEW_CONNECTION"]["top_false_positives"][0]["finding"]["supporting_observation_ids"] == [fx_d1_fp_oid]
        assert report_1["metrics_by_detector"]["D2_RARE_CONNECTION"]["sample_true_positives"][0]["finding"]["supporting_observation_ids"] == [fx_d2_tp_oid]
        assert report_1["metrics_by_detector"]["D3_NODE_DEGREE"]["sample_true_positives"][0]["finding"]["supporting_observation_ids"] == fx_w13_src3_oids
        assert report_1["metrics_by_detector"]["B0_STATIC_FLOW_RATE"]["top_false_positives"][0]["finding"]["supporting_observation_ids"] == fx_w11_src2_oids
        assert report_1["metrics_by_detector"]["B0_STATIC_FLOW_RATE"]["sample_true_positives"][0]["finding"]["supporting_observation_ids"] == fx_w13_src3_oids

        # Repeated runs must be strictly deterministic for all non-timing fields
        det_1 = {
            k: v
            for k, v in report_1.items()
            if k not in ("throughput_events_per_sec", "elapsed_seconds", "peak_memory_bytes")
        }
        det_2 = {
            k: v
            for k, v in report_2.items()
            if k not in ("throughput_events_per_sec", "elapsed_seconds", "peak_memory_bytes")
        }
        assert det_1 == det_2


def test_evaluate_capture_duplicate_error_redacts_and_bounds_message():
    """F08 remediation: evaluate_capture redacts non-canonical/non-string IDs and capture_ids with fixed max message length."""
    import src.anomaly.evaluation as eval_mod

    max_len = getattr(eval_mod, "_MAX_DUPLICATE_ERROR_MESSAGE_CHARS", 600)
    assert max_len <= 600

    base_ts = 1725148800
    base_obs = list(
        iter_zeek_conn_lines(
            [
                json.dumps({
                    "ts": f"{base_ts + 5}.0",
                    "uid": "CSafeErr01",
                    "id.orig_h": "10.40.0.1",
                    "id.orig_p": 48000,
                    "id.resp_h": "10.40.1.1",
                    "id.resp_p": 443,
                    "proto": "tcp",
                    "duration": "1.0",
                })
            ],
            sensor_id="s1",
            routing_domain_id="safe-dom",
        )
    )[0]

    # 1. Sensitive, oversized (100k chars), control-char, and non-canonical observation_ids
    adversarial_oids = [
        '{"label":"Malicious","raw":"secret-payload"}\r\n\x00\x1b[31m' + ("A" * 100_000),
        "Malicious\tSecretLabel\nInjectedLine",
        "obs-non-canonical-short",
        "A" * 64,  # uppercase hex is NOT canonical lowercase sha256
        ("0" * 64) + "\n",  # trailing newline must NOT match canonical
    ]
    for bad_oid in adversarial_oids:
        bad_obs = replace(base_obs, observation_id=bad_oid)
        with pytest.raises(ValueError) as exc_info:
            evaluate_capture(
                [bad_obs, bad_obs],
                {},
                capture_id="cap-safe",
                protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
                measure_memory=False,
            )
        msg = str(exc_info.value)
        assert len(msg) <= max_len
        assert all(32 <= ord(ch) < 127 for ch in msg)
        assert "<redacted>" in msg
        assert "<redacted:" not in msg
        assert "1 duplicate event(s)" in msg
        assert "1 unique observation_id(s)" in msg
        for forbidden in ("Malicious", "secret-payload", "SecretLabel", "InjectedLine", "obs-non-canonical-short", "AAAA", "0" * 64):
            assert forbidden not in msg

    # 2. Sensitive, oversized (100k chars), control-char, and non-string capture_id values
    adversarial_capture_ids = [
        '{"label":"Malicious","raw":"cap-secret"}\r\n\x00\x1b[31m' + ("B" * 100_000),
        "Malicious",
        "cap\nINJECTED\r\t\x00",
        123456789,
        None,
        b"raw-secret-bytes",
        {"label": "Malicious"},
        ["raw-capture-list"],
    ]
    for bad_cap in adversarial_capture_ids:
        with pytest.raises(ValueError) as exc_info:
            evaluate_capture(
                [base_obs, base_obs],
                {},
                capture_id=bad_cap,  # type: ignore[arg-type]
                protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
                measure_memory=False,
            )
        msg = str(exc_info.value)
        assert len(msg) <= max_len
        assert all(32 <= ord(ch) < 127 for ch in msg)
        assert base_obs.observation_id in msg  # canonical 64-hex ID IS printed
        for forbidden in ("Malicious", "cap-secret", "INJECTED", "BBBB", "123456789", "raw-secret-bytes", "raw-capture-list"):
            assert forbidden not in msg

    # 3. Non-string observation_id raises ValueError (never TypeError), bounded and redacted
    for non_str_oid in (12345, None, b"secret-bytes", {"label": "Malicious"}):
        nonstr_obs = replace(base_obs, observation_id=non_str_oid)  # type: ignore[arg-type]
        with pytest.raises(ValueError) as exc_info:
            evaluate_capture(
                [nonstr_obs, nonstr_obs],
                {},
                capture_id="cap-nonstr",
                protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
                measure_memory=False,
            )
        msg = str(exc_info.value)
        assert len(msg) <= max_len
        assert all(32 <= ord(ch) < 127 for ch in msg)
        for forbidden in ("12345", "secret-bytes", "Malicious"):
            assert forbidden not in msg

    # 4. Worst-case message length with 5 canonical 64-hex IDs and overflow remains within fixed maximum
    canon_oids = [f"{i:064x}" for i in range(1, 20)]
    canon_obs = [replace(base_obs, observation_id=oid) for oid in canon_oids]
    with pytest.raises(ValueError) as exc_canon:
        evaluate_capture(
            canon_obs + canon_obs,
            {},
            capture_id="ctu-idseval-6-benign-user-traffic-1__suppress_ll_mcast_3way_1pct",
            protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
            measure_memory=False,
        )
    msg_canon = str(exc_canon.value)
    assert len(msg_canon) <= max_len
    assert all(32 <= ord(ch) < 127 for ch in msg_canon)
    assert "19 duplicate event(s)" in msg_canon
    assert "19 unique observation_id(s)" in msg_canon
    assert "+14 more" in msg_canon
    for oid in canon_oids[:5]:
        assert oid in msg_canon
    for oid in canon_oids[5:]:
        assert oid not in msg_canon


def test_load_single_capture_duplicate_error_redacts_and_bounds_message(tmp_path, monkeypatch):
    """F08 remediation: _load_single_capture redacts sensitive/oversized/control-char/non-string IDs and capture_ids."""
    import scripts.run_anomaly_pilot as pilot_cli
    import src.anomaly.evaluation as eval_mod

    max_len = getattr(eval_mod, "_MAX_DUPLICATE_ERROR_MESSAGE_CHARS", 600)
    assert max_len <= 600

    base_ts = 1725148800
    dup_rows = [
        _make_labeled_jsonl_row(ts=f"{base_ts + 5}.0", uid="CLoadSafe01", label="Benign"),
        _make_labeled_jsonl_row(ts=f"{base_ts + 5}.0", uid="CLoadSafe01", label="Malicious"),
    ]
    dup_log = tmp_path / "safe_err.conn-labeled.log"
    dup_log.write_text("\n".join(dup_rows) + "\n", encoding="utf-8")

    # 1. Sensitive, oversized (100k chars), control-char, and non-string capture_ids on real log file
    for bad_cap in (
        '{"label":"Malicious","raw":"loader-secret"}\r\n\x00\x1b[31m' + ("C" * 100_000),
        "Malicious",
        "cap\nINJECTED\r\t\x00",
        123456789,
        None,
        {"label": "Malicious"},
    ):
        with pytest.raises(ValueError) as exc_info:
            pilot_cli._load_single_capture(dup_log, bad_cap)  # type: ignore[arg-type]
        msg = str(exc_info.value)
        assert len(msg) <= max_len
        assert all(32 <= ord(ch) < 127 for ch in msg)
        for forbidden in ("Malicious", "loader-secret", "INJECTED", "CCCC", "123456789"):
            assert forbidden not in msg

    # 2. Sensitive, oversized, control-char, and mixed non-string observation_ids in gt_records
    class _FakeStream:
        def __init__(self, records: List[GroundTruthRecord]) -> None:
            self._records = records
            self.summary = None

        def __enter__(self) -> "_FakeStream":
            return self

        def __exit__(self, exc_type, exc, tb) -> bool:
            return False

        def __iter__(self):
            return iter([])

    mixed_bad_oids = [
        '{"label":"Malicious","raw":"gt-secret"}\r\n\x00' + ("D" * 100_000),
        12345,
        None,
        b"gt-raw-bytes",
        ("gt-tuple-secret", "Malicious"),
        "obs-non-canonical-short",
    ]

    def _fake_stream_factory(file_path, *, capture_id, ground_truth_sink=None, **kwargs):
        records = [
            GroundTruthRecord(capture_id, oid, "Malicious", "MALICIOUS", "TopSecret", idx)  # type: ignore[arg-type]
            for idx, oid in enumerate(mixed_bad_oids + mixed_bad_oids, start=1)
        ]
        if isinstance(ground_truth_sink, list):
            ground_truth_sink.extend(records)
        return _FakeStream(records)

    monkeypatch.setattr(pilot_cli, "stream_zeek_labeled_conn_file", _fake_stream_factory)
    with pytest.raises(ValueError) as exc_mixed:
        pilot_cli._load_single_capture(dup_log, "cap-mixed")
    msg_mixed = str(exc_mixed.value)
    assert len(msg_mixed) <= max_len
    assert all(32 <= ord(ch) < 127 for ch in msg_mixed)
    assert "6 duplicate record(s)" in msg_mixed
    assert "6 unique observation_id(s)" in msg_mixed
    assert "+1 more" in msg_mixed
    assert "<redacted>" in msg_mixed
    assert "<redacted:" not in msg_mixed
    for forbidden in ("Malicious", "gt-secret", "DDDD", "12345", "gt-raw-bytes", "gt-tuple-secret", "obs-non-canonical-short", "TopSecret"):
        assert forbidden not in msg_mixed


def test_str_subclass_and_string_enum_duplicate_ids_rejected_on_both_paths(tmp_path, monkeypatch):
    """F08 R2: str subclasses and (str, Enum) equal to plain str must be caught by dict-equivalent uniqueness."""
    import scripts.run_anomaly_pilot as pilot_cli
    import src.anomaly.evaluation as eval_mod

    class _StrSubclass(str):
        pass

    base_ts = 1725148800
    raw_lines = [
        json.dumps({
            "ts": f"{base_ts + 5}.0",
            "uid": "CEqSub01",
            "id.orig_h": "10.50.0.1",
            "id.orig_p": 49000,
            "id.resp_h": "10.50.1.1",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": "1.0",  # window 0 (baseline)
        }),
        json.dumps({
            "ts": f"{base_ts + 65}.0",
            "uid": "CEqVal01",
            "id.orig_h": "10.50.0.1",
            "id.orig_p": 49001,
            "id.resp_h": "10.50.1.2",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": "1.0",  # window 1 (validation)
        }),
        json.dumps({
            "ts": f"{base_ts + 5}.0",
            "uid": "CEqSub01",
            "id.orig_h": "10.50.0.1",
            "id.orig_p": 49000,
            "id.resp_h": "10.50.1.1",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": "150.0",  # window 2 (test)
        }),
        json.dumps({
            "ts": f"{base_ts + 130}.0",
            "uid": "CEqTest01",
            "id.orig_h": "10.50.0.1",
            "id.orig_p": 49002,
            "id.resp_h": "10.50.1.3",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": "1.0",  # window 2 (test)
        }),
    ]
    obs = list(iter_zeek_conn_lines(raw_lines, sensor_id="s1", routing_domain_id="eq-dom"))
    plain_oid = obs[0].observation_id
    assert plain_oid == obs[2].observation_id

    class _StrEnumId(str, Enum):
        DUP = plain_oid

    gt_map = {
        plain_oid: GroundTruthRecord("cap-eq", plain_oid, "Malicious", "MALICIOUS", "SecretEq", 1),
        obs[1].observation_id: GroundTruthRecord("cap-eq", obs[1].observation_id, "Benign", "BENIGN", None, 2),
        obs[3].observation_id: GroundTruthRecord("cap-eq", obs[3].observation_id, "Benign", "BENIGN", None, 4),
    }

    def _forbid_split(*args, **kwargs):
        raise AssertionError("plan_chronological_split must not execute on str-subclass/Enum duplicates")

    monkeypatch.setattr(eval_mod, "plan_chronological_split", _forbid_split)

    # 1. evaluate_capture: plain str in baseline + str subclass or string Enum in test (both orders)
    for variant_oid in (_StrSubclass(plain_oid), _StrEnumId.DUP):
        for pair_first_is_variant in (False, True):
            obs_case = list(obs)
            if pair_first_is_variant:
                obs_case[0] = replace(obs[0], observation_id=variant_oid)
            else:
                obs_case[2] = replace(obs[2], observation_id=variant_oid)
            with pytest.raises(ValueError) as exc_ev:
                evaluate_capture(
                    obs_case,
                    gt_map,
                    capture_id="cap-eq",
                    protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
                    config=AnalyticsConfig(window_seconds=60),
                    measure_memory=False,
                )
            msg = str(exc_ev.value)
            assert len(msg) <= eval_mod._MAX_DUPLICATE_ERROR_MESSAGE_CHARS
            assert all(32 <= ord(ch) < 127 for ch in msg)
            assert "1 duplicate event(s)" in msg
            assert "1 unique observation_id(s)" in msg
            assert "<redacted:" not in msg
            assert "SecretEq" not in msg

    # 2. _load_single_capture: plain str + str subclass or string Enum in gt_records (both orders)
    class _FakeStream:
        def __init__(self) -> None:
            self.summary = None

        def __enter__(self) -> "_FakeStream":
            return self

        def __exit__(self, exc_type, exc, tb) -> bool:
            return False

        def __iter__(self):
            return iter([])

    dummy_log = tmp_path / "eq_dup.conn-labeled.log"
    dummy_log.write_text("", encoding="utf-8")

    for variant_oid in (_StrSubclass(plain_oid), _StrEnumId.DUP):
        for pair_first_is_variant in (False, True):
            oids = [variant_oid, plain_oid] if pair_first_is_variant else [plain_oid, variant_oid]

            def _make_stream(_path, *, capture_id, ground_truth_sink=None, _oids=oids, **kwargs):
                if isinstance(ground_truth_sink, list):
                    ground_truth_sink.extend(
                        [
                            GroundTruthRecord(capture_id, _oids[0], "Benign", "BENIGN", "SecretA", 1),
                            GroundTruthRecord(capture_id, _oids[1], "Malicious", "MALICIOUS", "SecretB", 2),
                        ]
                    )
                return _FakeStream()

            monkeypatch.setattr(pilot_cli, "stream_zeek_labeled_conn_file", _make_stream)
            with pytest.raises(ValueError) as exc_ld:
                pilot_cli._load_single_capture(dummy_log, "cap-eq")
            msg = str(exc_ld.value)
            assert len(msg) <= eval_mod._MAX_DUPLICATE_ERROR_MESSAGE_CHARS
            assert all(32 <= ord(ch) < 127 for ch in msg)
            assert "1 duplicate record(s)" in msg
            assert "1 unique observation_id(s)" in msg
            assert "<redacted:" not in msg
            for forbidden in ("Benign", "Malicious", "SecretA", "SecretB"):
                assert forbidden not in msg


def test_unhashable_observation_id_rejected_immediately_with_value_error_on_both_paths(tmp_path, monkeypatch):
    """F08 R2: unique or repeated unhashable observation_ids fail at once with ValueError (never TypeError)."""
    import scripts.run_anomaly_pilot as pilot_cli
    import src.anomaly.evaluation as eval_mod

    max_len = eval_mod._MAX_DUPLICATE_ERROR_MESSAGE_CHARS

    # 1. _load_single_capture path: unique AND repeated unhashable observation_ids in gt_records
    class _FakeStream:
        def __init__(self) -> None:
            self.summary = None

        def __enter__(self) -> "_FakeStream":
            return self

        def __exit__(self, exc_type, exc, tb) -> bool:
            return False

        def __iter__(self):
            return iter([])

    dummy_log = tmp_path / "unhashable.conn-labeled.log"
    dummy_log.write_text("", encoding="utf-8")

    for bad_oids in (
        [{"label": "Malicious", "raw": "secret-dict"}],  # unique unhashable dict
        [["secret-list"]],  # unique unhashable list
        [{"label": "Malicious"}, {"label": "Malicious"}],  # repeated unhashable dict
    ):
        def _make_stream(_path, *, capture_id, ground_truth_sink=None, _oids=bad_oids, **kwargs):
            if isinstance(ground_truth_sink, list):
                ground_truth_sink.extend(
                    GroundTruthRecord(capture_id, oid, "Malicious", "MALICIOUS", "SecretDetail", idx)  # type: ignore[arg-type]
                    for idx, oid in enumerate(_oids, start=1)
                )
            return _FakeStream()

        monkeypatch.setattr(pilot_cli, "stream_zeek_labeled_conn_file", _make_stream)
        with pytest.raises(ValueError) as exc_ld:
            pilot_cli._load_single_capture(dummy_log, "cap-unhashable")
        msg = str(exc_ld.value)
        assert len(msg) <= max_len
        assert all(32 <= ord(ch) < 127 for ch in msg)
        assert "unhashable" in msg.lower()
        assert "<redacted>" in msg
        assert "<redacted:" not in msg
        for forbidden in ("Malicious", "secret-dict", "secret-list", "SecretDetail"):
            assert forbidden not in msg

    # 2. evaluate_capture path: direct unhashable observation_id (unique) rejected with ValueError
    #    both via adapter validation AND directly at _validate_unique_observation_ids
    base_obs = list(
        iter_zeek_conn_lines(
            [
                json.dumps({
                    "ts": "1725148805.0",
                    "uid": "CUnhash01",
                    "id.orig_h": "10.60.0.1",
                    "id.orig_p": 49100,
                    "id.resp_h": "10.60.1.1",
                    "id.resp_p": 443,
                    "proto": "tcp",
                    "duration": "1.0",
                })
            ],
            sensor_id="s1",
            routing_domain_id="uh-dom",
        )
    )[0]
    for bad_oid in ({"label": "Malicious"}, ["secret-list"]):
        unhash_obs = replace(base_obs, observation_id=bad_oid)  # type: ignore[arg-type]
        with pytest.raises(ValueError) as exc_direct:
            evaluate_capture(
                [unhash_obs],
                {},
                capture_id="cap-uh-direct",
                protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
                measure_memory=False,
            )
        msg_direct = str(exc_direct.value)
        assert len(msg_direct) <= max_len
        for forbidden in ("Malicious", "secret-list"):
            assert forbidden not in msg_direct

    # Also verify evaluate_capture's own uniqueness gate rejects a unique unhashable event directly
    fake_quality = SimpleNamespace(
        excluded_missing_start_ts=0,
        excluded_missing_end_ts=0,
        excluded_invalid_timestamp=0,
    )

    def _fake_adapt(self, observations):
        return [SimpleNamespace(observation_id={"label": "Malicious", "raw": "secret-event"})], fake_quality

    monkeypatch.setattr(eval_mod.OfflineReplayAdapter, "adapt", _fake_adapt)
    with pytest.raises(ValueError) as exc_gate:
        evaluate_capture(
            [],
            {},
            capture_id="cap-uh-gate",
            protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
            measure_memory=False,
        )
    msg_gate = str(exc_gate.value)
    assert len(msg_gate) <= max_len
    assert all(32 <= ord(ch) < 127 for ch in msg_gate)
    assert "unhashable" in msg_gate.lower()
    assert "<redacted>" in msg_gate
    assert "<redacted:" not in msg_gate
    for forbidden in ("Malicious", "secret-event"):
        assert forbidden not in msg_gate


# ---------------------------------------------------------------------------
# 11. F09 — Calibrated Evaluation Decision Fields on TP / FP Examples
# ---------------------------------------------------------------------------

_SERIALIZED_GATED_REASON_CODES = frozenset(
    {
        AnomalyReasonCode.COLD_START_GLOBAL_HISTORY.value,
        AnomalyReasonCode.COLD_START_SOURCE_HISTORY.value,
        AnomalyReasonCode.COLD_START_NODE_WINDOW_HISTORY.value,
        AnomalyReasonCode.INSUFFICIENT_SOURCE_SUPPORT.value,
        AnomalyReasonCode.INSUFFICIENT_DISTINCT_DESTINATIONS.value,
        AnomalyReasonCode.UNSEEN_EDGE_DEFERRED_TO_D1.value,
        AnomalyReasonCode.SEEN_DIRECTED_EDGE.value,
        AnomalyReasonCode.DEGREE_BELOW_MIN_DELTA_FLOOR.value,
        AnomalyReasonCode.NON_UNICAST_SCOPE_SUPPRESSED.value,
    }
)


def _rederive_example_prediction(example: Dict[str, object]) -> bool:
    """Re-derive the evaluation positive decision purely from one serialized example."""
    finding = example["finding"]
    assert isinstance(finding, dict)
    hr = finding["historical_reference"]
    assert isinstance(hr, dict)
    is_gated = (
        finding["reason_code"] in _SERIALIZED_GATED_REASON_CODES
        or bool(hr.get("below_min_delta_floor", False))
        or bool(hr.get("scope_suppressed", False))
    )
    if is_gated:
        return False
    score = finding["anomaly_score"]
    threshold = example["evaluation_threshold"]
    assert isinstance(score, float) and isinstance(threshold, float)
    return score >= threshold


def test_f09_calibrated_threshold_below_detector_and_exact_boundary_preserves_inner_finding():
    """F09: calibrated threshold below detector config and score == threshold emit evaluation decision fields without rewriting finding."""
    base_finding = AnomalyFinding(
        detector_id=RareConnectionDetector.DETECTOR_ID,
        subject_type="DIRECTED_EDGE",
        subject_id="dom#10.70.0.1->dom#10.70.1.1",
        routing_domain_id="dom",
        sensor_id="s1",
        window_start=Decimal("300"),
        window_end=Decimal("600"),
        observed_value=0.15,
        historical_reference={
            "global_prior_events": 100,
            "src_prior_events": 40,
            "edge_prior_count": 5,
            "distinct_dst_count": 4,
            "surprisal_threshold": 3.0,
        },
        anomaly_score=2.8,
        is_anomalous=False,
        reason_code=AnomalyReasonCode.COMMON_DIRECTED_EDGE,
        supporting_observation_ids=("obs-tp-above",),
        total_supporting_observations=1,
        data_quality_limitations=(),
        config_fingerprint="0" * 64,
    )
    tp_at_boundary = replace(
        base_finding,
        subject_id="dom#10.70.0.1->dom#10.70.1.2",
        anomaly_score=2.5,
        supporting_observation_ids=("obs-tp-exact",),
    )
    fp_at_boundary = replace(
        base_finding,
        subject_id="dom#10.70.0.1->dom#10.70.1.3",
        anomaly_score=2.5,
        supporting_observation_ids=("obs-fp-exact",),
    )
    below_thresh = math.nextafter(2.5, -math.inf)
    fn_just_below = replace(
        base_finding,
        subject_id="dom#10.70.0.1->dom#10.70.1.4",
        anomaly_score=below_thresh,
        supporting_observation_ids=("obs-fn-below",),
    )
    tn_just_below = replace(
        base_finding,
        subject_id="dom#10.70.0.1->dom#10.70.1.5",
        anomaly_score=below_thresh,
        supporting_observation_ids=("obs-tn-below",),
    )

    metrics = _score_finding_split(
        detector_id=RareConnectionDetector.DETECTOR_ID,
        evaluation_unit=EvaluationUnit.FLOW_EDGE,
        split_name="test",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        findings_with_labels=[
            (base_finding, "MALICIOUS", "Malicious", "CalibratedTP"),
            (tp_at_boundary, "MALICIOUS", "Malicious", "ExactBoundaryTP"),
            (fp_at_boundary, "BENIGN", "Benign", "ExactBoundaryFP"),
            (fn_just_below, "MALICIOUS", "Malicious", "BelowThreshFN"),
            (tn_just_below, "BENIGN", "Benign", "BelowThreshTN"),
        ],
        threshold=2.5,
        threshold_selection_status="SELECTED_ON_VALIDATION",
        threshold_selection_detail={"default_threshold": 3.0, "selected_threshold": 2.5},
        missing_timestamp_or_end_count=0,
    )

    assert (metrics.tp, metrics.fp, metrics.tn, metrics.fn) == (2, 1, 1, 1)
    assert metrics.threshold_used == 2.5

    payload = json.loads(json.dumps(metrics.to_dict(), allow_nan=False))
    assert payload["threshold_used"] == 2.5
    assert len(payload["sample_true_positives"]) == 2
    assert len(payload["top_false_positives"]) == 1

    # Verify TP ordering (2.8 before 2.5) and untouched inner findings
    tp_0, tp_1 = payload["sample_true_positives"]
    assert tp_0["finding"] == base_finding.to_dict()
    assert tp_1["finding"] == tp_at_boundary.to_dict()
    assert tp_0["finding"]["finding_id"] == base_finding.finding_id
    assert tp_1["finding"]["finding_id"] == tp_at_boundary.finding_id
    for tp_ex in (tp_0, tp_1):
        assert tp_ex["finding"]["is_anomalous"] is False
        assert tp_ex["finding"]["reason_code"] == AnomalyReasonCode.COMMON_DIRECTED_EDGE.value
        assert tp_ex["split_name"] == "test"
        assert tp_ex["evaluation_prediction"] is True
        assert tp_ex["evaluation_threshold"] == payload["threshold_used"] == 2.5
        assert tp_ex["evaluation_outcome"] == "TP"
        assert _rederive_example_prediction(tp_ex) is True
    assert tp_1["finding"]["anomaly_score"] == tp_1["evaluation_threshold"] == 2.5

    # Verify exact-threshold FP example
    fp_0 = payload["top_false_positives"][0]
    assert fp_0["finding"] == fp_at_boundary.to_dict()
    assert fp_0["finding"]["finding_id"] == fp_at_boundary.finding_id
    assert fp_0["finding"]["is_anomalous"] is False
    assert fp_0["finding"]["reason_code"] == AnomalyReasonCode.COMMON_DIRECTED_EDGE.value
    assert fp_0["finding"]["anomaly_score"] == fp_0["evaluation_threshold"] == 2.5
    assert fp_0["split_name"] == "test"
    assert fp_0["evaluation_prediction"] is True
    assert fp_0["evaluation_threshold"] == payload["threshold_used"] == 2.5
    assert fp_0["evaluation_outcome"] == "FP"
    assert _rederive_example_prediction(fp_0) is True


def test_f09_gated_findings_never_appear_as_positive_examples():
    """F09: every structurally gated finding is excluded from TP/FP examples even when score >> threshold."""
    base = AnomalyFinding(
        detector_id=NodeDegreeAnomalyDetector.DETECTOR_ID,
        subject_type="NODE_OUTBOUND_DEGREE",
        subject_id="dom#10.71.0.1",
        routing_domain_id="dom",
        sensor_id="s1",
        window_start=Decimal("300"),
        window_end=Decimal("600"),
        observed_value=1.0,
        historical_reference={"direction": "OUTBOUND"},
        anomaly_score=99.0,
        is_anomalous=False,
        reason_code=AnomalyReasonCode.DEGREE_WITHIN_BASELINE,
        supporting_observation_ids=("obs-base",),
        total_supporting_observations=1,
        data_quality_limitations=(),
        config_fingerprint="0" * 64,
    )
    gated_specs = [
        ("cold_global", AnomalyReasonCode.COLD_START_GLOBAL_HISTORY, {"direction": "OUTBOUND"}),
        ("cold_src", AnomalyReasonCode.COLD_START_SOURCE_HISTORY, {"direction": "OUTBOUND"}),
        ("cold_node", AnomalyReasonCode.COLD_START_NODE_WINDOW_HISTORY, {"direction": "OUTBOUND"}),
        ("insuff_src", AnomalyReasonCode.INSUFFICIENT_SOURCE_SUPPORT, {"direction": "OUTBOUND"}),
        ("insuff_dst", AnomalyReasonCode.INSUFFICIENT_DISTINCT_DESTINATIONS, {"direction": "OUTBOUND"}),
        ("d2_def", AnomalyReasonCode.UNSEEN_EDGE_DEFERRED_TO_D1, {"direction": "OUTBOUND"}),
        ("d1_seen", AnomalyReasonCode.SEEN_DIRECTED_EDGE, {"direction": "OUTBOUND"}),
        ("min_delta_code", AnomalyReasonCode.DEGREE_BELOW_MIN_DELTA_FLOOR, {"direction": "OUTBOUND"}),
        ("scope_code", AnomalyReasonCode.NON_UNICAST_SCOPE_SUPPRESSED, {"direction": "OUTBOUND"}),
        ("min_delta_flag", AnomalyReasonCode.DEGREE_WITHIN_BASELINE, {"direction": "OUTBOUND", "below_min_delta_floor": True}),
        ("scope_flag", AnomalyReasonCode.DEGREE_WITHIN_BASELINE, {"direction": "OUTBOUND", "scope_suppressed": True}),
    ]
    labeled_rows = []
    gated_ids = set()
    for idx, (tag, rc, hr) in enumerate(gated_specs):
        f_mal = replace(
            base,
            subject_id=f"dom#10.71.1.{idx}",
            reason_code=rc,
            historical_reference=hr,
            supporting_observation_ids=(f"obs-mal-{tag}",),
        )
        f_ben = replace(
            base,
            subject_id=f"dom#10.71.2.{idx}",
            reason_code=rc,
            historical_reference=hr,
            supporting_observation_ids=(f"obs-ben-{tag}",),
        )
        gated_ids.add(f_mal.finding_id)
        gated_ids.add(f_ben.finding_id)
        labeled_rows.append((f_mal, "MALICIOUS", "Malicious", f"GatedMal-{tag}"))
        labeled_rows.append((f_ben, "BENIGN", "Benign", f"GatedBen-{tag}"))

    ungated_tp = replace(
        base,
        subject_id="dom#10.71.9.1",
        anomaly_score=0.5,
        is_anomalous=False,
        reason_code=AnomalyReasonCode.DEGREE_WITHIN_BASELINE,
        supporting_observation_ids=("obs-ungated-tp",),
    )
    ungated_fp = replace(
        base,
        subject_id="dom#10.71.9.2",
        anomaly_score=0.5,
        is_anomalous=False,
        reason_code=AnomalyReasonCode.DEGREE_WITHIN_BASELINE,
        supporting_observation_ids=("obs-ungated-fp",),
    )
    labeled_rows.append((ungated_tp, "MALICIOUS", "Malicious", "UngatedTP"))
    labeled_rows.append((ungated_fp, "BENIGN", "Benign", "UngatedFP"))

    metrics = _score_finding_split(
        detector_id=NodeDegreeAnomalyDetector.DETECTOR_ID,
        evaluation_unit=EvaluationUnit.NODE_WINDOW,
        split_name="test",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        findings_with_labels=labeled_rows,
        threshold=0.0001,
        threshold_selection_status="SELECTED_ON_VALIDATION",
        threshold_selection_detail={},
        missing_timestamp_or_end_count=0,
        max_examples=50,
    )

    assert metrics.tp == 1
    assert metrics.fp == 1
    assert metrics.fn == len(gated_specs)
    assert metrics.tn == len(gated_specs)
    assert len(metrics.sample_true_positives) == 1
    assert len(metrics.top_false_positives) == 1

    tp_ex = metrics.sample_true_positives[0]
    fp_ex = metrics.top_false_positives[0]
    assert tp_ex["finding"]["finding_id"] == ungated_tp.finding_id
    assert fp_ex["finding"]["finding_id"] == ungated_fp.finding_id
    assert tp_ex["finding"]["finding_id"] not in gated_ids
    assert fp_ex["finding"]["finding_id"] not in gated_ids
    assert tp_ex["evaluation_prediction"] is True
    assert tp_ex["evaluation_threshold"] == metrics.threshold_used == 0.0001
    assert tp_ex["evaluation_outcome"] == "TP"
    assert fp_ex["evaluation_prediction"] is True
    assert fp_ex["evaluation_threshold"] == metrics.threshold_used == 0.0001
    assert fp_ex["evaluation_outcome"] == "FP"


def test_f09_main_and_benign_tail_paths_emit_tp_and_fp_calibrated_examples_and_json_roundtrip():
    """F09: ACTIVE_PHASE_PLUS_BENIGN_TAIL emits calibrated TP and FP examples on both test and benign_tail splits."""
    base_ts = 1725148800  # exact multiple of 60
    window_seconds = 60
    raw_lines: List[str] = []
    label_specs: List[tuple[str, str, str]] = []
    uid_seq = 0

    def _emit(win_idx: int, offset: int, src: str, dst: str, raw_lbl: str, norm_lbl: str, detail: str) -> None:
        nonlocal uid_seq
        uid_seq += 1
        raw_lines.append(
            json.dumps(
                {
                    "ts": f"{base_ts + win_idx * window_seconds + offset}.0",
                    "uid": f"CF09Tail{uid_seq:05d}",
                    "id.orig_h": src,
                    "id.orig_p": 42000 + uid_seq,
                    "id.resp_h": dst,
                    "id.resp_p": 443,
                    "proto": "tcp",
                    "duration": "0.5",
                }
            )
        )
        label_specs.append((raw_lbl, norm_lbl, detail))

    # Active phase: windows 0..9 (10 windows); active_end_epoch at end of window 9 -> tail_start = window 10
    # Baseline (windows 0..3): steady benign 2 flows/window per host (4 flows/window)
    for w in range(4):
        for i in range(2):
            _emit(w, 5 + i, "10.72.0.1", "10.72.1.1", "Benign", "BENIGN", "BaseQuiet")
            _emit(w, 15 + i, "10.72.0.2", "10.72.1.2", "Benign", "BENIGN", "BaseQuiet")

    # Validation (windows 4..5): benign hosts stay at <= 2 flows/window; malicious host bursts 5 flows in w=4 -> score up to 5/20 = 0.25
    # With b0_flow_rate_threshold=20, detector config threshold is 1.0, so validation selects 0.15 (< 1.0)!
    for w in (4, 5):
        for i in range(2):
            _emit(w, 5 + i, "10.72.0.1", "10.72.1.1", "Benign", "BENIGN", "ValQuiet")
            _emit(w, 15 + i, "10.72.0.2", "10.72.1.2", "Benign", "BENIGN", "ValQuiet")
    for i in range(5):
        _emit(4, 30 + i, "10.72.0.9", "10.72.9.1", "Malicious", "MALICIOUS", "ValBurst")

    # Test (windows 6..9):
    # - w=7: benign host bursts 5 flows (score up to 0.25 < 1.0) -> calibrated FP with inner is_anomalous=False
    # - w=8: malicious host bursts 6 flows (score up to 0.30 < 1.0) -> calibrated TP with inner is_anomalous=False
    for w in (6, 7, 8, 9):
        for i in range(2):
            _emit(w, 5 + i, "10.72.0.1", "10.72.1.1", "Benign", "BENIGN", "TestQuiet")
    for i in range(5):
        _emit(7, 20 + i, "10.72.0.2", "10.72.1.2", "Benign", "BENIGN", "TestBenignBurstFP")
    for i in range(6):
        _emit(8, 20 + i, "10.72.0.9", "10.72.9.2", "Malicious", "MALICIOUS", "TestMaliciousBurstTP")

    # Benign tail (windows 10..11):
    # - w=10: benign host bursts 5 flows (score up to 0.25 < 1.0) -> benign_tail calibrated FP
    # - w=11: late malicious burst 6 flows (score up to 0.30 < 1.0) -> benign_tail calibrated TP
    for i in range(5):
        _emit(10, 10 + i, "10.72.0.2", "10.72.1.2", "Benign", "BENIGN", "TailBenignBurstFP")
    for i in range(6):
        _emit(11, 10 + i, "10.72.0.9", "10.72.9.3", "Malicious", "MALICIOUS", "TailMaliciousBurstTP")

    obs = list(iter_zeek_conn_lines(raw_lines, sensor_id="s1", routing_domain_id="f09-tail"))
    gt = {
        o.observation_id: GroundTruthRecord("f09-tail", o.observation_id, raw, norm, det, idx)
        for idx, (o, (raw, norm, det)) in enumerate(zip(obs, label_specs), start=1)
    }
    cfg = AnalyticsConfig(window_seconds=window_seconds, b0_flow_rate_threshold=20)
    active_end = Decimal(str(base_ts + 10 * window_seconds))

    report = evaluate_capture(
        obs,
        gt,
        capture_id="f09-tail",
        protocol=CaptureEvalProtocol.ACTIVE_PHASE_PLUS_BENIGN_TAIL,
        config=cfg,
        baseline_frac=0.4,
        validation_frac=0.2,
        active_end_epoch=active_end,
        max_validation_fpr=0.01,
        measure_memory=False,
    )

    # Full CaptureEvaluationReport JSON serialization round-trip
    report_dict = json.loads(json.dumps(report.to_dict(), allow_nan=False))
    det_id = StaticPerFlowBurstBaseline.DETECTOR_ID
    test_m = report_dict["metrics_by_detector"][det_id]
    tail_m = report_dict["benign_tail_metrics_by_detector"][det_id]

    assert test_m["threshold_used"] < 1.0
    assert tail_m["threshold_used"] == test_m["threshold_used"]

    for expected_split, metrics_block in (("test", test_m), ("benign_tail", tail_m)):
        assert metrics_block["tp"] >= 1
        assert metrics_block["fp"] >= 1
        assert len(metrics_block["sample_true_positives"]) >= 1
        assert len(metrics_block["top_false_positives"]) >= 1

        for bucket, expected_outcome in (
            ("sample_true_positives", "TP"),
            ("top_false_positives", "FP"),
        ):
            for ex in metrics_block[bucket]:
                assert ex["split_name"] == expected_split
                assert ex["evaluation_prediction"] is True
                assert ex["evaluation_threshold"] == metrics_block["threshold_used"]
                assert ex["evaluation_outcome"] == expected_outcome
                # Calibrated threshold < 1.0 -> inner finding stays non-anomalous per detector config
                assert ex["finding"]["is_anomalous"] is False
                assert ex["finding"]["reason_code"] == AnomalyReasonCode.STATIC_FLOW_RATE_WITHIN_THRESHOLD.value
                assert ex["finding"]["anomaly_score"] >= ex["evaluation_threshold"]
                assert _rederive_example_prediction(ex) is True


def test_f09_existing_synthetic_fixture_calibrated_examples_and_unchanged_aggregates():
    """F09: on pilot-synthetic-1, calibrated examples expose evaluation decision fields while aggregates stay identical."""
    obs, gt = build_deterministic_pilot_fixtures()
    cfg = AnalyticsConfig(window_seconds=300)
    report = evaluate_capture(
        obs,
        gt,
        capture_id="pilot-synthetic-1",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        config=cfg,
        measure_memory=False,
    )
    payload = json.loads(json.dumps(report.to_dict(), allow_nan=False))

    # Detectors calibrated below their static threshold=1.0 on pilot-synthetic-1 MUST show
    # inner is_anomalous=False paired with evaluation_prediction=True and evaluation_threshold=threshold_used.
    for det_id, expected_thresh, expected_reason in (
        (StaticPerFlowBurstBaseline.DETECTOR_ID, 0.2, AnomalyReasonCode.STATIC_FLOW_RATE_WITHIN_THRESHOLD.value),
        (StaticNodeDegreeBaseline.DETECTOR_ID, 0.4, AnomalyReasonCode.STATIC_NODE_DEGREE_WITHIN_THRESHOLD.value),
        (StaticFlowRateBaseline.DETECTOR_ID, 0.2, AnomalyReasonCode.STATIC_FLOW_RATE_WITHIN_THRESHOLD.value),
    ):
        m = payload["metrics_by_detector"][det_id]
        assert m["threshold_used"] == pytest.approx(expected_thresh)
        assert len(m["top_false_positives"]) >= 1
        assert len(m["sample_true_positives"]) >= 1
        fp_ex = m["top_false_positives"][0]
        assert fp_ex["finding"]["is_anomalous"] is False
        assert fp_ex["finding"]["reason_code"] == expected_reason
        assert fp_ex["evaluation_prediction"] is True
        assert fp_ex["evaluation_threshold"] == m["threshold_used"]
        assert fp_ex["evaluation_outcome"] == "FP"
        assert fp_ex["split_name"] == "test"
        assert _rederive_example_prediction(fp_ex) is True

    # Every example across every detector obeys re-derivation and exact threshold linkage
    for det_id, m in payload["metrics_by_detector"].items():
        for bucket, expected_outcome in (
            ("top_false_positives", "FP"),
            ("sample_true_positives", "TP"),
        ):
            assert len(m[bucket]) <= 5
            for ex in m[bucket]:
                assert ex["split_name"] == "test"
                assert ex["evaluation_prediction"] is True
                assert ex["evaluation_threshold"] == m["threshold_used"]
                assert ex["evaluation_outcome"] == expected_outcome
                assert _rederive_example_prediction(ex) is True
