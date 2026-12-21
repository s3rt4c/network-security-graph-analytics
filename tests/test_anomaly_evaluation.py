"""
Stage 5 regression tests for Stage 4 evaluation methodology, exact pure-Python metrics,
validation-only threshold selection, lossless node-window labeling, single-class protocol
honesty, and deterministic synthetic pilot fixtures.
"""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
import json
from typing import Dict, List

import pytest

from src.anomaly.dataset import GroundTruthRecord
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
    select_threshold_on_validation,
)
from src.anomaly.models import (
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
