"""
Stage 5 regression tests for strictly prequential detectors (D1, D2, D3),
universal static baselines (B0), partition isolation, and zero-lookahead invariance.
"""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal, localcontext
import json
import math
import types
from typing import Iterator, List

import pytest

from src.anomaly.detectors import (
    AnomalyDetectionPipeline,
    NewConnectionDetector,
    NodeDegreeAnomalyDetector,
    RareConnectionDetector,
    StaticFlowRateBaseline,
    StaticNodeDegreeBaseline,
    _BoundedEvidenceAccumulator,
)
from src.anomaly.models import (
    ANOMALY_FINDING_SCHEMA_VERSION,
    STREAMING_RUN_STATS_SCHEMA_VERSION,
    AddressScopePolicy,
    AnalyticsConfig,
    AnomalyFinding,
    AnomalyReasonCode,
    D2ScoreMode,
    DataQualityLimitation,
    EdgeIdentityMode,
    EvidenceCountSemantics,
    IngestionQualityReport,
    StreamingRunStats,
    TemporalFlowEvent,
    TimestampAvailabilityPolicy,
    compute_finding_id,
)
from src.anomaly.replay_adapter import OfflineReplayAdapter
from src.anomaly.temporal import extract_temporal_event
from src.ingestion.zeek_conn_parser import iter_zeek_conn_lines


def _make_event(
    uid: str,
    ts: str,
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    *,
    src_port: int = 50000,
    dst_port: int = 443,
    proto: str = "tcp",
    duration: str = "1.0",
    domain: str = "corp-a",
    sensor: str = "sensor-1",
) -> TemporalFlowEvent:
    line = json.dumps(
        {
            "ts": ts,
            "uid": uid,
            "id.orig_h": src_ip,
            "id.orig_p": src_port,
            "id.resp_h": dst_ip,
            "id.resp_p": dst_port,
            "proto": proto,
            "duration": duration,
        }
    )
    obs = list(iter_zeek_conn_lines([line], sensor_id=sensor, routing_domain_id=domain))[0]
    ev, reason = extract_temporal_event(obs, TimestampAvailabilityPolicy.END_TIME_WITH_START_FALLBACK)
    assert reason is None and ev is not None
    return ev


# ---------------------------------------------------------------------------
# D1: New Connection Detector
# ---------------------------------------------------------------------------

def test_d1_cold_start_seen_unseen_directionality_and_ephemeral_ports():
    cfg = AnalyticsConfig(
        d1_min_global_history=4,
        d1_min_source_history=2,
        d1_score_threshold=0.5,
    )
    det = NewConnectionDetector(cfg)

    # First 4 events: global cold-start (global_prior = 0, 1, 2, 3 < 4)
    for i in range(4):
        ev = _make_event(f"W{i}", str(1000 + i), src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=50000 + i)
        f = det.score_and_update(ev)
        assert f.reason_code == AnomalyReasonCode.COLD_START_GLOBAL_HISTORY
        assert f.anomaly_score == 0.0
        assert f.is_anomalous is False

    # Event 5: same directed edge with NEW ephemeral src_port -> SEEN_DIRECTED_EDGE
    ev_seen = _make_event("S1", "1010", src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=61111)
    f_seen = det.score_and_update(ev_seen)
    assert f_seen.reason_code == AnomalyReasonCode.SEEN_DIRECTED_EDGE
    assert f_seen.anomaly_score == 0.0
    assert f_seen.is_anomalous is False

    # Event 6: brand-new source (src_prior = 0 < 2) -> COLD_START_SOURCE_HISTORY
    ev_new_src = _make_event("NS1", "1011", src_ip="10.0.0.99", dst_ip="10.0.0.2")
    f_ns = det.score_and_update(ev_new_src)
    assert f_ns.reason_code == AnomalyReasonCode.COLD_START_SOURCE_HISTORY
    assert f_ns.anomaly_score == 0.0
    assert f_ns.is_anomalous is False

    # Event 7: warmed-up source 10.0.0.1 (src_prior = 5) talks to unseen destination 10.0.0.55
    ev_unseen = _make_event("UN1", "1012", src_ip="10.0.0.1", dst_ip="10.0.0.55")
    f_unseen = det.score_and_update(ev_unseen)
    expected_score = 1.0 - 1.0 / (1.0 + math.log1p(5))
    assert f_unseen.reason_code == AnomalyReasonCode.UNSEEN_DIRECTED_EDGE
    assert f_unseen.anomaly_score == pytest.approx(expected_score, rel=1e-12)
    assert f_unseen.is_anomalous is True
    assert f_unseen.historical_reference["src_prior_events"] == 5
    assert f_unseen.historical_reference["edge_prior_count"] == 0

    # Event 8: immediate repeat of 10.0.0.1 -> 10.0.0.55 is NOW SEEN (prequential update verified)
    ev_unseen_repeat = _make_event("UN2", "1013", src_ip="10.0.0.1", dst_ip="10.0.0.55")
    f_repeat = det.score_and_update(ev_unseen_repeat)
    assert f_repeat.reason_code == AnomalyReasonCode.SEEN_DIRECTED_EDGE
    assert f_repeat.is_anomalous is False

    # Event 9: reverse direction 10.0.0.2 -> 10.0.0.1 is distinct from 10.0.0.1 -> 10.0.0.2
    # Warm up 10.0.0.2 first with 2 events to 10.0.0.3
    det.score_and_update(_make_event("R0", "1014", src_ip="10.0.0.2", dst_ip="10.0.0.3"))
    det.score_and_update(_make_event("R1", "1015", src_ip="10.0.0.2", dst_ip="10.0.0.3"))
    f_rev = det.score_and_update(_make_event("R2", "1016", src_ip="10.0.0.2", dst_ip="10.0.0.1"))
    assert f_rev.reason_code == AnomalyReasonCode.UNSEEN_DIRECTED_EDGE
    assert f_rev.is_anomalous is True


def test_d1_rejects_out_of_order_availability_time():
    det = NewConnectionDetector()
    det.score_and_update(_make_event("T1", "2000", duration="5"))
    with pytest.raises(ValueError, match="out-of-order"):
        det.score_and_update(_make_event("T2", "1990", duration="1"))


# ---------------------------------------------------------------------------
# D2: Rare Connection Detector
# ---------------------------------------------------------------------------

def test_d2_defers_unseen_to_d1_and_computes_exact_smoothed_surprisal():
    cfg = AnalyticsConfig(
        d2_min_global_history=5,
        d2_min_source_support=10,
        d2_min_distinct_destinations=2,
        d2_laplace_alpha=0.5,
        d2_surprisal_threshold=2.5,
    )
    det = RareConnectionDetector(cfg)

    # First occurrence of A -> B (edge_prior == 0) MUST defer to D1
    f0 = det.score_and_update(_make_event("E0", "1000", src_ip="10.0.0.1", dst_ip="10.0.0.2"))
    assert f0.reason_code == AnomalyReasonCode.UNSEEN_EDGE_DEFERRED_TO_D1
    assert f0.anomaly_score == 0.0
    assert f0.is_anomalous is False

    # Repeat A -> B during global cold-start (global_prior = 1 < 5)
    f1 = det.score_and_update(_make_event("E1", "1001", src_ip="10.0.0.1", dst_ip="10.0.0.2"))
    assert f1.reason_code == AnomalyReasonCode.COLD_START_GLOBAL_HISTORY

    # Build up to 9 total events on A -> B (all same dst)
    for i in range(2, 9):
        det.score_and_update(_make_event(f"E{i}", str(1000 + i), src_ip="10.0.0.1", dst_ip="10.0.0.2"))

    # At src_prior=9 (<10), A -> B has INSUFFICIENT_SOURCE_SUPPORT
    f_low_sup = det.score_and_update(_make_event("E9", "1009", src_ip="10.0.0.1", dst_ip="10.0.0.2"))
    assert f_low_sup.reason_code == AnomalyReasonCode.INSUFFICIENT_SOURCE_SUPPORT

    # At src_prior=10, distinct_dst_count=1 (<2) -> INSUFFICIENT_DISTINCT_DESTINATIONS
    f_low_k = det.score_and_update(_make_event("E10", "1010", src_ip="10.0.0.1", dst_ip="10.0.0.2"))
    assert f_low_k.reason_code == AnomalyReasonCode.INSUFFICIENT_DISTINCT_DESTINATIONS

    # First occurrence of A -> C (unseen!) MUST STILL defer to D1
    f_unseen_c = det.score_and_update(_make_event("C0", "1011", src_ip="10.0.0.1", dst_ip="10.0.0.3"))
    assert f_unseen_c.reason_code == AnomalyReasonCode.UNSEEN_EDGE_DEFERRED_TO_D1
    assert f_unseen_c.anomaly_score == 0.0
    assert f_unseen_c.is_anomalous is False

    # Now A has src_prior=12 (11 to B, 1 to C), distinct_dst_count=2.
    # Second occurrence of A -> C is SEEN (edge_prior=1), and RARE!
    f_rare = det.score_and_update(_make_event("C1", "1012", src_ip="10.0.0.1", dst_ip="10.0.0.3"))
    expected_p = (1 + 0.5) / (12 + 0.5 * 2)  # 1.5 / 13.0
    expected_surprisal = -math.log2(expected_p)  # ~3.115 bits >= 2.5
    assert f_rare.reason_code == AnomalyReasonCode.RARE_DIRECTED_EDGE
    assert f_rare.anomaly_score == pytest.approx(expected_surprisal, rel=1e-12)
    assert f_rare.is_anomalous is True
    assert f_rare.historical_reference["smoothed_probability"] == pytest.approx(expected_p, rel=1e-12)

    # Next occurrence of A -> B (edge_prior=11, src_prior=13, K=2) is COMMON!
    f_common = det.score_and_update(_make_event("B_common", "1013", src_ip="10.0.0.1", dst_ip="10.0.0.2"))
    expected_p_b = (11 + 0.5) / (13 + 0.5 * 2)  # 11.5 / 14.0
    assert f_common.reason_code == AnomalyReasonCode.COMMON_DIRECTED_EDGE
    assert f_common.anomaly_score == pytest.approx(-math.log2(expected_p_b), rel=1e-12)
    assert f_common.is_anomalous is False


# ---------------------------------------------------------------------------
# D3: Node Degree Anomaly Detector (MAD, mean_ad, constant fallback, inactive 0s)
# ---------------------------------------------------------------------------

def test_d3_distinct_neighbors_deduplication_and_evidence_truncation():
    cfg = AnalyticsConfig(
        window_seconds=300,
        d3_min_history_windows=2,
        max_evidence_ids=3,
    )
    det = NodeDegreeAnomalyDetector(cfg)

    # 5 repeated observations to the SAME destination in window [0, 300)
    for i in range(5):
        det.process_event(_make_event(f"DUP{i}", str(10 + i), src_ip="10.0.0.1", dst_ip="10.0.0.2"))

    findings = det.finalize()
    out_finding = [
        f for f in findings if f.subject_id == "corp-a#10.0.0.1" and f.subject_type == "NODE_OUTBOUND_DEGREE"
    ][0]
    in_finding = [
        f for f in findings if f.subject_id == "corp-a#10.0.0.2" and f.subject_type == "NODE_INBOUND_DEGREE"
    ][0]

    # Repeated edges MUST NOT inflate degree!
    assert out_finding.observed_value == 1.0
    assert in_finding.observed_value == 1.0
    assert out_finding.total_supporting_observations == 5
    assert len(out_finding.supporting_observation_ids) == 3
    assert list(out_finding.supporting_observation_ids) == sorted(out_finding.supporting_observation_ids)
    assert DataQualityLimitation.EVIDENCE_TRUNCATED.value in out_finding.data_quality_limitations


def test_d3_mad_mean_ad_and_constant_history_fallbacks_and_inactive_zero_windows():
    # Case A: MAD > 0
    cfg = AnalyticsConfig(
        window_seconds=60,
        d3_min_history_windows=4,
        d3_robust_z_threshold=3.5,
        d3_zero_mad_min_delta=3,
    )
    # 4 prior windows with degrees [1, 2, 3, 4] -> median=2.5, abs_devs=[1.5,0.5,0.5,1.5], MAD=1.0, scale=1.4826
    prior_degrees = [1, 2, 3, 4]
    det_mad = NodeDegreeAnomalyDetector(cfg)
    emitted: List = []
    for w_idx, deg in enumerate(prior_degrees):
        base_ts = w_idx * 60 + 10
        for d in range(deg):
            emitted.extend(
                det_mad.process_event(
                    _make_event(f"M_{w_idx}_{d}", str(base_ts + d), src_ip="10.0.0.1", dst_ip=f"10.0.1.{d + 1}")
                )
            )
    # Window 4: spike degree = 10 -> z = (10 - 2.5) / 1.4826 = 5.0587 >= 3.5
    for d in range(10):
        emitted.extend(
            det_mad.process_event(
                _make_event(f"M_spike_{d}", str(4 * 60 + 10 + d), src_ip="10.0.0.1", dst_ip=f"10.0.2.{d + 1}")
            )
        )
    emitted.extend(det_mad.finalize())
    src_out = [
        f for f in emitted if f.subject_id == "corp-a#10.0.0.1" and f.subject_type == "NODE_OUTBOUND_DEGREE"
    ]
    assert len(src_out) == 5
    # First 4 windows are cold-start
    assert all(f.reason_code == AnomalyReasonCode.COLD_START_NODE_WINDOW_HISTORY for f in src_out[:4])
    spike_f = src_out[4]
    assert spike_f.reason_code == AnomalyReasonCode.DEGREE_ROBUST_ZSCORE_EXCEEDED
    assert spike_f.is_anomalous is True
    assert spike_f.anomaly_score == pytest.approx((10.0 - 2.5) / (1.4826 * 1.0), rel=1e-9)
    assert spike_f.historical_reference["scale_method"] == "mad"

    # Case B: MAD == 0, mean_ad > 0 (history [2, 2, 2, 4] -> median=2, abs_devs=[0,0,0,2], MAD=0, mean_ad=0.5)
    # raw_scale = 1.2533 * 0.5 = 0.62665 < unified default scale_floor = 3 / 3.5 = 0.85714...
    det_mean_ad = NodeDegreeAnomalyDetector(cfg)
    emitted_b: List = []
    for w_idx, deg in enumerate([2, 2, 2, 4]):
        base_ts = w_idx * 60 + 10
        for d in range(deg):
            emitted_b.extend(
                det_mean_ad.process_event(
                    _make_event(f"B_{w_idx}_{d}", str(base_ts + d), src_ip="10.0.0.1", dst_ip=f"10.0.1.{d + 1}")
                )
            )
    for d in range(6):
        emitted_b.extend(
            det_mean_ad.process_event(
                _make_event(f"B_spike_{d}", str(4 * 60 + 10 + d), src_ip="10.0.0.1", dst_ip=f"10.0.2.{d + 1}")
            )
        )
    emitted_b.extend(det_mean_ad.finalize())
    spike_b = [
        f for f in emitted_b if f.subject_id == "corp-a#10.0.0.1" and f.subject_type == "NODE_OUTBOUND_DEGREE"
    ][-1]
    assert spike_b.historical_reference["scale_method"] == "mean_ad"
    assert DataQualityLimitation.ZERO_MAD_MEAN_AD_FALLBACK.value in spike_b.data_quality_limitations
    assert DataQualityLimitation.ZERO_MAD_SCALE_FLOOR_APPLIED.value in spike_b.data_quality_limitations
    assert spike_b.historical_reference["raw_scale"] == pytest.approx(1.2533 * 0.5, rel=1e-9)
    assert spike_b.historical_reference["effective_scale"] == pytest.approx(3.0 / 3.5, rel=1e-9)
    expected_z_b = ((6.0 - 2.0) / 3.0) * 3.5
    assert spike_b.anomaly_score == pytest.approx(expected_z_b, rel=1e-9)
    assert spike_b.is_anomalous is True

    # Case B2: MAD == 0, mean_ad large enough that raw_scale > scale_floor
    # history [2, 2, 2, 6] -> median=2, mean_ad=1.0, raw_scale=1.2533 > 0.85714
    det_mean_ad_hi = NodeDegreeAnomalyDetector(cfg)
    emitted_b2: List = []
    for w_idx, deg in enumerate([2, 2, 2, 6]):
        base_ts = w_idx * 60 + 10
        for d in range(deg):
            emitted_b2.extend(
                det_mean_ad_hi.process_event(
                    _make_event(f"B2_{w_idx}_{d}", str(base_ts + d), src_ip="10.0.0.1", dst_ip=f"10.0.1.{d + 1}")
                )
            )
    for d in range(7):  # delta = 5 >= 3 -> z = 5 / 1.2533 = 3.9895 >= 3.5
        emitted_b2.extend(
            det_mean_ad_hi.process_event(
                _make_event(f"B2_sp_{d}", str(4 * 60 + 10 + d), src_ip="10.0.0.1", dst_ip=f"10.0.2.{d + 1}")
            )
        )
    emitted_b2.extend(det_mean_ad_hi.finalize())
    spike_b2 = [
        f for f in emitted_b2 if f.subject_id == "corp-a#10.0.0.1" and f.subject_type == "NODE_OUTBOUND_DEGREE"
    ][-1]
    assert spike_b2.historical_reference["scale_method"] == "mean_ad"
    assert DataQualityLimitation.ZERO_MAD_MEAN_AD_FALLBACK.value in spike_b2.data_quality_limitations
    assert DataQualityLimitation.ZERO_MAD_SCALE_FLOOR_APPLIED.value not in spike_b2.data_quality_limitations
    assert spike_b2.anomaly_score == pytest.approx(5.0 / (1.2533 * 1.0), rel=1e-9)
    assert spike_b2.is_anomalous is True

    # Case C: MAD == 0, mean_ad == 0 (constant history [2, 2, 2, 2])
    det_const = NodeDegreeAnomalyDetector(cfg)
    emitted_c: List = []
    for w_idx in range(4):
        base_ts = w_idx * 60 + 10
        for d in range(2):
            emitted_c.extend(
                det_const.process_event(
                    _make_event(f"C_{w_idx}_{d}", str(base_ts + d), src_ip="10.0.0.1", dst_ip=f"10.0.1.{d + 1}")
                )
            )
    # Window 4: degree 4 (delta=2 < 3 -> gated by min-delta floor, score=0.0)
    for d in range(4):
        emitted_c.extend(
            det_const.process_event(
                _make_event(f"C_ok_{d}", str(4 * 60 + 10 + d), src_ip="10.0.0.1", dst_ip=f"10.0.3.{d + 1}")
            )
        )
    # Note: Window 4 committed 4 so history becomes [2,2,2,2,4]; test spike directly in a fresh detector
    emitted_c.extend(det_const.finalize())
    f_c_ok = [
        f for f in emitted_c if f.subject_id == "corp-a#10.0.0.1" and f.subject_type == "NODE_OUTBOUND_DEGREE"
    ][-1]
    assert f_c_ok.reason_code == AnomalyReasonCode.DEGREE_BELOW_MIN_DELTA_FLOOR
    assert f_c_ok.anomaly_score == 0.0
    assert f_c_ok.is_anomalous is False
    assert f_c_ok.historical_reference["below_min_delta_floor"] is True
    assert DataQualityLimitation.ZERO_MAD_CONSTANT_HISTORY_FALLBACK.value in f_c_ok.data_quality_limitations
    assert DataQualityLimitation.ZERO_MAD_SCALE_FLOOR_APPLIED.value in f_c_ok.data_quality_limitations

    det_const2 = NodeDegreeAnomalyDetector(cfg)
    emitted_c2: List = []
    for w_idx in range(4):
        base_ts = w_idx * 60 + 10
        for d in range(2):
            emitted_c2.extend(
                det_const2.process_event(
                    _make_event(f"C2_{w_idx}_{d}", str(base_ts + d), src_ip="10.0.0.1", dst_ip=f"10.0.1.{d + 1}")
                )
            )
    # Window 4: degree 5 (delta=3 >= 3 -> anomalous!)
    for d in range(5):
        emitted_c2.extend(
            det_const2.process_event(
                _make_event(f"C2_sp_{d}", str(4 * 60 + 10 + d), src_ip="10.0.0.1", dst_ip=f"10.0.4.{d + 1}")
            )
        )
    emitted_c2.extend(det_const2.finalize())
    f_c_spike = [
        f for f in emitted_c2 if f.subject_id == "corp-a#10.0.0.1" and f.subject_type == "NODE_OUTBOUND_DEGREE"
    ][-1]
    assert f_c_spike.reason_code == AnomalyReasonCode.DEGREE_CONSTANT_HISTORY_DELTA_EXCEEDED
    assert f_c_spike.is_anomalous is True
    assert DataQualityLimitation.ZERO_MAD_CONSTANT_HISTORY_FALLBACK.value in f_c_spike.data_quality_limitations

    # Case D: Inactive 0-degree windows inserted between first_active_window and current_window
    det_gap = NodeDegreeAnomalyDetector(cfg)
    emitted_g: List = []
    # Window 0: active with degree 1
    emitted_g.extend(det_gap.process_event(_make_event("G0", "10", src_ip="10.0.0.1", dst_ip="10.0.0.2")))
    # Windows 1, 2, 3: completely inactive for 10.0.0.1 (3 zero-degree windows inserted -> history=[1, 0, 0, 0])
    # Window 4 (ts=250): active with degree 5 -> scored against [1, 0, 0, 0] (median=0, MAD=0, mean_ad=0.25)
    for d in range(5):
        emitted_g.extend(
            det_gap.process_event(
                _make_event(f"G4_{d}", str(4 * 60 + 10 + d), src_ip="10.0.0.1", dst_ip=f"10.0.9.{d + 1}")
            )
        )
    emitted_g.extend(det_gap.finalize())
    f_gap = [
        f for f in emitted_g if f.subject_id == "corp-a#10.0.0.1" and f.subject_type == "NODE_OUTBOUND_DEGREE"
    ][-1]
    assert f_gap.historical_reference["history_window_count"] == 4
    assert f_gap.historical_reference["median"] == 0.0
    assert f_gap.historical_reference["mean_ad"] == pytest.approx(0.25, rel=1e-12)
    assert f_gap.is_anomalous is True


# ---------------------------------------------------------------------------
# Partition Isolation, Baselines, Determinism, & Zero-Lookahead Proof
# ---------------------------------------------------------------------------

def test_partition_isolation_overlapping_rfc1918_and_per_sensor():
    cfg = AnalyticsConfig(d1_min_global_history=2, d1_min_source_history=2, per_sensor_isolation=True)
    det = NewConnectionDetector(cfg)

    # Warm up corp-a / sensor-1 with 10.0.0.1 -> 10.0.0.2
    det.score_and_update(_make_event("A0", "100", domain="corp-a", sensor="sensor-1"))
    det.score_and_update(_make_event("A1", "101", domain="corp-a", sensor="sensor-1"))

    # Same RFC 1918 IPs in corp-b MUST STILL be in global cold-start (zero cross-domain bleed!)
    f_b = det.score_and_update(_make_event("B0", "102", domain="corp-b", sensor="sensor-1"))
    assert f_b.reason_code == AnomalyReasonCode.COLD_START_GLOBAL_HISTORY
    assert f_b.historical_reference["global_prior_events"] == 0

    # Same domain corp-a on different sensor-2 MUST STILL be isolated when per_sensor_isolation=True
    f_s2 = det.score_and_update(_make_event("S2_0", "103", domain="corp-a", sensor="sensor-2"))
    assert f_s2.reason_code == AnomalyReasonCode.COLD_START_GLOBAL_HISTORY
    assert f_s2.historical_reference["global_prior_events"] == 0

    # With per_sensor_isolation=False, sensor-2 shares corp-a history!
    cfg_shared = AnalyticsConfig(d1_min_global_history=2, d1_min_source_history=2, per_sensor_isolation=False)
    det_shared = NewConnectionDetector(cfg_shared)
    det_shared.score_and_update(_make_event("SH0", "100", domain="corp-a", sensor="sensor-1"))
    det_shared.score_and_update(_make_event("SH1", "101", domain="corp-a", sensor="sensor-1"))
    f_shared = det_shared.score_and_update(_make_event("SH2", "102", domain="corp-a", sensor="sensor-2"))
    assert f_shared.reason_code == AnomalyReasonCode.SEEN_DIRECTED_EDGE


def test_b0_static_baselines():
    cfg = AnalyticsConfig(window_seconds=60, b0_flow_rate_threshold=3, b0_node_degree_threshold=3)
    b0_rate = StaticFlowRateBaseline(cfg)
    b0_deg = StaticNodeDegreeBaseline(cfg)

    events = [
        _make_event("B0_1", "10", src_ip="10.0.0.1", dst_ip="10.0.0.2"),
        _make_event("B0_2", "11", src_ip="10.0.0.1", dst_ip="10.0.0.3"),
        _make_event("B0_3", "12", src_ip="10.0.0.1", dst_ip="10.0.0.4"),
        _make_event("B0_4", "13", src_ip="10.0.0.5", dst_ip="10.0.0.6"),
    ]
    for ev in events:
        b0_rate.process_event(ev)
        b0_deg.process_event(ev)

    rate_findings = b0_rate.finalize()
    deg_findings = b0_deg.finalize()

    rate_map = {f.subject_id: f for f in rate_findings}
    assert rate_map["corp-a#10.0.0.1"].is_anomalous is True
    assert rate_map["corp-a#10.0.0.1"].reason_code == AnomalyReasonCode.STATIC_FLOW_RATE_EXCEEDED
    assert rate_map["corp-a#10.0.0.5"].is_anomalous is False
    assert rate_map["corp-a#10.0.0.5"].reason_code == AnomalyReasonCode.STATIC_FLOW_RATE_WITHIN_THRESHOLD

    deg_out = {
        f.subject_id: f for f in deg_findings if f.subject_type == "NODE_OUTBOUND_DEGREE"
    }
    assert deg_out["corp-a#10.0.0.1"].is_anomalous is True
    assert deg_out["corp-a#10.0.0.1"].reason_code == AnomalyReasonCode.STATIC_NODE_DEGREE_EXCEEDED
    assert deg_out["corp-a#10.0.0.5"].is_anomalous is False


def test_pipeline_determinism_and_strict_zero_lookahead_invariance():
    cfg = AnalyticsConfig(
        window_seconds=60,
        d1_min_global_history=3,
        d1_min_source_history=2,
        d2_min_global_history=3,
        d2_min_source_support=4,
        d2_min_distinct_destinations=2,
        d3_min_history_windows=2,
    )

    raw_obs = []
    # 4 windows of events with mixed sources/destinations
    for w in range(4):
        for i in range(4):
            line = json.dumps(
                {
                    "ts": str(w * 60 + 5 + i),
                    "uid": f"P_{w}_{i}",
                    "id.orig_h": "10.0.0.1",
                    "id.orig_p": 40000 + w * 10 + i,
                    "id.resp_h": f"10.0.0.{(i % 2) + 2}" if w < 3 else f"10.0.9.{i + 1}",
                    "id.resp_p": 443,
                    "proto": "tcp",
                    "duration": "1.0",
                }
            )
            raw_obs.extend(iter_zeek_conn_lines([line], sensor_id="s1", routing_domain_id="dom1"))

    adapter = OfflineReplayAdapter()
    events_fwd, _ = adapter.adapt(raw_obs)
    events_rev, _ = adapter.adapt(list(reversed(raw_obs)))

    pipeline = AnomalyDetectionPipeline(cfg, include_baselines=True)
    res1 = pipeline.run(events_fwd)
    res2 = pipeline.run(events_rev)

    # 1. Exact determinism regardless of raw input order
    assert res1.events_processed == len(raw_obs)
    assert [f.to_dict() for f in res1.findings] == [f.to_dict() for f in res2.findings]
    assert all(f.finding_classification == "INVESTIGATIVE_FINDING" for f in res1.findings)
    assert all(f.config_fingerprint == cfg.config_fingerprint() for f in res1.findings)

    # 2. Strict zero-lookahead proof: truncating stream at end of window 1 (ts < 120)
    #    MUST produce byte-for-byte identical D1, D2, and D3 findings for windows [0, 60) and [60, 120)!
    cutoff = Decimal("120")
    prefix_events = [e for e in events_fwd if e.availability_time < cutoff]
    res_prefix = pipeline.run(prefix_events)

    for det_id in (
        NewConnectionDetector.DETECTOR_ID,
        RareConnectionDetector.DETECTOR_ID,
        NodeDegreeAnomalyDetector.DETECTOR_ID,
    ):
        full_before_cutoff = [
            f.to_dict() for f in res1.findings_by_detector[det_id] if f.window_end <= cutoff
        ]
        prefix_all = [f.to_dict() for f in res_prefix.findings_by_detector[det_id]]
        assert prefix_all == full_before_cutoff


def test_windowed_detectors_fail_closed_on_already_flushed_window():
    """Mid-window flush()/finalize() must reject subsequent events in that flushed window."""
    cfg = AnalyticsConfig(window_seconds=60, d3_min_history_windows=1)
    e1 = _make_event("FL1", "10", src_ip="10.0.0.1", dst_ip="10.0.0.2")
    e2_same_window = _make_event("FL2", "25", src_ip="10.0.0.1", dst_ip="10.0.0.3")
    e3_next_window = _make_event("FL3", "70", src_ip="10.0.0.1", dst_ip="10.0.0.4")

    for det_cls in (NodeDegreeAnomalyDetector, StaticFlowRateBaseline, StaticNodeDegreeBaseline):
        det = det_cls(cfg)
        assert det.process_event(e1) == []
        flushed = det.flush()
        assert len(flushed) > 0

        # Subsequent event in the same already-flushed window [0, 60) must fail closed
        with pytest.raises(ValueError, match="already-flushed window"):
            det.process_event(e2_same_window)

        # Subsequent event in a strictly later window [60, 120) succeeds cleanly
        assert det.process_event(e3_next_window) == []
        later_findings = det.finalize()
        assert len(later_findings) > 0


def test_d2_no_negative_zero_when_single_destination_probability_is_one():
    cfg = AnalyticsConfig(
        d2_min_global_history=1,
        d2_min_source_support=1,
        d2_min_distinct_destinations=1,
        d2_laplace_alpha=0.5,
    )
    det = RareConnectionDetector(cfg)
    det.score_and_update(_make_event("K1_0", "1000", src_ip="10.0.0.1", dst_ip="10.0.0.2"))
    f = det.score_and_update(_make_event("K1_1", "1001", src_ip="10.0.0.1", dst_ip="10.0.0.2"))
    assert f.anomaly_score == 0.0
    assert math.copysign(1.0, f.anomaly_score) == 1.0  # Positive +0.0, never -0.0


def test_d3_inactive_gap_independent_of_decimal_context_precision():
    cfg = AnalyticsConfig(window_seconds=60, d3_min_history_windows=4)
    det = NodeDegreeAnomalyDetector(cfg)
    e0 = _make_event("PREC0", "1725148810", src_ip="10.0.0.1", dst_ip="10.0.0.2")
    # 3 inactive windows later (4 * 60 = 240s later)
    e4 = _make_event("PREC4", "1725149050", src_ip="10.0.0.1", dst_ip="10.0.0.3")

    with localcontext() as ctx:
        ctx.prec = 4  # Extremely low Decimal precision; integer gap math must remain exact
        det.process_event(e0)
        det.process_event(e4)
        final = det.finalize()

    out_f = [
        f for f in final if f.subject_id == "corp-a#10.0.0.1" and f.subject_type == "NODE_OUTBOUND_DEGREE"
    ][0]
    assert out_f.historical_reference["history_window_count"] == 4


def _run_d3_single_node_probe(
    cfg: AnalyticsConfig,
    *,
    prior_degrees: List[int],
    probe_degree: int,
    inactive_gap_windows: int = 0,
):
    """Helper producing the final OUTBOUND D3 finding for 10.0.0.1 after prior_degrees + gap."""
    det = NodeDegreeAnomalyDetector(cfg)
    ws = cfg.window_seconds
    emitted: List = []
    for w_idx, deg in enumerate(prior_degrees):
        base_ts = w_idx * ws + 5
        for d in range(deg):
            emitted.extend(
                det.process_event(
                    _make_event(
                        f"P_{w_idx}_{d}",
                        str(base_ts + d),
                        src_ip="10.0.0.1",
                        dst_ip=f"10.1.{w_idx % 250}.{d + 1}",
                    )
                )
            )
    probe_w = len(prior_degrees) + inactive_gap_windows
    probe_ts = probe_w * ws + 5
    for d in range(probe_degree):
        emitted.extend(
            det.process_event(
                _make_event(
                    f"PROBE_{d}",
                    str(probe_ts + d),
                    src_ip="10.0.0.1",
                    dst_ip=f"10.9.0.{d + 1}",
                )
            )
        )
    emitted.extend(det.finalize())
    out = [
        f for f in emitted if f.subject_id == "corp-a#10.0.0.1" and f.subject_type == "NODE_OUTBOUND_DEGREE"
    ]
    return out[-1]


def test_d3_zero_streak_mean_ad_suppression_and_continuity_with_constant_history():
    """Verify 270-window zero streak no longer explodes z>200 on delta=1/2 and matches constant history continuously."""
    cfg = AnalyticsConfig(
        window_seconds=300,
        d3_min_history_windows=6,
        d3_robust_z_threshold=3.5,
        d3_zero_mad_min_delta=3,
        max_history_windows=288,
    )

    # 1 active window (degree=1) followed by 269 inactive zero windows -> history=[1, 0, ..., 0] (N=270)
    f_d1 = _run_d3_single_node_probe(cfg, prior_degrees=[1], probe_degree=1, inactive_gap_windows=269)
    assert f_d1.historical_reference["history_window_count"] == 270
    assert f_d1.historical_reference["scale_method"] == "mean_ad"
    assert f_d1.reason_code == AnomalyReasonCode.DEGREE_BELOW_MIN_DELTA_FLOOR
    assert f_d1.anomaly_score == 0.0
    assert f_d1.is_anomalous is False
    assert f_d1.historical_reference["below_min_delta_floor"] is True
    assert DataQualityLimitation.ZERO_MAD_MEAN_AD_FALLBACK.value in f_d1.data_quality_limitations
    assert DataQualityLimitation.ZERO_MAD_SCALE_FLOOR_APPLIED.value in f_d1.data_quality_limitations

    f_d2 = _run_d3_single_node_probe(cfg, prior_degrees=[1], probe_degree=2, inactive_gap_windows=269)
    assert f_d2.reason_code == AnomalyReasonCode.DEGREE_BELOW_MIN_DELTA_FLOOR
    assert f_d2.anomaly_score == 0.0
    assert f_d2.is_anomalous is False

    # Genuine delta == 3 boundary triggers cleanly at exact score == 3.5 (never z > 600!)
    f_d3 = _run_d3_single_node_probe(cfg, prior_degrees=[1], probe_degree=3, inactive_gap_windows=269)
    assert f_d3.reason_code == AnomalyReasonCode.DEGREE_ROBUST_ZSCORE_EXCEEDED
    assert f_d3.anomaly_score == pytest.approx(3.5, rel=1e-12)
    assert f_d3.is_anomalous is True
    assert f_d3.historical_reference["below_min_delta_floor"] is False

    # Continuity proof: compare mean_ad -> 0+ ([1] + 287 zeros, N=288) vs constant history ([1] + 288 zeros, N=288 all 0s)
    for probe_deg in (1, 2, 3, 4, 6):
        f_mean_ad = _run_d3_single_node_probe(cfg, prior_degrees=[1], probe_degree=probe_deg, inactive_gap_windows=287)
        f_const = _run_d3_single_node_probe(cfg, prior_degrees=[1], probe_degree=probe_deg, inactive_gap_windows=288)
        assert f_mean_ad.historical_reference["scale_method"] == "mean_ad"
        assert f_const.historical_reference["scale_method"] == "constant_history_delta"
        assert f_mean_ad.anomaly_score == pytest.approx(f_const.anomaly_score, rel=1e-12)
        assert f_mean_ad.is_anomalous is f_const.is_anomalous
        assert f_mean_ad.historical_reference["effective_scale"] == pytest.approx(
            f_const.historical_reference["effective_scale"], rel=1e-12
        )
        assert f_mean_ad.historical_reference["unclamped_floored_z"] == pytest.approx(
            f_const.historical_reference["unclamped_floored_z"], rel=1e-12
        )


def test_d3_custom_zero_mad_scale_floor_consistency_across_both_branches():
    """Custom d3_zero_mad_scale_floor enforces max(custom, min_delta/z_thresh) consistently across zero-MAD branches."""
    # 1. Custom floor = 0.5 (< default implied floor 3/3.5 = 0.8571) is clamped to implied floor
    #    so a tiny custom floor can never reintroduce zero-MAD score explosion.
    cfg_clamped = AnalyticsConfig(
        window_seconds=60,
        d3_min_history_windows=4,
        d3_robust_z_threshold=3.5,
        d3_zero_mad_min_delta=3,
        d3_zero_mad_scale_floor=0.5,
        max_history_windows=20,
    )
    assert cfg_clamped.effective_d3_zero_mad_scale_floor() == pytest.approx(3.0 / 3.5, rel=1e-12)
    for gap, expected_method in ((19, "mean_ad"), (20, "constant_history_delta")):
        f2 = _run_d3_single_node_probe(cfg_clamped, prior_degrees=[1], probe_degree=2, inactive_gap_windows=gap)
        assert f2.historical_reference["scale_method"] == expected_method
        assert f2.reason_code == AnomalyReasonCode.DEGREE_BELOW_MIN_DELTA_FLOOR
        assert f2.anomaly_score == 0.0
        assert f2.is_anomalous is False
        assert f2.historical_reference["scale_floor"] == pytest.approx(3.0 / 3.5, rel=1e-12)
        assert f2.historical_reference["unclamped_floored_z"] == pytest.approx((2.0 / 3.0) * 3.5, rel=1e-12)

        # delta=3 passes min_delta and scores identically at exact 3.5 in BOTH branches
        f3 = _run_d3_single_node_probe(cfg_clamped, prior_degrees=[1], probe_degree=3, inactive_gap_windows=gap)
        assert f3.historical_reference["scale_method"] == expected_method
        assert f3.anomaly_score == pytest.approx(3.5, rel=1e-12)
        assert f3.is_anomalous is True

    # 2. Custom floor = 1.5 (> default implied floor 3/3.5 = 0.8571)
    cfg_wide = AnalyticsConfig(
        window_seconds=60,
        d3_min_history_windows=4,
        d3_robust_z_threshold=3.5,
        d3_zero_mad_min_delta=3,
        d3_zero_mad_scale_floor=1.5,
        max_history_windows=20,
    )
    for gap, expected_method in ((19, "mean_ad"), (20, "constant_history_delta")):
        # delta=3 meets min_delta, but score = 3.0 / 1.5 = 2.0 < 3.5 -> DEGREE_WITHIN_BASELINE in BOTH branches!
        f3 = _run_d3_single_node_probe(cfg_wide, prior_degrees=[1], probe_degree=3, inactive_gap_windows=gap)
        assert f3.historical_reference["scale_method"] == expected_method
        assert f3.reason_code == AnomalyReasonCode.DEGREE_WITHIN_BASELINE
        assert f3.anomaly_score == pytest.approx(2.0, rel=1e-12)
        assert f3.is_anomalous is False

        # delta=6 -> score = 6.0 / 1.5 = 4.0 >= 3.5 -> anomalous in BOTH branches!
        f6 = _run_d3_single_node_probe(cfg_wide, prior_degrees=[1], probe_degree=6, inactive_gap_windows=gap)
        assert f6.historical_reference["scale_method"] == expected_method
        assert f6.anomaly_score == pytest.approx(4.0, rel=1e-12)
        assert f6.is_anomalous is True

    # 3. delta == 0 on constant history -> DEGREE_WITHIN_BASELINE (not DEGREE_BELOW_MIN_DELTA_FLOOR)
    f0 = _run_d3_single_node_probe(cfg_wide, prior_degrees=[2, 2, 2, 2], probe_degree=2)
    assert f0.reason_code == AnomalyReasonCode.DEGREE_WITHIN_BASELINE
    assert f0.anomaly_score == 0.0
    assert f0.is_anomalous is False
    assert f0.historical_reference["below_min_delta_floor"] is False

    # 4. Explicit custom scale_floor == min_delta / z_thresh matches default None exactly (IEEE-754 boundary)
    # Example: 9.0 / (9.0 / 3.5) == 3.4999999999999996 in float arithmetic, but must score exact 3.5!
    cfg_def_9 = AnalyticsConfig(
        window_seconds=60,
        d3_min_history_windows=4,
        d3_robust_z_threshold=3.5,
        d3_zero_mad_min_delta=9,
        d3_zero_mad_scale_floor=None,
        max_history_windows=20,
    )
    cfg_exp_9 = AnalyticsConfig(
        window_seconds=60,
        d3_min_history_windows=4,
        d3_robust_z_threshold=3.5,
        d3_zero_mad_min_delta=9,
        d3_zero_mad_scale_floor=9.0 / 3.5,
        max_history_windows=20,
    )
    for gap in (19, 20):
        f_def = _run_d3_single_node_probe(cfg_def_9, prior_degrees=[1], probe_degree=9, inactive_gap_windows=gap)
        f_exp = _run_d3_single_node_probe(cfg_exp_9, prior_degrees=[1], probe_degree=9, inactive_gap_windows=gap)
        assert f_def.anomaly_score == pytest.approx(3.5, rel=1e-15)
        assert f_exp.anomaly_score == pytest.approx(3.5, rel=1e-15)
        assert f_def.is_anomalous is True
        assert f_exp.is_anomalous is True
        assert f_def.reason_code == f_exp.reason_code


def test_d2_excess_surprisal_mode_and_diagnostics():
    """Verify EXCESS_SURPRISAL computes max(0.0, raw_surprisal - log2(K_s)) while RAW remains default."""
    cfg_raw = AnalyticsConfig(
        d2_min_global_history=4,
        d2_min_source_support=10,
        d2_min_distinct_destinations=2,
        d2_laplace_alpha=0.5,
        d2_surprisal_threshold=2.0,
        d2_score_mode=D2ScoreMode.RAW_SURPRISAL,
    )
    cfg_ex = AnalyticsConfig(
        d2_min_global_history=4,
        d2_min_source_support=10,
        d2_min_distinct_destinations=2,
        d2_laplace_alpha=0.5,
        d2_surprisal_threshold=2.0,
        d2_score_mode=D2ScoreMode.EXCESS_SURPRISAL,
    )
    det_raw = RareConnectionDetector(cfg_raw)
    det_ex = RareConnectionDetector(cfg_ex)

    # Seed 4 destinations: B (10x), C (1x), D (1x), E (1x) -> N=13, K=4, log2(4)=2.0
    events = [_make_event(f"B{i}", str(1000 + i), src_ip="10.0.0.1", dst_ip="10.0.0.2") for i in range(10)]
    events.append(_make_event("C0", "1010", src_ip="10.0.0.1", dst_ip="10.0.0.3"))
    events.append(_make_event("D0", "1011", src_ip="10.0.0.1", dst_ip="10.0.0.4"))
    events.append(_make_event("E0", "1012", src_ip="10.0.0.1", dst_ip="10.0.0.5"))
    # Probe rare edge C again (edge_prior=1, src_prior=13, K=4 -> p_hat=1.5/15=0.1, raw=3.3219, excess=1.3219)
    probe_rare = _make_event("C1", "1013", src_ip="10.0.0.1", dst_ip="10.0.0.3")
    # Probe common edge B again -> raw < log2(4) -> excess clamped to +0.0
    probe_common = _make_event("B_common", "1014", src_ip="10.0.0.1", dst_ip="10.0.0.2")

    for ev in events:
        det_raw.score_and_update(ev)
        det_ex.score_and_update(ev)

    f_raw = det_raw.score_and_update(probe_rare)
    f_ex = det_ex.score_and_update(probe_rare)
    expected_raw = -math.log2(1.5 / 15.0)
    expected_ex = expected_raw - math.log2(4.0)

    assert f_raw.anomaly_score == pytest.approx(expected_raw, rel=1e-12)
    assert f_raw.is_anomalous is True
    assert f_raw.historical_reference["excess_surprisal"] == pytest.approx(expected_ex, rel=1e-12)
    assert f_raw.historical_reference["score_mode"] == "RAW_SURPRISAL"

    assert f_ex.anomaly_score == pytest.approx(expected_ex, rel=1e-12)
    assert f_ex.is_anomalous is False  # 1.3219 < 2.0
    assert f_ex.historical_reference["raw_surprisal"] == pytest.approx(expected_raw, rel=1e-12)
    assert f_ex.historical_reference["score_mode"] == "EXCESS_SURPRISAL"

    f_ex_common = det_ex.score_and_update(probe_common)
    assert f_ex_common.anomaly_score == 0.0
    assert math.copysign(1.0, f_ex_common.anomaly_score) == 1.0

    # Exact uniform distribution across K=3 destinations (edge_prior=3, src_prior=9) must yield
    # exact 0.0 in EXCESS_SURPRISAL mode (zero ~2.22e-16 floating-point rounding dust).
    det_unif = RareConnectionDetector(
        AnalyticsConfig(
            d2_min_global_history=1,
            d2_min_source_support=1,
            d2_min_distinct_destinations=2,
            d2_laplace_alpha=0.5,
            d2_score_mode=D2ScoreMode.EXCESS_SURPRISAL,
        )
    )
    ts = 2000
    for r in range(3):
        for dst in ("10.0.0.2", "10.0.0.3", "10.0.0.4"):
            ts += 1
            det_unif.score_and_update(_make_event(f"U_{r}_{dst}", str(ts), src_ip="10.0.0.1", dst_ip=dst))
    f_unif = det_unif.score_and_update(_make_event("U_PROBE", str(ts + 1), src_ip="10.0.0.1", dst_ip="10.0.0.2"))
    assert f_unif.anomaly_score == 0.0
    assert f_unif.historical_reference["excess_surprisal"] == 0.0


def test_d2_address_scope_policy_suppression_isolation_and_monotonic_guard():
    """Opt-in D2 scope policy suppresses non-unicast chatter cleanly without affecting D1, D3, or B0."""
    cfg_all = AnalyticsConfig(
        window_seconds=60,
        d1_min_global_history=2,
        d1_min_source_history=2,
        d2_min_global_history=4,
        d2_min_source_support=4,
        d2_min_distinct_destinations=2,
        d2_surprisal_threshold=2.0,
        d3_min_history_windows=2,
        d2_address_scope_policy=AddressScopePolicy.INCLUDE_ALL,
    )
    cfg_mcast = AnalyticsConfig(
        window_seconds=60,
        d1_min_global_history=2,
        d1_min_source_history=2,
        d2_min_global_history=4,
        d2_min_source_support=4,
        d2_min_distinct_destinations=2,
        d2_surprisal_threshold=2.0,
        d3_min_history_windows=2,
        d2_address_scope_policy=AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST,
    )
    events = [
        _make_event("U0", "100", src_ip="10.0.0.1", dst_ip="10.0.0.2"),
        _make_event("U1", "101", src_ip="10.0.0.1", dst_ip="10.0.0.2"),
        _make_event("U2", "102", src_ip="10.0.0.1", dst_ip="10.0.0.2"),
        _make_event("U3", "103", src_ip="10.0.0.1", dst_ip="10.0.0.2"),
        _make_event("M0", "104", src_ip="10.0.0.1", dst_ip="224.0.0.252", proto="udp", dst_port=5355),
        _make_event("M1", "105", src_ip="10.0.0.1", dst_ip="224.0.0.252", proto="udp", dst_port=5355),
        _make_event("LL0", "106", src_ip="fe80::1", dst_ip="fe80::2", proto="udp", dst_port=547),
        _make_event("U4", "107", src_ip="10.0.0.1", dst_ip="10.0.0.3"),
        _make_event("U5", "108", src_ip="10.0.0.1", dst_ip="10.0.0.3"),
    ]

    res_all = AnomalyDetectionPipeline(cfg_all, include_baselines=True).run(events)
    res_mcast = AnomalyDetectionPipeline(cfg_mcast, include_baselines=True).run(events)

    # D1, D3, B0 MUST be 100% invariant to d2_address_scope_policy (ignoring config_fingerprint and
    # config-bound finding_id), while finding_id MUST reflect the config_fingerprint change.
    for det_id in (
        NewConnectionDetector.DETECTOR_ID,
        NodeDegreeAnomalyDetector.DETECTOR_ID,
        StaticFlowRateBaseline.DETECTOR_ID,
        StaticNodeDegreeBaseline.DETECTOR_ID,
    ):
        a = [
            {k: v for k, v in f.to_dict().items() if k not in ("config_fingerprint", "finding_id")}
            for f in res_all.findings_by_detector[det_id]
        ]
        b = [
            {k: v for k, v in f.to_dict().items() if k not in ("config_fingerprint", "finding_id")}
            for f in res_mcast.findings_by_detector[det_id]
        ]
        assert a == b
        assert [f.finding_id for f in res_all.findings_by_detector[det_id]] != [
            f.finding_id for f in res_mcast.findings_by_detector[det_id]
        ]

    # D2 under INCLUDE_ALL scores M1 (224.0.0.252); under SUPPRESS_LINK_LOCAL_MULTICAST suppresses M0 & M1
    d2_all = res_all.findings_by_detector[RareConnectionDetector.DETECTOR_ID]
    d2_mcast = res_mcast.findings_by_detector[RareConnectionDetector.DETECTOR_ID]
    assert d2_all[5].reason_code == AnomalyReasonCode.RARE_DIRECTED_EDGE
    assert d2_mcast[4].reason_code == AnomalyReasonCode.NON_UNICAST_SCOPE_SUPPRESSED
    assert d2_mcast[5].reason_code == AnomalyReasonCode.NON_UNICAST_SCOPE_SUPPRESSED
    assert d2_mcast[5].anomaly_score == 0.0
    assert d2_mcast[5].is_anomalous is False
    assert d2_mcast[5].historical_reference["scope_suppressed"] is True
    # Link-local unicast (fe80::1 -> fe80::2) is NOT suppressed under SUPPRESS_LINK_LOCAL_MULTICAST
    assert d2_mcast[6].reason_code == AnomalyReasonCode.UNSEEN_EDGE_DEFERRED_TO_D1
    # Suppressed multicast did not pollute 10.0.0.1's unicast counts (src_prior for U4 is 4, not 6)
    assert d2_mcast[7].historical_reference["src_prior_events"] == 4

    # Out-of-order availability_time after a suppressed event MUST still fail closed!
    det_ooo = RareConnectionDetector(cfg_mcast)
    det_ooo.score_and_update(_make_event("M_OK", "200", src_ip="10.0.0.1", dst_ip="224.0.0.252", proto="udp"))
    with pytest.raises(ValueError, match="out-of-order"):
        det_ooo.score_and_update(_make_event("M_OLD", "150", src_ip="10.0.0.1", dst_ip="10.0.0.2"))


# ---------------------------------------------------------------------------
# Phase 6B-3: Anomalous-Only Streaming, Bounded Evidence & Phase 7 Contracts
# ---------------------------------------------------------------------------

def _build_multi_detector_stream_events() -> List[TemporalFlowEvent]:
    """Build an ordered multi-domain/multi-sensor stream triggering D1, D2, D3, and B0 anomalies."""
    events: List[TemporalFlowEvent] = []
    # Windows 0..4 (60s windows): steady traffic for 10.0.0.1 -> 10.0.0.2 + 1 rare edge 10.0.0.9
    ts = 0
    for w in range(5):
        base = w * 60 + 5
        for i in range(6):
            ts = base + i
            events.append(
                _make_event(
                    f"S_W{w}_{i}",
                    str(ts),
                    src_ip="10.0.0.1",
                    dst_ip="10.0.0.2",
                    domain="dom-a",
                    sensor="s1",
                )
            )
        if w == 0:
            events.append(
                _make_event(
                    "S_RARE_SEED",
                    str(base + 20),
                    src_ip="10.0.0.1",
                    dst_ip="10.0.0.9",
                    domain="dom-a",
                    sensor="s1",
                )
            )
        # Parallel second domain with identical RFC1918 IP to test strict isolation
        events.append(
            _make_event(
                f"S_DOMB_W{w}",
                str(base + 30),
                src_ip="10.0.0.1",
                dst_ip="10.0.0.2",
                domain="dom-b",
                sensor="s2",
            )
        )
    # Window 5 (300..360): triggers D2 rare callback, D1 unseen edges, D3 degree spike, and B0 flow/degree
    w5 = 5 * 60 + 5
    events.append(
        _make_event("S_RARE_HIT", str(w5), src_ip="10.0.0.1", dst_ip="10.0.0.9", domain="dom-a", sensor="s1")
    )
    for k in range(12):
        events.append(
            _make_event(
                f"S_SCAN_{k}",
                str(w5 + 1 + k),
                src_ip="10.0.0.1",
                dst_ip=f"10.0.9.{k + 1}",
                domain="dom-a",
                sensor="s1",
            )
        )
    events.sort(key=lambda ev: (ev.availability_time, ev.event_time, ev.observation_id))
    return events


def test_pipeline_stream_true_generator_and_detector_equivalence():
    """Verify pipeline.stream() is a real lazy generator with bit-for-bit per-detector parity to run()."""
    cfg = AnalyticsConfig(
        window_seconds=60,
        d1_min_global_history=5,
        d1_min_source_history=5,
        d2_min_global_history=5,
        d2_min_source_support=10,
        d2_min_distinct_destinations=2,
        d2_surprisal_threshold=2.0,
        d3_min_history_windows=4,
        d3_zero_mad_min_delta=3,
        b0_flow_rate_threshold=8,
        b0_node_degree_threshold=6,
    )
    events = _build_multi_detector_stream_events()
    pipeline = AnomalyDetectionPipeline(cfg, include_baselines=True)

    # 1. Verify true lazy generator behavior (consumer pulls 1 finding without exhausting upstream)
    consumed = 0

    def _tracking_source() -> Iterator[TemporalFlowEvent]:
        nonlocal consumed
        for ev in events:
            consumed += 1
            yield ev

    gen_lazy = pipeline.stream(_tracking_source(), anomalous_only=True)
    assert isinstance(gen_lazy, types.GeneratorType)
    assert consumed == 0  # Nothing pulled before first next()
    first_anomaly = next(gen_lazy)
    assert first_anomaly.is_anomalous is True
    assert 0 < consumed < len(events)  # Stopped strictly before exhausting upstream!
    gen_lazy.close()

    # 2. Exact per-detector parity: stream(anomalous_only=True) == filtered run(anomalous_only=False)
    res_full = pipeline.run(events, anomalous_only=False)
    res_anom_run = pipeline.run(events, anomalous_only=True)
    streamed_anom = list(pipeline.stream(events, anomalous_only=True))
    streamed_all = list(pipeline.stream(events, anomalous_only=False))

    assert len(streamed_anom) > 0
    assert all(f.is_anomalous for f in streamed_anom)
    # Verify all 5 configured detectors actually produced >=1 anomaly in this fixture
    emitted_det_ids = {f.detector_id for f in streamed_anom}
    assert emitted_det_ids == {
        NewConnectionDetector.DETECTOR_ID,
        RareConnectionDetector.DETECTOR_ID,
        NodeDegreeAnomalyDetector.DETECTOR_ID,
        StaticFlowRateBaseline.DETECTOR_ID,
        StaticNodeDegreeBaseline.DETECTOR_ID,
    }

    for det_id, full_det_findings in res_full.findings_by_detector.items():
        expected_anom = [f.to_dict() for f in full_det_findings if f.is_anomalous]
        actual_stream_anom = [f.to_dict() for f in streamed_anom if f.detector_id == det_id]
        actual_run_anom = [f.to_dict() for f in res_anom_run.findings_by_detector[det_id]]
        actual_stream_all = [f.to_dict() for f in streamed_all if f.detector_id == det_id]

        assert actual_stream_anom == expected_anom
        assert actual_run_anom == expected_anom
        assert actual_stream_all == [f.to_dict() for f in full_det_findings]

    # 3. Strict zero-lookahead invariance in streaming mode (prefix truncation)
    cutoff = Decimal("240")
    prefix_events = [ev for ev in events if ev.availability_time < cutoff]
    stream_prefix = list(pipeline.stream(prefix_events, anomalous_only=True))
    for det_id in (
        NewConnectionDetector.DETECTOR_ID,
        RareConnectionDetector.DETECTOR_ID,
        NodeDegreeAnomalyDetector.DETECTOR_ID,
    ):
        full_before_cutoff = [
            f.to_dict() for f in streamed_anom if f.detector_id == det_id and f.window_end <= cutoff
        ]
        prefix_det = [f.to_dict() for f in stream_prefix if f.detector_id == det_id]
        assert prefix_det == full_before_cutoff


def test_streaming_run_stats_lifecycle_completed_early_close_error_and_max_events():
    """Verify StreamingRunStats accurately reports COMPLETED, CLOSED_EARLY, ERROR, and TRUNCATED_MAX_EVENTS."""
    cfg = AnalyticsConfig(
        window_seconds=60,
        d1_min_global_history=5,
        d1_min_source_history=5,
        d2_min_global_history=5,
        d2_min_source_support=10,
        d2_min_distinct_destinations=2,
        d2_surprisal_threshold=2.0,
        d3_min_history_windows=4,
        d2_address_scope_policy=AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST,
    )
    events = _build_multi_detector_stream_events()
    # Add a link-local multicast event at the end to verify suppressed_by_detector tracking
    events.append(
        _make_event(
            "S_MCAST_END",
            "350",
            src_ip="10.0.0.1",
            dst_ip="224.0.0.252",
            proto="udp",
            dst_port=5355,
            domain="dom-a",
            sensor="s1",
        )
    )
    pipeline = AnomalyDetectionPipeline(cfg, include_baselines=True)

    # 1. Normal completion
    stats_ok = StreamingRunStats()
    emitted_ok = list(pipeline.stream(events, anomalous_only=True, stats=stats_ok))
    assert stats_ok.schema_version == STREAMING_RUN_STATS_SCHEMA_VERSION
    assert stats_ok.completed is True
    assert stats_ok.terminated_early is False
    assert stats_ok.truncated_by_max_events is False
    assert stats_ok.upstream_truncated is False
    assert stats_ok.is_complete_coverage is True
    assert stats_ok.termination_reason == "COMPLETED"
    assert stats_ok.error_type is None
    assert stats_ok.error_message is None
    assert stats_ok.events_processed == len(events)
    assert stats_ok.findings_emitted == len(emitted_ok)
    assert stats_ok.findings_evaluated > stats_ok.findings_emitted
    assert stats_ok.suppressed_by_detector[RareConnectionDetector.DETECTOR_ID] == 1
    assert stats_ok.cold_start_by_detector[NewConnectionDetector.DETECTOR_ID] >= 5
    assert stats_ok.routing_domains == {"dom-a", "dom-b"}
    assert stats_ok.sensor_ids == {"s1", "s2"}
    assert stats_ok.config_fingerprint == cfg.config_fingerprint()
    # Strictly JSON-serializable without NaN/Inf
    serialized = json.dumps(stats_ok.to_dict(), allow_nan=False)
    assert '"termination_reason": "COMPLETED"' in serialized

    # Reusing a StreamingRunStats fails closed immediately — even before starting the first generator!
    with pytest.raises(ValueError, match="already been used"):
        pipeline.stream(events, stats=stats_ok)
    stats_double = StreamingRunStats()
    g_first = pipeline.stream(events, stats=stats_double)
    assert stats_double.termination_reason == "INITIALIZED"
    with pytest.raises(ValueError, match="already been used"):
        pipeline.stream(events, stats=stats_double)
    g_first.close()

    # Early close inside a multi-finding D3/B0 finalize batch must NOT over-count findings_emitted!
    stats_batch_close = StreamingRunStats()
    g_batch = pipeline.stream(events, anomalous_only=False, stats=stats_batch_close)
    yielded_before_close = 0
    for f in g_batch:
        yielded_before_close += 1
        if f.detector_id == NodeDegreeAnomalyDetector.DETECTOR_ID:
            g_batch.close()
            break
    assert stats_batch_close.termination_reason == "CLOSED_EARLY"
    assert stats_batch_close.findings_emitted == yielded_before_close

    # Upstream close() raising inside finally must still finalize stats with ERROR!
    class _FailingCloseSource:
        def __iter__(self):
            return iter(events[:3])

        def close(self):
            raise IOError("upstream close failure")

    stats_close_err = StreamingRunStats()
    with pytest.raises(IOError, match="upstream close failure"):
        list(pipeline.stream(_FailingCloseSource(), anomalous_only=True, stats=stats_close_err))
    assert stats_close_err.completed is False
    assert stats_close_err.terminated_early is True
    assert stats_close_err.termination_reason == "ERROR"
    assert stats_close_err.error_type == "OSError"

    # 2. Early generator close (CLOSED_EARLY) closes upstream source cleanly
    upstream_closed = False

    def _closable_source() -> Iterator[TemporalFlowEvent]:
        nonlocal upstream_closed
        try:
            for ev in events:
                yield ev
        finally:
            upstream_closed = True

    stats_early = StreamingRunStats()
    gen_early = pipeline.stream(_closable_source(), anomalous_only=True, stats=stats_early)
    _ = next(gen_early)
    assert stats_early.completed is False
    assert stats_early.termination_reason == "IN_PROGRESS"
    gen_early.close()
    assert upstream_closed is True
    assert stats_early.completed is False
    assert stats_early.terminated_early is True
    assert stats_early.truncated_by_max_events is False
    assert stats_early.termination_reason == "CLOSED_EARLY"
    assert stats_early.events_processed < len(events)

    # 3. Mid-stream exception (ERROR) records error_type and error_message accurately
    err_source_closed = False

    def _failing_source() -> Iterator[TemporalFlowEvent]:
        nonlocal err_source_closed
        try:
            for idx, ev in enumerate(events):
                if idx == 3:
                    raise RuntimeError("simulated telemetry read failure")
                yield ev
        finally:
            err_source_closed = True

    stats_err = StreamingRunStats()
    with pytest.raises(RuntimeError, match="simulated telemetry read failure"):
        list(pipeline.stream(_failing_source(), anomalous_only=True, stats=stats_err))
    assert err_source_closed is True
    assert stats_err.completed is False
    assert stats_err.terminated_early is True
    assert stats_err.termination_reason == "ERROR"
    assert stats_err.error_type == "RuntimeError"
    assert "simulated telemetry read failure" in (stats_err.error_message or "")
    assert stats_err.events_processed == 3

    # 4. max_events truncation (< len(events)) vs exact length (== len(events))
    stats_trunc = StreamingRunStats()
    _ = list(pipeline.stream(events, anomalous_only=True, max_events=10, stats=stats_trunc))
    assert stats_trunc.completed is False
    assert stats_trunc.terminated_early is True
    assert stats_trunc.truncated_by_max_events is True
    assert stats_trunc.upstream_truncated is False
    assert stats_trunc.is_complete_coverage is False
    assert stats_trunc.termination_reason == "TRUNCATED_MAX_EVENTS"
    assert stats_trunc.events_processed == 10
    assert DataQualityLimitation.STREAM_TRUNCATED_MAX_EVENTS.value in stats_trunc.data_quality_limitations

    stats_exact = StreamingRunStats()
    _ = list(pipeline.stream(events, anomalous_only=True, max_events=len(events), stats=stats_exact))
    assert stats_exact.completed is True
    assert stats_exact.terminated_early is False
    assert stats_exact.truncated_by_max_events is False
    assert stats_exact.is_complete_coverage is True
    assert stats_exact.termination_reason == "COMPLETED"

    # 4b. Upstream truncation (e.g., Neo4jFlowObservationReader or OfflineReplayAdapter max_events):
    #     pipeline finishes its delivered slice (completed=True), MUST mark upstream_truncated=True
    #     and is_complete_coverage=False so callers never mistake partial coverage for a full run.
    upstream_trunc_report = IngestionQualityReport(
        total_input=10,
        accepted=10,
        excluded_missing_start_ts=0,
        excluded_missing_end_ts=0,
        excluded_invalid_timestamp=0,
        fallback_to_start_ts_count=0,
        routing_domains=("dom-a",),
        sensor_ids=("s1",),
        truncated_by_max_events=True,
    )
    stats_up_pre = StreamingRunStats(ingestion_quality=upstream_trunc_report)
    _ = list(pipeline.stream(events[:10], anomalous_only=True, stats=stats_up_pre))
    assert stats_up_pre.completed is True
    assert stats_up_pre.terminated_early is False
    assert stats_up_pre.truncated_by_max_events is False
    assert stats_up_pre.upstream_truncated is True
    assert stats_up_pre.is_complete_coverage is False
    assert DataQualityLimitation.STREAM_TRUNCATED_MAX_EVENTS.value in stats_up_pre.data_quality_limitations
    assert stats_up_pre.to_dict()["is_complete_coverage"] is False
    assert stats_up_pre.to_dict()["upstream_truncated"] is True

    # Also verify live callback wiring via OfflineReplayAdapter.iter_ordered_events(..., on_quality_report=...)
    raw_lines = [
        json.dumps(
            {
                "ts": f"{1000 + i}.0",
                "uid": f"UPTR{i:03d}",
                "id.orig_h": "10.0.0.1",
                "id.orig_p": 40000 + i,
                "id.resp_h": "10.0.0.2",
                "id.resp_p": 443,
                "proto": "tcp",
                "duration": "0.1",
            }
        )
        for i in range(15)
    ]
    raw_obs = list(iter_zeek_conn_lines(raw_lines, sensor_id="s1", routing_domain_id="dom-uptr"))
    trunc_adapter = OfflineReplayAdapter(max_events=5)
    stats_up_cb = StreamingRunStats()
    ordered_stream = trunc_adapter.iter_ordered_events(
        raw_obs, on_quality_report=stats_up_cb.attach_ingestion_quality
    )
    _ = list(pipeline.stream(ordered_stream, anomalous_only=True, stats=stats_up_cb))
    assert stats_up_cb.events_processed == 5
    assert stats_up_cb.completed is True
    assert stats_up_cb.upstream_truncated is True
    assert stats_up_cb.is_complete_coverage is False
    assert DataQualityLimitation.STREAM_TRUNCATED_MAX_EVENTS.value in stats_up_cb.data_quality_limitations

    # 5. Eager argument validation before generator execution
    with pytest.raises(ValueError, match="max_events"):
        pipeline.stream(events, max_events=0)
    with pytest.raises(ValueError, match="max_events"):
        pipeline.stream(events, max_events=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="anomalous_only"):
        pipeline.stream(events, anomalous_only="yes")  # type: ignore[arg-type]


def test_bounded_evidence_accumulator_exactness_and_duplicate_honesty():
    """Verify O(K) bounded accumulator matches full sort on unique IDs and behaves honestly on duplicates."""
    # 1. 1,000 unique IDs with K=50 -> exact match to sorted(ids)[:50] & total==1000 in O(K) space
    acc_unique = _BoundedEvidenceAccumulator(50)
    raw_ids = [f"obs-{((i * 7919) % 1000):04d}" for i in range(1000)]
    for oid in raw_ids:
        acc_unique.add(oid)
    assert len(acc_unique._top_set) == 50
    assert len(acc_unique._max_heap) == 50
    ev_ids, total, lims, sem1 = acc_unique.finalize({"APPROXIMATE_AVAILABILITY_TIME_END_EPOCH"})
    assert ev_ids == tuple(sorted(set(raw_ids))[:50])
    assert total == 1000
    assert DataQualityLimitation.EVIDENCE_TRUNCATED.value in lims
    assert sem1 == EvidenceCountSemantics.UPPER_BOUND_TRUNCATED

    # 2. Duplicates when distinct_count <= K (no overflow) -> 100% exact unique count
    acc_no_ov = _BoundedEvidenceAccumulator(10)
    for oid in ["b", "a", "b", "c", "a", "c", "a"]:
        acc_no_ov.add(oid)
    ev2, tot2, lims2, sem2 = acc_no_ov.finalize(set())
    assert ev2 == ("a", "b", "c")
    assert tot2 == 3
    assert DataQualityLimitation.EVIDENCE_TRUNCATED.value not in lims2
    assert sem2 == EvidenceCountSemantics.EXACT_UNIQUE

    # 3. Duplicates after overflow:
    #    - Kept top-K IDs are ALWAYS exact sorted(unique)[:K] and duplicates in top-K are ignored.
    #    - Duplicates outside top-K after overflow cannot be deduplicated in O(K) space ->
    #      total_supporting_observations is an upper bound with UPPER_BOUND_TRUNCATED + EVIDENCE_TRUNCATED.
    acc_ov_dup = _BoundedEvidenceAccumulator(3)
    for oid in ["id-01", "id-02", "id-03", "id-04", "id-05", "id-01", "id-05"]:
        acc_ov_dup.add(oid)
    assert len(acc_ov_dup._top_set) == 3  # Strict O(K) bound maintained
    ev3, tot3, lims3, sem3 = acc_ov_dup.finalize(set())
    assert ev3 == ("id-01", "id-02", "id-03")  # Exact smallest K unique IDs
    assert tot3 == 6  # 5 unique + 1 post-overflow outside-top-K duplicate (id-01 inside top-K was ignored)
    assert DataQualityLimitation.EVIDENCE_TRUNCATED.value in lims3
    assert sem3 == EvidenceCountSemantics.UPPER_BOUND_TRUNCATED

    # 4. End-to-end detector contract: D3 sets EXACT_UNIQUE when <= K and UPPER_BOUND_TRUNCATED when > K
    det_k2 = NodeDegreeAnomalyDetector(AnalyticsConfig(window_seconds=60, d3_min_history_windows=1, max_evidence_ids=2))
    det_k2.process_event(_make_event("E1", "10", src_ip="10.0.0.1", dst_ip="10.0.0.2"))
    det_k2.process_event(_make_event("E2", "11", src_ip="10.0.0.1", dst_ip="10.0.0.3"))
    w0_findings = det_k2.process_event(_make_event("E3", "70", src_ip="10.0.0.1", dst_ip="10.0.0.2"))
    det_k2.process_event(_make_event("E4", "71", src_ip="10.0.0.1", dst_ip="10.0.0.3"))
    det_k2.process_event(_make_event("E5", "72", src_ip="10.0.0.1", dst_ip="10.0.0.4"))
    w1_findings = det_k2.finalize()
    out_w0 = [f for f in w0_findings if f.subject_type == "NODE_OUTBOUND_DEGREE"][0]
    out_w1 = [f for f in w1_findings if f.subject_type == "NODE_OUTBOUND_DEGREE"][0]
    assert out_w0.evidence_count_semantics == EvidenceCountSemantics.EXACT_UNIQUE
    assert out_w0.to_dict()["evidence_count_semantics"] == "EXACT_UNIQUE"
    assert out_w1.evidence_count_semantics == EvidenceCountSemantics.UPPER_BOUND_TRUNCATED
    assert out_w1.to_dict()["evidence_count_semantics"] == "UPPER_BOUND_TRUNCATED"


def test_phase7_finding_contract_validation_and_deterministic_finding_id():
    """Verify AnomalyFinding schema_version, deterministic finding_id binding, and strict contract validation."""
    cfg = AnalyticsConfig()
    fp = cfg.config_fingerprint()
    base = AnomalyFinding(
        detector_id=RareConnectionDetector.DETECTOR_ID,
        subject_type="DIRECTED_EDGE",
        subject_id="corp-a#10.0.0.1->corp-a#10.0.0.9",
        routing_domain_id="corp-a",
        sensor_id="s1",
        window_start=Decimal("300"),
        window_end=Decimal("600"),
        observed_value=0.05,
        historical_reference={"raw_surprisal": 4.32, "nested": [1, 2.5]},
        anomaly_score=4.32,
        is_anomalous=True,
        reason_code=AnomalyReasonCode.RARE_DIRECTED_EDGE,
        supporting_observation_ids=("obs-001",),
        total_supporting_observations=1,
        data_quality_limitations=(DataQualityLimitation.APPROXIMATE_AVAILABILITY_TIME_END_EPOCH.value,),
        config_fingerprint=fp,
    )

    assert base.schema_version == ANOMALY_FINDING_SCHEMA_VERSION == "anomaly.finding.v1"
    assert len(base.finding_id) == 64
    assert all(ch in "0123456789abcdef" for ch in base.finding_id)
    assert base.finding_id == compute_finding_id(
        schema_version=base.schema_version,
        detector_id=base.detector_id,
        subject_type=base.subject_type,
        subject_id=base.subject_id,
        routing_domain_id=base.routing_domain_id,
        sensor_id=base.sensor_id,
        window_start=base.window_start,
        window_end=base.window_end,
        observed_value=base.observed_value,
        historical_reference=base.historical_reference,
        anomaly_score=base.anomaly_score,
        is_anomalous=base.is_anomalous,
        reason_code=base.reason_code,
        supporting_observation_ids=base.supporting_observation_ids,
        total_supporting_observations=base.total_supporting_observations,
        evidence_count_semantics=base.evidence_count_semantics,
        data_quality_limitations=base.data_quality_limitations,
        config_fingerprint=base.config_fingerprint,
        finding_classification=base.finding_classification,
    )
    # Strictly JSON-serializable (no NaN/Infinity)
    d = base.to_dict()
    assert d["schema_version"] == "anomaly.finding.v1"
    assert d["finding_id"] == base.finding_id
    assert d["evidence_count_semantics"] == "EXACT_UNIQUE"
    assert json.dumps(d, allow_nan=False)

    # Identical reconstruction yields identical finding_id; any canonical field (including explanatory
    # historical_reference and evidence_count_semantics) change yields distinct finding_id
    assert replace(base).finding_id == base.finding_id
    mutations = [
        {"detector_id": NewConnectionDetector.DETECTOR_ID},
        {"subject_id": "corp-a#10.0.0.1->corp-a#10.0.0.10"},
        {"routing_domain_id": "corp-b"},
        {"sensor_id": "s2"},
        {"window_start": Decimal("301")},
        {"historical_reference": {"raw_surprisal": 9.99, "nested": [1, 2.5]}},
        {"anomaly_score": 4.33},
        {"is_anomalous": False},
        {"reason_code": AnomalyReasonCode.COMMON_DIRECTED_EDGE},
        {"supporting_observation_ids": ("obs-002",)},
        {"evidence_count_semantics": EvidenceCountSemantics.UPPER_BOUND_TRUNCATED},
        {"data_quality_limitations": ()},
        {"config_fingerprint": AnalyticsConfig(window_seconds=600).config_fingerprint()},
    ]
    for kwargs in mutations:
        mutated = replace(base, **kwargs)
        assert mutated.finding_id != base.finding_id

    # Negative zero canonicalization produces identical finding_id
    assert replace(base, anomaly_score=-0.0).finding_id == replace(base, anomaly_score=0.0).finding_id

    # Invalid contract values fail closed
    with pytest.raises(ValueError, match="schema_version"):
        replace(base, schema_version="anomaly.finding.v99")
    with pytest.raises(ValueError, match="config_fingerprint"):
        replace(base, config_fingerprint="not-a-sha256")
    with pytest.raises(ValueError, match="anomaly_score"):
        replace(base, anomaly_score=float("nan"))
    with pytest.raises(ValueError, match="observed_value"):
        replace(base, observed_value=float("inf"))
    with pytest.raises(ValueError, match="historical_reference"):
        replace(base, historical_reference={"bad": float("nan")})
    with pytest.raises(ValueError, match="window_end"):
        replace(base, window_start=Decimal("600"), window_end=Decimal("300"))
    with pytest.raises(ValueError, match="total_supporting_observations"):
        replace(base, total_supporting_observations=0)

    # Decimal & Enum values inside historical_reference are canonicalized to strict JSON primitives,
    # frozen recursively (MappingProxyType + tuple) so direct in-place mutation raises TypeError,
    # and post-construction caller/to_dict() mutations CANNOT corrupt frozen finding state.
    caller_hr = {
        "dec": Decimal("12.3400"),
        "enum": AnomalyReasonCode.RARE_DIRECTED_EDGE,
        "nested": [1.0, {"inner": 2}],
    }
    f_hr = replace(base, historical_reference=caller_hr)
    caller_hr["nested"].append(float("nan"))  # Mutating caller dict must have zero effect
    with pytest.raises(TypeError):
        f_hr.historical_reference["tampered"] = True  # type: ignore[index]
    with pytest.raises(TypeError):
        f_hr.historical_reference["nested"][1]["inner"] = 999  # type: ignore[index]
    assert isinstance(f_hr.historical_reference["nested"], tuple)
    exported = f_hr.to_dict()
    exported["historical_reference"]["nested"].append(float("inf"))  # Mutating exported dict must have zero effect
    assert f_hr.to_dict()["historical_reference"] == {
        "dec": "12.34",
        "enum": "RARE_DIRECTED_EDGE",
        "nested": [1.0, {"inner": 2}],
    }
    assert json.dumps(f_hr.to_dict(), allow_nan=False)

    # Direct compute_finding_id() validates non-float inputs strictly (no silent string splitting or bool coercion)
    with pytest.raises(ValueError, match="supporting_observation_ids"):
        compute_finding_id(
            detector_id=base.detector_id,
            subject_type=base.subject_type,
            subject_id=base.subject_id,
            routing_domain_id=base.routing_domain_id,
            sensor_id=base.sensor_id,
            window_start=base.window_start,
            window_end=base.window_end,
            observed_value=1.0,
            anomaly_score=1.0,
            is_anomalous=True,
            reason_code=base.reason_code,
            supporting_observation_ids="obs-1",  # type: ignore[arg-type]
            total_supporting_observations=1,
            data_quality_limitations=(),
            config_fingerprint=fp,
        )
    with pytest.raises(ValueError, match="is_anomalous"):
        compute_finding_id(
            detector_id=base.detector_id,
            subject_type=base.subject_type,
            subject_id=base.subject_id,
            routing_domain_id=base.routing_domain_id,
            sensor_id=base.sensor_id,
            window_start=base.window_start,
            window_end=base.window_end,
            observed_value=1.0,
            anomaly_score=1.0,
            is_anomalous="false",  # type: ignore[arg-type]
            reason_code=base.reason_code,
            supporting_observation_ids=("obs-1",),
            total_supporting_observations=1,
            data_quality_limitations=(),
            config_fingerprint=fp,
        )
