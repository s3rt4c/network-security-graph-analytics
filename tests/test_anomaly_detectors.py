"""
Stage 5 regression tests for strictly prequential detectors (D1, D2, D3),
universal static baselines (B0), partition isolation, and zero-lookahead invariance.
"""

from __future__ import annotations

from decimal import Decimal, localcontext
import json
import math
from typing import List

import pytest

from src.anomaly.detectors import (
    AnomalyDetectionPipeline,
    NewConnectionDetector,
    NodeDegreeAnomalyDetector,
    RareConnectionDetector,
    StaticFlowRateBaseline,
    StaticNodeDegreeBaseline,
)
from src.anomaly.models import (
    AddressScopePolicy,
    AnalyticsConfig,
    AnomalyReasonCode,
    D2ScoreMode,
    DataQualityLimitation,
    EdgeIdentityMode,
    TemporalFlowEvent,
    TimestampAvailabilityPolicy,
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

    # D1, D3, B0 MUST be 100% invariant to d2_address_scope_policy (ignoring config_fingerprint)
    for det_id in (
        NewConnectionDetector.DETECTOR_ID,
        NodeDegreeAnomalyDetector.DETECTOR_ID,
        StaticFlowRateBaseline.DETECTOR_ID,
        StaticNodeDegreeBaseline.DETECTOR_ID,
    ):
        a = [{k: v for k, v in f.to_dict().items() if k != "config_fingerprint"} for f in res_all.findings_by_detector[det_id]]
        b = [{k: v for k, v in f.to_dict().items() if k != "config_fingerprint"} for f in res_mcast.findings_by_detector[det_id]]
        assert a == b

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
