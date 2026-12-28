#!/usr/bin/env python3
"""
Reproducible offline pilot evaluation and streaming benchmark runner for Phase 6 / 6B.

Supports:
  --mode fixtures             Run deterministic synthetic fixtures (FPR-budgeted + legacy unconstrained)
  --mode ctu-idseval-6        Run offline re-evaluation on all 6 CTU-IDSEVAL-6 captures (one capture at a time),
                              reporting both FPR-budgeted (INCLUDE_ALL primary), legacy unconstrained,
                              and opt-in multicast ablation (same binary denominators)
  --mode benchmark-streaming  Run reproducible memory/throughput/equivalence streaming benchmark
                              strictly separating ingestion/ordering cost from pipeline-only metrics
  --mode all                  Run fixtures + CTU-IDSEVAL-6 evaluation

Strict isolation guarantees:
- Loads and evaluates ONE capture at a time, releasing memory between captures.
- Never merges or concatenates independent captures across 2017/2018/2026.
- Strictly strips ground-truth labels before any detector sees observations.
- Never writes raw datasets or pilot JSON reports inside tracked Git directories
  (default output goes to stdout or a gitignored path under ``data/external/``).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from decimal import Decimal
import gc
import hashlib
import json
from pathlib import Path
import sys
import time
import tracemalloc
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Ensure repository root is importable when invoked as `python scripts/run_anomaly_pilot.py`
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.anomaly.dataset import (
    GroundTruthRecord,
    stream_zeek_labeled_conn_file,
)
from src.anomaly.detectors import (
    AnomalyDetectionPipeline,
    NewConnectionDetector,
    NodeDegreeAnomalyDetector,
    RareConnectionDetector,
    StaticFlowRateBaseline,
    StaticNodeDegreeBaseline,
)
from src.anomaly.evaluation import (
    CaptureEvalProtocol,
    _validate_unique_observation_ids,
    build_deterministic_pilot_fixtures,
    evaluate_capture,
)
from src.anomaly.models import (
    AddressScopePolicy,
    AnalyticsConfig,
    EdgeIdentityMode,
    StreamingRunStats,
    TemporalFlowEvent,
    TimestampAvailabilityPolicy,
)
from src.anomaly.replay_adapter import OfflineReplayAdapter


def _locate_zeek_log(dataset_dir: Path, capture_id: str) -> Path:
    candidates = [
        dataset_dir / "extracted" / "zeek" / "zeek" / f"{capture_id}.conn-labeled.log",
        dataset_dir / "extracted" / "zeek" / f"{capture_id}.conn-labeled.log",
        dataset_dir / "zeek" / f"{capture_id}.conn-labeled.log",
    ]
    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError(
        f"Could not find '{capture_id}.conn-labeled.log' under {dataset_dir}. "
        "Extract zeek.zip with safe_extract_zip() before running --mode ctu-idseval-6."
    )


def _load_single_capture(
    log_path: Path,
    capture_id: str,
) -> Tuple[List[Any], Dict[str, GroundTruthRecord], Dict[str, Any]]:
    gt_records: List[GroundTruthRecord] = []
    with stream_zeek_labeled_conn_file(
        log_path,
        capture_id=capture_id,
        ground_truth_sink=gt_records,
    ) as stream:
        observations = list(stream)
        summary = stream.summary

    _validate_unique_observation_ids(
        (rec.observation_id for rec in gt_records),
        context=f"capture {capture_id!r} ground-truth records",
        item_noun="record",
    )
    gt_map = {rec.observation_id: rec for rec in gt_records}
    parse_summary = {
        "capture_id": summary.capture_id,
        "format_detected": summary.format_detected,
        "total_raw_records": summary.total_raw_records,
        "valid_records": summary.valid_records,
        "skipped_records": summary.skipped_records,
        "label_counts": dict(summary.label_counts),
        "warning_counts": dict(summary.warning_counts),
    }
    return observations, gt_map, parse_summary


def run_fixtures_evaluation(*, max_validation_fpr: Optional[float] = 0.01) -> Dict[str, Any]:
    observations, gt_map = build_deterministic_pilot_fixtures()
    cfg = AnalyticsConfig(
        window_seconds=300,
        timestamp_policy=TimestampAvailabilityPolicy.END_TIME_WITH_START_FALLBACK,
        edge_identity_mode=EdgeIdentityMode.DIRECTED_IP_PAIR,
        per_sensor_isolation=True,
    )
    report = evaluate_capture(
        observations,
        gt_map,
        capture_id="pilot-synthetic-1",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        config=cfg,
        baseline_frac=0.4,
        validation_frac=0.2,
        max_validation_fpr=max_validation_fpr,
    )
    return report.to_dict()


def run_ctu_idseval_6_evaluation(dataset_dir: Path) -> Dict[str, Any]:
    results: Dict[str, Any] = {}

    # 1. Benign-only capture -> 2-way default (INCLUDE_ALL), 3-way 1% calibrated (INCLUDE_ALL),
    #    plus transparent opt-in multicast suppression ablations (identical binary denominators).
    benign_id = "ctu-idseval-6-benign-user-traffic-1"
    obs, gt, parse_sum = _load_single_capture(_locate_zeek_log(dataset_dir, benign_id), benign_id)
    rep_2way = evaluate_capture(
        obs,
        gt,
        capture_id=benign_id,
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        config=AnalyticsConfig(d2_address_scope_policy=AddressScopePolicy.INCLUDE_ALL),
        baseline_frac=0.4,
    )
    rep_3way_cal = evaluate_capture(
        obs,
        gt,
        capture_id=f"{benign_id}__3way_cal_1pct",
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        config=AnalyticsConfig(d2_address_scope_policy=AddressScopePolicy.INCLUDE_ALL),
        baseline_frac=0.4,
        benign_calibration_frac=0.2,
        max_validation_fpr=0.01,
        measure_memory=False,
    )
    rep_mcast_2way = evaluate_capture(
        obs,
        gt,
        capture_id=f"{benign_id}__suppress_ll_mcast_2way",
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        config=AnalyticsConfig(d2_address_scope_policy=AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST),
        baseline_frac=0.4,
        measure_memory=False,
    )
    rep_mcast_3way = evaluate_capture(
        obs,
        gt,
        capture_id=f"{benign_id}__suppress_ll_mcast_3way_1pct",
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        config=AnalyticsConfig(d2_address_scope_policy=AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST),
        baseline_frac=0.4,
        benign_calibration_frac=0.2,
        max_validation_fpr=0.01,
        measure_memory=False,
    )
    results[benign_id] = {
        "parse_summary": parse_sum,
        "evaluation": rep_2way.to_dict(),
        "evaluation_3way_calibrated_1pct": rep_3way_cal.to_dict(),
        "ablation_suppress_link_local_multicast_2way": rep_mcast_2way.to_dict(),
        "ablation_suppress_link_local_multicast_3way_1pct": rep_mcast_3way.to_dict(),
    }
    del obs, gt, rep_2way, rep_3way_cal, rep_mcast_2way, rep_mcast_3way
    gc.collect()

    # 2. Malware-1 -> ACTIVE_PHASE_PLUS_BENIGN_TAIL (active mixed phase t <= 84650, benign tail t > 84650)
    #    Reports primary 1% FPR-budgeted (INCLUDE_ALL), legacy unconstrained (max_validation_fpr=None),
    #    and opt-in multicast suppression ablation (identical binary denominators).
    mal1_id = "ctu-idseval-6-malicious-malware-1"
    obs, gt, parse_sum = _load_single_capture(_locate_zeek_log(dataset_dir, mal1_id), mal1_id)
    rep_fpr = evaluate_capture(
        obs,
        gt,
        capture_id=mal1_id,
        protocol=CaptureEvalProtocol.ACTIVE_PHASE_PLUS_BENIGN_TAIL,
        config=AnalyticsConfig(d2_address_scope_policy=AddressScopePolicy.INCLUDE_ALL),
        baseline_frac=0.4,
        validation_frac=0.2,
        active_end_epoch=Decimal("84650"),
        max_validation_fpr=0.01,
    )
    rep_legacy = evaluate_capture(
        obs,
        gt,
        capture_id=f"{mal1_id}__legacy_unconstrained",
        protocol=CaptureEvalProtocol.ACTIVE_PHASE_PLUS_BENIGN_TAIL,
        config=AnalyticsConfig(d2_address_scope_policy=AddressScopePolicy.INCLUDE_ALL),
        baseline_frac=0.4,
        validation_frac=0.2,
        active_end_epoch=Decimal("84650"),
        max_validation_fpr=None,
        measure_memory=False,
    )
    rep_mcast = evaluate_capture(
        obs,
        gt,
        capture_id=f"{mal1_id}__suppress_ll_mcast_1pct",
        protocol=CaptureEvalProtocol.ACTIVE_PHASE_PLUS_BENIGN_TAIL,
        config=AnalyticsConfig(d2_address_scope_policy=AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST),
        baseline_frac=0.4,
        validation_frac=0.2,
        active_end_epoch=Decimal("84650"),
        max_validation_fpr=0.01,
        measure_memory=False,
    )
    results[mal1_id] = {
        "parse_summary": parse_sum,
        "evaluation": rep_fpr.to_dict(),
        "evaluation_legacy_unconstrained": rep_legacy.to_dict(),
        "ablation_suppress_link_local_multicast_1pct": rep_mcast.to_dict(),
    }
    del obs, gt, rep_fpr, rep_legacy, rep_mcast
    gc.collect()

    # 3. Malware-2 -> CHRONOLOGICAL_SPLIT: 1% FPR-budgeted, legacy unconstrained, and END_TIME_REQUIRED sensitivity
    mal2_id = "ctu-idseval-6-malicious-malware-2"
    obs, gt, parse_sum = _load_single_capture(_locate_zeek_log(dataset_dir, mal2_id), mal2_id)
    rep_default = evaluate_capture(
        obs,
        gt,
        capture_id=mal2_id,
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        config=AnalyticsConfig(timestamp_policy=TimestampAvailabilityPolicy.END_TIME_WITH_START_FALLBACK),
        baseline_frac=0.4,
        validation_frac=0.2,
        max_validation_fpr=0.01,
    )
    rep_legacy = evaluate_capture(
        obs,
        gt,
        capture_id=f"{mal2_id}__legacy_unconstrained",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        config=AnalyticsConfig(timestamp_policy=TimestampAvailabilityPolicy.END_TIME_WITH_START_FALLBACK),
        baseline_frac=0.4,
        validation_frac=0.2,
        max_validation_fpr=None,
        measure_memory=False,
    )
    rep_strict_end = evaluate_capture(
        obs,
        gt,
        capture_id=f"{mal2_id}__end_time_required",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        config=AnalyticsConfig(timestamp_policy=TimestampAvailabilityPolicy.END_TIME_REQUIRED),
        baseline_frac=0.4,
        validation_frac=0.2,
        max_validation_fpr=0.01,
        measure_memory=False,
    )
    results[mal2_id] = {
        "parse_summary": parse_sum,
        "evaluation": rep_default.to_dict(),
        "evaluation_legacy_unconstrained": rep_legacy.to_dict(),
        "sensitivity_end_time_required": rep_strict_end.to_dict(),
    }
    del obs, gt, rep_default, rep_legacy, rep_strict_end
    gc.collect()

    # 4. Portscan-1, Portscan-2, Portscan-3 -> SINGLE_CLASS_STRESS_PROBE under BOTH edge modes
    for ps_id in (
        "ctu-idseval-6-malicious-portscan-1",
        "ctu-idseval-6-malicious-portscan-2",
        "ctu-idseval-6-malicious-portscan-3",
    ):
        obs, gt, parse_sum = _load_single_capture(_locate_zeek_log(dataset_dir, ps_id), ps_id)
        rep_ip_pair = evaluate_capture(
            obs,
            gt,
            capture_id=f"{ps_id}__ip_pair",
            protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
            config=AnalyticsConfig(edge_identity_mode=EdgeIdentityMode.DIRECTED_IP_PAIR),
        )
        rep_proto_port = evaluate_capture(
            obs,
            gt,
            capture_id=f"{ps_id}__ip_pair_proto_dst_port",
            protocol=CaptureEvalProtocol.SINGLE_CLASS_STRESS_PROBE,
            config=AnalyticsConfig(edge_identity_mode=EdgeIdentityMode.DIRECTED_IP_PAIR_PROTO_DST_PORT),
        )
        results[ps_id] = {
            "parse_summary": parse_sum,
            "evaluation_directed_ip_pair": rep_ip_pair.to_dict(),
            "evaluation_directed_ip_pair_proto_dst_port": rep_proto_port.to_dict(),
        }
        del obs, gt, rep_ip_pair, rep_proto_port
        gc.collect()

    return results


def _benchmark_single_workload(
    *,
    workload_id: str,
    events: Sequence[TemporalFlowEvent],
    ingestion_metrics: Dict[str, Any],
    edge_identity_mode: EdgeIdentityMode = EdgeIdentityMode.DIRECTED_IP_PAIR,
    include_baselines: bool = True,
) -> Dict[str, Any]:
    """Benchmark pipeline-only memory, pure wall-clock throughput, and streaming SHA-256 equivalence.

    Strictly separates ``ingestion_and_ordering`` costs from ``pipeline_only`` detector pass costs
    and verifies output equivalence via streaming per-detector SHA-256 over ``finding_id`` without
    re-buffering streamed outputs in memory.
    """
    cfg = AnalyticsConfig(edge_identity_mode=edge_identity_mode)
    pipeline = AnomalyDetectionPipeline(cfg, include_baselines=include_baselines)
    det_ids = [
        NewConnectionDetector.DETECTOR_ID,
        RareConnectionDetector.DETECTOR_ID,
        NodeDegreeAnomalyDetector.DETECTOR_ID,
    ]
    if include_baselines:
        det_ids.extend(
            [
                StaticFlowRateBaseline.DETECTOR_ID,
                StaticNodeDegreeBaseline.DETECTOR_ID,
            ]
        )

    # 1. Pipeline-only memory pass (tracemalloc ON; isolated per mode)
    def _measure_run_mem(anomalous_only: bool) -> Tuple[int, int, Dict[str, str], Dict[str, int]]:
        gc.collect()
        tracemalloc.start()
        try:
            res = pipeline.run(events, anomalous_only=anomalous_only)
            cur_b, peak_b = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        digests: Dict[str, str] = {}
        counts: Dict[str, int] = {}
        for det_id in det_ids:
            h = hashlib.sha256()
            c = 0
            for f in res.findings_by_detector[det_id]:
                if anomalous_only:
                    # Hash unconditionally so any leaked non-anomalous finding fails equivalence
                    h.update(f.finding_id.encode("ascii"))
                    h.update(b"\n")
                    c += 1
                elif f.is_anomalous:
                    h.update(f.finding_id.encode("ascii"))
                    h.update(b"\n")
                    c += 1
            digests[det_id] = h.hexdigest()
            counts[det_id] = c
        del res
        gc.collect()
        return cur_b, peak_b, digests, counts

    cur_all, peak_all, dig_all, cnt_all = _measure_run_mem(False)
    cur_ranom, peak_ranom, dig_ranom, cnt_ranom = _measure_run_mem(True)

    # True streaming consumption: NEVER retain findings in a list; hash finding_id on the fly
    hashers = {d: hashlib.sha256() for d in det_ids}
    cnt_str = {d: 0 for d in det_ids}
    stream_stats = StreamingRunStats()
    gc.collect()
    tracemalloc.start()
    try:
        for f in pipeline.stream(events, anomalous_only=True, stats=stream_stats):
            hashers[f.detector_id].update(f.finding_id.encode("ascii"))
            hashers[f.detector_id].update(b"\n")
            cnt_str[f.detector_id] += 1
        cur_str, peak_str = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    dig_str = {d: h.hexdigest() for d, h in hashers.items()}

    # 2. Pure wall-clock throughput pass (tracemalloc OFF so allocation tracing does not skew timing)
    gc.collect()
    t0 = time.perf_counter()
    res_t_all = pipeline.run(events, anomalous_only=False)
    elapsed_run_all = max(time.perf_counter() - t0, 1e-9)
    del res_t_all

    gc.collect()
    t0 = time.perf_counter()
    res_t_anom = pipeline.run(events, anomalous_only=True)
    elapsed_run_anom = max(time.perf_counter() - t0, 1e-9)
    del res_t_anom

    gc.collect()
    wall_stream_stats = StreamingRunStats()
    t0 = time.perf_counter()
    streamed_count = 0
    for _ in pipeline.stream(events, anomalous_only=True, stats=wall_stream_stats):
        streamed_count += 1
    elapsed_stream = max(time.perf_counter() - t0, 1e-9)

    n_events = len(events)
    eq_run_anom = (dig_all == dig_ranom) and (cnt_all == cnt_ranom)
    eq_stream_anom = (dig_all == dig_str) and (cnt_all == cnt_str)
    mem_red_pct = ((1.0 - (peak_str / float(peak_all))) * 100.0) if peak_all > 0 else 0.0

    return {
        "workload_id": workload_id,
        "edge_identity_mode": edge_identity_mode.value,
        "config_fingerprint": cfg.config_fingerprint(),
        "events_evaluated": n_events,
        "ingestion_and_ordering": ingestion_metrics,
        "pipeline_only": {
            "run_all": {
                "peak_memory_bytes": int(peak_all),
                "current_memory_bytes": int(cur_all),
                "elapsed_seconds_no_tracemalloc": round(elapsed_run_all, 6),
                "throughput_events_per_sec": round(n_events / elapsed_run_all, 2),
            },
            "run_anomalous_only": {
                "peak_memory_bytes": int(peak_ranom),
                "current_memory_bytes": int(cur_ranom),
                "elapsed_seconds_no_tracemalloc": round(elapsed_run_anom, 6),
                "throughput_events_per_sec": round(n_events / elapsed_run_anom, 2),
            },
            "stream_anomalous_only": {
                "peak_memory_bytes": int(peak_str),
                "current_memory_bytes": int(cur_str),
                "elapsed_seconds_no_tracemalloc": round(elapsed_stream, 6),
                "throughput_events_per_sec": round(n_events / elapsed_stream, 2),
                "findings_evaluated": stream_stats.findings_evaluated,
                "findings_emitted": streamed_count,
                "completed": stream_stats.completed,
                "is_complete_coverage": stream_stats.is_complete_coverage,
            },
            "memory_reduction_stream_vs_run_all_pct": round(mem_red_pct, 2),
            "finding_retention_overhead_bytes_estimate": max(0, int(peak_ranom) - int(peak_str)),
            "speedup_stream_vs_run_all": round(elapsed_run_all / elapsed_stream, 2),
            "output_equivalence_run_anom_vs_run_all": eq_run_anom,
            "output_equivalence_stream_vs_run_all": eq_stream_anom,
            "anomalous_counts_by_detector": cnt_str,
        },
    }


def run_streaming_benchmark(
    *,
    dataset_dir: Path,
    source: str = "ctu-idseval-6",
) -> Dict[str, Any]:
    """Run reproducible streaming memory, throughput, and equivalence benchmarks."""
    workloads_out: List[Dict[str, Any]] = []

    if source in ("fixtures", "all"):
        gc.collect()
        tracemalloc.start()
        try:
            t0 = time.perf_counter()
            obs, _ = build_deterministic_pilot_fixtures()
            events, quality = OfflineReplayAdapter().adapt(obs)
            ing_elapsed = max(time.perf_counter() - t0, 1e-9)
            _, ing_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        del obs
        workloads_out.append(
            _benchmark_single_workload(
                workload_id="pilot-synthetic-1",
                events=events,
                ingestion_metrics={
                    "elapsed_seconds": round(ing_elapsed, 6),
                    "tracemalloc_active": True,
                    "peak_memory_bytes": int(ing_peak),
                    "accepted_events": quality.accepted,
                    "truncated_by_max_events": quality.truncated_by_max_events,
                },
                edge_identity_mode=EdgeIdentityMode.DIRECTED_IP_PAIR,
            )
        )
        del events
        gc.collect()

    if source in ("ctu-idseval-6", "all"):
        ctu_specs: List[Tuple[str, str, EdgeIdentityMode]] = [
            (
                "ctu-idseval-6-benign-user-traffic-1",
                "ctu-idseval-6-benign-user-traffic-1",
                EdgeIdentityMode.DIRECTED_IP_PAIR,
            ),
            (
                "ctu-idseval-6-malicious-malware-1",
                "ctu-idseval-6-malicious-malware-1",
                EdgeIdentityMode.DIRECTED_IP_PAIR,
            ),
            (
                "ctu-idseval-6-malicious-portscan-3__ip_pair",
                "ctu-idseval-6-malicious-portscan-3",
                EdgeIdentityMode.DIRECTED_IP_PAIR,
            ),
            (
                "ctu-idseval-6-malicious-portscan-3__proto_dst_port",
                "ctu-idseval-6-malicious-portscan-3",
                EdgeIdentityMode.DIRECTED_IP_PAIR_PROTO_DST_PORT,
            ),
        ]
        for workload_id, cap_id, edge_mode in ctu_specs:
            log_path = _locate_zeek_log(dataset_dir, cap_id)
            gc.collect()
            tracemalloc.start()
            try:
                t0 = time.perf_counter()
                with stream_zeek_labeled_conn_file(log_path, capture_id=cap_id) as stream:
                    events, quality = OfflineReplayAdapter().adapt(stream)
                ing_elapsed = max(time.perf_counter() - t0, 1e-9)
                _, ing_peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()

            workloads_out.append(
                _benchmark_single_workload(
                    workload_id=workload_id,
                    events=events,
                    ingestion_metrics={
                        "elapsed_seconds": round(ing_elapsed, 6),
                        "tracemalloc_active": True,
                        "peak_memory_bytes": int(ing_peak),
                        "accepted_events": quality.accepted,
                        "truncated_by_max_events": quality.truncated_by_max_events,
                    },
                    edge_identity_mode=edge_mode,
                )
            )
            del events
            gc.collect()

    return {
        "benchmark_source": source,
        "python_version": sys.version.split()[0],
        "methodology_notes": [
            "ingestion_and_ordering measures file parsing + OfflineReplayAdapter.adapt() separately from pipeline_only (with tracemalloc active).",
            "pipeline_only memory is measured with tracemalloc ON; wall-clock throughput is measured separately with tracemalloc OFF.",
            "stream_anomalous_only consumes one finding at a time via SHA-256(finding_id) without buffering outputs in RAM.",
        ],
        "workloads": workloads_out,
    }


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run reproducible Phase 6/6B offline anomaly pilot evaluations and streaming benchmarks."
    )
    parser.add_argument(
        "--mode",
        choices=("fixtures", "ctu-idseval-6", "benchmark-streaming", "all"),
        default="fixtures",
        help="Execution mode: fixtures, CTU-IDSEVAL-6 evaluation, streaming benchmark, or fixtures+CTU.",
    )
    parser.add_argument(
        "--dataset-dir",
        type=Path,
        default=Path("data/external/ctu-idseval-6"),
        help="Path to downloaded/extracted CTU-IDSEVAL-6 directory (outside Git).",
    )
    parser.add_argument(
        "--benchmark-source",
        choices=("fixtures", "ctu-idseval-6", "all"),
        default="ctu-idseval-6",
        help="Workload source when --mode benchmark-streaming is selected (default: ctu-idseval-6).",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Optional path to write full JSON report (prints compact summary to stdout).",
    )
    return parser.parse_args(argv)


def _print_compact_summary(payload: Dict[str, Any]) -> None:
    print(f"Pilot run complete (mode={payload['mode']}, utc={payload['generated_at_utc']})")
    if "fixtures" in payload:
        fx = payload["fixtures"]
        print(
            f"  [fixtures:{fx['capture_id']}] events={fx['total_events_evaluated']} "
            f"throughput={fx['throughput_events_per_sec']:.1f} ev/s "
            f"peak_mem={fx['peak_memory_bytes'] / (1024 * 1024):.2f} MiB"
        )
        for det_id, m in fx["metrics_by_detector"].items():
            print(
                f"    {det_id:24s} ({m['evaluation_unit']:13s}) "
                f"TP={m['tp']:4d} FP={m['fp']:4d} TN={m['tn']:4d} FN={m['fn']:4d} "
                f"P={m['precision']} R={m['recall']} F1={m['f1']} AP={m['average_precision']}"
            )
    if "ctu_idseval_6" in payload:
        for cap_id, entry in payload["ctu_idseval_6"].items():
            ev_block = entry.get("evaluation") or entry.get("evaluation_directed_ip_pair")
            if ev_block:
                print(
                    f"  [ctu:{cap_id}] protocol={ev_block['protocol']} "
                    f"events={ev_block['total_events_evaluated']} "
                    f"throughput={ev_block['throughput_events_per_sec']:.1f} ev/s "
                    f"peak_mem={ev_block['peak_memory_bytes'] / (1024 * 1024):.2f} MiB"
                )
    if "streaming_benchmark" in payload:
        for w in payload["streaming_benchmark"]["workloads"]:
            po = w["pipeline_only"]
            ing = w["ingestion_and_ordering"]
            print(
                f"  [stream-bench:{w['workload_id']}] events={w['events_evaluated']:,} "
                f"ingest={ing['peak_memory_bytes']/1048576:.2f}MiB/{ing['elapsed_seconds']:.2f}s | "
                f"run_all={po['run_all']['peak_memory_bytes']/1048576:.2f}MiB "
                f"run_anom={po['run_anomalous_only']['peak_memory_bytes']/1048576:.2f}MiB "
                f"stream_anom={po['stream_anomalous_only']['peak_memory_bytes']/1048576:.2f}MiB "
                f"(-{po['memory_reduction_stream_vs_run_all_pct']:.2f}%, {po['speedup_stream_vs_run_all']:.2f}x, "
                f"eq={po['output_equivalence_stream_vs_run_all']})"
            )


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    payload: Dict[str, Any] = {
        "mode": args.mode,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    if args.mode in ("fixtures", "all"):
        payload["fixtures"] = run_fixtures_evaluation(max_validation_fpr=0.01)
        payload["fixtures_legacy_unconstrained"] = run_fixtures_evaluation(max_validation_fpr=None)

    if args.mode in ("ctu-idseval-6", "all"):
        payload["ctu_idseval_6"] = run_ctu_idseval_6_evaluation(args.dataset_dir)

    if args.mode == "benchmark-streaming":
        payload["streaming_benchmark"] = run_streaming_benchmark(
            dataset_dir=args.dataset_dir,
            source=args.benchmark_source,
        )

    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        _print_compact_summary(payload)
        print(f"Full pilot JSON report written to {args.output_json}")
    else:
        print(json.dumps(payload, indent=2, allow_nan=False))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
