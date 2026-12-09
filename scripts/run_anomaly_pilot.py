#!/usr/bin/env python3
"""
Reproducible offline pilot evaluation runner for Phase 6 Anomaly Detection MVP.

Supports:
  --mode fixtures       Run deterministic synthetic baseline/validation/test fixtures (no external files)
  --mode ctu-idseval-6  Run offline evaluation on all 6 CTU-IDSEVAL-6 captures (one capture at a time)
  --mode all            Run both fixtures and CTU-IDSEVAL-6 captures

Strict isolation guarantees:
- Loads and evaluates ONE capture at a time, releasing memory between captures.
- Never merges or concatenates independent captures across 2017/2018/2026.
- Strictly strips ground-truth labels before any detector sees observations.
- Never writes raw datasets or pilot JSON reports inside tracked Git directories
  (default output goes to gitignored ``data/external/ctu-idseval-6/pilot_report.json`` or stdout).
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from decimal import Decimal
import gc
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Tuple

# Ensure repository root is importable when invoked as `python scripts/run_anomaly_pilot.py`
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.anomaly.dataset import (
    GroundTruthRecord,
    stream_zeek_labeled_conn_file,
)
from src.anomaly.evaluation import (
    CaptureEvalProtocol,
    build_deterministic_pilot_fixtures,
    evaluate_capture,
)
from src.anomaly.models import (
    AnalyticsConfig,
    EdgeIdentityMode,
    TimestampAvailabilityPolicy,
)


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


def run_fixtures_evaluation() -> Dict[str, Any]:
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
    )
    return report.to_dict()


def run_ctu_idseval_6_evaluation(dataset_dir: Path) -> Dict[str, Any]:
    results: Dict[str, Any] = {}

    # 1. Benign-only capture -> BENIGN_ONLY_FPR
    benign_id = "ctu-idseval-6-benign-user-traffic-1"
    obs, gt, parse_sum = _load_single_capture(_locate_zeek_log(dataset_dir, benign_id), benign_id)
    rep = evaluate_capture(
        obs,
        gt,
        capture_id=benign_id,
        protocol=CaptureEvalProtocol.BENIGN_ONLY_FPR,
        config=AnalyticsConfig(),
        baseline_frac=0.4,
    )
    results[benign_id] = {"parse_summary": parse_sum, "evaluation": rep.to_dict()}
    del obs, gt, rep
    gc.collect()

    # 2. Malware-1 -> ACTIVE_PHASE_PLUS_BENIGN_TAIL (active mixed phase t <= 84650, benign tail t > 84650)
    mal1_id = "ctu-idseval-6-malicious-malware-1"
    obs, gt, parse_sum = _load_single_capture(_locate_zeek_log(dataset_dir, mal1_id), mal1_id)
    rep = evaluate_capture(
        obs,
        gt,
        capture_id=mal1_id,
        protocol=CaptureEvalProtocol.ACTIVE_PHASE_PLUS_BENIGN_TAIL,
        config=AnalyticsConfig(),
        baseline_frac=0.4,
        validation_frac=0.2,
        active_end_epoch=Decimal("84650"),
    )
    results[mal1_id] = {"parse_summary": parse_sum, "evaluation": rep.to_dict()}
    del obs, gt, rep
    gc.collect()

    # 3. Malware-2 -> CHRONOLOGICAL_SPLIT (default fallback) + END_TIME_REQUIRED sensitivity check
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
    )
    rep_strict_end = evaluate_capture(
        obs,
        gt,
        capture_id=f"{mal2_id}__end_time_required",
        protocol=CaptureEvalProtocol.CHRONOLOGICAL_SPLIT,
        config=AnalyticsConfig(timestamp_policy=TimestampAvailabilityPolicy.END_TIME_REQUIRED),
        baseline_frac=0.4,
        validation_frac=0.2,
    )
    results[mal2_id] = {
        "parse_summary": parse_sum,
        "evaluation": rep_default.to_dict(),
        "sensitivity_end_time_required": rep_strict_end.to_dict(),
    }
    del obs, gt, rep_default, rep_strict_end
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


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run reproducible Phase 6 offline anomaly detection pilot evaluations."
    )
    parser.add_argument(
        "--mode",
        choices=("fixtures", "ctu-idseval-6", "all"),
        default="fixtures",
        help="Evaluation mode: deterministic fixtures, CTU-IDSEVAL-6 dataset, or both.",
    )
    parser.add_argument(
        "--dataset-dir",
        type=Path,
        default=Path("data/external/ctu-idseval-6"),
        help="Path to downloaded/extracted CTU-IDSEVAL-6 directory (outside Git).",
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


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    payload: Dict[str, Any] = {
        "mode": args.mode,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    }

    if args.mode in ("fixtures", "all"):
        payload["fixtures"] = run_fixtures_evaluation()

    if args.mode in ("ctu-idseval-6", "all"):
        payload["ctu_idseval_6"] = run_ctu_idseval_6_evaluation(args.dataset_dir)

    if args.output_json is not None:
        args.output_json.parent.mkdir(parents=True, exist_ok=True)
        args.output_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        _print_compact_summary(payload)
        print(f"Full pilot JSON report written to {args.output_json}")
    else:
        print(json.dumps(payload, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
