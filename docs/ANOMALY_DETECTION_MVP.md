# Phase 6 & 6B Anomaly Detection — Offline Validation, Hardening & Streaming Benchmark Report

> **Scope & Status:** This document reports the Phase 6 MVP baseline (PR #39) and **Phase 6B Hardening** re-evaluation (PR #40–#42 and Phase 6B-4) for `src/anomaly/`: offline dataset validation, D3 zero-MAD hardening, D2 FPR-budgeted calibration and opt-in scope policies, true generator anomalous-only streaming benchmarks, and Phase 7-ready immutable finding contracts. Every metric, checksum, finding example, and performance measurement below was produced directly by `scripts/run_anomaly_pilot.py` on deterministic synthetic fixtures and the external `CTU-IDSEVAL-6` dataset (kept outside Git under gitignored `data/external/`). No Neo4j schema modifications (`src/graph/schema.py`), external ML dependencies (`requirements.txt`), FastAPI endpoints, frontend UI changes, or AI/MCP agent code were introduced.
>
> **Evaluation Integrity Notice:** Because `CTU-IDSEVAL-6` results were inspected during Phase 6B design, all Phase 6B `CTU-IDSEVAL-6` numbers are reported strictly as **exploratory / development benchmark** results — **not** independent unseen-test proof. Independent validation on unseen telemetry remains a prerequisite before operational deployment. Furthermore, any `max_validation_fpr` / `max_calibration_fpr` budget is an **in-sample calibration constraint only** and never guarantees test or production FPR under distribution shift.

---

## 1. Dataset Validation & Compatibility (`CTU-IDSEVAL-6`)

### 1.1 Provenance & Integrity Verification

Only the 4 permitted metadata/label/Zeek artifacts from Zenodo record `21027042` (**DOI:** `10.5281/zenodo.21027042`, **License:** `CC BY 4.0`, **Publication Date:** `2026-06-29`) were downloaded into gitignored `data/external/ctu-idseval-6/`. `pcap.zip` was explicitly excluded; no PCAP traffic was replayed and no malware binaries were executed.

All 4 files passed exact byte-size and MD5 verification via `verify_file_checksums()` and were safely extracted using `safe_extract_zip()` (with path-traversal, symlink, file-count, and streaming uncompressed-byte bounds):

| File | Verified Size (bytes) | Expected & Verified MD5 | Computed SHA-256 |
|---|---:|---|---|
| `README.md` | 2,868 | `3dad0e775de07f8854f7f5d01c795cfb` | `2dc81da934e67fb52583c41b2c4b18b28b9c0bd283662149e9b17ff72d83d239` |
| `CTU-IDSEVAL-6-summary.csv` | 519 | `e408b8431e38428e8f9dfd0538986254` | `6d2b9fde0c781542982f5b7362bcb3d4732cb76759e303de617e53b6d4bf00bc` |
| `labels.zip` | 17,486 | `a017b6f47fe0603595cec7d643f7e4a2` | `9cc26a52fc5076e691e6e32299fbf0c6a05d4290b1d0040fa50b65b1360e5822` |
| `zeek.zip` | 7,291,205 | `33b57c813053eed12ec3738b65f27ef0` | `7350b5acfffbfd259266bf2f6ca1c3c7c721d80e59bc58502a8c82334a6f8065` |

*Archive note:* Both `labels.zip` and `zeek.zip` contain 7 macOS `__MACOSX/._*` resource-fork entries alongside the 6 real files under `extracted/labels/labels/` and `extracted/zeek/zeek/`.

### 1.2 Format & Parser Compatibility

- **Zeek ASCII TSV vs JSONL gap:** All 6 `.conn-labeled.log` files are **Zeek ASCII TSV** (`#separator \x09`, `#empty_field (empty)`, `#unset_field -`), **not** Zeek JSONL. Existing `src/ingestion/zeek_conn_parser.py` parses JSONL only and therefore cannot ingest raw CTU-IDSEVAL-6 logs directly. `src/anomaly/dataset.py` (`stream_zeek_labeled_conn_file`) supports both Zeek ASCII TSV and JSONL while reusing V2 identity and numeric-parsing primitives, strictly stripping `label` and `detailedlabel` **before** constructing immutable `ZeekConnectionObservation` records.
- **Extra column handling:** `portscan-1`, `portscan-2`, and `portscan-3` include an additional `ip_proto` column (25 columns total vs 23 in `benign-user-traffic-1`, `malware-1`, and `malware-2`), which is cleanly ignored via `TELEMETRY_ALLOWED_COLUMNS`.
- **Parse completeness:** Streaming all 6 captures via `stream_zeek_labeled_conn_file` parsed **286,702 / 286,702** raw data rows with **0 skipped records and 0 warnings**, producing **286,702 unique `observation_id`s** in separated `data/external/ctu-idseval-6/ground_truth_manifest.jsonl` (verified via `load_ground_truth_manifest` round-trip).

### 1.3 Verified Upstream Dataset Discrepancies & Data-Quality Caveats

1. **`Background` MUST remain `UNKNOWN`:** Inspection of all 6 `.labels.config` files confirmed that **every capture** starts with `Background: - srcIP=all` as a catch-all default for unmatched traffic. Coercing `Background` to `BENIGN` or `MALICIOUS` would fabricate ground truth; all evaluation metrics exclude `UNKNOWN` from binary Precision/Recall/FPR denominators and report exact excluded counts.
2. **Pervasive missing `duration` (`-`):** Single-packet ICMP and `S0` SYN-only flows have unset duration (`end_epoch = None`): `87.1%` in `benign-user-traffic-1`, `85.1%` in `malware-1`, `29.2%` in `malware-2`, and `98.5%–99.94%` in `portscan-1/2/3`. Consequently, `TimestampAvailabilityPolicy.END_TIME_WITH_START_FALLBACK` (attaching explicit `MISSING_END_TIME_FALLBACK_START`) is required as default, with `END_TIME_REQUIRED` evaluated as a sensitivity check on `malware-2`.
3. **Mixed relative vs Unix wall-clock timestamps:** `benign-user-traffic-1`, `malware-1`, and `malware-2` use anonymized zero-based relative timestamps (`ts` starting at `7.13s`, `15.23s`, `15.00s`), whereas `portscan-1/2/3` use 2026-01-13 Unix epochs (`1768297059..1768297252`). Captures span independent years (2017, 2018, 2026) and environments and are **never merged or concatenated**.
4. **Upstream `malware-1.labels.config` mismatch:** `ctu-idseval-6-malicious-malware-1.labels.config` contains rules for `Benign, Microsoft` (including a missing colon at line 48), `Benign, Google`, and `Benign, Certificate-Check`, whereas the actual logged labels in `ctu-idseval-6-malicious-malware-1.conn-labeled.log` are `Benign / Multicast` (74,787) and `Benign / Windows` (155). Evaluation relies strictly on the per-flow labels recorded in `.conn-labeled.log`.
5. **Upstream `malware-2` summary CSV discrepancies:** `CTU-IDSEVAL-6-summary.csv` reports `28,227` flows and `3,006,673.19s` (~34.8 days) for `malware-2`, whereas `ctu-idseval-6-malicious-malware-2.conn-labeled.log` contains `28,235` total lines (`8` header lines + `28,225` data rows + `2` blank lines) spanning `432,275.20s` (~5.00 days).

### 1.4 Per-Capture Summary & Chronological Split Feasibility

| Capture ID | Valid Flows | Span (s) | 300s Windows | Distinct IPs (Src / Dst / Total) | Missing Duration | `BENIGN` | `MALICIOUS` | `UNKNOWN` (`Background`) | Evaluation Protocol |
|---|---:|---:|---:|---|---:|---:|---:|---:|---|
| `benign-user-traffic-1` | 35,064 | 81,639.1 | 273 | 53 / 151 / 200 | 30,540 (87.1%) | 3,227 | 0 | 31,837 (90.8%) | `BENIGN_ONLY_FPR` |
| `malicious-malware-1` | 90,060 | 511,589.5 | 1,706 | 33 / 84 / 112 | 76,632 (85.1%) | 74,942 | 14,795 | 323 (0.4%) | `ACTIVE_PHASE_PLUS_BENIGN_TAIL` (`t <= 84,650s`) |
| `malicious-malware-2` | 28,225 | 432,275.2 | 1,436 | 9 / 42 / 46 | 8,233 (29.2%) | 573 | 26,649 | 1,003 (3.6%) | `CHRONOLOGICAL_SPLIT` (+ `END_TIME_REQUIRED` check) |
| `malicious-portscan-1` | 2,001 | 4.2 | 1 | 1 / 1 / 2 | 1,995 (99.7%) | 0 | 2,001 | 0 | `SINGLE_CLASS_STRESS_PROBE` |
| `malicious-portscan-2` | 202 | 1.7 | 1 | 1 / 1 / 2 | 199 (98.5%) | 0 | 202 | 0 | `SINGLE_CLASS_STRESS_PROBE` |
| `malicious-portscan-3` | 131,150 | 104.4 | 2 | 1 / 1 / 2 | 131,065 (99.9%) | 0 | 131,150 | 0 | `SINGLE_CLASS_STRESS_PROBE` |

- **`malware-1` temporal localization:** All 14,795 malicious flows occur within hours 0–23 (`t = 273.25s..84,616.20s`); hours 24–142 (63,463 flows after window boundary `t = 84,900s`) contain 0 malicious flows. Bounding the active phase at `t <= 84,650s` (`tail_start = 84,900s`) enables chronological `baseline / validation / test` evaluation on the mixed-class phase plus a separate 4.9-day benign-tail FPR audit. Both `malware-1` (first malicious flow at `t = 273.25s`, index 55) and `malware-2` (first malicious flow at `t = 16.79s`) suffer **contaminated baselines** because malware is already active near capture start.
- **`portscan-1/2/3` structural constraint:** All three captures contain 100% `Malicious` flows between a single pair of hosts (`147.32.80.37 -> 147.32.83.161`, vertical TCP port scans) over 1.7–104.4 seconds (1–2 windows). Precision, FPR, AP, and F1 are undefined (`None`).

---

## 2. Implemented Algorithms & Methodology

All detectors and baselines operate strictly **prequentially (score-then-update)** on label-free `TemporalFlowEvent` streams sorted deterministically by `(availability_time, event_time, observation_id)` with strict state isolation per `(routing_domain_id, sensor_id)` partition (and out-of-order fail-closed guards).

1. **Temporal & Data-Access Foundation (`src/anomaly/temporal.py`, `replay_adapter.py`, `neo4j_adapter.py`):**
   - Distinguishes `event_time` (`start_epoch`) from replay `availability_time` (`end_epoch` approximation with `APPROXIMATE_AVAILABILITY_TIME_END_EPOCH`, or `start_epoch` fallback with `MISSING_END_TIME_FALLBACK_START`).
   - Exact arbitrary-precision `Decimal` tumbling window bounds `[w_start, w_end)` (default `window_seconds = 300`).
   - Directed edge identity (`src_scoped_id->dst_scoped_id`, or `src_scoped_id->dst_scoped_id|proto|dst_port`) **never** incorporates ephemeral `src_port`.
   - `Neo4jFlowObservationReader` executes strictly read-only (`session.execute_read` + `unit_of_work(timeout=...)`) keyset-paginated queries against V2 `:FlowObservation` nodes only (never V1 `:COMMUNICATED_TO`).
2. **D1 — `NewConnectionDetector` (`D1_NEW_CONNECTION`, unit: `FLOW_EDGE`):**
   - Distinguishes `COLD_START_GLOBAL_HISTORY` (`< 20` events), `SEEN_DIRECTED_EDGE`, `COLD_START_SOURCE_HISTORY` (`< 5` source events), and `UNSEEN_DIRECTED_EDGE`.
   - Scores unseen edges as `1.0 - 1.0 / (1.0 + ln(1 + src_prior_events))` (default threshold `0.5`), updating edge counts strictly after scoring.
3. **D2 — `RareConnectionDetector` (`D2_RARE_CONNECTION`, unit: `FLOW_EDGE`):**
   - Explicitly defers unseen edges (`edge_prior_count == 0`) with `UNSEEN_EDGE_DEFERRED_TO_D1` (`score = 0.0`, `is_anomalous = False`) so unseen edges are never confused with rare edges.
   - Requires global baseline (`>= 20`), source support (`N_s >= 20`), and distinct destinations (`K_s >= 2`). Computes Laplace-smoothed conditional probability `p_hat = (edge_prior + alpha) / (src_prior + alpha * K_s)` (`alpha = 0.5`) and surprisal `score = -log2(p_hat)` (default threshold `3.0` bits, guarded against `-0.0`).
4. **D3 — `NodeDegreeAnomalyDetector` (`D3_NODE_DEGREE`, unit: `NODE_WINDOW`):**
   - Tracks distinct `OUTBOUND` and `INBOUND` neighbors per `scoped_id` per tumbling window (repeated observations of the same peer do not inflate degree; evidence IDs bounded to `max_evidence_ids = 50` with `EVIDENCE_TRUNCATED`).
   - Materializes `0`-degree inactive windows between `first_active_window` and `current_window` in bounded `deque(maxlen=288)`.
   - Scores completed windows strictly against prior history (`>= 6` windows) via robust z-score ladder: `MAD > 0` (`1.4826 * MAD`), `MAD == 0 & mean_ad > 0` (`1.2533 * mean_ad` + `ZERO_MAD_MEAN_AD_FALLBACK`), and constant history (`delta >= 3` + `ZERO_MAD_CONSTANT_HISTORY_FALLBACK`). Commits window degrees strictly after scoring and fails closed on events targeting already-flushed windows.
5. **Universal Static Baselines (Comparable Units):**
   - `B0_STATIC_FLOW_BURST` (`FLOW_EDGE`): causal per-flow count of source flows in the current tumbling window divided by `b0_flow_rate_threshold` (`50`), giving an exact 1:1 comparable unit with D1 and D2.
   - `B0_STATIC_NODE_DEGREE` (`NODE_WINDOW`): static per-window distinct neighbor count divided by `b0_node_degree_threshold` (`10`), sharing the exact unit with D3.
   - `B0_STATIC_FLOW_RATE` (`SOURCE_WINDOW`): reported separately under its own unit (never conflated with flow-level or node-window metrics).
6. **Validation-Only Threshold Selection & Lossless Evaluation (`src/anomaly/evaluation.py`):**
   - Offline single-capture loading (`scripts/run_anomaly_pilot.py:_load_single_capture`) and `evaluate_capture()` fail closed with `ValueError` (reporting duplicate counts and a bounded ID sample, without printing labels or raw records) whenever repeated `observation_id`s appear within one capture—before building ground-truth maps, split planning, modelling, or scoring. Uniqueness is enforced per single capture/evaluation call so separate captures and report variants remain unaffected, while `load_ground_truth_manifest()`, the streaming parser, and `OfflineReplayAdapter` keep their existing contracts without adding an unbounded streaming ID set.
   - Chronological splits snap to exact tumbling window boundaries (zero straddling windows).
   - Thresholds are tuned strictly on `validation` via exact O(N log N) sweep over positive candidate thresholds (`> 0.0`) maximizing F1; `test` labels and findings are never inspected during selection.
   - Node-window and source-window ground-truth labels are aggregated strictly post-hoc from **all** events in each window (never from truncated `supporting_observation_ids[:50]`).
   - **Detector decision vs. evaluation decision:** Each detector sets `AnomalyFinding.is_anomalous` and `reason_code` against its fixed `AnalyticsConfig` threshold, and serialized inner `finding` payloads (`finding_id`, `is_anomalous`, `reason_code`, `anomaly_score`) are preserved verbatim without rewriting. During split scoring (`_score_finding_split`), evaluation predicts positive iff the finding is not structurally gated non-anomalous (cold-start, `UNSEEN_EDGE_DEFERRED_TO_D1`, `SEEN_DIRECTED_EDGE`, `DEGREE_BELOW_MIN_DELTA_FLOOR`, `NON_UNICAST_SCOPE_SUPPRESSED`, or `below_min_delta_floor` / `scope_suppressed` flags) and `finding.anomaly_score >= threshold_used`. When `threshold_used` sits below the detector's config threshold, an evaluation-positive example can keep inner `is_anomalous: false`; each entry in `top_false_positives` and `sample_true_positives` therefore records `evaluation_prediction`, `evaluation_threshold` (equal to `threshold_used`), and `evaluation_outcome` (`"TP"` or `"FP"`) alongside `finding` and `split_name` (historical findings copied verbatim in §3 predate these additive wrapper fields).
   - **Denominators (`UNKNOWN`, cold-start, D2-deferred, scope-suppressed):** `UNKNOWN` (`Background`) units are excluded from primary binary denominators (`tp`, `fp`, `tn`, `fn`, Precision, Recall, F1, FPR, AP), `eligible_subset_metrics`, validation threshold sweeps, and IP-day spans, and are counted in `class_balance["unknown_background"]` / `excluded_counts["unknown_background"]`. Labeled cold-start, D2-deferred (`UNSEEN_EDGE_DEFERRED_TO_D1`), and scope-suppressed (`NON_UNICAST_SCOPE_SUPPRESSED` / `scope_suppressed`) units are gated non-anomalous (`pred = False`, effective ranking score `0.0`) and **remain in** primary binary denominators (malicious units count as `FN`, benign as `TN`). Diagnostic `eligible_subset_metrics` excludes cold-start and D2-deferred units (emitted when at least one is present and at least one eligible labeled unit remains), while scope-suppressed units remain in `eligible_subset_metrics` denominators. `excluded_counts` tallies `cold_start`, `d2_unseen_deferred`, and `scope_suppressed` across all split findings (including `UNKNOWN`).
   - **IP-days normalization:** `ip_days` is computed as `distinct_subject_ips * (span_seconds / 86400.0)`, where `distinct_subject_ips` counts distinct labeled subject IPs (`src_scoped_id` for `DIRECTED_EDGE`, `subject_id` for window units) and `span_seconds` is the common `max(window_end) - min(window_start)` span across all labeled units in the split (`false_findings_per_ip_day = fp / ip_days` when `ip_days > 0` and benign units are present; `None` otherwise).

---

## 3. Real Example Anomaly Findings (Verbatim from Pilot Output)

All examples below are copied verbatim from `data/external/ctu-idseval-6/pilot_report.json` (`config_fingerprint: e8eafe9607323892d454dccf0b8ef00e7fc25baed4a92a0135a24b29fbce15c8`).

### 3.1 Synthetic Fixture — D2 True Positive (`RareCallback_Test`)

```json
{
  "detector_id": "D2_RARE_CONNECTION",
  "subject_type": "DIRECTED_EDGE",
  "subject_id": "pilot-synthetic#10.10.0.1->pilot-synthetic#10.10.9.10",
  "routing_domain_id": "pilot-synthetic",
  "sensor_id": "pilot-sensor-1",
  "window_start": "1725152100",
  "window_end": "1725152400",
  "observed_value": 0.02617801047120419,
  "historical_reference": {
    "global_prior_events": 299,
    "src_prior_events": 93,
    "edge_prior_count": 2,
    "distinct_dst_count": 5,
    "laplace_alpha": 0.5,
    "smoothed_probability": 0.02617801047120419,
    "min_global_history": 20,
    "min_source_support": 20,
    "min_distinct_destinations": 2,
    "surprisal_threshold": 3.0
  },
  "anomaly_score": 5.255500733148386,
  "is_anomalous": true,
  "reason_code": "RARE_DIRECTED_EDGE",
  "supporting_observation_ids": ["dbc62fa0c2996cab848e56028b61522f713fed6bff13f7fa3c65498cf31028e7"],
  "total_supporting_observations": 1,
  "data_quality_limitations": ["APPROXIMATE_AVAILABILITY_TIME_END_EPOCH"],
  "config_fingerprint": "e8eafe9607323892d454dccf0b8ef00e7fc25baed4a92a0135a24b29fbce15c8",
  "finding_classification": "INVESTIGATIVE_FINDING"
}
```

### 3.2 CTU-IDSEVAL-6 `malware-1` — D1 True Positive (New C2 Endpoint Late in Active Phase)

```json
{
  "detector_id": "D1_NEW_CONNECTION",
  "subject_type": "DIRECTED_EDGE",
  "subject_id": "ctu-idseval-6-ctu-idseval-6-malicious-malware-1#192.168.1.115->ctu-idseval-6-ctu-idseval-6-malicious-malware-1#141.255.151.68",
  "routing_domain_id": "ctu-idseval-6-ctu-idseval-6-malicious-malware-1",
  "sensor_id": "ctu-idseval-6-malicious-malware-1",
  "window_start": "84600",
  "window_end": "84900",
  "observed_value": 1.0,
  "historical_reference": {
    "global_prior_events": 26560,
    "src_prior_events": 7433,
    "edge_prior_count": 0,
    "min_global_history": 20,
    "min_source_history": 5,
    "score_threshold": 0.5
  },
  "anomaly_score": 0.8991307018406044,
  "is_anomalous": true,
  "reason_code": "UNSEEN_DIRECTED_EDGE",
  "supporting_observation_ids": ["ef70db27ff605faa2c48277441e83f65f94ffac21dbd11e198c49af5cd91ca98"],
  "total_supporting_observations": 1,
  "data_quality_limitations": ["APPROXIMATE_AVAILABILITY_TIME_END_EPOCH"],
  "config_fingerprint": "e8eafe9607323892d454dccf0b8ef00e7fc25baed4a92a0135a24b29fbce15c8",
  "finding_classification": "INVESTIGATIVE_FINDING"
}
```

### 3.3 CTU-IDSEVAL-6 `benign-user-traffic-1` — D3 False Positive Illustrating `mean_ad` Zero-Streak Amplification

```json
{
  "detector_id": "D3_NODE_DEGREE",
  "subject_type": "NODE_INBOUND_DEGREE",
  "subject_id": "ctu-idseval-6-ctu-idseval-6-benign-user-traffic-1#31.13.67.35",
  "routing_domain_id": "ctu-idseval-6-ctu-idseval-6-benign-user-traffic-1",
  "sensor_id": "ctu-idseval-6-benign-user-traffic-1",
  "window_start": "81000",
  "window_end": "81300",
  "observed_value": 1.0,
  "historical_reference": {
    "direction": "INBOUND",
    "history_window_count": 270,
    "min_history_windows": 6,
    "median": 0.0,
    "mad": 0.0,
    "mean_ad": 0.003703703703703704,
    "scale": 0.004641851851851853,
    "scale_method": "mean_ad",
    "robust_z_threshold": 3.5,
    "zero_mad_min_delta": 3
  },
  "anomaly_score": 215.43126146971989,
  "is_anomalous": true,
  "reason_code": "DEGREE_ROBUST_ZSCORE_EXCEEDED",
  "supporting_observation_ids": ["0433a4a75d52337ec7e65d106ca43cb00a30e029042b8d96845ee07b63f75928"],
  "total_supporting_observations": 1,
  "data_quality_limitations": ["APPROXIMATE_AVAILABILITY_TIME_END_EPOCH", "ZERO_MAD_MEAN_AD_FALLBACK"],
  "config_fingerprint": "e8eafe9607323892d454dccf0b8ef00e7fc25baed4a92a0135a24b29fbce15c8",
  "finding_classification": "INVESTIGATIVE_FINDING"
}
```

---

## 4. Measured Pilot Evaluation Results

All tables below keep evaluation units strictly separated (`FLOW_EDGE` vs `NODE_WINDOW` vs `SOURCE_WINDOW`). Metrics marked `—` are mathematically undefined (`None`) for single-class splits.

### 4.1 Deterministic Synthetic Fixtures (`pilot-synthetic-1`, Clean Benign Baseline)

Splits: `baseline` = 136 `BENIGN` / 0 `MALICIOUS` / 6 `UNKNOWN`; `validation` = 69 `BENIGN` / 14 `MALICIOUS` / 3 `UNKNOWN`; `test` = 136 `BENIGN` / 17 `MALICIOUS` / 6 `UNKNOWN` (`11.1%` malicious of labeled test flows).

| Detector | Unit | Val-Selected Threshold | TP | FP | TN | FN | Precision | Recall | F1 | AP (Tie-Aware) | FPR | FF / IP-day | Diagnostic Note |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `D1_NEW_CONNECTION` | `FLOW_EDGE` | `0.5000` | 16 | 1 | 135 | 1 | 0.9412 | 0.9412 | **0.9412** | **0.9477** | 0.0074 | 16.00 | 1 FP = `BenignNewMirrorDrift`; 1 FN = seen rare callback |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | `3.0000` | 1 | 0 | 136 | 16 | 1.0000 | 0.0588 | 0.1111 | 0.1634 | 0.0000 | 0.00 | 16 FN are unseen edges deferred to D1; **eligible subset F1 = 1.0000, AP = 1.0000** |
| `B0_STATIC_FLOW_BURST` | `FLOW_EDGE` | `0.2000` | 12 | 1 | 135 | 5 | 0.9231 | 0.7059 | 0.8000 | 0.8310 | 0.0074 | 16.00 | Misses single-flow C2 & rare callback |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | `3.5000` | 2 | 0 | 35 | 17 | **1.0000** | 0.1053 | 0.1905 | **0.4410** | **0.0000** | **0.00** | 17 FN = cold-start first-seen scan targets; **eligible subset P = 1.0000, R = 0.6667, F1 = 0.8000, AP = 0.9167** |
| `B0_STATIC_NODE_DEGREE` | `NODE_WINDOW` | `0.1000` | 19 | 35 | 0 | 0 | 0.3519 | 1.0000 | 0.5205 | 0.4025 | 1.0000 | 70.00 | Validation tuned down to `0.10` (degree >= 1) -> 100% FPR |
| `B0_STATIC_FLOW_RATE` | `SOURCE_WINDOW` | `0.2000` | 1 | 1 | 15 | 1 | 0.5000 | 0.5000 | 0.5000 | 0.5909 | 0.0625 | 16.00 | Separate unit (`SOURCE_WINDOW`) |

**Takeaway (Clean Baseline):** Under an uncontaminated baseline, D1+D2+D3 behave cleanly as complementary detectors: D1 outperforms `B0_STATIC_FLOW_BURST` (`F1 0.9412` vs `0.8000`), D2 isolates the lone pre-existing rare callback with `0` FP, and D3 catches the horizontal scan spike with `0` FP vs `B0_STATIC_NODE_DEGREE`'s `100%` FPR.

### 4.2 `ctu-idseval-6-benign-user-traffic-1` (`BENIGN_ONLY_FPR`)

Splits: `baseline` = 1,163 `BENIGN` / 12,854 `UNKNOWN`; `test` = 2,064 `BENIGN` / 0 `MALICIOUS` / 18,983 `UNKNOWN` (excluded); span `44,700s` (12.4h). Default thresholds used (`NO_MALICIOUS_CLASS`).

| Detector | Unit | Threshold | FP | TN | Excluded `UNKNOWN` | FPR | Distinct IPs | IP-Days | False Findings / IP-day |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `D1_NEW_CONNECTION` | `FLOW_EDGE` | `0.5000` | 26 | 2,038 | 18,983 | **0.0126** | 5 | 2.587 | **10.05** |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | `3.0000` | 476 | 1,588 | 18,983 | 0.2306 | 5 | 2.587 | 184.01 |
| `B0_STATIC_FLOW_BURST` | `FLOW_EDGE` | `1.0000` | 147 | 1,917 | 18,983 | 0.0712 | 5 | 2.587 | 56.83 |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | `3.5000` | 166 | 661 | 9,803 | 0.2007 | 61 | 31.559 | 5.26 |
| `B0_STATIC_NODE_DEGREE` | `NODE_WINDOW` | `1.0000` | 3 | 824 | 9,803 | **0.0036** | 61 | 31.559 | **0.10** |
| `B0_STATIC_FLOW_RATE` | `SOURCE_WINDOW` | `1.0000` | 5 | 185 | 2,595 | 0.0263 | 5 | 2.587 | 1.93 |

### 4.3 `ctu-idseval-6-malicious-malware-1` (`ACTIVE_PHASE_PLUS_BENIGN_TAIL`)

Limitations flagged automatically: `ACTIVE_PHASE_BOUNDED_BEFORE_POST_ATTACK_BENIGN_TAIL`, `BASELINE_CONTAMINATED_WITH_MALICIOUS`, `SEVERE_CLASS_IMBALANCE_MALICIOUS_MAJORITY`.
Splits: `baseline` = 4,565 `BENIGN` / 6,002 `MALICIOUS` / 37 `UNKNOWN`; `validation` = 2,331 `BENIGN` / 2,961 `MALICIOUS` / 9 `UNKNOWN`; `test` (`t = 51,000..84,900s`) = 4,839 `BENIGN` / 5,832 `MALICIOUS` (54.7% malicious) / 21 `UNKNOWN`; `benign_tail` (`t >= 84,900s`, 4.94 days) = 63,207 `BENIGN` / 0 `MALICIOUS` / 256 `UNKNOWN`.

| Detector | Unit | Val Threshold | Active Test TP / FP / TN / FN | Test Precision | Test Recall | Test F1 | Test AP | Test FPR | Benign Tail FPR (`n=63,207` flows) | Benign Tail FF / IP-day |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `D1_NEW_CONNECTION` | `FLOW_EDGE` | `0.5000` (fallback) | 4 / 0 / 4,839 / 5,828 | **1.0000** | 0.0007 | 0.0014 | 0.5468 | **0.0000** | **0.0008** (48 FP) | **0.40** |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | `0.0008` | 2,926 / 4,739 / 100 / 2,906 | 0.3817 | 0.5017 | 0.4336 | 0.3883 | 0.9793 | 0.9793 (61,898 FP) | 521.98 |
| `B0_STATIC_FLOW_BURST` | `FLOW_EDGE` | `0.1400` | 4,494 / 1,062 / 3,777 / 1,338 | 0.8089 | 0.7706 | **0.7893** | **0.8948** | 0.2195 | 0.1924 (12,161 FP) | 102.55 |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | `1.8352` | 18 / 194 / 2,627 / 444 | 0.0849 | 0.0390 | 0.0534 | 0.1408 | 0.0688 | 0.0386 (1,447 FP) | 5.32 |
| `B0_STATIC_NODE_DEGREE` | `NODE_WINDOW` | `0.1000` | 462 / 2,821 / 0 / 0 | 0.1407 | 1.0000 | 0.2467 | 0.1378 | 1.0000 | 1.0000 (37,477 FP) | 137.91 |
| `B0_STATIC_FLOW_RATE` | `SOURCE_WINDOW` | `0.4800` | 220 / 0 / 766 / 6 | **1.0000** | **0.9735** | **0.9865** | **0.9927** | **0.0000** | **0.0000** (0 FP) | **0.00** |

**Honest Interpretation (Negative Result for Novelty Detectors on Contaminated Baselines):** Because `malware-1` starts attacking at `t = 273s`, the infected host `192.168.1.115` establishes its C2 peers during the 9.4-hour baseline. Consequently, D1 only fires on the 4 *newly contacted* malicious C2 endpoints in test (100% precision, 0 FP, `0.0007` recall; AP = `0.5468`, barely above base rate `0.5465`), D2's validation sweep collapses to threshold `0.0008` (`97.9%` FPR), and D3 has `0.1408` AP. Static volume baselines (`B0_STATIC_FLOW_BURST`, `B0_STATIC_FLOW_RATE`) strongly outperform novelty detectors here because the malware maintains elevated steady-state flow rates against already-known peers.

### 4.4 `ctu-idseval-6-malicious-malware-2` (`CHRONOLOGICAL_SPLIT` + `END_TIME_REQUIRED` Sensitivity)

Limitations flagged automatically: `BASELINE_CONTAMINATED_WITH_MALICIOUS`, `SEVERE_CLASS_IMBALANCE_MALICIOUS_MAJORITY`.
Default policy splits (`28,225` flows): `baseline` = 313 `BENIGN` / 10,974 `MALICIOUS`; `validation` = 86 `BENIGN` / 4,541 `MALICIOUS` / 1,003 `UNKNOWN`; `test` = 174 `BENIGN` / 11,134 `MALICIOUS` (**98.46% malicious base rate**).
`END_TIME_REQUIRED` sensitivity (`19,992` flows, 8,233 excluded): `test` = 179 `BENIGN` / 7,819 `MALICIOUS` (**97.76% malicious base rate**).

| Detector | Unit | Policy | Val Threshold | TP / FP / TN / FN | Precision | Recall | F1 | AP | FPR | FF / IP-day |
|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|
| `D1_NEW_CONNECTION` | `FLOW_EDGE` | Fallback | `0.5000` (fallback) | 0 / 0 / 174 / 11,134 | 0.0000 | 0.0000 | 0.0000 | 0.9846* | 0.0000 | 0.00 |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | Fallback | `3.0000` | 11,134 / 0 / 174 / 0 | 1.0000† | 1.0000† | 1.0000† | 1.0000† | 0.0000† | 0.00 |
| `B0_STATIC_FLOW_BURST` | `FLOW_EDGE` | Fallback | `0.0200` | 11,134 / 174 / 0 / 0 | 0.9846 | 1.0000 | 0.9922 | 0.9991 | 1.0000 | 41.08 |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | Fallback | `3.3725` | 2,236 / 0 / 314 / 583 | 1.0000 | 0.7932 | 0.8847 | 0.9779 | 0.0000 | 0.00 |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | `END_TIME_REQUIRED` | `3.5000` | 2,282 / 0 / 322 / 597 | 1.0000 | 0.7926 | 0.8843 | 0.9778 | 0.0000 | 0.00 |
| `B0_STATIC_NODE_DEGREE` | `NODE_WINDOW` | Fallback | `0.1000` | 2,819 / 314 / 0 / 0 | 0.8998 | 1.0000 | 0.9472 | 0.9214 | 1.0000 | 4.78 |
| `B0_STATIC_FLOW_RATE` | `SOURCE_WINDOW` | Fallback | `0.2800` | 609 / 0 / 157 / 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.00 |

*\*Base-rate AP artifact:* On `malware-2`, D1 assigns score `0.0` to every test flow (`TP = 0, R = 0.0000`), yet tie-aware AP equals `0.9846` purely because `11,134 / 11,308 = 0.9846` is the test positive base rate!
*†Dataset-structure artifact:* D2's apparent `1.0000` F1 is **not** generalizable rare-edge separation — in the test split only 2 source IPs are active: all 174 benign flows originate from `192.168.1.2` (which has `< 2` distinct destinations and is suppressed via `INSUFFICIENT_DISTINCT_DESTINATIONS`, leaving `0` benign flows in D2's eligible subset), while all 11,134 malicious flows come from `192.168.1.113` spreading across 36 C2 peers (`p_hat ~ 0.0055`, surprisal `7.51 bits`). `END_TIME_REQUIRED` sensitivity produced nearly identical metrics across every detector (e.g., D3 F1 `0.8843` vs `0.8847`), confirming that `start_epoch` fallback does not distort `malware-2` conclusions.

### 4.5 `ctu-idseval-6-malicious-portscan-1/2/3` (`SINGLE_CLASS_STRESS_PROBE`)

All three captures are 100% `MALICIOUS` single-host vertical port scans (`147.32.80.37 -> 147.32.83.161`). Precision, F1, AP, FPR, and FF/IP-day are `None`. Only Recall (detection rate) is defined:

| Capture | Flows | Edge Mode | `D1` Recall (TP) | `D2` Recall (TP) | `B0_STATIC_FLOW_BURST` Recall | `D3` Recall | `B0_STATIC_NODE_DEGREE` Recall | `B0_STATIC_FLOW_RATE` Window Recall |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| `portscan-1` | 2,001 | `DIRECTED_IP_PAIR` | 0.0000 (0) | 0.0000 (0) | 0.9755 (1,952) | 0.0000 | 0.0000 | 1.0000 (1/1) |
| `portscan-1` | 2,001 | `IP_PAIR_PROTO_DST_PORT` | **0.4943** (989) | **0.4958** (992) | 0.9755 (1,952) | 0.0000 | 0.0000 | 1.0000 (1/1) |
| `portscan-2` | 202 | `DIRECTED_IP_PAIR` | 0.0000 (0) | 0.0000 (0) | 0.7574 (153) | 0.0000 | 0.0000 | 1.0000 (1/1) |
| `portscan-2` | 202 | `IP_PAIR_PROTO_DST_PORT` | **0.4455** (90) | **0.4554** (92) | 0.7574 (153) | 0.0000 | 0.0000 | 1.0000 (1/1) |
| `portscan-3` | 131,150 | `DIRECTED_IP_PAIR` | 0.0000 (0) | 0.0000 (0) | 0.9993 (131,052) | 0.0000 | 0.0000 | 1.0000 (2/2) |
| `portscan-3` | 131,150 | `IP_PAIR_PROTO_DST_PORT` | **0.4996** (65,524) | **0.5002** (65,606) | 0.9993 (131,052) | 0.0000 | 0.0000 | 1.0000 (2/2) |

**Key Structural Finding:** In default `DIRECTED_IP_PAIR` mode, single-target vertical port scans have only **1 directed IP edge** and **node degree = 1**, making D1, D2, and D3 structurally blind (`0.0%` recall). Switching edge identity to `DIRECTED_IP_PAIR_PROTO_DST_PORT` exposes every newly probed port to D1 (`~50%` recall, since each port is probed twice) and every repeat probe to D2 (`~50%` recall, `100%` on D2's eligible seen-port subset), achieving **99.0%–99.98% combined D1+D2 coverage** after the 20-flow cold-start warm-up. D3 remains blind to vertical port scans by design (it measures distinct *host* neighbors, not destination ports).

---

## 5. False-Positive Analysis (Real Observed Failure Modes)

Inspecting `top_false_positives` across `benign-user-traffic-1`, `malware-1`, `malware-2`, and `pilot-synthetic-1` surfaces four concrete FP mechanisms:

1. **D3 `ZERO_MAD_MEAN_AD_FALLBACK` Zero-Streak Amplification (High-Impact Bug/Limitation):**
   - Observed in `benign-user-traffic-1` (`FP = 166 / 827`, `FPR = 20.07%`) and `malware-1` benign tail (`FP = 1,447 / 37,477`, `FPR = 3.86%`).
   - Example: External IP `31.13.67.35` (`INBOUND`, §3.3) was contacted once 270 windows earlier, followed by 269 inactive `0`-degree windows. Thus `median = 0.0`, `MAD = 0.0`, and `mean_ad = 1/270 = 0.003704`, yielding `scale = 0.00464`. A single benign return flow (`observed_degree = 1`) produced `z = 215.43`! Same pattern occurred on IPv6 multicast node `fd2d:ab8c:225:0:d165:fe2f:b6b4:4877` (`history = 288`, `mean_ad = 1/288`, `z = 229.79` for degree `1`).
   - **Remediation required before UI exposure:** Apply a minimum absolute degree-delta floor (`observed_degree - median >= d3_zero_mad_min_delta`) to the `ZERO_MAD_MEAN_AD_FALLBACK` branch (not just the constant-history branch).
2. **D2 Heavy-Tailed Benign Browsing & Multicast Surprisal (`benign-user-traffic-1` FPR `23.06%`, `184.0 FF/IP-day`):**
   - With default `d2_surprisal_threshold = 3.0` bits (`p_hat <= 0.125`), any host communicating with `>= 8` legitimate peers triggers D2 on almost every infrequent peer (e.g., `fe80::5dd3:6bb3:7720:1e83 -> fe80::da58:d7ff:fe00:f72` with `edge_prior = 2 / 1,939`, surprisal `9.61 bits`; IPv6 solicited-node multicast `ff02::1:ff00:1` with surprisal `11.50 bits`).
   - **Remediation:** Raise default surprisal threshold, filter/bucket link-local multicast (`ff02::/16`, `224.0.0.0/24`), or condition on host destination entropy.
3. **D1 Benign Endpoint Drift (`benign-user-traffic-1` FPR `1.26%`, `10.05 FF/IP-day`; `malware-1` benign tail FPR `0.08%`, `0.40 FF/IP-day`):**
   - Benign user workstation `192.168.1.114` contacting a new public CDN/service IP (`31.13.65.1`, score `0.8685`), IPv6 link-local neighbor discovery (`ff02::1:ff00:d25`, score `0.9038`), or synthetic `BenignNewMirrorDrift` (`10.10.0.2 -> 10.10.2.99`, score `0.8189`). This is an inherent property of unsupervised novelty detection and is manageable only when framed as a low-volume investigative hint rather than a malware verdict.
4. **Validation Threshold Overfitting Under Contaminated/Imbalanced Splits (`B0_STATIC_NODE_DEGREE`, `D2` on `malware-1`):**
   - Maximizing F1 on splits where malicious nodes dominate or have low degrees drove `B0_STATIC_NODE_DEGREE` to `threshold = 0.10` (`degree >= 1`, `100%` benign FPR) and `D2` on `malware-1` to `threshold = 0.0008` (`97.9%` benign FPR). Production deployments must enforce an explicit maximum benign FPR budget (e.g., `FPR <= 1%`) rather than unconstrained F1 maximization.

---

## 6. Processing Performance & Memory Profile

Measured on Python 3.11.9 (Windows, single-threaded pure Python) during the `evaluate_capture()` detector pass (executing all 6 detectors/baselines simultaneously with `tracemalloc` active; note `tracemalloc` adds allocation overhead and `peak_memory_bytes` includes retaining all per-flow `AnomalyFinding` objects in RAM for offline metric computation):

| Capture | Events Evaluated | Elapsed (s) | Throughput (events/s) | Peak Memory (`tracemalloc`) |
|---|---:|---:|---:|---:|
| `pilot-synthetic-1` (fixtures) | 387 | 0.148 | 2,612.3 | 1.30 MiB |
| `ctu-idseval-6-benign-user-traffic-1` | 35,064 | 22.163 | 1,582.1 | 134.11 MiB |
| `ctu-idseval-6-malicious-malware-1` | 90,060 | 74.616 | 1,207.0 | 346.84 MiB |
| `ctu-idseval-6-malicious-malware-2` | 28,225 | 16.938 | 1,666.4 | 97.67 MiB |
| `ctu-idseval-6-malicious-malware-2` (`END_TIME_REQUIRED`) | 19,992 | 12.805 | 1,561.3 | 72.45 MiB |
| `ctu-idseval-6-malicious-portscan-1` (`IP_PAIR`) | 2,001 | 0.703 | 2,848.2 | 6.16 MiB |
| `ctu-idseval-6-malicious-portscan-2` (`IP_PAIR`) | 202 | 0.062 | 3,265.6 | 0.59 MiB |
| `ctu-idseval-6-malicious-portscan-3` (`IP_PAIR`) | 131,150 | 55.557 | 2,360.6 | 401.09 MiB |
| `ctu-idseval-6-malicious-portscan-3` (`PROTO_DST_PORT`) | 131,150 | 56.155 | 2,335.5 | 408.45 MiB |

Throughput holds steady at **1,200–3,600 flows/sec** across 6 concurrent detectors (~200–400k events/min per core) with linear scaling and no quadratic blow-ups. Peak RAM scales with retained per-flow findings (~3.1 KiB/event across 3 per-flow finding objects); online/API execution that emits only anomalous findings (`is_anomalous=True`) would require only O(active edges + bounded node history) memory.

---

## 7. Phase 6B Hardening Re-Evaluation, Streaming Benchmarks & Phase 7 Readiness

Phase 6B delivered four incremental PRs on top of the PR #39 baseline:
- **PR #40 (Phase 6B-1):** D3 unified zero-MAD scale floor (`effective_d3_zero_mad_scale_floor() = max(custom_floor, d3_zero_mad_min_delta / d3_robust_z_threshold)`), hard `DEGREE_BELOW_MIN_DELTA_FLOOR` minimum-delta guard (`anomaly_score = 0.0`, non-bypassable by threshold sweep or AP ranking), and `ctu-idseval-6-` double-prefix hygiene (`src/anomaly/dataset.py`, preserving explicit `routing_domain_id` overrides).
- **PR #41 (Phase 6B-2):** In-sample FPR-budgeted validation calibration (`max_validation_fpr = 0.01`, tie-safe benign quantile fallback `FALLBACK_FPR_BUDGET_QUANTILE`, strictly positive fallback threshold guarantee), 3-way chronological `BENIGN_ONLY_FPR` calibration (`baseline / calibration / test`, never lowering thresholds below `default_threshold` without malicious labels), opt-in `D2ScoreMode.EXCESS_SURPRISAL` (`RAW_SURPRISAL` default), and opt-in non-destructive `AddressScopePolicy` (`INCLUDE_ALL` default; `SUPPRESS_LINK_LOCAL_MULTICAST` / `SUPPRESS_MULTICAST_AND_LINK_LOCAL` never drop records from binary evaluation denominators).
- **PR #42 (Phase 6B-3):** True generator anomalous-only streaming (`AnomalyDetectionPipeline.stream(..., anomalous_only=True)`), `O(1)` adapter `OfflineReplayAdapter.iter_ordered_events()`, strict `O(K)` `_BoundedEvidenceAccumulator` with machine-readable `EvidenceCountSemantics` (`EXACT_UNIQUE` vs `UPPER_BOUND_TRUNCATED`), and Phase 7-ready immutable `AnomalyFinding` (`schema_version = "anomaly.finding.v1"`, recursively frozen `historical_reference` bound into deterministic SHA-256 `finding_id`) plus `StreamingRunStats` (separating pipeline `completed` from `upstream_truncated` / `is_complete_coverage`).
- **PR 6B-4 (this update):** Reproducible `--mode benchmark-streaming` CLI, full exploratory `CTU-IDSEVAL-6` re-evaluation (preserving legacy unconstrained comparability), pre-PR-42 vs streaming benchmark comparison, and documentation sync.

> **Important Operational Distinction — Offline Calibration vs. Live Streaming Thresholds:**
> During offline `evaluate_capture()` runs, thresholds are selected per capture on the chronological `validation` (or `calibration`) split and applied unchanged to `test` / `benign_tail`. By contrast, live or library calls to `AnomalyDetectionPipeline.stream()` / `run()` evaluate findings against the static thresholds configured on `AnalyticsConfig` (`d1_score_threshold=0.5`, `d2_surprisal_threshold=3.0`, `d3_robust_z_threshold=3.5`, etc.) unless the caller explicitly constructs an `AnalyticsConfig` with calibrated thresholds.

### 7.1 PR #39 Baseline vs. Phase 6B Exploratory Re-Evaluation (All Detectors & Modes)

All primary results use **`AddressScopePolicy.INCLUDE_ALL`** and **`D2ScoreMode.RAW_SURPRISAL`** with **zero records excluded from binary denominators** (only `UNKNOWN`/`Background` is excluded as in §1.3). Both **FPR-budgeted (`max_validation_fpr=0.01`)** and **legacy unconstrained (`max_validation_fpr=None`)** results are reported side-by-side to preserve direct comparability with PR #39 (`data/external/ctu-idseval-6/pilot_report_phase6b.json`).

#### 7.1.1 Synthetic Fixtures (`pilot-synthetic-1`, `config_fingerprint: e2031462aacd...`)

| Detector | Unit | Mode | Threshold | TP / FP / TN / FN | Precision | Recall | F1 | AP | FPR | FF / IP-day |
|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|
| `D1_NEW_CONNECTION` | `FLOW_EDGE` | 1% Val FPR & Legacy | `0.5000` | 16 / 1 / 135 / 1 | 0.9412 | 0.9412 | 0.9412 | 0.9477 | 0.0074 | 16.00 |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | 1% Val FPR & Legacy | `3.0000` | 1 / 0 / 136 / 16 | 1.0000 | 0.0588 | 0.1111 | 0.1634 | 0.0000 | 0.00 |
| `B0_STATIC_FLOW_BURST` | `FLOW_EDGE` | 1% Val FPR & Legacy | `0.2000` | 12 / 1 / 135 / 5 | 0.9231 | 0.7059 | 0.8000 | 0.8310 | 0.0074 | 16.00 |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | 1% Val FPR & Legacy | `3.5000` | 1 / 0 / 35 / 18 | 1.0000 | 0.0526 | 0.1000 | 0.3860 | 0.0000 | 0.00 |
| `B0_STATIC_NODE_DEGREE` | `NODE_WINDOW` | **1% Val FPR** | `0.4000` | 2 / 1 / 34 / 17 | **0.6667** | 0.1053 | 0.1818 | 0.4025 | **0.0286** | **2.00** |
| `B0_STATIC_NODE_DEGREE` | `NODE_WINDOW` | Legacy Unconstrained | `0.1000` | 19 / 35 / 0 / 0 | 0.3519 | 1.0000 | 0.5205 | 0.4025 | 1.0000 | 70.00 |
| `B0_STATIC_FLOW_RATE` | `SOURCE_WINDOW` | 1% Val FPR & Legacy | `0.2000` | 1 / 1 / 15 / 1 | 0.5000 | 0.5000 | 0.5000 | 0.5909 | 0.0625 | 16.00 |

*Note:* D3 retains the genuine horizontal scan (`TP=1`, `0 FP`), while removing the PR #39 `delta=1` zero-MAD artifact (`TP: 2 -> 1`).

#### 7.1.2 `ctu-idseval-6-benign-user-traffic-1` (`BENIGN_ONLY_FPR`)

> **Test-Split Boundary Note (2-way vs. 3-way):** The 2-way split (`baseline=0.4`, `test=0.6`, `test_start=36,900s`) scores **`2,064` BENIGN** test flows (`827` D3 node-windows), whereas the 3-way split (`baseline=0.4` [`1,163` BENIGN], `calibration=0.2` [`448` BENIGN in `36,900..55,500s`], `test=0.4` [`test_start=55,500s`]) scores **`1,616` BENIGN** test flows (`570` D3 node-windows). Because 2-way and 3-way test splits have different denominators, the table below also includes an exact **same-split (`n = 1,616`)** fixed `@3.0000` vs. calibrated comparison on the 3-way test set.

| Detector | Unit | Mode (`INCLUDE_ALL` Primary / Opt-In Ablation) | Test Split (`n`) | Threshold (Status) | FP / TN | FPR | FF / IP-day | Suppressed |
|---|---|---|---|---:|---|---:|---:|---:|
| `D1_NEW_CONNECTION` | `FLOW_EDGE` | 2-way Default (`INCLUDE_ALL`) | 2-way (`2,064`) | `0.5000` (`DEFAULT`) | 26 / 2,038 | 0.0126 | 10.05 | 0 |
| `D1_NEW_CONNECTION` | `FLOW_EDGE` | 3-way 1% Cal (`INCLUDE_ALL`) | 3-way (`1,616`) | `0.5000` (`KEPT_DEFAULT`) | 26 / 1,590 | 0.0161 | 17.21 | 0 |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | 2-way Default (`INCLUDE_ALL`, PR #39 baseline) | 2-way (`2,064`) | `3.0000` (`DEFAULT`) | 476 / 1,588 | 0.2306 | 184.01 | 0 |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | **3-way Fixed `@3.0` (`INCLUDE_ALL`, same-split baseline)** | **3-way (`1,616`)** | `3.0000` (`FIXED_DEFAULT`) | 471 / 1,145 | 0.2915 | 311.83 | 0 |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | **3-way 1% Cal (`INCLUDE_ALL`, same-split comparison)** | **3-way (`1,616`)** | `8.2506` (`BENIGN_CAL_QUANTILE`) | **26** / 1,590 | **0.0161** | **17.21** | 0 |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | 2-way Opt-In `SUPPRESS_LINK_LOCAL_MULTICAST` | 2-way (`2,064`) | `3.0000` (`DEFAULT`) | 386 / 1,678 | 0.1870 | 149.22 | 19,076 |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | 3-way Fixed `@3.0` & 1% Cal Opt-In `SUPPRESS_LINK_LOCAL_MULTICAST` | 3-way (`1,616`) | `3.0000` (`KEPT_DEFAULT`) | 386 / 1,230 | 0.2389* | 255.56 | 12,346 |
| `B0_STATIC_FLOW_BURST` | `FLOW_EDGE` | 2-way Default / 3-way 1% Cal (`INCLUDE_ALL`) | `2,064` / `1,616` | `1.0000` (`DEFAULT` / `KEPT_DEFAULT`) | 147 / 1,917 (3w: 147 / 1,469) | 0.0712 (3w: 0.0910) | 56.83 (3w: 97.32) | 0 |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | **2-way Default (`INCLUDE_ALL`)** *(PR #39: 166 FP, 20.07%)* | 2-way (`827`) | `3.5000` (`DEFAULT`) | **16** / 811 | **0.0193** | **0.51** | 0 |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | 3-way 1% Cal (`INCLUDE_ALL`) | 3-way (`570`) | `3.5000` (`KEPT_DEFAULT`) | 15 / 555 | 0.0263 | 0.81 | 0 |
| `B0_STATIC_NODE_DEGREE` | `NODE_WINDOW` | 2-way Default / 3-way 1% Cal (`INCLUDE_ALL`) | `827` / `570` | `1.0000` (`DEFAULT` / `KEPT_DEFAULT`) | 3 / 824 (3w: 3 / 567) | 0.0036 (3w: 0.0053) | 0.10 (3w: 0.16) | 0 |
| `B0_STATIC_FLOW_RATE` | `SOURCE_WINDOW` | 2-way Default / 3-way 1% Cal (`INCLUDE_ALL`) | `190` / `126` | `1.0000` (`DEFAULT` / `KEPT_DEFAULT`) | 5 / 185 (3w: 5 / 121) | 0.0263 (3w: 0.0397) | 1.93 (3w: 3.31) | 0 |

*\*Non-stationarity demonstration:* Under 3-way `SUPPRESS_LINK_LOCAL_MULTICAST`, D2 had `cal_fpr <= 0.01` at `default_threshold = 3.0` during the quiet calibration slice (`36,900..55,500s`, `KEPT_DEFAULT_WITHIN_CALIBRATION_FPR_BUDGET`), then experienced benign unicast destination drift in the later test slice (`23.89%` test FPR, identical to fixed `@3.0` on the same 3-way test split). Under `INCLUDE_ALL`, comparing strictly on the **same 3-way test split (`n = 1,616`)**, 1% calibration reduced D2 FPR **18.1×** (`29.15% -> 1.61%`, `471 -> 26 FP`, `311.83 -> 17.21 FF/IP-day`; vs the broader 2-way baseline `23.06% -> 1.61%`), while D3 hardening reduced D3 FPR **10.4×** on the identical 2-way test split (`20.07% -> 1.93%`, `166 -> 16 FP`).

#### 7.1.3 `ctu-idseval-6-malicious-malware-1` (`ACTIVE_PHASE_PLUS_BENIGN_TAIL`)

| Detector | Unit | Mode | Val Threshold | Active Test TP / FP / TN / FN | Prec | Rec | F1 | AP | Test FPR | Benign Tail FP / TN | Tail FPR | Tail FF/IP-d | Suppressed (Test / Tail) |
|---|---|---|---:|---|---:|---:|---:|---:|---:|---|---:|---:|---|
| `D1_NEW_CONNECTION` | `FLOW_EDGE` | 1% FPR & Legacy | `0.5000` | 4 / 0 / 4,839 / 5,828 | 1.0000 | 0.0007 | 0.0014 | 0.5468 | 0.0000 | 48 / 63,159 | 0.0008 | 0.40 | 0 / 0 |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | Legacy Unconstrained (PR #39) | `0.0008` | 2,926 / 4,739 / 100 / 2,906 | 0.3817 | 0.5017 | 0.4336 | 0.3883 | 0.9793 | 61,898 / 1,309 | 0.9793 | 521.98 | 0 / 0 |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | **1% Val FPR (`INCLUDE_ALL`)** | `6.8017` | 201 / **18** / 4,821 / 5,631 | **0.9178** | 0.0345 | 0.0664 | 0.3883 | **0.0037** | **1,004** / 62,203 | **0.0159** | **8.47** | 0 / 0 |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | Opt-In `SUPPRESS_LL` (1% FPR, same denom) | `6.8006` | 201 / **4** / 4,835 / 5,631 | 0.9805 | 0.0345 | 0.0666 | 0.7219 | 0.0008 | **0** / 63,207 | 0.0000 | 0.00 | 4,670 / 63,383 |
| `B0_STATIC_FLOW_BURST` | `FLOW_EDGE` | Legacy Unconstrained | `0.1400` | 4,494 / 1,062 / 3,777 / 1,338 | 0.8089 | 0.7706 | 0.7893 | 0.8948 | 0.2195 | 12,161 / 51,046 | 0.1924 | 102.55 | 0 / 0 |
| `B0_STATIC_FLOW_BURST` | `FLOW_EDGE` | **1% Val FPR (`INCLUDE_ALL`)** | `0.2600` | 3,155 / **39** / 4,800 / 2,677 | **0.9878** | 0.5410 | 0.6991 | 0.8948 | **0.0081** | **435** / 62,772 | **0.0069** | **3.67** | 0 / 0 |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | PR #39 Baseline (pre-6B-1) | `1.8352` | 18 / 194 / 2,627 / 444 | 0.0849 | 0.0390 | 0.0534 | 0.1408 | 0.0688 | 1,447 / 36,030 | 0.0386 | 5.32 | 0 / 0 |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | **Phase 6B (1% FPR & Legacy)** | `3.5000` | 0 / **5** / 2,816 / 462 | 0.0000 | 0.0000 | 0.0000 | 0.1407 | **0.0018** | **135** / 37,342 | **0.0036** | **0.50** | 0 / 0 |
| `B0_STATIC_NODE_DEGREE` | `NODE_WINDOW` | Legacy Unconstrained | `0.1000` | 462 / 2,821 / 0 / 0 | 0.1407 | 1.0000 | 0.2467 | 0.1378 | 1.0000 | 37,477 / 0 | 1.0000 | 137.91 | 0 / 0 |
| `B0_STATIC_NODE_DEGREE` | `NODE_WINDOW` | **1% Val FPR (`INCLUDE_ALL`)** | `1.0000` | 0 / **0** / 2,821 / 462 | 0.0000 | 0.0000 | 0.0000 | 0.1378 | **0.0000** | **1** / 37,476 | **0.0000** | **0.00** | 0 / 0 |
| `B0_STATIC_FLOW_RATE` | `SOURCE_WINDOW` | 1% FPR & Legacy | `0.4800` | 220 / 0 / 766 / 6 | 1.0000 | 0.9735 | 0.9865 | 0.9927 | 0.0000 | 0 / 10,521 | 0.0000 | 0.00 | 0 / 0 |

*Key `malware-1` observations:*
- D2 benign-tail FPR drops **61×** (`97.93% -> 1.59%`, `61,898 -> 1,004 FP`) under `INCLUDE_ALL` with active-test precision jumping `38.17% -> 91.78%` (`FPR 97.93% -> 0.37%`), at an explicit recall trade-off (`50.17% -> 3.45%`, `AP = 0.3883` unchanged) because repeated C2 traffic overlaps the multicast surprisal band. Notice `tail FPR = 1.59% > 1.0%`, confirming that 1% validation FPR is not a tail/test guarantee.
- D3 benign-tail FP drops **10.7×** (`1,447 -> 135 FP`, `3.86% -> 0.36%`).
- Under the shared 1% FPR budget, `B0_STATIC_NODE_DEGREE` stops collapsing to `100%` FPR (`37,477 -> 1` tail FP), honestly reporting `0 TP` because its ranking (`AP = 0.1378`) cannot separate classes within a 1% FPR budget.

#### 7.1.4 `ctu-idseval-6-malicious-malware-2` (`CHRONOLOGICAL_SPLIT` + `END_TIME_REQUIRED`)

| Detector | Unit | Mode / Policy | Val Threshold (Status) | TP / FP / TN / FN | Prec | Rec | F1 | AP | FPR | FF / IP-d |
|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|
| `D1_NEW_CONNECTION` | `FLOW_EDGE` | 1% FPR & Legacy | `0.5000` (`FALLBACK_ZERO_TP`) | 0 / 0 / 174 / 11,134 | 0.0000 | 0.0000 | 0.0000 | 0.9846* | 0.0000 | 0.00 |
| `D2_RARE_CONNECTION` | `FLOW_EDGE` | 1% FPR & Legacy | `3.0000` (`SELECTED`) | 11,134 / 0 / 174 / 0 | 1.0000† | 1.0000† | 1.0000† | 1.0000† | 0.0000† | 0.00 |
| `B0_STATIC_FLOW_BURST` | `FLOW_EDGE` | Legacy Unconstrained | `0.0200` (`SELECTED`) | 11,134 / 174 / 0 / 0 | 0.9846 | 1.0000 | 0.9922 | 0.9991 | 1.0000 | 41.08 |
| `B0_STATIC_FLOW_BURST` | `FLOW_EDGE` | **1% Val FPR** | `0.2400` (`SELECTED`) | 4,435 / **0** / 174 / 6,699 | **1.0000** | 0.3983 | 0.5697 | 0.9991 | **0.0000** | **0.00** |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | PR #39 Baseline (pre-6B-1) | `3.3725` (`SELECTED`) | 2,236‡ / 0 / 314 / 583 | 1.0000 | 0.7932 | 0.8847 | 0.9779 | 0.0000 | 0.00 |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | **Phase 6B (1% FPR & Legacy)** | `0.6745` (`SELECTED`) | **44** / 0 / 314 / 2,775 | 1.0000 | 0.0156 | 0.0307 | 0.9013 | 0.0000 | 0.00 |
| `D3_NODE_DEGREE` | `NODE_WINDOW` | Phase 6B (`END_TIME_REQUIRED`, 1%) | `3.5000` (`SELECTED`) | **29** / 0 / 322 / 2,850 | 1.0000 | 0.0101 | 0.0199 | 0.9004 | 0.0000 | 0.00 |
| `B0_STATIC_NODE_DEGREE` | `NODE_WINDOW` | Legacy Unconstrained | `0.1000` (`SELECTED`) | 2,819 / 314 / 0 / 0 | 0.8998 | 1.0000 | 0.9472 | 0.9214 | 1.0000 | 4.78 |
| `B0_STATIC_NODE_DEGREE` | `NODE_WINDOW` | **1% Val FPR** | `0.3000` (`SELECTED`) | 609 / **0** / 314 / 2,210 | **1.0000** | 0.2160 | 0.3553 | 0.9214 | **0.0000** | **0.00** |
| `B0_STATIC_FLOW_RATE` | `SOURCE_WINDOW` | Legacy Unconstrained | `0.2800` (`SELECTED`) | 609 / 0 / 157 / 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.00 |
| `B0_STATIC_FLOW_RATE` | `SOURCE_WINDOW` | **1% Val FPR** | `20.0200` (`FALLBACK_QUANTILE`) | 0§ / 0 / 157 / 609 | 0.0000 | 0.0000 | 0.0000 | 1.0000 | 0.0000 | 0.00 |

*‡Honest D3 re-interpretation on `malware-2`:* In PR #39, 2,210 of D3's 2,236 TPs were `delta=1` zero-MAD score-explosion artifacts on single-peer windows rather than genuine fan-out spikes. Under Phase 6B-1's unified zero-MAD scale floor and `d3_zero_mad_min_delta = 3` guard, all genuine `delta >= 3` degree jumps (`44` windows at validation-selected `0.6745`; `29` windows under `END_TIME_REQUIRED` at `3.5000`; `25` windows at fixed `3.5000` under default fallback) are retained as findings consistent with D3's intended degree-spike semantics (never standalone proof of attack).
*§Shared FPR-budget sensitivity on `B0_STATIC_FLOW_RATE`:* `malware-2`'s validation split contains only `78` benign source-windows (`< 100`; `72` under `END_TIME_REQUIRED`), so a 1% FPR budget enforces `allowed_fp = 0`. A single benign validation source-window (`192.168.1.149` at window `210900`) with score `20.02` (`1/78 = 1.28% > 1.0%`) triggered `FALLBACK_FPR_BUDGET_QUANTILE` (`threshold > 20.02`), eliminating all 609 test TPs despite `AP = 1.0000`. Legacy unconstrained evaluation (`max_validation_fpr=None`) is preserved alongside 1% FPR-budgeted evaluation so this small-validation-set trade-off remains transparent.

#### 7.1.5 `ctu-idseval-6-malicious-portscan-1/2/3` (`SINGLE_CLASS_STRESS_PROBE`)

All 6 detector/baseline recall numbers on `portscan-1` (`2,001`), `portscan-2` (`202`), and `portscan-3` (`131,150`) under both `DIRECTED_IP_PAIR` and `DIRECTED_IP_PAIR_PROTO_DST_PORT` are **100% unchanged** from §4.5 (zero regression: `D1` `49.43% / 44.55% / 49.96%`, `D2` `49.58% / 45.54% / 50.02%`, `B0_STATIC_FLOW_BURST` `97.55% / 75.74% / 99.93%`, `B0_STATIC_FLOW_RATE` `100%`).

---

### 7.2 Reproducible Streaming Benchmark (`--mode benchmark-streaming`)

Measured on Python `3.13.17` (Windows, single-threaded pure Python) with **strict separation** between:
1. **End-to-End Ingestion & Ordering** (`stream_zeek_labeled_conn_file` + `OfflineReplayAdapter.adapt()`, which materializes and sorts unsorted inputs; note `OfflineReplayAdapter.iter_ordered_events()` streams pre-ordered inputs in `O(1)` adapter memory), and
2. **Pipeline-Only Detector Pass** (`D1`, `D2`, `D3`, `B0_STATIC_FLOW_RATE`, `B0_STATIC_NODE_DEGREE`): memory measured with `tracemalloc` ON (`run(all)` vs `run(anom)` vs `stream(anom)`), pure wall-clock throughput measured separately with `tracemalloc` OFF, and 100% output equivalence verified via streaming per-detector SHA-256 over `finding_id` (zero finding re-buffering).

For full transparency, Phase 6B-3 streaming (`e7eaed7`) is compared against **both** Phase 6B-3 `run(all)` **and** the **pre-PR-42 non-streaming baseline** (`6012bdf`, PR #41 merged before PR #42 added `compute_finding_id` SHA-256 hashing and recursively frozen `historical_reference`):

| Workload (`CTU-IDSEVAL-6`) | Events | Evaluated / Anomalous | End-to-End Ingestion & Ordering *(Separate)* | Pre-PR-42 `6012bdf` `run()` *(RAM / Time)* | Phase 6B-3 `run(all)` *(RAM / Time)* | Phase 6B-3 `run(anom)` *(State + Finding RAM)* | **Phase 6B-3 `stream(anom)` *(State-Only RAM / Time)*** | RAM Reduction *(vs `run(all)` / vs `6012bdf`)* | Speedup *(vs `run(all)` / vs `6012bdf`)* | SHA-256 Eq |
|---|---:|---:|---|---|---|---|---|---|---|:---:|
| `benign-user-traffic-1` | 35,064 | 111,195 / 3,224 | 36.22 MiB / 28.54s* | 117.06 MiB / 1.884s (18,615 ev/s) | 133.74 MiB / 7.209s (4,864 ev/s) | 5.51 MiB / 1.347s | **0.97 MiB / 1.224s (28,644 ev/s)** | **-99.27%** / **-99.17%** | **5.89×** / **1.54×** | `True` |
| `malicious-malware-1` | 90,060 | 285,514 / 6,643 | 92.60 MiB / 69.54s* | 304.05 MiB / 5.144s (17,509 ev/s) | 347.40 MiB / 19.403s (4,641 ev/s) | 10.32 MiB / 3.871s | **0.51 MiB / 4.040s (22,291 ev/s)** | **-99.85%** / **-99.83%** | **4.80×** / **1.27×** | `True` |
| `portscan-3` (`IP_PAIR`) | 131,150 | 262,310 / 2 | 130.57 MiB / 65.62s* | 317.23 MiB / 4.293s (30,551 ev/s) | 356.37 MiB / 14.695s (8,925 ev/s) | 0.06 MiB / 1.887s | **0.06 MiB / 1.827s (71,802 ev/s)** | **-99.98%** / **-99.98%** | **8.05×** / **2.35×** | `True` |
| `portscan-3` (`PROTO_DST_PORT`) | 131,150 | 262,310 / 131,132 | 130.57 MiB / 59.45s* | 324.86 MiB / 4.437s (29,560 ev/s) | 360.33 MiB / 15.953s (8,221 ev/s) | 192.97 MiB / 9.825s | **22.21 MiB / 8.206s (15,982 ev/s)** | **-93.84%** / **-93.16%** | **1.94×** / 0.54×† | `True` |

*\*Ingestion time above includes `tracemalloc` allocation-tracing overhead during `adapt()`.*
*†Honest CPU-cost explanation on 99.98% anomaly-density stress test (`portscan-3 PROTO_DST_PORT`):* On normal/mixed workloads (`benign-user-traffic-1`, `malware-1`, `portscan-3 IP_PAIR`), `stream(anom)` is **1.27×–2.35× faster** than even the pre-PR-42 baseline (`6012bdf`) and **4.80×–8.05× faster** than Phase 6B-3 `run(all)`. On the extreme `portscan-3 PROTO_DST_PORT` stress test where `131,130 / 131,150` flows (`99.98%`) emit D1/D2 anomalies (`131,132` total anomalous findings including `2` `B0_STATIC_FLOW_RATE` window findings), `stream(anom)` eliminates `~170.76 MiB` of retained finding RAM (`192.97 -> 22.21 MiB`) and runs `1.94×` faster than Phase 6B-3 `run(all)`, while running `0.54×` vs pre-PR-42 `6012bdf` specifically because each of the `131,132` emitted findings computes a canonical SHA-256 `finding_id` and recursively frozen `historical_reference`.

**Pre-PR-42 (`6012bdf`) Baseline Reproducibility Details:**
- **Git Commit:** `6012bdf` (merged PR #41 on `main`, immediately before PR #42 `e7eaed7` introduced generator streaming, `_BoundedEvidenceAccumulator`, `compute_finding_id`, and frozen `historical_reference`).
- **Configuration:** `AnalyticsConfig(edge_identity_mode=EdgeIdentityMode.DIRECTED_IP_PAIR)` for `benign-user-traffic-1`, `malicious-malware-1`, and `portscan-3__ip_pair`; `AnalyticsConfig(edge_identity_mode=EdgeIdentityMode.DIRECTED_IP_PAIR_PROTO_DST_PORT)` for `portscan-3__proto_dst_port`; all other `AnalyticsConfig` fields at defaults; `AnomalyDetectionPipeline(cfg, include_baselines=True)`.
- **Execution Protocol:** Checked out read-only via `git worktree add --detach <tmp_dir> 6012bdf` on the same Windows / Python `3.13.17` host. For each workload, events were loaded once via `stream_zeek_labeled_conn_file(...)` + `OfflineReplayAdapter().adapt(...)` outside pipeline timing, followed by (a) a pure wall-clock pass `pipeline.run(events)` with `tracemalloc` OFF after `gc.collect()`, and (b) a separate peak-memory pass `pipeline.run(events)` with `tracemalloc.start()` / `get_traced_memory()` / `stop()`, then `git worktree remove --force <tmp_dir>`. See §8 for the exact reproduction command.

---

### 7.3 Known Limitations & Architectural Trade-Offs

1. **High-Cardinality Detector State Growth:** Streaming eliminates finding-retention memory, leaving only live detector state (`0.06–0.97 MiB` on IP-pair captures), but `D1`/`D2` edge dictionaries (`seen_edges`, `src_edge_counts`) still scale linearly with unique directed edges — reaching **`22.21 MiB`** for `131K` unique `(src, dst, proto, dst_port)` keys in `portscan-3 PROTO_DST_PORT`. Multi-day high-cardinality deployments will eventually require bounded LRU/TTL state eviction in a future phase.
2. **Bounded Evidence Counting Semantics (`EvidenceCountSemantics`):** `_BoundedEvidenceAccumulator` enforces strict `O(K)` memory (`K = max_evidence_ids`) and always yields exact `supporting_observation_ids == sorted(unique)[:K]`. When `distinct <= K`, `evidence_count_semantics = EXACT_UNIQUE`. When `> K` distinct IDs arrive in one window (`EVIDENCE_TRUNCATED`), exact distinct counting under arbitrary duplicate IDs is information-theoretically impossible in `O(K)` space; findings therefore emit `evidence_count_semantics = UPPER_BOUND_TRUNCATED` (exact under V2's unique `observation_id` contract, and an upper bound bounded by total arrivals if duplicates occur outside the retained top-`K` set).
3. **Pipeline Completion vs. Dataset Coverage (`StreamingRunStats`):** `completed = True` means the pipeline finished the stream delivered to it without error, early close, or pipeline `max_events` cap. When an upstream reader (`Neo4jFlowObservationReader` or `OfflineReplayAdapter`) truncates inputs via `max_events`, `StreamingRunStats` sets `upstream_truncated = True`, `is_complete_coverage = False`, and attaches `STREAM_TRUNCATED_MAX_EVENTS`. Downstream consumers must check `is_complete_coverage` (not `completed` alone) before treating a run as full coverage.
4. **Offline Validation Thresholds vs. Live Streaming Thresholds:** `evaluate_capture()` tunes thresholds on `validation` splits; live `AnomalyDetectionPipeline.stream()` uses `AnalyticsConfig` thresholds directly unless calibrated thresholds are explicitly supplied.
5. **Exploratory Benchmark & Contaminated Baselines:** `CTU-IDSEVAL-6` `malware-1` and `malware-2` start with malware already active in the baseline split, and `CTU-IDSEVAL-6` results were inspected during Phase 6B design. Independent unseen-test evaluation on clean-baseline multi-host telemetry is still required before production reliance.
6. **Non-Stationarity:** In-sample validation/calibration FPR budgets (`<= 1%`) do not guarantee test or production FPR under distribution shift (as observed on `malware-1` tail `1.59%` and `benign-user-traffic-1` 3-way `1.61%` / multicast-suppressed `23.89%`).

---

### 7.4 Phase 7 (Read-Only AI Investigation Agent) Readiness & Remaining Prerequisites

> **Historical record.** This section was written at the end of Phase 6B, and the prerequisites list below is kept as written. For later milestones, see [PROJECT_STATUS.md](PROJECT_STATUS.md).

No MCP server, LLM client, prompt template, FastAPI route, or React UI code was implemented in Phase 6B. Instead, Phase 6B establishes the verified read-only data contracts Phase 7 will consume:

**Ready Data Contracts (Implemented & Tested in Phase 6B):**
- **`AnomalyFinding` (`schema_version = "anomaly.finding.v1"`):** Strictly finite RFC 8259 JSON-serializable, recursively frozen `historical_reference` (`MappingProxyType`/`tuple` in memory, deep-thawed dict/list in `to_dict()`), deterministic 64-char SHA-256 `finding_id` binding all canonical fields + explanatory `historical_reference` + `evidence_count_semantics`, explicit `finding_classification = "INVESTIGATIVE_FINDING"`, `config_fingerprint`, and `data_quality_limitations`.
- **`StreamingRunStats` (`schema_version = "anomaly.streaming_stats.v1"`):** Live-updated run lifecycle (`COMPLETED`, `TRUNCATED_MAX_EVENTS`, `CLOSED_EARLY`, `ERROR`), explicit `completed` vs `upstream_truncated` / `is_complete_coverage` separation, and per-detector `evaluated` / `anomalies` / `cold_start` / `suppressed` counts.
- **Strictly Read-Only Neo4j Streaming Path:** `Neo4jFlowObservationReader` (`session.execute_read`, mandatory `routing_domain_id`, bounded keyset pagination, zero V1 `:COMMUNICATED_TO` reads) + `AnomalyDetectionPipeline.stream(..., anomalous_only=True)` verified by live Neo4j integration test with **0 node / 0 relationship / 0 property mutations**.

**Remaining Prerequisites Before Starting Phase 7:**
1. **ADR-7.0 Delivery Surface:** Decide between local read-only MCP server, in-app FastAPI + React investigation brief drawer, or shared `src/agent/tools.py` backing both.
2. **Bounded Read-Only Anomaly Context Service:** Wrap `Neo4jFlowObservationReader` + `pipeline.stream()` with strict Pydantic v2 (`ConfigDict(strict=True)`) input/output contracts enforcing `routing_domain_id`, time window, `max_events`, and `max_findings` caps (never allowing raw Cypher generation).
3. **Epistemic Guard & Prompt-Injection Test Suite:** Isolate untrusted telemetry strings (`subject_id`, `source_provenance`, Suricata `signature`, Zeek `service`/`history`) and enforce deterministic refusal of malicious/benign verdicts on `INVESTIGATIVE_FINDING` or `unverified_incomplete` links.
4. **Independent Unseen-Test Calibration Validation:** Validate D1/D2/D3 thresholds on an independent dataset not inspected during Phase 6B development.
5. **Isolated Optional Dependencies:** Keep `requirements.txt` untouched by isolating any LLM/MCP SDK dependencies in an optional extras/requirements file.

---

### 7.5 Updated Recommendation on Anomaly Explorer UI Integration

Phase 6B resolved the two major Phase 6 blockers (`D3` zero-MAD score explosion reduced `10×`, `D2` `malware-1` tail FPR reduced `61×` under `INCLUDE_ALL`, and streaming RAM reduced `93%–99.98%`). **Updated recommendation:** D1 and hardened D3 (and calibrated D2 as an opt-in contextual signal) are now architecturally safe for **bounded, read-only contextual enrichment** in a future Phase 7 / UI phase — **still strictly labeled `INVESTIGATIVE_FINDING`**, surfaced via `pipeline.stream(..., anomalous_only=True)` alongside `StreamingRunStats.is_complete_coverage`, and **not** as an autonomous alerting queue until validated on an independent unseen dataset.

---

## 8. Reproducing Evaluations & Streaming Benchmarks

```bash
# 1. Deterministic synthetic fixtures only (FPR-budgeted 1% + legacy unconstrained; zero external dataset required)
python scripts/run_anomaly_pilot.py --mode fixtures

# 2. Full Phase 6B CTU-IDSEVAL-6 re-evaluation (all 6 captures, 1% FPR + legacy unconstrained + multicast ablation)
python scripts/run_anomaly_pilot.py --mode all --dataset-dir data/external/ctu-idseval-6 --output-json data/external/ctu-idseval-6/pilot_report_phase6b.json

# 3. Reproducible streaming benchmark (fixtures only — runs anywhere in ~1s)
python scripts/run_anomaly_pilot.py --mode benchmark-streaming --benchmark-source fixtures

# 4. Reproducible streaming benchmark on CTU-IDSEVAL-6 (benign-1, malware-1, portscan-3 IP_PAIR & PROTO_DST_PORT)
python scripts/run_anomaly_pilot.py --mode benchmark-streaming --benchmark-source ctu-idseval-6 --dataset-dir data/external/ctu-idseval-6 --output-json data/external/ctu-idseval-6/streaming_benchmark_phase6b.json

# 5. Full anomaly unit & methodology regression suite (49 tests)
python -m pytest tests/test_anomaly_temporal.py tests/test_anomaly_detectors.py tests/test_anomaly_evaluation.py -v

# 6. Live Neo4j read-only anomaly streaming integration suite (3 tests; requires disposable neo4j-test)
RUN_NEO4J_INTEGRATION=1 NEO4J_TEST_URI=bolt://localhost:17687 NEO4J_TEST_USERNAME=neo4j NEO4J_TEST_PASSWORD=phase6-test-password python -m pytest tests/test_anomaly_neo4j_integration.py -m integration -v

# 7. Reproducing the pre-PR-42 (commit 6012bdf) non-streaming baseline on the same host
git worktree add --detach /tmp/wt_6012bdf 6012bdf
python -c "
import gc, sys, time, tracemalloc
from pathlib import Path
sys.path.insert(0, '/tmp/wt_6012bdf')
from src.anomaly.dataset import stream_zeek_labeled_conn_file
from src.anomaly.detectors import AnomalyDetectionPipeline
from src.anomaly.models import AnalyticsConfig, EdgeIdentityMode
from src.anomaly.replay_adapter import OfflineReplayAdapter

for cap, mode in [
    ('ctu-idseval-6-benign-user-traffic-1', EdgeIdentityMode.DIRECTED_IP_PAIR),
    ('ctu-idseval-6-malicious-malware-1', EdgeIdentityMode.DIRECTED_IP_PAIR),
    ('ctu-idseval-6-malicious-portscan-3', EdgeIdentityMode.DIRECTED_IP_PAIR),
    ('ctu-idseval-6-malicious-portscan-3', EdgeIdentityMode.DIRECTED_IP_PAIR_PROTO_DST_PORT),
]:
    p = Path('data/external/ctu-idseval-6/extracted/zeek/zeek') / f'{cap}.conn-labeled.log'
    with stream_zeek_labeled_conn_file(p, capture_id=cap) as s:
        events, _ = OfflineReplayAdapter().adapt(s)
    pipe = AnomalyDetectionPipeline(AnalyticsConfig(edge_identity_mode=mode), include_baselines=True)
    gc.collect(); t0 = time.perf_counter(); r = pipe.run(events); dt = time.perf_counter() - t0; del r
    gc.collect(); tracemalloc.start(); r = pipe.run(events); _, pk = tracemalloc.get_traced_memory(); tracemalloc.stop(); del r
    print(cap, mode.value, f'{pk/1048576:.2f} MiB', f'{dt:.3f}s', f'{len(events)/dt:.0f} ev/s')
"
git worktree remove --force /tmp/wt_6012bdf
```
