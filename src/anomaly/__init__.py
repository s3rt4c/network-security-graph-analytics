"""
Phase 6 Anomaly Detection MVP analytics package.

Provides:
- Stage 1 CTU-IDSEVAL-6 dataset integrity, safe ZIP extraction, and label-stripped Zeek parsing
- Stage 2 temporal semantics, replay adapter, and strictly read-only Neo4j V2 FlowObservation adapter
- Stage 3 strictly prequential detectors (D1, D2, D3) and universal static baselines (B0)
"""

from __future__ import annotations

from src.anomaly.dataset import (
    CTU_IDSEVAL_6_DOI,
    CTU_IDSEVAL_6_EXCLUDED_FILES,
    CTU_IDSEVAL_6_LICENSE,
    CTU_IDSEVAL_6_PUBLICATION_DATE,
    CTU_IDSEVAL_6_SPECS,
    DatasetFileSpec,
    DatasetParseSummary,
    GroundTruthRecord,
    ZeekLabeledConnStream,
    iter_zeek_labeled_conn_lines,
    load_ground_truth_manifest,
    normalize_ground_truth_label,
    safe_extract_zip,
    stream_zeek_labeled_conn_file,
    verify_file_checksums,
    write_ground_truth_manifest,
)
from src.anomaly.detectors import (
    AnomalyDetectionPipeline,
    NewConnectionDetector,
    NodeDegreeAnomalyDetector,
    PipelineResult,
    RareConnectionDetector,
    StaticFlowRateBaseline,
    StaticNodeDegreeBaseline,
)
from src.anomaly.models import (
    AnalyticsConfig,
    AnomalyFinding,
    AnomalyReasonCode,
    DataQualityLimitation,
    Direction,
    EdgeIdentityMode,
    IngestionQualityReport,
    TemporalFlowEvent,
    TimestampAvailabilityPolicy,
)
from src.anomaly.neo4j_adapter import Neo4jFlowObservationReader
from src.anomaly.replay_adapter import OfflineReplayAdapter
from src.anomaly.temporal import (
    build_edge_subject_id,
    compute_window_bounds,
    event_sort_key,
    extract_temporal_event,
    partition_key,
)

__all__ = [
    "AnalyticsConfig",
    "AnomalyDetectionPipeline",
    "AnomalyFinding",
    "AnomalyReasonCode",
    "CTU_IDSEVAL_6_DOI",
    "CTU_IDSEVAL_6_EXCLUDED_FILES",
    "CTU_IDSEVAL_6_LICENSE",
    "CTU_IDSEVAL_6_PUBLICATION_DATE",
    "CTU_IDSEVAL_6_SPECS",
    "DataQualityLimitation",
    "DatasetFileSpec",
    "DatasetParseSummary",
    "Direction",
    "EdgeIdentityMode",
    "GroundTruthRecord",
    "IngestionQualityReport",
    "Neo4jFlowObservationReader",
    "NewConnectionDetector",
    "NodeDegreeAnomalyDetector",
    "OfflineReplayAdapter",
    "PipelineResult",
    "RareConnectionDetector",
    "StaticFlowRateBaseline",
    "StaticNodeDegreeBaseline",
    "TemporalFlowEvent",
    "TimestampAvailabilityPolicy",
    "ZeekLabeledConnStream",
    "build_edge_subject_id",
    "compute_window_bounds",
    "event_sort_key",
    "extract_temporal_event",
    "iter_zeek_labeled_conn_lines",
    "load_ground_truth_manifest",
    "normalize_ground_truth_label",
    "partition_key",
    "safe_extract_zip",
    "stream_zeek_labeled_conn_file",
    "verify_file_checksums",
    "write_ground_truth_manifest",
]
