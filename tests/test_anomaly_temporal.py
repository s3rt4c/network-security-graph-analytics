"""
Stage 5 unit tests for dataset tooling, temporal semantics, replay adapter,
configuration fingerprinting, and read-only Neo4j adapter contracts.
"""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import stat
import types
from typing import Any, Dict, Iterator, List
import zipfile

import pytest

from src.anomaly.dataset import (
    CTU_IDSEVAL_6_DOI,
    CTU_IDSEVAL_6_EXCLUDED_FILES,
    CTU_IDSEVAL_6_LICENSE,
    CTU_IDSEVAL_6_PUBLICATION_DATE,
    CTU_IDSEVAL_6_SPECS,
    GroundTruthRecord,
    iter_zeek_labeled_conn_lines,
    load_ground_truth_manifest,
    normalize_ground_truth_label,
    safe_extract_zip,
    stream_zeek_labeled_conn_file,
    verify_file_checksums,
    write_ground_truth_manifest,
)
from src.anomaly.models import (
    AddressScopePolicy,
    AnalyticsConfig,
    D2ScoreMode,
    DataQualityLimitation,
    EdgeIdentityMode,
    TemporalFlowEvent,
    TimestampAvailabilityPolicy,
)
from src.anomaly.neo4j_adapter import (
    Neo4jFlowObservationReader,
    _CYPHER_READ_FLOW_OBSERVATIONS_PAGE,
)
from src.anomaly.replay_adapter import OfflineReplayAdapter
from src.anomaly.temporal import (
    build_edge_subject_id,
    classify_address_scope,
    compute_window_bounds,
    event_sort_key,
    extract_temporal_event,
    is_event_suppressed_by_scope_policy,
    is_ip_suppressed_by_scope_policy,
    partition_key,
)
from src.ingestion.v2_models import ZeekConnectionObservation
from src.ingestion.zeek_conn_parser import iter_zeek_conn_lines


# ---------------------------------------------------------------------------
# Stage 1: CTU-IDSEVAL-6 Metadata, Checksums, Safe ZIP Extraction
# ---------------------------------------------------------------------------

def test_ctu_idseval_6_specs_match_allowed_files_and_exclude_pcap():
    assert CTU_IDSEVAL_6_DOI == "10.5281/zenodo.21027042"
    assert CTU_IDSEVAL_6_LICENSE == "CC BY 4.0"
    assert CTU_IDSEVAL_6_PUBLICATION_DATE == "2026-06-29"
    assert "pcap.zip" in CTU_IDSEVAL_6_EXCLUDED_FILES
    assert "pcap.zip" not in CTU_IDSEVAL_6_SPECS

    expected = {
        "README.md": (2868, "3dad0e775de07f8854f7f5d01c795cfb"),
        "CTU-IDSEVAL-6-summary.csv": (519, "e408b8431e38428e8f9dfd0538986254"),
        "labels.zip": (17486, "a017b6f47fe0603595cec7d643f7e4a2"),
        "zeek.zip": (7291205, "33b57c813053eed12ec3738b65f27ef0"),
    }
    assert set(CTU_IDSEVAL_6_SPECS.keys()) == set(expected.keys())
    for fname, (size_bytes, md5) in expected.items():
        spec = CTU_IDSEVAL_6_SPECS[fname]
        assert spec.size_bytes == size_bytes
        assert spec.md5 == md5
        assert spec.doi == CTU_IDSEVAL_6_DOI
        assert spec.license == CTU_IDSEVAL_6_LICENSE
        assert spec.publication_date == CTU_IDSEVAL_6_PUBLICATION_DATE


def test_verify_file_checksums_success_and_mismatch(tmp_path: Path):
    payload = b"ctu-idseval-6 deterministic test payload\n"
    target = tmp_path / "sample.bin"
    target.write_bytes(payload)

    expected_md5 = hashlib.md5(payload).hexdigest()
    expected_sha256 = hashlib.sha256(payload).hexdigest()

    result = verify_file_checksums(target, expected_md5.upper())
    assert result["md5"] == expected_md5
    assert result["sha256"] == expected_sha256
    assert result["size_bytes"] == len(payload)
    assert result["md5_verified"] is True

    with pytest.raises(ValueError, match="MD5 checksum mismatch"):
        verify_file_checksums(target, "0" * 32)

    with pytest.raises(FileNotFoundError):
        verify_file_checksums(tmp_path / "does_not_exist.bin", expected_md5)


def test_safe_extract_zip_valid_and_security_guards(tmp_path: Path):
    # 1. Valid archive
    good_zip = tmp_path / "good.zip"
    with zipfile.ZipFile(good_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("sub/conn.log", "hello world")
        zf.writestr("readme.txt", "ok")

    out_good = tmp_path / "out_good"
    extracted = safe_extract_zip(good_zip, out_good)
    assert len(extracted) == 2
    assert (out_good / "sub" / "conn.log").read_text(encoding="utf-8") == "hello world"

    # 2. Path traversal ('..')
    traversal_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(traversal_zip, "w") as zf:
        zf.writestr("../escape.txt", "bad")
    with pytest.raises(ValueError, match="parent traversal"):
        safe_extract_zip(traversal_zip, tmp_path / "out_trav")

    # 3. Absolute path
    abs_zip = tmp_path / "abs.zip"
    with zipfile.ZipFile(abs_zip, "w") as zf:
        zf.writestr("/etc/passwd", "bad")
    with pytest.raises(ValueError, match="absolute path"):
        safe_extract_zip(abs_zip, tmp_path / "out_abs")

    # 4. Windows drive letter
    drive_zip = tmp_path / "drive.zip"
    with zipfile.ZipFile(drive_zip, "w") as zf:
        zf.writestr("C:\\Windows\\evil.txt", "bad")
    with pytest.raises(ValueError, match="drive letter"):
        safe_extract_zip(drive_zip, tmp_path / "out_drive")

    # 5. Symlink entry
    symlink_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(symlink_zip, "w") as zf:
        zi = zipfile.ZipInfo("link_to_etc")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(ValueError, match="symlink"):
        safe_extract_zip(symlink_zip, tmp_path / "out_sym")

    # 6. File count limit
    many_zip = tmp_path / "many.zip"
    with zipfile.ZipFile(many_zip, "w") as zf:
        for i in range(4):
            zf.writestr(f"f{i}.txt", "x")
    with pytest.raises(ValueError, match="maximum allowed file count"):
        safe_extract_zip(many_zip, tmp_path / "out_many", max_files=3)

    # 7. Per-file streaming byte bound (highly compressible payload)
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", b"A" * 10_000)
    out_bomb = tmp_path / "out_bomb"
    with pytest.raises(ValueError, match="max_single_file_bytes"):
        safe_extract_zip(bomb_zip, out_bomb, max_single_file_bytes=4096, max_total_bytes=20_000)
    assert not (out_bomb / "big.txt").exists()

    # 8. Cumulative total byte bound
    total_zip = tmp_path / "total.zip"
    with zipfile.ZipFile(total_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", b"B" * 3000)
        zf.writestr("b.txt", b"C" * 3000)
    with pytest.raises(ValueError, match="max_total_bytes"):
        safe_extract_zip(total_zip, tmp_path / "out_total", max_single_file_bytes=4096, max_total_bytes=5000)


# ---------------------------------------------------------------------------
# Stage 1: Zeek Labeled Conn Dual-Format Parser & Ground-Truth Manifest
# ---------------------------------------------------------------------------

def test_zeek_labeled_conn_tsv_and_jsonl_strict_label_stripping(tmp_path: Path):
    tsv_lines = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tlabel\tdetailedlabel",
        "1725148800.123456789\tCTsvUid01\t10.0.0.1\t50001\t10.0.0.2\t443\ttcp\tssl\t1.500000001\t100\t200\tSF\tT\tF\t0\tShAD\t5\t360\t6\t440\t(empty)\tBenign\t-",
        "1725148805.25\tCTsvUid02\t10.0.0.1\t50002\t10.0.0.99\t8080\ttcp\t-\t0.5\t64\t0\tS0\tT\tF\t0\tS\t1\t52\t0\t0\t-\tMalicious\tC&C-HeartBeat",
        "1725148810.0\tCTsvUid03\t10.0.0.3\t50003\t10.0.0.4\t53\tudp\tdns\t-\t40\t80\tSF\t-\t-\t0\tDd\t1\t68\t1\t108\t-\tBackground\t-",
        "#close\t2026-06-29",
    ]
    tsv_file = tmp_path / "conn.log.labeled"
    tsv_file.write_text("\n".join(tsv_lines) + "\n", encoding="utf-8")

    gt_records: List[GroundTruthRecord] = []
    with stream_zeek_labeled_conn_file(tsv_file, capture_id="cap-01", ground_truth_sink=gt_records) as stream:
        obs_list = list(stream)
        summary = stream.summary

    assert summary.format_detected == "zeek_tsv"
    assert summary.valid_records == 3
    assert summary.skipped_records == 0
    assert summary.label_counts == {"BENIGN": 1, "MALICIOUS": 1, "UNKNOWN": 1}

    assert len(obs_list) == 3
    assert len(gt_records) == 3

    # Verify defaults & strict absence of label attributes on ZeekConnectionObservation
    obs0 = obs_list[0]
    assert obs0.routing_domain_id == "ctu-idseval-6-cap-01"
    assert obs0.sensor_id == "cap-01"
    assert obs0.source_provenance == "ctu-idseval-6:cap-01"
    assert obs0.start_epoch == Decimal("1725148800.123456789")
    assert obs0.end_epoch == Decimal("1725148801.623456790")
    assert obs0.local_orig is True
    assert obs0.local_resp is False
    assert not hasattr(obs0, "label")
    assert not hasattr(obs0, "detailedlabel")

    # Verify JSONL with identical telemetry + different labels produces IDENTICAL observation_id
    jsonl_line_benign = json.dumps({
        "ts": "1725148800.123456789",
        "uid": "CTsvUid01",
        "id.orig_h": "10.0.0.1",
        "id.orig_p": 50001,
        "id.resp_h": "10.0.0.2",
        "id.resp_p": 443,
        "proto": "tcp",
        "service": "ssl",
        "duration": "1.500000001",
        "orig_bytes": 100,
        "resp_bytes": 200,
        "conn_state": "SF",
        "local_orig": True,
        "local_resp": False,
        "missed_bytes": 0,
        "history": "ShAD",
        "orig_pkts": 5,
        "orig_ip_bytes": 360,
        "resp_pkts": 6,
        "resp_ip_bytes": 440,
        "label": "Malicious",
        "detailedlabel": "DifferentAttack",
    })
    obs_jsonl = list(iter_zeek_labeled_conn_lines([jsonl_line_benign], capture_id="cap-01"))[0]
    assert obs_jsonl.observation_id == obs0.observation_id
    assert obs_jsonl == obs0

    # Verify ground-truth manifest round-trip
    assert [r.normalized_label for r in gt_records] == ["BENIGN", "MALICIOUS", "UNKNOWN"]
    assert gt_records[1].detailed_label == "C&C-HeartBeat"
    manifest_path = tmp_path / "gt_manifest.jsonl"
    written = write_ground_truth_manifest(gt_records, manifest_path)
    assert written == 3
    loaded = load_ground_truth_manifest(manifest_path)
    assert set(loaded.keys()) == {o.observation_id for o in obs_list}
    assert loaded[obs_list[1].observation_id].normalized_label == "MALICIOUS"


def test_zeek_labeled_conn_ctu_trailing_space_delimited_labels():
    lines = [
        "#separator \\x09",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\ttunnel_parents   label   detailed-label",
        "1725148900.1\tCSpace01\t192.168.1.10\t40000\t192.168.1.20\t22\ttcp\t0.25\t(empty)   Malicious   PartOfAHorizontalPortScan",
    ]
    gt: List[GroundTruthRecord] = []
    with iter_zeek_labeled_conn_lines(lines, capture_id="ctu-space", ground_truth_sink=gt) as stream:
        obs = list(stream)
    assert len(obs) == 1
    assert len(gt) == 1
    assert gt[0].normalized_label == "MALICIOUS"
    assert gt[0].detailed_label == "PartOfAHorizontalPortScan"
    assert normalize_ground_truth_label("Benign") == "BENIGN"
    assert normalize_ground_truth_label("Malicious") == "MALICIOUS"
    assert normalize_ground_truth_label("Background") == "UNKNOWN"
    assert normalize_ground_truth_label("other-value") == "UNKNOWN"
    assert normalize_ground_truth_label(None) == "UNKNOWN"


# ---------------------------------------------------------------------------
# Stage 2: Temporal Semantics, Windowing, Edge Identity, Replay Adapter
# ---------------------------------------------------------------------------

def _make_obs(
    uid: str,
    ts: str,
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    src_port: int = 50000,
    dst_port: int = 443,
    proto: str = "tcp",
    duration: str | None = "1.0",
    domain: str = "corp-a",
    sensor: str = "sensor-1",
) -> ZeekConnectionObservation:
    payload: Dict[str, Any] = {
        "ts": ts,
        "uid": uid,
        "id.orig_h": src_ip,
        "id.orig_p": src_port,
        "id.resp_h": dst_ip,
        "id.resp_p": dst_port,
        "proto": proto,
    }
    if duration is not None:
        payload["duration"] = duration
    return list(
        iter_zeek_conn_lines([json.dumps(payload)], sensor_id=sensor, routing_domain_id=domain)
    )[0]


def test_extract_temporal_event_policies_and_validation():
    obs_with_end = _make_obs("U1", "1725148800.5", duration="2.5")
    ev, reason = extract_temporal_event(obs_with_end, TimestampAvailabilityPolicy.END_TIME_REQUIRED)
    assert reason is None and ev is not None
    assert ev.event_time == Decimal("1725148800.5")
    assert ev.availability_time == Decimal("1725148803.0")
    assert ev.availability_time_source == "end_epoch"
    assert DataQualityLimitation.APPROXIMATE_AVAILABILITY_TIME_END_EPOCH.value in ev.limitations
    assert not hasattr(ev, "src_port")
    assert not hasattr(ev, "label")

    # Missing end_epoch under fallback vs required
    obs_no_end = _make_obs("U2", "1725148800.5", duration=None)
    ev_fb, reason_fb = extract_temporal_event(
        obs_no_end, TimestampAvailabilityPolicy.END_TIME_WITH_START_FALLBACK
    )
    assert reason_fb is None and ev_fb is not None
    assert ev_fb.availability_time == ev_fb.event_time
    assert ev_fb.availability_time_source == "start_epoch_fallback"
    assert DataQualityLimitation.MISSING_END_TIME_FALLBACK_START.value in ev_fb.limitations

    ev_req, reason_req = extract_temporal_event(obs_no_end, TimestampAvailabilityPolicy.END_TIME_REQUIRED)
    assert ev_req is None
    assert reason_req == "missing_end_ts"

    # Invalid timestamps rejected
    obs_missing_start = replace(obs_with_end, start_epoch=None)
    assert extract_temporal_event(obs_missing_start) == (None, "missing_start_ts")

    obs_neg = replace(obs_with_end, start_epoch=Decimal("-1"))
    assert extract_temporal_event(obs_neg) == (None, "invalid_timestamp")

    obs_nan = replace(obs_with_end, start_epoch=Decimal("NaN"))
    assert extract_temporal_event(obs_nan) == (None, "invalid_timestamp")

    obs_inf = replace(obs_with_end, start_epoch=Decimal("Infinity"))
    assert extract_temporal_event(obs_inf) == (None, "invalid_timestamp")

    obs_backwards = replace(obs_with_end, end_epoch=Decimal("1725148799.0"))
    assert extract_temporal_event(obs_backwards) == (None, "invalid_timestamp")


def test_event_sort_key_orders_by_availability_time_preventing_lookahead():
    # Long flow starts at t=100, ends at t=500 -> available at 500
    long_flow = _make_obs("ULong", "100.0", duration="400.0")
    # Short flow starts at t=200, ends at t=205 -> available at 205
    short_flow = _make_obs("UShort", "200.0", duration="5.0")

    adapter = OfflineReplayAdapter(policy=TimestampAvailabilityPolicy.END_TIME_WITH_START_FALLBACK)
    events, report = adapter.adapt([long_flow, short_flow])
    assert report.accepted == 2
    assert report.total_input == 2
    assert [e.observation_id for e in events] == [short_flow.observation_id, long_flow.observation_id]
    assert event_sort_key(events[0]) < event_sort_key(events[1])


def test_compute_window_bounds_exact_decimal_high_precision():
    # >28 significant digits timestamp must not trigger Decimal precision errors
    ts = Decimal("1725148800.12345678901234567890123456789")
    w_start, w_end = compute_window_bounds(ts, 300)
    assert w_start == Decimal("1725148800")
    assert w_end == Decimal("1725149100")
    assert w_start <= ts < w_end

    # Exact boundary belongs to the new window [1725149100, 1725149400)
    w_start2, w_end2 = compute_window_bounds(Decimal("1725149100"), 300)
    assert w_start2 == Decimal("1725149100")
    assert w_end2 == Decimal("1725149400")


def test_edge_identity_excludes_ephemeral_src_port_and_preserves_direction():
    obs_a1 = _make_obs("E1", "1000", src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=51001, dst_port=443)
    obs_a2 = _make_obs("E2", "1001", src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=62002, dst_port=443)
    obs_rev = _make_obs("E3", "1002", src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=443, dst_port=51001)

    ev_a1, _ = extract_temporal_event(obs_a1)
    ev_a2, _ = extract_temporal_event(obs_a2)
    ev_rev, _ = extract_temporal_event(obs_rev)
    assert ev_a1 and ev_a2 and ev_rev

    assert build_edge_subject_id(ev_a1, EdgeIdentityMode.DIRECTED_IP_PAIR) == "corp-a#10.0.0.1->corp-a#10.0.0.2"
    assert build_edge_subject_id(ev_a1, EdgeIdentityMode.DIRECTED_IP_PAIR) == build_edge_subject_id(
        ev_a2, EdgeIdentityMode.DIRECTED_IP_PAIR
    )
    assert build_edge_subject_id(ev_a1, EdgeIdentityMode.DIRECTED_IP_PAIR) != build_edge_subject_id(
        ev_rev, EdgeIdentityMode.DIRECTED_IP_PAIR
    )
    assert build_edge_subject_id(ev_a1, EdgeIdentityMode.DIRECTED_IP_PAIR_PROTO_DST_PORT) == (
        "corp-a#10.0.0.1->corp-a#10.0.0.2|TCP|443"
    )
    assert build_edge_subject_id(ev_a1, EdgeIdentityMode.DIRECTED_IP_PAIR_PROTO_DST_PORT) == build_edge_subject_id(
        ev_a2, EdgeIdentityMode.DIRECTED_IP_PAIR_PROTO_DST_PORT
    )

    assert partition_key(ev_a1, per_sensor=True) == ("corp-a", "sensor-1")
    assert partition_key(ev_a1, per_sensor=False) == ("corp-a", "*")


def test_analytics_config_validation_and_fingerprint_determinism():
    c1 = AnalyticsConfig()
    c2 = AnalyticsConfig()
    c3 = AnalyticsConfig(window_seconds=600)
    c4 = AnalyticsConfig(d3_zero_mad_scale_floor=0.5)
    c5 = AnalyticsConfig(d3_zero_mad_scale_floor=1.5)
    c6 = AnalyticsConfig(d2_score_mode=D2ScoreMode.EXCESS_SURPRISAL)
    c7 = AnalyticsConfig(d2_address_scope_policy=AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST)
    assert c1.config_fingerprint() == c2.config_fingerprint()
    assert len(c1.config_fingerprint()) == 64
    assert c1.config_fingerprint() != c3.config_fingerprint()
    assert c1.config_fingerprint() != c4.config_fingerprint()
    assert c4.config_fingerprint() != c5.config_fingerprint()
    assert c1.config_fingerprint() != c6.config_fingerprint()
    assert c1.config_fingerprint() != c7.config_fingerprint()
    assert c1.d2_score_mode == D2ScoreMode.RAW_SURPRISAL
    assert c1.d2_address_scope_policy == AddressScopePolicy.INCLUDE_ALL
    assert c1.effective_d3_zero_mad_scale_floor() == pytest.approx(3.0 / 3.5, rel=1e-12)
    # Custom floor smaller than implied min_delta/z_thresh is clamped to implied floor
    assert c4.effective_d3_zero_mad_scale_floor() == pytest.approx(3.0 / 3.5, rel=1e-12)
    # Custom floor larger than implied floor is honored
    assert c5.effective_d3_zero_mad_scale_floor() == pytest.approx(1.5, rel=1e-12)

    with pytest.raises(ValueError):
        AnalyticsConfig(window_seconds=0)
    with pytest.raises(ValueError):
        AnalyticsConfig(max_history_windows=3, d3_min_history_windows=6)
    with pytest.raises(ValueError):
        AnalyticsConfig(d2_laplace_alpha=0.0)
    with pytest.raises(ValueError):
        AnalyticsConfig(d2_score_mode="RAW_SURPRISAL")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        AnalyticsConfig(d2_address_scope_policy="INCLUDE_ALL")  # type: ignore[arg-type]
    for bad_floor in (0.0, -0.5, float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            AnalyticsConfig(d3_zero_mad_scale_floor=bad_floor)  # type: ignore[arg-type]


def test_offline_replay_adapter_quality_report_and_max_events():
    o1 = _make_obs("Q1", "100", duration="1")
    o2 = _make_obs("Q2", "101", duration=None)
    o3 = replace(_make_obs("Q3", "102", duration="1"), start_epoch=None)
    o4 = _make_obs("Q4", "103", duration="1")

    adapter_req = OfflineReplayAdapter(policy=TimestampAvailabilityPolicy.END_TIME_REQUIRED, max_events=1)
    events, report = adapter_req.adapt([o1, o2, o3, o4])
    assert len(events) == 1
    assert report.truncated_by_max_events is True
    assert report.accepted == 1

    adapter_all = OfflineReplayAdapter(policy=TimestampAvailabilityPolicy.END_TIME_REQUIRED)
    events_all, report_all = adapter_all.adapt([o1, o2, o3, o4])
    assert len(events_all) == 2
    assert report_all.excluded_missing_end_ts == 1
    assert report_all.excluded_missing_start_ts == 1
    assert report_all.truncated_by_max_events is False


# ---------------------------------------------------------------------------
# Stage 2: Read-Only Neo4j Adapter Unit Contract (Mocked Driver)
# ---------------------------------------------------------------------------

class _FakeTx:
    def __init__(self, pages: List[List[Dict[str, Any]]], calls: List[Dict[str, Any]]):
        self._pages = pages
        self._calls = calls

    def run(self, query: str, **params: Any) -> List[Dict[str, Any]]:
        self._calls.append({"query": query, "params": params})
        idx = len(self._calls) - 1
        return self._pages[idx] if idx < len(self._pages) else []


class _FakeSession:
    def __init__(self, pages: List[List[Dict[str, Any]]], calls: List[Dict[str, Any]]):
        self._pages = pages
        self._calls = calls
        self.write_called = False

    def __enter__(self) -> "_FakeSession":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        return None

    def execute_read(self, work_fn: Any, *args: Any, **kwargs: Any) -> Any:
        tx = _FakeTx(self._pages, self._calls)
        return work_fn(tx, *args, **kwargs)

    def execute_write(self, *args: Any, **kwargs: Any) -> Any:
        self.write_called = True
        raise AssertionError("Neo4jFlowObservationReader must NEVER invoke execute_write")


class _FakeDriver:
    def __init__(self, pages: List[List[Dict[str, Any]]]):
        self.pages = pages
        self.calls: List[Dict[str, Any]] = []
        self.sessions: List[_FakeSession] = []

    def session(self) -> _FakeSession:
        sess = _FakeSession(self.pages, self.calls)
        self.sessions.append(sess)
        return sess


def test_neo4j_reader_cypher_never_uses_communicated_to_and_paginates_read_only():
    assert "COMMUNICATED_TO" not in _CYPHER_READ_FLOW_OBSERVATIONS_PAGE
    assert ":FlowObservation" in _CYPHER_READ_FLOW_OBSERVATIONS_PAGE

    obs1 = _make_obs("N1", "1725148800.123456789012345678901", duration="1.000000000000000000001")
    obs2 = _make_obs("N2", "1725148805.0", duration="2.0")
    obs3 = _make_obs("N3", "1725148810.0", duration=None)
    ordered = sorted([obs1, obs2, obs3], key=lambda o: o.observation_id)

    def _to_row(o: ZeekConnectionObservation) -> Dict[str, Any]:
        return {
            "observation_id": o.observation_id,
            "flow_key": o.flow_key,
            "zeek_uid": o.zeek_uid,
            "routing_domain_id": o.routing_domain_id,
            "src_scoped_id": o.src_scoped_id,
            "dst_scoped_id": o.dst_scoped_id,
            "src_ip": o.src_ip,
            "dst_ip": o.dst_ip,
            "protocol": o.protocol,
            "src_port": o.src_port,
            "dst_port": o.dst_port,
            "community_id": o.community_id,
            "start_ts": o.start_ts,
            "end_ts": o.end_ts,
            "start_epoch_decimal": str(o.start_epoch),
            "end_epoch_decimal": str(o.end_epoch) if o.end_epoch is not None else None,
            "duration_decimal": str(o.duration) if o.duration is not None else None,
            "orig_bytes": o.orig_bytes,
            "resp_bytes": o.resp_bytes,
            "orig_pkts": o.orig_pkts,
            "resp_pkts": o.resp_pkts,
            "orig_ip_bytes": o.orig_ip_bytes,
            "resp_ip_bytes": o.resp_ip_bytes,
            "missed_bytes": o.missed_bytes,
            "service": o.service,
            "conn_state": o.conn_state,
            "history": o.history,
            "local_orig": o.local_orig,
            "local_resp": o.local_resp,
            "sensor_id": o.sensor_id,
            "source_type": o.source_type,
            "source_provenance": o.source_provenance,
        }

    driver = _FakeDriver(pages=[[_to_row(ordered[0]), _to_row(ordered[1])], [_to_row(ordered[2])]])
    reader = Neo4jFlowObservationReader(driver, read_timeout_sec=5.0, batch_size=2)

    events, report = reader.read_temporal_events(routing_domain_id="corp-a")
    assert report.accepted == 3
    assert report.fallback_to_start_ts_count == 1
    assert len(driver.calls) == 2
    assert driver.calls[0]["params"]["cursor_observation_id"] is None
    assert driver.calls[1]["params"]["cursor_observation_id"] == ordered[1].observation_id
    assert all(not s.write_called for s in driver.sessions)

    # Exact >28-digit Decimal preserved without float coercion
    ev_n1 = [e for e in events if e.observation_id == obs1.observation_id][0]
    assert ev_n1.event_time == Decimal("1725148800.123456789012345678901")
    assert ev_n1.availability_time == Decimal("1725148801.123456789012345678902")

    with pytest.raises(ValueError, match="routing_domain_id"):
        list(reader.iter_observations(routing_domain_id=""))


def test_ctu_specs_mapping_is_immutable():
    with pytest.raises(TypeError):
        CTU_IDSEVAL_6_SPECS["pcap.zip"] = None  # type: ignore[index]


def test_safe_extract_zip_prevalidates_all_entries_and_rejects_dot_member(tmp_path: Path):
    # Benign first file followed by a later traversal entry -> ZERO files written to disk
    mixed_zip = tmp_path / "mixed_bad.zip"
    with zipfile.ZipFile(mixed_zip, "w") as zf:
        zf.writestr("legit_first.txt", "should not be written")
        zf.writestr("../evil_second.txt", "escape")
    out_mixed = tmp_path / "out_mixed"
    with pytest.raises(ValueError, match="parent traversal"):
        safe_extract_zip(mixed_zip, out_mixed)
    assert not out_mixed.exists()

    # Non-directory "." member must raise ValueError (not IsADirectoryError/PermissionError)
    dot_zip = tmp_path / "dot_member.zip"
    with zipfile.ZipFile(dot_zip, "w") as zf:
        zf.writestr("legit.txt", "should not be written")
        zf.writestr(".", "not a valid file path")
    out_dot = tmp_path / "out_dot"
    with pytest.raises(ValueError, match="destination root"):
        safe_extract_zip(dot_zip, out_dot)
    assert not out_dot.exists()


def test_stream_zeek_labeled_conn_file_validates_sink_before_opening_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    sample = tmp_path / "conn.log"
    sample.write_text("{}\n", encoding="utf-8")

    open_called = False
    real_open = open

    def _spy_open(*args: Any, **kwargs: Any):
        nonlocal open_called
        open_called = True
        return real_open(*args, **kwargs)

    monkeypatch.setattr("builtins.open", _spy_open)
    with pytest.raises(TypeError, match="ground_truth_sink"):
        stream_zeek_labeled_conn_file(sample, capture_id="cap-bad", ground_truth_sink="not-a-sink")  # type: ignore[arg-type]
    assert open_called is False


def test_ctu_default_routing_domain_avoids_double_prefix_and_allows_explicit_legacy_override(tmp_path: Path):
    sample_line = json.dumps(
        {
            "ts": "1725148800.5",
            "uid": "CPrefix01",
            "id.orig_h": "10.0.0.1",
            "id.orig_p": 50000,
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 443,
            "proto": "tcp",
            "duration": "0.5",
            "label": "Benign",
        }
    )
    sample_file = tmp_path / "conn.jsonl"
    sample_file.write_text(sample_line + "\n", encoding="utf-8")

    # 1. Short capture_id preserves historical 'ctu-idseval-6-' prefix
    obs_short = list(iter_zeek_labeled_conn_lines([sample_line], capture_id="cap-01"))[0]
    assert obs_short.routing_domain_id == "ctu-idseval-6-cap-01"

    # 2. Already-prefixed capture_id does NOT double-prefix (both lines and file entrypoints)
    cap_id = "ctu-idseval-6-benign-user-traffic-1"
    obs_lines = list(iter_zeek_labeled_conn_lines([sample_line], capture_id=cap_id))[0]
    with stream_zeek_labeled_conn_file(sample_file, capture_id=cap_id) as stream:
        obs_file = list(stream)[0]
    assert obs_lines.routing_domain_id == cap_id
    assert obs_file.routing_domain_id == cap_id
    assert obs_lines.observation_id == obs_file.observation_id
    assert obs_lines.src_scoped_id == f"{cap_id}#10.0.0.1"

    # 3. Case-insensitive and whitespace-padded prefix check
    obs_mixed = list(iter_zeek_labeled_conn_lines([sample_line], capture_id="  CTU-IDSEVAL-6-Malicious-1  "))[0]
    assert obs_mixed.routing_domain_id == "ctu-idseval-6-malicious-1"

    # 4. Explicit legacy routing_domain_id override reproduces pre-6B-1 double-prefixed identity
    legacy_domain = f"ctu-idseval-6-{cap_id}"
    obs_legacy = list(
        iter_zeek_labeled_conn_lines([sample_line], capture_id=cap_id, routing_domain_id=legacy_domain)
    )[0]
    assert obs_legacy.routing_domain_id == legacy_domain
    assert obs_legacy.observation_id != obs_lines.observation_id


def test_classify_address_scope_and_scope_policies():
    assert classify_address_scope("ff02::1:ff00:1") == "ipv6_link_local_multicast"
    assert classify_address_scope("224.0.0.252") == "ipv4_link_local_multicast"
    assert classify_address_scope("255.255.255.255") == "ipv4_limited_broadcast"
    assert classify_address_scope("239.255.255.250") == "ipv4_other_multicast"
    assert classify_address_scope("ff05::1:3") == "ipv6_other_multicast"
    assert classify_address_scope("fe80::5dd3:6bb3:7720:1e83") == "ipv6_link_local_unicast"
    assert classify_address_scope("169.254.10.20") == "ipv4_link_local_unicast"
    assert classify_address_scope("127.0.0.1") == "loopback"
    assert classify_address_scope("::") == "unspecified"
    assert classify_address_scope("10.0.0.5") == "ipv4_private_unicast"
    assert classify_address_scope("fd2d:ab8c:225::1") == "ipv6_private_unicast"
    assert classify_address_scope("93.184.216.34") == "ipv4_global_unicast"

    # INCLUDE_ALL never suppresses any IP
    for ip in ("ff02::1:3", "224.0.0.252", "255.255.255.255", "fe80::1", "10.0.0.1"):
        assert is_ip_suppressed_by_scope_policy(ip, AddressScopePolicy.INCLUDE_ALL) is False

    # SUPPRESS_LINK_LOCAL_MULTICAST suppresses link-local multicast + limited broadcast ONLY
    for ip in ("ff02::1:3", "224.0.0.252", "255.255.255.255"):
        assert is_ip_suppressed_by_scope_policy(ip, AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST) is True
    for ip in ("fe80::1", "169.254.1.1", "239.255.255.250", "10.0.0.1", "93.184.216.34"):
        assert is_ip_suppressed_by_scope_policy(ip, AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST) is False

    # SUPPRESS_MULTICAST_AND_LINK_LOCAL suppresses all multicast + link-local unicast
    for ip in ("ff02::1:3", "224.0.0.252", "255.255.255.255", "fe80::1", "169.254.1.1", "239.255.255.250"):
        assert is_ip_suppressed_by_scope_policy(ip, AddressScopePolicy.SUPPRESS_MULTICAST_AND_LINK_LOCAL) is True
    for ip in ("10.0.0.1", "fd2d:ab8c:225::1", "93.184.216.34"):
        assert is_ip_suppressed_by_scope_policy(ip, AddressScopePolicy.SUPPRESS_MULTICAST_AND_LINK_LOCAL) is False

    # RFC 4291 transient IPv6 link-local multicast (scope nibble 0x2)
    assert classify_address_scope("ff12::1") == "ipv6_link_local_multicast"
    assert classify_address_scope("ff32::1:3") == "ipv6_link_local_multicast"
    assert is_ip_suppressed_by_scope_policy("ff12::1", AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST) is True

    # IPv4-mapped IPv6 addresses (::ffff:0:0/96) unwrap consistently to IPv4 across Python 3.10+
    assert classify_address_scope("::ffff:224.0.0.252") == "ipv4_link_local_multicast"
    assert classify_address_scope("::ffff:255.255.255.255") == "ipv4_limited_broadcast"
    assert classify_address_scope("::ffff:169.254.1.1") == "ipv4_link_local_unicast"
    assert classify_address_scope("::ffff:127.0.0.1") == "loopback"
    assert classify_address_scope("::ffff:0.0.0.0") == "unspecified"
    assert is_ip_suppressed_by_scope_policy("::ffff:224.0.0.252", AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST) is True
    assert is_ip_suppressed_by_scope_policy("::ffff:255.255.255.255", AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST) is True
    assert is_ip_suppressed_by_scope_policy("::ffff:169.254.1.1", AddressScopePolicy.SUPPRESS_MULTICAST_AND_LINK_LOCAL) is True

    # Event-level check (either src or dst triggers suppression)
    ev_mcast, _ = extract_temporal_event(_make_obs("MC1", "1000", src_ip="fe80::1", dst_ip="ff02::1:3", proto="udp"))
    assert ev_mcast is not None
    sup, src_sc, dst_sc = is_event_suppressed_by_scope_policy(ev_mcast, AddressScopePolicy.SUPPRESS_LINK_LOCAL_MULTICAST)
    assert sup is True
    assert src_sc == "ipv6_link_local_unicast"
    assert dst_sc == "ipv6_link_local_multicast"

    with pytest.raises(ValueError):
        classify_address_scope("")
    with pytest.raises(ValueError):
        classify_address_scope("not-an-ip")


def test_offline_replay_adapter_iter_ordered_events_streaming_and_fail_closed():
    """Verify iter_ordered_events streams in O(1) adapter memory, enforces ordering, and closes cleanly."""
    o1 = _make_obs("IO1", "100", duration="1")
    o2 = _make_obs("IO2", "101", duration=None)  # missing end_epoch -> excluded under END_TIME_REQUIRED
    o3 = _make_obs("IO3", "102", duration="1")
    o4 = _make_obs("IO4", "105", duration="1")

    # 1. Exact parity with adapt() on ordered stream + quality callback populated
    adapter = OfflineReplayAdapter(policy=TimestampAvailabilityPolicy.END_TIME_REQUIRED)
    expected_events, expected_report = adapter.adapt([o1, o2, o3, o4])

    captured_reports: List[Any] = []
    gen = adapter.iter_ordered_events([o1, o2, o3, o4], on_quality_report=captured_reports.append)
    assert isinstance(gen, types.GeneratorType)
    streamed = list(gen)
    assert streamed == expected_events
    assert len(captured_reports) == 1
    assert captured_reports[0] == expected_report
    assert adapter.last_quality_report == expected_report

    # 2. Out-of-order observation fails closed immediately and closes upstream iterator
    ooo_closed = False

    def _ooo_source() -> Iterator[Any]:
        nonlocal ooo_closed
        try:
            yield o4
            yield o1  # availability_time 101 < 106 -> out-of-order!
        finally:
            ooo_closed = True

    with pytest.raises(ValueError, match="out-of-order"):
        list(adapter.iter_ordered_events(_ooo_source()))
    assert ooo_closed is True
    assert adapter.last_quality_report is not None
    assert adapter.last_quality_report.accepted == 1

    # 3. max_events cap + early close both close upstream source and record quality report
    cap_adapter = OfflineReplayAdapter(policy=TimestampAvailabilityPolicy.END_TIME_REQUIRED, max_events=2)
    cap_events = list(cap_adapter.iter_ordered_events([o1, o3, o4]))
    assert len(cap_events) == 2
    assert cap_adapter.last_quality_report is not None
    assert cap_adapter.last_quality_report.truncated_by_max_events is True

    early_closed = False

    def _early_source() -> Iterator[Any]:
        nonlocal early_closed
        try:
            for item in (o1, o3, o4):
                yield item
        finally:
            early_closed = True

    g_early = adapter.iter_ordered_events(_early_source())
    first_ev = next(g_early)
    assert first_ev == expected_events[0]
    g_early.close()
    assert early_closed is True
    assert adapter.last_quality_report is not None
    assert adapter.last_quality_report.accepted == 1

    # 4. Eager validation of on_quality_report + quality report still recorded if upstream close() raises
    with pytest.raises(ValueError, match="on_quality_report"):
        adapter.iter_ordered_events([], on_quality_report="not-callable")  # type: ignore[arg-type]

    class _FailingCloseObs:
        def __iter__(self):
            return iter([o1, o3])

        def close(self):
            raise IOError("obs stream close failed")

    cb_reports: List[Any] = []
    with pytest.raises(IOError, match="obs stream close failed"):
        list(adapter.iter_ordered_events(_FailingCloseObs(), on_quality_report=cb_reports.append))
    assert len(cb_reports) == 1
    assert cb_reports[0].accepted == 2
    assert adapter.last_quality_report == cb_reports[0]
