"""
Unit tests for Phase 5D.3 Correlation Runner CLI Configuration
(`src/services/correlation_service.py`).

Covers backward-compatible defaults, exact Decimal temporal tolerance parsing
without float coercion, strict malformed input rejection, explicit opt-in
safety for tolerance/missing-end promotion, EXPLICIT_PAIRS via repeatable
`--sensor-pair` and bounded UTF-8 JSON `--sensor-pairs-file`, fail-closed
precedence/mutual exclusion, and end-to-end `main(argv)` invocation.
"""

from __future__ import annotations

from decimal import Decimal
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
from typing import Any, Dict

import pytest

from src.correlation import (
    CorrelationPolicy,
    SensorPairingPolicy,
    SensorPolicyMode,
)
from src.services.correlation_service import (
    MAX_DECIMAL_ARG_LENGTH,
    MAX_SENSOR_PAIRS_FILE_BYTES,
    CorrelationRunSummary,
    _build_arg_parser,
    build_correlation_policy_from_args,
    load_sensor_pairs_file,
    main as cli_main,
    parse_non_negative_decimal_arg,
    parse_sensor_pair_arg,
    parse_sensor_pair_args,
)


def _parse_policy(argv: list[str]) -> CorrelationPolicy:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    return build_correlation_policy_from_args(args)


def _dummy_summary(policy: CorrelationPolicy, *, dry_run: bool = False) -> CorrelationRunSummary:
    return CorrelationRunSummary(
        dry_run=dry_run,
        policy_fingerprint=policy.policy_fingerprint,
        evidence_version=policy.evidence_version,
        alerts_evaluated=3,
        strong=2,
        ambiguous=0,
        insufficient=1,
        rejected=0,
        correlations_created=0 if dry_run else 2,
        correlations_unchanged=0,
        correlations_updated=0,
        stale_correlations_removed=0,
        candidate_cap_exceeded=0,
        retrieval_errors=0,
        incomplete_evaluations=0,
        batches_committed=0 if dry_run else 1,
        has_more=False,
        next_cursor=None,
    )


# ---------------------------------------------------------------------------
# 1. Backward-Compatible Defaults & Exact Decimal Parsing
# ---------------------------------------------------------------------------

def test_default_cli_args_produce_exact_default_correlation_policy_and_fingerprint():
    default_policy = CorrelationPolicy()
    cli_policy = _parse_policy([])

    assert cli_policy == default_policy
    assert cli_policy.policy_fingerprint == default_policy.policy_fingerprint
    assert cli_policy.pre_start_tolerance_sec == Decimal("0")
    assert cli_policy.post_end_tolerance_sec == Decimal("0")
    assert cli_policy.point_observation_post_tolerance_sec == Decimal("0")
    assert cli_policy.allow_tolerance_match is False
    assert cli_policy.allow_missing_zeek_end is False
    assert cli_policy.sensor_policy == SensorPairingPolicy.any_in_domain()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, Decimal("0")),
        ("0", Decimal("0")),
        ("0.0", Decimal("0.0")),
        ("0.5", Decimal("0.5")),
        ("1.2500", Decimal("1.2500")),
        ("0.000000001", Decimal("0.000000001")),
        ("0.123456789012345", Decimal("0.123456789012345")),
        ("3600.000000000000000001", Decimal("3600.000000000000000001")),
        ("9" * MAX_DECIMAL_ARG_LENGTH, Decimal("9" * MAX_DECIMAL_ARG_LENGTH)),
    ],
)
def test_parse_non_negative_decimal_arg_exact_precision(raw, expected):
    parsed = parse_non_negative_decimal_arg(raw, flag_name="--pre-start-tolerance-sec")
    assert isinstance(parsed, Decimal)
    assert parsed == expected
    if raw is not None:
        # Verify exact Decimal digits preserved without float rounding artifacts
        assert str(parsed) == str(Decimal(raw))


def test_equivalent_canonical_decimals_produce_identical_policy_fingerprint():
    p_a = _parse_policy([
        "--pre-start-tolerance-sec", "0.000",
        "--post-end-tolerance-sec", "1.25",
        "--point-observation-post-tolerance-sec", "002.5000",
    ])
    p_b = _parse_policy([
        "--pre-start-tolerance-sec", "0",
        "--post-end-tolerance-sec", "1.2500",
        "--point-observation-post-tolerance-sec", "2.5",
    ])
    assert p_a.policy_fingerprint == p_b.policy_fingerprint

    # Sub-nanosecond precision difference MUST remain distinct (never lost to float)
    p_hi_1 = _parse_policy(["--post-end-tolerance-sec", "0.123456789012345678901"])
    p_hi_2 = _parse_policy(["--post-end-tolerance-sec", "0.123456789012345678902"])
    assert p_hi_1.post_end_tolerance_sec != p_hi_2.post_end_tolerance_sec
    assert p_hi_1.policy_fingerprint != p_hi_2.policy_fingerprint


@pytest.mark.parametrize(
    "bad_value",
    [
        "",
        "   ",
        " 1.0",
        "1.0 ",
        " 1.0 ",
        "-1",
        "-0",
        "-0.001",
        "+1",
        "+0",
        "1e-3",
        "1E3",
        "NaN",
        "nan",
        "Infinity",
        "-Infinity",
        "inf",
        "1_000",
        "1.0_5",
        ".5",
        "5.",
        "1.2.3",
        "abc",
        "1.0\n",
        "\t1.0",
        "1\x000",
        "1\x7f0",
        "1\x850",
        "١.٥",  # Arabic-Indic non-ASCII digits
        "１.５",  # Fullwidth non-ASCII digits
        "1" * (MAX_DECIMAL_ARG_LENGTH + 1),
    ],
)
def test_parse_non_negative_decimal_arg_rejects_malformed_inputs(bad_value):
    with pytest.raises(ValueError):
        parse_non_negative_decimal_arg(bad_value, flag_name="--post-end-tolerance-sec")


# ---------------------------------------------------------------------------
# 2. Explicit Opt-In Flags & Fingerprint Sensitivity
# ---------------------------------------------------------------------------

def test_nonzero_tolerances_never_auto_enable_tolerance_or_missing_end_promotion():
    policy = _parse_policy([
        "--pre-start-tolerance-sec", "0.5",
        "--post-end-tolerance-sec", "1.5",
        "--point-observation-post-tolerance-sec", "2.0",
    ])
    assert policy.pre_start_tolerance_sec == Decimal("0.5")
    assert policy.post_end_tolerance_sec == Decimal("1.5")
    assert policy.point_observation_post_tolerance_sec == Decimal("2.0")
    assert policy.allow_tolerance_match is False
    assert policy.allow_missing_zeek_end is False


def test_allow_tolerance_match_and_allow_missing_zeek_end_affect_fingerprint():
    base = _parse_policy(["--post-end-tolerance-sec", "1.5"])
    with_tol = _parse_policy(["--post-end-tolerance-sec", "1.5", "--allow-tolerance-match"])
    with_no_end = _parse_policy(["--post-end-tolerance-sec", "1.5", "--allow-missing-zeek-end"])
    with_both = _parse_policy([
        "--post-end-tolerance-sec", "1.5",
        "--allow-tolerance-match",
        "--allow-missing-zeek-end",
    ])

    assert base.allow_tolerance_match is False
    assert base.allow_missing_zeek_end is False
    assert with_tol.allow_tolerance_match is True
    assert with_tol.allow_missing_zeek_end is False
    assert with_no_end.allow_tolerance_match is False
    assert with_no_end.allow_missing_zeek_end is True
    assert with_both.allow_tolerance_match is True
    assert with_both.allow_missing_zeek_end is True

    fps = {
        base.policy_fingerprint,
        with_tol.policy_fingerprint,
        with_no_end.policy_fingerprint,
        with_both.policy_fingerprint,
    }
    assert len(fps) == 4


# ---------------------------------------------------------------------------
# 3. Sensor Pairing Policy: Repeatable --sensor-pair & Invariance
# ---------------------------------------------------------------------------

def test_explicit_pairs_cli_flags_merge_deduplicate_and_are_order_case_invariant():
    p1 = _parse_policy([
        "--sensor-policy-mode", "EXPLICIT_PAIRS",
        "--sensor-pair", "Suricata-Edge=Zeek-Core",
        "--sensor-pair", "suricata-edge=zeek-dmz",
        "--sensor-pair", "SURICATA-EDGE=ZEEK-CORE",  # duplicate after normalization
        "--sensor-pair", "suricata-branch=zeek-branch",
    ])
    p2 = _parse_policy([
        "--sensor-policy-mode", "EXPLICIT_PAIRS",
        "--sensor-pair", " suricata-branch = zeek-branch ",
        "--sensor-pair", "suricata-edge=zeek-dmz",
        "--sensor-pair", "suricata-edge=zeek-core",
    ])

    assert p1.sensor_policy.mode == SensorPolicyMode.EXPLICIT_PAIRS
    assert p1.sensor_policy.explicit_pairs == (
        ("suricata-branch", ("zeek-branch",)),
        ("suricata-edge", ("zeek-core", "zeek-dmz")),
    )
    assert p1.sensor_policy.pair_clock_offsets == ()
    assert p1 == p2
    assert p1.policy_fingerprint == p2.policy_fingerprint


@pytest.mark.parametrize(
    "bad_pair",
    [
        "",
        "suricata-only",
        "=zeek-1",
        "suricata-1=",
        "   =zeek-1",
        "suricata-1=   ",
        "s1=z1=z2",
        "s1\n=z1",
        "s1=z1\x00",
        "s1=\tz1",
        "s1=z1\x7f",
        "s1=z1\x9f",
    ],
)
def test_parse_sensor_pair_arg_rejects_malformed_pairs(bad_pair):
    with pytest.raises(ValueError):
        parse_sensor_pair_arg(bad_pair)


def test_parse_sensor_pair_args_rejects_empty_or_str():
    with pytest.raises(ValueError):
        parse_sensor_pair_args([])
    with pytest.raises(ValueError):
        parse_sensor_pair_args("s1=z1")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 4. Sensor Pairing Policy: --sensor-pairs-file Validation
# ---------------------------------------------------------------------------

def test_sensor_pairs_file_valid_and_matches_cli_flag_fingerprint(tmp_path: Path):
    pairs_file = tmp_path / "pairs.json"
    pairs_file.write_text(
        json.dumps(
            {
                "Suricata-Edge": ["Zeek-DMZ", "zeek-core", "ZEEK-DMZ"],
                "suricata-branch": ["zeek-branch"],
            }
        ),
        encoding="utf-8",
    )

    p_file = _parse_policy([
        "--sensor-policy-mode", "EXPLICIT_PAIRS",
        "--sensor-pairs-file", str(pairs_file),
    ])
    p_cli = _parse_policy([
        "--sensor-policy-mode", "EXPLICIT_PAIRS",
        "--sensor-pair", "suricata-edge=zeek-core",
        "--sensor-pair", "suricata-edge=zeek-dmz",
        "--sensor-pair", "suricata-branch=zeek-branch",
    ])

    assert p_file == p_cli
    assert p_file.policy_fingerprint == p_cli.policy_fingerprint
    assert p_file.sensor_policy.pair_clock_offsets == ()


@pytest.mark.parametrize(
    "raw_json",
    [
        "{}",
        "[]",
        "null",
        '"suricata-1"',
        "123",
        '{"suricata-1": "zeek-1"}',  # string instead of list
        '{"suricata-1": []}',  # empty list
        '{"suricata-1": [true]}',
        '{"suricata-1": [123]}',
        '{"suricata-1": [null]}',
        '{"suricata-1": [["zeek-1"]]}',
        '{"suricata-1": [{"zeek": "zeek-1"}]}',
        '{"suricata-1": [""]}',
        '{"suricata-1": ["   "]}',
        '{"": ["zeek-1"]}',
        '{"   ": ["zeek-1"]}',
        '{"SensorA": ["z1"], "sensora": ["z2"]}',  # duplicate normalized key
        '{"sensor-a": ["z1"], "sensor-a": ["z2"]}',  # duplicate raw key
        '{" sensor-a ": ["z1"], "sensor-a": ["z2"]}',  # duplicate trimmed key
        '{"suricata-1": ["zeek-1"], "pair_clock_offsets": {"s1|z1": "0.5"}}',  # clock offsets rejected
        '{"suricata\\u0000-1": ["zeek-1"]}',  # C0 control char in key
        '{"suricata-1": ["zeek\\n1"]}',  # C0 control char in value
        '{"suricata-1": ["zeek\\u007f1"]}',  # DEL control char in value
        '{"suricata-1": ["zeek\\u00851"]}',  # C1 control char in value
        "{not valid json",
        '{"suricata-1": [NaN]}',
    ],
)
def test_sensor_pairs_file_rejects_invalid_json_and_schema(tmp_path: Path, raw_json: str):
    bad_file = tmp_path / "bad_pairs.json"
    bad_file.write_text(raw_json, encoding="utf-8")
    with pytest.raises(ValueError):
        load_sensor_pairs_file(str(bad_file))


def test_sensor_pairs_file_rejects_missing_directory_non_utf8_and_oversized(tmp_path: Path):
    # Missing file
    missing = tmp_path / "does_not_exist.json"
    with pytest.raises(FileNotFoundError):
        load_sensor_pairs_file(str(missing))

    # Directory path
    with pytest.raises(ValueError, match="directory"):
        load_sensor_pairs_file(str(tmp_path))

    # Empty / control-char path
    with pytest.raises(ValueError):
        load_sensor_pairs_file("")
    with pytest.raises(ValueError):
        load_sensor_pairs_file("   ")
    with pytest.raises(ValueError):
        load_sensor_pairs_file("pairs\x00.json")

    # Non-UTF-8 bytes
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b'\xff\xfe{"s1": ["z1"]}')
    with pytest.raises(ValueError, match="UTF-8"):
        load_sensor_pairs_file(str(bad_utf8))

    # Oversized (> 1 MiB)
    huge = tmp_path / "huge.json"
    huge.write_bytes(b'{"s1": ["' + (b"a" * (MAX_SENSOR_PAIRS_FILE_BYTES + 10)) + b'"]}')
    with pytest.raises(ValueError, match="1 MiB"):
        load_sensor_pairs_file(str(huge))


@pytest.mark.parametrize("fake_mode", [stat.S_IFIFO | 0o600, stat.S_IFCHR | 0o600])
def test_sensor_pairs_file_rejects_non_regular_files_via_fstat(
    tmp_path: Path, monkeypatch, fake_mode: int
):
    dummy = tmp_path / "pairs.json"
    dummy.write_text('{"s1": ["z1"]}', encoding="utf-8")

    closed_fds: list[int] = []
    real_close = os.close

    def _tracking_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    monkeypatch.setattr(
        "src.services.correlation_service.os.fstat",
        lambda fd: SimpleNamespace(st_mode=fake_mode, st_size=14),
    )
    monkeypatch.setattr("src.services.correlation_service.os.close", _tracking_close)

    with pytest.raises(ValueError, match="regular file"):
        load_sensor_pairs_file(str(dummy))

    # Opened file descriptor must be closed cleanly on rejection (no fd leak)
    assert len(closed_fds) == 1


def test_sensor_pairs_file_rejects_devnull_and_posix_fifo(tmp_path: Path):
    # OS null device (/dev/null on POSIX, NUL on Windows) is a character device, never a regular file
    with pytest.raises(ValueError, match="regular file"):
        load_sensor_pairs_file(os.devnull)

    # On POSIX, a real FIFO with no writer must fail immediately via O_NONBLOCK without hanging
    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "pairs.fifo"
        os.mkfifo(fifo_path)
        with pytest.raises(ValueError, match="regular file"):
            load_sensor_pairs_file(str(fifo_path))


@pytest.mark.parametrize(
    "deep_json",
    [
        "[" * 5000 + "]" * 5000,
        '{"a":' * 5000 + "1" + "}" * 5000,
    ],
)
def test_sensor_pairs_file_rejects_deeply_nested_json_without_unhandled_recursion_error(
    tmp_path: Path, monkeypatch, capsys, deep_json: str
):
    nested_file = tmp_path / "deep.json"
    nested_file.write_text(deep_json, encoding="utf-8")

    # Python 3.10-3.11 hits RecursionError inside json.loads(); Python 3.14's deeper C parser
    # may finish parsing and reject at schema validation. Both must fail closed with ValueError.
    with pytest.raises(ValueError, match="Invalid --sensor-pairs-file"):
        load_sensor_pairs_file(str(nested_file))

    exception_logged = False

    def _fail_if_exception_logged(*args, **kwargs):
        nonlocal exception_logged
        exception_logged = True

    monkeypatch.setattr("src.services.correlation_service.logger.exception", _fail_if_exception_logged)
    monkeypatch.setattr(
        "src.services.correlation_service.run_alert_flow_correlation",
        lambda **kwargs: (_ for _ in ()).throw(AssertionError("Runner must not be invoked")),
    )

    rc = cli_main([
        "--sensor-policy-mode", "EXPLICIT_PAIRS",
        "--sensor-pairs-file", str(nested_file),
    ])
    assert rc == 1
    assert exception_logged is False
    captured_io = capsys.readouterr()
    assert captured_io.out == ""
    assert "ERROR:" in captured_io.err


def test_sensor_pairs_file_converts_json_recursion_error_to_value_error(
    tmp_path: Path, monkeypatch, capsys
):
    dummy_file = tmp_path / "nested.json"
    dummy_file.write_text('{"s1": ["z1"]}', encoding="utf-8")

    def _raise_recursion(*args, **kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr("src.services.correlation_service.json.loads", _raise_recursion)

    with pytest.raises(ValueError, match="malformed or excessively nested JSON"):
        load_sensor_pairs_file(str(dummy_file))

    exception_logged = False

    def _track_exception(*args, **kwargs):
        nonlocal exception_logged
        exception_logged = True

    monkeypatch.setattr("src.services.correlation_service.logger.exception", _track_exception)
    rc = cli_main([
        "--sensor-policy-mode", "EXPLICIT_PAIRS",
        "--sensor-pairs-file", str(dummy_file),
    ])
    assert rc == 1
    assert exception_logged is False
    assert "ERROR:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad_field",
    [
        "allow_tolerance_match",
        "allow_missing_zeek_end",
        "require_community_id",
        "disallow_default_domain",
    ],
)
def test_build_correlation_policy_from_args_enforces_strict_bools(bad_field: str):
    parser = _build_arg_parser()
    args = parser.parse_args([])
    setattr(args, bad_field, "yes")
    with pytest.raises(ValueError, match="bool"):
        build_correlation_policy_from_args(args)


# ---------------------------------------------------------------------------
# 5. Fail-Closed Precedence & Mutual Exclusion Rules
# ---------------------------------------------------------------------------

def test_fail_closed_sensor_pairing_precedence_and_mutual_exclusion(tmp_path: Path):
    pairs_file = tmp_path / "pairs.json"
    pairs_file.write_text('{"s1": ["z1"]}', encoding="utf-8")

    # --sensor-pair without EXPLICIT_PAIRS (default ANY_IN_DOMAIN) -> ValueError
    with pytest.raises(ValueError, match="EXPLICIT_PAIRS"):
        _parse_policy(["--sensor-pair", "s1=z1"])

    # --sensor-pair with SAME_SENSOR_ID -> ValueError
    with pytest.raises(ValueError, match="EXPLICIT_PAIRS"):
        _parse_policy(["--sensor-policy-mode", "SAME_SENSOR_ID", "--sensor-pair", "s1=z1"])

    # --sensor-pairs-file without EXPLICIT_PAIRS (default ANY_IN_DOMAIN) -> ValueError
    with pytest.raises(ValueError, match="EXPLICIT_PAIRS"):
        _parse_policy(["--sensor-pairs-file", str(pairs_file)])

    # --sensor-pairs-file with SAME_SENSOR_ID -> ValueError
    with pytest.raises(ValueError, match="EXPLICIT_PAIRS"):
        _parse_policy([
            "--sensor-policy-mode", "SAME_SENSOR_ID",
            "--sensor-pairs-file", str(pairs_file),
        ])

    # EXPLICIT_PAIRS with neither --sensor-pair nor --sensor-pairs-file -> ValueError
    with pytest.raises(ValueError, match="requires either"):
        _parse_policy(["--sensor-policy-mode", "EXPLICIT_PAIRS"])

    # Combining both --sensor-pair and --sensor-pairs-file -> ValueError
    with pytest.raises(ValueError, match="mutually exclusive"):
        _parse_policy([
            "--sensor-policy-mode", "EXPLICIT_PAIRS",
            "--sensor-pair", "s1=z1",
            "--sensor-pairs-file", str(pairs_file),
        ])

    # SAME_SENSOR_ID without explicit pairs still works cleanly
    same_pol = _parse_policy(["--sensor-policy-mode", "SAME_SENSOR_ID"])
    assert same_pol.sensor_policy == SensorPairingPolicy.same_sensor_id()


# ---------------------------------------------------------------------------
# 6. End-to-End main(argv) Verification (Mocked Runner, Never Touches Neo4j on Error)
# ---------------------------------------------------------------------------

def test_main_passes_exact_policy_and_prints_json_summary(monkeypatch, capsys, tmp_path: Path):
    captured: Dict[str, Any] = {}

    def _fake_runner(**kwargs):
        captured.update(kwargs)
        return _dummy_summary(kwargs["policy"], dry_run=kwargs["dry_run"])

    monkeypatch.setattr("src.services.correlation_service.run_alert_flow_correlation", _fake_runner)

    pairs_file = tmp_path / "sensor_pairs.json"
    pairs_file.write_text('{"suricata-edge": ["zeek-core", "zeek-dmz"]}', encoding="utf-8")

    rc = cli_main([
        "--routing-domain-id", "corp",
        "--pre-start-tolerance-sec", "0.25",
        "--post-end-tolerance-sec", "1.500000001",
        "--point-observation-post-tolerance-sec", "2.5",
        "--allow-tolerance-match",
        "--allow-missing-zeek-end",
        "--sensor-policy-mode", "EXPLICIT_PAIRS",
        "--sensor-pairs-file", str(pairs_file),
        "--require-community-id",
        "--disallow-default-domain",
        "--candidate-cap", "50",
        "--dry-run",
    ])
    assert rc == 0

    policy = captured["policy"]
    assert isinstance(policy, CorrelationPolicy)
    assert policy.pre_start_tolerance_sec == Decimal("0.25")
    assert policy.post_end_tolerance_sec == Decimal("1.500000001")
    assert policy.point_observation_post_tolerance_sec == Decimal("2.5")
    assert policy.allow_tolerance_match is True
    assert policy.allow_missing_zeek_end is True
    assert policy.require_community_id is True
    assert policy.allow_default_domain is False
    assert policy.candidate_cap == 50
    assert policy.sensor_policy == SensorPairingPolicy.from_explicit_pairs(
        {"suricata-edge": ["zeek-core", "zeek-dmz"]}
    )
    assert captured["dry_run"] is True
    assert captured["routing_domain_id"] == "corp"

    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True
    assert out["policy_fingerprint"] == policy.policy_fingerprint
    assert out["alerts_evaluated"] == 3
    assert out["alerts_excluded"] == 0
    assert out["excluded_event_ids"] == []
    assert out["correlations_created"] == 0


def test_main_forwards_explicit_event_ids_with_selection_filters_and_reports_exclusions(
    monkeypatch, capsys
):
    captured: Dict[str, Any] = {}

    def _fake_runner(**kwargs):
        captured.update(kwargs)
        base = _dummy_summary(kwargs["policy"], dry_run=kwargs["dry_run"])
        return CorrelationRunSummary(
            dry_run=base.dry_run,
            policy_fingerprint=base.policy_fingerprint,
            evidence_version=base.evidence_version,
            alerts_evaluated=1,
            strong=1,
            ambiguous=0,
            insufficient=0,
            rejected=0,
            correlations_created=0,
            correlations_unchanged=0,
            correlations_updated=0,
            stale_correlations_removed=0,
            candidate_cap_exceeded=0,
            retrieval_errors=0,
            incomplete_evaluations=0,
            batches_committed=0,
            has_more=False,
            next_cursor=None,
            alerts_excluded=2,
            excluded_event_ids=("ae-branch", "ae-linked"),
        )

    monkeypatch.setattr("src.services.correlation_service.run_alert_flow_correlation", _fake_runner)

    rc = cli_main([
        "--event-id", "ae-corp",
        "--event-id", "ae-branch",
        "--event-id", "ae-linked",
        "--routing-domain-id", "corp",
        "--sensor-id", "suricata-01",
        "--only-uncorrelated",
        "--dry-run",
    ])
    assert rc == 0
    assert captured["event_ids"] == ["ae-corp", "ae-branch", "ae-linked"]
    assert captured["routing_domain_id"] == "corp"
    assert captured["sensor_id"] == "suricata-01"
    assert captured["only_uncorrelated"] is True
    assert captured["dry_run"] is True

    out = json.loads(capsys.readouterr().out)
    assert out["alerts_evaluated"] == 1
    assert out["alerts_excluded"] == 2
    assert out["excluded_event_ids"] == ["ae-branch", "ae-linked"]


@pytest.mark.parametrize(
    "bad_argv",
    [
        ["--pre-start-tolerance-sec", "-1"],
        ["--pre-start-tolerance-sec=-1.5"],
        ["--post-end-tolerance-sec", "1e-3"],
        ["--point-observation-post-tolerance-sec", "NaN"],
        ["--sensor-policy-mode", "EXPLICIT_PAIRS"],
        ["--sensor-pair", "s1=z1"],
        ["--sensor-policy-mode", "EXPLICIT_PAIRS", "--sensor-pair", "bad-no-equals"],
        ["--sensor-policy-mode", "EXPLICIT_PAIRS", "--sensor-pairs-file", "/nonexistent/path/pairs.json"],
    ],
)
def test_main_returns_exit_code_1_on_invalid_policy_without_touching_neo4j(
    monkeypatch, capsys, bad_argv: list[str]
):
    runner_called = False

    def _must_not_run(**kwargs):
        nonlocal runner_called
        runner_called = True
        raise AssertionError("run_alert_flow_correlation must never be called on invalid CLI policy args")

    monkeypatch.setattr("src.services.correlation_service.run_alert_flow_correlation", _must_not_run)

    rc = cli_main(bad_argv)
    assert rc == 1
    assert runner_called is False
    captured_io = capsys.readouterr()
    assert captured_io.out == ""
    assert captured_io.err.startswith("ERROR:")
