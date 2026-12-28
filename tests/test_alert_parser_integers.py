"""
Exact integer handling for the six V1 alert integer fields.

All inputs are small synthetic JSON documents. Numbers are written as literal JSON
text so that no value is rounded before the parser sees it.
"""

import pytest

from src.graph.repository import compute_alert_fact_key
from src.ingestion.alert_parser import (
    parse_alert_file,
    _validate_non_negative_int,
    _validate_port,
    _validate_positive_int,
)
from src.ingestion.models import AlertRecord

FIELDS = ("sid", "gid", "rev", "priority", "src_port", "dst_port")
PORT_FIELDS = ("src_port", "dst_port")
INT64_MAX = 9223372036854775807


def _parse(tmp_path, *objects):
    """Parse alert objects given as the JSON text of their extra members."""
    body = ",".join(
        '{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"%s}' % (f", {o}" if o else "")
        for o in objects
    )
    path = tmp_path / "alerts.json"
    path.write_text(f"[{body}]", encoding="utf-8")
    return parse_alert_file(str(path))


def _assert_rejected(tmp_path, field, literal):
    alerts, summary = _parse(tmp_path, f'"{field}": {literal}')
    assert len(alerts) == 1
    assert summary.skipped_records == 0
    assert getattr(alerts[0], field) is None
    assert summary.warning_counts == {f"invalid_{field}": 1}


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize(
    "literal",
    [
        "true",
        "false",
        "80.5",
        "0.5",
        "80.0000000000000000001",
        "65535.0000000000000000001",
        "1e-1000000000",
        "1e400",
        "-1e400",
        "1e1000000000",
        "1e999999999999999999999",
        "Infinity",
        "-Infinity",
        "NaN",
        "9223372036854775808",
        "9223372036854775808.0",
        '"9223372036854775808"',
        "1" * 5000,
        "-" + "1" * 5000,
        '"' + "1" * 5000 + '"',
        "1" * 5000 + ".0",
    ],
    ids=lambda v: v if len(v) < 40 else f"long-{len(v)}",
)
def test_inexact_or_oversized_value_is_rejected(tmp_path, field, literal):
    _assert_rejected(tmp_path, field, literal)


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize(
    "literal, expected",
    [
        ("80", 80),
        ("80.0", 80),
        ("8e1", 80),
        ("8000e-2", 80),
        ('"80"', 80),
        # Forms int() accepts today and that stay accepted
        ('" 80 "', 80),
        ('"\\t80\\n"', 80),
        ('"+80"', 80),
        ('"8_0"', 80),
        ('"0080"', 80),
        ('"\\u0668\\u0660"', 80),
    ],
)
def test_exact_integer_forms_stay_accepted(tmp_path, field, literal, expected):
    alerts, summary = _parse(tmp_path, f'"{field}": {literal}')
    value = getattr(alerts[0], field)
    assert value == expected
    assert type(value) is int
    assert summary.warning_counts == {}


@pytest.mark.parametrize("field", ("sid", "gid", "rev", "priority"))
@pytest.mark.parametrize(
    "literal, expected",
    [
        (str(INT64_MAX), INT64_MAX),
        (f"{INT64_MAX}.0", INT64_MAX),
        (f'"{INT64_MAX}"', INT64_MAX),
        ("9007199254740993.0", 9007199254740993),
        ("9.007199254740993e15", 9007199254740993),
    ],
)
def test_large_values_are_kept_exactly(tmp_path, field, literal, expected):
    alerts, summary = _parse(tmp_path, f'"{field}": {literal}')
    assert getattr(alerts[0], field) == expected
    assert summary.warning_counts == {}


@pytest.mark.parametrize("field", PORT_FIELDS)
def test_port_limits(tmp_path, field):
    alerts, _ = _parse(tmp_path, f'"{field}": 1.0', f'"{field}": 65535.0')
    assert [getattr(a, field) for a in alerts] == [1, 65535]
    for literal in ("0", "0.0", "65536", "65536.0", "-1", "-80.0"):
        _assert_rejected(tmp_path, field, literal)


@pytest.mark.parametrize("field", ("sid", "gid", "rev"))
def test_zero_and_sign_limits(tmp_path, field):
    for literal in ("0", "0.0", "-0.0", "0e1000000000"):
        alerts, summary = _parse(tmp_path, f'"{field}": {literal}')
        assert getattr(alerts[0], field) == 0
        assert summary.warning_counts == {}
    _assert_rejected(tmp_path, field, "-1.0")
    _assert_rejected(tmp_path, "priority", "0.0")


@pytest.mark.parametrize("validate", (_validate_port, _validate_positive_int, _validate_non_negative_int))
@pytest.mark.parametrize("value", (True, False, 80.5, float("inf"), float("-inf"), float("nan")))
def test_helpers_reject_non_integers(validate, value):
    assert validate(value) is None


def test_other_fields_keep_their_text_and_type(tmp_path):
    alerts, summary = _parse(
        tmp_path,
        '"message": 80.0000000000000000001, "protocol": 1e400',
        '"message": [1.50, {"a": 1e2}], "protocol": NaN',
        '"message": 9223372036854775808, "sid": 80.50',
    )
    assert (alerts[0].message, alerts[0].protocol) == ("80.0", "INF")
    assert (alerts[1].message, alerts[1].protocol) == ("[1.5, {'a': 100.0}]", "NAN")
    assert alerts[2].message == "9223372036854775808"
    assert summary.sample_errors == ("invalid_sid: Alert at index 2 has invalid sid '80.5'",)


def test_float_ip_and_top_level_messages_are_unchanged(tmp_path):
    path = tmp_path / "alerts.json"
    path.write_text('[{"src_ip": 1.50, "dst_ip": "10.0.0.2"}]', encoding="utf-8")
    _, summary = parse_alert_file(str(path))
    assert summary.sample_errors == ("invalid_src_ip: Alert at index 0 has invalid src_ip '1.5'",)

    for text, name in (("1.5", "float"), ("1" * 5000, "int")):
        path.write_text(text, encoding="utf-8")
        with pytest.raises(ValueError, match=f"got {name}$"):
            parse_alert_file(str(path))


def test_fact_key_unchanged_for_previously_valid_alerts(tmp_path):
    expected = compute_alert_fact_key(
        AlertRecord(
            src_ip="10.0.0.1", dst_ip="10.0.0.2", sid=9001, gid=1, rev=3,
            priority=2, protocol="TCP", src_port=54321, dst_port=80, message="m",
        )
    )
    alerts, _ = _parse(
        tmp_path,
        '"sid": 9001, "gid": 1, "rev": 3, "priority": 2, "protocol": "tcp",'
        ' "src_port": 54321, "dst_port": 80, "message": "m"',
        '"sid": "9001", "gid": 1.0, "rev": "+3", "priority": 2e0, "protocol": "TCP",'
        ' "src_port": " 54321", "dst_port": 80.0, "message": "m"',
    )
    assert [compute_alert_fact_key(a) for a in alerts] == [expected, expected]
    # Pinned from the parser before this change
    assert expected == "b9522faa7a6fb2893de36310814683c4e9893cee783a467cca322ba681727caf"


def test_mixed_file_keeps_every_record(tmp_path):
    alerts, summary = _parse(
        tmp_path,
        '"sid": 1, "dst_port": 80',
        '"sid": true, "gid": 2.5, "rev": 1e1000000000, "priority": ' + "9" * 5000
        + ', "src_port": Infinity, "dst_port": 443.0',
        "",
    )
    assert summary.valid_records == 3
    assert summary.skipped_records == 0
    assert [(a.sid, a.dst_port) for a in alerts] == [(1, 80), (None, 443), (None, None)]
    assert summary.warning_counts == {
        "invalid_sid": 1,
        "invalid_gid": 1,
        "invalid_rev": 1,
        "invalid_priority": 1,
        "invalid_src_port": 1,
    }
