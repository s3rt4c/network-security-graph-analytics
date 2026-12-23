"""
Unit tests for Phase 7A Pydantic v2 contracts, immutability, canonical JSON encoding,
epoch-ns string precision, and digest separation (`ADR-005A`, `R-03`, `R-06`, `N-03`, `N-09`).
"""

from __future__ import annotations

import json
import pytest
from pydantic import ValidationError

from src.correlation import CorrelationPolicy
from src.investigation.errors import InvestigationErrorCode, InvestigationInputError
from src.investigation.models import (
    AlertEventRecord,
    AlertRecordRef,
    CorrelationEdgeRef,
    DeterministicDossier,
    DossierToolCallSummary,
    FieldClaim,
    FlowRecordRef,
    InvestigationCaveat,
    IpRecordRef,
    ToolEnvelope,
    VerificationIssue,
    VerificationIssueCode,
    VerificationReport,
    VerificationStatusLabel,
    canonical_json_bytes,
    canonical_sha256,
    normalize_verification_status,
)
from src.investigation.session import InvestigationSessionContext


def test_canonical_json_preserves_bool_int_float_types_and_utf8() -> None:
    assert canonical_json_bytes(True) == b"true"
    assert canonical_json_bytes(1) == b"1"
    assert canonical_json_bytes(1.0) == b"1.0"
    assert canonical_json_bytes(True) != canonical_json_bytes(1)
    assert canonical_json_bytes(1) != canonical_json_bytes(1.0)
    # ensure_ascii=False UTF-8 consistency (N-09)
    assert canonical_json_bytes({"sig": "alert-\u00e9"}) == '{"sig":"alert-\u00e9"}'.encode("utf-8")


def test_field_claim_model_validate_and_model_validate_json_and_nested_freeze() -> None:
    caller_dict = {"nested": [{"flag": True, "count": 1, "ratio": 1.0}]}
    claim = FieldClaim.model_validate(
        {
            "source_call_id": "call-001",
            "record_ref": {"kind": "alert", "event_id": "evt-1"},
            "field_path": "nested[0].flag",
            "canonical_value": caller_dict,
        }
    )

    # Caller mutation after construction must NOT affect frozen claim (R-06).
    caller_dict["nested"][0]["flag"] = False
    assert claim.canonical_value["nested"][0]["flag"] is True

    # Frozen Pydantic attribute assignment raises ValidationError (N-09).
    with pytest.raises(ValidationError):
        claim.field_path = "other"  # type: ignore[misc]

    # Nested frozen mapping mutation raises TypeError (R-06, N-09).
    with pytest.raises(TypeError):
        claim.canonical_value["nested"] = ()  # type: ignore[index]
    with pytest.raises(TypeError):
        claim.canonical_value["nested"][0]["flag"] = False  # type: ignore[index]

    # Round-trip via model_dump_json() -> model_validate_json() preserves exact types & immutability.
    dumped = claim.model_dump_json()
    reloaded = FieldClaim.model_validate_json(dumped)
    assert reloaded == claim
    assert type(reloaded.canonical_value["nested"][0]["flag"]) is bool
    assert type(reloaded.canonical_value["nested"][0]["count"]) is int
    assert type(reloaded.canonical_value["nested"][0]["ratio"]) is float
    with pytest.raises(TypeError):
        reloaded.canonical_value["extra"] = 1  # type: ignore[index]


def test_field_path_rejects_trailing_newline_and_invalid_grammar() -> None:
    # N-09: fullmatch must reject trailing newline that re.match would accept.
    for bad_path in (
        "severity\n",
        "severity\r\n",
        "Severity",
        "a..b",
        "items[-1]",
        "items[*]",
        ".leading",
        "",
    ):
        with pytest.raises(ValidationError):
            FieldClaim(
                source_call_id="call-001",
                record_ref=AlertRecordRef(event_id="evt-1"),
                field_path=bad_path,
                canonical_value=1,
            )


def test_epoch_ns_preserved_as_exact_base10_string_above_ieee754_safe_int() -> None:
    # 1795300100123456789 > 2**53 (9007199254740992)
    exact_ns_str = "1795300100123456789"
    alert = AlertEventRecord(
        event_id="evt-1",
        routing_domain_id="corp",
        source_type="suricata",
        sensor_id="suri-1",
        timestamp_epoch_ns=exact_ns_str,
    )
    raw_json = alert.model_dump_json()
    parsed = json.loads(raw_json)
    assert parsed["timestamp_epoch_ns"] == exact_ns_str
    assert isinstance(parsed["timestamp_epoch_ns"], str)
    reloaded = AlertEventRecord.model_validate_json(raw_json)
    assert reloaded.timestamp_epoch_ns == exact_ns_str

    # Reject non-string / malformed epoch_ns
    with pytest.raises(ValidationError):
        AlertEventRecord(
            event_id="evt-1",
            routing_domain_id="corp",
            source_type="suricata",
            sensor_id="suri-1",
            timestamp_epoch_ns="1795300100.123",
        )


def test_dossier_has_zero_self_reported_verification_fields_and_stable_digest() -> None:
    # Self-reported verification fields must be forbidden (extra="forbid").
    base_kwargs = {
        "routing_domain_id": "corp",
        "seed_event_id": "evt-1",
        "pinned_policy_fingerprint": "f" * 64,
        "window_half_width_sec": 300,
        "max_flow_details": 10,
        "is_complete": True,
        "caveats": (InvestigationCaveat.NON_SNAPSHOT_MULTI_TRANSACTION,),
        "tool_calls": (
            DossierToolCallSummary(
                call_id="call-001",
                tool_name="get_alert_centered_graph",
                status="NOT_FOUND",
                error_code=InvestigationErrorCode.NOT_FOUND,
                is_complete=True,
                empty_result=True,
                canonical_payload_sha256="a" * 64,
                caveats=(InvestigationCaveat.EMPTY_RESULT,),
                observed_at_utc="2026-12-22T20:00:00Z",
            ),
        ),
        "claims": (),
    }
    for forbidden_field in ("verifier_passed", "verification_issues", "ledger_digest_sha256"):
        with pytest.raises(ValidationError):
            DeterministicDossier(**base_kwargs, **{forbidden_field: True})  # type: ignore[arg-type]

    d1 = DeterministicDossier(**base_kwargs)
    d2_kwargs = dict(base_kwargs)
    d2_kwargs["tool_calls"] = (
        DossierToolCallSummary(
            call_id="call-001",
            tool_name="get_alert_centered_graph",
            status="NOT_FOUND",
            error_code=InvestigationErrorCode.NOT_FOUND,
            is_complete=True,
            empty_result=True,
            canonical_payload_sha256="a" * 64,
            caveats=(InvestigationCaveat.EMPTY_RESULT,),
            observed_at_utc="2026-12-22T20:05:00Z",
        ),
    )
    d2 = DeterministicDossier(**d2_kwargs)
    # Stable content digest ignores volatile observed_at_utc; exact binding digest includes it.
    assert d1.stable_content_sha256() == d2.stable_content_sha256()
    assert d1.exact_dossier_sha256() != d2.exact_dossier_sha256()


def test_tool_envelope_rejects_domain_not_found_and_freezes_arguments() -> None:
    digest = canonical_sha256({"ok": False})
    with pytest.raises(ValidationError):
        ToolEnvelope(
            call_id="call-001",
            tool_name="get_alert_centered_graph",
            routing_domain_id="corp",
            arguments={"event_id": "evt-1"},
            status="ERROR",
            error_code=InvestigationErrorCode.DOMAIN_NOT_FOUND,
            error_message="denied",
            payload=None,
            is_complete=False,
            canonical_payload_sha256=digest,
            raw_payload_sha256=digest,
            observed_at_utc="2026-12-22T20:00:00Z",
            latency_ms=1.2,
        )

    args = {"event_id": "evt-1", "nested": {"k": "v"}}
    env = ToolEnvelope(
        call_id="call-001",
        tool_name="get_alert_centered_graph",
        routing_domain_id="corp",
        arguments=args,
        status="NOT_FOUND",
        error_code=InvestigationErrorCode.NOT_FOUND,
        error_message="not found",
        payload=None,
        is_complete=True,
        empty_result=True,
        caveats=(InvestigationCaveat.EMPTY_RESULT,),
        canonical_payload_sha256=digest,
        raw_payload_sha256=digest,
        observed_at_utc="2026-12-22T20:00:00Z",
        latency_ms=1.2,
    )
    args["nested"]["k"] = "mutated"
    assert env.arguments["nested"]["k"] == "v"
    with pytest.raises(TypeError):
        env.arguments["nested"]["k"] = "x"  # type: ignore[index]
    # Round-trip JSON
    reloaded = ToolEnvelope.model_validate_json(env.model_dump_json())
    assert reloaded.arguments["event_id"] == "evt-1"


def test_verification_report_consistency_and_legacy_status_normalization() -> None:
    with pytest.raises(ValidationError):
        VerificationReport(
            dossier_sha256="a" * 64,
            ledger_sha256="b" * 64,
            routing_domain_id="corp",
            passed=True,
            checked_claim_count=1,
            issues=(
                VerificationIssue(
                    code=VerificationIssueCode.VALUE_MISMATCH,
                    claim_index=0,
                    detail="mismatch",
                ),
            ),
        )
    with pytest.raises(ValidationError):
        VerificationReport(
            dossier_sha256="a" * 64,
            ledger_sha256="b" * 64,
            routing_domain_id="corp",
            passed=False,
            checked_claim_count=1,
            issues=(),
        )

    label, note = normalize_verification_status(None)
    assert label == VerificationStatusLabel.UNKNOWN_LEGACY
    assert "NULL" in note

    label_v, _ = normalize_verification_status("verified")
    assert label_v == VerificationStatusLabel.VERIFIED

    label_u, _ = normalize_verification_status("unverified_incomplete")
    assert label_u == VerificationStatusLabel.UNVERIFIED_INCOMPLETE


def test_session_rejects_unbounded_policy_and_excessive_half_width() -> None:
    # N-09: candidate_cap=None rejected in Phase 7A
    with pytest.raises(InvestigationInputError):
        InvestigationSessionContext(
            routing_domain_id="corp",
            pinned_correlation_policy=CorrelationPolicy(candidate_cap=None),
        )
    # N-03: half_width > max_window_sec // 2 rejected
    with pytest.raises(InvestigationInputError):
        InvestigationSessionContext(
            routing_domain_id="corp",
            pinned_correlation_policy=CorrelationPolicy(),
            max_window_sec=600,
            default_window_half_width_sec=301,
        )
    # Invalid domain formats rejected (including surrogates & > 128 chars per C-09)
    for bad_domain in ("", "   ", "corp#10.0.0.1", "corp\nbranch", "corp\ud800", "a" * 129):
        with pytest.raises(InvestigationInputError):
            InvestigationSessionContext(
                routing_domain_id=bad_domain,
                pinned_correlation_policy=CorrelationPolicy(),
            )
    # C-13: Excessive candidate_cap rejected
    with pytest.raises(InvestigationInputError):
        InvestigationSessionContext(
            routing_domain_id="corp",
            pinned_correlation_policy=CorrelationPolicy(candidate_cap=50_000),
        )


def test_strict_scalar_contracts_reject_coercions() -> None:
    """C-10: Strict scalar fields reject bool-as-int (`severity=True`) and str-as-int (`src_port='443'`)."""
    with pytest.raises(ValidationError):
        AlertEventRecord(
            event_id="evt-1",
            routing_domain_id="corp",
            source_type="suricata",
            sensor_id="suri-1",
            severity=True,  # type: ignore[arg-type]
        )
    with pytest.raises(ValidationError):
        AlertEventRecord(
            event_id="evt-1",
            routing_domain_id="corp",
            source_type="suricata",
            sensor_id="suri-1",
            src_port="443",  # type: ignore[arg-type]
        )


def test_record_ref_discriminated_union_roundtrip() -> None:
    refs = [
        AlertRecordRef(event_id="evt-1"),
        FlowRecordRef(observation_id="obs-1"),
        IpRecordRef(scoped_id="corp#10.0.0.5"),
        CorrelationEdgeRef(event_id="evt-1", observation_id="obs-1", evidence_digest=None),
        CorrelationEdgeRef(event_id="evt-1", observation_id="obs-1", evidence_digest="d" * 64),
    ]
    for ref in refs:
        claim = FieldClaim(
            source_call_id="call-001",
            record_ref=ref,
            field_path="routing_domain_id",
            canonical_value="corp",
        )
        reloaded = FieldClaim.model_validate_json(claim.model_dump_json())
        assert reloaded.record_ref == ref
