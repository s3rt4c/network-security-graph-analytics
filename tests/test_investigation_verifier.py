"""
Structured-Citation Verifier & Ledger Immutability Mutation Test Suite (`ADR-005A`, `C-02`, `C-05`, `C-10`).

Verifies 100% rejection across ALL defined structured-citation and dossier-to-ledger mutation classes:
1. Invented RecordRef & citation-laundered ID in free text
2. Wrong `source_call_id` (unknown or non-OK call)
3. Altered copied field value & type confusion (`True` vs `1`, `1` vs `1.0`)
4. Missing field path vs stored `None` (`null`)
5. Missing mandatory ledger or workflow caveat & domain mismatch
6. Report paired with different dossier (`DOSSIER_DIGEST_MISMATCH`) or tampered ledger (`LEDGER_DIGEST_MISMATCH`)
7. All 6 `C-02` dossier-vs-ledger contradiction mutations:
   - `tool_calls[0].canonical_payload_sha256` replaced with zeros
   - `tool_calls[1]` status/completeness forged (`NOT_FOUND` -> `OK`)
   - `is_complete` flipped `False` -> `True` when ledger is incomplete
   - `seed_event_id` and `pinned_policy_fingerprint` replaced
   - All `tool_calls` and `claims` deleted
   - Detail cap reached, then `flow_details_truncated=False`, `is_complete=True`, `TRUNCATED` stripped
8. `C-05`: Attempting to mutate `ledger.resolve_record(...)` raises `TypeError`!
9. `C-10`: Coerced JSON values (`"is_complete": "yes"`, `"window_half_width_sec": "300"`) rejected,
   and invalid dossiers hash their submitted bytes (distinct digests for distinct invalid payloads).
"""

from __future__ import annotations

import hashlib
import json

import pytest

from src.correlation import CorrelationPolicy
from src.investigation.models import (
    AlertCenteredGraphPayload,
    AlertEventRecord,
    AlertRecordRef,
    CorrelationEdgeRecord,
    DeterministicDossier,
    FlowObservationRecord,
    InvestigationCaveat,
    IpEndpointRecord,
    VerificationIssueCode,
    VerificationStatusLabel,
)
from src.investigation.session import InvestigationSessionContext
from src.investigation.tools import InvestigationToolset
from src.investigation.verifier import DeterministicEvidenceVerifier
from src.investigation.workflow import run_deterministic_investigation


class _SingleAlertPort:
    def __init__(self, payload: AlertCenteredGraphPayload) -> None:
        self._payload = payload

    def domain_exists(self, routing_domain_id: str, session: InvestigationSessionContext) -> bool:
        return routing_domain_id == "corp"

    def get_alert_centered_graph(self, event_id: str, session: InvestigationSessionContext, *, max_correlations: int = 25):
        return self._payload if event_id == self._payload.alert.event_id else None

    def diagnose_alert_correlation(self, event_id: str, session: InvestigationSessionContext):
        return None

    def get_flow_observation_detail(self, observation_id: str, session: InvestigationSessionContext, *, max_alert_links: int = 25):
        return None

    def list_host_flows_window(self, host_ip: str, start_epoch_ns: int, end_epoch_ns: int, session: InvestigationSessionContext, *, direction=None, limit: int = 50):
        return None


def _build_verified_baseline(*, extra_correlation: bool = False, max_flow_details: int = 10):
    policy = CorrelationPolicy()
    session = InvestigationSessionContext(
        routing_domain_id="corp",
        pinned_correlation_policy=policy,
        max_flow_details=max_flow_details,
    )
    alert = AlertEventRecord(
        event_id="evt-1",
        routing_domain_id="corp",
        source_type="suricata",
        sensor_id="suri-1",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.20",
        protocol="TCP",
        src_port=51234,
        dst_port=443,
        community_id=None,
        timestamp_epoch_ns="1795300110000000000",
        signature="ET MALWARE obs-laundered-999 evt-laundered-888",
        severity=1,
    )
    flow1 = FlowObservationRecord(
        observation_id="obs-1",
        routing_domain_id="corp",
        source_type="zeek",
        zeek_uid="C1",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.20",
        protocol="TCP",
        start_epoch_ns="1795300100000000000",
    )
    edge1 = CorrelationEdgeRecord(
        event_id="evt-1",
        observation_id="obs-1",
        routing_domain_id="corp",
        evidence_digest=None,
        policy_fingerprint=policy.policy_fingerprint,
        verification_status=VerificationStatusLabel.UNKNOWN_LEGACY,
        verification_status_note="Stored NULL",
        used_decimal_fallback=True,
    )
    edges = [edge1]
    flows = [flow1]
    if extra_correlation:
        edges.append(
            CorrelationEdgeRecord(
                event_id="evt-1",
                observation_id="obs-2",
                routing_domain_id="corp",
                evidence_digest="d" * 64,
                policy_fingerprint=policy.policy_fingerprint,
                verification_status=VerificationStatusLabel.VERIFIED,
                verification_status_note="Verified",
            )
        )
    ep = IpEndpointRecord(scoped_id="corp#10.0.0.5", address="10.0.0.5", routing_domain_id="corp")
    payload = AlertCenteredGraphPayload(
        alert=alert,
        endpoints=(ep,),
        correlations=tuple(edges),
        flows=tuple(flows),
        max_correlations=25,
        has_more=False,
    )
    bundle = run_deterministic_investigation(_SingleAlertPort(payload), session, "evt-1")
    assert bundle.verification_report.passed is True
    return bundle


def _mutate_dossier_json(dossier: DeterministicDossier, mutator) -> str:
    raw = json.loads(dossier.model_dump_json())
    mutator(raw)
    return json.dumps(raw)


def test_verifier_passes_valid_dossier_and_binding() -> None:
    bundle = _build_verified_baseline()
    verifier = DeterministicEvidenceVerifier()
    report = verifier.verify(bundle.dossier, bundle.ledger, expected_routing_domain_id="corp")
    assert report.passed is True
    assert report.checked_claim_count == len(bundle.dossier.claims)
    assert verifier.verify_report_binding(report, bundle.dossier, bundle.ledger) == ()


def test_ledger_resolve_record_is_recursively_frozen() -> None:
    """C-05: Mutating the record returned by ledger.resolve_record() must raise TypeError."""
    bundle = _build_verified_baseline()
    rec = bundle.ledger.resolve_record("call-001", AlertRecordRef(event_id="evt-1"))
    assert rec is not None
    assert rec["severity"] == 1
    with pytest.raises(TypeError):
        rec["severity"] = 9  # type: ignore[index]


def test_c02_dossier_vs_ledger_contradictions_all_rejected() -> None:
    """C-02: Every single dossier-vs-ledger contradiction must fail verification."""
    verifier = DeterministicEvidenceVerifier()
    bundle = _build_verified_baseline()

    # 1. tool_calls[0].canonical_payload_sha256 replaced with zeros
    m1 = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d["tool_calls"][0].update({"canonical_payload_sha256": "0" * 64}),
    )
    r1 = verifier.verify(m1, bundle.ledger)
    assert r1.passed is False
    assert any(i.code == VerificationIssueCode.TOOL_CALLS_MISMATCH for i in r1.issues)

    # 2. tool_calls[1] changed from NOT_FOUND to OK
    m2 = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d["tool_calls"][1].update({"status": "OK", "error_code": None, "empty_result": False}),
    )
    r2 = verifier.verify(m2, bundle.ledger)
    assert r2.passed is False
    assert any(i.code == VerificationIssueCode.TOOL_CALLS_MISMATCH for i in r2.issues)

    # 3. seed_event_id and pinned_policy_fingerprint replaced
    m3 = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d.update({"seed_event_id": "evt-forged", "pinned_policy_fingerprint": "0" * 64}),
    )
    r3 = verifier.verify(m3, bundle.ledger, expected_policy_fingerprint=CorrelationPolicy().policy_fingerprint)
    assert r3.passed is False
    assert any(i.code == VerificationIssueCode.SEED_EVENT_MISMATCH for i in r3.issues)
    assert any(i.code == VerificationIssueCode.POLICY_FINGERPRINT_MISMATCH for i in r3.issues)

    # 4. All tool_calls and claims deleted
    m4 = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d.update({"tool_calls": [], "claims": []}),
    )
    r4 = verifier.verify(m4, bundle.ledger)
    assert r4.passed is False
    assert any(i.code == VerificationIssueCode.TOOL_CALLS_MISMATCH for i in r4.issues)

    # 5 & 6. Detail cap reached, then flow_details_truncated=False, is_complete=True, TRUNCATED stripped
    capped_bundle = _build_verified_baseline(extra_correlation=True, max_flow_details=1)
    assert capped_bundle.dossier.flow_details_truncated is True
    assert capped_bundle.dossier.is_complete is False
    assert InvestigationCaveat.TRUNCATED in capped_bundle.dossier.caveats

    m5 = _mutate_dossier_json(
        capped_bundle.dossier,
        lambda d: d.update(
            {
                "flow_details_truncated": False,
                "is_complete": True,
                "caveats": [c for c in d["caveats"] if c != "TRUNCATED"],
            }
        ),
    )
    r5 = verifier.verify(m5, capped_bundle.ledger)
    assert r5.passed is False
    codes = {i.code for i in r5.issues}
    assert VerificationIssueCode.FLOW_DETAILS_TRUNCATION_MISMATCH in codes
    assert VerificationIssueCode.COMPLETENESS_MISMATCH in codes
    assert VerificationIssueCode.MISSING_REQUIRED_CAVEAT in codes


def test_mutation_invented_record_ref_and_citation_laundering_rejected() -> None:
    bundle = _build_verified_baseline()
    verifier = DeterministicEvidenceVerifier()

    mutated_invented = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d["claims"].append(
            {
                "source_call_id": "call-001",
                "record_ref": {"kind": "flow", "observation_id": "obs-invented-000"},
                "field_path": "protocol",
                "canonical_value": "TCP",
            }
        ),
    )
    rep1 = verifier.verify(mutated_invented, bundle.ledger)
    assert rep1.passed is False
    assert any(i.code == VerificationIssueCode.UNCITABLE_RECORD_REF for i in rep1.issues)

    mutated_laundered = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d["claims"].append(
            {
                "source_call_id": "call-001",
                "record_ref": {"kind": "flow", "observation_id": "obs-laundered-999"},
                "field_path": "protocol",
                "canonical_value": "TCP",
            }
        ),
    )
    rep2 = verifier.verify(mutated_laundered, bundle.ledger)
    assert rep2.passed is False
    assert any(i.code == VerificationIssueCode.UNCITABLE_RECORD_REF for i in rep2.issues)


def test_mutation_wrong_source_call_id_and_non_ok_call_rejected() -> None:
    bundle = _build_verified_baseline()
    verifier = DeterministicEvidenceVerifier()

    mutated_unknown = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d["claims"][0].update({"source_call_id": "call-999"}),
    )
    rep1 = verifier.verify(mutated_unknown, bundle.ledger)
    assert rep1.passed is False
    assert any(i.code == VerificationIssueCode.UNKNOWN_SOURCE_CALL for i in rep1.issues)

    mutated_non_ok = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d["claims"][0].update({"source_call_id": "call-002"}),
    )
    rep2 = verifier.verify(mutated_non_ok, bundle.ledger)
    assert rep2.passed is False
    assert any(i.code == VerificationIssueCode.UNKNOWN_SOURCE_CALL for i in rep2.issues)


def test_mutation_altered_value_and_type_confusion_rejected() -> None:
    bundle = _build_verified_baseline()
    verifier = DeterministicEvidenceVerifier()

    def _alter_severity(d):
        for c in d["claims"]:
            if c["field_path"] == "severity":
                c["canonical_value"] = 2

    rep1 = verifier.verify(_mutate_dossier_json(bundle.dossier, _alter_severity), bundle.ledger)
    assert rep1.passed is False
    assert any(i.code == VerificationIssueCode.VALUE_MISMATCH for i in rep1.issues)

    def _confuse_bool(d):
        for c in d["claims"]:
            if c["field_path"] == "severity":
                c["canonical_value"] = True

    rep2 = verifier.verify(_mutate_dossier_json(bundle.dossier, _confuse_bool), bundle.ledger)
    assert rep2.passed is False
    assert any(i.code == VerificationIssueCode.VALUE_MISMATCH for i in rep2.issues)

    def _confuse_float(d):
        for c in d["claims"]:
            if c["field_path"] == "severity":
                c["canonical_value"] = 1.0

    rep3 = verifier.verify(_mutate_dossier_json(bundle.dossier, _confuse_float), bundle.ledger)
    assert rep3.passed is False
    assert any(i.code == VerificationIssueCode.VALUE_MISMATCH for i in rep3.issues)

    mutated_edge_bool = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d["claims"].append(
            {
                "source_call_id": "call-001",
                "record_ref": {
                    "kind": "correlation_edge",
                    "event_id": "evt-1",
                    "observation_id": "obs-1",
                    "evidence_digest": None,
                },
                "field_path": "used_decimal_fallback",
                "canonical_value": 1,
            }
        ),
    )
    rep4 = verifier.verify(mutated_edge_bool, bundle.ledger)
    assert rep4.passed is False
    assert any(i.code == VerificationIssueCode.VALUE_MISMATCH for i in rep4.issues)


def test_mutation_missing_field_path_distinct_from_stored_null() -> None:
    bundle = _build_verified_baseline()
    verifier = DeterministicEvidenceVerifier()

    assert any(c.field_path == "community_id" and c.canonical_value is None for c in bundle.dossier.claims)

    mutated_missing = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d["claims"].append(
            {
                "source_call_id": "call-001",
                "record_ref": {"kind": "alert", "event_id": "evt-1"},
                "field_path": "nonexistent_field_xyz",
                "canonical_value": None,
            }
        ),
    )
    rep = verifier.verify(mutated_missing, bundle.ledger)
    assert rep.passed is False
    assert any(i.code == VerificationIssueCode.MISSING_FIELD_PATH for i in rep.issues)


def test_mutation_missing_required_caveat_and_domain_mismatch_rejected() -> None:
    bundle = _build_verified_baseline()
    verifier = DeterministicEvidenceVerifier()

    mutated_caveat = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d.update({"caveats": [c for c in d["caveats"] if c != "UNKNOWN_LEGACY"]}),
    )
    rep1 = verifier.verify(mutated_caveat, bundle.ledger)
    assert rep1.passed is False
    assert any(i.code == VerificationIssueCode.MISSING_REQUIRED_CAVEAT for i in rep1.issues)

    mutated_nonsnap = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d.update(
            {"caveats": [c for c in d["caveats"] if c != "NON_SNAPSHOT_MULTI_TRANSACTION"]}
        ),
    )
    rep2 = verifier.verify(mutated_nonsnap, bundle.ledger)
    assert rep2.passed is False
    assert any(i.code == VerificationIssueCode.MISSING_REQUIRED_CAVEAT for i in rep2.issues)

    mutated_domain = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d.update({"routing_domain_id": "branch"}),
    )
    rep3 = verifier.verify(mutated_domain, bundle.ledger, expected_routing_domain_id="corp")
    assert rep3.passed is False
    assert any(i.code == VerificationIssueCode.DOMAIN_MISMATCH for i in rep3.issues)


def test_mutation_report_paired_with_different_dossier_or_tampered_ledger() -> None:
    bundle = _build_verified_baseline()
    verifier = DeterministicEvidenceVerifier()

    other_dossier = DeterministicDossier.model_validate_json(
        _mutate_dossier_json(bundle.dossier, lambda d: d.update({"seed_event_id": "evt-other"}))
    )
    issues = verifier.verify_report_binding(bundle.verification_report, other_dossier, bundle.ledger)
    assert any(i.code == VerificationIssueCode.DOSSIER_DIGEST_MISMATCH for i in issues)

    session = InvestigationSessionContext(
        routing_domain_id="corp",
        pinned_correlation_policy=CorrelationPolicy(),
    )
    tools = InvestigationToolset(_SingleAlertPort(bundle.ledger.entries()[0].payload), session, bundle.ledger)  # type: ignore[arg-type]
    tools.get_alert_centered_graph("evt-extra")
    issues_ledger = verifier.verify_report_binding(
        bundle.verification_report, bundle.dossier, bundle.ledger
    )
    assert any(i.code == VerificationIssueCode.LEDGER_DIGEST_MISMATCH for i in issues_ledger)


def test_c10_coerced_json_and_invalid_dossier_hash_submitted_bytes() -> None:
    """C-10: Reject coerced JSON scalars and hash submitted bytes on schema validation failure."""
    bundle = _build_verified_baseline()
    verifier = DeterministicEvidenceVerifier()

    coerced_json = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d.update({"is_complete": "yes", "window_half_width_sec": "300"}),
    )
    rep_coerced = verifier.verify(coerced_json, bundle.ledger)
    assert rep_coerced.passed is False
    assert any(i.code == VerificationIssueCode.SCHEMA_VALIDATION_ERROR for i in rep_coerced.issues)
    assert rep_coerced.dossier_sha256 == hashlib.sha256(coerced_json.encode("utf-8")).hexdigest()

    bad_json = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d.update({"verifier_passed": True}),
    )
    rep_bad = verifier.verify(bad_json, bundle.ledger)
    assert rep_bad.passed is False
    assert any(i.code == VerificationIssueCode.SCHEMA_VALIDATION_ERROR for i in rep_bad.issues)
    assert rep_bad.dossier_sha256 == hashlib.sha256(bad_json.encode("utf-8")).hexdigest()
    assert rep_coerced.dossier_sha256 != rep_bad.dossier_sha256


def test_r2_01_raised_cap_changed_window_r2_02_missing_steps_and_r2_05_unusual_json() -> None:
    """R2-01, R2-02, R2-05: Raised max_flow_details, forged half-width, missing steps, duplicate keys, deep nesting."""
    verifier = DeterministicEvidenceVerifier()

    # 1. R2-01: Truncation hidden AND max_flow_details raised 1 -> 10 (without even passing expected_max_flow_details!)
    capped = _build_verified_baseline(extra_correlation=True, max_flow_details=1)
    m_raised_cap = _mutate_dossier_json(
        capped.dossier,
        lambda d: d.update(
            {
                "max_flow_details": 10,
                "flow_details_truncated": False,
                "is_complete": True,
                "caveats": [c for c in d["caveats"] if c != "TRUNCATED"],
            }
        ),
    )
    rep_raised = verifier.verify(m_raised_cap, capped.ledger)
    assert rep_raised.passed is False
    raised_codes = {i.code for i in rep_raised.issues}
    assert VerificationIssueCode.FLOW_DETAILS_TRUNCATION_MISMATCH in raised_codes
    assert VerificationIssueCode.COMPLETENESS_MISMATCH in raised_codes
    assert VerificationIssueCode.MISSING_REQUIRED_CAVEAT in raised_codes

    # 2. R2-01: Changed max_flow_details alone caught via expected_max_flow_details
    rep_cap_only = verifier.verify(
        _mutate_dossier_json(capped.dossier, lambda d: d.update({"max_flow_details": 10})),
        capped.ledger,
        expected_max_flow_details=1,
    )
    assert rep_cap_only.passed is False
    assert any(i.code == VerificationIssueCode.MAX_FLOW_DETAILS_MISMATCH for i in rep_cap_only.issues)

    # 3. R2-01: Changed window_half_width_sec (300 -> 86400) caught via BOTH Tool 4 ledger args AND expected arg!
    bundle = _build_verified_baseline()
    m_window = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d.update({"window_half_width_sec": 43200}),
    )
    rep_win_ledger = verifier.verify(m_window, bundle.ledger)
    assert rep_win_ledger.passed is False
    assert any(i.code == VerificationIssueCode.WINDOW_HALF_WIDTH_MISMATCH for i in rep_win_ledger.issues)

    rep_win_session = verifier.verify(
        m_window, bundle.ledger, expected_window_half_width_sec=300
    )
    assert rep_win_session.passed is False
    assert any(i.code == VerificationIssueCode.WINDOW_HALF_WIDTH_MISMATCH for i in rep_win_session.issues)

    # 4. R2-02: Ledger holding only Tool 1 cannot verify as is_complete=True
    from src.investigation.ledger import InvestigationLedger

    partial_ledger = InvestigationLedger("corp")
    partial_ledger.append(bundle.ledger.entries()[0])  # Only Tool 1, missing Tool 2 & Tool 4
    m_partial_complete = _mutate_dossier_json(
        bundle.dossier,
        lambda d: d.update(
            {
                "tool_calls": [d["tool_calls"][0]],
                "is_complete": True,
                "claims": [c for c in d["claims"] if c["source_call_id"] == "call-001"],
            }
        ),
    )
    rep_partial = verifier.verify(m_partial_complete, partial_ledger)
    assert rep_partial.passed is False
    assert any(i.code == VerificationIssueCode.COMPLETENESS_MISMATCH for i in rep_partial.issues)

    # 5. R2-05: Duplicate JSON keys rejected
    raw_valid = bundle.dossier.model_dump_json()
    dup_key_json = raw_valid.replace('"is_complete":true', '"is_complete":false,"is_complete":true', 1)
    assert dup_key_json != raw_valid
    rep_dup = verifier.verify(dup_key_json, bundle.ledger)
    assert rep_dup.passed is False
    assert any(i.code == VerificationIssueCode.SCHEMA_VALIDATION_ERROR for i in rep_dup.issues)

    # 6. R2-05: Deeply nested JSON (200,000 '[') returns failed VerificationReport (no RecursionError crash)
    rep_deep = verifier.verify("[" * 200_000, bundle.ledger)
    assert rep_deep.passed is False
    assert any(i.code == VerificationIssueCode.SCHEMA_VALIDATION_ERROR for i in rep_deep.issues)
