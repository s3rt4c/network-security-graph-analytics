"""
Pure-Python deterministic structured-citation verifier (`ADR-005A`, `ADR-008`, `R-03`, `R-06`,
`C-02`, `C-10`, `R2-01`, `R2-02`, `R2-05`).

Produces a separate immutable `VerificationReport` (`eggia.verification.v1`) bound to the
verified `DeterministicDossier` via `dossier_sha256` and `ledger_sha256`.

Verifies:
- Strict JSON parsing rejecting duplicate keys (`R2-05`), deeply nested recursion bombs (`R2-05`),
  and silent JSON type coercion (`C-10`)
- Ledger envelope digest recomputation (`C-02`)
- Exact dossier-to-ledger consistency (`tool_calls`, `seed_event_id`, `pinned_policy_fingerprint`,
  `max_flow_details`, `window_half_width_sec` vs Tool 4 arguments, ledger-derived
  `flow_details_truncated`, ledger-derived `tool_4_skipped_reason`, required workflow steps, and
  ledger-derived `is_complete` — `C-02`, `R2-01`, `R2-02`)
- Seed call, stage order and flow-detail calls match the fixed workflow (`R3-01`, `R3-02`)
- Domain lock consistency across dossier, ledger, and every cited record
- Mandatory caveat propagation derived strictly from the ledger
- Structured `FieldClaim` verification (`source_call_id`, typed `citable_refs`, strict
  `FIELD_PATH_PATTERN.fullmatch`, missing-vs-null distinction, type-strict canonical JSON equality)
- Report-to-dossier & report-to-ledger digest binding (`verify_report_binding`)
"""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from pydantic import ValidationError

from src.investigation.errors import InvestigationErrorCode, InvestigationInputError
from src.investigation.ledger import InvestigationLedger
from src.investigation.tools import _validate_canonical_ip, validate_non_empty_id
from src.investigation.models import (
    DOSSIER_SCHEMA_VERSION,
    FIELD_PATH_PATTERN,
    VERIFICATION_SCHEMA_VERSION,
    VERIFIER_VERSION,
    AlertCenteredGraphPayload,
    AlertCorrelationDiagnosticPayload,
    DeterministicDossier,
    DossierToolCallSummary,
    FlowDirection,
    FlowObservationDetailPayload,
    HostFlowsWindowPayload,
    InvestigationCaveat,
    ToolEnvelope,
    VerificationIssue,
    VerificationIssueCode,
    VerificationReport,
    canonical_json_bytes,
    record_ref_key,
)

_PATH_TOKEN_RE = re.compile(r"([a-z][a-z0-9_]*)|\[(\d+)\]")
_MISSING = object()
_HARD_STOP_ERROR_CODES = frozenset(
    {
        InvestigationErrorCode.SESSION_DEADLINE_EXCEEDED,
        InvestigationErrorCode.DATABASE_UNAVAILABLE,
        InvestigationErrorCode.UNREGISTERED_QUERY,
        InvestigationErrorCode.INTEGRITY_ERROR,
    }
)


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """`object_pairs_hook` that fails closed on duplicate JSON keys (`R2-05`)."""
    out: Dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON object key: {key!r}")
        out[key] = val
    return out


def resolve_field_path(record: Any, field_path: str) -> Any:
    """Resolve a validated dotted/indexed field_path against a frozen or plain JSON record.

    Returns `_MISSING` sentinel if any key or index does not exist, strictly distinct
    from a present key whose stored value is `None`.
    """
    if not isinstance(field_path, str) or FIELD_PATH_PATTERN.fullmatch(field_path) is None:
        return _MISSING

    current: Any = record
    for match in _PATH_TOKEN_RE.finditer(field_path):
        key_token, idx_token = match.group(1), match.group(2)
        if key_token is not None:
            if not isinstance(current, Mapping) or key_token not in current:
                return _MISSING
            current = current[key_token]
        else:
            idx = int(idx_token)
            if not isinstance(current, (list, tuple)) or idx < 0 or idx >= len(current):
                return _MISSING
            current = current[idx]
    return current


def _expected_tool_calls_from_ledger(
    entries: Tuple[ToolEnvelope, ...],
) -> Tuple[DossierToolCallSummary, ...]:
    return tuple(
        DossierToolCallSummary(
            call_id=e.call_id,
            tool_name=e.tool_name,
            status=e.status,
            error_code=e.error_code,
            is_complete=e.is_complete,
            empty_result=e.empty_result,
            canonical_payload_sha256=e.canonical_payload_sha256,
            caveats=e.caveats,
            observed_at_utc=e.observed_at_utc,
        )
        for e in entries
    )


def _derive_workflow_expectations_from_ledger(
    entries: Tuple[ToolEnvelope, ...],
    *,
    expected_max_flow_details: Optional[int],
    dossier_max_flow_details: int,
) -> Tuple[Optional[str], Optional[str], bool, Optional[str], bool, Optional[int]]:
    """Derive expectations strictly from the ledger (`C-02`, `R2-01`, `R2-02`).

    Returns:
        `(seed_event_id, policy_fp, flow_details_truncated, tool_4_skipped_reason,
          is_complete, seed_alert_ts_ns)`
    """
    seed_event_id: Optional[str] = None
    policy_fp: Optional[str] = None
    flow_details_truncated = False
    tool_4_skipped_reason: Optional[str] = None
    expected_complete = len(entries) > 0
    seed_alert_ts_ns: Optional[int] = None

    for entry in entries:
        if entry.status == "ERROR" or not entry.is_complete:
            expected_complete = False

    t1_entry = next((e for e in entries if e.tool_name == "get_alert_centered_graph"), None)
    if t1_entry is not None:
        raw_ev = t1_entry.arguments.get("event_id")
        if isinstance(raw_ev, str) and raw_ev:
            seed_event_id = raw_ev

    t2_entry = next((e for e in entries if e.tool_name == "diagnose_alert_correlation"), None)
    if t2_entry is not None:
        raw_fp = t2_entry.arguments.get("pinned_policy_fingerprint")
        if isinstance(raw_fp, str) and raw_fp:
            policy_fp = raw_fp
        elif isinstance(t2_entry.payload, AlertCorrelationDiagnosticPayload):
            policy_fp = t2_entry.payload.pinned_policy_fingerprint

    if t1_entry is not None and t1_entry.status == "OK" and isinstance(
        t1_entry.payload, AlertCenteredGraphPayload
    ):
        # R2-02: After an OK Tool 1, Tool 2 must have been executed for completeness.
        if t2_entry is None:
            expected_complete = False

        t2_halted = (
            t2_entry is not None
            and t2_entry.status == "ERROR"
            and t2_entry.error_code in _HARD_STOP_ERROR_CODES
        )
        if not t2_halted:
            distinct_flow_ids = {edge.observation_id for edge in t1_entry.payload.correlations}
            t3_entries = [e for e in entries if e.tool_name == "get_flow_observation_detail"]
            t3_halted = any(
                e.status == "ERROR" and e.error_code in _HARD_STOP_ERROR_CODES
                for e in t3_entries
            )
            # R2-01: Derive truncation directly from Tool 1 vs Tool 3 ledger counts when T3 did not halt.
            if not t3_halted:
                if len(t3_entries) < len(distinct_flow_ids):
                    flow_details_truncated = True
                    expected_complete = False
            else:
                cap_ref = (
                    expected_max_flow_details
                    if expected_max_flow_details is not None
                    else dossier_max_flow_details
                )
                if len(distinct_flow_ids) > cap_ref:
                    flow_details_truncated = True
                    expected_complete = False

            if not t3_halted:
                ts_ns_str = t1_entry.payload.alert.timestamp_epoch_ns
                if ts_ns_str is None:
                    tool_4_skipped_reason = "SEED_ALERT_TIMESTAMP_UNAVAILABLE"
                    expected_complete = False
                else:
                    seed_alert_ts_ns = int(ts_ns_str)
                    # R2-02: Require one Tool 4 call per distinct host IP for completeness.
                    expected_hosts = {
                        _recorded_ip(ip)
                        for ip in (t1_entry.payload.alert.src_ip, t1_entry.payload.alert.dst_ip)
                        if isinstance(ip, str) and ip.strip()
                    }
                    t4_entries = [e for e in entries if e.tool_name == "list_host_flows_window"]
                    t4_hosts = {
                        e.arguments.get("host_ip")
                        for e in t4_entries
                        if isinstance(e.arguments.get("host_ip"), str)
                    }
                    if not expected_hosts.issubset(t4_hosts):
                        expected_complete = False

    return (
        seed_event_id,
        policy_fp,
        flow_details_truncated,
        tool_4_skipped_reason,
        expected_complete,
        seed_alert_ts_ns,
    )


def _is_halt(entry: ToolEnvelope) -> bool:
    return entry.status == "ERROR" and entry.error_code in _HARD_STOP_ERROR_CODES


def _recorded_id(raw: str) -> str:
    """The form in which the toolset records an ID argument in the ledger."""
    try:
        return validate_non_empty_id(raw)
    except InvestigationInputError:
        return "<invalid>"


def _recorded_ip(raw: str) -> str:
    """The form in which the toolset records a host_ip argument in the ledger."""
    try:
        return _validate_canonical_ip(raw)
    except InvestigationInputError:
        return "<invalid>"


def _follows_workflow_sequence(
    entries: Tuple[ToolEnvelope, ...],
    max_flow_details: int,
    *,
    target_domain: str,
    window_half_width_sec: int,
) -> bool:
    """Verify fixed workflow call order, arguments, halt rules, and returned payload identity."""
    order = (
        "get_alert_centered_graph",
        "diagnose_alert_correlation",
        "get_flow_observation_detail",
        "list_host_flows_window",
    )
    ranks = [order.index(entry.tool_name) for entry in entries]
    if ranks != sorted(ranks) or ranks.count(0) != 1 or ranks.count(1) > 1:
        return False

    seed = entries[0]
    seed_arg_id = seed.arguments.get("event_id")
    if seed.status != "OK":
        return len(entries) == 1
    if not isinstance(seed.payload, AlertCenteredGraphPayload):
        return False
    if (
        seed.payload.alert.event_id != seed_arg_id
        or seed.payload.alert.routing_domain_id != target_domain
    ):
        return False

    if len(entries) == 1:
        return False
    if ranks.count(1) != 1:
        return False
    t2 = entries[1]
    if t2.arguments.get("event_id") != seed_arg_id:
        return False
    if t2.status == "OK" and (
        not isinstance(t2.payload, AlertCorrelationDiagnosticPayload)
        or t2.payload.event_id != seed_arg_id
        or t2.payload.routing_domain_id != target_domain
    ):
        return False
    if _is_halt(t2):
        return len(entries) == 2

    details = [entry for entry in entries if entry.tool_name == order[2]]
    for entry in details:
        if entry.status == "OK" and (
            not isinstance(entry.payload, FlowObservationDetailPayload)
            or entry.payload.flow.observation_id != entry.arguments.get("observation_id")
            or entry.payload.flow.routing_domain_id != target_domain
        ):
            return False
    # Same order as the workflow: de-duplicate and sort the stored IDs, then record them.
    raw_ids = sorted({edge.observation_id for edge in seed.payload.correlations})
    expected = [_recorded_id(raw) for raw in raw_ids[:max_flow_details]]
    called = [entry.arguments.get("observation_id") for entry in details]
    halts = [index for index, entry in enumerate(details) if _is_halt(entry)]
    t4_entries = [entry for entry in entries if entry.tool_name == order[3]]
    if halts:
        return halts == [len(details) - 1] and called == expected[: len(called)] and not t4_entries
    if called != expected:
        return False

    ts_ns_str = seed.payload.alert.timestamp_epoch_ns
    if ts_ns_str is None:
        return len(t4_entries) == 0

    expected_hosts = [
        _recorded_ip(ip)
        for ip in sorted(
            {
                ip
                for ip in (seed.payload.alert.src_ip, seed.payload.alert.dst_ip)
                if isinstance(ip, str) and ip.strip()
            }
        )
    ]
    called_hosts = [entry.arguments.get("host_ip") for entry in t4_entries]
    t4_halts = [index for index, entry in enumerate(t4_entries) if _is_halt(entry)]
    if not t4_halts:
        if called_hosts != expected_hosts:
            return False
    elif t4_halts != [len(t4_entries) - 1] or called_hosts != expected_hosts[: len(t4_entries)]:
        return False

    half_ns = window_half_width_sec * 1_000_000_000
    expected_start_str = str(max(0, int(ts_ns_str) - half_ns))
    expected_end_str = str(int(ts_ns_str) + half_ns)
    for entry in t4_entries:
        if entry.arguments.get("host_ip") == "<invalid>":
            if (
                entry.status != "ERROR"
                or entry.error_code != InvestigationErrorCode.INVALID_INPUT
                or entry.arguments.get("direction") != "<invalid>"
                or entry.arguments.get("start_epoch_ns") != "<invalid>"
                or entry.arguments.get("end_epoch_ns") != "<invalid>"
            ):
                return False
            continue
        if (
            entry.arguments.get("direction") != FlowDirection.BOTH.value
            or entry.arguments.get("start_epoch_ns") != expected_start_str
            or entry.arguments.get("end_epoch_ns") != expected_end_str
        ):
            return False
        if entry.status == "OK" and (
            not isinstance(entry.payload, HostFlowsWindowPayload)
            or entry.payload.host_ip != entry.arguments.get("host_ip")
            or entry.payload.host_endpoint.address != entry.arguments.get("host_ip")
            or entry.payload.host_endpoint.routing_domain_id != target_domain
            or entry.payload.direction != FlowDirection.BOTH
            or entry.payload.window_start_epoch_ns != expected_start_str
            or entry.payload.window_start_epoch_ns != entry.arguments.get("start_epoch_ns")
            or entry.payload.window_end_epoch_ns != expected_end_str
            or entry.payload.window_end_epoch_ns != entry.arguments.get("end_epoch_ns")
        ):
            return False

    return True


class DeterministicEvidenceVerifier:
    """Verifies dossier-to-ledger consistency, structured FieldClaims, and mandatory caveats."""

    def verify(
        self,
        dossier: Union[DeterministicDossier, str, bytes],
        ledger: InvestigationLedger,
        *,
        expected_routing_domain_id: Optional[str] = None,
        expected_policy_fingerprint: Optional[str] = None,
        expected_max_flow_details: Optional[int] = None,
        expected_window_half_width_sec: Optional[int] = None,
    ) -> VerificationReport:
        """Re-validate dossier from canonical JSON bytes and verify every structured invariant."""
        ledger_sha = ledger.canonical_digest_sha256()
        target_domain = (
            ledger.routing_domain_id
            if expected_routing_domain_id is None
            else expected_routing_domain_id.strip().lower()
        )

        # R-06, C-10, R2-05: Strict JSON validation rejecting duplicate keys, recursion bombs,
        # and silent type coercion; hashes submitted raw bytes on failure.
        try:
            if isinstance(dossier, DeterministicDossier):
                raw_json_bytes = canonical_json_bytes(dossier)
                submitted_parsed = json.loads(
                    raw_json_bytes.decode("utf-8"),
                    object_pairs_hook=_reject_duplicate_json_keys,
                )
            elif isinstance(dossier, bytes):
                raw_json_bytes = dossier
                submitted_parsed = json.loads(
                    raw_json_bytes.decode("utf-8"),
                    object_pairs_hook=_reject_duplicate_json_keys,
                )
            elif isinstance(dossier, str):
                raw_json_bytes = dossier.encode("utf-8")
                submitted_parsed = json.loads(
                    dossier,
                    object_pairs_hook=_reject_duplicate_json_keys,
                )
            else:
                raise TypeError(f"Unsupported dossier type: {type(dossier).__name__}")

            validated_dossier = DeterministicDossier.model_validate_json(raw_json_bytes)
            if canonical_json_bytes(submitted_parsed) != canonical_json_bytes(validated_dossier):
                raise ValueError("Submitted dossier JSON required implicit coercion or normalization")
        except (ValidationError, ValueError, TypeError, UnicodeError, RecursionError):
            if isinstance(dossier, bytes):
                failed_sha = hashlib.sha256(dossier).hexdigest()
            elif isinstance(dossier, str):
                failed_sha = hashlib.sha256(dossier.encode("utf-8", errors="surrogatepass")).hexdigest()
            else:
                failed_sha = hashlib.sha256(repr(type(dossier)).encode("utf-8")).hexdigest()
            return VerificationReport(
                schema_version=VERIFICATION_SCHEMA_VERSION,
                verifier_version=VERIFIER_VERSION,
                dossier_schema_version=DOSSIER_SCHEMA_VERSION,
                dossier_sha256=failed_sha,
                ledger_sha256=ledger_sha,
                routing_domain_id=target_domain,
                passed=False,
                checked_claim_count=0,
                issues=(
                    VerificationIssue(
                        code=VerificationIssueCode.SCHEMA_VALIDATION_ERROR,
                        claim_index=None,
                        detail="Dossier failed strict canonical JSON schema validation.",
                    ),
                ),
            )

        dossier_sha = validated_dossier.exact_dossier_sha256()
        issues: List[VerificationIssue] = []
        entries = ledger.entries()

        # 1. Domain lock consistency across dossier and ledger.
        if validated_dossier.routing_domain_id != target_domain:
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.DOMAIN_MISMATCH,
                    claim_index=None,
                    detail="Dossier routing_domain_id does not match locked session domain.",
                )
            )
        if ledger.routing_domain_id != target_domain:
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.DOMAIN_MISMATCH,
                    claim_index=None,
                    detail="Ledger routing_domain_id does not match locked session domain.",
                )
            )

        # 2. Recompute every ledger envelope's canonical_payload_sha256 (C-02).
        for entry in entries:
            if entry.recompute_payload_sha256() != entry.canonical_payload_sha256:
                issues.append(
                    VerificationIssue(
                        code=VerificationIssueCode.ENVELOPE_DIGEST_MISMATCH,
                        claim_index=None,
                        detail=f"Ledger envelope digest mismatch for call '{entry.call_id}'.",
                    )
                )

        # 3. Exact dossier-to-ledger structural consistency (C-02, R2-01, R2-02).
        expected_calls = _expected_tool_calls_from_ledger(entries)
        if validated_dossier.tool_calls != expected_calls:
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.TOOL_CALLS_MISMATCH,
                    claim_index=None,
                    detail="Dossier tool_calls do not exactly match recorded ledger envelopes.",
                )
            )

        (
            expected_seed_id,
            ledger_policy_fp,
            expected_flow_truncated,
            expected_t4_skip,
            expected_is_complete,
            seed_alert_ts_ns,
        ) = _derive_workflow_expectations_from_ledger(
            entries,
            expected_max_flow_details=expected_max_flow_details,
            dossier_max_flow_details=validated_dossier.max_flow_details,
        )

        if expected_seed_id is not None and validated_dossier.seed_event_id != expected_seed_id:
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.SEED_EVENT_MISMATCH,
                    claim_index=None,
                    detail="Dossier seed_event_id does not match Tool 1 ledger argument.",
                )
            )

        ref_policy_fp = (
            expected_policy_fingerprint
            if expected_policy_fingerprint is not None
            else ledger_policy_fp
        )
        if ref_policy_fp is not None and validated_dossier.pinned_policy_fingerprint != ref_policy_fp:
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.POLICY_FINGERPRINT_MISMATCH,
                    claim_index=None,
                    detail="Dossier pinned_policy_fingerprint does not match ledger/session policy.",
                )
            )

        # R2-01: Verify session-declared max_flow_details and window_half_width_sec.
        if (
            expected_max_flow_details is not None
            and validated_dossier.max_flow_details != expected_max_flow_details
        ):
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.MAX_FLOW_DETAILS_MISMATCH,
                    claim_index=None,
                    detail="Dossier max_flow_details does not match trusted session limit.",
                )
            )

        window_mismatch_recorded = False
        if (
            expected_window_half_width_sec is not None
            and validated_dossier.window_half_width_sec != expected_window_half_width_sec
        ):
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.WINDOW_HALF_WIDTH_MISMATCH,
                    claim_index=None,
                    detail="Dossier window_half_width_sec does not match trusted session limit.",
                )
            )
            window_mismatch_recorded = True

        # R2-01: Verify every Tool 4 call's window bounds match alert timestamp +- window_half_width_sec.
        if seed_alert_ts_ns is not None and not window_mismatch_recorded:
            half_ns = validated_dossier.window_half_width_sec * 1_000_000_000
            expected_start_str = str(max(0, seed_alert_ts_ns - half_ns))
            expected_end_str = str(seed_alert_ts_ns + half_ns)
            for entry in entries:
                if entry.tool_name != "list_host_flows_window":
                    continue
                if (
                    entry.arguments.get("host_ip") == "<invalid>"
                    and entry.status == "ERROR"
                    and entry.error_code == InvestigationErrorCode.INVALID_INPUT
                    and entry.arguments.get("start_epoch_ns") == "<invalid>"
                    and entry.arguments.get("end_epoch_ns") == "<invalid>"
                ):
                    continue
                if (
                    entry.arguments.get("start_epoch_ns") != expected_start_str
                    or entry.arguments.get("end_epoch_ns") != expected_end_str
                ):
                    issues.append(
                        VerificationIssue(
                            code=VerificationIssueCode.WINDOW_HALF_WIDTH_MISMATCH,
                            claim_index=None,
                            detail="Dossier window_half_width_sec contradicts Tool 4 ledger window bounds.",
                        )
                    )
                    break

        if validated_dossier.flow_details_truncated != expected_flow_truncated:
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.FLOW_DETAILS_TRUNCATION_MISMATCH,
                    claim_index=None,
                    detail="Dossier flow_details_truncated contradicts ledger Tool 1/Tool 3 evidence.",
                )
            )

        if validated_dossier.tool_4_skipped_reason != expected_t4_skip:
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.TOOL4_SKIP_REASON_MISMATCH,
                    claim_index=None,
                    detail="Dossier tool_4_skipped_reason contradicts ledger seed alert evidence.",
                )
            )

        if validated_dossier.is_complete != expected_is_complete:
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.COMPLETENESS_MISMATCH,
                    claim_index=None,
                    detail="Dossier is_complete flag contradicts ledger completeness evidence.",
                )
            )

        sequence_cap = (
            validated_dossier.max_flow_details
            if expected_max_flow_details is None
            else expected_max_flow_details
        )
        effective_window_half_width_sec = (
            validated_dossier.window_half_width_sec
            if expected_window_half_width_sec is None
            else expected_window_half_width_sec
        )
        if not _follows_workflow_sequence(
            entries,
            sequence_cap,
            target_domain=target_domain,
            window_half_width_sec=effective_window_half_width_sec,
        ):
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.TOOL_CALLS_MISMATCH,
                    claim_index=None,
                    detail="Ledger tool calls do not follow the fixed workflow sequence.",
                )
            )

        # 4. Verify all mandatory ledger-derived caveats are propagated into the dossier (C-02, R2-01).
        required_caveats: Set[InvestigationCaveat] = set(ledger.required_caveats())
        required_caveats.add(InvestigationCaveat.NON_SNAPSHOT_MULTI_TRANSACTION)
        if expected_flow_truncated:
            required_caveats.add(InvestigationCaveat.TRUNCATED)
        if expected_t4_skip == "SEED_ALERT_TIMESTAMP_UNAVAILABLE":
            required_caveats.add(InvestigationCaveat.NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED)

        dossier_caveats = set(validated_dossier.caveats)
        for missing_caveat in sorted(required_caveats - dossier_caveats, key=lambda c: c.value):
            issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.MISSING_REQUIRED_CAVEAT,
                    claim_index=None,
                    detail=f"Missing mandatory caveat: {missing_caveat.value}",
                )
            )

        # 5. Verify every structured FieldClaim.
        for idx, claim in enumerate(validated_dossier.claims):
            if FIELD_PATH_PATTERN.fullmatch(claim.field_path) is None:
                issues.append(
                    VerificationIssue(
                        code=VerificationIssueCode.INVALID_FIELD_PATH,
                        claim_index=idx,
                        detail="Claim field_path violates strict grammar.",
                    )
                )
                continue

            envelope = ledger.get_envelope(claim.source_call_id)
            if envelope is None or envelope.status != "OK":
                issues.append(
                    VerificationIssue(
                        code=VerificationIssueCode.UNKNOWN_SOURCE_CALL,
                        claim_index=idx,
                        detail="Claim references an unknown or non-OK ledger source_call_id.",
                    )
                )
                continue

            citable_keys = {record_ref_key(ref) for ref in envelope.citable_refs}
            if record_ref_key(claim.record_ref) not in citable_keys:
                issues.append(
                    VerificationIssue(
                        code=VerificationIssueCode.UNCITABLE_RECORD_REF,
                        claim_index=idx,
                        detail="Claim references a record_ref not returned by source_call_id.",
                    )
                )
                continue

            record = ledger.resolve_record(claim.source_call_id, claim.record_ref)
            if record is None:
                issues.append(
                    VerificationIssue(
                        code=VerificationIssueCode.UNCITABLE_RECORD_REF,
                        claim_index=idx,
                        detail="Claim record_ref could not be resolved in typed ledger index.",
                    )
                )
                continue

            record_domain = record.get("routing_domain_id")
            if record_domain != target_domain:
                issues.append(
                    VerificationIssue(
                        code=VerificationIssueCode.DOMAIN_MISMATCH,
                        claim_index=idx,
                        detail="Cited record routing_domain_id does not match locked session domain.",
                    )
                )
                continue

            resolved_val = resolve_field_path(record, claim.field_path)
            if resolved_val is _MISSING:
                issues.append(
                    VerificationIssue(
                        code=VerificationIssueCode.MISSING_FIELD_PATH,
                        claim_index=idx,
                        detail=f"Field path '{claim.field_path}' is missing on cited record.",
                    )
                )
                continue

            # Exact type-strict canonical JSON byte equality (true != 1, 1 != 1.0).
            if canonical_json_bytes(resolved_val) != canonical_json_bytes(claim.canonical_value):
                issues.append(
                    VerificationIssue(
                        code=VerificationIssueCode.VALUE_MISMATCH,
                        claim_index=idx,
                        detail=f"Canonical value mismatch at field_path '{claim.field_path}'.",
                    )
                )

        return VerificationReport(
            schema_version=VERIFICATION_SCHEMA_VERSION,
            verifier_version=VERIFIER_VERSION,
            dossier_schema_version=validated_dossier.schema_version,
            dossier_sha256=dossier_sha,
            ledger_sha256=ledger_sha,
            routing_domain_id=target_domain,
            passed=len(issues) == 0,
            checked_claim_count=len(validated_dossier.claims),
            issues=tuple(issues),
        )

    @staticmethod
    def verify_report_binding(
        report: VerificationReport,
        dossier: DeterministicDossier,
        ledger: InvestigationLedger,
    ) -> Tuple[VerificationIssue, ...]:
        """Verify that a VerificationReport is cryptographically integrity-bound to dossier & ledger."""
        binding_issues: List[VerificationIssue] = []
        if report.dossier_sha256 != dossier.exact_dossier_sha256():
            binding_issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.DOSSIER_DIGEST_MISMATCH,
                    claim_index=None,
                    detail="VerificationReport dossier_sha256 does not match the paired dossier.",
                )
            )
        if report.ledger_sha256 != ledger.canonical_digest_sha256():
            binding_issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.LEDGER_DIGEST_MISMATCH,
                    claim_index=None,
                    detail="VerificationReport ledger_sha256 does not match the investigation ledger.",
                )
            )
        if report.routing_domain_id != dossier.routing_domain_id:
            binding_issues.append(
                VerificationIssue(
                    code=VerificationIssueCode.DOMAIN_MISMATCH,
                    claim_index=None,
                    detail="VerificationReport routing_domain_id does not match dossier domain.",
                )
            )
        return tuple(binding_issues)
