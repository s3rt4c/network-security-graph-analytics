"""
Disposition gates. Code, not the model, decides the final advisory disposition.

Gates act only on a proposed `LOW_PRIORITY_REVIEW` and on runs without a usable
submission; any other proposal is never changed. First matching row wins.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

from src.agent.claims import CONFIRMED, CheckedClaim
from src.agent.contracts import Disposition
from src.agent.observations import Observation

MIN_HOST_WINDOW_HALF_WIDTH_SEC = 300

# `EMPTY_RESULT` and the start-time window caveat are shown but do not block on their own.
BLOCKING_CAVEATS = frozenset(
    {
        "TRUNCATED",
        "UNVERIFIED_INCOMPLETE",
        "UNKNOWN_LEGACY",
        "POLICY_MISMATCH_NOT_COMPARABLE",
        "NULL_OR_NON_NS_TIMESTAMPS_EXCLUDED",
        "TRUNCATED_FOR_CONTEXT",
    }
)


@dataclass(frozen=True)
class Coverage:
    """What the run looked at, derived from the stored results only."""

    diagnosis_completed: bool
    host_windows_completed: bool
    all_results_complete: bool


@dataclass(frozen=True)
class GateInput:
    seed_available: bool
    aborted: bool
    proposed: Optional[Disposition]  # None: no valid submission
    claims: Tuple[CheckedClaim, ...]
    coverage: Coverage
    caveats: Tuple[str, ...]
    low_priority_permitted: bool = False


@dataclass(frozen=True)
class GateResult:
    final: Disposition
    reasons: Tuple[str, ...]
    unsupported_proposal: bool = False
    flagged_escalation: bool = False


def coverage_of(observations: Sequence[Observation], seed_alert_ref: Optional[str]) -> Coverage:
    diagnosis = False
    windowed: set = set()
    endpoints: List[Optional[str]] = [None, None]
    complete = True
    for observation in observations:
        result = observation.result
        complete = complete and result["status"] != "ERROR" and result["is_complete"]
        if result["status"] != "OK":
            continue
        arguments = observation.arguments
        data = result["data"]
        if observation.tool == "get_alert_centered_graph" and data["alert"]["ref"] == seed_alert_ref:
            endpoints = [data["alert"].get("src_host_ref"), data["alert"].get("dst_host_ref")]
        elif observation.tool == "diagnose_alert_correlation":
            diagnosis = diagnosis or data["alert_ref"] == seed_alert_ref
        elif (
            observation.tool == "list_host_flows_window"
            and result["is_complete"]
            and arguments.get("direction", "BOTH") == "BOTH"
            and seed_alert_ref is not None
            and arguments.get("around_ref") == seed_alert_ref
            and arguments.get("half_width_sec", 0) >= MIN_HOST_WINDOW_HALF_WIDTH_SEC
        ):
            windowed.add(arguments["host_ref"])
    hosts_done = all(endpoint is not None and endpoint in windowed for endpoint in endpoints)
    return Coverage(diagnosis, hosts_done, complete)


def _low_priority_blockers(facts: GateInput) -> Iterable[str]:
    if not facts.low_priority_permitted:
        yield "LOW_PRIORITY_NOT_PERMITTED"
    if not facts.coverage.diagnosis_completed:
        yield "DIAGNOSIS_INCOMPLETE"
    if not facts.coverage.host_windows_completed:
        yield "HOST_WINDOW_MISSING"
    if not facts.coverage.all_results_complete:
        yield "RESULT_INCOMPLETE"
    for caveat in sorted(BLOCKING_CAVEATS.intersection(facts.caveats)):
        yield f"BLOCKING_CAVEAT:{caveat}"


def apply_gates(facts: GateInput) -> GateResult:
    escalating = facts.proposed == Disposition.ESCALATE_HIGH_PRIORITY
    insufficient = Disposition.INSUFFICIENT_EVIDENCE
    if not facts.seed_available:
        return GateResult(insufficient, ("SEED_UNAVAILABLE",), flagged_escalation=escalating)
    if facts.aborted or facts.proposed is None:
        reason = "RUN_ABORTED" if facts.aborted else "NO_VALID_SUBMISSION"
        return GateResult(insufficient, (reason,), flagged_escalation=escalating)

    has_evidence = any(claim.is_evidence for claim in facts.claims)
    if facts.proposed != Disposition.LOW_PRIORITY_REVIEW:
        return GateResult(facts.proposed, ("PROPOSAL_UNCHANGED",), unsupported_proposal=not has_evidence)
    if any(claim.verdict != CONFIRMED for claim in facts.claims):
        return GateResult(insufficient, ("UNCONFIRMED_CLAIM",))
    if not has_evidence:
        return GateResult(insufficient, ("NO_CONFIRMED_EVIDENCE",))
    blockers = tuple(_low_priority_blockers(facts))
    if blockers:
        return GateResult(Disposition.INVESTIGATE_FURTHER, blockers)
    return GateResult(Disposition.LOW_PRIORITY_REVIEW, ("LOW_PRIORITY_CONDITIONS_MET",))
