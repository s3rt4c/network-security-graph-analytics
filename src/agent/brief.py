"""
Code-authored advisory brief (`eggia.brief.v1`) and claim-check report
(`eggia.claimcheck.v1`). Facts are rendered by code from checked claims; model text is
labelled as unverified. Digests are integrity checks, not tamper-proofing.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Sequence, Set, Tuple

from src.agent.claims import (
    ABSENCE_WORDING,
    CHECKER_VERSION,
    CONFIRMED,
    NOT_FOUND_WORDING,
    CheckedClaim,
)
from src.agent.contracts import FieldValueClaim, Hypothesis, LinkClaim, ReturnedCountClaim
from src.agent.observations import ObservationStore
from src.investigation.mcp_contracts import ADVISORY

BRIEF_SCHEMA = "eggia.brief.v1"
CLAIMCHECK_SCHEMA = "eggia.claimcheck.v1"
UNVERIFIED_NARRATIVE = "UNVERIFIED_NARRATIVE"

_EXCLUSION_KEYS = ("missing_start_ts_excluded_count", "non_ns_start_ts_excluded_count")
_TOKEN = re.compile(
    r"[0-9a-f]{64}"
    r"|(?:[0-9]{1,3}\.){3}[0-9]{1,3}"
    r"|(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}"  # IPv6, loosely
    r"|\b[0-9]+(?:\.[0-9]+)?\b"
)
_FINALITY = (
    "confirmed attack",
    "benign",
    "false positive",
    "no threat",
    "definitely",
    "proven",
    "resolved",
)


def narrative_warnings(narrative: str, store: ObservationStore) -> List[str]:
    """Warnings only. This does not detect paraphrased overclaiming."""
    seen = "".join(o.content.decode("utf-8") for o in store.entries())
    known = set(_TOKEN.findall(seen))
    lowered = narrative.lower()
    warnings = [f"FINALITY_PHRASE:{phrase}" for phrase in _FINALITY if phrase in lowered]
    warnings.extend(
        f"NOT_IN_ANY_VIEW:{token}"
        for token in dict.fromkeys(_TOKEN.findall(narrative))
        if token not in known
    )
    return warnings[:20]


def _fact(checked: CheckedClaim, store: ObservationStore) -> Dict[str, Any]:
    claim = checked.claim
    observation = store.get(claim.call_ref)
    result = observation.result
    fact: Dict[str, Any] = {
        "claim_index": checked.index,
        "type": claim.type,
        "call_ref": claim.call_ref,
        "status": "confirmed in view",
        "caveats": result["caveats"],
        "shown_to_model": not checked.not_shown,
    }
    if isinstance(claim, FieldValueClaim):
        fact.update(record=claim.record, path=claim.path, value=claim.value)
        if claim.path.startswith("untrusted_telemetry"):
            # Only "this text was returned" is confirmed.
            fact.update(untrusted_text=True, sanitized=result["disclosure"]["sanitized"])
    elif isinstance(claim, LinkClaim):
        fact.update(edge=claim.edge, ingestion_verification_status=checked.ingestion_status)
    elif isinstance(claim, ReturnedCountClaim):
        prefix = "at least " if checked.at_least else ""
        fact.update(collection=claim.collection, returned=f"{prefix}{claim.value}")
    else:
        wording = (
            NOT_FOUND_WORDING
            if result["status"] == "NOT_FOUND"
            else ABSENCE_WORDING[(observation.tool, claim.collection)]
        )
        data = result["data"] or {}
        fact.update(
            collection=claim.collection,
            statement=wording,
            excluded={key: data[key] for key in _EXCLUSION_KEYS if data.get(key)},
        )
    return fact


def review_hypotheses(
    revisions: Sequence[Hypothesis], store: ObservationStore
) -> List[Dict[str, Any]]:
    """Check that references resolve. Code never judges whether they support the statement."""
    known: Set[str] = store.known_handles()
    known |= {o.call_ref for o in store.entries() if o.disclosed}
    reviewed = []
    for item in revisions:
        references = item.supporting + item.contradicting
        missing = (item.status == "SUPPORTED" and not item.supporting) or (
            item.status == "REFUTED" and not item.contradicting
        )
        bad = missing or any(reference not in known for reference in references)
        check = "BAD_REFERENCE" if bad else "UNASSESSED"
        reviewed.append({**item.model_dump(mode="json"), "check": check})
    return reviewed


def claimcheck_report(
    brief_sha256: str,
    ledger_sha256: str,
    store: ObservationStore,
    claims: Tuple[CheckedClaim, ...],
    issues: Sequence[str],
) -> Dict[str, Any]:
    return {
        "schema": CLAIMCHECK_SCHEMA,
        "checker_version": CHECKER_VERSION,
        "brief_sha256": brief_sha256,
        "ledger_sha256": ledger_sha256,
        "result_sha256": [o.sha256 for o in store.entries()],
        "issues": list(issues),
        "claims": [
            {"index": c.index, "verdict": c.verdict, "not_shown_to_model": c.not_shown}
            for c in claims
        ],
    }


def build_brief(
    *,
    store: ObservationStore,
    claims: Tuple[CheckedClaim, ...],
    raw_claims: Sequence[Any],
    hypotheses: Sequence[Hypothesis],
    narrative: str,
    confidence: Any,
    proposed: Any,
    final: str,
    reasons: Sequence[str],
    unsupported_proposal: bool,
    flagged_escalation: bool,
    caveats: Sequence[str],
    run: Dict[str, Any],
) -> Dict[str, Any]:
    failed = [
        {
            "claim_index": c.index,
            "verdict": c.verdict,
            "claim": json.dumps(raw_claims[c.index], ensure_ascii=True, sort_keys=True)[:400],
        }
        for c in claims
        if c.verdict != CONFIRMED
    ]
    return {
        "schema": BRIEF_SCHEMA,
        "advisory": ADVISORY,
        "confirmed_in_view": [_fact(c, store) for c in claims if c.verdict == CONFIRMED],
        "caveats": sorted(caveats),
        "failed_claims": failed,
        "hypotheses": review_hypotheses(hypotheses, store),
        "model_text": {
            "label": UNVERIFIED_NARRATIVE,
            "narrative": narrative,
            "confidence_uncalibrated": confidence,
            "warnings": narrative_warnings(narrative, store),
        },
        "proposed_disposition": proposed,
        "final_disposition": final,
        "gate_reasons": list(reasons),
        "unsupported_proposal": unsupported_proposal,
        "flagged_escalation": flagged_escalation,
        "run": run,
    }
